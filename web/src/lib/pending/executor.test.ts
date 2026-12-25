import { describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	type Health,
	type HealthProbe,
	type ServiceOperation,
	type SettingsApplyResult,
	type SettingsLastApply,
	type SettingsSummary
} from '../api/client';
import { degradedRestartMessage, restartTimeoutMessage } from '../system/control';
import {
	CONFIG_KEY,
	CONFIG_REPLACE_OP,
	applyEnqueueAction,
	applyResetForLogout,
	applyStageConfigFields,
	applyStageConfigReplace,
	createInitialState
} from './queue-core';
import {
	RESTART_KEY,
	RESTART_OUTAGE_NOTE,
	classifyRetry,
	continuePendingRestartWait,
	executePendingSave,
	isDeleteOp,
	isResetEpochStale,
	retryPendingRestartCheck,
	type ExecutorApi,
	type ExecutorOptions
} from './executor';
import type { PendingItem, PendingState } from './types';

const BANNED =
	/Suricata|ClickHouse|ET Open|Emerging Threats|abuse\.ch|SSLBL|ThreatFox|URLhaus|Feodo|IPsum|MaxMind|GeoLite|DB-IP|EVE|\/api\/|auth_key|storage_clickhouse/i;

let seq = 0;
function meta(): { now: number; id: string } {
	seq += 1;
	return { now: 1000 + seq, id: `item-${seq}` };
}

function makeClock(start = 0) {
	let current = start;
	const sleepCalls: number[] = [];
	return {
		now: () => current,
		sleep: async (ms: number) => {
			sleepCalls.push(ms);
			current += Math.max(0, ms);
		},
		advance: (ms: number) => {
			current += ms;
		},
		sleepCalls
	};
}

function makeHealth(overrides: Partial<Health> = {}): Health {
	return {
		status: 'ok',
		version: '1.0.0',
		clickhouse: 'ok',
		schema_ready: true,
		uptime_seconds: 1,
		...overrides
	};
}

function probeOk(overrides: Partial<Health> = {}): HealthProbe {
	return { ok: true, status: 200, data: makeHealth(overrides) };
}

function probeDown(): HealthProbe {
	return { ok: false, status: null, error: 'fetch failed' };
}

function probeDegraded(overrides: Partial<Health> = {}): HealthProbe {
	return {
		ok: false,
		status: 503,
		data: makeHealth({
			status: 'degraded',
			clickhouse: 'degraded',
			schema_ready: false,
			...overrides
		}),
		error: 'HTTP 503'
	};
}

function makeOperation(
	status: ServiceOperation['status'],
	overrides: Partial<ServiceOperation> = {}
): ServiceOperation {
	return {
		id: 'op-1',
		action: 'restart_sentinel',
		status,
		started_at: '2026-12-23T00:00:00Z',
		...overrides
	};
}

function makeLastApply(overrides: Partial<SettingsLastApply> = {}): SettingsLastApply {
	return {
		version: 1,
		status: 'applied',
		message: 'configuration applied',
		files: [],
		at: '2026-12-23T00:00:00Z',
		...overrides
	};
}

function makeSettings(overrides: Partial<SettingsSummary> = {}): SettingsSummary {
	return {
		anomaly_enabled: true,
		anomaly_decode_enabled: false,
		anomaly_stream_enabled: false,
		anomaly_applayer_enabled: true,
		anomaly_ignore_events: [
			'APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION',
			'DETECT_PROTOCOL_ONLY_ONE_DIRECTION',
			'RESPONSE_HEADER_REPETITION',
			'APPLAYER_RESPONSE_HEADER_REPETITION',
			'WRONG_DIRECTION_FIRST_DATA',
			'APPLAYER_WRONG_DIRECTION_FIRST_DATA',
			'UNABLE_TO_MATCH_RESPONSE_TO_REQUEST',
			'APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST'
		],
		anomaly_dedupe_window_secs: 300,
		anomaly_max_alerts_per_minute: 20,
		applied_version: 1,
		last_apply: makeLastApply(),
		needs_restart: [],
		drift: false,
		drift_files: [],
		...overrides
	} as unknown as SettingsSummary;
}

function makeApplyResult(overrides: Partial<SettingsApplyResult> = {}): SettingsApplyResult {
	return {
		needs_restart: [],
		drift: false,
		drift_files: [],
		files: [],
		applied_runtime: [],
		message: '配置已应用',
		...overrides
	};
}

function createApi(
	overrides: Record<string, (...args: unknown[]) => Promise<unknown>> = {}
): { api: ExecutorApi; log: string[] } {
	const log: string[] = [];
	const defaults: Record<string, (...args: unknown[]) => Promise<unknown>> = {
		getSettings: async () => makeSettings(),
		patchSettings: async () => makeSettings(),
		applySettings: async () => makeApplyResult(),
		importSettings: async () => makeApplyResult(),
		restartSentinel: async () => makeOperation('running', { id: 'op-restart' }),
		getServiceOperation: async (id) =>
			id === 'op-reload'
				? makeOperation('running', { id: 'op-reload', action: 'reload_suricata' })
				: makeOperation('running', { id: String(id) }),
		probeHealth: async () => probeOk({ uptime_seconds: 1 }),
		testSyslog: async () => ({
			host: '127.0.0.1',
			port: 514,
			protocol: 'tcp',
			sent: true
		}),
		applyNtpToHost: async () => ({
			applied: true,
			enabled: true,
			servers: ['127.0.0.1']
		}),
		resyncNtp: async () => ({ resynced: true }),
		reloadSuricataRules: async () =>
			makeOperation('running', { id: 'op-reload', action: 'reload_suricata' })
	};
	const api: Record<string, (...args: unknown[]) => Promise<unknown>> = {};
	for (const name of Object.keys(defaults)) {
		api[name] = async (...args: unknown[]) => {
			log.push(name === 'getServiceOperation' ? `${name}:${String(args[0])}` : name);
			const fn = overrides[name] ?? defaults[name];
			return fn(...args);
		};
	}
	return { api: api as unknown as ExecutorApi, log };
}

function sequenceProbe(sequence: HealthProbe[], fallback: HealthProbe = sequence[sequence.length - 1]) {
	let index = 0;
	return async (): Promise<HealthProbe> => {
		if (index < sequence.length) {
			const value = sequence[index];
			index += 1;
			return value;
		}
		return fallback;
	};
}

function stateWithConfig(
	opts: {
		patch?: Record<string, unknown>;
		validation?: Array<{ message: string; field?: string; target?: PendingState['items'][number]['target'] }>;
	} = {}
): PendingState {
	const state = createInitialState();
	const patch = opts.patch ?? { capture_interface: 'eth0' };
	applyStageConfigFields(
		state,
		'config',
		{
			patch,
			dirtyFields: Object.keys(patch),
			base: { capture_interface: 'lo' },
			validation: opts.validation ?? []
		},
		meta()
	);
	return state;
}

function addAction(
	state: PendingState,
	op: 'service.restart' | 'rules.reload' | 'ntp.push' | 'ntp.resync' | 'syslog.test'
): void {
	applyEnqueueAction(state, op, undefined, undefined, meta());
}

function runOptions(
	state: PendingState,
	api: ExecutorApi,
	clock: ReturnType<typeof makeClock>,
	extra: Partial<ExecutorOptions> = {}
): ExecutorOptions {
	return {
		state,
		api,
		now: clock.now,
		sleep: clock.sleep,
		retryDelayMs: 10,
		restartPollIntervalMs: 1000,
		restartTimeoutMs: 5000,
		operationPollIntervalMs: 1000,
		operationTimeoutMs: 5000,
		...extra
	};
}

function cleanTexts(state: PendingState): string[] {
	const texts: string[] = [];
	if (state.summary) {
		for (const outcome of state.summary.outcomes) {
			if (outcome.message) texts.push(outcome.message);
			if (outcome.detail) texts.push(outcome.detail);
		}
		if (state.summary.applyResult?.message) texts.push(state.summary.applyResult.message);
	}
	for (const item of state.items) {
		texts.push(item.summary);
		if (item.error?.message) texts.push(item.error.message);
		if (item.error?.detail) texts.push(item.error.detail);
	}
	if (state.globalNotice) {
		texts.push(state.globalNotice.message);
		if (state.globalNotice.detail) texts.push(state.globalNotice.detail);
	}
	if (state.restartWatch) {
		texts.push(
			state.restartWatch.healthText,
			state.restartWatch.operationText,
			state.restartWatch.expectation
		);
	}
	if (state.stageLabel) texts.push(state.stageLabel);
	if (state.currentLabel) texts.push(state.currentLabel);
	return texts;
}

function expectCleanTexts(state: PendingState): void {
	for (const text of cleanTexts(state)) {
		expect(text).not.toMatch(BANNED);
	}
}

function successfulRestartHealth(previousUptime = 100): HealthProbe[] {
	return [probeOk({ uptime_seconds: previousUptime }), probeDown(), probeDown(), probeOk({ uptime_seconds: 1 })];
}

describe('failure classification helpers', () => {
	it('classifies API and network failures', () => {
		expect(classifyRetry(new ApiError(401, 'unauthorized', 'x'))).toBe('auth');
		expect(classifyRetry(new ApiError(403, 'csrf_failed', 'x'))).toBe('csrf');
		expect(classifyRetry(new ApiError(403, 'forbidden', 'x'))).toBe('client');
		expect(classifyRetry(new ApiError(429, 'rate_limited', 'x'))).toBe('rate_limited');
		expect(classifyRetry(new ApiError(400, 'invalid', 'x'))).toBe('validation');
		expect(classifyRetry(new ApiError(422, 'invalid', 'x'))).toBe('validation');
		expect(classifyRetry(new ApiError(409, 'conflict', 'x'))).toBe('conflict');
		expect(classifyRetry(new ApiError(404, 'missing', 'x'))).toBe('not_found');
		expect(classifyRetry(new ApiError(503, 'unavailable', 'x'))).toBe('server');
		expect(classifyRetry(new TypeError('fetch failed'))).toBe('network');
	});

	it('recognizes delete/remove operations for 404 idempotency', () => {
		expect(isDeleteOp('alerts.delete')).toBe(true);
		expect(isDeleteOp('assets.remove')).toBe(true);
		expect(isDeleteOp('user.delete')).toBe(true);
		expect(isDeleteOp('settings.patch')).toBe(false);
		expect(isDeleteOp('delete')).toBe(true);
	});
});

describe('executePendingSave — success paths', () => {
	it('runs patch → apply → restart → health recovery → post-config in order', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		addAction(state, 'ntp.push');
		addAction(state, 'ntp.resync');
		addAction(state, 'rules.reload');
		const clock = makeClock();
		const health = sequenceProbe(successfulRestartHealth(100));
		let restartOpCalls = 0;
		let reloadOpCalls = 0;
		const { api, log } = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: health,
			getServiceOperation: async (id) => {
				if (id === 'op-restart') {
					restartOpCalls += 1;
					return makeOperation(restartOpCalls < 3 ? 'running' : 'succeeded', {
						id: 'op-restart'
					});
				}
				reloadOpCalls += 1;
				return makeOperation(reloadOpCalls < 2 ? 'running' : 'succeeded', {
					id: 'op-reload',
					action: 'reload_suricata'
				});
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary).not.toBeNull();
		expect(summary?.succeeded).toBe(6);
		expect(summary?.failed).toBe(0);
		expect(summary?.blocked).toBe(0);
		expect(summary?.applyResult?.message).toBe('配置已应用');
		expect(summary?.applyResult?.needs_restart).toEqual(['capture_interface']);
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		expect(state.stage).toBe('done');
		expect(state.stageLabel).toBe('完成');
		expect(state.lastCompletedAt).toBe(clock.now());
		expect(state.restartWatch?.status).toBe('recovered');
		expect(state.restartOutageNote).toBeNull();
		expect(state.operation).toBeNull();

		expect(log.filter((entry) => entry === 'restartSentinel')).toHaveLength(1);
		const patchIndex = log.indexOf('patchSettings');
		const applyIndex = log.indexOf('applySettings');
		const restartIndex = log.indexOf('restartSentinel');
		const syslogIndex = log.indexOf('testSyslog');
		const pushIndex = log.indexOf('applyNtpToHost');
		const resyncIndex = log.indexOf('resyncNtp');
		const reloadIndex = log.indexOf('reloadSuricataRules');
		expect(patchIndex).toBeGreaterThan(-1);
		expect(applyIndex).toBeGreaterThan(patchIndex);
		expect(restartIndex).toBeGreaterThan(applyIndex);
		expect(syslogIndex).toBeGreaterThan(restartIndex);
		expect(pushIndex).toBeGreaterThan(syslogIndex);
		expect(resyncIndex).toBeGreaterThan(pushIndex);
		expect(reloadIndex).toBeGreaterThan(resyncIndex);
		expect(log).toContain('getServiceOperation:op-restart');
		expect(log).toContain('getServiceOperation:op-reload');
		expect(state.dataRevision.settings).toBeGreaterThan(0);
		expect(state.dataRevision.ntp).toBeGreaterThan(0);
		expect(state.dataRevision.rules).toBeGreaterThan(0);
		expect(state.dataRevision.auth).toBeGreaterThan(0);
		expect(state.dataRevision.service).toBeGreaterThan(0);
		expectCleanTexts(state);
	});

	it('skips restart and health probing when apply does not need a restart', async () => {
		const state = stateWithConfig();
		addAction(state, 'ntp.push');
		const clock = makeClock();
		const { api, log } = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: [] })
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.succeeded).toBe(2);
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		expect(log).not.toContain('restartSentinel');
		expect(log).not.toContain('probeHealth');
		expectCleanTexts(state);
	});

	it('merges a manual restart with needs_restart into one restart POST', async () => {
		const state = stateWithConfig();
		addAction(state, 'service.restart');
		const clock = makeClock();
		const health = sequenceProbe(successfulRestartHealth(100));
		const { api, log } = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: health
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.succeeded).toBe(2);
		expect(log.filter((entry) => entry === 'restartSentinel')).toHaveLength(1);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('success');
		expect(summary?.outcomes.find((item) => item.key === RESTART_KEY)?.summary).toBe('重启服务');
		expectCleanTexts(state);
	});

	it('applies imports and regenerates without requiring a patch', async () => {
		const importState = createInitialState();
		applyStageConfigReplace(
			importState,
			{
				kind: 'import',
				importRequest: { config_toml: '[capture]\ninterface = "eth0"', secrets: { key: 'secret' } }
			},
			meta()
		);
		const importClock = makeClock();
		let seenRequest: unknown;
		const importApi = createApi({
			importSettings: async (request) => {
				seenRequest = request;
				return makeApplyResult({ needs_restart: [] });
			}
		});
		const importSummary = await executePendingSave(
			runOptions(importState, importApi.api, importClock)
		);
		expect(seenRequest).toEqual({
			config_toml: '[capture]\ninterface = "eth0"',
			secrets: { key: 'secret' }
		});
		expect(importSummary?.succeeded).toBe(1);
		expect(importSummary?.outcomes[0]?.message).toBe('导入配置已应用');
		expect(importSummary?.applyResult?.message).toBe('配置已应用');
		expect(importState.items).toHaveLength(0);
		expectCleanTexts(importState);

		const regenState = createInitialState();
		applyStageConfigReplace(regenState, { kind: 'regenerate' }, meta());
		const regenClock = makeClock();
		let regenerateFlag: boolean | undefined;
		const regenApi = createApi({
			applySettings: async (options) => {
				regenerateFlag = (options as { regenerate?: boolean } | undefined)?.regenerate;
				return makeApplyResult({ needs_restart: [] });
			}
		});
		const regenSummary = await executePendingSave(
			runOptions(regenState, regenApi.api, regenClock)
		);
		expect(regenerateFlag).toBe(true);
		expect(regenSummary?.succeeded).toBe(1);
		expect(regenSummary?.outcomes[0]?.message).toBe('配置已重新生成并应用');
		expect(regenState.items).toHaveLength(0);
		expectCleanTexts(regenState);
	});

	it('reports progress states and reload 202 operation progress', async () => {
		const state = createInitialState();
		addAction(state, 'rules.reload');
		const clock = makeClock();
		const seen: {
			operation: PendingState['operation'];
			status: PendingState['items'][number]['status'];
			attempts: number;
		}[] = [];
		let calls = 0;
		const { api } = createApi({
			getServiceOperation: async () => {
				calls += 1;
				const item = state.items[0];
				seen.push({
					operation: state.operation ? { ...state.operation } : null,
					status: item?.status ?? 'succeeded',
					attempts: item?.attempts ?? 0
				});
				return makeOperation(calls < 2 ? 'running' : 'succeeded', {
					id: 'op-reload',
					action: 'reload_suricata'
				});
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.succeeded).toBe(1);
		expect(seen).toHaveLength(2);
		expect(seen[0].operation).toEqual({
			id: 'op-reload',
			kind: 'reload',
			status: 'running',
			text: '规则重载任务进行中'
		});
		expect(seen[0].status).toBe('running');
		expect(seen[0].attempts).toBe(1);
		expect(state.operation).toBeNull();
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — partial failures', () => {
	it('blocks dependent actions on config validation failure while syslog still runs', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		addAction(state, 'ntp.push');
		addAction(state, 'rules.reload');
		const clock = makeClock();
		const { api, log } = createApi({
			applySettings: async () => {
				throw new ApiError(400, 'validation_failed', 'capture.interface: must not be empty when set', {
					field: 'capture.interface'
				});
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(log).toContain('testSyslog');
		expect(log).not.toContain('applyNtpToHost');
		expect(log).not.toContain('reloadSuricataRules');
		expect(log).not.toContain('rollbackSettings');
		expect(log).not.toContain('restartSentinel');
		expect(summary?.succeeded).toBe(1);
		expect(summary?.failed).toBe(1);
		expect(summary?.blocked).toBe(2);
		expect(state.saveState).toBe('partial-failure');
		expect(state.items).toHaveLength(3);
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.code).toBe('validation');
		expect(config?.error?.retryable).toBe(false);
		expect(config?.error?.field).toBe('capture.interface');
		expect(config?.target).toMatchObject({ tab: 'config', field: 'capture_interface' });
		expect(config?.error?.message).toContain('采集网卡');
		const ntp = state.items.find((item) => item.key === 'ntp:push');
		expect(ntp?.status).toBe('blocked');
		expect(ntp?.error?.code).toBe('dependency_blocked');
		const rules = state.items.find((item) => item.key === 'rules:reload');
		expect(rules?.status).toBe('blocked');
		expectCleanTexts(state);
	});

	it('retries PATCH after an unknown 5xx and still applies on success', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let patchCalls = 0;
		const { api, log } = createApi({
			patchSettings: async () => {
				patchCalls += 1;
				if (patchCalls === 1) throw new ApiError(500, 'internal', 'boom');
				return makeSettings();
			},
			applySettings: async () => makeApplyResult({ needs_restart: [] })
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(patchCalls).toBe(2);
		expect(log).toContain('applySettings');
		expect(summary?.succeeded).toBe(1);
		expect(state.saveState).toBe('success');
		expect(clock.sleepCalls).toContain(10);
		expectCleanTexts(state);
	});

	it('exhausts server retries after two backoffs and keeps the failed item', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let patchCalls = 0;
		const { api } = createApi({
			patchSettings: async () => {
				patchCalls += 1;
				throw new ApiError(500, 'internal', 'boom');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(patchCalls).toBe(3);
		expect(clock.sleepCalls.filter((ms) => ms === 10 || ms === 20)).toEqual([10, 20]);
		expect(summary?.failed).toBe(1);
		expect(state.saveState).toBe('error');
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.code).toBe('server_error');
		expect(config?.error?.retryable).toBe(true);
		expect(config?.error?.message).toBe('服务暂不可用，请稍后重试。');
		expectCleanTexts(state);
	});

	it('verifies an apply result with a newer last_apply applied row instead of applying twice', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		let getSettingsCalls = 0;
		const health = sequenceProbe(successfulRestartHealth(100));
		const { api, log } = createApi({
			applySettings: async () => {
				applyCalls += 1;
				throw new TypeError('fetch failed');
			},
			getSettings: async () => {
				getSettingsCalls += 1;
				if (getSettingsCalls === 1) return makeSettings();
				return makeSettings({
					applied_version: 2,
					last_apply: makeLastApply({
						version: 2,
						status: 'applied',
						message: 'configuration applied',
						files: [{ path: '/run/sentinel/sentinel.toml', sha256: 'b'.repeat(64) }]
					}),
					needs_restart: ['capture_interface']
				});
			},
			probeHealth: health
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(1);
		expect(getSettingsCalls).toBe(2);
		expect(log.filter((entry) => entry === 'restartSentinel')).toHaveLength(1);
		expect(summary?.succeeded).toBe(2);
		expect(summary?.applyResult?.message).toBe('配置已应用');
		expect(summary?.applyResult?.files).toEqual([
			{ path: '/run/sentinel/sentinel.toml', sha256: 'b'.repeat(64) }
		]);
		expect(summary?.applyResult?.applied_runtime).toEqual([]);
		expect(summary?.applyResult?.needs_restart).toEqual(['capture_interface']);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('retries an unknown apply only when verification shows no new result', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		const { api, log } = createApi({
			applySettings: async () => {
				applyCalls += 1;
				if (applyCalls === 1) throw new ApiError(500, 'internal', 'boom');
				return makeApplyResult({ needs_restart: [] });
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(2);
		expect(log.filter((entry) => entry === 'getSettings')).toHaveLength(2);
		expect(summary?.succeeded).toBe(1);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('does not treat a pre-existing last_apply row as proof of this apply', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		const { api } = createApi({
			getSettings: async () => makeSettings({ applied_version: 1 }),
			applySettings: async () => {
				applyCalls += 1;
				if (applyCalls === 1) throw new TypeError('fetch failed');
				return makeApplyResult({ needs_restart: [] });
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(2);
		expect(summary?.succeeded).toBe(1);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('succeeds via applied_version increase when last_apply is unchanged or absent', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		let settingsCalls = 0;
		const { api } = createApi({
			getSettings: async () => {
				settingsCalls += 1;
				return makeSettings({
					applied_version: settingsCalls >= 2 ? 2 : 1,
					last_apply: settingsCalls >= 2 ? null : makeLastApply(),
					needs_restart: []
				});
			},
			applySettings: async () => {
				applyCalls += 1;
				throw new TypeError('fetch failed');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(1);
		expect(settingsCalls).toBe(2);
		expect(summary?.succeeded).toBe(1);
		expect(summary?.applyResult?.message).toBe('配置已应用');
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('ignores historical applied rows when the baseline probe failed', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		let settingsCalls = 0;
		const { api } = createApi({
			getSettings: async () => {
				settingsCalls += 1;
				if (settingsCalls === 1) throw new ApiError(500, 'internal', 'boom');
				return makeSettings({
					applied_version: 2,
					last_apply: makeLastApply({ version: 2, status: 'applied' })
				});
			},
			applySettings: async () => {
				applyCalls += 1;
				throw new ApiError(500, 'internal', 'boom');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(3);
		expect(summary?.succeeded).toBe(0);
		expect(summary?.failed).toBe(1);
		expect(state.saveState).toBe('error');
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.code).toBe('server_error');
		expectCleanTexts(state);
	});

	it('ignores a newer superseded last_apply when applied_version did not increase', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		let settingsCalls = 0;
		const { api } = createApi({
			getSettings: async () => {
				settingsCalls += 1;
				if (settingsCalls === 1) return makeSettings();
				return makeSettings({
					applied_version: 1,
					last_apply: makeLastApply({ version: 2, status: 'superseded' })
				});
			},
			applySettings: async () => {
				applyCalls += 1;
				if (applyCalls === 1) throw new TypeError('fetch failed');
				return makeApplyResult({ needs_restart: [] });
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(2);
		expect(settingsCalls).toBe(2);
		expect(summary?.succeeded).toBe(1);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('retries the apply when verification cannot read settings', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		let settingsCalls = 0;
		const { api } = createApi({
			getSettings: async () => {
				settingsCalls += 1;
				if (settingsCalls === 1) return makeSettings();
				throw new ApiError(500, 'internal', 'boom');
			},
			applySettings: async () => {
				applyCalls += 1;
				if (applyCalls === 1) throw new TypeError('fetch failed');
				return makeApplyResult({ needs_restart: [] });
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(2);
		expect(settingsCalls).toBe(3);
		expect(summary?.succeeded).toBe(1);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('treats a newer rejected last_apply as apply failure without retrying or deleting the item', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let applyCalls = 0;
		let settingsCalls = 0;
		const { api, log } = createApi({
			applySettings: async () => {
				applyCalls += 1;
				throw new ApiError(500, 'apply_failed', 'apply failed');
			},
			getSettings: async () => {
				settingsCalls += 1;
				if (settingsCalls === 1) return makeSettings();
				return makeSettings({
					applied_version: 1,
					last_apply: makeLastApply({
						version: 2,
						status: 'rejected',
						message: 'capture.interface: must not be empty when set'
					})
				});
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(applyCalls).toBe(1);
		expect(settingsCalls).toBe(2);
		expect(log).not.toContain('rollbackSettings');
		expect(summary?.failed).toBe(1);
		expect(state.saveState).toBe('error');
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.code).toBe('apply_rejected');
		expect(config?.error?.retryable).toBe(true);
		expect(config?.error?.message).toContain('应用配置失败');
		expect(config?.target).toMatchObject({ tab: 'config', field: 'capture_interface' });
		expectCleanTexts(state);
	});

	it('translates an ntp_ rejection message and maps its reason', async () => {
		for (const message of [
			'cannot apply NTP configuration on the host: ntp_no_service: no supported NTP service found',
			'ntp_no_service: no supported NTP service found'
		]) {
			const state = stateWithConfig();
			const clock = makeClock();
			let settingsCalls = 0;
			const { api } = createApi({
				applySettings: async () => {
					throw new ApiError(500, 'apply_failed', 'apply failed');
				},
				getSettings: async () => {
					settingsCalls += 1;
					if (settingsCalls === 1) return makeSettings();
					return makeSettings({
						last_apply: makeLastApply({
							version: 2,
							status: 'rejected',
							message
						})
					});
				}
			});

			await executePendingSave(runOptions(state, api, clock));

			const config = state.items.find((item) => item.key === CONFIG_KEY);
			expect(config?.error?.message, message).toContain('应用配置失败');
			expect(config?.error?.message, message).toContain('主机上没有可管理的时间同步服务');
			expect(config?.error?.message, message).not.toContain('ntp_no_service');
			expect(config?.error?.message, message).not.toContain('cannot apply NTP');
			expect(config?.error?.code).toBe('apply_rejected');
			expectCleanTexts(state);
		}
	});

	it('uses a Chinese fallback for a rejected last_apply without a sanitized reason', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let settingsCalls = 0;
		const { api } = createApi({
			applySettings: async () => {
				throw new ApiError(500, 'apply_failed', 'apply failed');
			},
			getSettings: async () => {
				settingsCalls += 1;
				if (settingsCalls === 1) return makeSettings();
				return makeSettings({
					last_apply: makeLastApply({
						version: 2,
						status: 'rejected',
						message: 'configuration files could not be written'
					})
				});
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.error?.message).toBe('应用配置失败。');
		expect(config?.error?.code).toBe('apply_rejected');
		expectCleanTexts(state);
	});

	it('falls back to an increased applied_version while verify has no last_apply', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let settingsCalls = 0;
		const { api } = createApi({
			getSettings: async () => {
				settingsCalls += 1;
				return makeSettings({
					applied_version: settingsCalls === 1 ? 1 : 2,
					last_apply: null,
					needs_restart: []
				});
			},
			applySettings: async () => {
				throw new TypeError('fetch failed');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(settingsCalls).toBe(2);
		expect(summary?.succeeded).toBe(1);
		expect(summary?.applyResult?.message).toBe('配置已应用');
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});

	it('keeps structured applyResult fields while sanitizing its message', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () => ({
				...makeApplyResult({
					needs_restart: ['capture_interface'],
					message: '应用完成'
				}),
				applied_runtime: ['capture.interface'],
				files: [{ path: '/etc/sentinel/config/example.yaml', sha256: 'abc' }],
				drift_files: []
			})
		});

		const summary = await executePendingSave(
			runOptions(state, api, clock, {
				// Avoid triggering a restart path; inspect config stage via timeout skip.
				restartTimeoutMs: 0
			})
		);

		expect(summary?.applyResult?.applied_runtime).toEqual(['capture.interface']);
		expect(summary?.applyResult?.files?.[0]?.path).toContain('example.yaml');
		expect(summary?.applyResult?.needs_restart).toEqual(['capture_interface']);
	});

	it('imports configuration through importSettings and applies regenerate via applySettings', async () => {
		const importState = createInitialState();
		applyStageConfigReplace(
			importState,
			{
				kind: 'import',
				importRequest: { config_toml: '[capture]\ninterface = "eth0"', secrets: {} }
			},
			meta()
		);
		const importClock = makeClock();
		const importApi = createApi({
			importSettings: async () => makeApplyResult({ needs_restart: [] })
		});
		const importSummary = await executePendingSave(
			runOptions(importState, importApi.api, importClock)
		);
		expect(importSummary?.succeeded).toBe(1);
		expect(importSummary?.outcomes[0]?.message).toBe('导入配置已应用');
		expect(importApi.log).toContain('getSettings');
		expect(importApi.log).toContain('importSettings');
		expect(importApi.log).not.toContain('patchSettings');

		const regenState = createInitialState();
		applyStageConfigReplace(regenState, { kind: 'regenerate' }, meta());
		const regenClock = makeClock();
		const regenApi = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: [] })
		});
		const regenSummary = await executePendingSave(
			runOptions(regenState, regenApi.api, regenClock)
		);
		expect(regenSummary?.succeeded).toBe(1);
		expect(regenSummary?.outcomes[0]?.message).toBe('配置已重新生成并应用');
		expect(regenApi.log).toContain('applySettings');
		expect(regenApi.log).not.toContain('patchSettings');
		expect(regenApi.log).not.toContain('importSettings');
	});

	it('maps import conflict errors to Chinese and never retries', async () => {
		const state = createInitialState();
		applyStageConfigReplace(
			state,
			{
				kind: 'import',
				importRequest: { config_toml: '[capture]\ninterface = "eth0"' }
			},
			meta()
		);
		const clock = makeClock();
		let importCalls = 0;
		const { api } = createApi({
			importSettings: async () => {
				importCalls += 1;
				throw new ApiError(409, 'conflict', 'some conflict detail');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(importCalls).toBe(1);
		expect(summary?.failed).toBe(1);
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.code).toBe('conflict');
		expect(config?.error?.retryable).toBe(true);
		expect(config?.error?.message).toBe('操作冲突，请刷新后重试。');
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — 429 and stop rules', () => {
	it('waits and retries once for a short 429, then continues', async () => {
		const state = createInitialState();
		addAction(state, 'syslog.test');
		addAction(state, 'ntp.push');
		const clock = makeClock();
		let syslogCalls = 0;
		const { api, log } = createApi({
			testSyslog: async () => {
				syslogCalls += 1;
				if (syslogCalls === 1) {
					throw new ApiError(429, 'rate_limited', 'slow', { retryAfterSeconds: 5 });
				}
				return { host: '127.0.0.1', port: 514, protocol: 'tcp', sent: true };
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(syslogCalls).toBe(2);
		expect(clock.sleepCalls).toContain(5000);
		expect(log).toContain('applyNtpToHost');
		expect(summary?.succeeded).toBe(2);
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		expectCleanTexts(state);
	});

	it('fails an item after a second 429 without stopping independent items', async () => {
		const state = createInitialState();
		addAction(state, 'syslog.test');
		addAction(state, 'ntp.push');
		const clock = makeClock();
		let syslogCalls = 0;
		const { api, log } = createApi({
			testSyslog: async () => {
				syslogCalls += 1;
				throw new ApiError(429, 'rate_limited', 'slow', { retryAfterSeconds: 5 });
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(syslogCalls).toBe(2);
		expect(clock.sleepCalls.filter((ms) => ms === 5000)).toHaveLength(1);
		expect(log).toContain('applyNtpToHost');
		expect(summary?.succeeded).toBe(1);
		expect(summary?.failed).toBe(1);
		expect(state.saveState).toBe('partial-failure');
		const syslog = state.items.find((item) => item.key === 'syslog:test');
		expect(syslog?.status).toBe('failed');
		expect(syslog?.error?.message).toContain('5 秒');
		expect(syslog?.error?.retryable).toBe(true);
		expectCleanTexts(state);
	});

	it('does not wait for a 429 longer than 30 seconds', async () => {
		const state = createInitialState();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		let syslogCalls = 0;
		const { api } = createApi({
			testSyslog: async () => {
				syslogCalls += 1;
				throw new ApiError(429, 'rate_limited', 'slow', { retryAfterSeconds: 45 });
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		expect(syslogCalls).toBe(1);
		expect(clock.sleepCalls).toHaveLength(0);
		const syslog = state.items.find((item) => item.key === 'syslog:test');
		expect(syslog?.error?.message).toContain('45 秒');
		expect(syslog?.error?.retryable).toBe(true);
		expectCleanTexts(state);
	});

	it('stops the whole save on 401 and leaves unexecuted items staged', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		addAction(state, 'ntp.push');
		const clock = makeClock();
		const { api, log } = createApi({
			patchSettings: async () => {
				throw new ApiError(401, 'unauthorized', 'authentication required');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(log).not.toContain('applySettings');
		expect(log).not.toContain('testSyslog');
		expect(log).not.toContain('applyNtpToHost');
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.message).toBe('登录已过期，请重新登录后继续保存');
		expect(state.items.filter((item) => item.status === 'staged')).toHaveLength(2);
		expect(state.globalNotice).toMatchObject({
			kind: 'auth',
			message: '登录已过期，请重新登录后继续保存'
		});
		expect(state.saveState).toBe('error');
		expect(summary?.failed).toBe(1);
		expectCleanTexts(state);
	});

	it('stops the whole save on 403 csrf_failed', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		const { api, log } = createApi({
			patchSettings: async () => {
				throw new ApiError(403, 'csrf_failed', 'csrf expired');
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		expect(log).not.toContain('applySettings');
		expect(log).not.toContain('testSyslog');
		expect(state.globalNotice).toMatchObject({
			kind: 'csrf',
			message: '页面安全校验已失效，请刷新页面后重试'
		});
		expect(state.items.find((item) => item.key === CONFIG_KEY)?.status).toBe('failed');
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('staged');
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});

	it('stops immediately on network failure while offline', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		let patchCalls = 0;
		const { api, log } = createApi({
			patchSettings: async () => {
				patchCalls += 1;
				throw new TypeError('fetch failed');
			}
		});

		await executePendingSave(
			runOptions(state, api, clock, { isOnline: () => false })
		);

		expect(patchCalls).toBe(1);
		expect(log).not.toContain('testSyslog');
		expect(state.globalNotice).toMatchObject({
			kind: 'network',
			message: '网络不可用，请恢复网络后重试保存'
		});
		expect(state.items.find((item) => item.key === CONFIG_KEY)?.status).toBe('failed');
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('staged');
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});

	it('stops after network retries are exhausted when online', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		let patchCalls = 0;
		const { api, log } = createApi({
			patchSettings: async () => {
				patchCalls += 1;
				throw new TypeError('fetch failed');
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		expect(patchCalls).toBe(3);
		expect(log).not.toContain('testSyslog');
		expect(state.globalNotice?.kind).toBe('network');
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('staged');
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — restart timeout, continue and checks', () => {
	it('keeps a failed restart and blocked actions on timeout, then resumes without a second POST', async () => {
		const state = stateWithConfig();
		addAction(state, 'ntp.push');
		const clock = makeClock(1000);
		const timeoutApi = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe(
				[probeOk({ uptime_seconds: 100 }), probeDown(), probeDown(), probeDown(), probeDown(), probeDown()],
				probeDown()
			)
		});

		const timeoutSummary = await executePendingSave(
			runOptions(state, timeoutApi.api, clock)
		);

		expect(timeoutApi.log.filter((entry) => entry === 'restartSentinel')).toHaveLength(1);
		expect(timeoutSummary?.succeeded).toBe(1);
		expect(timeoutSummary?.failed).toBe(1);
		expect(timeoutSummary?.blocked).toBe(1);
		expect(state.saveState).toBe('partial-failure');
		const restartItem = state.items.find((item) => item.key === RESTART_KEY);
		expect(restartItem?.status).toBe('failed');
		expect(restartItem?.error?.code).toBe('restart-timeout');
		expect(restartItem?.error?.retryable).toBe(true);
		expect(restartItem?.error?.message).toBe(restartTimeoutMessage(5));
		const ntp = state.items.find((item) => item.key === 'ntp:push');
		expect(ntp?.status).toBe('blocked');
		expect(state.restartWatch).toMatchObject({
			status: 'timed_out',
			accepted: true,
			operationId: 'op-restart',
			previousUptimeSeconds: 100,
			startedAt: 1000,
			expectation: RESTART_OUTAGE_NOTE
		});
		expect(state.restartWatch?.elapsedMs).toBe(5000);
		expect(state.restartWatch?.healthText.length).toBeGreaterThan(0);
		expect(state.restartWatch?.operationText.length).toBeGreaterThan(0);
		expectCleanTexts(state);

		const refreshSession = vi.fn(async () => {});
		const resumeApi = createApi({
			probeHealth: sequenceProbe([probeOk({ uptime_seconds: 1 })])
		});
		const resumed = await continuePendingRestartWait(
			runOptions(state, resumeApi.api, clock, { refreshSession })
		);

		expect(resumeApi.log).not.toContain('restartSentinel');
		expect(resumeApi.log).toContain('applyNtpToHost');
		expect(resumed?.succeeded).toBe(3);
		expect(resumed?.failed).toBe(0);
		expect(resumed?.blocked).toBe(0);
		expect(resumed?.applyResult?.message).toBe('配置已应用');
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		expect(state.restartWatch).toBeNull();
		expect(state.restartOutageNote).toBeNull();
		expect(refreshSession).toHaveBeenCalledTimes(1);
		expect(state.dataRevision.auth).toBeGreaterThan(0);
		expectCleanTexts(state);
	});

	it('retryRestartCheck updates diagnostics while down and resumes without a POST when recovered', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock(1000);
		const timeoutApi = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe(
				[probeOk({ uptime_seconds: 100 }), probeDown(), probeDown(), probeDown(), probeDown(), probeDown()],
				probeDown()
			)
		});
		await executePendingSave(runOptions(state, timeoutApi.api, clock));
		expect(state.restartWatch?.status).toBe('timed_out');
		const previousElapsed = state.restartWatch?.elapsedMs ?? 0;
		clock.advance(1000);

		const downApi = createApi({ probeHealth: async () => probeDown() });
		const stillDown = await retryPendingRestartCheck(
			runOptions(state, downApi.api, clock)
		);
		expect(downApi.log).not.toContain('restartSentinel');
		expect(stillDown?.failed).toBe(1);
		const watchAfterDown = state.restartWatch;
		expect(watchAfterDown?.status).toBe('timed_out');
		expect(watchAfterDown?.elapsedMs).toBeGreaterThan(previousElapsed);
		expect(watchAfterDown?.healthText).toContain('无法连接');
		expect(state.items.find((item) => item.key === RESTART_KEY)?.status).toBe('failed');
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('blocked');

		const upApi = createApi({
			probeHealth: async () => probeOk({ uptime_seconds: 1 })
		});
		const recovered = await retryPendingRestartCheck(
			runOptions(state, upApi.api, clock)
		);
		expect(upApi.log).not.toContain('restartSentinel');
		expect(upApi.log).toContain('testSyslog');
		expect(recovered?.succeeded).toBe(3);
		expect(recovered?.failed).toBe(0);
		expect(recovered?.blocked).toBe(0);
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		expect(state.restartWatch).toBeNull();
		expectCleanTexts(state);
	});

	it('treats a degraded health response after restart as recovered with a notice', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const degradedProbe = probeDegraded({ uptime_seconds: 1 });
		const { api } = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				probeDown(),
				probeDown(),
				degradedProbe
			])
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.succeeded).toBe(2);
		expect(summary?.failed).toBe(0);
		expect(summary?.blocked).toBe(0);
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		const restartOutcome = summary?.outcomes.find((item) => item.key === RESTART_KEY);
		expect(restartOutcome?.message).toBe(degradedRestartMessage(degradedProbe.data!));
		expect(state.restartWatch?.status).toBe('recovered');
		expect(state.restartWatch?.healthText).toContain('健康检查未通过');
		expectCleanTexts(state);
	});

	it('fails a restart 409 conflict without retrying and blocks post-config actions', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		let restartCalls = 0;
		const { api } = createApi({
			applySettings: async () => makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: async () => probeOk({ uptime_seconds: 100 }),
			restartSentinel: async () => {
				restartCalls += 1;
				throw new ApiError(409, 'conflict', 'service control is busy');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(restartCalls).toBe(1);
		expect(summary?.succeeded).toBe(1);
		expect(summary?.failed).toBe(1);
		expect(summary?.blocked).toBe(1);
		expect(state.saveState).toBe('partial-failure');
		const restartItem = state.items.find((item) => item.key === RESTART_KEY);
		expect(restartItem?.status).toBe('failed');
		expect(restartItem?.error?.retryable).toBe(true);
		expect(restartItem?.error?.message).toContain('请等待');
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('blocked');
		expect(state.restartWatch?.status).toBe('failed');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — validation and extensions', () => {
	it('rejects locally invalid items without sending a single request', async () => {
		const state = stateWithConfig({
			validation: [
				{
					message: '采集网卡不能为空',
					field: 'capture_interface',
					target: { tab: 'config', field: 'capture_interface' }
				}
			]
		});
		addAction(state, 'syslog.test');
		const clock = makeClock();
		const { api, log } = createApi();

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(log).toHaveLength(0);
		expect(summary?.failed).toBe(1);
		expect(summary?.succeeded).toBe(0);
		expect(state.saveState).toBe('error');
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.error?.code).toBe('local_validation');
		expect(config?.error?.message).toContain('采集网卡不能为空');
		expect(config?.error?.field).toBe('capture_interface');
		expect(config?.target).toMatchObject({ tab: 'config', field: 'capture_interface' });
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('staged');
		expect(state.globalNotice?.kind).toBe('validation');
		expectCleanTexts(state);
	});

	it('rejects simultaneous patch and replace config items without requests', async () => {
		const state = stateWithConfig();
		const replace: PendingItem = {
			id: 'replace-1',
			domain: 'settings',
			op: CONFIG_REPLACE_OP,
			key: CONFIG_KEY,
			summary: '导入配置并应用（整份替换）',
			payload: { kind: 'import', importRequest: { config_toml: '[capture]' } },
			danger: true,
			status: 'staged',
			error: null,
			attempts: 0,
			createdAt: 1,
			updatedAt: 1,
			validation: []
		};
		state.items.push(replace);
		const clock = makeClock();
		const { api, log } = createApi();

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(log).toHaveLength(0);
		expect(summary?.failed).toBe(2);
		expect(state.items.every((item) => item.status === 'failed')).toBe(true);
		expect(state.items.every((item) => item.error?.code === 'local_validation')).toBe(true);
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});

	it('rejects unknown ops and missing payloads locally', async () => {
		const state = createInitialState();
		state.items.push({
			id: 'unknown-1',
			domain: 'custom',
			op: 'custom.mystery',
			key: 'custom:mystery',
			summary: '未知操作',
			payload: {},
			danger: false,
			status: 'staged',
			error: null,
			attempts: 0,
			createdAt: 1,
			updatedAt: 1,
			validation: []
		});
		applyStageConfigReplace(state, { kind: 'import' }, meta());
		const clock = makeClock();
		const { api, log } = createApi();

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(log).toHaveLength(0);
		expect(summary?.failed).toBe(2);
		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.error?.message).toContain('导入配置缺少有效的配置内容');
		expect(state.items.find((item) => item.key === 'custom:mystery')?.error?.message).toContain(
			'不支持的待保存操作'
		);
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});

	it('calls placeholder stages in order and supports custom action handlers', async () => {
		const state = createInitialState();
		state.items.push({
			id: 'ack-1',
			domain: 'alerts',
			op: 'alerts.ack',
			key: 'alerts:ack',
			summary: '确认告警',
			payload: {},
			danger: false,
			status: 'staged',
			error: null,
			attempts: 0,
			createdAt: 1,
			updatedAt: 1,
			validation: []
		});
		const clock = makeClock();
		const order: string[] = [];
		const { api } = createApi();

		const summary = await executePendingSave(
			runOptions(state, api, clock, {
				businessStage: async (context) => {
					order.push(`business:${context.state.stage}`);
				},
				actionHandlers: {
					'alerts.ack': async (context) => {
						order.push(`handler:${context.state.stage}`);
						return { message: '告警已确认', bumpRevisions: ['alerts'] };
					}
				},
				ruleTasksStage: async () => {
					order.push('rule-tasks');
				},
				credentialsStage: async () => {
					order.push('credentials');
				}
			})
		);

		expect(order).toEqual([
			'business:business',
			'handler:post-config',
			'rule-tasks',
			'credentials'
		]);
		expect(summary?.succeeded).toBe(1);
		expect(summary?.outcomes[0].message).toBe('告警已确认');
		expect(state.dataRevision.alerts).toBe(1);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('success');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — reload operation outcomes', () => {
	function reloadState(): PendingState {
		const state = createInitialState();
		applyEnqueueAction(state, 'rules.reload', undefined, undefined, meta());
		return state;
	}

	it('cleans a failed 202 operation message', async () => {
		const state = reloadState();
		const clock = makeClock();
		const { api } = createApi({
			getServiceOperation: async () =>
				makeOperation('failed', {
					id: 'op-reload',
					action: 'reload_suricata',
					message: "command socket: cannot connect to Suricata's command socket"
				})
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.failed).toBe(1);
		const item = state.items[0];
		expect(item.status).toBe('failed');
		expect(item.error?.code).toBe('operation_failed');
		expect(item.error?.retryable).toBe(true);
		expect(item.error?.message).toContain('规则重载失败');
		expect(item.error?.message).toContain('检测引擎');
		expect(state.operation).toBeNull();
		expect(state.saveState).toBe('error');
		expectCleanTexts(state);
	});

	it('maps a missing 202 operation to a retryable lost-task error', async () => {
		const state = reloadState();
		const clock = makeClock();
		const { api } = createApi({
			getServiceOperation: async () => {
				throw new ApiError(404, 'not_found', 'operation not found');
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		const item = state.items[0];
		expect(item.status).toBe('failed');
		expect(item.error?.message).toBe('后台任务记录已丢失，请重试');
		expect(item.error?.retryable).toBe(true);
		expect(item.error?.code).toBe('operation_lost');
		expect(state.operation).toBeNull();
		expectCleanTexts(state);
	});

	it('fails with a timeout when a running 202 operation never settles', async () => {
		const state = reloadState();
		const clock = makeClock();
		const { api } = createApi({
			getServiceOperation: async () =>
				makeOperation('running', { id: 'op-reload', action: 'reload_suricata' })
		});

		await executePendingSave(
			runOptions(state, api, clock, { operationTimeoutMs: 3000 })
		);

		const item = state.items[0];
		expect(item.status).toBe('failed');
		expect(item.error?.code).toBe('operation-timeout');
		expect(item.error?.message).toContain('超时');
		expect(item.error?.retryable).toBe(true);
		expect(state.operation).toBeNull();
		expectCleanTexts(state);
	});

	it('maps a reload POST 409 conflict to Chinese without retrying', async () => {
		const state = reloadState();
		const clock = makeClock();
		let reloadCalls = 0;
		const { api, log } = createApi({
			reloadSuricataRules: async () => {
				reloadCalls += 1;
				throw new ApiError(409, 'conflict', 'service control is busy');
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		expect(reloadCalls).toBe(1);
		expect(log).not.toContain('getServiceOperation:op-reload');
		const item = state.items[0];
		expect(item.status).toBe('failed');
		expect(item.error?.code).toBe('conflict');
		expect(item.error?.retryable).toBe(true);
		expect(item.error?.message).toContain('请等待');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — restart unknown result grace (F6)', () => {
	it('accepts the first POST when health goes down during the grace window', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let postCalls = 0;
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			restartSentinel: async () => {
				postCalls += 1;
				throw new TypeError('fetch failed');
			},
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				probeDown(),
				probeDown(),
				probeDown(),
				probeOk({ uptime_seconds: 1 })
			])
		});

		const summary = await executePendingSave(
			runOptions(state, api, clock, {
				restartUnknownGraceMs: 1000,
				restartUnknownGracePollMs: 500
			})
		);

		expect(postCalls).toBe(1);
		expect(summary?.succeeded).toBe(2);
		expect(state.saveState).toBe('success');
		expect(state.restartWatch?.status).toBe('recovered');
		expect(state.restartWatch?.operationText).toContain('结果已确认');
		expect(state.items).toHaveLength(0);
		expectCleanTexts(state);
	});

	it('resends after the grace window when health shows the old process', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let postCalls = 0;
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			restartSentinel: async () => {
				postCalls += 1;
				if (postCalls === 1) throw new TypeError('fetch failed');
				return makeOperation('running', { id: 'op-restart' });
			},
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				probeOk({ uptime_seconds: 100 }),
				probeOk({ uptime_seconds: 100 }),
				probeOk({ uptime_seconds: 100 }),
				probeDown(),
				probeDown(),
				probeOk({ uptime_seconds: 1 })
			])
		});

		const summary = await executePendingSave(
			runOptions(state, api, clock, {
				restartUnknownGraceMs: 500,
				restartUnknownGracePollMs: 250
			})
		);

		expect(postCalls).toBe(2);
		expect(summary?.succeeded).toBe(2);
		expect(state.saveState).toBe('success');
		expect(state.restartWatch?.status).toBe('recovered');
		expectCleanTexts(state);
	});

	it('fails a 409 retry when health still shows the old process', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		let postCalls = 0;
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			restartSentinel: async () => {
				postCalls += 1;
				if (postCalls === 1) throw new TypeError('fetch failed');
				throw new ApiError(409, 'conflict', 'service control is busy');
			},
			probeHealth: async () => probeOk({ uptime_seconds: 100 })
		});

		const summary = await executePendingSave(
			runOptions(state, api, clock, {
				restartUnknownGraceMs: 500,
				restartUnknownGracePollMs: 250
			})
		);

		expect(postCalls).toBe(2);
		expect(summary?.failed).toBe(1);
		expect(summary?.blocked).toBe(1);
		const restartItem = state.items.find((item) => item.key === RESTART_KEY);
		expect(restartItem?.status).toBe('failed');
		expect(restartItem?.error?.code).toBe('conflict');
		expect(restartItem?.error?.retryable).toBe(true);
		expect(restartItem?.error?.message).toContain('请等待');
		const syslog = state.items.find((item) => item.key === 'syslog:test');
		expect(syslog?.status).toBe('blocked');
		expect(syslog?.error?.message).toContain('因服务恢复未确认');
		expectCleanTexts(state);
	});

	it('treats a 409 retry as accepted when health shows the restart took effect', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		let postCalls = 0;
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			restartSentinel: async () => {
				postCalls += 1;
				if (postCalls === 1) throw new TypeError('fetch failed');
				throw new ApiError(409, 'conflict', 'service control is busy');
			},
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				probeOk({ uptime_seconds: 100 }),
				probeOk({ uptime_seconds: 100 }),
				probeOk({ uptime_seconds: 100 }),
				probeDown(),
				probeDown(),
				probeDown(),
				probeOk({ uptime_seconds: 1 })
			])
		});

		const summary = await executePendingSave(
			runOptions(state, api, clock, {
				restartUnknownGraceMs: 500,
				restartUnknownGracePollMs: 250
			})
		);

		expect(postCalls).toBe(2);
		expect(summary?.succeeded).toBe(2);
		expect(summary?.failed).toBe(0);
		expect(state.saveState).toBe('success');
		expect(state.restartWatch?.status).toBe('recovered');
		expect(state.restartWatch?.operationId).toBeNull();
		expectCleanTexts(state);
	});
});

describe('executePendingSave — restart wait paused on auth (F7)', () => {
	it('pauses on 401, keeps post-config staged, and resumes without another restart POST', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		const authError = new ApiError(401, 'unauthorized', 'authentication required');
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([probeOk({ uptime_seconds: 100 })]),
			getServiceOperation: async () => {
				throw authError;
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.failed).toBe(1);
		expect(state.saveState).toBe('error');
		expect(state.globalNotice).toMatchObject({
			kind: 'auth',
			message: '登录已过期，请重新登录后继续保存'
		});
		const restartItem = state.items.find((item) => item.key === RESTART_KEY);
		expect(restartItem?.status).toBe('failed');
		expect(restartItem?.error?.code).toBe('auth');
		expect(restartItem?.error?.message).toBe('登录已过期，请重新登录后继续保存');
		const syslog = state.items.find((item) => item.key === 'syslog:test');
		expect(syslog?.status).toBe('staged');
		expect(state.restartWatch).toMatchObject({
			status: 'paused',
			accepted: true,
			operationId: 'op-restart',
			previousUptimeSeconds: 100,
			expectation: RESTART_OUTAGE_NOTE
		});
		expect(state.operation).toBeNull();
		expect(state.restartOutageNote).toBeNull();
		expectCleanTexts(state);

		const refreshSession = vi.fn(async () => {});
		const resumeApi = createApi({
			probeHealth: sequenceProbe([
				probeDown(),
				probeDown(),
				probeOk({ uptime_seconds: 1 })
			])
		});
		const resumed = await continuePendingRestartWait(
			runOptions(state, resumeApi.api, clock, { refreshSession })
		);

		expect(resumeApi.log).not.toContain('restartSentinel');
		expect(resumeApi.log).toContain('testSyslog');
		expect(resumed?.succeeded).toBe(3);
		expect(resumed?.failed).toBe(0);
		expect(state.saveState).toBe('success');
		expect(state.items).toHaveLength(0);
		expect(state.restartWatch).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(refreshSession).toHaveBeenCalledTimes(1);
		expectCleanTexts(state);
	});

	it('pauses on 403 csrf_failed while waiting', async () => {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([probeOk({ uptime_seconds: 100 })]),
			getServiceOperation: async () => {
				throw new ApiError(403, 'csrf_failed', 'csrf expired');
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		expect(state.saveState).toBe('error');
		expect(state.globalNotice).toMatchObject({
			kind: 'csrf',
			message: '页面安全校验已失效，请刷新页面后重试'
		});
		const restartItem = state.items.find((item) => item.key === RESTART_KEY);
		expect(restartItem?.status).toBe('failed');
		expect(restartItem?.error?.message).toBe('页面安全校验已失效，请刷新页面后重试');
		expect(state.restartWatch?.status).toBe('paused');
		expect(state.items.find((item) => item.key === 'syslog:test')?.status).toBe('staged');
		expectCleanTexts(state);
	});

	it('pauses when the health probe itself returns 401', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				{ ok: false, status: 401, error: 'HTTP 401' }
			])
		});

		await executePendingSave(runOptions(state, api, clock));

		expect(state.saveState).toBe('error');
		expect(state.globalNotice?.kind).toBe('auth');
		expect(state.restartWatch?.status).toBe('paused');
		expect(state.items.find((item) => item.key === RESTART_KEY)?.status).toBe('failed');
		expectCleanTexts(state);
	});
});

describe('executePendingSave — validation field target tabs (F8)', () => {
	it('points ntp_* validation fields at the ntp tab', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () => {
				throw new ApiError(400, 'validation_failed', 'ntp.servers: duplicate server', {
					field: 'ntp.servers'
				});
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.target).toMatchObject({ tab: 'ntp', field: 'ntp_servers' });
		expect(config?.error?.field).toBe('ntp.servers');
		expectCleanTexts(state);
	});

	it('points regular settings fields at the config tab', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () => {
				throw new ApiError(400, 'validation_failed', 'syslog.host: must not be empty when set', {
					field: 'syslog.host'
				});
			}
		});

		await executePendingSave(runOptions(state, api, clock));

		const config = state.items.find((item) => item.key === CONFIG_KEY);
		expect(config?.status).toBe('failed');
		expect(config?.target).toMatchObject({ tab: 'config', field: 'syslog_host' });
		expectCleanTexts(state);
	});
});

describe('executePendingSave — restart wait 403 classification (F7 minor)', () => {
	it('does not pause on a non-csrf operation 403 and keeps waiting', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				probeDown(),
				probeDown(),
				probeOk({ uptime_seconds: 1 })
			]),
			getServiceOperation: async () => {
				throw new ApiError(403, 'forbidden', 'access denied');
			}
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.succeeded).toBe(2);
		expect(state.saveState).toBe('success');
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch?.status).toBe('recovered');
		expect(state.restartWatch?.operationText).toContain('无权');
		expectCleanTexts(state);
	});

	it('does not pause on a non-csrf health 403 and keeps polling', async () => {
		const state = stateWithConfig();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([
				probeOk({ uptime_seconds: 100 }),
				{ ok: false, status: 403, error: 'HTTP 403' },
				probeDown(),
				probeOk({ uptime_seconds: 1 })
			])
		});

		const summary = await executePendingSave(runOptions(state, api, clock));

		expect(summary?.succeeded).toBe(2);
		expect(state.saveState).toBe('success');
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch?.status).toBe('recovered');
		expectCleanTexts(state);
	});

	it('updates retry-check diagnostics without a csrf notice on a non-csrf health 403', async () => {
		const state = createInitialState();
		applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		state.items[0].status = 'failed';
		state.restartWatch = {
			status: 'timed_out',
			accepted: true,
			operationId: null,
			previousUptimeSeconds: 100,
			startedAt: 0,
			elapsedMs: 5000,
			healthText: '等待超时',
			operationText: '等待中',
			expectation: RESTART_OUTAGE_NOTE
		};
		const clock = makeClock(5000);
		const { api } = createApi({
			probeHealth: async () => ({ ok: false, status: 403, error: 'HTTP 403' })
		});

		const summary = await retryPendingRestartCheck(runOptions(state, api, clock));

		expect(summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch?.status).toBe('timed_out');
		expect(state.restartWatch?.healthText).toContain('拒绝');
		expectCleanTexts(state);
	});
});

describe('restart wait reset epoch guards (F3/F4)', () => {
	function pausedState(): PendingState {
		const state = stateWithConfig();
		addAction(state, 'syslog.test');
		return state;
	}

	it('detects stale epochs with the exported helper', () => {
		const state = createInitialState();
		const epoch = state.resetEpoch;
		expect(isResetEpochStale(state, epoch)).toBe(false);
		applyResetForLogout(state);
		expect(isResetEpochStale(state, epoch)).toBe(true);
	});

	it('continueRestartWait writes nothing when the epoch changes during polling', async () => {
		const state = pausedState();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([probeOk({ uptime_seconds: 100 })]),
			getServiceOperation: async () => {
				throw new ApiError(401, 'unauthorized', 'expired');
			}
		});
		await executePendingSave(runOptions(state, api, clock));
		expect(state.restartWatch?.status).toBe('paused');
		const epochBefore = state.resetEpoch;

		const resetApi = createApi({
			probeHealth: async () => {
				applyResetForLogout(state);
				return probeOk({ uptime_seconds: 1 });
			}
		});
		const result = await continuePendingRestartWait(
			runOptions(state, resetApi.api, clock)
		);

		expect(result).toBeNull();
		expect(state.resetEpoch).toBe(epochBefore + 1);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
		expect(state.summary).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.restartCheckInFlight).toBe(false);
	});

	it('retryRestartCheck writes nothing when the epoch changes during the probe', async () => {
		const state = pausedState();
		const clock = makeClock();
		const { api } = createApi({
			applySettings: async () =>
				makeApplyResult({ needs_restart: ['capture_interface'] }),
			probeHealth: sequenceProbe([probeOk({ uptime_seconds: 100 })]),
			getServiceOperation: async () => {
				throw new ApiError(401, 'unauthorized', 'expired');
			}
		});
		await executePendingSave(runOptions(state, api, clock));
		const epochBefore = state.resetEpoch;

		const resetApi = createApi({
			probeHealth: async () => {
				applyResetForLogout(state);
				return probeOk({ uptime_seconds: 1 });
			}
		});
		const result = await retryPendingRestartCheck(runOptions(state, resetApi.api, clock));

		expect(result).toBeNull();
		expect(state.resetEpoch).toBe(epochBefore + 1);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
		expect(state.restartWatch).toBeNull();
		expect(state.summary).toBeNull();
	});
});

describe('standalone health probe timeout', () => {
	it('treats a hanging health probe as unreachable after probeTimeoutMs', async () => {
		const state = createInitialState();
		applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		state.items[0].status = 'failed';
		state.restartWatch = {
			status: 'timed_out',
			accepted: true,
			operationId: null,
			previousUptimeSeconds: 100,
			startedAt: 0,
			elapsedMs: 5000,
			healthText: '等待超时',
			operationText: '等待中',
			expectation: RESTART_OUTAGE_NOTE
		};
		const clock = makeClock(5000);
		let sawSignal = false;
		const { api } = createApi({
			probeHealth: async (options) => {
				const signal = (options as { signal?: AbortSignal } | undefined)?.signal;
				sawSignal = sawSignal || signal !== undefined;
				return new Promise<HealthProbe>((resolve) => {
					if (!signal) return;
					if (signal.aborted) {
						resolve(probeDown());
						return;
					}
					signal.addEventListener('abort', () => resolve(probeDown()), { once: true });
				});
			}
		});

		await retryPendingRestartCheck(
			runOptions(state, api, clock, { probeTimeoutMs: 25 })
		);

		expect(sawSignal).toBe(true);
		expect(state.restartWatch?.status).toBe('timed_out');
		expect(state.restartWatch?.healthText).toContain('无法连接');
	});
});
