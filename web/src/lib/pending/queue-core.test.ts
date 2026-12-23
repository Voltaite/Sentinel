import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
	ACTION_CATALOG,
	CONFIG_KEY,
	applyBumpRevision,
	applyClearAll,
	applyClearLocate,
	applyEnqueueAction,
	applyRemoveFailedItems,
	applyRemoveItem,
	applyRemoveItems,
	applyRequestLocate,
	applyResetFailedForRetry,
	applyResetForLogout,
	applySetGlobalNotice,
	applySetOwner,
	applySetPanelOpen,
	applySetProgress,
	applySetRestartWatch,
	applySetSaveState,
	applySetSummary,
	applyStageConfigFields,
	applyStageConfigReplace,
	applyUpdateItem,
	createInitialState,
	selectBlockedCount,
	selectDangerCount,
	selectFailedCount,
	selectHasStagedConfigFields,
	selectHasStagedConfigReplace,
	selectPendingCount,
	shouldWarnBeforeUnload
} from './queue-core';
import type { PendingState } from './types';

let seq = 0;
function meta(now = 1000 + ++seq): { now: number; id: string } {
	seq += 1;
	return { now, id: `item-${seq}` };
}

function stagedConfig(overrides: Partial<PendingState['items'][number]> = {}): PendingState {
	const state = createInitialState();
	const m = meta();
	applyStageConfigFields(
		state,
		'config',
		{
			patch: { capture_interface: 'eth0' },
			dirtyFields: ['capture_interface'],
			base: { capture_interface: 'lo' }
		},
		m
	);
	Object.assign(state.items[0], overrides);
	return state;
}

describe('stageConfigFields', () => {
	it('merges the same group with last-edit-wins and drops fields no longer dirty', () => {
		const state = createInitialState();
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0', capture_threads: 4 },
				dirtyFields: ['capture_interface', 'capture_threads'],
				base: { capture_interface: 'lo', capture_threads: 2 }
			},
			meta()
		);
		expect(state.items).toHaveLength(1);
		expect(state.saveState).toBe('staged');
		const item = state.items[0];
		expect(item.key).toBe(CONFIG_KEY);
		expect(item.op).toBe('settings.patch');
		expect(item.domain).toBe('settings');
		expect(item.payload.patch).toEqual({
			capture_interface: 'eth0',
			capture_threads: 4
		});
		expect(item.fields).toEqual(['capture_interface', 'capture_threads']);
		expect(item.base).toEqual({ capture_interface: 'lo', capture_threads: 2 });
		expect(item.status).toBe('staged');
		expect(item.error).toBeNull();

		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth1' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		expect(state.items).toHaveLength(1);
		expect(state.items[0].id).toBe(item.id);
		expect(state.items[0].payload.patch).toEqual({ capture_interface: 'eth1' });
		expect(state.items[0].fields).toEqual(['capture_interface']);
		expect(state.items[0].base).toEqual({ capture_interface: 'lo' });

		// Caller reverts the field to its base and stops reporting it as dirty.
		applyStageConfigFields(
			state,
			'config',
			{ patch: {}, dirtyFields: [], base: {} },
			meta()
		);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
	});

	it('replaces a whole group contribution each call', () => {
		const state = createInitialState();
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0', capture_threads: 4 },
				dirtyFields: ['capture_interface', 'capture_threads'],
				base: { capture_interface: 'lo', capture_threads: 2 }
			},
			meta()
		);
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_threads: 8 },
				dirtyFields: ['capture_threads'],
				base: { capture_threads: 2 }
			},
			meta()
		);
		expect(state.items[0].payload.patch).toEqual({ capture_threads: 8 });
		expect(state.items[0].fields).toEqual(['capture_threads']);
		expect(state.items[0].base).toEqual({ capture_threads: 2 });
	});

	it('merges config and ntp groups into one settings:config item', () => {
		const state = createInitialState();
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' },
				validation: [{ message: '采集网卡不能为空', field: 'capture_interface' }]
			},
			meta()
		);
		applyStageConfigFields(
			state,
			'ntp',
			{
				patch: { ntp_enabled: true, ntp_servers: ['192.0.2.1'] },
				dirtyFields: ['ntp_enabled', 'ntp_servers'],
				base: { ntp_enabled: false, ntp_servers: [] },
				validation: [{ message: '必须至少一个时间源', field: 'ntp_servers' }]
			},
			meta()
		);
		expect(state.items).toHaveLength(1);
		const item = state.items[0];
		expect(item.payload.patch).toEqual({
			capture_interface: 'eth0',
			ntp_enabled: true,
			ntp_servers: ['192.0.2.1']
		});
		expect(item.fields).toEqual(['capture_interface', 'ntp_enabled', 'ntp_servers']);
		expect(item.base).toEqual({
			capture_interface: 'lo',
			ntp_enabled: false,
			ntp_servers: []
		});
		expect(item.validation).toHaveLength(2);
		expect(item.summary).toContain('3 项');

		// Clearing the ntp group keeps the config group.
		applyStageConfigFields(
			state,
			'ntp',
			{ patch: {}, dirtyFields: [], base: {}, validation: [] },
			meta()
		);
		expect(state.items).toHaveLength(1);
		expect(state.items[0].payload.patch).toEqual({ capture_interface: 'eth0' });
		expect(state.items[0].fields).toEqual(['capture_interface']);
		expect(state.items[0].base).toEqual({ capture_interface: 'lo' });
		expect(state.items[0].validation).toHaveLength(1);

		// Clearing the config group too removes the item.
		applyStageConfigFields(
			state,
			'config',
			{ patch: {}, dirtyFields: [], base: {}, validation: [] },
			meta()
		);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
	});

	it('keeps and clears local validation issues on later updates', () => {
		const state = createInitialState();
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_threads: 0 },
				dirtyFields: ['capture_threads'],
				base: { capture_threads: 2 },
				validation: [{ message: '线程数必须大于 0', field: 'capture_threads' }]
			},
			meta()
		);
		expect(state.items[0].validation).toEqual([
			{ message: '线程数必须大于 0', field: 'capture_threads' }
		]);
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_threads: 4 },
				dirtyFields: ['capture_threads'],
				base: { capture_threads: 2 }
			},
			meta()
		);
		expect(state.items[0].validation).toEqual([]);
	});

	it('passes secret tri-state values through untouched', () => {
		// keep: field absent from patch; clear: empty string; set: new value.
		const state = createInitialState();
		applyStageConfigFields(
			state,
			'config',
			{
				patch: {
					storage_clickhouse_password: '',
					rule_source_auth_keys: { abuse: 'new-key' }
				},
				dirtyFields: ['storage_clickhouse_password', 'rule_source_auth_keys'],
				base: { storage_clickhouse_password: '', rule_source_auth_keys: {} }
			},
			meta()
		);
		const patch = state.items[0].payload.patch as Record<string, unknown>;
		expect(patch.storage_clickhouse_password).toBe('');
		expect(patch.rule_source_auth_keys).toEqual({ abuse: 'new-key' });
		// keep case: key not present at all
		applyStageConfigFields(
			state,
			'ntp',
			{
				patch: { ntp_enabled: true },
				dirtyFields: ['ntp_enabled'],
				base: { ntp_enabled: false }
			},
			meta()
		);
		const merged = state.items[0].payload.patch as Record<string, unknown>;
		expect('storage_clickhouse_password' in merged).toBe(true);
		expect(merged.storage_clickhouse_password).toBe('');
		expect(merged.rule_source_auth_keys).toEqual({ abuse: 'new-key' });
		expect('syslog_tls_password' in merged).toBe(false);
	});
});

describe('stageConfigReplace', () => {
	it('replaces a staged field patch and blocks field staging until removed', () => {
		const state = stagedConfig();
		const m = meta();
		applyStageConfigReplace(
			state,
			{
				kind: 'import',
				importRequest: {
					config_toml: 'sensor_id = "x"',
					secrets: { 'storage.clickhouse.password': 'top-secret', 'rules.sources.x.auth_key': 'k' }
				}
			},
			m
		);
		expect(state.items).toHaveLength(1);
		const item = state.items[0];
		expect(item.key).toBe(CONFIG_KEY);
		expect(item.op).toBe('settings.replace');
		expect(item.domain).toBe('settings');
		expect(item.danger).toBe(true);
		expect(item.summary).toBe('导入配置并应用（整份替换）');
		expect(item.payload.kind).toBe('import');
		expect(item.payload.importRequest).toEqual({
			config_toml: 'sensor_id = "x"',
			secrets: { 'storage.clickhouse.password': 'top-secret', 'rules.sources.x.auth_key': 'k' }
		});
		expect(item.detail).toContain('2 项密钥');
		expect(item.detail).not.toContain('top-secret');
		expect(item.detail).not.toContain('storage.clickhouse.password');

		expect(() =>
			applyStageConfigFields(
				state,
				'config',
				{
					patch: { capture_interface: 'eth0' },
					dirtyFields: ['capture_interface'],
					base: { capture_interface: 'lo' }
				},
				meta()
			)
		).toThrow();

		// removeConfigReplace equivalent: drop the replace item.
		applyRemoveItem(state, item.id);
		expect(selectHasStagedConfigReplace(state)).toBe(false);
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		expect(state.items).toHaveLength(1);
		expect(state.items[0].op).toBe('settings.patch');
	});

	it('replaces an old replace item and handles rollback and regenerate', () => {
		const state = createInitialState();
		applyStageConfigReplace(state, { kind: 'import' }, meta());
		expect(state.items[0].detail).toBe('整份替换当前配置');
		applyStageConfigReplace(state, { kind: 'rollback', version: 3 }, meta());
		expect(state.items).toHaveLength(1);
		expect(state.items[0].summary).toBe('回滚配置到版本 3');
		expect(state.items[0].payload).toEqual({ kind: 'rollback', version: 3 });
		expect(state.items[0].detail).toContain('版本 3');

		applyStageConfigReplace(state, { kind: 'regenerate' }, meta());
		expect(state.items).toHaveLength(1);
		expect(state.items[0].summary).toBe('重新生成配置文件并修复漂移');
		expect(state.items[0].payload).toEqual({ kind: 'regenerate' });
	});

	it('honours a custom detail and target', () => {
		const state = createInitialState();
		applyStageConfigReplace(
			state,
			{
				kind: 'import',
				detail: '来自备份文件',
				target: { tab: 'settings', anchor: 'import' }
			},
			meta()
		);
		expect(state.items[0].detail).toBe('来自备份文件');
		expect(state.items[0].target).toEqual({ tab: 'settings', anchor: 'import' });
	});
});

describe('action catalog and enqueueAction', () => {
	it('defines the catalog keys, danger flags, dependencies and Chinese copy', () => {
		expect(ACTION_CATALOG['service.restart'].key).toBe('service:restart');
		expect(ACTION_CATALOG['service.restart'].danger).toBe(true);
		expect(ACTION_CATALOG['service.restart'].dependsOn).toContain(CONFIG_KEY);
		expect(ACTION_CATALOG['rules.reload'].key).toBe('rules:reload');
		expect(ACTION_CATALOG['rules.reload'].danger).toBe(true);
		expect(ACTION_CATALOG['rules.reload'].dependsOn).toEqual(
			expect.arrayContaining([CONFIG_KEY, 'service:restart'])
		);
		expect(ACTION_CATALOG['ntp.push'].key).toBe('ntp:push');
		expect(ACTION_CATALOG['ntp.push'].danger).toBe(true);
		expect(ACTION_CATALOG['ntp.push'].dependsOn).toEqual(
			expect.arrayContaining([CONFIG_KEY, 'service:restart'])
		);
		expect(ACTION_CATALOG['ntp.resync'].key).toBe('ntp:resync');
		expect(ACTION_CATALOG['ntp.resync'].danger).toBe(true);
		expect(ACTION_CATALOG['ntp.resync'].dependsOn).toEqual(
			expect.arrayContaining([CONFIG_KEY, 'service:restart'])
		);
		expect(ACTION_CATALOG['syslog.test'].key).toBe('syslog:test');
		expect(ACTION_CATALOG['syslog.test'].danger).toBe(false);
		expect(ACTION_CATALOG['syslog.test'].dependsOn).toEqual(['service:restart']);
		expect(ACTION_CATALOG['service.restart'].summary).toBe('重启服务');
		expect(ACTION_CATALOG['rules.reload'].summary).toBe('重载检测规则');
		expect(ACTION_CATALOG['ntp.push'].summary).toBe('下发生效时间同步配置到主机');
		expect(ACTION_CATALOG['ntp.resync'].summary).toBe('重新同步主机时间');
		expect(ACTION_CATALOG['syslog.test'].summary).toBe('发送系统日志测试消息');

		const forbidden = /(Suricata|ClickHouse|\/api\/|[a-z]+_[a-z]+|https?:)/i;
		for (const entry of Object.values(ACTION_CATALOG)) {
			expect(entry.summary).not.toMatch(forbidden);
			if (entry.dangerLabel) expect(entry.dangerLabel).not.toMatch(forbidden);
		}
	});

	it('enqueues actions with defaults and deduplicates by key', () => {
		const state = createInitialState();
		const id = applyEnqueueAction(
			state,
			'service.restart',
			{ force: true },
			undefined,
			meta()
		);
		expect(state.items).toHaveLength(1);
		expect(state.saveState).toBe('staged');
		const item = state.items[0];
		expect(item.id).toBe(id);
		expect(item.key).toBe('service:restart');
		expect(item.op).toBe('service.restart');
		expect(item.domain).toBe('service');
		expect(item.danger).toBe(true);
		expect(item.dangerLabel).toBeTruthy();
		expect(item.dependsOn).toEqual([CONFIG_KEY]);
		expect(item.summary).toBe('重启服务');
		expect(item.payload).toEqual({ force: true });
		expect(item.status).toBe('staged');
		expect(item.attempts).toBe(0);

		// Mark it failed, then click again: same id, staged again, attempts kept.
		applyUpdateItem(state, id, {
			status: 'failed',
			attempts: 2,
			error: { message: '失败', code: 'x' }
		});
		const id2 = applyEnqueueAction(
			state,
			'service.restart',
			{ force: false },
			{ summary: '重启服务（自定义）', detail: '说明' },
			meta()
		);
		expect(id2).toBe(id);
		expect(state.items).toHaveLength(1);
		expect(state.items[0].status).toBe('staged');
		expect(state.items[0].error).toBeNull();
		expect(state.items[0].attempts).toBe(2);
		expect(state.items[0].payload).toEqual({ force: false });
		expect(state.items[0].summary).toBe('重启服务（自定义）');
		expect(state.items[0].detail).toBe('说明');

		// A running item is kept running and keeps its error.
		applyUpdateItem(state, id, {
			status: 'running',
			error: { message: '运行中错误' }
		});
		applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		expect(state.items[0].status).toBe('running');
		expect(state.items[0].error?.message).toBe('运行中错误');
		// with no custom summary, catalog summary is restored
		expect(state.items[0].summary).toBe('重启服务');
	});

	it('removes and resets items', () => {
		const state = createInitialState();
		const a = applyEnqueueAction(state, 'syslog.test', undefined, undefined, meta());
		const b = applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		const c = applyEnqueueAction(state, 'rules.reload', undefined, undefined, meta());
		expect(selectPendingCount(state)).toBe(3);
		expect(selectDangerCount(state)).toBe(2);

		applyRemoveItem(state, a);
		expect(state.items.map((item) => item.id)).toEqual([b, c]);
		applyRemoveItems(state, [b, c]);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');

		const d = applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		const e = applyEnqueueAction(state, 'ntp.resync', undefined, undefined, meta());
		const f = applyEnqueueAction(state, 'syslog.test', undefined, undefined, meta());
		applyUpdateItem(state, d, { status: 'failed', error: { message: 'x' } });
		applyUpdateItem(state, e, { status: 'blocked', error: { message: 'y' } });
		expect(selectFailedCount(state)).toBe(1);
		expect(selectBlockedCount(state)).toBe(1);

		applyResetFailedForRetry(state);
		expect(state.items.every((item) => item.status === 'staged' && item.error === null)).toBe(true);
		expect(selectFailedCount(state)).toBe(0);
		expect(selectBlockedCount(state)).toBe(0);

		applyUpdateItem(state, d, { status: 'failed', error: { message: 'x' } });
		applyUpdateItem(state, e, { status: 'blocked', error: { message: 'y' } });
		applySetGlobalNotice(state, { kind: 'network', message: '离线' });
		applySetSummary(state, { succeeded: 1, failed: 1, blocked: 1, at: 1, outcomes: [] });
		applyRemoveFailedItems(state);
		expect(state.items.map((item) => item.id)).toEqual([f]);
		expect(state.saveState).toBe('staged');
		expect(state.globalNotice).not.toBeNull();

		applyUpdateItem(state, f, { status: 'failed' });
		applyRemoveFailedItems(state);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
		expect(state.summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.stage).toBe('validate');
		expect(state.stageLabel).toBe('');
		expect(state.currentItemId).toBeNull();
		expect(state.currentLabel).toBeNull();
		expect(state.operation).toBeNull();
		expect(state.restartOutageNote).toBeNull();
	});

	it('clearAll resets the queue and run info', () => {
		const state = createInitialState();
		applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		applySetSummary(state, { succeeded: 0, failed: 1, blocked: 0, at: 1, outcomes: [] });
		applySetGlobalNotice(state, { kind: 'auth', message: '请重新登录' });
		applySetProgress(state, { stage: 'restart', stageLabel: '重启中', currentLabel: 'x' });
		applySetPanelOpen(state, true);
		applyClearAll(state);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
		expect(state.summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.stage).toBe('validate');
		expect(state.stageLabel).toBe('');
		expect(state.currentItemId).toBeNull();
		expect(state.currentLabel).toBeNull();
		expect(state.panelOpen).toBe(true);
		expect(state.configResetNonce).toBe(1);
	});

	it('ignores clearAll while a save is busy', () => {
		const state = stagedConfig();
		applySetSaveState(state, 'saving');
		applySetProgress(state, { stage: 'config', stageLabel: '写入配置' });
		applySetSummary(state, { succeeded: 0, failed: 0, blocked: 0, at: 1, outcomes: [] });
		applyClearAll(state);
		expect(state.items).toHaveLength(1);
		expect(state.saveState).toBe('saving');
		expect(state.stage).toBe('config');
		expect(state.summary).not.toBeNull();
		expect(state.configResetNonce).toBe(0);
	});

	it('normalizes empty queue state and clears stale summary on user removal', () => {
		const state = createInitialState();
		applyEnqueueAction(state, 'syslog.test', undefined, undefined, meta());
		applySetSaveState(state, 'error');
		applySetSummary(state, { succeeded: 0, failed: 1, blocked: 0, at: 1, outcomes: [] });
		applySetGlobalNotice(state, { kind: 'network', message: '离线' });
		applySetProgress(state, {
			stage: 'post-config',
			stageLabel: '配置后动作',
			currentItemId: state.items[0].id,
			currentLabel: '发送系统日志测试消息',
			operation: { id: null, kind: 'reload', status: 'running', text: '处理中' },
			restartOutageNote: '重启中'
		});
		applySetRestartWatch(state, {
			status: 'recovered',
			accepted: true,
			operationId: 'op-1',
			previousUptimeSeconds: 1,
			startedAt: 1,
			elapsedMs: 1,
			healthText: '正常',
			operationText: '完成',
			expectation: '提示'
		});
		applyRemoveItem(state, state.items[0].id);
		expect(state.items).toHaveLength(0);
		expect(state.saveState).toBe('idle');
		expect(state.summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.stage).toBe('validate');
		expect(state.stageLabel).toBe('');
		expect(state.currentItemId).toBeNull();
		expect(state.currentLabel).toBeNull();
		expect(state.operation).toBeNull();
		expect(state.restartOutageNote).toBeNull();
	});

	it('bumps configResetNonce only when non-success config items are removed or replaced', () => {
		const state = stagedConfig();
		expect(state.configResetNonce).toBe(0);
		applySetSaveState(state, 'saving');
		const configId = state.items[0].id;
		applyUpdateItem(state, configId, { status: 'succeeded' });
		applyRemoveItems(state, [configId]);
		expect(state.configResetNonce).toBe(0);
		expect(state.saveState).toBe('saving');

		const userState = stagedConfig();
		applyRemoveItem(userState, userState.items[0].id);
		expect(userState.configResetNonce).toBe(1);

		const replaceState = stagedConfig();
		applyStageConfigReplace(replaceState, { kind: 'regenerate' }, meta());
		expect(replaceState.configResetNonce).toBe(1);
		applyStageConfigReplace(replaceState, { kind: 'rollback', version: 2 }, meta());
		expect(replaceState.configResetNonce).toBe(2);

		const failedState = stagedConfig();
		applyUpdateItem(failedState, failedState.items[0].id, { status: 'failed' });
		applyRemoveFailedItems(failedState);
		expect(failedState.configResetNonce).toBe(1);
		expect(failedState.items).toHaveLength(0);
	});
});

describe('save state transitions and busy guard', () => {
	it('re-stages after success when new work is added', () => {
		const state = stagedConfig();
		applySetSaveState(state, 'success');
		expect(state.saveState).toBe('success');
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth9' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		expect(state.saveState).toBe('staged');

		applySetSaveState(state, 'success');
		applyEnqueueAction(state, 'syslog.test', undefined, undefined, meta());
		expect(state.saveState).toBe('staged');

		applySetSaveState(state, 'partial-failure');
		applyUpdateItem(state, state.items[0].id, { status: 'succeeded' });
		applyEnqueueAction(state, 'service.restart', undefined, undefined, meta());
		expect(state.saveState).toBe('staged');
	});

	it('rejects staging and enqueueing while saving, applying or restarting', () => {
		for (const busy of ['saving', 'applying', 'restarting'] as const) {
			const state = createInitialState();
			applySetSaveState(state, busy);
			expect(() =>
				applyStageConfigFields(
					state,
					'config',
					{
						patch: { capture_interface: 'eth0' },
						dirtyFields: ['capture_interface'],
						base: { capture_interface: 'lo' }
					},
					meta()
				)
			).toThrow('save_in_progress');
			expect(() =>
				applyStageConfigReplace(state, { kind: 'regenerate' }, meta())
			).toThrow('save_in_progress');
			expect(() =>
				applyEnqueueAction(state, 'syslog.test', undefined, undefined, meta())
			).toThrow('save_in_progress');
			expect(state.items).toHaveLength(0);
		}
	});

	it('keeps summary and global notice while editing', () => {
		const state = stagedConfig();
		applySetSummary(state, { succeeded: 1, failed: 0, blocked: 0, at: 10, outcomes: [] });
		applySetGlobalNotice(state, { kind: 'info', message: '提示' });
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth2' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		expect(state.summary?.succeeded).toBe(1);
		expect(state.globalNotice?.message).toBe('提示');
	});
});

describe('selectors, runtime guard and owner', () => {
	it('reports staged config selectors', () => {
		const state = createInitialState();
		expect(selectHasStagedConfigFields(state)).toBe(false);
		expect(selectHasStagedConfigReplace(state)).toBe(false);
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		expect(selectHasStagedConfigFields(state)).toBe(true);
		applyStageConfigReplace(state, { kind: 'regenerate' }, meta());
		expect(selectHasStagedConfigFields(state)).toBe(false);
		expect(selectHasStagedConfigReplace(state)).toBe(true);
	});

	it('warns before unload when items exist or a save is in progress', () => {
		const empty = createInitialState();
		expect(shouldWarnBeforeUnload(empty)).toBe(false);
		applySetSaveState(empty, 'success');
		expect(shouldWarnBeforeUnload(empty)).toBe(false);
		for (const busy of ['saving', 'applying', 'restarting'] as const) {
			const state = createInitialState();
			applySetSaveState(state, busy);
			expect(shouldWarnBeforeUnload(state)).toBe(true);
		}
		const queued = stagedConfig();
		applySetSaveState(queued, 'idle');
		expect(shouldWarnBeforeUnload(queued)).toBe(true);
	});

	it('resets cross-user state on owner changes while preserving the first owner transition', () => {
		const state = createInitialState();
		applyEnqueueAction(state, 'syslog.test', undefined, undefined, meta());
		applySetOwner(state, 'alice');
		expect(state.owner).toBe('alice');
		expect(state.items).toHaveLength(1);

		// Same owner is a no-op.
		applySetSummary(state, { succeeded: 1, failed: 0, blocked: 0, at: 1, outcomes: [] });
		applySetGlobalNotice(state, { kind: 'info', message: '提示' });
		applySetOwner(state, 'alice');
		expect(state.items).toHaveLength(1);
		expect(state.summary).not.toBeNull();

		// Different user clears all session state even when the queue is empty.
		applySetOwner(state, 'bob');
		expect(state.owner).toBe('bob');
		expect(state.items).toHaveLength(0);
		expect(state.summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.saveState).toBe('idle');

		applySetSummary(state, { succeeded: 1, failed: 0, blocked: 0, at: 2, outcomes: [] });
		applySetGlobalNotice(state, { kind: 'auth', message: '请重新登录' });
		applySetPanelOpen(state, true);
		applySetRestartWatch(state, {
			status: 'paused',
			accepted: true,
			operationId: 'op-1',
			previousUptimeSeconds: 1,
			startedAt: 1,
			elapsedMs: 1,
			healthText: '等待',
			operationText: '暂停',
			expectation: '提示'
		});
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		applySetOwner(state, null);
		expect(state.owner).toBeNull();
		expect(state.items).toHaveLength(0);
		expect(state.summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.panelOpen).toBe(false);
	});

	it('resetForLogout clears all session state and bumps configResetNonce only for config items', () => {
		const state = createInitialState();
		applyStageConfigFields(
			state,
			'config',
			{
				patch: { capture_interface: 'eth0' },
				dirtyFields: ['capture_interface'],
				base: { capture_interface: 'lo' }
			},
			meta()
		);
		applySetOwner(state, 'alice');
		applyBumpRevision(state, 'settings');
		applySetPanelOpen(state, true);
		applyRequestLocate(state, { tab: 'settings' });
		applySetSummary(state, { succeeded: 1, failed: 0, blocked: 0, at: 1, outcomes: [] });
		applySetGlobalNotice(state, { kind: 'info', message: '提示' });
		applyResetForLogout(state);
		expect(state.items).toHaveLength(0);
		expect(state.owner).toBeNull();
		expect(state.panelOpen).toBe(false);
		expect(state.locateRequest).toBeNull();
		expect(state.summary).toBeNull();
		expect(state.globalNotice).toBeNull();
		expect(state.restartWatch).toBeNull();
		expect(state.saveState).toBe('idle');
		expect(state.stage).toBe('validate');
		expect(state.stageLabel).toBe('');
		expect(state.lastCompletedAt).toBeNull();
		expect(state.dataRevision).toEqual({ settings: 1 });
		expect(state.configResetNonce).toBe(1);
	});

	it('increments locate nonce sequentially independent of timestamps', () => {
		const state = createInitialState();
		applyRequestLocate(state, { tab: 'settings', field: 'capture_interface' }, 500);
		expect(state.locateRequest).toEqual({
			target: { tab: 'settings', field: 'capture_interface' },
			nonce: 1
		});
		applyRequestLocate(state, { tab: 'ntp' }, 600);
		expect(state.locateRequest?.nonce).toBe(2);
		expect(state.locateRequest?.target).toEqual({ tab: 'ntp' });

		applyClearLocate(state);
		expect(state.locateRequest).toBeNull();
		expect(state.locateSeq).toBe(2);
		applyRequestLocate(state, { tab: 'config', field: 'capture_interface' }, 700);
		expect(state.locateRequest?.nonce).toBe(3);
		applyClearLocate(state);
		expect(state.locateRequest).toBeNull();

		applyBumpRevision(state, 'settings');
		applyBumpRevision(state, 'settings');
		applyBumpRevision(state, 'rules');
		expect(state.dataRevision).toEqual({ settings: 2, rules: 1 });

		applySetProgress(state, {
			stage: 'config',
			stageLabel: '写入配置',
			currentItemId: 'a',
			currentLabel: '配置',
			restartOutageNote: '重启期间可能中断',
			operation: { id: null, kind: 'reload', status: 'running', text: '重载中' }
		});
		expect(state.stage).toBe('config');
		expect(state.stageLabel).toBe('写入配置');
		expect(state.currentItemId).toBe('a');
		expect(state.currentLabel).toBe('配置');
		expect(state.restartOutageNote).toBe('重启期间可能中断');
		expect(state.operation?.text).toBe('重载中');

		applySetRestartWatch(state, {
			status: 'recovered',
			accepted: true,
			operationId: 'op-1',
			previousUptimeSeconds: 100,
			startedAt: 1,
			elapsedMs: 5,
			healthText: '正常',
			operationText: '完成',
			expectation: '新进程'
		});
		expect(state.restartWatch?.status).toBe('recovered');
		applySetPanelOpen(state, true);
		expect(state.panelOpen).toBe(true);
	});
});

describe('source contract', () => {
	const read = (file: string) => readFileSync(new URL(file, import.meta.url), 'utf8');

	it('never persists queue state', () => {
		for (const file of ['queue.svelte.ts', 'queue-core.ts', 'types.ts']) {
			const source = read(`./${file}`);
			expect(source).not.toMatch(/localStorage|sessionStorage|indexedDB/i);
		}
	});

	it('keeps the unload guard browser-only and idempotent', () => {
		const source = read('./queue.svelte.ts');
		expect(source).toContain("typeof window === 'undefined'");
		expect(source).toContain('beforeunload');
		expect(source).toContain('addEventListener');
		expect(source).toContain('removeEventListener');
	});

	it('exports the runtime API expected by UI and executor', () => {
		const source = read('./queue.svelte.ts');
		const names = [
			'pendingState',
			'stageConfigFields',
			'hasStagedConfigReplace',
			'hasStagedConfigFields',
			'removeConfigReplace',
			'clearConfigFieldGroup',
			'stageConfigReplace',
			'enqueueAction',
			'removeItem',
			'clearAll',
			'removeFailedItems',
			'resetFailedForRetry',
			'updateItem',
			'removeItems',
			'setSaveState',
			'setProgress',
			'setSummary',
			'setGlobalNotice',
			'setRestartWatch',
			'setPanelOpen',
			'togglePanel',
			'requestLocate',
			'clearLocate',
			'bumpRevision',
			'pendingCount',
			'failedCount',
			'blockedCount',
			'dangerCount',
			'setOwner',
			'resetForLogout',
			'startPendingRuntime'
		];
		for (const name of names) {
			expect(source).toMatch(new RegExp(`export (function|const) ${name}\\b`));
		}
	});
});

describe('reset epoch and restart check flag', () => {
	it('bumps resetEpoch on logout, clearAll, owner switch and active removal', () => {
		const state = createInitialState();
		expect(state.resetEpoch).toBe(0);
		state.restartCheckInFlight = true;
		applyResetForLogout(state);
		expect(state.resetEpoch).toBe(1);
		expect(state.restartCheckInFlight).toBe(false);

		const cleared = createInitialState();
		cleared.restartCheckInFlight = true;
		applyClearAll(cleared);
		expect(cleared.resetEpoch).toBe(1);
		expect(cleared.restartCheckInFlight).toBe(false);
		applyClearAll(cleared);
		expect(cleared.resetEpoch).toBe(2);

		const busy = createInitialState();
		applySetSaveState(busy, 'saving');
		applyClearAll(busy);
		expect(busy.resetEpoch).toBe(0);

		const owned = createInitialState();
		applySetOwner(owned, 'alice');
		expect(owned.resetEpoch).toBe(0);
		applySetSummary(owned, { succeeded: 1, failed: 0, blocked: 0, at: 1, outcomes: [] });
		owned.restartCheckInFlight = true;
		applySetOwner(owned, 'bob');
		expect(owned.resetEpoch).toBe(1);
		expect(owned.summary).toBeNull();
		expect(owned.restartCheckInFlight).toBe(false);
		applySetOwner(owned, null);
		expect(owned.resetEpoch).toBe(2);
	});

	it('bumps resetEpoch for active removals but not successful item cleanup', () => {
		const state = stagedConfig();
		applyUpdateItem(state, state.items[0].id, { status: 'succeeded' });
		applyRemoveItem(state, state.items[0].id);
		expect(state.resetEpoch).toBe(0);

		const active = stagedConfig();
		active.restartCheckInFlight = true;
		applyRemoveItem(active, active.items[0].id);
		expect(active.resetEpoch).toBe(1);
		expect(active.restartCheckInFlight).toBe(false);

		const batch = createInitialState();
		const id1 = applyEnqueueAction(batch, 'syslog.test', undefined, undefined, meta());
		const id2 = applyEnqueueAction(batch, 'service.restart', undefined, undefined, meta());
		applyUpdateItem(batch, id1, { status: 'succeeded' });
		applyRemoveItems(batch, [id1]);
		expect(batch.resetEpoch).toBe(0);
		batch.restartCheckInFlight = true;
		applyRemoveItems(batch, [id2]);
		expect(batch.resetEpoch).toBe(1);
		expect(batch.restartCheckInFlight).toBe(false);

		const failed = stagedConfig();
		applyUpdateItem(failed, failed.items[0].id, { status: 'failed' });
		failed.restartCheckInFlight = true;
		applyRemoveFailedItems(failed);
		expect(failed.resetEpoch).toBe(1);
		expect(failed.restartCheckInFlight).toBe(false);

		const none = stagedConfig();
		applyRemoveFailedItems(none);
		expect(none.resetEpoch).toBe(0);
	});
});
