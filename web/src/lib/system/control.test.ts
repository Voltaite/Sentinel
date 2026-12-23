import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	type Health,
	type HealthProbe,
	type ServiceOperation
} from '../api/client';
import {
	OPERATION_POLL_INTERVAL_MS,
	RESTART_MIN_ELAPSED_SECONDS,
	RESTART_POLL_INTERVAL_MS,
	RESTART_POLL_TIMEOUT_MS,
	SERVICE_POST_TIMEOUT_MS,
	degradedRestartMessage,
	describeServiceControlError,
	describeServiceControlPostError,
	formatOperationReason,
	isAbortError,
	pollOperation,
	pollRestartHealth,
	restartDetected,
	restartSuccessMessage,
	restartTimeoutMessage,
	safeControlDetail,
	serviceControlCancelledMessage
} from './control';

afterEach(() => {
	vi.useRealTimers();
});

function health(overrides: Partial<Health> = {}): Health {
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
	return { ok: true, status: 200, data: health(overrides) };
}

function probeDegraded(overrides: Partial<Health> = {}): HealthProbe {
	return {
		ok: false,
		status: 503,
		data: health({
			status: 'degraded',
			clickhouse: 'degraded',
			schema_ready: false,
			...overrides
		}),
		error: 'HTTP 503'
	};
}

function probeDown(error = 'fetch failed'): HealthProbe {
	return { ok: false, status: null, error };
}

function makeClock(start = 0) {
	let current = start;
	return {
		now: () => current,
		sleep: async (ms: number) => {
			current += ms;
		},
		advance: (ms: number) => {
			current += ms;
		}
	};
}

function operation(
	status: ServiceOperation['status'],
	overrides: Partial<ServiceOperation> = {}
): ServiceOperation {
	return {
		id: 'op-1',
		action: 'reload_suricata',
		status,
		message: null,
		started_at: '2026-12-19T00:00:00Z',
		finished_at: null,
		...overrides
	};
}

describe('restartDetected', () => {
	it('detects a clear uptime reset and ignores an old process growing normally', () => {
		expect(restartDetected(300, 120, 2, false, { toleranceSeconds: 1 })).toBe(true);
		expect(restartDetected(300, 300, 0, false, { toleranceSeconds: 1 })).toBe(false);
		expect(restartDetected(300, 305, 5, false, { toleranceSeconds: 1 })).toBe(false);
	});

	it('works when the previous uptime is tiny', () => {
		// New process at t=6s with restart delay ~2s: uptime 4 < 0 + 6 - 1.
		expect(restartDetected(0, 4, 6, false, { toleranceSeconds: 1 })).toBe(true);
		// Old process at t=6s still reports ~6s and must not be accepted.
		expect(restartDetected(0, 6, 6, false, { toleranceSeconds: 1 })).toBe(false);
	});

	it('waits out the minimum delay before accepting evidence', () => {
		expect(RESTART_MIN_ELAPSED_SECONDS).toBe(2);
		expect(restartDetected(300, 1, 1, false)).toBe(false);
		expect(restartDetected(300, 1, 2, false)).toBe(true);
	});

	it('never lets an outage alone accept an old-process uptime', () => {
		// An old process still growing normally after a temporary outage:
		// expected old uptime is previous + elapsed (floor loses < 1s).
		expect(restartDetected(500, 500 + 2, 2, true)).toBe(false);
		expect(restartDetected(500, 500 + 2, 2.9, true)).toBe(false);
		expect(restartDetected(500, 500 + 10, 10, true)).toBe(false);
		// A real reset after an outage is still accepted.
		expect(restartDetected(500, 1, 2, true)).toBe(true);
	});
});

describe('pollRestartHealth', () => {
	it('accepts a process whose uptime reset', async () => {
		const clock = makeClock();
		const probes: HealthProbe[] = [
			probeOk({ uptime_seconds: 100 }),
			probeOk({ uptime_seconds: 101 }),
			probeOk({ uptime_seconds: 102 }),
			probeOk({ uptime_seconds: 103 }),
			probeOk({ uptime_seconds: 2 })
		];
		let index = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 100,
			probe: async () => probes[Math.min(index++, probes.length - 1)],
			now: clock.now,
			sleep: clock.sleep,
			probeTimeoutMs: 0
		});

		expect(result).toMatchObject({
			outcome: 'restarted',
			elapsedSeconds: 4,
			health: { uptime_seconds: 2 }
		});
		expect(index).toBe(5);
	});

	it('does not treat a still-running old process as restarted', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 50,
			probe: async () => {
				calls += 1;
				return probeOk({ uptime_seconds: 50 + Math.floor(clock.now() / 1000) });
			},
			now: clock.now,
			sleep: clock.sleep,
			timeoutMs: 5000,
			probeTimeoutMs: 0
		});

		expect(result).toEqual({ outcome: 'timeout', elapsedSeconds: 5, lastError: undefined });
		expect(calls).toBe(5);
	});

	it('never accepts an old-process answer after a temporary outage', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 120,
			probe: async () => {
				calls += 1;
				if (calls === 1) return probeDown();
				return probeOk({ uptime_seconds: 120 + Math.floor(clock.now() / 1000) });
			},
			now: clock.now,
			sleep: clock.sleep,
			timeoutMs: 10_000,
			probeTimeoutMs: 0
		});

		expect(result).toMatchObject({ outcome: 'timeout', elapsedSeconds: 10 });
		expect(calls).toBe(10);
	});

	it('detects restart with a tiny previous uptime without an outage', async () => {
		const clock = makeClock();
		const uptimes = [0, 1, 2, 1];
		let index = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 0,
			probe: async () => probeOk({ uptime_seconds: uptimes[Math.min(index++, uptimes.length - 1)] }),
			now: clock.now,
			sleep: clock.sleep,
			probeTimeoutMs: 0
		});

		expect(result).toMatchObject({ outcome: 'restarted', elapsedSeconds: 3 });
		expect(index).toBe(4);
	});

	it('accepts recovery after the network drops only when uptime really reset', async () => {
		const clock = makeClock();
		const probes: HealthProbe[] = [probeDown(), probeDown(), probeOk({ uptime_seconds: 1 })];
		let index = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 30,
			probe: async () => probes[Math.min(index++, probes.length - 1)],
			now: clock.now,
			sleep: clock.sleep,
			probeTimeoutMs: 0
		});

		expect(result).toMatchObject({ outcome: 'restarted', elapsedSeconds: 2 });
		expect(index).toBe(3);
	});

	it('reports degraded when the restarted process answers 503/degraded', async () => {
		const clock = makeClock();
		const probes: HealthProbe[] = [probeDown(), probeDegraded({ uptime_seconds: 0 })];
		let index = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 0,
			probe: async () => probes[Math.min(index++, probes.length - 1)],
			now: clock.now,
			sleep: clock.sleep,
			probeTimeoutMs: 0
		});

		expect(result).toMatchObject({
			outcome: 'degraded',
			health: { status: 'degraded', clickhouse: 'degraded', schema_ready: false }
		});
	});

	it('does not mistake a pre-restart 503 response from the old process for success', async () => {
		const clock = makeClock();
		const probes: HealthProbe[] = [
			probeDegraded({ uptime_seconds: 40 }),
			probeDegraded({ uptime_seconds: 41 }),
			probeOk({ uptime_seconds: 1 })
		];
		let index = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 40,
			probe: async () => probes[Math.min(index++, probes.length - 1)],
			now: clock.now,
			sleep: clock.sleep,
			probeTimeoutMs: 0
		});

		expect(result).toMatchObject({ outcome: 'restarted', elapsedSeconds: 2 });
		expect(index).toBe(3);
	});

	it('waits 150s by default so slow SSE shutdowns are not reported as failures', () => {
		expect(RESTART_POLL_TIMEOUT_MS).toBe(150_000);
		expect(RESTART_POLL_INTERVAL_MS).toBe(1000);
	});

	it('times out when the service never comes back', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 10,
			probe: async () => {
				calls += 1;
				return probeDown('connection refused');
			},
			now: clock.now,
			sleep: clock.sleep,
			timeoutMs: 3000,
			probeTimeoutMs: 0
		});

		expect(result).toEqual({
			outcome: 'timeout',
			elapsedSeconds: 3,
			lastError: 'connection refused'
		});
		expect(calls).toBe(3);
	});

	it('stops immediately when cancelled', async () => {
		const clock = makeClock();
		const controller = new AbortController();
		controller.abort();
		let calls = 0;

		const result = await pollRestartHealth({
			previousUptimeSeconds: 10,
			probe: async () => {
				calls += 1;
				return probeOk();
			},
			now: clock.now,
			sleep: clock.sleep,
			probeTimeoutMs: 0,
			signal: controller.signal
		});

		expect(result).toEqual({ outcome: 'cancelled' });
		expect(calls).toBe(0);
	});

	it('aborts an in-flight probe on per-attempt timeout and tightens the next wait to the remaining budget', async () => {
		vi.useFakeTimers();
		let probeSignal: AbortSignal | undefined;
		let aborted = false;
		const promise = pollRestartHealth({
			previousUptimeSeconds: 10,
			probe: (signal) => {
				probeSignal = signal;
				signal.addEventListener('abort', () => (aborted = true), { once: true });
				return new Promise<HealthProbe>(() => {});
			},
			now: () => Date.now(),
			timeoutMs: 1200,
			intervalMs: 1000,
			probeTimeoutMs: 500
		});

		await vi.advanceTimersByTimeAsync(300);
		expect(aborted).toBe(false);
		await vi.advanceTimersByTimeAsync(200);
		expect(aborted).toBe(true);
		expect(probeSignal?.aborted).toBe(true);
		expect(vi.getTimerCount()).toBeGreaterThan(0);
		await vi.advanceTimersByTimeAsync(800);
		const result = await promise;
		expect(result.outcome).toBe('timeout');
		if (result.outcome === 'timeout') {
			expect(result.elapsedSeconds).toBeCloseTo(1.2, 5);
		}
		expect(vi.getTimerCount()).toBe(0);
	});

	it('cancels during sleep and clears the pending timer', async () => {
		vi.useFakeTimers();
		const controller = new AbortController();
		let calls = 0;
		const promise = pollRestartHealth({
			previousUptimeSeconds: 100,
			probe: async () => {
				calls += 1;
				return probeOk({ uptime_seconds: 100 });
			},
			signal: controller.signal,
			now: () => Date.now(),
			probeTimeoutMs: 500,
			timeoutMs: 150_000,
			intervalMs: 1000
		});

		await vi.advanceTimersByTimeAsync(0);
		expect(calls).toBe(1);
		expect(vi.getTimerCount()).toBe(1);
		controller.abort();
		await vi.advanceTimersByTimeAsync(0);
		const result = await promise;
		expect(result).toEqual({ outcome: 'cancelled' });
		expect(calls).toBe(1);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('aborts an in-flight probe when the caller cancels and clears timers', async () => {
		vi.useFakeTimers();
		const controller = new AbortController();
		let probeSignal: AbortSignal | undefined;
		let aborted = false;
		const promise = pollRestartHealth({
			previousUptimeSeconds: 10,
			probe: (signal) => {
				probeSignal = signal;
				signal.addEventListener('abort', () => (aborted = true), { once: true });
				return new Promise<HealthProbe>(() => {});
			},
			signal: controller.signal,
			now: () => Date.now(),
			probeTimeoutMs: 5000,
			timeoutMs: 150_000
		});

		await vi.advanceTimersByTimeAsync(0);
		expect(probeSignal).toBeDefined();
		expect(aborted).toBe(false);
		expect(vi.getTimerCount()).toBeGreaterThan(0);
		controller.abort();
		await vi.advanceTimersByTimeAsync(0);
		const result = await promise;
		expect(result).toEqual({ outcome: 'cancelled' });
		expect(aborted).toBe(true);
		expect(probeSignal?.aborted).toBe(true);
		expect(vi.getTimerCount()).toBe(0);
	});
});

describe('pollOperation', () => {
	it('polls running until succeeded with the backend Retry-After-aligned default', async () => {
		expect(OPERATION_POLL_INTERVAL_MS).toBe(2000);
		const clock = makeClock();
		const responses = [operation('running'), operation('running'), operation('succeeded')];
		let calls = 0;

		const result = await pollOperation({
			id: 'op-1',
			fetchOperation: async (id, signal) => {
				expect(id).toBe('op-1');
				expect(signal).toBeInstanceOf(AbortSignal);
				calls += 1;
				return responses[Math.min(calls - 1, responses.length - 1)];
			},
			now: clock.now,
			sleep: clock.sleep,
			requestTimeoutMs: 0
		});

		expect(result.outcome).toBe('succeeded');
		if (result.outcome === 'succeeded') {
			expect(result.operation.status).toBe('succeeded');
		}
		expect(calls).toBe(3);
		expect(clock.now()).toBe(4000);
	});

	it('returns the failed operation message', async () => {
		const clock = makeClock();
		const failed = operation('failed', {
			message: ' systemctl reload suricata.service failed ',
			finished_at: '2026-12-19T00:00:04Z'
		});

		const result = await pollOperation({
			id: 'op-1',
			fetchOperation: async () => failed,
			now: clock.now,
			sleep: clock.sleep,
			requestTimeoutMs: 0
		});

		expect(result).toEqual({
			outcome: 'failed',
			operation: failed,
			message: 'systemctl reload suricata.service failed'
		});
	});

	it('treats 404 as terminal not_found', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollOperation({
			id: 'op-missing',
			fetchOperation: async () => {
				calls += 1;
				throw new ApiError(404, 'not_found', 'unknown service operation');
			},
			now: clock.now,
			sleep: clock.sleep,
			requestTimeoutMs: 0
		});

		expect(result).toEqual({ outcome: 'not_found', id: 'op-missing' });
		expect(calls).toBe(1);
	});

	it('stops on 401/403', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollOperation({
			id: 'op-1',
			fetchOperation: async () => {
				calls += 1;
				throw new ApiError(403, 'forbidden', 'denied');
			},
			now: clock.now,
			sleep: clock.sleep,
			requestTimeoutMs: 0
		});

		expect(result.outcome).toBe('error');
		if (result.outcome === 'error') {
			expect(result.error).toMatchObject({ status: 403, code: 'forbidden' });
		}
		expect(calls).toBe(1);
	});

	it('retries transient errors and succeeds when the backend recovers', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollOperation({
			id: 'op-1',
			fetchOperation: async () => {
				calls += 1;
				if (calls === 1) throw new TypeError('fetch failed');
				return operation('succeeded');
			},
			now: clock.now,
			sleep: clock.sleep,
			requestTimeoutMs: 0
		});

		expect(result.outcome).toBe('succeeded');
		expect(calls).toBe(2);
	});

	it('times out after the budget with the last running operation', async () => {
		const clock = makeClock();
		let calls = 0;

		const result = await pollOperation({
			id: 'op-1',
			fetchOperation: async () => {
				calls += 1;
				return operation('running');
			},
			now: clock.now,
			sleep: clock.sleep,
			timeoutMs: 5000,
			intervalMs: 2000,
			requestTimeoutMs: 0
		});

		expect(result).toMatchObject({
			outcome: 'timeout',
			elapsedSeconds: 5,
			lastOperation: { status: 'running' }
		});
		expect(calls).toBe(3);
	});

	it('stops when cancelled', async () => {
		const clock = makeClock();
		const controller = new AbortController();
		controller.abort();

		const result = await pollOperation({
			id: 'op-1',
			fetchOperation: async () => operation('running'),
			now: clock.now,
			sleep: clock.sleep,
			requestTimeoutMs: 0,
			signal: controller.signal
		});

		expect(result).toEqual({ outcome: 'cancelled' });
	});

	it('aborts an in-flight operation request on per-request timeout', async () => {
		vi.useFakeTimers();
		let requestSignal: AbortSignal | undefined;
		let aborted = false;
		const promise = pollOperation({
			id: 'op-1',
			fetchOperation: (_id, signal) => {
				requestSignal = signal;
				signal.addEventListener('abort', () => (aborted = true), { once: true });
				return new Promise<ServiceOperation>(() => {});
			},
			now: () => Date.now(),
			requestTimeoutMs: 300,
			timeoutMs: 1000,
			intervalMs: 2000
		});

		await vi.advanceTimersByTimeAsync(300);
		expect(aborted).toBe(true);
		expect(requestSignal?.aborted).toBe(true);
		await vi.advanceTimersByTimeAsync(800);
		const result = await promise;
		expect(result.outcome).toBe('timeout');
		if (result.outcome === 'timeout') {
			expect(result.elapsedSeconds).toBeCloseTo(1, 5);
		}
		expect(vi.getTimerCount()).toBe(0);
	});
});

describe('service control messages', () => {
	it('maps HTTP errors to readable Chinese including 404', () => {
		expect(describeServiceControlError(new ApiError(401, 'unauthorized', 'nope'))).toContain(
			'登录状态已失效'
		);
		expect(describeServiceControlError(new ApiError(403, 'csrf_failed', 'bad csrf'))).toContain(
			'凭证已过期'
		);
		expect(describeServiceControlError(new ApiError(403, 'forbidden', 'denied'))).toContain(
			'仅管理员'
		);
		expect(describeServiceControlError(new ApiError(404, 'not_found', 'unknown op'))).toBe(
			'操作记录不存在（服务可能已重启或记录已过期）。'
		);
		expect(describeServiceControlError(new ApiError(409, 'conflict', 'busy'))).toContain(
			'正在进行'
		);
		expect(
			describeServiceControlError(
				new ApiError(429, 'rate_limited', 'retry later', { retryAfterSeconds: 7 })
			)
		).toBe('操作过于频繁，请 7 秒后再试。');
		expect(describeServiceControlError(new ApiError(429, 'rate_limited', 'retry later'))).toBe(
			'操作过于频繁，请稍后再试。'
		);
		const unavailable = describeServiceControlError(
			new ApiError(503, 'unavailable', 'service control channel is not installed')
		);
		expect(unavailable).toContain('控制组件不可用');
		expect(unavailable).toContain('未安装或未启动');
		expect(
			describeServiceControlError(
				new ApiError(503, 'SERVICE_CONTROL_UNAVAILABLE', 'helper missing')
			)
		).toContain('未安装或未启动');
		expect(describeServiceControlError(new TypeError('fetch failed'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员。'
		);
		expect(describeServiceControlError(new TypeError('Failed to fetch'))).not.toContain('后端');
		expect(describeServiceControlError(null)).toContain('请求失败');
	});

	it('describes POST timeout, abort and cancellation states', () => {
		expect(SERVICE_POST_TIMEOUT_MS).toBe(10_000);
		const abortError = new DOMException('The operation was aborted', 'AbortError');
		expect(isAbortError(abortError)).toBe(true);
		expect(isAbortError(new Error('request aborted'))).toBe(true);
		expect(isAbortError(new TypeError('fetch failed'))).toBe(false);
		expect(describeServiceControlPostError(abortError, { cancelled: true })).toBe('已取消。');
		expect(describeServiceControlPostError(abortError, { timedOut: true })).toContain(
			'请求超时（超过 10 秒未响应）'
		);
		expect(describeServiceControlPostError(abortError)).toContain('请求超时');
		expect(
			describeServiceControlPostError(new ApiError(409, 'conflict', 'busy'))
		).toContain('正在进行');
		expect(serviceControlCancelledMessage('restart')).toContain('已取消重启操作');
		expect(serviceControlCancelledMessage('reload')).toContain('已取消重载操作');
	});

	it('cleans operation failure reasons without leaking technical details', () => {
		expect(formatOperationReason(null)).toBe('未返回具体原因');
		const rawEnglish = formatOperationReason('  line one\n\tline two  ');
		expect(rawEnglish).not.toContain('line one');
		expect(rawEnglish).toContain('服务控制操作失败');

		const socket = formatOperationReason(
			"command socket: cannot connect to Suricata's command socket: /run/suricata/suricata-command.socket: No such file or directory"
		);
		expect(socket).toContain('无法连接检测引擎服务控制通道');
		expect(socket).not.toMatch(/suricata|socket|\/run\//i);

		const protocol = formatOperationReason('Suricata command protocol: invalid reply');
		expect(protocol).toContain('检测引擎服务控制协议异常');
		expect(protocol).not.toMatch(/suricata|protocol/i);

		const systemctl = formatOperationReason('systemctl reload suricata.service failed');
		expect(systemctl).toContain('系统服务操作失败');
		expect(systemctl).not.toMatch(/systemctl|suricata/i);

		const helper = formatOperationReason('helper exploded\nwith lines');
		expect(helper).toBe('服务控制操作失败，请稍后重试或联系管理员');
		expect(helper).not.toMatch(/helper|exploded/i);

		const truncated = formatOperationReason('测试失败'.repeat(100), 20);
		expect(Array.from(truncated).length).toBe(20);
		expect(truncated.endsWith('…')).toBe(true);
	});

	it('maps unavailable helper details to Chinese without raw internals', () => {
		const raw = describeServiceControlError(
			new ApiError(503, 'unavailable', 'systemd-timesyncd exploded: /run/helper.sock')
		);
		expect(raw).toContain('服务控制组件不可用');
		expect(raw).not.toMatch(/systemd-timesyncd|helper|\/run\//i);
		const internal = describeServiceControlError(new ApiError(500, 'internal', 'boom error'));
		expect(internal).toBe('服务控制操作失败，请稍后重试。');
		expect(internal).not.toContain('boom');
	});

	it('includes manual recovery hints and honest refresh results', () => {
		const timeout = restartTimeoutMessage(150);
		expect(timeout).toContain('150 秒');
		expect(timeout).toContain('检测引擎');
		expect(timeout).not.toContain('journalctl');
		expect(timeout).not.toContain('sentinel-control');
		const degraded = degradedRestartMessage(
			health({ status: 'degraded', clickhouse: 'degraded', schema_ready: false })
		);
		expect(degraded).toContain('服务已重启');
		expect(degraded).toContain('健康检查未通过');
		expect(degraded).not.toContain('schema_ready');
		expect(degraded).not.toContain('journalctl');
		expect(degraded).not.toContain('clickhouse');
		expect(restartSuccessMessage(true)).toBe('服务已重启。已刷新设置数据。');
		expect(restartSuccessMessage(false)).toBe('服务已重启；刷新设置数据失败，请稍后手动刷新。');
	});
});

describe('safeControlDetail', () => {
	it('sanitizes known internals and rejects raw English text', () => {
		expect(safeControlDetail('Suricata 连接失败: /etc/suricata.yaml')).toContain('检测引擎');
		expect(safeControlDetail('Suricata 连接失败: /etc/suricata.yaml')).not.toMatch(
			/suricata|\/etc\//i
		);
		expect(safeControlDetail('boom exploded')).toBeNull();
		expect(safeControlDetail('')).toBeNull();
	});
});
