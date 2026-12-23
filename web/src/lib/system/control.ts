import {
	ApiError,
	type Health,
	type HealthProbe,
	type ServiceOperation
} from '../api/client';

/** Interval between health probes while waiting for a restart. */
export const RESTART_POLL_INTERVAL_MS = 1000;
/**
 * How long a restart may take before the UI reports a timeout (~150s). Stops
 * can approach systemd's default TimeoutStopSec=90s while SSE connections
 * drain, and the backend watchdog allows 120s, so the UI waits a bit longer.
 */
export const RESTART_POLL_TIMEOUT_MS = 150_000;
/** Upper bound for one health probe so a hung request cannot stall the loop. */
export const RESTART_PROBE_TIMEOUT_MS = 5000;
/**
 * Old-process uptime grows with elapsed time; new-process uptime starts at 0
 * roughly two seconds after acceptance. One second of tolerance separates them
 * while still working when `previous_uptime_seconds` is 0 or very small.
 */
export const RESTART_UPTIME_TOLERANCE_SECONDS = 1;
/** A drop this large is unambiguous evidence of a fresh process. */
export const RESTART_UPTIME_DROP_SECONDS = 5;
/**
 * The helper restarts the unit about two seconds after acknowledging, so do
 * not accept any restart evidence before that minimum wait.
 */
export const RESTART_MIN_ELAPSED_SECONDS = 2;

/**
 * Interval between operation polls. The backend advertises `Retry-After: 2`
 * on running operations, so 2s matches its hint.
 */
export const OPERATION_POLL_INTERVAL_MS = 2000;
/** Overall budget for a Suricata reload operation (helper read timeout <= 180s). */
export const OPERATION_POLL_TIMEOUT_MS = 200_000;
/** Upper bound for one operation status request. */
export const OPERATION_REQUEST_TIMEOUT_MS = 5000;
/** Upper bound for the POST that accepts a service-control action. */
export const SERVICE_POST_TIMEOUT_MS = 10_000;

export interface PollTiming {
	/** Abortable sleep; the default listens to `signal`. */
	sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
	/** Injectable monotonic clock in milliseconds (performance.now by default). */
	now?: () => number;
}

function defaultNow(): number {
	if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
		return performance.now();
	}
	return Date.now();
}

/** Wait `ms`, resolving early when `signal` aborts (no timer left behind). */
export function cancellableSleep(ms: number, signal?: AbortSignal): Promise<void> {
	return new Promise((resolve) => {
		if (signal?.aborted || ms <= 0) {
			resolve();
			return;
		}
		const timer = setTimeout(() => {
			cleanup();
			resolve();
		}, ms);
		const onAbort = () => {
			cleanup();
			resolve();
		};
		const cleanup = () => {
			clearTimeout(timer);
			signal?.removeEventListener('abort', onAbort);
		};
		signal?.addEventListener('abort', onAbort, { once: true });
	});
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
	return cancellableSleep(ms, signal);
}

function errorText(error: unknown): string {
	const raw = error instanceof Error ? error.message : String(error);
	const cleaned = safeControlDetail(raw);
	return cleaned ?? '无法连接服务，请确认服务已启动或联系管理员。';
}

/**
 * Race a probe/request against a timeout and an optional abort signal. This is
 * a fallback only: callers pass a real `AbortSignal` into the task so the
 * underlying fetch is cancelled, and the abandoned promise is ignored once the
 * fallback wins.
 */
function raceTimeout<T>(
	task: () => Promise<T>,
	timeoutMs: number,
	signal: AbortSignal | undefined,
	timeoutValue: () => T
): Promise<T> {
	if (timeoutMs <= 0 && !signal) return task();
	return new Promise<T>((resolve, reject) => {
		let settled = false;
		let timer: ReturnType<typeof setTimeout> | undefined;
		const finish = (fn: () => void) => {
			if (settled) return;
			settled = true;
			if (timer) clearTimeout(timer);
			signal?.removeEventListener('abort', onAbort);
			fn();
		};
		const onAbort = () => finish(() => resolve(timeoutValue()));
		if (signal) {
			if (signal.aborted) {
				resolve(timeoutValue());
				return;
			}
			signal.addEventListener('abort', onAbort, { once: true });
		}
		if (timeoutMs > 0) {
			timer = setTimeout(() => finish(() => resolve(timeoutValue())), timeoutMs);
		}
		void Promise.resolve()
			.then(task)
			.then(
				(value) => finish(() => resolve(value)),
				(error) => finish(() => reject(error))
			);
	});
}

type AttemptResult<T> =
	| { status: 'ok'; value: T }
	| { status: 'timeout' }
	| { status: 'cancelled' }
	| { status: 'error'; error: unknown };

const ATTEMPT_FALLBACK = Symbol('attempt-fallback');

/**
 * Run one probe/request with an inner AbortController linked to the caller's
 * signal. When the per-attempt timeout fires the controller aborts so the real
 * fetch is cancelled; `raceTimeout` only protects against a task that ignores
 * its signal.
 */
async function runAttempt<T>(
	task: (signal: AbortSignal) => Promise<T>,
	timeoutMs: number,
	externalSignal?: AbortSignal
): Promise<AttemptResult<T>> {
	if (externalSignal?.aborted) return { status: 'cancelled' };
	const controller = new AbortController();
	const onExternalAbort = () => controller.abort(externalSignal?.reason);
	externalSignal?.addEventListener('abort', onExternalAbort, { once: true });
	let timedOut = false;
	const waitMs = Math.max(1, timeoutMs);
	const timer = setTimeout(() => {
		timedOut = true;
		controller.abort(new Error('request timeout'));
	}, waitMs);
	try {
		const value = await raceTimeout<unknown>(
			() => task(controller.signal),
			waitMs + 100,
			externalSignal,
			() => ATTEMPT_FALLBACK
		);
		if (externalSignal?.aborted) return { status: 'cancelled' };
		if (value === ATTEMPT_FALLBACK) return { status: 'timeout' };
		return { status: 'ok', value: value as T };
	} catch (error) {
		if (externalSignal?.aborted) return { status: 'cancelled' };
		if (timedOut || controller.signal.aborted) return { status: 'timeout' };
		return { status: 'error', error };
	} finally {
		clearTimeout(timer);
		externalSignal?.removeEventListener('abort', onExternalAbort);
	}
}

export function isHealthDegraded(health: Health): boolean {
	return health.status !== 'ok' || health.clickhouse !== 'ok' || !health.schema_ready;
}

/**
 * True when a health response is enough evidence that the process was
 * restarted: uptime dropped sharply, or is below what the old process would
 * report at this elapsed time. An observed outage alone is never enough: an
 * old process that answers again after a network blip must not be mistaken
 * for the new process.
 */
export function restartDetected(
	previousUptimeSeconds: number,
	uptimeSeconds: number,
	elapsedSeconds: number,
	sawUnavailable = false,
	options: {
		toleranceSeconds?: number;
		dropSeconds?: number;
		minElapsedSeconds?: number;
	} = {}
): boolean {
	void sawUnavailable;
	const minElapsed = options.minElapsedSeconds ?? RESTART_MIN_ELAPSED_SECONDS;
	if (!Number.isFinite(elapsedSeconds) || elapsedSeconds < minElapsed) return false;
	const tolerance = options.toleranceSeconds ?? RESTART_UPTIME_TOLERANCE_SECONDS;
	const drop = options.dropSeconds ?? RESTART_UPTIME_DROP_SECONDS;
	if (previousUptimeSeconds - uptimeSeconds >= drop) return true;
	return uptimeSeconds < previousUptimeSeconds + elapsedSeconds - tolerance;
}

export interface PollRestartOptions extends PollTiming {
	previousUptimeSeconds: number;
	probe: (signal: AbortSignal) => Promise<HealthProbe>;
	signal?: AbortSignal;
	intervalMs?: number;
	timeoutMs?: number;
	probeTimeoutMs?: number;
	toleranceSeconds?: number;
	dropSeconds?: number;
	minElapsedSeconds?: number;
}

export type RestartPollResult =
	| { outcome: 'restarted'; health: Health; elapsedSeconds: number }
	| { outcome: 'degraded'; health: Health; elapsedSeconds: number }
	| { outcome: 'timeout'; elapsedSeconds: number; lastError?: string }
	| { outcome: 'cancelled' };

/**
 * Poll `/api/v1/health` until the restarted process reports a reset uptime.
 * An old process that is still serving before the restart is never treated as
 * success, even after a transient network failure.
 */
export async function pollRestartHealth(options: PollRestartOptions): Promise<RestartPollResult> {
	const {
		previousUptimeSeconds,
		probe,
		signal,
		intervalMs = RESTART_POLL_INTERVAL_MS,
		timeoutMs = RESTART_POLL_TIMEOUT_MS,
		probeTimeoutMs = RESTART_PROBE_TIMEOUT_MS,
		toleranceSeconds,
		dropSeconds,
		minElapsedSeconds,
		sleep = defaultSleep,
		now = defaultNow
	} = options;
	const baseline = Math.max(0, Number.isFinite(previousUptimeSeconds) ? previousUptimeSeconds : 0);
	const startedAt = now();
	let lastError: string | undefined;

	const elapsedSeconds = (): number => Math.max(0, (now() - startedAt) / 1000);

	for (;;) {
		if (signal?.aborted) return { outcome: 'cancelled' };
		const elapsedBefore = elapsedSeconds();
		const elapsedMsBefore = elapsedBefore * 1000;
		if (elapsedMsBefore >= timeoutMs) {
			return { outcome: 'timeout', elapsedSeconds: elapsedBefore, lastError };
		}

		const remainingMs = Math.max(1, timeoutMs - elapsedMsBefore);
		const attemptMs =
			probeTimeoutMs > 0 ? Math.min(probeTimeoutMs, remainingMs) : remainingMs;
		const attempt = await runAttempt((attemptSignal) => probe(attemptSignal), attemptMs, signal);
		if (attempt.status === 'cancelled') return { outcome: 'cancelled' };

		if (attempt.status === 'ok') {
			const result = attempt.value;
			const elapsed = elapsedSeconds();
			if (result.data) {
				const uptime = result.data.uptime_seconds;
				if (
					typeof uptime === 'number' &&
					Number.isFinite(uptime) &&
					restartDetected(baseline, uptime, elapsed, false, {
						toleranceSeconds,
						dropSeconds,
						minElapsedSeconds
					})
				) {
					return isHealthDegraded(result.data)
						? { outcome: 'degraded', health: result.data, elapsedSeconds: elapsed }
						: { outcome: 'restarted', health: result.data, elapsedSeconds: elapsed };
				}
				if (!result.ok) lastError = result.error ?? '健康检查未通过';
			} else {
				lastError = result.error ?? '无法连接服务';
			}
		} else if (attempt.status === 'timeout') {
			lastError = '健康检查超时';
		} else {
			lastError = errorText(attempt.error);
		}

		const elapsedAfter = elapsedSeconds();
		const remainingAfterMs = timeoutMs - elapsedAfter * 1000;
		if (remainingAfterMs <= 0) {
			return { outcome: 'timeout', elapsedSeconds: elapsedAfter, lastError };
		}
		await sleep(Math.min(intervalMs, remainingAfterMs), signal);
		if (signal?.aborted) return { outcome: 'cancelled' };
	}
}

export interface PollOperationOptions extends PollTiming {
	id: string;
	fetchOperation: (id: string, signal: AbortSignal) => Promise<ServiceOperation>;
	signal?: AbortSignal;
	intervalMs?: number;
	timeoutMs?: number;
	requestTimeoutMs?: number;
}

export type OperationPollResult =
	| { outcome: 'succeeded'; operation: ServiceOperation }
	| { outcome: 'failed'; operation: ServiceOperation; message: string }
	| { outcome: 'not_found'; id: string }
	| { outcome: 'error'; error: unknown }
	| {
			outcome: 'timeout';
			elapsedSeconds: number;
			lastOperation?: ServiceOperation;
			lastError?: unknown;
	  }
	| { outcome: 'cancelled' };

/**
 * Poll a service operation until it succeeds/fails, 404s, is rejected by auth,
 * or exceeds the ~200s budget (the helper reload read timeout is up to 180s).
 * Each request is abortable and tightened to the remaining overall budget.
 */
export async function pollOperation(options: PollOperationOptions): Promise<OperationPollResult> {
	const {
		id,
		fetchOperation,
		signal,
		intervalMs = OPERATION_POLL_INTERVAL_MS,
		timeoutMs = OPERATION_POLL_TIMEOUT_MS,
		requestTimeoutMs = OPERATION_REQUEST_TIMEOUT_MS,
		sleep = defaultSleep,
		now = defaultNow
	} = options;
	const startedAt = now();
	let lastOperation: ServiceOperation | undefined;
	let lastError: unknown;

	const elapsedSeconds = (): number => Math.max(0, (now() - startedAt) / 1000);

	for (;;) {
		if (signal?.aborted) return { outcome: 'cancelled' };
		const elapsedBefore = elapsedSeconds();
		const elapsedMsBefore = elapsedBefore * 1000;
		if (elapsedMsBefore >= timeoutMs) {
			return {
				outcome: 'timeout',
				elapsedSeconds: elapsedBefore,
				lastOperation,
				lastError
			};
		}

		const remainingMs = Math.max(1, timeoutMs - elapsedMsBefore);
		const attemptMs =
			requestTimeoutMs > 0 ? Math.min(requestTimeoutMs, remainingMs) : remainingMs;
		const attempt = await runAttempt(
			(attemptSignal) => fetchOperation(id, attemptSignal),
			attemptMs,
			signal
		);
		if (attempt.status === 'cancelled') return { outcome: 'cancelled' };

		if (attempt.status === 'ok') {
			const operation = attempt.value;
			lastOperation = operation;
			if (operation.status === 'succeeded') {
				return { outcome: 'succeeded', operation };
			}
			if (operation.status === 'failed') {
				return { outcome: 'failed', operation, message: operation.message?.trim() ?? '' };
			}
		} else if (attempt.status === 'timeout') {
			lastError = new Error('操作状态查询超时');
		} else {
			const error = attempt.error;
			if (error instanceof ApiError) {
				if (error.status === 404) return { outcome: 'not_found', id };
				if (error.status === 401 || error.status === 403) {
					return { outcome: 'error', error };
				}
			}
			lastError = error;
		}

		const elapsedAfter = elapsedSeconds();
		const remainingAfterMs = timeoutMs - elapsedAfter * 1000;
		if (remainingAfterMs <= 0) {
			return {
				outcome: 'timeout',
				elapsedSeconds: elapsedAfter,
				lastOperation,
				lastError
			};
		}
		await sleep(Math.min(intervalMs, remainingAfterMs), signal);
		if (signal?.aborted) return { outcome: 'cancelled' };
	}
}

function sanitizeControlText(text: string): string {
	return text
		.replace(/https?:\/\/[^\s"'<>]+/gi, '服务地址')
		.replace(/\bsentinel-control\.socket\b/gi, '服务控制组件')
		.replace(/\b[\w.-]+\.(?:socket|sock)\b/gi, '服务控制通道')
		.replace(
			/\/(?:etc|var|run|usr|opt|srv|home|tmp|root|proc|sys|dev|lib|mnt|media|data)(?:\/[^\s,;:)]*)?/gi,
			'本地路径'
		)
		.replace(/\b[\w.-]+\.(?:conf|sh|service|yaml|yml|toml|json|rules)\b/gi, '配置文件')
		.replace(/\bsystemctl\s+(?:reload\s+|restart\s+)?[\w.@-]+(?:\s+failed)?\b/gi, '系统服务操作失败')
		.replace(/\bsystemctl\b/gi, '系统服务')
		.replace(/\bchronyc\b/gi, '主机时间同步服务')
		.replace(/\b(?:systemd-timesyncd|chronyd?|chrony|ntpsec)\b/gi, '主机时间同步服务')
		.replace(/\btimedatectl\b/gi, '主机时间同步服务')
		.replace(/\bsuricata\b/gi, '检测引擎')
		.replace(/\bclickhouse\b/gi, '数据存储')
		.replace(/\bhelper\b/gi, '服务控制组件')
		.replace(/\bcommand socket\b/gi, '服务控制通道')
		.replace(/\bconnection refused\b/gi, '连接被拒绝')
		.replace(/\bconnection reset by peer\b/gi, '连接被重置')
		.replace(/\bpermission denied\b/gi, '权限不足')
		.replace(/\bno such file or directory\b/gi, '文件或目录不存在')
		.replace(/\bnot found\b/gi, '未找到')
		.replace(/\btimed? out\b|\btimeout\b/gi, '超时')
		.replace(/\b(?:invalid|unexpected|unrecognized|unrecognised)\b/gi, '异常')
		.replace(/\bprotocol\b/gi, '协议')
		.replace(/\bfailed\b|\bfailure\b/gi, '失败')
		.replace(/\berror\b/gi, '错误')
		.replace(/\s+/g, ' ')
		.trim();
}

export function safeControlDetail(raw: string): string | null {
	const cleaned = sanitizeControlText(raw)
		.replace(/^[:：\s]+/, '')
		.replace(/[。.;；\s]+$/, '');
	if (!cleaned || !/[\u4e00-\u9fff]/.test(cleaned)) return null;
	const withoutAllowed = cleaned.replace(
		/\b(?:Sentinel|NTP|HTTP|HTTPS|TLS|URL|CSV|IP|API|TCP|UDP)\b/gi,
		''
	);
	if (/[A-Za-z]{2,}/.test(withoutAllowed)) return null;
	return cleaned;
}

/** Customer-facing failure reason for a service-control operation message. */
export function translateOperationDetail(message: string): string {
	const raw = (message ?? '').replace(/\s+/g, ' ').trim();
	if (!raw) return '';
	if (/cannot connect to\b[^.]*\bcommand socket|command socket\b[^.]*cannot connect/i.test(raw)) {
		return '无法连接检测引擎服务控制通道，请确认服务已启动或联系管理员';
	}
	if (/Suricata command protocol/i.test(raw)) {
		return '检测引擎服务控制协议异常，请稍后重试或联系管理员';
	}
	if (/service control channel is not installed/i.test(raw)) {
		return '服务控制组件未安装或未启动，请联系管理员检查';
	}
	if (/service control channel is not available|service control channel is unavailable/i.test(raw)) {
		return '服务控制组件不可用，请联系管理员检查';
	}
	if (/service control is busy/i.test(raw)) {
		return '服务控制通道正忙（另一项服务操作正在进行），请稍后重试';
	}
	if (/service control closed the connection|service control channel timed out/i.test(raw)) {
		return '服务控制通道未返回响应，请稍后重试';
	}
	return safeControlDetail(raw) ?? '服务控制操作失败，请稍后重试或联系管理员';
}

/** Single-line, bounded Operation `message` for display next to a Chinese prefix. */
export function formatOperationReason(message: string | null | undefined, maxLength = 240): string {
	const raw = (message ?? '').replace(/\s+/g, ' ').trim();
	if (!raw) return '未返回具体原因';
	const translated = translateOperationDetail(raw);
	const chars = Array.from(translated);
	if (chars.length <= maxLength) return translated;
	return `${chars.slice(0, Math.max(1, maxLength - 1)).join('')}…`;
}

/** True for fetch/DOM AbortError shapes and messages caused by cancellation. */
export function isAbortError(error: unknown): boolean {
	if (!error || typeof error !== 'object') return false;
	const candidate = error as { name?: unknown; message?: unknown };
	if (candidate.name === 'AbortError') return true;
	return typeof candidate.message === 'string' && /abort/i.test(candidate.message);
}

/** Chinese description of a service-control API failure. */
export function describeServiceControlError(error: unknown): string {
	if (error instanceof ApiError) {
		switch (error.status) {
			case 401:
				return '登录状态已失效，请重新登录';
			case 403:
				if (error.code === 'csrf_failed') return '凭证已过期，请刷新页面或重新登录';
				return '当前账号无权执行服务控制操作（仅管理员）';
			case 404:
				return '操作记录不存在（服务可能已重启或记录已过期）。';
			case 409:
				return '另一个服务操作、规则更新或升级正在进行，请等待完成后再试。';
			case 429: {
				const wait = error.retryAfterSeconds;
				return wait !== undefined && wait > 0
					? `操作过于频繁，请 ${wait} 秒后再试。`
					: '操作过于频繁，请稍后再试。';
			}
			case 503: {
				const detail = error.detail || '';
				if (/service control channel is not installed/i.test(detail)) {
					return '服务控制组件不可用：服务控制组件可能未安装或未启动，请联系管理员检查。';
				}
				const translated = detail ? translateOperationDetail(detail) : '';
				return `服务控制组件不可用：${
					translated && translated !== '服务控制操作失败，请稍后重试或联系管理员'
						? translated
						: '服务控制组件可能未安装或未启动，请联系管理员检查。'
				}`;
			}
			default: {
				const detail = safeControlDetail(error.detail || '');
				return detail ? `服务控制操作失败：${detail}` : '服务控制操作失败，请稍后重试。';
			}
		}
	}
	if (error instanceof Error) {
		return '无法连接服务，请确认服务已启动或联系管理员。';
	}
	return '请求失败，请稍后重试。';
}

/** Description of a POST failure, including client-side timeout/abort states. */
export function describeServiceControlPostError(
	error: unknown,
	options: { timedOut?: boolean; cancelled?: boolean } = {}
): string {
	if (options.cancelled) return '已取消。';
	if (options.timedOut || isAbortError(error)) {
		return `请求超时（超过 ${Math.round(SERVICE_POST_TIMEOUT_MS / 1000)} 秒未响应），服务可能未受理；请稍后刷新确认服务状态。`;
	}
	return describeServiceControlError(error);
}

/** Message after the user cancels a pending service-control POST. */
export function serviceControlCancelledMessage(action: 'restart' | 'reload'): string {
	const label = action === 'restart' ? '重启' : '重载';
	return `已取消${label}操作（尚未确认服务已受理），请稍后刷新确认服务状态。`;
}

/** Message for a restart that never showed a reset/healthy process. */
export function restartTimeoutMessage(elapsedSeconds: number): string {
	const seconds = Math.max(1, Math.round(elapsedSeconds));
	return `等待 Sentinel 服务恢复超时（约 ${seconds} 秒）。服务可能未完成重启，请稍后手动刷新页面确认，或联系管理员查看服务日志；检测引擎会继续按现有配置运行。`;
}

/** Message for a restarted process whose health check is still degraded. */
export function degradedRestartMessage(health: Health): string {
	const detail = health.clickhouse !== 'ok' ? '数据存储尚未就绪' : '基础组件尚未就绪';
	return `服务已重启，但健康检查未通过（${detail}）。请稍后手动刷新页面确认，或联系管理员查看服务日志。`;
}

/** Restart success text that does not over-claim a settings refresh. */
export function restartSuccessMessage(refreshed: boolean): string {
	return refreshed
		? '服务已重启。已刷新设置数据。'
		: '服务已重启；刷新设置数据失败，请稍后手动刷新。';
}
