import {
	ApiError,
	describeApiError,
	type Health,
	type HealthProbe,
	type NtpApplyResponse,
	type NtpResyncResponse,
	type ServiceOperation,
	type SettingsApplyResult,
	type SettingsImportRequest,
	type SettingsPatch,
	type SettingsSummary,
	type SettingsVersionItem,
	type SettingsVersionList,
	type SyslogTestResult
} from '../api/client';
import {
	errorFieldErrors,
	sanitizeSettingsDetail,
	settingsErrorMessage,
	settingsFieldKeyForError,
	translateValidationDetail,
	type SettingsErrorContext
} from '../settings/model';
import { describeNtpError, translateNtpControlError } from '../ntp/ntp';
import {
	OPERATION_POLL_INTERVAL_MS,
	OPERATION_POLL_TIMEOUT_MS,
	OPERATION_REQUEST_TIMEOUT_MS,
	RESTART_POLL_INTERVAL_MS,
	RESTART_POLL_TIMEOUT_MS,
	RESTART_PROBE_TIMEOUT_MS,
	RESTART_UPTIME_TOLERANCE_SECONDS,
	cancellableSleep,
	degradedRestartMessage,
	describeServiceControlError,
	formatOperationReason,
	isHealthDegraded,
	pollOperation,
	pollRestartHealth,
	restartDetected,
	restartTimeoutMessage,
	safeControlDetail
} from '../system/control';
import {
	CONFIG_KEY,
	CONFIG_PATCH_OP,
	CONFIG_REPLACE_OP,
	applyBumpRevision,
	applyRemoveItems,
	applySetGlobalNotice,
	applySetProgress,
	applySetRestartWatch,
	applySetSaveState,
	applySetSummary,
	applyUpdateItem,
	isBusySaveState
} from './queue-core';
import type {
	GlobalNotice,
	ItemError,
	LocateTarget,
	PendingItem,
	PendingState,
	RestartWatch,
	SaveOutcome,
	SaveRunSummary,
	SaveStage,
	SaveState
} from './types';

export const RESTART_KEY = 'service:restart';

export const SAVE_STAGES: readonly SaveStage[] = [
	'validate',
	'business',
	'config',
	'restart',
	'post-config',
	'rule-tasks',
	'credentials',
	'done'
];

export const STAGE_LABELS: Record<SaveStage, string> = {
	validate: '校验更改',
	business: '业务写入',
	config: '写入并应用配置',
	restart: '重启服务',
	'post-config': '配置后动作',
	'rule-tasks': '规则任务',
	credentials: '一次性凭据',
	done: '完成'
};

export const RESTART_OUTAGE_NOTE =
	'服务重启期间，本页面与接口可能短暂不可用（通常数十秒，最长约 90 秒），请勿关闭页面。';

export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_RETRY_DELAY_MS = 1000;
export const DEFAULT_THROTTLE_MAX_WAIT_SECONDS = 30;
export const DEFAULT_RESTART_UNKNOWN_GRACE_MS = 3000;
export const DEFAULT_RESTART_UNKNOWN_GRACE_POLL_MS = 400;
export const NEEDS_RESTART_UNKNOWN_WARNING =
	'配置已应用，但暂时无法确认是否需要重启；如功能未生效请稍后手动重启服务。';

export interface ExecutorApi {
	getSettings(): Promise<SettingsSummary>;
	patchSettings(patch: SettingsPatch): Promise<SettingsSummary>;
	applySettings(options?: { regenerate?: boolean }): Promise<SettingsApplyResult>;
	importSettings(request: SettingsImportRequest): Promise<SettingsApplyResult>;
	rollbackSettings(version: number): Promise<SettingsApplyResult>;
	listSettingsVersions(options?: { limit?: number }): Promise<SettingsVersionList>;
	restartSentinel(options?: { signal?: AbortSignal }): Promise<ServiceOperation>;
	getServiceOperation(
		id: string,
		options?: { signal?: AbortSignal }
	): Promise<ServiceOperation>;
	probeHealth(options?: { signal?: AbortSignal }): Promise<HealthProbe>;
	testSyslog(): Promise<SyslogTestResult>;
	applyNtpToHost(): Promise<NtpApplyResponse>;
	resyncNtp(): Promise<NtpResyncResponse>;
	reloadSuricataRules(options?: { signal?: AbortSignal }): Promise<ServiceOperation>;
}

export interface ExecutorStageContext {
	state: PendingState;
	options: ExecutorOptions;
	now: number;
}

export interface ActionHandlerContext extends ExecutorStageContext {
	item: PendingItem;
	api: ExecutorApi;
}

export interface ActionHandlerResult {
	message?: string;
	detail?: string;
	bumpRevisions?: string[];
}

/**
 * Extension point for future domains (alert actions, asset edits, users,
 * tokens, rule tasks). Built-in post-config actions run first; an op without a
 * built-in handler is looked up here and executed sequentially in queue order.
 * A handler owns its own network calls and error translation; the executor
 * still records running/succeeded/failed state and stops on auth/CSRF/offline
 * failures.
 */
export type ActionHandler = (
	context: ActionHandlerContext
) => Promise<ActionHandlerResult | void>;

export interface ExecutorOptions {
	api: ExecutorApi;
	state: PendingState;
	now?: () => number;
	sleep?: (ms: number) => Promise<void>;
	/** Browser connectivity probe; returns undefined when unknown. */
	isOnline?: () => boolean | undefined;
	/** Silent session re-read after restart (never sets loading). */
	refreshSession?: () => Promise<void>;
	/**
	 * Optional business-write stage (alert/asset/user/token writes in later
	 * slices). Runs after validation and before config; the default is a no-op.
	 */
	businessStage?: (context: ExecutorStageContext) => Promise<void>;
	/**
	 * Empty placeholder stages kept in the fixed order for later slices:
	 * `rule-tasks` (long-running rule 202 tasks) and `credentials`
	 * (one-time secret/token display). They run after post-config actions.
	 */
	ruleTasksStage?: (context: ExecutorStageContext) => Promise<void>;
	credentialsStage?: (context: ExecutorStageContext) => Promise<void>;
	/** Additional post-config action handlers keyed by `item.op`. */
	actionHandlers?: Record<string, ActionHandler>;
	maxRetries?: number;
	retryDelayMs?: number;
	throttleMaxWaitSeconds?: number;
	restartTimeoutMs?: number;
	restartPollIntervalMs?: number;
	restartProbeTimeoutMs?: number;
	/** Per-probe timeout for standalone health probes (default 5000ms). */
	probeTimeoutMs?: number;
	/** Grace window to observe health after an unknown restart POST result. */
	restartUnknownGraceMs?: number;
	restartUnknownGracePollMs?: number;
	operationTimeoutMs?: number;
	operationPollIntervalMs?: number;
	operationRequestTimeoutMs?: number;
	/** Carried outcomes when continuing after a restart timeout. */
	initialOutcomes?: SaveOutcome[];
	initialApplyResult?: SettingsApplyResult | null;
}

export type RetryClass =
	| 'auth'
	| 'csrf'
	| 'rate_limited'
	| 'validation'
	| 'conflict'
	| 'not_found'
	| 'server'
	| 'network'
	| 'client';

/** Pure failure classification shared by config, restart and action stages. */
export function classifyRetry(error: unknown): RetryClass {
	if (error instanceof ApiError) {
		if (error.status === 401) return 'auth';
		if (error.status === 403 && error.code === 'csrf_failed') return 'csrf';
		if (error.status === 429) return 'rate_limited';
		if (error.status === 400 || error.status === 422) return 'validation';
		if (error.status === 409) return 'conflict';
		if (error.status === 404) return 'not_found';
		if (error.status >= 500) return 'server';
		return 'client';
	}
	return 'network';
}

/**
 * Reusable predicate for future delete domains: a 404 from a delete/remove op
 * means the target is already gone, so the item succeeded.
 */
export function isDeleteOp(op: string): boolean {
	const segments = op.toLowerCase().split(/[.:/_-]+/);
	return segments.some((segment) => segment === 'delete' || segment === 'remove');
}

/** True once session state was reset/cleared after `epoch` was captured. */
export function isResetEpochStale(
	state: Pick<PendingState, 'resetEpoch'>,
	epoch: number
): boolean {
	return state.resetEpoch !== epoch;
}

function codeForClass(cls: RetryClass): string {
	switch (cls) {
		case 'auth':
			return 'unauthorized';
		case 'csrf':
			return 'csrf_failed';
		case 'rate_limited':
			return 'rate_limited';
		case 'validation':
			return 'validation';
		case 'conflict':
			return 'conflict';
		case 'not_found':
			return 'not_found';
		case 'server':
			return 'server_error';
		case 'network':
			return 'network';
		default:
			return 'request_failed';
	}
}

function retryableFor(cls: RetryClass): boolean {
	return cls === 'conflict' || cls === 'rate_limited' || cls === 'server' || cls === 'network';
}

function cleanDetail(text: string | null | undefined): string | undefined {
	if (!text) return undefined;
	const cleaned = safeControlDetail(text);
	return cleaned ?? undefined;
}

function safeErrorDetail(error: unknown): string | undefined {
	if (error instanceof ApiError) return cleanDetail(error.detail || undefined);
	return undefined;
}

interface GlobalStop {
	kind: 'auth' | 'csrf' | 'network';
	notice: GlobalNotice;
	message: string;
	detail?: string;
	code: string;
	retryable: boolean;
}

const STOP_MESSAGES: Record<GlobalStop['kind'], string> = {
	auth: '登录已过期，请重新登录后继续保存',
	csrf: '页面安全校验已失效，请刷新页面后重试',
	network: '网络不可用，请恢复网络后重试保存'
};

function createGlobalStop(kind: GlobalStop['kind'], error?: unknown): GlobalStop {
	const message = STOP_MESSAGES[kind];
	const detail = safeErrorDetail(error);
	const notice: GlobalNotice = { kind, message };
	if (detail) notice.detail = detail;
	return {
		kind,
		notice,
		message,
		detail,
		code:
			kind === 'auth'
				? 'auth'
				: kind === 'csrf'
					? 'csrf_failed'
					: 'network_unavailable',
		retryable: kind === 'network'
	};
}

interface DescribedError {
	error: ItemError;
	fieldKey?: string;
}

function buildSettingsError(error: unknown, context: SettingsErrorContext): DescribedError {
	const cls = classifyRetry(error);
	const rawField = error instanceof ApiError ? error.field : undefined;
	const fieldErrors = errorFieldErrors(error);
	let fieldKey: string | undefined = rawField
		? (settingsFieldKeyForError(rawField) ?? undefined)
		: Object.keys(fieldErrors)[0];
	let message: string;
	let detail: string | undefined;

	if (error instanceof ApiError && error.status === 422) {
		const translated = translateValidationDetail(error.detail || error.message || '');
		message = `校验失败：${translated}`;
		detail = cleanDetail(translated);
	} else {
		message = settingsErrorMessage(error, context);
		if (error instanceof ApiError && (error.status === 400 || error.status === 422)) {
			detail = cleanDetail(translateValidationDetail(error.detail || error.message || ''));
		} else if (fieldKey && fieldErrors[fieldKey]) {
			detail = cleanDetail(fieldErrors[fieldKey]);
		} else {
			detail = safeErrorDetail(error);
		}
	}
	if (!fieldKey) {
		const keys = Object.keys(fieldErrors);
		if (keys.length > 0) fieldKey = keys[0];
	}
	const itemError: ItemError = {
		message,
		code: codeForClass(cls),
		retryable: retryableFor(cls)
	};
	if (detail) itemError.detail = detail;
	if (rawField) itemError.field = rawField;
	return { error: itemError, fieldKey };
}

function buildNtpError(error: unknown): ItemError {
	const cls = classifyRetry(error);
	const itemError: ItemError = {
		message: describeNtpError(error),
		code: codeForClass(cls),
		retryable: retryableFor(cls)
	};
	const detail = safeErrorDetail(error);
	if (detail) itemError.detail = detail;
	return itemError;
}

function buildServiceActionError(error: unknown): ItemError {
	const cls = classifyRetry(error);
	const itemError: ItemError = {
		message: describeServiceControlError(error),
		code: codeForClass(cls),
		retryable: retryableFor(cls)
	};
	const detail = safeErrorDetail(error);
	if (detail) itemError.detail = detail;
	return itemError;
}

function rateLimitError(error: unknown): ItemError {
	const wait = error instanceof ApiError ? error.retryAfterSeconds : undefined;
	const message =
		wait !== undefined && wait > 0
			? `操作过于频繁，请 ${wait} 秒后再试。`
			: '操作过于频繁，请稍后再试。';
	return { message, code: 'rate_limited', retryable: true };
}

interface RuntimeContext {
	state: PendingState;
	options: ExecutorOptions;
	api: ExecutorApi;
	now: () => number;
	sleep: (ms: number) => Promise<void>;
	maxRetries: number;
	retryDelayMs: number;
	throttleMaxWaitSeconds: number;
	restartTimeoutMs: number;
	restartPollIntervalMs: number;
	restartProbeTimeoutMs: number;
	probeTimeoutMs: number;
	restartUnknownGraceMs: number;
	restartUnknownGracePollMs: number;
	operationTimeoutMs: number;
	operationPollIntervalMs: number;
	operationRequestTimeoutMs: number;
	isOnline?: () => boolean | undefined;
}

function createRuntime(options: ExecutorOptions): RuntimeContext {
	return {
		state: options.state,
		options,
		api: options.api,
		now: options.now ?? (() => Date.now()),
		sleep: options.sleep ?? ((ms) => cancellableSleep(ms)),
		maxRetries: options.maxRetries ?? DEFAULT_MAX_RETRIES,
		retryDelayMs: options.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS,
		throttleMaxWaitSeconds:
			options.throttleMaxWaitSeconds ?? DEFAULT_THROTTLE_MAX_WAIT_SECONDS,
		restartTimeoutMs: options.restartTimeoutMs ?? RESTART_POLL_TIMEOUT_MS,
		restartPollIntervalMs: options.restartPollIntervalMs ?? RESTART_POLL_INTERVAL_MS,
		restartProbeTimeoutMs: options.restartProbeTimeoutMs ?? RESTART_PROBE_TIMEOUT_MS,
		probeTimeoutMs: options.probeTimeoutMs ?? RESTART_PROBE_TIMEOUT_MS,
		restartUnknownGraceMs:
			options.restartUnknownGraceMs ?? DEFAULT_RESTART_UNKNOWN_GRACE_MS,
		restartUnknownGracePollMs:
			options.restartUnknownGracePollMs ?? DEFAULT_RESTART_UNKNOWN_GRACE_POLL_MS,
		operationTimeoutMs: options.operationTimeoutMs ?? OPERATION_POLL_TIMEOUT_MS,
		operationPollIntervalMs: options.operationPollIntervalMs ?? OPERATION_POLL_INTERVAL_MS,
		operationRequestTimeoutMs:
			options.operationRequestTimeoutMs ?? OPERATION_REQUEST_TIMEOUT_MS,
		isOnline: options.isOnline
	};
}

/**
 * Standalone health probe bounded by a timeout. Aborts the request signal and
 * always resolves to a down result instead of hanging callers indefinitely.
 */
function probeHealthWithTimeout(ctx: RuntimeContext): Promise<HealthProbe> {
	const controller = new AbortController();
	const timeoutMs = Math.max(1, ctx.probeTimeoutMs);
	return new Promise<HealthProbe>((resolve) => {
		let settled = false;
		let timer: ReturnType<typeof setTimeout> | undefined;
		const finish = (probe: HealthProbe): void => {
			if (settled) return;
			settled = true;
			if (timer !== undefined) {
				clearTimeout(timer);
				timer = undefined;
			}
			resolve(probe);
		};
		timer = setTimeout(() => {
			controller.abort();
			finish({ ok: false, status: null, error: '健康检查超时' });
		}, timeoutMs);
		try {
			void ctx.api.probeHealth({ signal: controller.signal }).then(
				(probe) => finish(probe),
				() => finish({ ok: false, status: null, error: '无法连接服务' })
			);
		} catch {
			finish({ ok: false, status: null, error: '无法连接服务' });
		}
	});
}

function stopForError(ctx: RuntimeContext, error: unknown): GlobalStop | null {
	const cls = classifyRetry(error);
	if (cls === 'auth') return createGlobalStop('auth', error);
	if (cls === 'csrf') return createGlobalStop('csrf', error);
	if (cls === 'network' && ctx.isOnline?.() === false) {
		return createGlobalStop('network', error);
	}
	return null;
}

function authStopForError(error: unknown): GlobalStop | null {
	const cls = classifyRetry(error);
	if (cls === 'auth') return createGlobalStop('auth', error);
	if (cls === 'csrf') return createGlobalStop('csrf', error);
	return null;
}

interface Baseline {
	latestVersion: number | null;
	appliedVersion: number | null;
}

type VerifyResult<T> =
	| { kind: 'applied'; value: T; warning?: string }
	| { kind: 'rejected'; error: ItemError; fieldKey?: string }
	| { kind: 'none' }
	| { kind: 'stop'; stop: GlobalStop };

type RetryResult<T> =
	| { kind: 'ok'; value: T; verified?: boolean; deleted?: boolean; warning?: string }
	| { kind: 'failed'; error: ItemError; fieldKey?: string }
	| { kind: 'stop'; stop: GlobalStop };

interface RetryPolicy<T> {
	attempt: () => Promise<T>;
	describeError: (error: unknown) => DescribedError;
	resultUnknown?: boolean;
	verify?: (baseline: Baseline) => Promise<VerifyResult<T>>;
	baseline?: Baseline;
	deleteOp?: boolean;
}

async function runWithRetry<T>(
	ctx: RuntimeContext,
	policy: RetryPolicy<T>
): Promise<RetryResult<T>> {
	let retries = 0;
	let rateLimitRetried = false;

	for (;;) {
		try {
			const value = await policy.attempt();
			return { kind: 'ok', value };
		} catch (error) {
			const cls = classifyRetry(error);
			if (policy.deleteOp && cls === 'not_found') {
				return { kind: 'ok', value: undefined as T, deleted: true };
			}
			const stop = stopForError(ctx, error);
			if (stop) return { kind: 'stop', stop };

			if (cls === 'rate_limited') {
				const wait = error instanceof ApiError ? error.retryAfterSeconds : undefined;
				if (
					!rateLimitRetried &&
					wait !== undefined &&
					wait <= ctx.throttleMaxWaitSeconds
				) {
					rateLimitRetried = true;
					await ctx.sleep(Math.max(0, wait * 1000));
					continue;
				}
				return { kind: 'failed', error: rateLimitError(error) };
			}

			if (
				policy.resultUnknown &&
				(cls === 'server' || cls === 'network') &&
				policy.verify
			) {
				const verified = await policy.verify(
					policy.baseline ?? { latestVersion: null, appliedVersion: null }
				);
				if (verified.kind === 'stop') return { kind: 'stop', stop: verified.stop };
				if (verified.kind === 'applied') {
					return {
						kind: 'ok',
						value: verified.value,
						verified: true,
						warning: verified.warning
					};
				}
				if (verified.kind === 'rejected') {
					return {
						kind: 'failed',
						error: verified.error,
						fieldKey: verified.fieldKey
					};
				}
			}

			const transient = cls === 'server' || cls === 'network';
			if (transient && retries < ctx.maxRetries) {
				if (cls === 'network' && ctx.isOnline?.() === false) {
					return { kind: 'stop', stop: createGlobalStop('network', error) };
				}
				retries += 1;
				await ctx.sleep(ctx.retryDelayMs * retries);
				continue;
			}
			if (cls === 'network') {
				return { kind: 'stop', stop: createGlobalStop('network', error) };
			}
			const described = policy.describeError(error);
			return { kind: 'failed', error: described.error, fieldKey: described.fieldKey };
		}
	}
}

function syntheticApplyResult(
	settings: SettingsSummary | null,
	version: number | null,
	versionItem?: SettingsVersionItem,
	warning?: string
): SettingsApplyResult {
	const resolved =
		version ?? (settings && typeof settings.applied_version === 'number' ? settings.applied_version : null);
	const baseMessage = resolved !== null ? `配置已应用（版本 v${resolved}）` : '配置已应用';
	const message = warning ? `${baseMessage}；${warning}` : baseMessage;
	return {
		applied_runtime: [],
		diff: versionItem?.diff ?? settings?.diff ?? '',
		draft_pending: settings?.draft_pending ?? false,
		drift: settings?.drift ?? false,
		drift_files: settings?.drift_files ?? [],
		files: versionItem?.files ?? [],
		message,
		needs_restart: settings?.needs_restart ?? [],
		source_version: versionItem?.source_version ?? null,
		status: 'applied',
		version: resolved ?? 0
	};
}

/** Keep structured display fields; sanitize only free-text message fields. */
function sanitizeApplyResult(result: SettingsApplyResult): SettingsApplyResult {
	const fallback = result.version ? `配置已应用（版本 v${result.version}）` : '配置已应用';
	return {
		...result,
		message: cleanDetail(result.message) ?? fallback
	};
}

function rejectedVersionError(version: SettingsVersionItem): DescribedError {
	const raw = (version.status_message ?? '').trim();
	let detail = raw ? (sanitizeSettingsDetail(raw) ?? undefined) : undefined;
	if (!detail && /^ntp_[a-z_]+/i.test(raw)) {
		detail = cleanDetail(translateNtpControlError(raw));
	}
	const rawField = /^([a-z][a-z0-9_.]*)\s*:/.exec(raw)?.[1];
	const fieldKey = rawField
		? (settingsFieldKeyForError(rawField) ?? undefined)
		: undefined;
	const fallback = '应用配置失败，已保留草稿。';
	const error: ItemError = {
		message: detail ? `应用配置失败：${detail}` : fallback,
		code: 'apply_rejected',
		retryable: true,
		stage: 'config'
	};
	if (detail) error.detail = detail;
	if (rawField) error.field = rawField;
	return { error, fieldKey };
}

async function readBaseline(ctx: RuntimeContext): Promise<Baseline> {
	let latestVersion: number | null = null;
	try {
		const versions = await ctx.api.listSettingsVersions({ limit: 1 });
		const first = versions.items?.[0];
		if (first && typeof first.version === 'number') latestVersion = first.version;
	} catch {
		latestVersion = null;
	}
	let appliedVersion: number | null = null;
	if (latestVersion === null) {
		try {
			const settings = await ctx.api.getSettings();
			if (typeof settings.applied_version === 'number') {
				appliedVersion = settings.applied_version;
			}
		} catch {
			appliedVersion = null;
		}
	}
	return { latestVersion, appliedVersion };
}

async function fetchSettingsForVerify(
	ctx: RuntimeContext
): Promise<{ settings: SettingsSummary | null; warning?: string; stop?: GlobalStop }> {
	for (let attempt = 0; attempt < 2; attempt += 1) {
		try {
			const settings = await ctx.api.getSettings();
			return { settings };
		} catch (error) {
			const stop = stopForError(ctx, error);
			if (stop) return { settings: null, stop };
		}
	}
	return { settings: null, warning: NEEDS_RESTART_UNKNOWN_WARNING };
}

async function verifyAppliedResult(
	ctx: RuntimeContext,
	baseline: Baseline
): Promise<VerifyResult<SettingsApplyResult>> {
	// With no version-list baseline, only an increased applied_version proves
	// this apply succeeded. Never treat pre-existing historical versions as proof.
	if (baseline.latestVersion === null) {
		if (baseline.appliedVersion === null) return { kind: 'none' };
		let settings: SettingsSummary;
		try {
			settings = await ctx.api.getSettings();
		} catch (error) {
			const stop = stopForError(ctx, error);
			if (stop) return { kind: 'stop', stop };
			return { kind: 'none' };
		}
		const applied =
			typeof settings.applied_version === 'number' ? settings.applied_version : null;
		if (applied !== null && applied > baseline.appliedVersion) {
			return { kind: 'applied', value: syntheticApplyResult(settings, applied) };
		}
		return { kind: 'none' };
	}

	let items: SettingsVersionItem[] | null = null;
	try {
		const versions = await ctx.api.listSettingsVersions({ limit: 10 });
		items = versions.items ?? [];
	} catch (error) {
		const stop = stopForError(ctx, error);
		if (stop) return { kind: 'stop', stop };
	}

	if (items !== null) {
		const sorted = [...items].sort(
			(left, right) => (right.version ?? 0) - (left.version ?? 0)
		);
		const candidates = sorted.filter(
			(item) => (item.version ?? 0) > (baseline.latestVersion as number)
		);
		if (candidates.length === 0) return { kind: 'none' };
		const highest = candidates[0];
		if (highest?.status === 'rejected') {
			const rejected = rejectedVersionError(highest);
			return {
				kind: 'rejected',
				error: rejected.error,
				fieldKey: rejected.fieldKey
			};
		}
		const applied =
			highest?.status === 'applied'
				? highest
				: candidates.find((item) => item.status === 'applied');
		if (!applied) return { kind: 'none' };
		const fetched = await fetchSettingsForVerify(ctx);
		if (fetched.stop) return { kind: 'stop', stop: fetched.stop };
		return {
			kind: 'applied',
			value: syntheticApplyResult(
				fetched.settings,
				applied.version,
				applied,
				fetched.warning
			),
			warning: fetched.warning
		};
	}

	// Version list failed; fall back to an increased applied_version only.
	try {
		const settings = await ctx.api.getSettings();
		const applied =
			typeof settings.applied_version === 'number' ? settings.applied_version : null;
		if (applied !== null && applied > baseline.latestVersion) {
			return { kind: 'applied', value: syntheticApplyResult(settings, applied) };
		}
	} catch (error) {
		const stop = stopForError(ctx, error);
		if (stop) return { kind: 'stop', stop };
	}
	return { kind: 'none' };
}

function markRunning(
	ctx: RuntimeContext,
	item: PendingItem,
	stage: SaveStage,
	stageLabelOverride?: string
): void {
	applyUpdateItem(ctx.state, item.id, {
		status: 'running',
		attempts: item.attempts + 1,
		error: null,
		updatedAt: ctx.now()
	});
	applySetProgress(ctx.state, {
		stage,
		stageLabel: stageLabelOverride ?? STAGE_LABELS[stage],
		currentItemId: item.id,
		currentLabel: item.summary
	});
}

function markSucceeded(
	ctx: RuntimeContext,
	item: PendingItem,
	message: string,
	outcomes: SaveOutcome[],
	detail?: string
): SaveOutcome {
	const outcome: SaveOutcome = {
		key: item.key,
		summary: item.summary,
		status: 'succeeded',
		message
	};
	if (detail) outcome.detail = detail;
	applyUpdateItem(ctx.state, item.id, {
		status: 'succeeded',
		error: null,
		operation: null,
		updatedAt: ctx.now()
	});
	applyRemoveItems(ctx.state, [item.id]);
	outcomes.push(outcome);
	return outcome;
}

function markFailed(
	ctx: RuntimeContext,
	item: PendingItem,
	error: ItemError,
	stage: SaveStage,
	outcomes: SaveOutcome[]
): void {
	const full: ItemError = { ...error, stage: error.stage ?? stage };
	applyUpdateItem(ctx.state, item.id, {
		status: 'failed',
		error: full,
		operation: null,
		updatedAt: ctx.now()
	});
	const outcome: SaveOutcome = {
		key: item.key,
		summary: item.summary,
		status: 'failed',
		message: full.message
	};
	if (full.detail) outcome.detail = full.detail;
	outcomes.push(outcome);
}

function markBlocked(
	ctx: RuntimeContext,
	item: PendingItem,
	reason: string,
	stage: SaveStage,
	outcomes: SaveOutcome[],
	code = 'dependency_blocked'
): void {
	const error: ItemError = { message: reason, code, stage };
	applyUpdateItem(ctx.state, item.id, {
		status: 'blocked',
		error,
		operation: null,
		updatedAt: ctx.now()
	});
	outcomes.push({
		key: item.key,
		summary: item.summary,
		status: 'blocked',
		message: reason
	});
}

function applyStop(
	ctx: RuntimeContext,
	stop: GlobalStop,
	item: PendingItem,
	stage: SaveStage,
	outcomes: SaveOutcome[]
): void {
	const error: ItemError = {
		message: stop.message,
		detail: stop.detail,
		code: stop.code,
		retryable: stop.retryable,
		stage
	};
	applyUpdateItem(ctx.state, item.id, {
		status: 'failed',
		error,
		operation: null,
		updatedAt: ctx.now()
	});
	const outcome: SaveOutcome = {
		key: item.key,
		summary: item.summary,
		status: 'failed',
		message: stop.message
	};
	if (stop.detail) outcome.detail = stop.detail;
	outcomes.push(outcome);
	applySetGlobalNotice(ctx.state, stop.notice);
}

interface QueueValidationFailure {
	item: PendingItem;
	error: ItemError;
	target?: LocateTarget;
}

function payloadValidation(item: PendingItem): string[] {
	if (item.op === CONFIG_PATCH_OP) {
		const patch = item.payload?.patch;
		if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
			return ['缺少写入配置所需的内容'];
		}
		return [];
	}
	if (item.op === CONFIG_REPLACE_OP) {
		const payload = item.payload ?? {};
		const kind = payload.kind;
		if (kind === 'import') {
			const request = payload.importRequest as SettingsImportRequest | undefined;
			if (
				!request ||
				typeof request !== 'object' ||
				typeof request.config_toml !== 'string'
			) {
				return ['导入配置缺少有效的配置内容'];
			}
			return [];
		}
		if (kind === 'rollback') {
			const version = payload.version;
			if (
				typeof version !== 'number' ||
				!Number.isInteger(version) ||
				version < 1
			) {
				return ['回滚配置缺少版本号'];
			}
			return [];
		}
		if (kind === 'regenerate') return [];
		return ['不支持的整份替换方式'];
	}
	return [];
}

function validateQueue(ctx: RuntimeContext): QueueValidationFailure[] {
	const state = ctx.state;
	const candidates = state.items.filter(
		(item) => item.status === 'staged' || item.status === 'failed'
	);
	const configItems = candidates.filter((item) => item.key === CONFIG_KEY);
	const hasPatch = configItems.some((item) => item.op === CONFIG_PATCH_OP);
	const hasReplace = configItems.some((item) => item.op === CONFIG_REPLACE_OP);
	const knownOps = new Set<string>([
		CONFIG_PATCH_OP,
		CONFIG_REPLACE_OP,
		'service.restart',
		'rules.reload',
		'ntp.push',
		'ntp.resync',
		'syslog.test',
		...Object.keys(ctx.options.actionHandlers ?? {})
	]);
	const failures: QueueValidationFailure[] = [];

	for (const item of candidates) {
		const reasons: string[] = [];
		const validation = item.validation ?? [];
		for (const issue of validation) {
			if (issue.message) reasons.push(issue.message);
		}
		let field: string | undefined;
		let extraTarget: LocateTarget | undefined;
		const fieldIssue = validation.find((issue) => issue.field);
		if (fieldIssue?.field) field = fieldIssue.field;
		const targetIssue = validation.find((issue) => issue.target);
		if (targetIssue?.target) extraTarget = { ...targetIssue.target };

		if (!knownOps.has(item.op)) reasons.push('不支持的待保存操作');
		if (
			hasPatch &&
			hasReplace &&
			(item.op === CONFIG_PATCH_OP || item.op === CONFIG_REPLACE_OP)
		) {
			reasons.push('不能同时保存字段修改和整份替换，请保留其中一种方式');
			extraTarget = extraTarget ?? { tab: 'config' };
		}
		reasons.push(...payloadValidation(item));

		if (reasons.length === 0) continue;
		const unique = Array.from(new Set(reasons));
		const mergedTarget: LocateTarget = { ...(item.target ?? {}), ...(extraTarget ?? {}) };
		if (field && !mergedTarget.field) mergedTarget.field = field;
		if (field && !extraTarget?.tab) mergedTarget.tab = 'config';
		if (item.key === CONFIG_KEY && hasPatch && hasReplace) mergedTarget.tab = 'config';

		const error: ItemError = {
			message: `校验未通过：${unique.join('；')}`,
			detail: unique.join('；'),
			code: 'local_validation',
			retryable: false,
			stage: 'validate'
		};
		if (field) error.field = field;
		failures.push({ item, error, target: mergedTarget });
	}
	return failures;
}

interface ConfigStageResult {
	stopped: boolean;
	failed: boolean;
	applyResult: SettingsApplyResult | null;
	needsRestart: string[];
}

function configSuccessMessage(item: PendingItem, result: SettingsApplyResult): string {
	const version = result.version ? `（版本 v${result.version}）` : '';
	if (item.op === CONFIG_REPLACE_OP) {
		const kind = item.payload?.kind;
		if (kind === 'import') return `导入配置已应用${version}`;
		if (kind === 'rollback') return `配置已回滚并应用${version}`;
		return `配置已重新生成并应用${version}`;
	}
	return `配置已应用${version}`;
}

async function processConfigStage(
	ctx: RuntimeContext,
	outcomes: SaveOutcome[],
	keyStatus: Map<string, 'succeeded' | 'failed' | 'blocked'>
): Promise<ConfigStageResult> {
	const state = ctx.state;
	applySetProgress(state, {
		stage: 'config',
		stageLabel: STAGE_LABELS.config,
		currentItemId: null,
		currentLabel: null
	});
	const configItem = state.items.find(
		(item) =>
			item.key === CONFIG_KEY && (item.status === 'staged' || item.status === 'failed')
	);
	if (!configItem) {
		return { stopped: false, failed: false, applyResult: null, needsRestart: [] };
	}

	applySetSaveState(state, 'saving');
	markRunning(ctx, configItem, 'config');
	let result: SettingsApplyResult;
	let resultWarning: string | undefined;

	const fieldTab = (fieldKey?: string): 'config' | 'ntp' => {
		if (fieldKey?.startsWith('ntp_')) return 'ntp';
		const groups = Object.keys(configItem.contributions ?? {});
		if (groups.length > 0 && groups.every((group) => group === 'ntp')) return 'ntp';
		return 'config';
	};

	const failConfig = (described: DescribedError): ConfigStageResult => {
		if (described.fieldKey) {
			applyUpdateItem(state, configItem.id, {
				target: {
					...(configItem.target ?? {}),
					tab: fieldTab(described.fieldKey),
					field: described.fieldKey
				}
			});
		}
		markFailed(ctx, configItem, described.error, 'config', outcomes);
		keyStatus.set(CONFIG_KEY, 'failed');
		return { stopped: false, failed: true, applyResult: null, needsRestart: [] };
	};

	const stopConfig = (stop: GlobalStop): ConfigStageResult => {
		applyStop(ctx, stop, configItem, 'config', outcomes);
		keyStatus.set(CONFIG_KEY, 'failed');
		return { stopped: true, failed: true, applyResult: null, needsRestart: [] };
	};

	if (configItem.op === CONFIG_PATCH_OP) {
		const patch = configItem.payload?.patch as SettingsPatch;
		const patchResult = await runWithRetry<SettingsSummary>(ctx, {
			attempt: () => ctx.api.patchSettings(patch),
			describeError: (error) => buildSettingsError(error, 'patch')
		});
		if (patchResult.kind === 'stop') return stopConfig(patchResult.stop);
		if (patchResult.kind === 'failed') return failConfig(patchResult);

		const baseline = await readBaseline(ctx);
		applySetSaveState(state, 'applying');
		applySetProgress(state, {
			stage: 'config',
			stageLabel: STAGE_LABELS.config,
			currentItemId: configItem.id,
			currentLabel: configItem.summary
		});
		const applyResult = await runWithRetry<SettingsApplyResult>(ctx, {
			attempt: () => ctx.api.applySettings({ regenerate: false }),
			describeError: (error) => buildSettingsError(error, 'apply'),
			resultUnknown: true,
			verify: (current) => verifyAppliedResult(ctx, current),
			baseline
		});
		if (applyResult.kind === 'stop') return stopConfig(applyResult.stop);
		if (applyResult.kind === 'failed') return failConfig(applyResult);
		result = applyResult.value;
		resultWarning = applyResult.warning;
	} else if (configItem.op === CONFIG_REPLACE_OP) {
		const kind = configItem.payload?.kind;
		let context: SettingsErrorContext;
		let attempt: () => Promise<SettingsApplyResult>;
		if (kind === 'import') {
			context = 'import';
			const request = configItem.payload?.importRequest as SettingsImportRequest;
			attempt = () => ctx.api.importSettings(request);
		} else if (kind === 'rollback') {
			context = 'rollback';
			const version = configItem.payload?.version as number;
			attempt = () => ctx.api.rollbackSettings(version);
		} else {
			context = 'apply';
			attempt = () => ctx.api.applySettings({ regenerate: true });
		}
		applySetSaveState(state, 'applying');
		applySetProgress(state, {
			stage: 'config',
			stageLabel: STAGE_LABELS.config,
			currentItemId: configItem.id,
			currentLabel: configItem.summary
		});
		const baseline = await readBaseline(ctx);
		const applyResult = await runWithRetry<SettingsApplyResult>(ctx, {
			attempt,
			describeError: (error) => buildSettingsError(error, context),
			resultUnknown: true,
			verify: (current) => verifyAppliedResult(ctx, current),
			baseline
		});
		if (applyResult.kind === 'stop') return stopConfig(applyResult.stop);
		if (applyResult.kind === 'failed') return failConfig(applyResult);
		result = applyResult.value;
		resultWarning = applyResult.warning;
	} else {
		return failConfig({
			error: {
				message: '不支持的待保存操作',
				code: 'local_validation',
				retryable: false
			}
		});
	}

	applyBumpRevision(state, 'settings');
	applyBumpRevision(state, 'ntp');
	keyStatus.set(CONFIG_KEY, 'succeeded');
	const baseMessage = configSuccessMessage(configItem, result);
	const successMessage = resultWarning
		? `${baseMessage}；${resultWarning}`
		: baseMessage;
	markSucceeded(ctx, configItem, successMessage, outcomes, resultWarning);
	return {
		stopped: false,
		failed: false,
		applyResult: sanitizeApplyResult(result),
		needsRestart: result.needs_restart ?? []
	};
}

function createImplicitRestartItem(ctx: RuntimeContext): PendingItem {
	const stamp = ctx.now();
	return {
		id: `implicit-${RESTART_KEY}-${stamp}`,
		domain: 'service',
		op: 'service.restart',
		key: RESTART_KEY,
		summary: '重启服务使配置生效',
		detail: '配置更改需要重启服务后生效',
		payload: { implicit: true },
		danger: false,
		target: { tab: 'service' },
		dependsOn: [CONFIG_KEY],
		validation: [],
		status: 'staged',
		error: null,
		attempts: 0,
		createdAt: stamp,
		updatedAt: stamp
	};
}

interface RestartPostResultOk {
	kind: 'ok';
	operation: ServiceOperation | null;
	operationText?: string;
}

type RestartPostResult =
	| RestartPostResultOk
	| { kind: 'failed'; error: ItemError }
	| { kind: 'stop'; stop: GlobalStop };

function restartAcceptanceSigns(
	probe: HealthProbe,
	previousUptimeSeconds: number | null,
	elapsedSeconds: number
): boolean {
	if (!probe.data) return true;
	const uptime = probe.data.uptime_seconds;
	if (typeof uptime !== 'number' || !Number.isFinite(uptime)) return true;
	if (previousUptimeSeconds !== null) {
		if (uptime < previousUptimeSeconds - RESTART_UPTIME_TOLERANCE_SECONDS) {
			return true;
		}
		return restartDetected(previousUptimeSeconds, uptime, elapsedSeconds);
	}
	return isHealthDegraded(probe.data) || uptime < 5;
}

async function probeRestartAcceptance(
	ctx: RuntimeContext,
	previousUptimeSeconds: number | null,
	postStartedAt: number
): Promise<{ kind: 'stop'; stop: GlobalStop } | { accepted: boolean }> {
	let probe: HealthProbe;
	try {
		probe = await probeHealthWithTimeout(ctx);
	} catch (error) {
		const stop = stopForError(ctx, error);
		if (stop) return { kind: 'stop', stop };
		return { accepted: true };
	}
	const elapsed = Math.max(0, (ctx.now() - postStartedAt) / 1000);
	return {
		accepted: restartAcceptanceSigns(probe, previousUptimeSeconds, elapsed)
	};
}

/**
 * After an unknown restart POST result, give the helper time to accept and
 * begin the restart before sending another POST. Health signs (unavailable,
 * lower uptime or a fresh process) count as accepted.
 */
async function observeRestartAcceptanceGrace(
	ctx: RuntimeContext,
	previousUptimeSeconds: number | null,
	postStartedAt: number
): Promise<{ kind: 'stop'; stop: GlobalStop } | { accepted: boolean }> {
	const graceMs = Math.max(0, ctx.restartUnknownGraceMs);
	const pollMs = Math.max(1, ctx.restartUnknownGracePollMs);
	const deadline = ctx.now() + graceMs;
	for (;;) {
		const result = await probeRestartAcceptance(
			ctx,
			previousUptimeSeconds,
			postStartedAt
		);
		if ('stop' in result) return result;
		if (result.accepted) return result;
		const remaining = deadline - ctx.now();
		if (remaining <= 0) return result;
		await ctx.sleep(Math.min(pollMs, remaining));
	}
}

async function postRestartWithPolicy(
	ctx: RuntimeContext,
	previousUptimeSeconds: number | null
): Promise<RestartPostResult> {
	let retries = 0;
	let rateLimitRetried = false;
	let hadUnknownAttempt = false;
	const postStartedAt = ctx.now();

	for (;;) {
		try {
			const operation = await ctx.api.restartSentinel();
			return { kind: 'ok', operation };
		} catch (error) {
			const cls = classifyRetry(error);
			const stop = stopForError(ctx, error);
			if (stop) return { kind: 'stop', stop };

			if (cls === 'rate_limited') {
				const wait = error instanceof ApiError ? error.retryAfterSeconds : undefined;
				if (
					!rateLimitRetried &&
					wait !== undefined &&
					wait <= ctx.throttleMaxWaitSeconds
				) {
					rateLimitRetried = true;
					await ctx.sleep(Math.max(0, wait * 1000));
					continue;
				}
				return { kind: 'failed', error: rateLimitError(error) };
			}
			if (cls === 'conflict') {
				if (hadUnknownAttempt) {
					const check = await observeRestartAcceptanceGrace(
						ctx,
						previousUptimeSeconds,
						postStartedAt
					);
					if ('stop' in check) return { kind: 'stop', stop: check.stop };
					if (check.accepted) {
						return {
							kind: 'ok',
							operation: null,
							operationText: '重试请求的结果已确认，服务正在重启'
						};
					}
				}
				const described = buildServiceActionError(error);
				return {
					kind: 'failed',
					error: { ...described, retryable: true }
				};
			}
			if (cls === 'validation' || cls === 'not_found' || cls === 'client') {
				return { kind: 'failed', error: buildServiceActionError(error) };
			}

			hadUnknownAttempt = true;
			const accepted = await observeRestartAcceptanceGrace(
				ctx,
				previousUptimeSeconds,
				postStartedAt
			);
			if ('stop' in accepted) return { kind: 'stop', stop: accepted.stop };
			if (accepted.accepted) {
				return {
					kind: 'ok',
					operation: null,
					operationText: '重试请求的结果已确认，服务正在重启'
				};
			}

			if (retries < ctx.maxRetries) {
				if (cls === 'network' && ctx.isOnline?.() === false) {
					return { kind: 'stop', stop: createGlobalStop('network', error) };
				}
				retries += 1;
				await ctx.sleep(ctx.retryDelayMs * retries);
				continue;
			}
			if (cls === 'network') {
				return { kind: 'stop', stop: createGlobalStop('network', error) };
			}
			const described = buildServiceActionError(error);
			return { kind: 'failed', error: { ...described, retryable: true } };
		}
	}
}

interface WaitRestartParams {
	baselineUptimeSeconds: number | null;
	operationId: string | null;
	startedAt: number;
	timeoutMs: number;
	expectation: string;
	initialHealthText?: string;
	initialOperationText?: string;
	/** When set, abort polling without writing once resetEpoch changes. */
	epoch?: number;
}

interface WaitRestartResult {
	outcome: 'restarted' | 'degraded' | 'timeout' | 'paused' | 'stale';
	health?: Health;
	stop?: GlobalStop;
	elapsedSeconds: number;
	elapsedMs: number;
	healthText: string;
	operationText: string;
}

function describeHealthProbeText(
	probe: HealthProbe,
	baselineUptimeSeconds: number | null,
	elapsedSeconds: number
): string {
	if (!probe.data) {
		if (probe.status === null) return '无法连接服务，服务可能正在重启';
		return '健康检查暂时不可用';
	}
	const health = probe.data;
	const degraded = isHealthDegraded(health);
	const baseline = baselineUptimeSeconds ?? 0;
	const fresh = restartDetected(baseline, health.uptime_seconds, elapsedSeconds);
	if (fresh) {
		return degraded
			? '服务已启动，但健康检查未通过（部分组件尚未就绪）'
			: '服务运行正常';
	}
	return degraded
		? '服务仍在运行，健康检查未通过'
		: '服务仍在运行，等待重启生效';
}

async function waitForRestart(
	ctx: RuntimeContext,
	params: WaitRestartParams
): Promise<WaitRestartResult> {
	const state = ctx.state;
	let lastHealthText = params.initialHealthText ?? '等待服务恢复';
	let lastOperationText = params.initialOperationText ?? '重启服务任务进行中';
	let operationSettled = !params.operationId;
	let pauseStop: GlobalStop | null = null;
	let staleAborted = false;
	const controller = new AbortController();

	const stale = (): boolean =>
		params.epoch !== undefined && isResetEpochStale(ctx.state, params.epoch);

	const abortStale = (): void => {
		if (staleAborted) return;
		staleAborted = true;
		controller.abort();
	};

	const pauseFor = (stop: GlobalStop): void => {
		if (pauseStop) return;
		pauseStop = stop;
		lastOperationText =
			stop.kind === 'auth'
				? '等待服务恢复已暂停：登录已过期'
				: '等待服务恢复已暂停：页面安全校验已失效';
		controller.abort();
	};

	const publishWatch = (status: RestartWatch['status']): void => {
		if (stale()) return;
		const elapsedMs = Math.max(0, ctx.now() - params.startedAt);
		const previous = state.restartWatch?.previousUptimeSeconds ?? params.baselineUptimeSeconds;
		applySetRestartWatch(state, {
			status,
			accepted: true,
			operationId: params.operationId,
			previousUptimeSeconds: previous,
			startedAt: params.startedAt,
			elapsedMs,
			healthText: lastHealthText,
			operationText: lastOperationText,
			expectation: params.expectation
		});
	};

	const probe = async (signal: AbortSignal): Promise<HealthProbe> => {
		if (stale()) {
			abortStale();
			return { ok: false, status: null, error: 'stale' };
		}
		if (params.operationId && !operationSettled) {
			try {
				const operation = await ctx.api.getServiceOperation(
					params.operationId,
					signal ? { signal } : undefined
				);
				if (stale()) {
					abortStale();
					return { ok: false, status: null, error: 'stale' };
				}
				if (operation.status === 'succeeded') {
					operationSettled = true;
					lastOperationText = '重启服务任务已成功，等待服务恢复';
					applySetProgress(state, {
						operation: {
							id: params.operationId,
							kind: 'restart',
							status: 'succeeded',
							text: lastOperationText
						}
					});
				} else if (operation.status === 'failed') {
					operationSettled = true;
					const reason = formatOperationReason(operation.message);
					lastOperationText = `重启服务任务失败：${reason}`;
					applySetProgress(state, {
						operation: {
							id: params.operationId,
							kind: 'restart',
							status: 'failed',
							text: lastOperationText
						}
					});
				} else {
					lastOperationText = '重启服务任务进行中';
					applySetProgress(state, {
						operation: {
							id: params.operationId,
							kind: 'restart',
							status: operation.status || 'running',
							text: lastOperationText
						}
					});
				}
			} catch (error) {
				if (stale()) {
					abortStale();
					return { ok: false, status: null, error: 'stale' };
				}
				if (error instanceof ApiError && error.status === 404) {
					operationSettled = true;
					lastOperationText = '重启后任务记录已更新，继续等待服务恢复';
					applySetProgress(state, {
						operation: {
							id: params.operationId,
							kind: 'restart',
							status: 'lost',
							text: lastOperationText
						}
					});
				} else if (
					error instanceof ApiError &&
					error.status === 403 &&
					error.code !== 'csrf_failed'
				) {
					lastOperationText = `重启服务任务状态查询失败：${describeServiceControlError(error)}`;
					applySetProgress(state, {
						operation: {
							id: params.operationId,
							kind: 'restart',
							status: 'error',
							text: lastOperationText
						}
					});
				} else {
					const authStop = authStopForError(error);
					if (authStop) {
						pauseFor(authStop);
						return { ok: false, status: null, error: 'cancelled' };
					}
				}
			}
		}

		const healthProbe = await ctx.api.probeHealth({ signal });
		if (stale()) {
			abortStale();
			return healthProbe;
		}
		if (healthProbe.status === 401) {
			pauseFor(createGlobalStop('auth'));
			lastHealthText = '登录已过期，等待重新登录';
			return healthProbe;
		}
		if (healthProbe.status === 403) {
			lastHealthText = '健康检查被拒绝（无权限），继续等待服务恢复';
			publishWatch('waiting');
			return healthProbe;
		}
		const elapsedMs = Math.max(0, ctx.now() - params.startedAt);
		lastHealthText = describeHealthProbeText(
			healthProbe,
			params.baselineUptimeSeconds,
			elapsedMs / 1000
		);
		publishWatch('waiting');
		return healthProbe;
	};

	const result = await pollRestartHealth({
		previousUptimeSeconds: params.baselineUptimeSeconds ?? 0,
		probe,
		signal: controller.signal,
		sleep: ctx.sleep,
		now: ctx.now,
		intervalMs: ctx.restartPollIntervalMs,
		timeoutMs: params.timeoutMs,
		probeTimeoutMs: ctx.restartProbeTimeoutMs
	});
	const elapsedMs = Math.max(0, ctx.now() - params.startedAt);
	if (staleAborted || stale()) {
		return {
			outcome: 'stale',
			elapsedSeconds: elapsedMs / 1000,
			elapsedMs,
			healthText: lastHealthText,
			operationText: lastOperationText
		};
	}
	if (pauseStop) {
		publishWatch('paused');
		return {
			outcome: 'paused',
			stop: pauseStop,
			elapsedSeconds: elapsedMs / 1000,
			elapsedMs,
			healthText: lastHealthText,
			operationText: lastOperationText
		};
	}

	if (result.outcome === 'restarted' || result.outcome === 'degraded') {
		lastHealthText =
			result.outcome === 'degraded'
				? '服务已启动，但健康检查未通过（部分组件尚未就绪）'
				: '服务已恢复，运行正常';
		if (operationSettled && lastOperationText === '重启服务任务进行中') {
			lastOperationText = '重启服务任务已结束';
		}
		return {
			outcome: result.outcome,
			health: result.health,
			elapsedSeconds: result.elapsedSeconds,
			elapsedMs,
			healthText: lastHealthText,
			operationText: lastOperationText
		};
	}

	if (!lastHealthText || lastHealthText === '等待服务恢复') {
		lastHealthText = '等待服务恢复超时';
	}
	if (result.outcome === 'cancelled') {
		return {
			outcome: 'timeout',
			elapsedSeconds: elapsedMs / 1000,
			elapsedMs,
			healthText: lastHealthText,
			operationText: lastOperationText
		};
	}
	return {
		outcome: 'timeout',
		elapsedSeconds: result.elapsedSeconds,
		elapsedMs,
		healthText: lastHealthText,
		operationText: lastOperationText
	};
}

async function completeRestartRecovery(
	ctx: RuntimeContext,
	item: PendingItem | undefined,
	wait: WaitRestartResult,
	degraded: boolean,
	keepWatch: boolean,
	epoch?: number
): Promise<SaveOutcome> {
	const state = ctx.state;
	const summary = item?.summary ?? '重启服务使配置生效';
	const message =
		degraded && wait.health ? degradedRestartMessage(wait.health) : '服务已重启';
	const outcome: SaveOutcome = {
		key: item?.key ?? RESTART_KEY,
		summary,
		status: 'succeeded',
		message
	};
	const stale = (): boolean =>
		epoch !== undefined && isResetEpochStale(state, epoch);
	if (stale()) return outcome;
	if (item) {
		applyUpdateItem(state, item.id, {
			status: 'succeeded',
			error: null,
			operation: null,
			updatedAt: ctx.now()
		});
		applyRemoveItems(state, [item.id]);
	}
	if (ctx.options.refreshSession) {
		try {
			await ctx.options.refreshSession();
		} catch {
			// Silent refresh: never turn a recovered service into a save failure.
		}
	}
	if (stale()) return outcome;
	for (const domain of ['auth', 'settings', 'ntp', 'service']) {
		applyBumpRevision(state, domain);
	}
	applySetProgress(state, { restartOutageNote: null, operation: null });
	const existing = state.restartWatch;
	if (keepWatch) {
		const startedAt = existing?.startedAt ?? ctx.now();
		applySetRestartWatch(state, {
			status: 'recovered',
			accepted: true,
			operationId: existing?.operationId ?? null,
			previousUptimeSeconds: existing?.previousUptimeSeconds ?? null,
			startedAt,
			elapsedMs: wait.elapsedMs,
			healthText: wait.healthText,
			operationText: wait.operationText,
			expectation: existing?.expectation ?? RESTART_OUTAGE_NOTE
		});
	} else {
		applySetRestartWatch(state, null);
	}
	return outcome;
}

interface RestartStageResult {
	stopped: boolean;
	restartFailed: boolean;
}

async function processRestartStage(
	ctx: RuntimeContext,
	outcomes: SaveOutcome[],
	keyStatus: Map<string, 'succeeded' | 'failed' | 'blocked'>,
	params: { configFailed: boolean; needsRestart: string[] }
): Promise<RestartStageResult> {
	const state = ctx.state;
	applySetProgress(state, {
		stage: 'restart',
		stageLabel: STAGE_LABELS.restart,
		currentItemId: null,
		currentLabel: null
	});

	let restartItem = state.items.find(
		(item) =>
			item.key === RESTART_KEY && (item.status === 'staged' || item.status === 'failed')
	);
	const needsRestart = !params.configFailed && params.needsRestart.length > 0;
	if (!restartItem && !needsRestart) {
		return { stopped: false, restartFailed: false };
	}
	if (!restartItem && needsRestart) {
		restartItem = createImplicitRestartItem(ctx);
		state.items.push(restartItem);
	}
	if (!restartItem) return { stopped: false, restartFailed: false };

	const dependencies = restartItem.dependsOn ?? [];
	const dependencyFailed = dependencies.some((key) => {
		const status = keyStatus.get(key);
		return status === 'failed' || status === 'blocked';
	});
	if (dependencyFailed) {
		applySetProgress(state, {
			currentItemId: restartItem.id,
			currentLabel: restartItem.summary
		});
		markBlocked(
			ctx,
			restartItem,
			'前置配置未成功，已跳过重启服务',
			'restart',
			outcomes
		);
		keyStatus.set(RESTART_KEY, 'blocked');
		return { stopped: false, restartFailed: false };
	}

	applySetSaveState(state, 'restarting');
	markRunning(ctx, restartItem, 'restart');

	let previousUptime: number | null = null;
	try {
		const probe = await probeHealthWithTimeout(ctx);
		if (probe.data && typeof probe.data.uptime_seconds === 'number') {
			previousUptime = probe.data.uptime_seconds;
		}
	} catch {
		previousUptime = null;
	}

	const postResult = await postRestartWithPolicy(ctx, previousUptime);
	if (postResult.kind === 'stop') {
		applyStop(ctx, postResult.stop, restartItem, 'restart', outcomes);
		keyStatus.set(RESTART_KEY, 'failed');
		return { stopped: true, restartFailed: true };
	}
	if (postResult.kind === 'failed') {
		markFailed(ctx, restartItem, postResult.error, 'restart', outcomes);
		keyStatus.set(RESTART_KEY, 'failed');
		applySetRestartWatch(state, {
			status: 'failed',
			accepted: false,
			operationId: null,
			previousUptimeSeconds: previousUptime,
			startedAt: ctx.now(),
			elapsedMs: 0,
			healthText: '',
			operationText: postResult.error.message,
			expectation: RESTART_OUTAGE_NOTE
		});
		applySetProgress(state, { restartOutageNote: null, operation: null });
		return { stopped: false, restartFailed: true };
	}

	const operation = postResult.operation;
	const operationId = operation?.id ?? null;
	const confirmedText = postResult.operationText ?? '重启服务任务进行中';
	const actualPrevious =
		typeof operation?.previous_uptime_seconds === 'number'
			? operation.previous_uptime_seconds
			: previousUptime;
	const startedAt = ctx.now();
	const initialWatch: RestartWatch = {
		status: 'waiting',
		accepted: true,
		operationId,
		previousUptimeSeconds: actualPrevious,
		startedAt,
		elapsedMs: 0,
		healthText: '等待服务恢复',
		operationText: confirmedText,
		expectation: RESTART_OUTAGE_NOTE
	};
	applySetRestartWatch(state, initialWatch);
	applySetProgress(state, {
		restartOutageNote: RESTART_OUTAGE_NOTE,
		operation: {
			id: operationId,
			kind: 'restart',
			status: 'running',
			text: confirmedText
		}
	});
	applySetSaveState(state, 'restarting');

	const wait = await waitForRestart(ctx, {
		baselineUptimeSeconds: actualPrevious,
		operationId,
		startedAt,
		timeoutMs: ctx.restartTimeoutMs,
		expectation: RESTART_OUTAGE_NOTE,
		initialHealthText: '等待服务恢复',
		initialOperationText: confirmedText
	});

	if (wait.outcome === 'paused' && wait.stop) {
		applyStop(ctx, wait.stop, restartItem, 'restart', outcomes);
		keyStatus.set(RESTART_KEY, 'failed');
		applySetRestartWatch(state, {
			status: 'paused',
			accepted: true,
			operationId,
			previousUptimeSeconds: actualPrevious,
			startedAt,
			elapsedMs: wait.elapsedMs,
			healthText: wait.healthText,
			operationText: wait.operationText,
			expectation: RESTART_OUTAGE_NOTE
		});
		applySetProgress(state, { restartOutageNote: null, operation: null });
		return { stopped: true, restartFailed: true };
	}

	if (wait.outcome === 'restarted' || wait.outcome === 'degraded') {
		const outcome = await completeRestartRecovery(
			ctx,
			restartItem,
			wait,
			wait.outcome === 'degraded',
			true
		);
		keyStatus.set(RESTART_KEY, 'succeeded');
		outcomes.push(outcome);
		return { stopped: false, restartFailed: false };
	}

	const detail = cleanDetail(`${wait.healthText}；${wait.operationText}`);
	const error: ItemError = {
		message: restartTimeoutMessage(wait.elapsedSeconds),
		code: 'restart-timeout',
		retryable: true,
		stage: 'restart'
	};
	if (detail) error.detail = detail;
	applyUpdateItem(state, restartItem.id, {
		status: 'failed',
		error,
		operation: null,
		updatedAt: ctx.now()
	});
	const outcome: SaveOutcome = {
		key: restartItem.key,
		summary: restartItem.summary,
		status: 'failed',
		message: error.message
	};
	if (error.detail) outcome.detail = error.detail;
	outcomes.push(outcome);
	keyStatus.set(RESTART_KEY, 'failed');
	applySetRestartWatch(state, {
		status: 'timed_out',
		accepted: true,
		operationId,
		previousUptimeSeconds: actualPrevious,
		startedAt,
		elapsedMs: wait.elapsedMs,
		healthText: wait.healthText,
		operationText: wait.operationText,
		expectation: RESTART_OUTAGE_NOTE
	});
	applySetProgress(state, { restartOutageNote: null, operation: null });
	return { stopped: false, restartFailed: true };
}

type PostItemResult =
	| { kind: 'ok'; message: string; detail?: string; bumpRevisions?: string[] }
	| { kind: 'failed'; error: ItemError }
	| { kind: 'stop'; stop: GlobalStop };

async function executeReload(
	ctx: RuntimeContext,
	item: PendingItem
): Promise<PostItemResult> {
	const state = ctx.state;
	const postResult = await runWithRetry<ServiceOperation>(ctx, {
		attempt: () => ctx.api.reloadSuricataRules(),
		describeError: (error) => ({ error: buildServiceActionError(error) }),
		deleteOp: isDeleteOp(item.op)
	});
	if (postResult.kind === 'stop') return { kind: 'stop', stop: postResult.stop };
	if (postResult.kind === 'failed') {
		return {
			kind: 'failed',
			error: { ...postResult.error, retryable: postResult.error.retryable ?? true }
		};
	}
	const operation = postResult.value;
	const id = operation?.id;
	if (!id) {
		return {
			kind: 'failed',
			error: {
				message: '规则重载任务未返回任务编号，请稍后重试',
				code: 'operation_invalid',
				retryable: true,
				stage: 'post-config'
			}
		};
	}
	const publishOperation = (status: string, text: string): void => {
		const op = { id, kind: 'reload' as const, status, text };
		applySetProgress(state, { operation: op });
		applyUpdateItem(state, item.id, { operation: op });
	};
	publishOperation(operation.status || 'running', '规则重载任务进行中');

	const poll = await pollOperation({
		id,
		fetchOperation: async (opId, signal) => {
			const current = await ctx.api.getServiceOperation(
				opId,
				signal ? { signal } : undefined
			);
			const text =
				current.status === 'succeeded'
					? '规则重载任务已完成'
					: current.status === 'failed'
						? '规则重载任务失败'
						: '规则重载任务进行中';
			publishOperation(current.status, text);
			return current;
		},
		intervalMs: ctx.operationPollIntervalMs,
		timeoutMs: ctx.operationTimeoutMs,
		requestTimeoutMs: ctx.operationRequestTimeoutMs,
		sleep: ctx.sleep,
		now: ctx.now
	});
	applySetProgress(state, { operation: null });
	applyUpdateItem(state, item.id, { operation: null });

	if (poll.outcome === 'succeeded') {
		return { kind: 'ok', message: '检测规则已重载', bumpRevisions: ['rules'] };
	}
	if (poll.outcome === 'failed') {
		const reason = formatOperationReason(poll.message || poll.operation.message);
		return {
			kind: 'failed',
			error: {
				message: `规则重载失败：${reason}`,
				detail: reason,
				code: 'operation_failed',
				retryable: true,
				stage: 'post-config'
			}
		};
	}
	if (poll.outcome === 'not_found') {
		return {
			kind: 'failed',
			error: {
				message: '后台任务记录已丢失，请重试',
				code: 'operation_lost',
				retryable: true,
				stage: 'post-config'
			}
		};
	}
	if (poll.outcome === 'error') {
		const stop = stopForError(ctx, poll.error);
		if (stop) return { kind: 'stop', stop };
		const described = buildServiceActionError(poll.error);
		return {
			kind: 'failed',
			error: {
				...described,
				message: `规则重载状态查询失败：${described.message}`,
				stage: 'post-config'
			}
		};
	}
	return {
		kind: 'failed',
		error: {
			message: '等待规则重载完成超时，请稍后重试',
			code: 'operation-timeout',
			retryable: true,
			stage: 'post-config'
		}
	};
}

async function executePostConfigItem(
	ctx: RuntimeContext,
	item: PendingItem
): Promise<PostItemResult> {
	switch (item.op) {
		case 'syslog.test': {
			const result = await runWithRetry<SyslogTestResult>(ctx, {
				attempt: () => ctx.api.testSyslog(),
				describeError: (error) => {
					const described = buildSettingsError(error, 'syslogTest');
					return described;
				},
				deleteOp: isDeleteOp(item.op)
			});
			if (result.kind === 'stop') return { kind: 'stop', stop: result.stop };
			if (result.kind === 'failed') return { kind: 'failed', error: result.error };
			return { kind: 'ok', message: '测试消息已发送', bumpRevisions: ['settings'] };
		}
		case 'ntp.push': {
			const result = await runWithRetry<NtpApplyResponse>(ctx, {
				attempt: () => ctx.api.applyNtpToHost(),
				describeError: (error) => ({ error: buildNtpError(error) }),
				deleteOp: isDeleteOp(item.op)
			});
			if (result.kind === 'stop') return { kind: 'stop', stop: result.stop };
			if (result.kind === 'failed') return { kind: 'failed', error: result.error };
			const message =
				result.value?.enabled === false
					? '时间同步配置已下发到主机（未启用时间同步）'
					: '时间同步配置已下发到主机';
			return { kind: 'ok', message, bumpRevisions: ['ntp'] };
		}
		case 'ntp.resync': {
			const result = await runWithRetry<NtpResyncResponse>(ctx, {
				attempt: () => ctx.api.resyncNtp(),
				describeError: (error) => ({ error: buildNtpError(error) }),
				deleteOp: isDeleteOp(item.op)
			});
			if (result.kind === 'stop') return { kind: 'stop', stop: result.stop };
			if (result.kind === 'failed') return { kind: 'failed', error: result.error };
			return { kind: 'ok', message: '已触发主机时间重新同步', bumpRevisions: ['ntp'] };
		}
		case 'rules.reload':
			return executeReload(ctx, item);
		default: {
			const handler = ctx.options.actionHandlers?.[item.op];
			if (!handler) {
				return {
					kind: 'failed',
					error: {
						message: '不支持的待保存操作',
						code: 'local_validation',
						retryable: false,
						stage: 'post-config'
					}
				};
			}
			try {
				const value = await handler({
					state: ctx.state,
					item,
					api: ctx.api,
					options: ctx.options,
					now: ctx.now()
				});
				const message = cleanDetail(value?.message) ?? '操作已完成';
				const detail = cleanDetail(value?.detail);
				const result: PostItemResult = { kind: 'ok', message };
				if (detail) result.detail = detail;
				if (value?.bumpRevisions && value.bumpRevisions.length > 0) {
					result.bumpRevisions = [...value.bumpRevisions];
				}
				return result;
			} catch (error) {
				const stop = stopForError(ctx, error);
				if (stop) return { kind: 'stop', stop };
				const cls = classifyRetry(error);
				const itemError: ItemError = {
					message: describeApiError(error),
					code: codeForClass(cls),
					retryable: retryableFor(cls),
					stage: 'post-config'
				};
				const detail = safeErrorDetail(error);
				if (detail) itemError.detail = detail;
				return { kind: 'failed', error: itemError };
			}
		}
	}
}

async function processPostConfigStage(
	ctx: RuntimeContext,
	outcomes: SaveOutcome[],
	keyStatus: Map<string, 'succeeded' | 'failed' | 'blocked'>,
	restartFailed: boolean
): Promise<{ stopped: boolean }> {
	const state = ctx.state;
	applySetProgress(state, {
		stage: 'post-config',
		stageLabel: STAGE_LABELS['post-config'],
		currentItemId: null,
		currentLabel: null
	});
	const items = state.items.filter(
		(item) =>
			item.key !== CONFIG_KEY &&
			item.key !== RESTART_KEY &&
			(item.status === 'staged' || item.status === 'failed')
	);
	if (items.length === 0) return { stopped: false };

	if (restartFailed) {
		for (const item of items) {
			applySetProgress(state, {
				currentItemId: item.id,
				currentLabel: item.summary
			});
			markBlocked(
				ctx,
				item,
				'因服务恢复未确认，依赖操作未执行',
				'post-config',
				outcomes
			);
			keyStatus.set(item.key, 'blocked');
		}
		return { stopped: false };
	}

	applySetSaveState(state, 'applying');
	for (const item of items) {
		if (item.status === 'blocked' || item.status === 'succeeded') continue;
		const dependencies = item.dependsOn ?? [];
		const dependencyFailed = dependencies.some((key) => {
			const status = keyStatus.get(key);
			return status === 'failed' || status === 'blocked';
		});
		if (dependencyFailed) {
			applySetProgress(state, {
				currentItemId: item.id,
				currentLabel: item.summary
			});
			markBlocked(
				ctx,
				item,
				'因前置操作未成功，依赖操作未执行',
				'post-config',
				outcomes
			);
			keyStatus.set(item.key, 'blocked');
			continue;
		}
		applySetSaveState(state, 'applying');
		markRunning(ctx, item, 'post-config');
		const result = await executePostConfigItem(ctx, item);
		if (result.kind === 'stop') {
			applyStop(ctx, result.stop, item, 'post-config', outcomes);
			keyStatus.set(item.key, 'failed');
			return { stopped: true };
		}
		if (result.kind === 'failed') {
			markFailed(ctx, item, result.error, 'post-config', outcomes);
			keyStatus.set(item.key, 'failed');
			continue;
		}
		markSucceeded(ctx, item, result.message, outcomes, result.detail);
		keyStatus.set(item.key, 'succeeded');
		for (const domain of result.bumpRevisions ?? []) {
			applyBumpRevision(state, domain);
		}
	}
	return { stopped: false };
}

async function runPlaceholderStage(
	ctx: RuntimeContext,
	stage: 'rule-tasks' | 'credentials',
	callback: ((context: ExecutorStageContext) => Promise<void>) | undefined
): Promise<void> {
	const state = ctx.state;
	applySetProgress(state, {
		stage,
		stageLabel: STAGE_LABELS[stage],
		currentItemId: null,
		currentLabel: null
	});
	applySetSaveState(state, 'applying');
	if (!callback) return;
	try {
		await callback({ state, options: ctx.options, now: ctx.now() });
	} catch {
		applySetGlobalNotice(state, {
			kind: 'info',
			message: `${STAGE_LABELS[stage]}阶段失败，请稍后重试`
		});
	}
}

function buildSummary(
	ctx: RuntimeContext,
	outcomes: SaveOutcome[],
	applyResult: SettingsApplyResult | null
): SaveRunSummary {
	const succeeded = outcomes.filter((item) => item.status === 'succeeded').length;
	const failed = outcomes.filter((item) => item.status === 'failed').length;
	const blocked = outcomes.filter((item) => item.status === 'blocked').length;
	return {
		succeeded,
		failed,
		blocked,
		at: ctx.now(),
		outcomes: [...outcomes],
		applyResult
	};
}

function finalSaveState(outcomes: SaveOutcome[]): SaveState {
	const succeeded = outcomes.filter((item) => item.status === 'succeeded').length;
	const failed = outcomes.filter((item) => item.status === 'failed').length;
	const blocked = outcomes.filter((item) => item.status === 'blocked').length;
	if (failed === 0 && blocked === 0) return 'success';
	if (succeeded > 0) return 'partial-failure';
	return 'error';
}

export async function executePendingSave(
	options: ExecutorOptions
): Promise<SaveRunSummary | null> {
	const ctx = createRuntime(options);
	const state = ctx.state;
	if (isBusySaveState(state.saveState)) throw new Error('save_in_progress');

	applySetGlobalNotice(state, null);
	applySetRestartWatch(state, null);
	applySetProgress(state, {
		stage: 'validate',
		stageLabel: STAGE_LABELS.validate,
		currentItemId: null,
		currentLabel: null,
		restartOutageNote: null,
		operation: null
	});

	const initialOutcomes = options.initialOutcomes ?? [];
	if (state.items.length === 0 && initialOutcomes.length === 0) {
		applySetSaveState(state, 'idle');
		return state.summary ?? null;
	}
	applySetSaveState(state, 'saving');
	const outcomes: SaveOutcome[] = [...initialOutcomes];
	let applyResult: SettingsApplyResult | null = options.initialApplyResult ?? null;
	const keyStatus = new Map<string, 'succeeded' | 'failed' | 'blocked'>();

	const failures = validateQueue(ctx);
	if (failures.length > 0) {
		for (const failure of failures) {
			const patch: Partial<PendingItem> = {
				status: 'failed',
				error: failure.error,
				updatedAt: ctx.now()
			};
			if (failure.target) patch.target = failure.target;
			applyUpdateItem(state, failure.item.id, patch);
			const outcome: SaveOutcome = {
				key: failure.item.key,
				summary: failure.item.summary,
				status: 'failed',
				message: failure.error.message
			};
			if (failure.error.detail) outcome.detail = failure.error.detail;
			outcomes.push(outcome);
		}
		applySetGlobalNotice(state, {
			kind: 'validation',
			message: '待保存的更改存在校验问题，请修正后再保存。'
		});
		const summary = buildSummary(ctx, outcomes, applyResult);
		applySetSummary(state, summary);
		applySetProgress(state, {
			stage: 'validate',
			stageLabel: STAGE_LABELS.validate,
			currentItemId: failures[0]?.item.id ?? null,
			currentLabel: failures[0]?.item.summary ?? null
		});
		applySetSaveState(state, 'error');
		state.lastCompletedAt = summary.at;
		return summary;
	}

	// Fixed stage order: validate → business → config → restart → post-config →
	// rule-tasks → credentials → done. The business rule-tasks and credentials
	// stages are extension points for later slices.
	applySetProgress(state, {
		stage: 'business',
		stageLabel: STAGE_LABELS.business,
		currentItemId: null,
		currentLabel: null
	});
	applySetSaveState(state, 'saving');
	let stopped = false;
	if (options.businessStage) {
		try {
			await options.businessStage({ state, options, now: ctx.now() });
		} catch {
			applySetGlobalNotice(state, {
				kind: 'info',
				message: '业务写入阶段失败，请稍后重试'
			});
			stopped = true;
		}
	}

	let configFailed = false;
	let needsRestart: string[] = [];
	if (!stopped) {
		const configResult = await processConfigStage(ctx, outcomes, keyStatus);
		if (configResult.stopped) stopped = true;
		if (configResult.failed) configFailed = true;
		if (configResult.applyResult) applyResult = configResult.applyResult;
		needsRestart = configResult.needsRestart;
	}

	let restartFailed = false;
	if (!stopped) {
		const restartResult = await processRestartStage(ctx, outcomes, keyStatus, {
			configFailed,
			needsRestart
		});
		if (restartResult.stopped) stopped = true;
		if (restartResult.restartFailed) restartFailed = true;
	}

	if (!stopped) {
		const postResult = await processPostConfigStage(
			ctx,
			outcomes,
			keyStatus,
			restartFailed
		);
		if (postResult.stopped) stopped = true;
	}

	if (!stopped) {
		await runPlaceholderStage(ctx, 'rule-tasks', options.ruleTasksStage);
		await runPlaceholderStage(ctx, 'credentials', options.credentialsStage);
	}

	const summary = buildSummary(ctx, outcomes, applyResult);
	applySetSummary(state, summary);
	applySetSaveState(state, stopped ? 'error' : finalSaveState(outcomes));
	applySetProgress(state, {
		stage: 'done',
		stageLabel: STAGE_LABELS.done,
		currentItemId: null,
		currentLabel: null,
		operation: null
	});
	state.lastCompletedAt = summary.at;
	return summary;
}

/** Alias kept for callers that prefer the shorter name. */
export const runPendingSave = executePendingSave;

async function recoverRestartAndContinue(
	ctx: RuntimeContext,
	restartItem: PendingItem | undefined,
	wait: WaitRestartResult,
	degraded: boolean,
	keepWatch: boolean,
	epoch?: number
): Promise<SaveRunSummary | null> {
	const state = ctx.state;
	const stale = (): boolean =>
		epoch !== undefined && isResetEpochStale(state, epoch);
	if (stale()) return null;
	const previousSummary = state.summary;
	const previousOutcomes = previousSummary?.outcomes ?? [];
	const previousApplyResult = previousSummary?.applyResult ?? null;
	const resetItems = state.items.filter(
		(item) =>
			item.key !== CONFIG_KEY &&
			item.key !== RESTART_KEY &&
			(item.status === 'blocked' || item.status === 'failed')
	);
	const rerunKeys = new Set(resetItems.map((item) => item.key));
	const carry = previousOutcomes.filter(
		(outcome) => outcome.key !== RESTART_KEY && !rerunKeys.has(outcome.key)
	);
	const restartOutcome = await completeRestartRecovery(
		ctx,
		restartItem,
		wait,
		degraded,
		keepWatch,
		epoch
	);
	if (stale()) return null;
	for (const item of resetItems) {
		applyUpdateItem(state, item.id, {
			status: 'staged',
			error: null,
			updatedAt: ctx.now()
		});
	}
	if (stale()) return null;
	applySetSaveState(state, 'staged');
	return executePendingSave({
		...ctx.options,
		initialOutcomes: [...carry, restartOutcome],
		initialApplyResult: previousApplyResult
	});
}

export async function continuePendingRestartWait(
	options: ExecutorOptions
): Promise<SaveRunSummary | null> {
	const ctx = createRuntime(options);
	const state = ctx.state;
	const watch = state.restartWatch;
	if (
		!watch ||
		!watch.accepted ||
		(watch.status !== 'timed_out' &&
			watch.status !== 'waiting' &&
			watch.status !== 'paused')
	) {
		return state.summary;
	}
	if (isBusySaveState(state.saveState)) return state.summary;
	const epoch = state.resetEpoch;

	const restartItem = state.items.find((item) => item.key === RESTART_KEY);
	if (restartItem) {
		applyUpdateItem(state, restartItem.id, {
			status: 'running',
			error: null,
			operation: null,
			updatedAt: ctx.now()
		});
	}
	applySetGlobalNotice(state, null);
	applySetSaveState(state, 'restarting');
	applySetProgress(state, {
		stage: 'restart',
		stageLabel: STAGE_LABELS.restart,
		currentItemId: restartItem?.id ?? null,
		currentLabel: restartItem?.summary ?? '等待服务恢复',
		restartOutageNote: RESTART_OUTAGE_NOTE,
		operation: {
			id: watch.operationId,
			kind: 'restart',
			status: 'running',
			text: '重启服务任务进行中'
		}
	});
	applySetRestartWatch(state, { ...watch, status: 'waiting' });

	const wait = await waitForRestart(ctx, {
		baselineUptimeSeconds: watch.previousUptimeSeconds,
		operationId: watch.operationId,
		startedAt: watch.startedAt,
		timeoutMs: ctx.restartTimeoutMs,
		expectation: watch.expectation || RESTART_OUTAGE_NOTE,
		initialHealthText: watch.healthText || '等待服务恢复',
		initialOperationText: watch.operationText || '重启服务任务进行中',
		epoch
	});
	if (wait.outcome === 'stale' || isResetEpochStale(state, epoch)) return null;

	if (wait.outcome === 'paused' && wait.stop) {
		const stop = wait.stop;
		const outcomes = [...(state.summary?.outcomes ?? [])];
		if (restartItem) {
			const error: ItemError = {
				message: stop.message,
				detail: stop.detail,
				code: stop.code,
				retryable: stop.retryable,
				stage: 'restart'
			};
			applyUpdateItem(state, restartItem.id, {
				status: 'failed',
				error,
				operation: null,
				updatedAt: ctx.now()
			});
			const failedOutcome: SaveOutcome = {
				key: restartItem.key,
				summary: restartItem.summary,
				status: 'failed',
				message: stop.message
			};
			if (stop.detail) failedOutcome.detail = stop.detail;
			const index = outcomes.findIndex((item) => item.key === RESTART_KEY);
			if (index >= 0) outcomes[index] = failedOutcome;
			else outcomes.push(failedOutcome);
		}
		applySetGlobalNotice(state, stop.notice);
		applySetRestartWatch(state, {
			status: 'paused',
			accepted: true,
			operationId: watch.operationId,
			previousUptimeSeconds: watch.previousUptimeSeconds,
			startedAt: watch.startedAt,
			elapsedMs: wait.elapsedMs,
			healthText: wait.healthText,
			operationText: wait.operationText,
			expectation: watch.expectation || RESTART_OUTAGE_NOTE
		});
		applySetProgress(state, { restartOutageNote: null, operation: null });
		const summary = buildSummary(ctx, outcomes, state.summary?.applyResult ?? null);
		applySetSummary(state, summary);
		applySetSaveState(state, 'error');
		state.lastCompletedAt = summary.at;
		return summary;
	}

	if (wait.outcome === 'timeout') {
		const outcomes = [...(state.summary?.outcomes ?? [])];
		if (restartItem) {
			const detail = cleanDetail(`${wait.healthText}；${wait.operationText}`);
			const error: ItemError = {
				message: restartTimeoutMessage(wait.elapsedSeconds),
				code: 'restart-timeout',
				retryable: true,
				stage: 'restart'
			};
			if (detail) error.detail = detail;
			applyUpdateItem(state, restartItem.id, {
				status: 'failed',
				error,
				operation: null,
				updatedAt: ctx.now()
			});
			const failedOutcome: SaveOutcome = {
				key: restartItem.key,
				summary: restartItem.summary,
				status: 'failed',
				message: error.message
			};
			if (error.detail) failedOutcome.detail = error.detail;
			const index = outcomes.findIndex((item) => item.key === RESTART_KEY);
			if (index >= 0) outcomes[index] = failedOutcome;
			else outcomes.push(failedOutcome);
		}
		applySetRestartWatch(state, {
			status: 'timed_out',
			accepted: true,
			operationId: watch.operationId,
			previousUptimeSeconds: watch.previousUptimeSeconds,
			startedAt: watch.startedAt,
			elapsedMs: wait.elapsedMs,
			healthText: wait.healthText,
			operationText: wait.operationText,
			expectation: watch.expectation || RESTART_OUTAGE_NOTE
		});
		applySetProgress(state, { restartOutageNote: null, operation: null });
		const summary = buildSummary(ctx, outcomes, state.summary?.applyResult ?? null);
		applySetSummary(state, summary);
		applySetSaveState(state, summary.succeeded > 0 ? 'partial-failure' : 'error');
		state.lastCompletedAt = summary.at;
		return summary;
	}

	return recoverRestartAndContinue(
		ctx,
		restartItem,
		wait,
		wait.outcome === 'degraded',
		false,
		epoch
	);
}

export const retryPendingRestartCheck = async function retryPendingRestartCheck(
	options: ExecutorOptions
): Promise<SaveRunSummary | null> {
	const ctx = createRuntime(options);
	const state = ctx.state;
	const watch = state.restartWatch;
	if (
		!watch ||
		!watch.accepted ||
		(watch.status !== 'timed_out' &&
			watch.status !== 'waiting' &&
			watch.status !== 'paused')
	) {
		return state.summary;
	}
	if (isBusySaveState(state.saveState)) return state.summary;
	const epoch = state.resetEpoch;

	const probe = await probeHealthWithTimeout(ctx);
	if (isResetEpochStale(state, epoch)) return state.summary;
	const elapsedMs = Math.max(0, ctx.now() - watch.startedAt);
	const elapsedSeconds = elapsedMs / 1000;
	const baseline = watch.previousUptimeSeconds ?? 0;
	if (probe.status === 401) {
		const stop = createGlobalStop('auth');
		const restartItem = state.items.find((item) => item.key === RESTART_KEY);
		if (restartItem) {
			applyUpdateItem(state, restartItem.id, {
				status: 'failed',
				error: {
					message: stop.message,
					detail: stop.detail,
					code: stop.code,
					retryable: stop.retryable,
					stage: 'restart'
				},
				operation: null,
				updatedAt: ctx.now()
			});
		}
		applySetGlobalNotice(state, stop.notice);
		applySetRestartWatch(state, {
			...watch,
			status: 'paused',
			elapsedMs,
			healthText: '登录已过期，等待重新登录',
			operationText: watch.operationText || '重启服务任务状态未知'
		});
		applySetSaveState(state, 'error');
		return state.summary;
	}

	if (probe.status === 403) {
		applySetRestartWatch(state, {
			...watch,
			status: watch.status === 'paused' ? 'paused' : 'timed_out',
			elapsedMs,
			healthText: '健康检查被拒绝（无权限），请稍后重试',
			operationText: watch.operationText || '重启服务任务状态未知'
		});
		return state.summary;
	}

	let recovered = false;
	let degraded = false;
	let healthText: string;
	let health: Health | undefined;

	if (!probe.data) {
		healthText =
			probe.status === null
				? '服务暂时无法连接，重启可能仍在进行'
				: '健康检查暂时不可用';
	} else {
		health = probe.data;
		degraded = isHealthDegraded(probe.data);
		const fresh = restartDetected(
			baseline,
			probe.data.uptime_seconds,
			elapsedSeconds
		);
		if (fresh) {
			recovered = true;
			healthText = degraded
				? '服务已恢复，但健康检查未通过（部分组件尚未就绪）'
				: '服务已恢复，运行正常';
		} else {
			healthText = degraded
				? '服务仍在运行旧进程，健康检查未通过'
				: '服务仍在运行旧进程，尚未重启生效';
		}
	}

	const operationText = watch.operationText || '重启服务任务状态未知';
	applySetRestartWatch(state, {
		...watch,
		status: recovered ? 'recovered' : watch.status === 'paused' ? 'paused' : 'timed_out',
		elapsedMs,
		healthText,
		operationText
	});
	if (!recovered) return state.summary;

	const restartItem = state.items.find((item) => item.key === RESTART_KEY);
	const wait: WaitRestartResult = {
		outcome: degraded ? 'degraded' : 'restarted',
		health,
		elapsedSeconds,
		elapsedMs,
		healthText,
		operationText
	};
	if (isResetEpochStale(state, epoch)) return state.summary;
	applySetSaveState(state, 'restarting');
	applySetProgress(state, {
		stage: 'restart',
		stageLabel: STAGE_LABELS.restart,
		restartOutageNote: RESTART_OUTAGE_NOTE
	});
	return recoverRestartAndContinue(ctx, restartItem, wait, degraded, false, epoch);
};
