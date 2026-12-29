import {
	ApiError,
	createApiFetch,
	describeApiError,
	type ApiClientOptions
} from '../api/client';
import type { components } from '../api/schema';
import { formatTimestamp } from '../utils/format';

/** One AI conversation message returned by the API. */
export type AlertAiMessage = components['schemas']['AlertAiMessage'];
/** The latest stored verdict entry (raw model text plus parsed verdict). */
export type AlertAiVerdictEntry = components['schemas']['AlertAiVerdictEntry'];
/** Validated first-verdict payload. */
export type AlertAiVerdict = components['schemas']['AlertAiVerdict'];
/** `GET /api/v1/alerts/{alert_id}/ai` response. */
export type AlertAiThread = components['schemas']['AlertAiThreadResponse'];
/** `POST /api/v1/alerts/{alert_id}/ai/analyze` response. */
export type AlertAiAnalyzeResult = components['schemas']['AlertAiAnalyzeResponse'];
/** `DELETE /api/v1/alerts/{alert_id}/ai` response. */
export type AlertAiClearResult = components['schemas']['AlertAiClearResponse'];

/** Optional alert lookup scope shared by the AI endpoints. */
export interface AlertAiScope {
	sensor_id?: string;
	from?: string;
	to?: string;
}

/** Request options accepted by every AI endpoint wrapper. */
export interface AlertAiRequestOptions
	extends Pick<
		ApiClientOptions,
		'fetch' | 'getCsrfToken' | 'getBearerToken' | 'getOrigin' | 'getEpoch' | 'onUnauthorized'
	> {
	signal?: AbortSignal;
	/** Base URL override for tests; the SPA defaults to same-origin relative URLs. */
	baseUrl?: string;
}

/** Options accepted by the streaming follow-up call. */
export interface AlertAiAskOptions extends AlertAiRequestOptions {
	/** Called for every `delta` event with the new text fragment. */
	onDelta?: (text: string) => void;
}

/** Options accepted by the first-verdict call. */
export type AlertAiAnalyzeOptions = AlertAiRequestOptions;

/** Shown when the model returned text that did not match the verdict schema. */
export const AI_VERDICT_UNPARSED_NOTICE = '模型未按结构化格式返回';

/** Maximum follow-up question length (Unicode scalar values, after trimming). */
export const AI_QUESTION_MAX_CHARS = 4000;

/** Error detail used when an API payload is missing required fields or has the wrong shape. */
export const AI_INVALID_RESPONSE_MESSAGE = '服务返回了无法解析的响应';

/** Build the standard invalid-response error for AI payloads. */
export function invalidAiResponse(): ApiError {
	return new ApiError(200, 'unavailable', AI_INVALID_RESPONSE_MESSAGE);
}

// --- error envelopes --------------------------------------------------------

const STATUS_BY_CODE: Record<string, number> = {
	invalid_argument: 400,
	unauthorized: 401,
	forbidden: 403,
	csrf_failed: 403,
	anonymous: 403,
	not_found: 404,
	conflict: 409,
	unavailable: 503,
	internal: 500,
	http_error: 500
};

/**
 * Parse the backend's `{"error":{code,message,field}}` envelope into an
 * `ApiError`. `status` is optional for SSE `error` events, which carry no
 * HTTP status; a representative status is inferred from `code` then.
 */
export function parseAiErrorEnvelope(payload: unknown, status?: number): ApiError | null {
	let body: unknown = payload;
	if (typeof body === 'string') {
		const text = body.trim();
		if (!text.startsWith('{')) return null;
		try {
			body = JSON.parse(text);
		} catch {
			return null;
		}
	}
	if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
	if (!('error' in body)) return null;
	const envelope = (body as { error?: unknown }).error;
	if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return null;
	const detail = envelope as Record<string, unknown>;
	const code = typeof detail.code === 'string' && detail.code.trim() ? detail.code : 'http_error';
	const message = typeof detail.message === 'string' ? detail.message : '';
	const field = typeof detail.field === 'string' && detail.field ? detail.field : undefined;
	const resolvedStatus = status ?? STATUS_BY_CODE[code] ?? 500;
	return new ApiError(resolvedStatus, code, message, { field });
}

function isAbortError(error: unknown): boolean {
	return Boolean(
		error &&
			typeof error === 'object' &&
			'name' in error &&
			(error as { name?: unknown }).name === 'AbortError'
	);
}

function hasChinese(text: string): boolean {
	return /[\u4e00-\u9fff]/.test(text);
}

function aiDetailMessage(detail: string): string | null {
	const trimmed = detail.trim();
	if (!trimmed) return null;
	const lower = trimmed.toLowerCase();
	if (
		lower.includes('question must be 1 to 4000 characters') ||
		lower.includes('question must be at most 4000')
	) {
		return '问题不能为空，且不能超过 4000 个字符';
	}
	if (lower.includes('question') && lower.includes('must not be empty')) {
		return '问题不能为空';
	}
	if (lower.includes('already an ai request in flight') || trimmed.includes('正在研判中')) {
		return '该告警正在研判中，请稍后重试';
	}
	if (trimmed.includes('尚未完成首次 ai 研判') || lower.includes('no verdict exists yet')) {
		return '该告警尚未完成首次 AI 研判，请先执行研判';
	}
	if (languageIsReadableChinese(trimmed)) return trimmed;
	if (lower.includes('disabled')) return 'AI 研判尚未启用';
	if (lower.includes('not configured') || lower.includes('config incomplete')) {
		return 'AI 研判配置不完整，请联系管理员检查 AI 设置';
	}
	if (lower.includes('busy')) return 'AI 服务繁忙，请稍后重试';
	if (lower.includes('timeout') || lower.includes('timed out')) {
		return 'AI 服务响应超时，请稍后重试';
	}
	if (lower.includes('unauthorized') || lower.includes('authentication')) {
		return 'AI 服务认证失败，请管理员检查 AI 配置';
	}
	if (lower.includes('not found')) return '告警不存在或已超出查询窗口';
	if (lower.includes('forbidden')) return '当前账号无权执行 AI 研判操作（仅分析员或管理员可执行）';
	return null;
}

function languageIsReadableChinese(text: string): boolean {
	if (!hasChinese(text)) return false;
	// The backend's AI error details are user-facing Chinese strings. Avoid
	// surfacing English boilerplate such as `internal server error`.
	return !/internal server error/i.test(text);
}

/** Chinese message for any AI request, SSE or HTTP failure. */
export function aiErrorMessage(error: unknown): string {
	if (
		error &&
		typeof error === 'object' &&
		'name' in error &&
		(error as { name?: unknown }).name === 'AbortError'
	) {
		return '请求已取消';
	}
	if (error instanceof ApiError) {
		if (error.status === 401) return describeApiError(error);
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'anonymous') {
				return '开放模式下匿名操作不可用，请登录后重试';
			}
			return '当前账号无权执行 AI 研判操作（仅分析员或管理员可执行）';
		}
		if (error.status === 404) return '告警不存在或已超出查询窗口';
		if (error.status === 409) {
			const detail = aiDetailMessage(error.detail);
			if (detail) return detail;
			if ((error.detail || '').toLowerCase().includes('no verdict exists yet')) {
				return '该告警尚未完成首次 AI 研判，请先执行研判';
			}
			return '操作冲突，该告警可能正在研判或尚未完成首次研判，请稍后重试';
		}
		if (error.status === 400) {
			const detail = aiDetailMessage(error.detail);
			return detail ? `请求参数无效：${detail}` : '请求参数无效，请检查输入后重试';
		}
		if (error.status === 503) {
			const detail = aiDetailMessage(error.detail);
			if (detail) return detail;
			return 'AI 服务暂时不可用，请稍后重试';
		}
		if (error.status >= 500) {
			const detail = aiDetailMessage(error.detail);
			if (detail) return detail;
			return 'AI 请求处理失败，请稍后重试';
		}
		const detail = aiDetailMessage(error.detail);
		if (detail) return detail;
		if (!hasChinese(error.detail ?? '') && !hasChinese(error.message ?? '')) {
			return describeApiError(error);
		}
		return 'AI 研判请求失败，请稍后重试';
	}
	if (error instanceof Error) {
		return '无法连接 AI 服务，请检查网络或联系管理员';
	}
	return 'AI 研判请求失败，请稍后重试';
}

// --- HTTP helpers -----------------------------------------------------------

function buildQuery(scope: AlertAiScope): string {
	const params = new URLSearchParams();
	if (scope.sensor_id) params.set('sensor_id', scope.sensor_id);
	if (scope.from) params.set('from', scope.from);
	if (scope.to) params.set('to', scope.to);
	const query = params.toString();
	return query ? `?${query}` : '';
}

function aiUrl(alertId: string, suffix: string, scope: AlertAiScope, baseUrl?: string): string {
	const base = (baseUrl ?? '').replace(/\/+$/, '');
	const path = `/api/v1/alerts/${encodeURIComponent(alertId)}/ai${suffix}`;
	return `${base}${path}${buildQuery(scope)}`;
}

function resolveFetch(options: AlertAiRequestOptions): (request: Request) => Promise<Response> {
	return createApiFetch({
		fetch: options.fetch,
		getCsrfToken: options.getCsrfToken,
		getBearerToken: options.getBearerToken,
		getOrigin: options.getOrigin,
		getEpoch: options.getEpoch,
		onUnauthorized: options.onUnauthorized
	});
}

function abortError(signal?: AbortSignal): unknown {
	if (signal?.reason !== undefined) return signal.reason;
	if (typeof DOMException !== 'undefined') {
		return new DOMException('The operation was aborted.', 'AbortError');
	}
	const error = new Error('The operation was aborted.');
	error.name = 'AbortError';
	return error;
}

function throwIfAborted(signal?: AbortSignal): void {
	if (signal?.aborted) throw abortError(signal);
}

async function toApiError(response: Response): Promise<ApiError> {
	let text = '';
	try {
		text = await response.text();
	} catch {
		// Ignore a broken error body; the status still carries the failure.
	}
	const envelope = parseAiErrorEnvelope(text, response.status);
	if (envelope) return envelope;
	return new ApiError(response.status, 'http_error', '', {
		message: `request failed with HTTP ${response.status}`
	});
}

async function requestJson<T>(
	url: string,
	method: 'GET' | 'POST' | 'DELETE',
	options: AlertAiRequestOptions,
	body?: unknown,
	extraHeaders?: Record<string, string>
): Promise<T> {
	throwIfAborted(options.signal);
	const headers = new Headers({ accept: 'application/json' });
	if (body !== undefined) headers.set('content-type', 'application/json');
	for (const [key, value] of Object.entries(extraHeaders ?? {})) {
		headers.set(key, value);
	}
	const request = new Request(url, {
		method,
		headers,
		body: body === undefined ? undefined : JSON.stringify(body),
		signal: options.signal,
		cache: method === 'GET' ? 'no-store' : undefined
	} as RequestInit);
	const response = await resolveFetch(options)(request);
	if (!response.ok) throw await toApiError(response);
	if (method === 'DELETE' && response.status === 204) return undefined as T;
	try {
		return (await response.json()) as T;
	} catch (error) {
		if (isAbortError(error)) throw error;
		if (options.signal?.aborted) throw abortError(options.signal);
		throw invalidAiResponse();
	}
}

// --- SSE parser -------------------------------------------------------------

/** One parsed Server-Sent Event frame. */
export interface SseEvent {
	event: string;
	data: string;
}

/** Incremental SSE frame parser safe to split at any character boundary. */
export interface SseParser {
	push(chunk: string): SseEvent[];
	flush(): SseEvent[];
}

/**
 * Create an incremental SSE parser. Handles LF, CRLF and lone CR line endings
 * (including a CR at the end of one chunk whose LF arrives in the next),
 * multi-line `data:` fields, comments and blank-line event dispatch.
 */
export function createSseParser(): SseParser {
	let line = '';
	let pendingCR = false;
	let eventType = '';
	let dataLines: string[] = [];

	function dispatch(out: SseEvent[]): void {
		if (dataLines.length > 0) {
			out.push({ event: eventType || 'message', data: dataLines.join('\n') });
		}
		eventType = '';
		dataLines = [];
	}

	function processLine(text: string, out: SseEvent[]): void {
		if (text === '') {
			dispatch(out);
			return;
		}
		if (text.startsWith(':')) return;
		const colon = text.indexOf(':');
		let field: string;
		let value: string;
		if (colon === -1) {
			field = text;
			value = '';
		} else {
			field = text.slice(0, colon);
			value = text.slice(colon + 1);
			if (value.startsWith(' ')) value = value.slice(1);
		}
		if (field === 'event') {
			eventType = value;
		} else if (field === 'data') {
			dataLines.push(value);
		}
		// `id`, `retry` and unknown fields are ignored.
	}

	function feedChar(ch: string, out: SseEvent[]): void {
		if (pendingCR) {
			pendingCR = false;
			processLine(line, out);
			line = '';
			if (ch === '\n') return;
		}
		if (ch === '\r') {
			pendingCR = true;
			return;
		}
		if (ch === '\n') {
			processLine(line, out);
			line = '';
			return;
		}
		line += ch;
	}

	return {
		push(chunk: string): SseEvent[] {
			const out: SseEvent[] = [];
			for (const ch of chunk) feedChar(ch, out);
			return out;
		},
		flush(): SseEvent[] {
			const out: SseEvent[] = [];
			if (pendingCR) {
				pendingCR = false;
				processLine(line, out);
				line = '';
			}
			if (line.length > 0) {
				processLine(line, out);
				line = '';
			}
			if (dataLines.length > 0) dispatch(out);
			eventType = '';
			dataLines = [];
			return out;
		}
	};
}

/** Parsed AI stream event after interpreting the SSE event name and JSON data. */
export type AlertAiStreamEvent =
	| { type: 'delta'; text: string }
	| { type: 'done'; message: AlertAiMessage }
	| { type: 'error'; error: ApiError };

function parseJsonData(data: string): unknown {
	try {
		return JSON.parse(data);
	} catch {
		return null;
	}
}

/**
 * Turn one raw SSE frame into an AI stream event. Unknown event names and
 * malformed delta/done payloads are ignored; a malformed `error` frame still
 * yields a readable error so the UI cannot hang waiting for a terminal event.
 */
export function parseAiStreamEvent(event: SseEvent): AlertAiStreamEvent | null {
	if (event.event === 'delta') {
		const payload = parseJsonData(event.data);
		if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
			const text = (payload as { text?: unknown }).text;
			if (typeof text === 'string') return { type: 'delta', text };
		}
		return null;
	}
	if (event.event === 'done') {
		const payload = parseJsonData(event.data);
		const message = isRecord(payload) ? payload.message : null;
		if (!isRecord(message)) return { type: 'error', error: invalidAiResponse() };
		try {
			return { type: 'done', message: parseAiMessage(message) };
		} catch {
			return { type: 'error', error: invalidAiResponse() };
		}
	}
	if (event.event === 'error') {
		const payload = parseJsonData(event.data);
		const error =
			parseAiErrorEnvelope(payload) ??
			new ApiError(500, 'unavailable', 'AI 服务返回了无法解析的错误');
		return { type: 'error', error };
	}
	return null;
}

// --- response shape validation ---------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
	return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function isNullableString(value: unknown): boolean {
	return value === undefined || value === null || typeof value === 'string';
}

function parseAiMessage(value: unknown): AlertAiMessage {
	if (!isRecord(value)) throw invalidAiResponse();
	if (
		typeof value.id !== 'string' ||
		typeof value.alert_id !== 'string' ||
		typeof value.seq !== 'number' ||
		!Number.isFinite(value.seq) ||
		typeof value.kind !== 'string' ||
		typeof value.content !== 'string' ||
		typeof value.created_at !== 'string' ||
		typeof value.complete !== 'boolean' ||
		!isNullableString(value.model) ||
		!isNullableString(value.actor_id) ||
		!isNullableString(value.actor_name)
	) {
		throw invalidAiResponse();
	}
	return {
		...value,
		id: value.id,
		alert_id: value.alert_id,
		seq: value.seq,
		kind: value.kind,
		content: value.content,
		complete: value.complete,
		created_at: value.created_at,
		model: typeof value.model === 'string' ? value.model : null,
		actor_id: typeof value.actor_id === 'string' ? value.actor_id : null,
		actor_name: typeof value.actor_name === 'string' ? value.actor_name : null
	} as AlertAiMessage;
}

function parseAiVerdictEntry(value: unknown): AlertAiVerdictEntry {
	if (!isRecord(value)) throw invalidAiResponse();
	if (
		typeof value.message_id !== 'string' ||
		typeof value.raw !== 'string' ||
		typeof value.created_at !== 'string' ||
		!isNullableString(value.model)
	) {
		throw invalidAiResponse();
	}
	const parsed = value.parsed;
	if (parsed !== null && parsed !== undefined && !isRecord(parsed)) {
		throw invalidAiResponse();
	}
	return {
		message_id: value.message_id,
		parsed: parsed === null || parsed === undefined ? null : (parsed as AlertAiVerdict),
		raw: value.raw,
		model: typeof value.model === 'string' ? value.model : null,
		created_at: value.created_at
	};
}

/** Validate a `GET /alerts/{alert_id}/ai` payload before the UI consumes it. */
export function parseAlertAiThreadResponse(value: unknown): AlertAiThread {
	if (!isRecord(value)) throw invalidAiResponse();
	if (
		typeof value.alert_id !== 'string' ||
		typeof value.available !== 'boolean' ||
		!Array.isArray(value.messages)
	) {
		throw invalidAiResponse();
	}
	const verdict = value.verdict;
	if (verdict !== null && verdict !== undefined && !isRecord(verdict)) {
		throw invalidAiResponse();
	}
	return {
		alert_id: value.alert_id,
		available: value.available,
		verdict: verdict === null || verdict === undefined ? null : parseAiVerdictEntry(verdict),
		messages: value.messages.map((message) => parseAiMessage(message))
	};
}

/** Validate a `POST /alerts/{alert_id}/ai/analyze` payload before mapping it. */
export function parseAlertAiAnalyzeResponse(value: unknown): AlertAiAnalyzeResult {
	if (!isRecord(value)) throw invalidAiResponse();
	if (!('verdict' in value)) throw invalidAiResponse();
	if (value.verdict !== null && !isRecord(value.verdict)) throw invalidAiResponse();
	if (typeof value.raw !== 'string') throw invalidAiResponse();
	if (!('message' in value) || value.message === null || value.message === undefined) {
		throw invalidAiResponse();
	}
	const message = parseAiMessage(value.message);
	return {
		verdict: value.verdict === null ? null : (value.verdict as AlertAiVerdict),
		raw: value.raw,
		message,
		context: value.context
	};
}

/** Coerce a verdict object's arrays/strings into safe display values. */
export function normalizeAiVerdict(value: unknown): AlertAiVerdict | null {
	if (!isRecord(value) || typeof value.verdict !== 'string') return null;
	const confidence =
		typeof value.confidence === 'number' && Number.isFinite(value.confidence)
			? value.confidence
			: 0;
	return {
		verdict: value.verdict,
		confidence,
		summary: typeof value.summary === 'string' ? value.summary : '',
		reasons: Array.isArray(value.reasons)
			? value.reasons.filter((item): item is string => typeof item === 'string')
			: [],
		suggested_action: typeof value.suggested_action === 'string' ? value.suggested_action : '',
		missing_context: Array.isArray(value.missing_context)
			? value.missing_context.filter((item): item is string => typeof item === 'string')
			: []
	};
}

/**
 * Find the persisted context snapshot for the latest verdict row. Uses the
 * verdict entry's `message_id` when available and falls back to the latest
 * `kind === 'verdict'` row by seq. Returns `null` when no context is stored.
 */
export function verdictContextText(
	messages: readonly AlertAiMessage[],
	verdictMessageId?: string | null
): string | null {
	const verdicts = messages.filter((message) => message.kind === 'verdict');
	let match: AlertAiMessage | undefined;
	if (verdictMessageId) {
		match = verdicts.find((message) => message.id === verdictMessageId);
	}
	if (!match) {
		for (const message of verdicts) {
			if (!match || message.seq > match.seq) match = message;
		}
	}
	const context = match?.context_json;
	if (context === null || context === undefined) return null;
	const text = formatContextJson(context);
	return text.trim() === '' ? null : text;
}

// --- endpoint wrappers ------------------------------------------------------

/** `GET /api/v1/alerts/{alert_id}/ai`: stored verdict and conversation thread. */
export async function getAlertAi(
	alertId: string,
	scope: AlertAiScope = {},
	options: AlertAiRequestOptions = {}
): Promise<AlertAiThread> {
	const data = await requestJson<unknown>(
		aiUrl(alertId, '', scope, options.baseUrl),
		'GET',
		options
	);
	return parseAlertAiThreadResponse(data);
}

/** `POST /api/v1/alerts/{alert_id}/ai/analyze`: run the first AI verdict. */
export async function analyzeAlertAi(
	alertId: string,
	scope: AlertAiScope = {},
	options: AlertAiAnalyzeOptions = {}
): Promise<AlertAiAnalyzeResult> {
	const data = await requestJson<unknown>(
		aiUrl(alertId, '/analyze', scope, options.baseUrl),
		'POST',
		options,
		undefined
	);
	return parseAlertAiAnalyzeResponse(data);
}

/**
 * `POST /api/v1/alerts/{alert_id}/ai/messages`: ask a streaming follow-up
 * question. Reads the SSE response through the browser's ReadableStream API
 * and calls `onDelta` for each text fragment; resolves with the final message
 * from the `done` event or throws the `error` event's `ApiError`.
 */
export async function askAlertAi(
	alertId: string,
	question: string,
	scope: AlertAiScope = {},
	options: AlertAiAskOptions = {}
): Promise<AlertAiMessage> {
	throwIfAborted(options.signal);
	const request = new Request(aiUrl(alertId, '/messages', scope, options.baseUrl), {
		method: 'POST',
		headers: {
			accept: 'text/event-stream',
			'content-type': 'application/json'
		},
		body: JSON.stringify({ question }),
		signal: options.signal,
		cache: 'no-store'
	});
	const response = await resolveFetch(options)(request);
	if (!response.ok) throw await toApiError(response);
	if (!response.body) {
		throw new ApiError(response.status, 'unavailable', 'AI 服务未返回可读取的流式响应');
	}

	const reader = response.body.getReader();
	const decoder = new TextDecoder();
	const parser = createSseParser();
	const state: {
		finalMessage: AlertAiMessage | null;
		streamError: ApiError | null;
		sawDone: boolean;
	} = { finalMessage: null, streamError: null, sawDone: false };

	function handle(event: SseEvent): boolean {
		const parsed = parseAiStreamEvent(event);
		if (!parsed) return false;
		if (parsed.type === 'delta') {
			if (parsed.text) options.onDelta?.(parsed.text);
			return false;
		}
		if (parsed.type === 'done') {
			state.finalMessage = parsed.message;
			state.sawDone = true;
			return true;
		}
		state.streamError = parsed.error;
		return true;
	}

	try {
		let reading = true;
		while (reading) {
			throwIfAborted(options.signal);
			const { done, value } = await reader.read();
			if (done) break;
			const text = decoder.decode(value, { stream: true });
			for (const event of parser.push(text)) {
				if (handle(event)) {
					reading = false;
					break;
				}
			}
		}
		if (!state.sawDone && !state.streamError) {
			const tail = decoder.decode();
			for (const event of [...parser.push(tail), ...parser.flush()]) {
				if (handle(event)) break;
			}
		}
	} finally {
		try {
			await reader.cancel();
		} catch {
			// Stream already closed or aborted.
		}
		try {
			reader.releaseLock();
		} catch {
			// Already released.
		}
	}

	if (state.streamError) throw state.streamError;
	if (state.sawDone && state.finalMessage) return state.finalMessage;
	throw new ApiError(200, 'unavailable', 'AI 流式响应在完成前结束');
}

/** `DELETE /api/v1/alerts/{alert_id}/ai`: delete the stored thread. */
export async function clearAlertAi(
	alertId: string,
	scope: AlertAiScope = {},
	options: AlertAiRequestOptions = {}
): Promise<AlertAiClearResult> {
	return await requestJson<AlertAiClearResult>(
		aiUrl(alertId, '', scope, options.baseUrl),
		'DELETE',
		options
	);
}

// --- presentation helpers ---------------------------------------------------

export interface AiVerdictMeta {
	label: string;
	className: string;
}

/**
 * Label and semantic badge classes for the three verdict values. Colors match
 * the existing severity/status semantics: real intrusion = danger, false
 * positive = ok, uncertain = warn.
 */
export function aiVerdictMeta(verdict: string | null | undefined): AiVerdictMeta {
	switch (verdict) {
		case 'true_positive':
			return {
				label: '真实入侵',
				className: 'border-danger-line bg-danger-bg text-danger'
			};
		case 'false_positive':
			return {
				label: '误报',
				className: 'border-ok-line bg-ok-bg text-ok'
			};
		case 'uncertain':
			return {
				label: '不确定',
				className: 'border-warn-line bg-warn-bg text-warn'
			};
		default:
			return {
				label: '未知判定',
				className: 'border-line bg-sunken text-ink-3'
			};
	}
}

/** Clamp confidence into 0..=100; `null` for non-finite values. */
export function aiConfidencePercent(confidence: number | null | undefined): number | null {
	if (typeof confidence !== 'number' || !Number.isFinite(confidence)) return null;
	return Math.max(0, Math.min(100, Math.round(confidence)));
}

/** Clamp confidence into 0..=100 and render it as a percentage. */
export function formatAiConfidence(confidence: number | null | undefined): string {
	const clamped = aiConfidencePercent(confidence);
	return clamped === null ? '—' : `${clamped}%`;
}

/** Fill color class for the confidence bar, aligned with verdict semantics. */
export function aiConfidenceBarClass(verdict: string | null | undefined): string {
	switch (verdict) {
		case 'true_positive':
			return 'bg-sev1-signal';
		case 'false_positive':
			return 'bg-ok';
		case 'uncertain':
			return 'bg-warn';
		default:
			return 'bg-ink-4';
	}
}

/** Beijing-time timestamp string matching the rest of the alert drawer. */
export function formatAiTimestamp(timestamp: string | null | undefined): string {
	return formatTimestamp(timestamp ?? '');
}

/**
 * Pretty-print the context JSON for the `<pre>` block. Plain JSON values are
 * indented; a string that is not valid JSON (for example a truncated snapshot)
 * is returned verbatim instead of being dropped.
 */
export function formatContextJson(context: unknown): string {
	if (context === null || context === undefined) return '';
	if (typeof context === 'string') {
		try {
			const parsed: unknown = JSON.parse(context);
			if (parsed === null || parsed === undefined) return '';
			return JSON.stringify(parsed, null, 2) ?? '';
		} catch {
			return context;
		}
	}
	try {
		const formatted = JSON.stringify(context, null, 2);
		return formatted ?? '';
	} catch {
		return String(context);
	}
}

export const MAX_VERDICT_SCAN_BYTES = 256 * 1024;
export const MAX_JSON_CANDIDATES = 16;
export const MAX_THINK_BLOCKS = 4;
export const MAX_JSON_NESTING_DEPTH = 64;
export const MAX_PRETTY_CHARS = 512 * 1024;

export interface VerdictRawPresentation {
	/** Body text to show in the main pre block (pretty JSON when parseable). */
	body: string;
	/** Merged `<think>` content, or null when no reasoning block was found. */
	thinking: string | null;
	hasThinking: boolean;
	isJson: boolean;
	formatted: boolean;
}

interface JsonRange {
	start: number;
	end: number;
}

interface ParsedJsonSpan extends JsonRange {
	pretty: string;
}

function rawExceedsScanLimit(text: string): boolean {
	// UTF-8 byte length is always >= UTF-16 code-unit count, so the cheap
	// length check rejects oversized ASCII/UTF-16 input before scanning.
	if (text.length > MAX_VERDICT_SCAN_BYTES) return true;
	let bytes = 0;
	for (let index = 0; index < text.length; index += 1) {
		const code = text.charCodeAt(index);
		if (code < 0x80) {
			bytes += 1;
		} else if (code < 0x800) {
			bytes += 2;
		} else if (code >= 0xd800 && code <= 0xdbff) {
			const next = index + 1 < text.length ? text.charCodeAt(index + 1) : 0;
			if (next >= 0xdc00 && next <= 0xdfff) {
				bytes += 4;
				index += 1;
			} else {
				bytes += 3;
			}
		} else {
			bytes += 3;
		}
		if (bytes > MAX_VERDICT_SCAN_BYTES) return true;
	}
	return false;
}

function exceedsJsonNestingDepth(text: string, limit: number): boolean {
	let depth = 0;
	let inString = false;
	let escaped = false;
	for (let index = 0; index < text.length; index += 1) {
		const char = text[index];
		if (inString) {
			if (escaped) escaped = false;
			else if (char === '\\') escaped = true;
			else if (char === '"') inString = false;
			continue;
		}
		if (char === '"') {
			inString = true;
		} else if (char === '{' || char === '[') {
			depth += 1;
			if (depth > limit) return true;
		} else if (char === '}' || char === ']') {
			if (depth > 0) depth -= 1;
		}
	}
	return false;
}

function stringifyPrettyBounded(value: unknown, maxChars: number): string | null {
	let output = '';
	let overflow = false;
	const append = (text: string): void => {
		if (overflow) return;
		if (output.length + text.length > maxChars) {
			overflow = true;
			return;
		}
		output += text;
	};
	const write = (current: unknown, prefix: string): void => {
		if (overflow) return;
		if (current === null) {
			append('null');
			return;
		}
		if (typeof current === 'string') {
			append(JSON.stringify(current));
			return;
		}
		if (typeof current === 'number') {
			append(Number.isFinite(current) ? JSON.stringify(current) : 'null');
			return;
		}
		if (typeof current === 'boolean') {
			append(current ? 'true' : 'false');
			return;
		}
		if (Array.isArray(current)) {
			if (current.length === 0) {
				append('[]');
				return;
			}
			append('[\n');
			const childIndent = `${prefix}  `;
			for (let index = 0; index < current.length; index += 1) {
				append(childIndent);
				write(current[index], childIndent);
				if (overflow) return;
				if (index < current.length - 1) append(',');
				append('\n');
			}
			append(`${prefix}]`);
			return;
		}
		if (typeof current === 'object') {
			const record = current as Record<string, unknown>;
			const keys = Object.keys(record);
			if (keys.length === 0) {
				append('{}');
				return;
			}
			append('{\n');
			const childIndent = `${prefix}  `;
			for (let index = 0; index < keys.length; index += 1) {
				const key = keys[index]!;
				append(childIndent);
				append(JSON.stringify(key));
				append(': ');
				write(record[key], childIndent);
				if (overflow) return;
				if (index < keys.length - 1) append(',');
				append('\n');
			}
			append(`${prefix}}`);
			return;
		}
		append('null');
	};
	write(value, '');
	return overflow ? null : output;
}

type StrictJsonParseResult =
	| { value: unknown; pretty: string }
	| { guarded: true }
	| null;

function parseStrictJsonValue(text: string): StrictJsonParseResult {
	const trimmed = text.trim();
	if (!trimmed) return null;
	if (exceedsJsonNestingDepth(trimmed, MAX_JSON_NESTING_DEPTH)) {
		return { guarded: true };
	}
	try {
		const value: unknown = JSON.parse(trimmed);
		if (value === null || typeof value !== 'object') return null;
		const pretty = stringifyPrettyBounded(value, MAX_PRETTY_CHARS);
		if (pretty === null) return { guarded: true };
		return { value, pretty };
	} catch {
		return null;
	}
}

function isPrettyParse(
	parsed: StrictJsonParseResult
): parsed is { value: unknown; pretty: string } {
	return parsed !== null && 'pretty' in parsed;
}

/**
 * Quote-aware matching for a JSON-looking `{...}` or `[...]` container.
 * Returns the exclusive end offset, or -1 when unclosed/mismatched.
 */
function findMatchingJsonContainer(text: string, start: number): number {
	const first = text[start];
	if (first !== '{' && first !== '[') return -1;
	const stack: string[] = [];
	let inString = false;
	let escaped = false;
	for (let index = start; index < text.length; index += 1) {
		const char = text[index];
		if (inString) {
			if (escaped) escaped = false;
			else if (char === '\\') escaped = true;
			else if (char === '"') inString = false;
			continue;
		}
		if (char === '"') {
			inString = true;
		} else if (char === '{') {
			stack.push('}');
		} else if (char === '[') {
			stack.push(']');
		} else if (char === '}' || char === ']') {
			if (stack.length === 0 || stack[stack.length - 1] !== char) return -1;
			stack.pop();
			if (stack.length === 0) return index + 1;
		}
	}
	return -1;
}

function nextJsonOpenIndex(text: string, from: number): number {
	const objectIndex = text.indexOf('{', from);
	const arrayIndex = text.indexOf('[', from);
	if (objectIndex === -1) return arrayIndex;
	if (arrayIndex === -1) return objectIndex;
	return Math.min(objectIndex, arrayIndex);
}

/**
 * JSON-looking ranges used to protect literal tags inside JSON strings even
 * when the text is malformed/truncated or uses a trailing comma. Unclosed
 * containers are protected through the end of the scan window.
 */
function findJsonLikeRanges(text: string): JsonRange[] {
	const ranges: JsonRange[] = [];
	let start = 0;
	let candidates = 0;
	while (candidates < MAX_JSON_CANDIDATES) {
		const open = nextJsonOpenIndex(text, start);
		if (open === -1) break;
		candidates += 1;
		const end = findMatchingJsonContainer(text, open);
		if (end === -1) {
			ranges.push({ start: open, end: text.length });
			break;
		}
		ranges.push({ start: open, end });
		start = end;
	}
	return ranges;
}

/**
 * Find parseable JSON object/array spans with bounded candidate starts. At
 * most `MAX_JSON_CANDIDATES` container starts are attempted.
 */
function findParseableJsonSpans(text: string): ParsedJsonSpan[] {
	const spans: ParsedJsonSpan[] = [];
	let start = 0;
	let candidates = 0;
	while (candidates < MAX_JSON_CANDIDATES) {
		const open = nextJsonOpenIndex(text, start);
		if (open === -1) break;
		candidates += 1;
		const end = findMatchingJsonContainer(text, open);
		if (end !== -1) {
			const parsed = parseStrictJsonValue(text.slice(open, end));
			if (isPrettyParse(parsed)) {
				spans.push({ start: open, end, pretty: parsed.pretty });
				start = end;
				continue;
			}
			if (parsed && 'guarded' in parsed) {
				// Depth/pretty guard rejected the whole container; skip nested
				// candidates so we neither format a partial inner slice nor
				// repeatedly serialize an oversized value.
				start = end;
				continue;
			}
		}
		start = open + 1;
	}
	return spans;
}

function isInsideRange(index: number, ranges: readonly JsonRange[]): boolean {
	for (const range of ranges) {
		if (index >= range.start && index < range.end) return true;
	}
	return false;
}

function asciiLowerCode(code: number): number {
	return code >= 65 && code <= 90 ? code + 32 : code;
}

function findAsciiTag(text: string, from: number, tagLower: string): number {
	const tagLength = tagLower.length;
	const start = Math.max(0, from);
	for (let index = start; index + tagLength <= text.length; index += 1) {
		let matched = true;
		for (let offset = 0; offset < tagLength; offset += 1) {
			if (asciiLowerCode(text.charCodeAt(index + offset)) !== tagLower.charCodeAt(offset)) {
				matched = false;
				break;
			}
		}
		if (matched) return index;
	}
	return -1;
}

function findThinkOpenOutsideSpans(
	text: string,
	spans: readonly JsonRange[],
	from: number
): number {
	let open = findAsciiTag(text, from, '<think>');
	while (open !== -1 && isInsideRange(open, spans)) {
		open = findAsciiTag(text, open + 1, '<think>');
	}
	return open;
}

function findThinkCloseOutsideSpans(
	text: string,
	spans: readonly JsonRange[],
	from: number
): number {
	let close = findAsciiTag(text, from, '</think>');
	while (close !== -1 && isInsideRange(close, spans)) {
		close = findAsciiTag(text, close + 1, '</think>');
	}
	return close;
}

/**
 * Extract up to `MAX_THINK_BLOCKS` paired `<think>...</think>` blocks outside
 * parseable JSON spans. Unclosed `<think>` tags are left in the body for the
 * caller to handle so a following answer JSON remains discoverable.
 */
function extractPairedThinkBlocks(
	text: string,
	spans: readonly JsonRange[],
	thinkingParts: string[]
): { body: string; blocks: number } {
	let result = '';
	let cursor = 0;
	let searchFrom = 0;
	let blocks = 0;
	while (blocks < MAX_THINK_BLOCKS) {
		const open = findThinkOpenOutsideSpans(text, spans, searchFrom);
		if (open === -1) break;
		const close = findThinkCloseOutsideSpans(text, spans, open + 7);
		if (close === -1) break;
		const content = text.slice(open + 7, close).trim();
		if (content) thinkingParts.push(content);
		result += `${text.slice(cursor, open)}\n`;
		cursor = close + 8;
		searchFrom = cursor;
		blocks += 1;
	}
	result += text.slice(cursor);
	return { body: result, blocks };
}

function findFencedJson(
	body: string
): { pretty: string; before: string; after: string } | null {
	let from = 0;
	let candidates = 0;
	while (candidates < MAX_JSON_CANDIDATES) {
		const open = body.indexOf('```', from);
		if (open === -1) return null;
		candidates += 1;
		const lineEnd = body.indexOf('\n', open + 3);
		if (lineEnd === -1) return null;
		const header = body.slice(open + 3, lineEnd).trim().toLowerCase();
		const close = body.indexOf('```', lineEnd + 1);
		if (close === -1) return null;
		if (header === '' || header === 'json') {
			const parsed = parseStrictJsonValue(body.slice(lineEnd + 1, close));
			if (isPrettyParse(parsed)) {
				return {
					pretty: parsed.pretty,
					before: body.slice(0, open),
					after: body.slice(close + 3)
				};
			}
		}
		// Skip the complete non-json/invalid fenced block so its closing fence
		// is never mistaken for the opening fence of the next block.
		from = close + 3;
	}
	return null;
}

/**
 * Prepare raw model output for the unparsed fallback card.
 *
 * All work is bounded: inputs over `MAX_VERDICT_SCAN_BYTES` (UTF-8 bytes) are
 * returned untouched, parseable JSON spans and fenced JSON blocks attempt at
 * most `MAX_JSON_CANDIDATES` starts, and paired `<think>` extraction handles
 * at most `MAX_THINK_BLOCKS` blocks. JSON string boundaries are respected so
 * literal `<think>` text inside JSON strings is never rewritten.
 *
 * - paired `<think>...</think>` sections are extracted and merged into
 *   `thinking`; an unclosed `<think>` followed by a parseable JSON object is
 *   split into thinking + JSON, otherwise the body is kept untouched;
 * - the body is parsed as strict JSON (whole body, ```json fence, or the first
 *   parseable JSON object) and pretty-printed with surrounding prose kept;
 *   parsing failure preserves the original text.
 *
 * No eval, no HTML injection and no loose JSON repairs are performed.
 */
export function formatVerdictRaw(rawInput: string): VerdictRawPresentation {
	const rawText = typeof rawInput === 'string' ? rawInput : '';
	if (rawExceedsScanLimit(rawText)) {
		return {
			body: rawText,
			thinking: null,
			hasThinking: false,
			isJson: false,
			formatted: false
		};
	}

	const normalized = rawText.replace(/\r\n?/g, '\n');
	const thinkingParts: string[] = [];
	const initialSpans = findParseableJsonSpans(normalized);
	const initialRanges = findJsonLikeRanges(normalized);
	const paired = extractPairedThinkBlocks(normalized, initialRanges, thinkingParts);
	let body = paired.body.trim();
	let spans = body === normalized ? initialSpans : findParseableJsonSpans(body);
	const ranges = body === normalized ? initialRanges : findJsonLikeRanges(body);

	const openThink = findThinkOpenOutsideSpans(body, ranges, 0);
	if (openThink !== -1) {
		const afterStart = openThink + 7;
		const spanAfter = spans.find((span) => span.start >= afterStart);
		if (spanAfter) {
			const thought = body.slice(afterStart, spanAfter.start).trim();
			if (thought) thinkingParts.push(thought);
			body = `${body.slice(0, openThink)}${body.slice(spanAfter.start)}`.trim();
			spans = findParseableJsonSpans(body);
		}
		// No parseable JSON after an unclosed tag: leave the body untouched so
		// possible prose/content is never lost.
	}

	const thinking = thinkingParts.length > 0 ? thinkingParts.join('\n\n') : null;
	let displayBody = body;
	let isJson = false;
	let formatted = false;

	function applyPretty(pretty: string, before: string, after: string): void {
		const pieces: string[] = [];
		const left = before.trim();
		const right = after.trim();
		if (left) pieces.push(left);
		pieces.push(pretty);
		if (right) pieces.push(right);
		displayBody = pieces.join('\n\n');
		isJson = true;
		formatted = true;
	}

	const whole = parseStrictJsonValue(body);
	if (isPrettyParse(whole)) {
		displayBody = whole.pretty;
		isJson = true;
		formatted = true;
	} else {
		const fenced = findFencedJson(body);
		if (fenced) {
			applyPretty(fenced.pretty, fenced.before, fenced.after);
		} else if (spans.length > 0) {
			const span = spans[0]!;
			applyPretty(span.pretty, body.slice(0, span.start), body.slice(span.end));
		}
	}

	return {
		body: displayBody,
		thinking,
		hasThinking: thinking !== null,
		isJson,
		formatted
	};
}

/** Split the stored/optimistic conversation into ascending `seq` order. */
export function sortAiMessages(messages: readonly AlertAiMessage[]): AlertAiMessage[] {
	return [...messages].sort((left, right) => left.seq - right.seq);
}

/** Client-side validation for a follow-up question; returns null when valid. */
export function validateAiQuestion(question: string): string | null {
	const trimmed = question.trim();
	if (!trimmed) return '请输入追问内容';
	if (Array.from(trimmed).length > AI_QUESTION_MAX_CHARS) {
		return `追问内容不能超过 ${AI_QUESTION_MAX_CHARS} 个字符`;
	}
	return null;
}
