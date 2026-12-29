import createClient, { type Client } from 'openapi-fetch';

import type { components, paths } from './schema';

/**
 * Client for the Rust binary's `/api/v1` API.
 *
 * `baseUrl` is empty: the SPA and the API share an origin, so relative paths
 * work in the embedded build and under `vite dev` (with a proxy) alike.
 * `schema.ts` is generated from `docs/openapi.json` by `pnpm gen:api`; do not
 * edit it by hand.
 *
 * Every request goes through {@link createApiFetch}, which:
 * - adds `X-CSRF-Token` to same-origin cookie-authenticated write requests
 *   (the token comes from the readable `sentinel_csrf` cookie or the login
 *   response);
 * - keeps same-origin `Authorization: Bearer` support for API-token callers;
 * - reports 401 responses (other than `/auth/login`) to the registered
 *   unauthorized handler together with the auth epoch captured when the
 *   request was sent, so a stale 401 cannot sign out a newer session.
 */
export const CSRF_COOKIE = 'sentinel_csrf';
/** Upper bound for a parsed `Retry-After` value (24 hours). */
export const MAX_RETRY_AFTER_SECONDS = 86_400;
const LOGIN_PATH = '/api/v1/auth/login';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export type Health = components['schemas']['HealthResponse'];
export type ServiceAction = components['schemas']['ServiceAction'];
export type ServiceOperationStatus = components['schemas']['ServiceOperationStatus'];
export type ServiceOperation = components['schemas']['ServiceOperationResponse'];
export type Sensor = components['schemas']['SensorResponse'];
/**
 * One alert row. `alert_id` and `flow_id` are decimal strings, not numbers:
 * both are full 64-bit values and JavaScript numbers cannot hold them exactly.
 */
export type AlertItem = components['schemas']['AlertItem'];
export type AlertList = components['schemas']['AlertListResponse'];
export type AlertRelated = components['schemas']['AlertRelatedResponse'];
export type AlertTimeline = components['schemas']['AlertTimelineResponse'];
export type AlertState = components['schemas']['AlertStateResponse'];
export type AlertStateStatus = 'open' | 'acknowledged' | 'closed' | 'false_positive';
export type AlertTimeseries = components['schemas']['AlertTimeseriesResponse'];
export type AlertTimeseriesPoint = components['schemas']['AlertTimeseriesPoint'];
export type AlertExportReport = components['schemas']['AlertExportReport'];
export type AlertRaw = components['schemas']['AlertRawResponse'];
export type AlertPayload = components['schemas']['AlertPayloadResponse'];
export type FlowSummary = components['schemas']['FlowSummary'];
export type AlertBatchStateInput = components['schemas']['AlertBatchStateRequest'];
export type AlertBatchStateResponse = components['schemas']['AlertBatchStateResponse'];
export type AlertGroupItem = components['schemas']['AlertGroupItem'];
export type AlertGroupList = components['schemas']['AlertGroupListResponse'];
export type AlertGroupRule = components['schemas']['AlertGroupRule'];
export type AlertGroupEventItem = components['schemas']['AlertGroupEventItem'];
export type AlertGroupEvents = components['schemas']['AlertGroupEventsResponse'];
export type AlertGroupKey = components['schemas']['AlertGroupKey'];
export type AlertGroupStateScope = components['schemas']['AlertGroupStateScope'];
export type AlertGroupStateRequest = components['schemas']['AlertGroupStateRequest'];
export type AlertGroupStateResponse = components['schemas']['AlertGroupStateResponse'];
export type AlertGroupStateItem = components['schemas']['AlertGroupStateItem'];
export type TimelineEntry = components['schemas']['TimelineEntry'];
export type Suppression = components['schemas']['SuppressionItem'];
export type SuppressionList = components['schemas']['SuppressionListResponse'];
export type SuppressionMatchType =
	| 'category'
	| 'tag'
	| 'mitre_tactic'
	| 'signature'
	| 'src_ip'
	| 'dst_ip'
	| 'cidr'
	| 'port'
	| 'domain';
export type PcapItem = components['schemas']['PcapItem'];
export type PcapList = components['schemas']['PcapListResponse'];
export type FlowItem = components['schemas']['FlowItem'];
export type FlowList = components['schemas']['FlowListResponse'];
export type EventItem = components['schemas']['EventItem'];
export type EventList = components['schemas']['EventListResponse'];
export type EventKind = 'dns' | 'tls' | 'http';
export type Dashboard = components['schemas']['DashboardResponse'];
export type DashboardWindow = components['schemas']['DashboardWindow'];
export type DashboardWorkbench = components['schemas']['Workbench'];
export type DashboardStatusCount = components['schemas']['StatusCount'];
export type SourceRankItem = components['schemas']['SourceRankItem'];
export type TargetRankItem = components['schemas']['TargetRankItem'];
export type EventTypeStats = components['schemas']['EventTypeStats'];
export type TrendPoint = components['schemas']['TrendPoint'];
export type RecentEvent = components['schemas']['RecentEvent'];
export type SankeyData = components['schemas']['SankeyData'];
export type SankeyNode = components['schemas']['SankeyNode'];
export type SankeyLink = components['schemas']['SankeyLink'];
export type Overview = components['schemas']['OverviewResponse'];
export type OverviewWindow = components['schemas']['OverviewWindow'];
export type OverviewAlerts = components['schemas']['AlertOverview'];
export type OverviewSeverityCount = components['schemas']['AlertSeverityCount'];
export type OverviewTrendPoint = components['schemas']['OverviewTrendPoint'];
export type OverviewSignature = components['schemas']['SignatureRankItem'];
export type OverviewEventType = components['schemas']['OverviewEventTypeItem'];
export type OverviewPort = components['schemas']['PortCountItem'];
export type OverviewTraffic = components['schemas']['TrafficOverview'];
export type OverviewProtocol = components['schemas']['ProtocolTrafficItem'];
export type OverviewEvents = components['schemas']['EventsOverview'];
export type OverviewEventTypeOverview = components['schemas']['EventTypeOverview'];
export type OverviewEventValue = components['schemas']['EventValueCount'];
export type OverviewWindowPreset = '1h' | '24h' | '7d';
export type Me = components['schemas']['MeResponse'];
export type Session = components['schemas']['SessionResponse'];
export type Role = components['schemas']['Role'];
export type RuleSource = components['schemas']['RuleSourceView'];
export type RuleSourceList = components['schemas']['RuleSourceListResponse'];
export type RuleUpdate = components['schemas']['RuleUpdateView'];
export type RuleTask = components['schemas']['RuleTaskView'];
export type RulesStatus = components['schemas']['RuleStatusResponse'];
export type RuleAction = components['schemas']['RuleActionResponse'];
export type RuleEffectiveness = components['schemas']['RuleEffectivenessResponse'];
export type RuleEffectivenessItem = components['schemas']['RuleEffectivenessItem'];
export type RuleEffectivenessDay = components['schemas']['RuleEffectivenessDay'];
export type RuleEffectivenessSummary = components['schemas']['RuleEffectivenessSummary'];
export type RuleEffectivenessWindow = components['schemas']['RuleEffectivenessWindow'];
export type RuleVersionItem = components['schemas']['RuleVersionItem'];
export type RuleVersionList = components['schemas']['RuleVersionListResponse'];
export type RuleVersionDetail = components['schemas']['RuleVersionDetail'];
export type RuleVersionSourceSummary = components['schemas']['RuleVersionSourceSummary'];
export type RuleVersionOverrides = components['schemas']['RuleVersionOverrides'];
export type RuleDiff = components['schemas']['RuleDiffResponse'];
export type RuleDiffItem = components['schemas']['RuleDiffItem'];
export type RuleDiffSide = components['schemas']['RuleDiffSide'];
export type RuleDiffCounts = components['schemas']['RuleDiffCounts'];
export type AssetNetwork = components['schemas']['AssetNetworkView'];
export type Asset = components['schemas']['AssetView'];
export type AssetList = components['schemas']['AssetListResponse'];
export type AssetInput = components['schemas']['AssetRequest'];
export type AssetNetworkInput = components['schemas']['AssetNetworkRequest'];
export type AssetProfile = components['schemas']['AssetProfileResponse'];
export type AssetProfileAlert = components['schemas']['ProfileRecentAlert'];
export type AssetProfileWindow = components['schemas']['AssetProfileWindow'];
export type ProfileRetention = components['schemas']['ProfileRetention'];
export type ManualAsset = components['schemas']['ManualAsset'];
export type PassiveHost = components['schemas']['PassiveHost'];
export type PassiveHostList = components['schemas']['PassiveHostListResponse'];
export type PassiveHostProfile = components['schemas']['PassiveHostProfile'];
export type PassiveHostGeo = components['schemas']['PassiveHostGeo'];
export type PassiveHostTls = components['schemas']['PassiveHostTls'];
export type PassiveAlertSummary = components['schemas']['PassiveAlertSummary'];
export type PassiveSeverityCount = components['schemas']['PassiveSeverityCount'];
export type PassiveStatusCount = components['schemas']['PassiveStatusCount'];
export type PassiveDomainItem = components['schemas']['PassiveDomainItem'];
export type PassiveDomainList = components['schemas']['PassiveDomainListResponse'];
export type PassiveUrlItem = components['schemas']['PassiveUrlItem'];
export type PassiveUrlList = components['schemas']['PassiveUrlListResponse'];
export type PassiveCertificateItem = components['schemas']['PassiveCertificateItem'];
export type PassiveCertificateList = components['schemas']['PassiveCertificateListResponse'];
export type PassiveServiceItem = components['schemas']['PassiveServiceItem'];
export type PassiveServiceList = components['schemas']['PassiveServiceListResponse'];
export type NtpStatusResponse = components['schemas']['NtpStatusResponse'];
export type NtpApplyResponse = components['schemas']['NtpApplyResponse'];
export type NtpResyncResponse = components['schemas']['NtpResyncResponse'];
export type SettingsSummary = components['schemas']['SettingsResponse'];
/** Partial desired-state body accepted by `PATCH`/`PUT /api/v1/settings`. */
export type SettingsPatch = Partial<components['schemas']['SettingsPatch']>;
export type SettingsApplyResult = components['schemas']['SettingsApplyResponse'];
export type SettingsLastApply = components['schemas']['SettingsLastApply'];
export type SettingsExport = components['schemas']['SettingsExportResponse'];
export type SettingsImportRequest = components['schemas']['SettingsImportRequest'];
export type SettingsRuleSource = components['schemas']['SettingsRuleSource'];
export type SettingsFileState = components['schemas']['SettingsFileState'];
export type SettingsFileHash = components['schemas']['SettingsFileHash'];
export type SyslogTestResult = components['schemas']['SyslogTestResponse'];
export type AuditItem = components['schemas']['AuditItem'];
export type AuditList = components['schemas']['AuditListResponse'];
export type TokenSummary = components['schemas']['TokenSummary'];
export type TokenList = components['schemas']['TokenListResponse'];
export type TokenCreated = components['schemas']['TokenCreatedResponse'];
export type TokenCreateInput = components['schemas']['TokenCreateRequest'];
export type TokenScope = components['schemas']['Scope'];
export type UserView = components['schemas']['UserView'];
export type UserList = components['schemas']['UserListResponse'];
export type UserCreateInput = components['schemas']['UserCreateRequest'];
export type UserCreated = components['schemas']['UserCreateResponse'];
export type UserUpdateInput = components['schemas']['UserUpdateRequest'];
export type ResetPasswordInput = components['schemas']['ResetPasswordRequest'];
export type ResetPasswordResult = components['schemas']['ResetPasswordResponse'];
export type WatchTarget = components['schemas']['WatchTarget'];
export type WatchTargetList = components['schemas']['WatchTargetListResponse'];
export type WatchTargetInput = components['schemas']['WatchTargetRequest'];
export type WatchTargetUpdateInput = components['schemas']['WatchTargetUpdateRequest'];
export type WatchTargetStats = components['schemas']['WatchTargetStats'];
export type WatchStatsMetric = components['schemas']['WatchStatsMetric'];
export type WatchHits = components['schemas']['WatchHitsResponse'];
export type WatchHitsTarget = components['schemas']['WatchHitsTarget'];
export type WatchHitsAlerts = components['schemas']['WatchHitsAlerts'];
export type WatchHitsTraffic = components['schemas']['WatchHitsTraffic'];
export type WatchAlertSample = components['schemas']['WatchAlertSample'];
export type WatchTrafficSample = components['schemas']['WatchTrafficSample'];
export type WatchSeverityCount = components['schemas']['WatchSeverityCount'];
export type WatchStatusCount = components['schemas']['WatchStatusCount'];
export type WatchGroup = components['schemas']['WatchGroup'];
export type WatchGroupList = components['schemas']['WatchGroupListResponse'];
export type WatchGroupInput = components['schemas']['WatchGroupRequest'];
export type WatchGroupUpdateInput = components['schemas']['WatchGroupUpdateRequest'];
export type WatchImportInput = components['schemas']['WatchImportRequest'];
export type WatchImportResult = components['schemas']['WatchImportResponse'];
export type WatchImportIssue = components['schemas']['ImportIssue'];
export type ApiClient = Client<paths>;
type ErrorEnvelope = components['schemas']['ErrorResponse'];

/** An API failure that carries the HTTP status and the server's error code. */
export interface ApiErrorOptions {
	field?: string;
	retryAfterSeconds?: number;
	message?: string;
}

export class ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly detail: string;
	readonly field?: string;
	readonly retryAfterSeconds?: number;

	constructor(status: number, code: string, detail: string, options: ApiErrorOptions = {}) {
		super(options.message ?? `${code}: ${detail} (HTTP ${status})`);
		this.name = 'ApiError';
		this.status = status;
		this.code = code;
		this.detail = detail;
		this.field = options.field;
		this.retryAfterSeconds = options.retryAfterSeconds;
	}
}

// --- CSRF token state ------------------------------------------------------

let memoryCsrfToken: string | null = null;

/** Remember the token from the login response. Pass `null` to clear it. */
export function setCsrfToken(token: string | null | undefined): void {
	const trimmed = token?.trim();
	memoryCsrfToken = trimmed ? trimmed : null;
}

export function clearCsrfToken(): void {
	memoryCsrfToken = null;
}

/** Read one cookie value from a `Cookie` header string. */
export function parseCookieValue(cookieHeader: string, name: string): string | null {
	for (const part of cookieHeader.split(';')) {
		const trimmed = part.trim();
		if (!trimmed) continue;
		const separator = trimmed.indexOf('=');
		if (separator === -1) continue;
		if (trimmed.slice(0, separator).trim() !== name) continue;
		const raw = trimmed.slice(separator + 1);
		if (!raw) return null;
		try {
			return decodeURIComponent(raw);
		} catch {
			return raw;
		}
	}
	return null;
}

/** The readable CSRF cookie set alongside the session cookie. */
export function readCsrfCookie(): string | null {
	if (typeof document === 'undefined') return null;
	return parseCookieValue(document.cookie, CSRF_COOKIE);
}

/** Cookie first (survives a reload), then the token captured at login. */
export function getCsrfToken(): string | null {
	return readCsrfCookie() ?? memoryCsrfToken;
}

// --- Bearer token, auth epoch and 401 hook ----------------------------------

let bearerToken: string | null = null;
let authEpoch = 0;
let unauthorizedHandler: ((epoch: number) => void) | null = null;

/** Configure a bearer token for API-token callers (skips CSRF, like the backend). */
export function setBearerToken(token: string | null | undefined): void {
	const trimmed = token?.trim();
	bearerToken = trimmed ? trimmed : null;
}

export function getBearerToken(): string | null {
	return bearerToken;
}

/** Current authentication generation; bumped on login/logout and valid 401s. */
export function getAuthEpoch(): number {
	return authEpoch;
}

/** Start a new authentication generation and return the new epoch. */
export function advanceAuthEpoch(): number {
	authEpoch += 1;
	return authEpoch;
}

/** Register the callback invoked when an API request answers 401. */
export function setUnauthorizedHandler(handler: ((epoch: number) => void) | null): void {
	unauthorizedHandler = handler;
}

// --- Fetch wrapper ----------------------------------------------------------

export interface ApiClientOptions {
	baseUrl?: string;
	fetch?: (input: Request) => Promise<Response>;
	getCsrfToken?: () => string | null;
	getBearerToken?: () => string | null;
	/** Origin that counts as same-origin for sensitive headers (defaults to window.location.origin). */
	getOrigin?: () => string | null;
	/** Auth generation provider (defaults to the module auth epoch). */
	getEpoch?: () => number;
	onUnauthorized?: (epoch: number) => void;
}

function defaultOrigin(): string | null {
	if (typeof window !== 'undefined' && window.location) {
		return window.location.origin;
	}
	return null;
}

/**
 * Build the fetch wrapper used by the client. Exported so tests can inject a
 * fake fetch, a fake cookie jar, an origin and a spy for the 401 hook.
 */
export function createApiFetch(
	options: ApiClientOptions = {}
): (request: Request) => Promise<Response> {
	const fetchImpl = options.fetch ?? ((request: Request) => globalThis.fetch(request));
	const csrfProvider = options.getCsrfToken ?? getCsrfToken;
	const bearerProvider = options.getBearerToken ?? getBearerToken;
	const originProvider = options.getOrigin ?? defaultOrigin;
	const epochProvider = options.getEpoch ?? getAuthEpoch;
	const unauthorized = options.onUnauthorized ?? ((epoch: number) => unauthorizedHandler?.(epoch));

	return async (request: Request): Promise<Response> => {
		const origin = originProvider();
		const url = new URL(request.url, origin ?? 'http://sentinel.invalid');
		const sameOrigin = origin !== null && url.origin === origin;
		const isLogin = url.pathname === LOGIN_PATH;
		const headers = new Headers(request.headers);

		if (sameOrigin && !headers.has('authorization')) {
			const token = bearerProvider();
			if (token) {
				headers.set('authorization', `Bearer ${token}`);
			}
		}

		const authorization = headers.get('authorization');
		const usesBearer = authorization !== null && /^Bearer\s/i.test(authorization);
		if (
			sameOrigin &&
			!usesBearer &&
			!isLogin &&
			!SAFE_METHODS.has(request.method.toUpperCase())
		) {
			const token = csrfProvider();
			if (token) {
				headers.set('X-CSRF-Token', token);
			}
		}

		// Preserve the caller's AbortSignal explicitly so request timeouts and
		// component teardown can really abort the underlying fetch.
		const outgoing = new Request(request, { headers, signal: request.signal });
		const requestEpoch = epochProvider();
		const response = await fetchImpl(outgoing);
		if (response.status === 401 && !isLogin) {
			unauthorized(requestEpoch);
		}
		return response;
	};
}

/** Build a typed client with the auth-aware fetch wrapper. */
export function createApiClient(options: ApiClientOptions = {}): ApiClient {
	return createClient<paths>({
		baseUrl: options.baseUrl ?? '',
		fetch: createApiFetch(options)
	});
}

/** Default same-origin client used by the SPA. */
export const api: ApiClient = createApiClient();

// --- Error helpers ----------------------------------------------------------

/** Parse `Retry-After` (delta-seconds or HTTP date) into bounded whole seconds. */
export function parseRetryAfter(value: string | null, now = Date.now()): number | undefined {
	if (!value) return undefined;
	const trimmed = value.trim();
	if (!trimmed) return undefined;
	if (/^\d+$/.test(trimmed)) {
		const seconds = Number(trimmed);
		if (!Number.isFinite(seconds)) return MAX_RETRY_AFTER_SECONDS;
		return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(0, Math.floor(seconds)));
	}
	const at = Date.parse(trimmed);
	if (Number.isNaN(at)) return undefined;
	const seconds = Math.ceil((at - now) / 1000);
	if (!Number.isFinite(seconds)) return MAX_RETRY_AFTER_SECONDS;
	return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(0, seconds));
}

/**
 * Turn an openapi-fetch error body into an `ApiError` carrying the server's
 * `code`, `message`, `field` and any `Retry-After` hint.
 */
function toError(status: number, body: unknown, response: Response): ApiError {
	const retryAfterSeconds = parseRetryAfter(response.headers.get('retry-after'));
	// `parseAs: 'text'`/`'blob'` callers can still receive the JSON error
	// envelope as raw text when the error content type differs; decode it so
	// the server's code/field/message still reach the UI.
	let payload: unknown = body;
	if (typeof payload === 'string') {
		const text = payload.trim();
		if (text.startsWith('{')) {
			try {
				payload = JSON.parse(text);
			} catch {
				// Not an error envelope; fall back to the generic status error.
			}
		}
	}
	if (payload && typeof payload === 'object' && 'error' in payload) {
		const envelope = (payload as ErrorEnvelope).error;
		if (envelope && typeof envelope === 'object') {
			return new ApiError(status, envelope.code, envelope.message, {
				field: envelope.field ?? undefined,
				retryAfterSeconds
			});
		}
	}
	return new ApiError(status, 'http_error', '', {
		retryAfterSeconds,
		message: `request failed with HTTP ${status}`
	});
}

/**
 * Shared message for the backend's global alert_state status-filter ceiling.
 * Applies to grouped list/events, event raw-alert expansion and group writes.
 */
export const STATUS_FILTER_LIMIT_MESSAGE =
	'状态筛选命中的历史处置记录超过 1000 条（全局上限），折叠组视图暂不支持该状态筛选，请清除状态筛选后重试';

export function isStatusFilterLimitDetail(detail: string | null | undefined): boolean {
	return (detail ?? '')
		.toLowerCase()
		.includes('status filter matches or excludes more than 1000');
}

/** A short Chinese description of an API failure for page-level error states. */
export function describeApiError(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return '登录状态已失效，请重新登录';
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return '凭证已过期，请刷新页面或重新登录';
			return '当前账号无权执行此操作';
		}
		if (error.status === 503) return '数据服务暂不可用，请稍后重试';
		if (error.status === 400) {
			if (isStatusFilterLimitDetail(error.detail)) return STATUS_FILTER_LIMIT_MESSAGE;
			return '请求失败（HTTP 400）：请求参数无效，请检查输入后重试';
		}
		if (error.status === 404) return '请求失败（HTTP 404）：请求的内容不存在或已不可用';
		if (error.status === 409) return '请求失败（HTTP 409）：操作冲突，请稍后重试';
		if (error.status >= 500) {
			return `请求失败（HTTP ${error.status}）：服务处理失败，请稍后重试`;
		}
		if (error.status >= 400) {
			return `请求失败（HTTP ${error.status}）：请求无法完成，请检查输入后重试`;
		}
		return '请求失败';
	}
	if (
		error &&
		typeof error === 'object' &&
		'name' in error &&
		(error as { name?: unknown }).name === 'AbortError'
	) {
		return '请求已取消';
	}
	if (error instanceof Error) {
		return '无法连接服务，请确认服务已启动或联系管理员';
	}
	return '请求失败';
}

// --- Endpoint helpers -------------------------------------------------------

/** Filters accepted by `GET /api/v1/alerts` (same names as the backend). */
export interface AlertFilterQuery {
	/** Inclusive lower bound, RFC 3339. */
	from?: string;
	/** Exclusive upper bound, RFC 3339. */
	to?: string;
	/** Sensor that recorded the alert. */
	sensor_id?: string;
	/** One signature id or a comma-separated list. */
	signature_id?: string;
	/** One severity or a comma-separated list (1 = high). */
	severity?: string;
	/** One event type or a comma-separated list. */
	event_type?: string;
	/** One asset name or a comma-separated list (src_asset or dst_asset). */
	asset?: string;
	/** Single exact asset name (commas kept as part of the name). */
	asset_name?: string;
	/** Exact source IP address (IPv4 or IPv6). */
	src_ip?: string;
	/** Exact destination IP address (IPv4 or IPv6). */
	dst_ip?: string;
	/** Single IPv4/IPv6 CIDR matched against source or destination. */
	cidr?: string;
	/**
	 * Exact destination port, 0-65535 (0 is the unset/missing port). Filter
	 * form state keeps the text value; the client helpers convert valid digits
	 * to the numeric query parameter the generated schema expects.
	 */
	dst_port?: string;
	/** Exact, case-sensitive transport protocol (e.g. TCP or UDP). */
	proto?: string;
	/** Target asset group, non-empty, at most 256 UTF-8 bytes. */
	asset_group?: string;
	/** 仅看失陷主机：true 时只返回存在主机失陷判定且不为 false_positive 的告警。 */
	host_compromised?: boolean;
	/** Triage status filter: open, acknowledged, closed, false_positive or untriaged. */
	status?: string;
	/** Accepted and ignored by the backend; full-text search is not implemented. */
	q?: string;
}

/** Options accepted by {@link listAlerts}. */
export interface ListAlertsOptions extends AlertFilterQuery {
	/** Page size, 1-500. The server defaults to 50. */
	limit?: number;
	/** `next_cursor` from the previous page. */
	cursor?: string;
}

/** Options accepted by {@link listAlertGroups}. */
export interface ListAlertGroupsOptions extends AlertFilterQuery {
	/** Page size, 1-200. The server defaults to 50. */
	limit?: number;
	/** `next_cursor` from the previous page. */
	cursor?: string;
}

/** Required group key plus scope filters accepted by {@link listAlertGroupEvents}. */
export interface ListAlertGroupEventsOptions {
	sensor_id: string;
	src_ip: string;
	dst_ip: string;
	dst_port: number;
	proto: string;
	/** Page size, 1-100. The server defaults to 20. */
	limit?: number;
	/** `next_cursor` from the previous page. */
	cursor?: string;
	from?: string;
	to?: string;
	signature_id?: string;
	severity?: string;
	event_type?: string;
	asset?: string;
	asset_name?: string;
	asset_group?: string;
	host_compromised?: boolean;
	status?: string;
	/** Accepted and ignored by the backend; full-text search is not implemented. */
	q?: string;
}

/** Input accepted by {@link setAlertGroupsState}. */
export type AlertGroupStateInput = AlertGroupStateRequest;

/** Query used to narrow the base-alert lookup of detail/related/timeline. */
export interface AlertFocusQuery {
	sensor_id?: string;
	from?: string;
	to?: string;
}

export interface RelatedAlertsOptions extends AlertFocusQuery {
	window_seconds?: number;
}

export interface TimelineOptions extends AlertFocusQuery {
	window_seconds?: number;
}

/** Options accepted by {@link getAlertTimeseries}. */
export interface AlertTimeseriesOptions extends AlertFilterQuery {
	/** Bucket width; omitted or 300 (5 minutes) only. */
	bucket_seconds?: number;
}

/** Options accepted by alert export downloads. */
export interface AlertExportOptions extends AlertFocusQuery {
	window_seconds?: number;
}

/** Filters accepted by `GET /api/v1/flows`. */
export interface FlowFilterQuery {
	from?: string;
	to?: string;
	sensor_id?: string;
	flow_id?: string;
	ip?: string;
	src_ip?: string;
	dst_ip?: string;
	/** Single IPv4/IPv6 CIDR matched against source or destination. */
	cidr?: string;
	src_port?: string;
	dst_port?: string;
	port?: string;
	proto?: string;
	app_proto?: string;
}

export interface ListFlowsOptions extends FlowFilterQuery {
	limit?: number;
	cursor?: string;
}

/** Filters accepted by `GET /api/v1/events/{event_type}`. */
export interface EventFilterQuery {
	from?: string;
	to?: string;
	sensor_id?: string;
	flow_id?: string;
	ip?: string;
	src_ip?: string;
	dst_ip?: string;
	src_port?: string;
	dst_port?: string;
	port?: string;
	domain?: string;
}

export interface ListEventsOptions extends EventFilterQuery {
	limit?: number;
	cursor?: string;
}

export interface ListSuppressionsOptions {
	limit?: number;
	cursor?: string;
}

export interface SuppressionInput {
	match_type: SuppressionMatchType | string;
	match_value: string;
	reason?: string | null;
	expires_at?: string | null;
	/** 1 = Monday .. 7 = Sunday; omitted or [] means every day. */
	weekdays?: number[] | null;
	/** Local HH:MM in the backend rules.timezone; pair with end_time. */
	start_time?: string | null;
	/** Local HH:MM; earlier than start_time spans midnight. */
	end_time?: string | null;
}

export interface ListPcapOptions {
	flow_id?: string;
	alert_id?: string;
	sensor_id?: string;
	limit?: number;
	cursor?: string;
}

function compactQuery<T extends object>(input: T): T {
	const query: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(input)) {
		if (value === undefined || value === null || value === '') continue;
		query[key] = value;
	}
	return query as T;
}

/**
 * Build a query record for alert-list endpoints. `dst_port` is stored as text
 * in filter form state, so convert valid 0-65535 digit strings to the numeric
 * value the OpenAPI schema declares instead of relying on the browser to
 * serialize a string query parameter.
 */
export function alertFilterQuery(filters: AlertFilterQuery): Record<string, unknown> {
	const query = compactQuery(filters) as Record<string, unknown>;
	// An empty protocol is a meaningful group key (e.g. anomalies without a
	// transport protocol), so keep `proto=` instead of dropping it.
	if (filters.proto !== undefined) query.proto = filters.proto;
	if (query.dst_port !== undefined) {
		const raw = String(query.dst_port).trim();
		if (/^\d{1,5}$/.test(raw)) {
			const port = Number(raw);
			if (Number.isInteger(port) && port >= 0 && port <= 65535) {
				query.dst_port = port;
			}
		}
	}
	return query;
}

/**
 * `GET /api/v1/health`. Resolves to the payload or throws; callers decide how
 * to present an unreachable backend.
 */
export async function getHealth(client: Client<paths> = api): Promise<Health> {
	const { data, error, response } = await client.GET('/api/v1/health');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/**
 * Result of {@link probeHealth}: never throws. `data` is present on 200 and
 * also on the 503 degraded response, whose body is still a `HealthResponse`.
 */
export interface HealthProbe {
	ok: boolean;
	status: number | null;
	data?: Health;
	error?: string;
}

function asHealthPayload(value: unknown): Health | undefined {
	if (!value || typeof value !== 'object') return undefined;
	const candidate = value as Record<string, unknown>;
	if (
		typeof candidate.status !== 'string' ||
		typeof candidate.clickhouse !== 'string' ||
		typeof candidate.schema_ready !== 'boolean' ||
		typeof candidate.uptime_seconds !== 'number'
	) {
		return undefined;
	}
	return candidate as unknown as Health;
}

/** Optional per-request abort signal accepted by the service-control wrappers. */
export interface ApiCallOptions {
	signal?: AbortSignal;
}

/**
 * `GET /api/v1/health` without throwing: network errors and 503 degraded
 * responses come back as `{ ok: false }` and, when the 503 body is a
 * `HealthResponse`, `data` still carries it for the restart poller.
 */
export async function probeHealth(
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<HealthProbe> {
	try {
		const { data, error, response } = await client.GET('/api/v1/health', {
			cache: 'no-store',
			signal: options.signal
		});
		const health = asHealthPayload(data) ?? asHealthPayload(error);
		const status = response.status;
		if (response.ok && health) {
			return { ok: true, status, data: health };
		}
		if (health) {
			return { ok: false, status, data: health, error: `HTTP ${status}` };
		}
		return { ok: false, status, error: `HTTP ${status}` };
	} catch (err) {
		return {
			ok: false,
			status: null,
			error: err instanceof Error ? err.message : String(err)
		};
	}
}

// --- Service control endpoints ---------------------------------------------

/** `POST /api/v1/system/restart`: 202 with the accepted restart operation. */
export async function restartSentinel(
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<ServiceOperation> {
	const { data, error, response } = await client.POST('/api/v1/system/restart', {
		signal: options.signal
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/system/suricata/reload`: 202 with the reload operation. */
export async function reloadSuricataRules(
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<ServiceOperation> {
	const { data, error, response } = await client.POST('/api/v1/system/suricata/reload', {
		signal: options.signal
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/**
 * `GET /api/v1/system/operations/{id}`: poll one service operation.
 * `cache: 'no-store'` keeps proxies/browsers from replaying a stale `running`.
 */
export async function getServiceOperation(
	id: string,
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<ServiceOperation> {
	const { data, error, response } = await client.GET('/api/v1/system/operations/{id}', {
		params: { path: { id } },
		cache: 'no-store',
		signal: options.signal
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

// --- Host NTP endpoints -----------------------------------------------------

/**
 * `GET /api/v1/system/ntp/status`: host NTP status through the control helper.
 * Helper failures degrade to HTTP 200 with `available=false` and `message`, so
 * this still resolves to a status payload in that case.
 */
export async function getNtpStatus(
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<NtpStatusResponse> {
	const { data, error, response } = await client.GET('/api/v1/system/ntp/status', {
		cache: 'no-store',
		signal: options.signal
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/system/ntp/apply`: push the applied NTP config to the host (admin). */
export async function applyNtpToHost(
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<NtpApplyResponse> {
	const { data, error, response } = await client.POST('/api/v1/system/ntp/apply', {
		signal: options.signal
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/system/ntp/resync`: force the host to resynchronise time (admin). */
export async function resyncNtp(
	client: Client<paths> = api,
	options: ApiCallOptions = {}
): Promise<NtpResyncResponse> {
	const { data, error, response } = await client.POST('/api/v1/system/ntp/resync', {
		signal: options.signal
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts`, newest first, with optional filters. */
export async function listAlerts(
	options: ListAlertsOptions = {},
	client: Client<paths> = api
): Promise<AlertList> {
	const { limit, cursor, ...filters } = options;
	const query: Record<string, unknown> = alertFilterQuery(filters);
	if (limit !== undefined) query.limit = limit;
	if (cursor !== undefined) query.cursor = cursor;

	type AlertsQuery = NonNullable<paths['/api/v1/alerts']['get']['parameters']['query']>;
	const { data, error, response } = await client.GET('/api/v1/alerts', {
		params: { query: query as AlertsQuery }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/groups`, folded groups newest `last_ts` first. */
export async function listAlertGroups(
	options: ListAlertGroupsOptions = {},
	client: Client<paths> = api
): Promise<AlertGroupList> {
	const { limit, cursor, ...filters } = options;
	const query: Record<string, unknown> = alertFilterQuery(filters);
	if (limit !== undefined) query.limit = limit;
	if (cursor !== undefined) query.cursor = cursor;

	type GroupQuery = NonNullable<
		paths['/api/v1/alerts/groups']['get']['parameters']['query']
	>;
	const { data, error, response } = await client.GET('/api/v1/alerts/groups', {
		params: { query: query as GroupQuery }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/groups/events`: 60-second events of one folded group. */
export async function listAlertGroupEvents(
	options: ListAlertGroupEventsOptions,
	client: Client<paths> = api
): Promise<AlertGroupEvents> {
	const { limit, cursor, ...filters } = options;
	const query: Record<string, unknown> = {};
	if (limit !== undefined) query.limit = limit;
	if (cursor !== undefined) query.cursor = cursor;
	Object.assign(query, compactQuery(filters));
	// Group keys may legitimately carry an empty protocol; send it explicitly.
	if (filters.proto !== undefined) query.proto = filters.proto;

	type EventsQuery = NonNullable<
		paths['/api/v1/alerts/groups/events']['get']['parameters']['query']
	>;
	const { data, error, response } = await client.GET('/api/v1/alerts/groups/events', {
		params: { query: query as EventsQuery }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/alerts/groups/state`: apply one triage state to every member of selected groups. */
export async function setAlertGroupsState(
	body: AlertGroupStateInput,
	client: Client<paths> = api
): Promise<AlertGroupStateResponse> {
	const { data, error, response } = await client.POST('/api/v1/alerts/groups/state', {
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/timeseries`: fixed 5-minute alert counts with the list filters. */
export async function getAlertTimeseries(
	options: AlertTimeseriesOptions = {},
	client: Client<paths> = api
): Promise<AlertTimeseries> {
	const { bucket_seconds, ...filters } = options;
	const query: Record<string, unknown> = alertFilterQuery(filters);
	if (bucket_seconds !== undefined) query.bucket_seconds = bucket_seconds;
	type TimeseriesQuery = NonNullable<
		paths['/api/v1/alerts/timeseries']['get']['parameters']['query']
	>;
	const { data, error, response } = await client.GET('/api/v1/alerts/timeseries', {
		params: { query: query as TimeseriesQuery }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/dashboard`, sharing the `/api/v1/alerts` filter parameters. */
export async function listDashboard(
	options: AlertFilterQuery = {},
	client: Client<paths> = api
): Promise<Dashboard> {
	const query = alertFilterQuery(options);
	const { data, error, response } = await client.GET('/api/v1/dashboard', {
		params: {
			query: query as NonNullable<
				paths['/api/v1/dashboard']['get']['parameters']['query']
			>
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

export interface OverviewOptions {
	/** Fixed overview window preset; the backend defaults to `24h`. */
	window?: OverviewWindowPreset;
}

/** `GET /api/v1/overview`: fixed-window aggregates for the overview screen. */
export async function listOverview(
	options: OverviewOptions = {},
	client: Client<paths> = api
): Promise<Overview> {
	const query: { window?: OverviewWindowPreset } = {};
	if (options.window) query.window = options.window;
	const { data, error, response } = await client.GET('/api/v1/overview', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** Convert a validated port filter string to the backend's numeric query type. */
function portNumber(raw: string | undefined): number | undefined {
	if (raw === undefined || raw === '') return undefined;
	const value = Number(raw);
	if (!Number.isInteger(value) || value < 0 || value > 65535) return undefined;
	return value;
}

/** `GET /api/v1/flows`, newest first, with optional filters and keyset paging. */
export async function listFlows(
	options: ListFlowsOptions = {},
	client: Client<paths> = api
): Promise<FlowList> {
	const { limit, cursor, ...filters } = options;
	type FlowQuery = NonNullable<paths['/api/v1/flows']['get']['parameters']['query']>;
	const query: FlowQuery = {};
	if (limit !== undefined) query.limit = limit;
	if (cursor !== undefined) query.cursor = cursor;
	if (filters.from) query.from = filters.from;
	if (filters.to) query.to = filters.to;
	if (filters.sensor_id) query.sensor_id = filters.sensor_id;
	if (filters.flow_id) query.flow_id = filters.flow_id;
	if (filters.ip) query.ip = filters.ip;
	if (filters.src_ip) query.src_ip = filters.src_ip;
	if (filters.dst_ip) query.dst_ip = filters.dst_ip;
	if (filters.cidr) query.cidr = filters.cidr;
	const srcPort = portNumber(filters.src_port);
	if (srcPort !== undefined) query.src_port = srcPort;
	const dstPort = portNumber(filters.dst_port);
	if (dstPort !== undefined) query.dst_port = dstPort;
	const port = portNumber(filters.port);
	if (port !== undefined) query.port = port;
	if (filters.proto) query.proto = filters.proto;
	if (filters.app_proto) query.app_proto = filters.app_proto;
	const { data, error, response } = await client.GET('/api/v1/flows', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/events/{event_type}` for dns/tls/http, newest first. */
export async function listEvents(
	eventType: EventKind | string,
	options: ListEventsOptions = {},
	client: Client<paths> = api
): Promise<EventList> {
	const { limit, cursor, ...filters } = options;
	type EventQuery = NonNullable<
		paths['/api/v1/events/{event_type}']['get']['parameters']['query']
	>;
	const query: EventQuery = {};
	if (limit !== undefined) query.limit = limit;
	if (cursor !== undefined) query.cursor = cursor;
	if (filters.from) query.from = filters.from;
	if (filters.to) query.to = filters.to;
	if (filters.sensor_id) query.sensor_id = filters.sensor_id;
	if (filters.flow_id) query.flow_id = filters.flow_id;
	if (filters.ip) query.ip = filters.ip;
	if (filters.src_ip) query.src_ip = filters.src_ip;
	if (filters.dst_ip) query.dst_ip = filters.dst_ip;
	const srcPort = portNumber(filters.src_port);
	if (srcPort !== undefined) query.src_port = srcPort;
	const dstPort = portNumber(filters.dst_port);
	if (dstPort !== undefined) query.dst_port = dstPort;
	const port = portNumber(filters.port);
	if (port !== undefined) query.port = port;
	if (filters.domain) query.domain = filters.domain;
	const { data, error, response } = await client.GET('/api/v1/events/{event_type}', {
		params: {
			path: { event_type: eventType },
			query
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}`. */
export async function getAlert(
	alertId: string,
	query: AlertFocusQuery = {},
	client: Client<paths> = api
): Promise<AlertItem> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/related`: alerts grouped by flow/tuple/src/dst. */
export async function getRelatedAlerts(
	alertId: string,
	query: RelatedAlertsOptions = {},
	client: Client<paths> = api
): Promise<AlertRelated> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/related', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/timeline`: merged flow events, oldest first. */
export async function getAlertTimeline(
	alertId: string,
	query: TimelineOptions = {},
	client: Client<paths> = api
): Promise<AlertTimeline> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/timeline', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/state`: implicit `open` when never triaged. */
export async function getAlertState(
	alertId: string,
	client: Client<paths> = api
): Promise<AlertState> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/state', {
		params: { path: { alert_id: alertId } }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PATCH /api/v1/alerts/{alert_id}/state`: acknowledge, close, false positive or reopen. */
export async function setAlertState(
	alertId: string,
	body: { status: AlertStateStatus | string; note?: string | null },
	client: Client<paths> = api
): Promise<AlertState> {
	const { data, error, response } = await client.PATCH('/api/v1/alerts/{alert_id}/state', {
		params: { path: { alert_id: alertId } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/alerts/batch-state`: all-or-nothing triage update for up to 200 alerts. */
export async function batchSetAlertState(
	body: AlertBatchStateInput,
	client: Client<paths> = api
): Promise<AlertBatchStateResponse> {
	const { data, error, response } = await client.POST('/api/v1/alerts/batch-state', {
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/export`: full JSON report for one alert. */
export async function getAlertExport(
	alertId: string,
	query: AlertExportOptions = {},
	client: Client<paths> = api
): Promise<AlertExportReport> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/export', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/raw`: lightweight sanitized raw EVE row. */
export async function getAlertRaw(
	alertId: string,
	query: AlertFocusQuery = {},
	client: Client<paths> = api
): Promise<AlertRaw> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/raw', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/payload`: triggering-packet payload (sanitized printable + Base64). */
export async function getAlertPayload(
	alertId: string,
	query: AlertFocusQuery = {},
	client: Client<paths> = api
): Promise<AlertPayload> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/payload', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/alerts/{alert_id}/export` as a downloadable JSON blob. */
export async function downloadAlertExport(
	alertId: string,
	query: AlertExportOptions = {},
	client: Client<paths> = api
): Promise<PcapDownload> {
	const { data, error, response } = await client.GET('/api/v1/alerts/{alert_id}/export', {
		params: {
			path: { alert_id: alertId },
			query: compactQuery(query)
		},
		parseAs: 'blob'
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return {
		blob: data,
		filename: filenameFromDisposition(response.headers.get('content-disposition'))
	};
}

/** `GET /api/v1/suppressions`, newest first. */
export async function listSuppressions(
	options: ListSuppressionsOptions = {},
	client: Client<paths> = api
): Promise<SuppressionList> {
	const query: { limit?: number; cursor?: string } = {};
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor !== undefined) query.cursor = options.cursor;
	const { data, error, response } = await client.GET('/api/v1/suppressions', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/suppressions`: create one suppression rule. */
export async function createSuppression(
	body: SuppressionInput,
	client: Client<paths> = api
): Promise<Suppression> {
	const { data, error, response } = await client.POST('/api/v1/suppressions', {
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `DELETE /api/v1/suppressions/{id}`: only 204 counts as deleted. */
export async function deleteSuppression(
	id: string,
	client: Client<paths> = api
): Promise<void> {
	const { error, response } = await client.DELETE('/api/v1/suppressions/{id}', {
		params: { path: { id } }
	});
	if (response.status === 204) return;
	throw toError(response.status, error, response);
}

/** `GET /api/v1/pcap`: capture rows for a flow or for an alert's flow. */
export async function listPcap(
	options: ListPcapOptions = {},
	client: Client<paths> = api
): Promise<PcapList> {
	const query: Record<string, unknown> = {};
	if (options.flow_id !== undefined && options.flow_id !== '') {
		query.flow_id = options.flow_id;
	}
	if (options.alert_id !== undefined && options.alert_id !== '') {
		query.alert_id = options.alert_id;
	}
	if (options.sensor_id !== undefined && options.sensor_id !== '') {
		query.sensor_id = options.sensor_id;
	}
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor !== undefined) query.cursor = options.cursor;

	const { data, error, response } = await client.GET('/api/v1/pcap', {
		params: { query: query as { flow_id?: string; alert_id?: string; sensor_id?: string } }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

export interface PcapDownload {
	blob: Blob;
	filename: string | null;
}

function filenameFromDisposition(value: string | null): string | null {
	if (!value) return null;
	const quoted = /filename\*?=(?:UTF-8'')?"([^"]+)"/i.exec(value);
	if (quoted?.[1]) {
		try {
			return decodeURIComponent(quoted[1]);
		} catch {
			return quoted[1];
		}
	}
	const bare = /filename=([^;]+)/i.exec(value);
	return bare?.[1]?.trim() || null;
}

/** `GET /api/v1/pcap/{flow_id}`: download the zstd-compressed capture as a Blob. */
export async function downloadPcap(
	flowId: string,
	options: { sensor_id?: string } = {},
	client: Client<paths> = api
): Promise<PcapDownload> {
	const query = options.sensor_id ? { sensor_id: options.sensor_id } : {};
	const { data, error, response } = await client.GET('/api/v1/pcap/{flow_id}', {
		params: {
			path: { flow_id: flowId.trim() },
			query
		},
		parseAs: 'blob'
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return {
		blob: data,
		filename: filenameFromDisposition(response.headers.get('content-disposition'))
	};
}

/** `GET /api/v1/auth/me`: the current identity, including `effective_role`. */
export async function getMe(client: Client<paths> = api): Promise<Me> {
	const { data, error, response } = await client.GET('/api/v1/auth/me');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/auth/login`: sets the cookies and returns the CSRF token. */
export async function login(
	username: string,
	password: string,
	client: Client<paths> = api
): Promise<Session> {
	const { data, error, response } = await client.POST('/api/v1/auth/login', {
		body: { username, password }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/auth/logout`: clears the server session and cookies (204 only). */
export async function logout(client: Client<paths> = api): Promise<void> {
	const { error, response } = await client.POST('/api/v1/auth/logout');
	if (response.status === 204) {
		return;
	}
	throw toError(response.status, error, response);
}

// --- Rules endpoints --------------------------------------------------------

/** `GET /api/v1/rules`: current version, source states, last update and task. */
export async function getRulesStatus(client: Client<paths> = api): Promise<RulesStatus> {
	const { data, error, response } = await client.GET('/api/v1/rules');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/rules/sources`: configured sources and their last state. */
export async function getRuleSources(client: Client<paths> = api): Promise<RuleSourceList> {
	const { data, error, response } = await client.GET('/api/v1/rules/sources');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

export interface RuleUpdateOptions {
	/** Read-only diff: write no status, version directory or ClickHouse rows. */
	check?: boolean;
	/** Skip the `min_rules_ratio` guard. */
	force?: boolean;
}

/** `POST /api/v1/rules/update`: starts a background task and returns 202. */
export async function triggerRuleUpdate(
	options: RuleUpdateOptions = {},
	client: Client<paths> = api
): Promise<RuleAction> {
	const query: { check?: boolean; force?: boolean } = {};
	if (options.check) query.check = true;
	if (options.force) query.force = true;
	const { data, error, response } = await client.POST('/api/v1/rules/update', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/rules/rollback`: switches to the previous accepted version. */
export async function rollbackRules(client: Client<paths> = api): Promise<RuleAction> {
	const { data, error, response } = await client.POST('/api/v1/rules/rollback');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** Options accepted by {@link getRuleEffectiveness}. */
export interface RuleEffectivenessOptions {
	/** UTC calendar days, 1-90 (backend default 7). */
	days?: number;
	/** Case-insensitive search over SID/description/category/source/direction. */
	q?: string;
	/** Exact source filter. */
	source?: string;
	/** Verdict filter: active, stale or no_hits. */
	status?: string;
	/** Filter by membership in the current catalog. */
	enabled?: boolean;
	/** Only count alerts from this sensor. */
	sensor_id?: string;
	/** signature_id, hits or last_hit. */
	sort?: string;
	/** asc or desc. */
	order?: string;
	/** Page size, 1-500 (backend default 50); caps items only, not summary/total. */
	limit?: number;
	/** Row offset, 0-1000000; offset paging over live data can repeat/skip rows. */
	offset?: number;
}

/** `GET /api/v1/rules/effectiveness`: window summary and paginated rule hits. */
export async function getRuleEffectiveness(
	options: RuleEffectivenessOptions = {},
	client: Client<paths> = api
): Promise<RuleEffectiveness> {
	const query: Record<string, unknown> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.source?.trim()) query.source = options.source.trim();
	if (options.status) query.status = options.status;
	if (options.enabled !== undefined) query.enabled = options.enabled;
	if (options.sensor_id?.trim()) query.sensor_id = options.sensor_id.trim();
	if (options.sort) query.sort = options.sort;
	if (options.order) query.order = options.order;
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.offset !== undefined) query.offset = options.offset;
	const { data, error, response } = await client.GET('/api/v1/rules/effectiveness', {
		params: { query: query as NonNullable<paths['/api/v1/rules/effectiveness']['get']['parameters']['query']> }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/rules/versions`: complete version directories, newest first. */
export async function listRuleVersions(
	options: { limit?: number; offset?: number } = {},
	client: Client<paths> = api
): Promise<RuleVersionList> {
	const query: NonNullable<
		paths['/api/v1/rules/versions']['get']['parameters']['query']
	> = {};
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.offset !== undefined) query.offset = options.offset;
	const { data, error, response } = await client.GET('/api/v1/rules/versions', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/rules/versions/{version}`: manifest summary for one version. */
export async function getRuleVersion(
	version: string,
	client: Client<paths> = api
): Promise<RuleVersionDetail> {
	const { data, error, response } = await client.GET('/api/v1/rules/versions/{version}', {
		params: { path: { version } }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** Options accepted by {@link getRuleVersionDiff}. */
export interface RuleDiffOptions {
	/** previous (default), current or another listed version name. */
	against?: string;
	/** Comma separated added/removed/changed filter. */
	change?: string;
	/** Page size, 1-500 (backend default 50); caps items only, not full counts. */
	limit?: number;
	/** Row offset, 0-1000000. */
	offset?: number;
}

/** `GET /api/v1/rules/versions/{version}/diff`: per-rule diff rows. */
export async function getRuleVersionDiff(
	version: string,
	options: RuleDiffOptions = {},
	client: Client<paths> = api
): Promise<RuleDiff> {
	const query: NonNullable<
		paths['/api/v1/rules/versions/{version}/diff']['get']['parameters']['query']
	> = {};
	if (options.against) query.against = options.against;
	if (options.change) query.change = options.change;
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.offset !== undefined) query.offset = options.offset;
	const { data, error, response } = await client.GET('/api/v1/rules/versions/{version}/diff', {
		params: { path: { version }, query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

// --- Assets endpoints -------------------------------------------------------

/** Keyset pagination and search options for `GET /api/v1/assets`. */
export interface AssetListOptions {
	/** Page size, 1-500 (backend default 50). */
	limit?: number;
	/** Opaque `next_cursor` from the previous page. */
	cursor?: string;
	/** Case-insensitive substring search; empty/whitespace means no search. */
	q?: string;
}

/** Window options for `GET /api/v1/assets/{id}/profile`. */
export interface AssetProfileOptions {
	/** Window length in days, 1-180 (backend default 30); not combined with from/to. */
	days?: number;
	/** Inclusive lower bound, RFC 3339. */
	from?: string;
	/** Exclusive upper bound, RFC 3339. */
	to?: string;
}

/** `GET /api/v1/assets`: assets with networks, ordered by (name, id). */
export async function listAssets(
	options: AssetListOptions = {},
	client: Client<paths> = api
): Promise<AssetList> {
	const query: NonNullable<
		paths['/api/v1/assets']['get']['parameters']['query']
	> = {};
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor) query.cursor = options.cursor;
	if (options.q) query.q = options.q;
	const { data, error, response } = await client.GET('/api/v1/assets', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/assets/{id}/profile`: asset info plus alert/event aggregates. */
export async function getAssetProfile(
	id: string,
	options: AssetProfileOptions = {},
	client: Client<paths> = api
): Promise<AssetProfile> {
	const query: NonNullable<
		paths['/api/v1/assets/{id}/profile']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	const { data, error, response } = await client.GET('/api/v1/assets/{id}/profile', {
		params: { path: { id }, query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/assets/{id}`: one asset by id or name. */
export async function getAsset(id: string, client: Client<paths> = api): Promise<Asset> {
	const { data, error, response } = await client.GET('/api/v1/assets/{id}', {
		params: { path: { id } }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/assets`: create one asset (admin). */
export async function createAsset(
	body: AssetInput,
	client: Client<paths> = api
): Promise<Asset> {
	const { data, error, response } = await client.POST('/api/v1/assets', { body });
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PUT /api/v1/assets/{id}`: replace one asset (admin). */
export async function updateAsset(
	id: string,
	body: AssetInput,
	client: Client<paths> = api
): Promise<Asset> {
	const { data, error, response } = await client.PUT('/api/v1/assets/{id}', {
		params: { path: { id } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PATCH /api/v1/assets/{id}`: alias of PUT with the full asset body (admin). */
export async function patchAsset(
	id: string,
	body: AssetInput,
	client: Client<paths> = api
): Promise<Asset> {
	const { data, error, response } = await client.PATCH('/api/v1/assets/{id}', {
		params: { path: { id } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `DELETE /api/v1/assets/{id}`: 204 only counts as deleted (admin). */
export async function deleteAsset(id: string, client: Client<paths> = api): Promise<void> {
	const { error, response } = await client.DELETE('/api/v1/assets/{id}', {
		params: { path: { id } }
	});
	if (response.status === 204) return;
	throw toError(response.status, error, response);
}

/** `POST /api/v1/assets/{id}/networks`: assign a network (admin). */
export async function addAssetNetwork(
	id: string,
	body: AssetNetworkInput,
	client: Client<paths> = api
): Promise<AssetNetwork> {
	const { data, error, response } = await client.POST('/api/v1/assets/{id}/networks', {
		params: { path: { id } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `DELETE /api/v1/assets/{id}/networks/{network_id}`: 204 only (admin). */
export async function removeAssetNetwork(
	id: string,
	networkId: string,
	client: Client<paths> = api
): Promise<void> {
	const { error, response } = await client.DELETE(
		'/api/v1/assets/{id}/networks/{network_id}',
		{ params: { path: { id, network_id: networkId } } }
	);
	if (response.status === 204) return;
	throw toError(response.status, error, response);
}

// --- Passive discovery endpoints --------------------------------------------

/** Filters shared by the passive list endpoints (`days` defaults to 7). */
export interface PassiveListOptions {
	/** Window length in days, 1-30 (backend default 7); not combined with from/to. */
	days?: number;
	/** Inclusive lower bound, RFC 3339; requires to. */
	from?: string;
	/** Exclusive upper bound, RFC 3339; requires from. */
	to?: string;
	/** Exact sensor id filter. */
	sensor_id?: string;
	/** Case-insensitive substring search (at most 128 characters). */
	q?: string;
	/** Page size, 1-200 (backend default 50). */
	limit?: number;
	/** Opaque `next_cursor` from the previous page. */
	cursor?: string;
}

/** Options for `GET /api/v1/passive/services` (single page, no cursor). */
export interface PassiveServiceListOptions extends Omit<PassiveListOptions, 'cursor'> {
	/** Exact destination port filter, 0-65535. */
	port?: number;
}

/** Window options for `GET /api/v1/passive/hosts/{ip}/profile`. */
export interface PassiveHostProfileOptions {
	/** Window length in days, 1-90 (backend default 7); not combined with from/to. */
	days?: number;
	/** Inclusive lower bound, RFC 3339; requires to. */
	from?: string;
	/** Exclusive upper bound, RFC 3339; requires from. */
	to?: string;
	/** Exact sensor id filter. */
	sensor_id?: string;
}

/** `GET /api/v1/passive/hosts`: internal hosts observed in flows. */
export async function listPassiveHosts(
	options: PassiveListOptions = {},
	client: Client<paths> = api
): Promise<PassiveHostList> {
	const query: NonNullable<
		paths['/api/v1/passive/hosts']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	if (options.sensor_id) query.sensor_id = options.sensor_id;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor) query.cursor = options.cursor;
	const { data, error, response } = await client.GET('/api/v1/passive/hosts', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/**
 * `GET /api/v1/passive/hosts/{ip}/profile`: host identity, traffic, geo,
 * services, domains, HTTP/TLS samples and alert aggregates.
 *
 * The path parameter is passed raw: openapi-fetch serializes path values with
 * `encodeURIComponent`, so pre-encoding an IPv6 address would double-encode it.
 */
export async function getPassiveHostProfile(
	ip: string,
	options: PassiveHostProfileOptions = {},
	client: Client<paths> = api
): Promise<PassiveHostProfile> {
	const query: NonNullable<
		paths['/api/v1/passive/hosts/{ip}/profile']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	if (options.sensor_id) query.sensor_id = options.sensor_id;
	const { data, error, response } = await client.GET(
		'/api/v1/passive/hosts/{ip}/profile',
		{
			params: { path: { ip: ip.trim() }, query }
		}
	);
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/passive/domains`: domains from DNS, HTTP Host and TLS SNI. */
export async function listPassiveDomains(
	options: PassiveListOptions = {},
	client: Client<paths> = api
): Promise<PassiveDomainList> {
	const query: NonNullable<
		paths['/api/v1/passive/domains']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	if (options.sensor_id) query.sensor_id = options.sensor_id;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor) query.cursor = options.cursor;
	const { data, error, response } = await client.GET('/api/v1/passive/domains', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/passive/urls`: HTTP host/URI pairs aggregated in the window. */
export async function listPassiveUrls(
	options: PassiveListOptions = {},
	client: Client<paths> = api
): Promise<PassiveUrlList> {
	const query: NonNullable<
		paths['/api/v1/passive/urls']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	if (options.sensor_id) query.sensor_id = options.sensor_id;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor) query.cursor = options.cursor;
	const { data, error, response } = await client.GET('/api/v1/passive/urls', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/passive/certificates`: TLS certificate groups in the window. */
export async function listPassiveCertificates(
	options: PassiveListOptions = {},
	client: Client<paths> = api
): Promise<PassiveCertificateList> {
	const query: NonNullable<
		paths['/api/v1/passive/certificates']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	if (options.sensor_id) query.sensor_id = options.sensor_id;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor) query.cursor = options.cursor;
	const { data, error, response } = await client.GET('/api/v1/passive/certificates', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/passive/services`: observed destination port/protocol groups. */
export async function listPassiveServices(
	options: PassiveServiceListOptions = {},
	client: Client<paths> = api
): Promise<PassiveServiceList> {
	const query: NonNullable<
		paths['/api/v1/passive/services']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	if (options.from) query.from = options.from;
	if (options.to) query.to = options.to;
	if (options.sensor_id) query.sensor_id = options.sensor_id;
	if (options.port !== undefined) query.port = options.port;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.limit !== undefined) query.limit = options.limit;
	const { data, error, response } = await client.GET('/api/v1/passive/services', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

// --- Settings endpoints -----------------------------------------------------

/** `GET /api/v1/settings`: saved configuration summary, drift and last apply. */
export async function getSettings(client: Client<paths> = api): Promise<SettingsSummary> {
	const { data, error, response } = await client.GET('/api/v1/settings');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PATCH /api/v1/settings`: save a validated configuration edit; apply separately. */
export async function patchSettings(
	body: SettingsPatch,
	client: Client<paths> = api
): Promise<SettingsSummary> {
	const { data, error, response } = await client.PATCH('/api/v1/settings', {
		body: body as components['schemas']['SettingsPatch']
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

export interface SettingsApplyOptions {
	/** Regenerate runtime files even when no draft change is pending (drift repair). */
	regenerate?: boolean;
}

/** `POST /api/v1/settings/apply`: validate, generate files, record and activate. */
export async function applySettings(
	options: SettingsApplyOptions = {},
	client: Client<paths> = api
): Promise<SettingsApplyResult> {
	const query = options.regenerate ? { regenerate: true } : {};
	const { data, error, response } = await client.POST('/api/v1/settings/apply', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/settings/export`: sanitized TOML plus configured secret key names. */
export async function exportSettings(client: Client<paths> = api): Promise<SettingsExport> {
	const { data, error, response } = await client.GET('/api/v1/settings/export');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/settings/import`: validate, store and apply an imported TOML. */
export async function importSettings(
	body: SettingsImportRequest,
	client: Client<paths> = api
): Promise<SettingsApplyResult> {
	const { data, error, response } = await client.POST('/api/v1/settings/import', { body });
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/settings/syslog/test`: send one test message to the collector. */
export async function testSyslog(client: Client<paths> = api): Promise<SyslogTestResult> {
	const { data, error, response } = await client.POST('/api/v1/settings/syslog/test');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

// --- Audit and token endpoints ---------------------------------------------

export interface ListAuditOptions {
	/** Page size, 1-500. The server defaults to 50. */
	limit?: number;
	cursor?: string;
	action?: string;
	actor_id?: string;
}

/** `GET /api/v1/audit`: audit rows, newest first (admin). */
export async function listAudit(
	options: ListAuditOptions = {},
	client: Client<paths> = api
): Promise<AuditList> {
	const { limit, ...filters } = options;
	const query: Record<string, unknown> = {};
	if (limit !== undefined) query.limit = limit;
	Object.assign(query, compactQuery(filters));
	const { data, error, response } = await client.GET('/api/v1/audit', {
		params: {
			query: query as NonNullable<paths['/api/v1/audit']['get']['parameters']['query']>
		}
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/auth/tokens`: tokens owned by the caller, newest first. */
export async function listTokens(client: Client<paths> = api): Promise<TokenList> {
	const { data, error, response } = await client.GET('/api/v1/auth/tokens');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/auth/tokens`: create a token; the plaintext is returned once. */
export async function createToken(
	body: TokenCreateInput,
	client: Client<paths> = api
): Promise<TokenCreated> {
	const { data, error, response } = await client.POST('/api/v1/auth/tokens', { body });
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `DELETE /api/v1/auth/tokens/{id}`: 204 only counts as revoked. */
export async function deleteToken(id: string, client: Client<paths> = api): Promise<void> {
	const { error, response } = await client.DELETE('/api/v1/auth/tokens/{id}', {
		params: { path: { id } }
	});
	if (response.status === 204) return;
	throw toError(response.status, error, response);
}

// --- User endpoints ---------------------------------------------------------

/** `GET /api/v1/users`: every user ordered by username (admin). */
export async function listUsers(client: Client<paths> = api): Promise<UserList> {
	const { data, error, response } = await client.GET('/api/v1/users');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/users`: create a user; a generated password is returned once. */
export async function createUser(
	body: UserCreateInput,
	client: Client<paths> = api
): Promise<UserCreated> {
	const { data, error, response } = await client.POST('/api/v1/users', { body });
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PATCH /api/v1/users/{id}`: update role and/or disabled state (admin). */
export async function updateUser(
	id: string,
	body: UserUpdateInput,
	client: Client<paths> = api
): Promise<UserView> {
	const { data, error, response } = await client.PATCH('/api/v1/users/{id}', {
		params: { path: { id } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/users/{id}/reset-password`: reset and revoke credentials (admin). */
export async function resetUserPassword(
	id: string,
	body: ResetPasswordInput = {},
	client: Client<paths> = api
): Promise<ResetPasswordResult> {
	const { data, error, response } = await client.POST(
		'/api/v1/users/{id}/reset-password',
		{
			params: { path: { id } },
			body
		}
	);
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

// --- Sensor endpoints -------------------------------------------------------

/** `GET /api/v1/sensor`: sensor identity, pipeline counters and dependency state. */
export async function getSensor(client: Client<paths> = api): Promise<Sensor> {
	const { data, error, response } = await client.GET('/api/v1/sensor');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

// --- Watchlist endpoints ----------------------------------------------------

/** Query options for `GET /api/v1/watchlist/targets`. */
export interface WatchTargetListOptions {
	/** Page size, 1-200 (backend default 50). */
	limit?: number;
	/** Opaque `next_cursor` from the previous page. */
	cursor?: string;
	/** Case-insensitive substring search (at most 128 characters). */
	q?: string;
	/** Target kind: ip, cidr, port or domain. */
	target_type?: string;
	/** Group UUID, or the literal `ungrouped`. */
	group_id?: string;
	/** Enabled filter. */
	enabled?: boolean;
	/** Priority filter: low, normal, high or critical. */
	priority?: string;
	/** Exact tag match. */
	tag?: string;
	/** Hit filter: any, hit, alerts, traffic, no_hit or no_traffic. */
	match?: string;
	/** Hit-statistics window in days, 1-30 (backend default 7). */
	days?: number;
}

/** Options for `GET /api/v1/watchlist/targets/{id}/hits`. */
export interface WatchHitsOptions {
	/** Window length in days, 1-90 (backend default 7). */
	days?: number;
}

/** Filters accepted by `GET /api/v1/watchlist/export` (`match`/`days` ignored). */
export interface WatchExportOptions {
	format: 'csv' | 'json';
	q?: string;
	target_type?: string;
	group_id?: string;
	enabled?: boolean;
	priority?: string;
	tag?: string;
}

/** Decoded watchlist export body plus its suggested filename. */
export interface WatchExportFile {
	filename: string;
	text: string;
	contentType: string;
}

/** `GET /api/v1/watchlist/targets`: targets with optional hit statistics. */
export async function listWatchTargets(
	options: WatchTargetListOptions = {},
	client: Client<paths> = api
): Promise<WatchTargetList> {
	const query: Record<string, unknown> = {};
	if (options.limit !== undefined) query.limit = options.limit;
	if (options.cursor) query.cursor = options.cursor;
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.target_type) query.target_type = options.target_type;
	if (options.group_id) query.group_id = options.group_id;
	if (options.enabled !== undefined) query.enabled = options.enabled;
	if (options.priority) query.priority = options.priority;
	if (options.tag?.trim()) query.tag = options.tag.trim();
	if (options.match) query.match = options.match;
	if (options.days !== undefined) query.days = options.days;

	type TargetsQuery = NonNullable<
		paths['/api/v1/watchlist/targets']['get']['parameters']['query']
	>;
	const { data, error, response } = await client.GET('/api/v1/watchlist/targets', {
		params: { query: query as TargetsQuery }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `GET /api/v1/watchlist/targets/{id}/hits`: stats and recent samples. */
export async function getWatchTargetHits(
	id: string,
	options: WatchHitsOptions = {},
	client: Client<paths> = api
): Promise<WatchHits> {
	const query: NonNullable<
		paths['/api/v1/watchlist/targets/{id}/hits']['get']['parameters']['query']
	> = {};
	if (options.days !== undefined) query.days = options.days;
	const { data, error, response } = await client.GET(
		'/api/v1/watchlist/targets/{id}/hits',
		{
			params: { path: { id }, query }
		}
	);
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/watchlist/targets`: create one target. */
export async function createWatchTarget(
	body: WatchTargetInput,
	client: Client<paths> = api
): Promise<WatchTarget> {
	const { data, error, response } = await client.POST('/api/v1/watchlist/targets', {
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PUT /api/v1/watchlist/targets/{id}`: replace the mutable fields. */
export async function updateWatchTarget(
	id: string,
	body: WatchTargetUpdateInput,
	client: Client<paths> = api
): Promise<WatchTarget> {
	const { data, error, response } = await client.PUT('/api/v1/watchlist/targets/{id}', {
		params: { path: { id } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `DELETE /api/v1/watchlist/targets/{id}`: 204 only counts as deleted. */
export async function deleteWatchTarget(
	id: string,
	client: Client<paths> = api
): Promise<void> {
	const { error, response } = await client.DELETE('/api/v1/watchlist/targets/{id}', {
		params: { path: { id } }
	});
	if (response.status === 204) return;
	throw toError(response.status, error, response);
}

/** `GET /api/v1/watchlist/groups`: all groups with target counts. */
export async function listWatchGroups(client: Client<paths> = api): Promise<WatchGroupList> {
	const { data, error, response } = await client.GET('/api/v1/watchlist/groups');
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `POST /api/v1/watchlist/groups`: create one group. */
export async function createWatchGroup(
	body: WatchGroupInput,
	client: Client<paths> = api
): Promise<WatchGroup> {
	const { data, error, response } = await client.POST('/api/v1/watchlist/groups', {
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `PUT /api/v1/watchlist/groups/{id}`: update a group; omitted fields keep values. */
export async function updateWatchGroup(
	id: string,
	body: WatchGroupUpdateInput,
	client: Client<paths> = api
): Promise<WatchGroup> {
	const { data, error, response } = await client.PUT('/api/v1/watchlist/groups/{id}', {
		params: { path: { id } },
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/** `DELETE /api/v1/watchlist/groups/{id}`: targets become ungrouped. */
export async function deleteWatchGroup(
	id: string,
	client: Client<paths> = api
): Promise<void> {
	const { error, response } = await client.DELETE('/api/v1/watchlist/groups/{id}', {
		params: { path: { id } }
	});
	if (response.status === 204) return;
	throw toError(response.status, error, response);
}

/** `POST /api/v1/watchlist/import`: validate (`dry_run`) or import rows. */
export async function importWatchTargets(
	body: WatchImportInput,
	client: Client<paths> = api
): Promise<WatchImportResult> {
	const { data, error, response } = await client.POST('/api/v1/watchlist/import', {
		body
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
}

/**
 * `GET /api/v1/watchlist/export`: CSV or JSON text plus the attachment
 * filename. Errors may be JSON even when the success body is plain text.
 */
export async function exportWatchTargets(
	options: WatchExportOptions,
	client: Client<paths> = api
): Promise<WatchExportFile> {
	const query: Record<string, unknown> = { format: options.format };
	if (options.q?.trim()) query.q = options.q.trim();
	if (options.target_type) query.target_type = options.target_type;
	if (options.group_id) query.group_id = options.group_id;
	if (options.enabled !== undefined) query.enabled = options.enabled;
	if (options.priority) query.priority = options.priority;
	if (options.tag?.trim()) query.tag = options.tag.trim();

	type ExportQuery = NonNullable<
		paths['/api/v1/watchlist/export']['get']['parameters']['query']
	>;
	const { data, error, response } = await client.GET('/api/v1/watchlist/export', {
		params: { query: query as ExportQuery },
		parseAs: 'text'
	});
	if (error || data === undefined) {
		throw toError(response.status, error, response);
	}
	const filename =
		filenameFromDisposition(response.headers.get('content-disposition')) ??
		`watchlist.${options.format}`;
	const contentType =
		response.headers.get('content-type')?.trim() ||
		(options.format === 'csv'
			? 'text/csv; charset=utf-8'
			: 'application/json; charset=utf-8');
	return { filename, text: data, contentType };
}
