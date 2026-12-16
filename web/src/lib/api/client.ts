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
export type Sensor = components['schemas']['SensorResponse'];
/**
 * One alert row. `alert_id` is a decimal string, not a number: it is a full
 * 64-bit hash and JavaScript numbers cannot hold it exactly.
 */
export type AlertItem = components['schemas']['AlertItem'];
export type AlertList = components['schemas']['AlertListResponse'];
export type Me = components['schemas']['MeResponse'];
export type Session = components['schemas']['SessionResponse'];
export type Role = components['schemas']['Role'];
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

		const outgoing = new Request(request, { headers });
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
	if (body && typeof body === 'object' && 'error' in body) {
		const envelope = (body as ErrorEnvelope).error;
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

/** A short Chinese description of an API failure for page-level error states. */
export function describeApiError(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return '登录状态已失效，请重新登录';
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return '凭证已过期，请刷新页面或重新登录';
			return '当前账号无权执行此操作';
		}
		if (error.status === 503) return '后端存储暂不可用（ClickHouse），请稍后重试';
		const detail = error.detail || error.message;
		return `请求失败（HTTP ${error.status}）：${detail}`;
	}
	if (error instanceof Error) return error.message;
	return '请求失败';
}

// --- Endpoint helpers -------------------------------------------------------

/** Options accepted by {@link listAlerts}. */
export interface ListAlertsOptions {
	/** Page size, 1-500. The server defaults to 50. */
	limit?: number;
	/** `next_cursor` from the previous page. */
	cursor?: string;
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

/** `GET /api/v1/alerts`, newest first. */
export async function listAlerts(
	options: ListAlertsOptions = {},
	client: Client<paths> = api
): Promise<AlertList> {
	const query: { limit?: number; cursor?: string } = {};
	if (options.limit !== undefined) {
		query.limit = options.limit;
	}
	if (options.cursor !== undefined) {
		query.cursor = options.cursor;
	}

	const { data, error, response } = await client.GET('/api/v1/alerts', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error, response);
	}
	return data;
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
