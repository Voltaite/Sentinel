import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	MAX_RETRY_AFTER_SECONDS,
	STATUS_FILTER_LIMIT_MESSAGE,
	clearCsrfToken,
	createApiClient,
	describeApiError,
	getCsrfToken,
	getHealth,
	getMe,
	listAlerts,
	login,
	logout,
	parseCookieValue,
	parseRetryAfter,
	readCsrfCookie,
	setBearerToken,
	setCsrfToken,
	setUnauthorizedHandler,
	type ApiClientOptions,
	type Me,
	type Session
} from './client';

// Node's fetch (and Request) rejects relative URLs, so the tests hand the
// helpers a client with an absolute base and an injected fetch. The browser
// client uses '' so the SPA and the API share an origin. `getOrigin` marks
// that base as the same origin for sensitive headers.
function makeClient(
	fetchMock: (request: Request) => Promise<Response>,
	options: Partial<ApiClientOptions> = {}
) {
	return createApiClient({
		baseUrl: 'http://sentinel.test',
		fetch: fetchMock,
		getOrigin: () => 'http://sentinel.test',
		...options
	});
}

function jsonResponse(
	body: unknown,
	status = 200,
	headers: Record<string, string> = {}
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json', ...headers }
	});
}

function errorResponse(
	status: number,
	code: string,
	message: string,
	headers: Record<string, string> = {}
): Response {
	return jsonResponse({ error: { code, message, field: null } }, status, headers);
}

function requestUrl(request: Request): string {
	const url = new URL(request.url);
	return url.pathname + url.search;
}

function requestFrom(fetchMock: ReturnType<typeof vi.fn>, index = 0): Request {
	return fetchMock.mock.calls[index]?.[0] as Request;
}

afterEach(() => {
	vi.unstubAllGlobals();
	clearCsrfToken();
	setBearerToken(null);
	setUnauthorizedHandler(null);
});

const meFixture: Me = {
	id: 'u-1',
	username: 'alice',
	role: 'analyst',
	effective_role: 'analyst',
	token_scope: null,
	auth: 'session'
};

const sessionFixture: Session = {
	csrf_token: 'csrf-from-login',
	expires_at: '2026-12-16T12:00:00Z',
	user: meFixture
};

describe('getHealth', () => {
	it('requests /api/v1/health and returns the payload', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse({
				status: 'ok',
				version: '0.1.0',
				clickhouse: 'ok',
				uptime_seconds: 12
			})
		);

		await expect(getHealth(makeClient(fetchMock))).resolves.toMatchObject({
			status: 'ok',
			clickhouse: 'ok',
			uptime_seconds: 12
		});
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(requestUrl(requestFrom(fetchMock))).toBe('/api/v1/health');
	});

	it('throws when the backend is unreachable', async () => {
		const client = makeClient(async () => {
			throw new TypeError('fetch failed');
		});

		await expect(getHealth(client)).rejects.toThrow('fetch failed');
	});
});

describe('listAlerts', () => {
	it('passes limit as a query parameter and parses the page', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));

		await expect(listAlerts({ limit: 2 }, makeClient(fetchMock))).resolves.toEqual({
			items: [],
			next_cursor: null
		});
		expect(requestUrl(requestFrom(fetchMock))).toBe('/api/v1/alerts?limit=2');
	});

	it('forwards the keyset cursor', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse({ items: [], next_cursor: '1766000000000000:9' })
		);

		const page = await listAlerts(
			{ limit: 1, cursor: '1766000000000000:9' },
			makeClient(fetchMock)
		);
		expect(page.next_cursor).toBe('1766000000000000:9');
		expect(requestUrl(requestFrom(fetchMock))).toBe(
			'/api/v1/alerts?limit=1&cursor=1766000000000000%3A9'
		);
	});

	it('surfaces the error envelope', async () => {
		const client = makeClient(async () =>
			jsonResponse(
				{
					error: {
						code: 'invalid_argument',
						message: 'limit must be an integer between 1 and 500',
						field: 'limit'
					}
				},
				400
			)
		);

		await expect(listAlerts({ limit: 0 }, client)).rejects.toThrow(
			'invalid_argument: limit must be an integer between 1 and 500 (HTTP 400)'
		);
	});
});

describe('CSRF header injection', () => {
	it('adds X-CSRF-Token from the sentinel_csrf cookie to cookie-authenticated writes', async () => {
		vi.stubGlobal('document', { cookie: 'theme=light; sentinel_csrf=tok%2Fcookie' });
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock);

		await expect(logout(client)).resolves.toBeUndefined();

		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/auth/logout');
		expect(request.headers.get('x-csrf-token')).toBe('tok/cookie');
	});

	it('falls back to the token returned by login when no cookie is readable', async () => {
		setCsrfToken('csrf-from-login');
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock);

		await logout(client);

		expect(requestFrom(fetchMock).headers.get('x-csrf-token')).toBe('csrf-from-login');
	});

	it('prefers the cookie over the in-memory token', () => {
		vi.stubGlobal('document', { cookie: 'sentinel_csrf=cookie-value' });
		setCsrfToken('memory-value');
		expect(getCsrfToken()).toBe('cookie-value');
		vi.stubGlobal('document', { cookie: '' });
		expect(getCsrfToken()).toBe('memory-value');
		clearCsrfToken();
		expect(getCsrfToken()).toBeNull();
	});

	it('does not send X-CSRF-Token on safe methods', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'should-not-leak' });

		await listAlerts({}, client);

		expect(requestFrom(fetchMock).headers.get('x-csrf-token')).toBeNull();
	});

	it('does not send X-CSRF-Token on /auth/login', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(sessionFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'stale-token' });

		await login('alice', 'secret', client);

		expect(requestFrom(fetchMock).headers.get('x-csrf-token')).toBeNull();
	});

	it('sends Authorization bearer and skips CSRF when a bearer token is configured', async () => {
		setBearerToken('snl_secret');
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'cookie-token' });

		await logout(client);

		const request = requestFrom(fetchMock);
		expect(request.headers.get('authorization')).toBe('Bearer snl_secret');
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});

	it('sends no X-CSRF-Token when no token is available', async () => {
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, { getCsrfToken: () => null });

		await logout(client);

		expect(requestFrom(fetchMock).headers.get('x-csrf-token')).toBeNull();
	});

	it('does not attach Authorization or X-CSRF-Token to cross-origin requests', async () => {
		setBearerToken('snl_secret');
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, {
			baseUrl: 'http://other.test',
			getCsrfToken: () => 'cookie-token'
		});

		await logout(client);

		const request = requestFrom(fetchMock);
		expect(request.headers.get('authorization')).toBeNull();
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});

	it('only treats an Authorization header matching Bearer as bearer auth', async () => {
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'cookie-token' });

		await client.POST('/api/v1/auth/logout', {
			headers: { authorization: 'Basic dXNlcjpwYXNz' }
		});

		const request = requestFrom(fetchMock);
		expect(request.headers.get('authorization')).toBe('Basic dXNlcjpwYXNz');
		expect(request.headers.get('x-csrf-token')).toBe('cookie-token');
	});

	it('treats a case-insensitive Bearer header from the caller as bearer auth', async () => {
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'cookie-token' });

		await client.POST('/api/v1/auth/logout', {
			headers: { authorization: 'bearer custom-token' }
		});

		const request = requestFrom(fetchMock);
		expect(request.headers.get('authorization')).toBe('bearer custom-token');
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});
});

describe('401 handling', () => {
	it('calls the unauthorized handler when a protected endpoint answers 401', async () => {
		const onUnauthorized = vi.fn();
		const client = makeClient(async () => errorResponse(401, 'unauthorized', 'authentication required'), {
			onUnauthorized
		});

		await expect(listAlerts({}, client)).rejects.toMatchObject({
			status: 401,
			code: 'unauthorized'
		});
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
	});

	it('does not call the unauthorized handler for a failed login', async () => {
		const onUnauthorized = vi.fn();
		const client = makeClient(
			async () => errorResponse(401, 'invalid_credentials', 'invalid username or password'),
			{ onUnauthorized }
		);

		await expect(login('alice', 'wrong', client)).rejects.toBeInstanceOf(ApiError);
		expect(onUnauthorized).not.toHaveBeenCalled();
	});

	it('does not call the unauthorized handler for non-401 errors', async () => {
		const onUnauthorized = vi.fn();
		const client = makeClient(
			async () => errorResponse(503, 'unavailable', 'clickhouse is unavailable'),
			{ onUnauthorized }
		);

		await expect(listAlerts({}, client)).rejects.toMatchObject({ status: 503 });
		expect(onUnauthorized).not.toHaveBeenCalled();
	});

	it('uses the registered fallback handler with the request epoch', async () => {
		const handler = vi.fn();
		setUnauthorizedHandler(handler);
		const client = makeClient(
			async () => errorResponse(401, 'unauthorized', 'authentication required'),
			{ getEpoch: () => 7 }
		);

		await expect(getMe(client)).rejects.toMatchObject({ status: 401 });
		expect(handler).toHaveBeenCalledWith(7);
	});
});

describe('auth endpoints', () => {
	it('login posts credentials and returns the session', async () => {
		let seenBody: unknown;
		const fetchMock = vi.fn(async (request: Request) => {
			seenBody = await request.clone().json();
			return jsonResponse(sessionFixture);
		});
		const client = makeClient(fetchMock);

		await expect(login('alice', 'secret', client)).resolves.toEqual(sessionFixture);

		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/auth/login');
		expect(request.headers.get('content-type')).toContain('application/json');
		expect(seenBody).toEqual({ username: 'alice', password: 'secret' });
	});

	it('login surfaces 429 and the Retry-After hint', async () => {
		const fetchMock = vi.fn(async () =>
			errorResponse(429, 'rate_limited', 'too many failed attempts', { 'retry-after': '37' })
		);
		const client = makeClient(fetchMock);

		await expect(login('alice', 'wrong', client)).rejects.toMatchObject({
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 37
		});
	});

	it('getMe returns the effective role and auth method', async () => {
		const me: Me = {
			id: '',
			username: 'anonymous',
			role: 'admin',
			effective_role: 'admin',
			token_scope: null,
			auth: 'anonymous'
		};
		const fetchMock = vi.fn(async () => jsonResponse(me));

		await expect(getMe(makeClient(fetchMock))).resolves.toEqual(me);
		expect(requestUrl(requestFrom(fetchMock))).toBe('/api/v1/auth/me');
	});

	it('logout treats 204 as success', async () => {
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		await expect(logout(makeClient(fetchMock))).resolves.toBeUndefined();
	});

	it('logout rejects unexpected 2xx responses too', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({}, 200));
		await expect(logout(makeClient(fetchMock))).rejects.toMatchObject({ status: 200 });
	});
});

describe('error descriptions and malformed bodies', () => {
	it('describes 401, 503, 403 and csrf_failed distinctly', () => {
		expect(describeApiError(new ApiError(401, 'unauthorized', 'authentication required'))).toBe(
			'登录状态已失效，请重新登录'
		);
		expect(describeApiError(new ApiError(403, 'forbidden', 'role viewer may not'))).toBe(
			'当前账号无权执行此操作'
		);
		expect(describeApiError(new ApiError(403, 'csrf_failed', 'token mismatch'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(describeApiError(new ApiError(503, 'unavailable', 'clickhouse is unavailable'))).toBe(
			'数据服务暂不可用，请稍后重试'
		);
		expect(describeApiError(new TypeError('fetch failed'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员'
		);
		expect(describeApiError({ name: 'AbortError' })).toBe('请求已取消');
		expect(describeApiError(new ApiError(400, 'invalid_argument', 'raw detail'))).toBe(
			'请求失败（HTTP 400）：请求参数无效，请检查输入后重试'
		);
		expect(
			describeApiError(
				new ApiError(
					400,
					'invalid_argument',
					'status filter matches or excludes more than 1000 alert_state rows globally; clear the status filter for the grouped view'
				)
			)
		).toBe(STATUS_FILTER_LIMIT_MESSAGE);
		expect(STATUS_FILTER_LIMIT_MESSAGE).toContain('1000 条');
		expect(STATUS_FILTER_LIMIT_MESSAGE).toContain('请清除状态筛选');
		expect(describeApiError(new ApiError(500, 'internal', 'raw detail'))).toBe(
			'请求失败（HTTP 500）：服务处理失败，请稍后重试'
		);
		expect(describeApiError('boom')).toBe('请求失败');
	});

	it('falls back to the generic message for a non-JSON error body', async () => {
		const client = makeClient(
			async () =>
				new Response('upstream down', {
					status: 502,
					headers: { 'content-type': 'text/plain' }
				})
		);

		await expect(listAlerts({}, client)).rejects.toMatchObject({
			status: 502,
			code: 'http_error',
			message: 'request failed with HTTP 502'
		});
	});
});

describe('cookie and header parsing helpers', () => {
	it('parses a named cookie and decodes it', () => {
		expect(parseCookieValue('a=1; sentinel_csrf=abc%2F123; b=2', 'sentinel_csrf')).toBe(
			'abc/123'
		);
		expect(parseCookieValue('a=1; b=2', 'sentinel_csrf')).toBeNull();
		expect(parseCookieValue('sentinel_csrf=', 'sentinel_csrf')).toBeNull();
	});

	it('reads the CSRF cookie when document is present', () => {
		vi.stubGlobal('document', { cookie: 'sentinel_csrf=abc' });
		expect(readCsrfCookie()).toBe('abc');
	});

	it('parses Retry-After delta-seconds and HTTP dates', () => {
		expect(parseRetryAfter('120')).toBe(120);
		const now = Date.parse('2026-12-16T00:00:00Z');
		expect(parseRetryAfter('Wed, 16 Dec 2026 00:01:30 GMT', now)).toBe(90);
		expect(parseRetryAfter('not-a-date')).toBeUndefined();
		expect(parseRetryAfter(null)).toBeUndefined();
	});

	it('bounds huge Retry-After values and never returns unsafe integers', () => {
		expect(parseRetryAfter('999999999999999999999999')).toBe(MAX_RETRY_AFTER_SECONDS);
		expect(parseRetryAfter('90000')).toBe(MAX_RETRY_AFTER_SECONDS);
		const now = Date.parse('2026-12-16T00:00:00Z');
		expect(parseRetryAfter('Fri, 16 Dec 2033 00:00:00 GMT', now)).toBe(MAX_RETRY_AFTER_SECONDS);
		expect(parseRetryAfter('100')).toBeLessThanOrEqual(MAX_RETRY_AFTER_SECONDS);
	});
});
