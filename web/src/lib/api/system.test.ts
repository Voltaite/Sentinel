import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	clearCsrfToken,
	createApiClient,
	getServiceOperation,
	probeHealth,
	reloadSuricataRules,
	restartSentinel,
	type ApiClientOptions,
	type Health,
	type ServiceOperation
} from './client';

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

function requestFrom(fetchMock: ReturnType<typeof vi.fn>, index = 0): Request {
	return fetchMock.mock.calls[index]?.[0] as Request;
}

function requestUrl(request: Request): string {
	const url = new URL(request.url);
	return url.pathname + url.search;
}

afterEach(() => {
	clearCsrfToken();
});

const restartOperation: ServiceOperation = {
	id: 'op-restart-1',
	action: 'restart_sentinel',
	status: 'running',
	message: null,
	started_at: '2026-12-19T00:00:00Z',
	finished_at: null,
	previous_uptime_seconds: 123
};

const reloadOperation: ServiceOperation = {
	id: 'op-reload-1',
	action: 'reload_suricata',
	status: 'running',
	message: null,
	started_at: '2026-12-19T00:00:00Z',
	finished_at: null
};

describe('service control endpoints', () => {
	it('POST /system/restart parses 202 + Location and sends CSRF', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse(restartOperation, 202, {
				location: '/api/v1/system/operations/op-restart-1',
				'retry-after': '2'
			})
		);
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-value' });

		await expect(restartSentinel(client)).resolves.toEqual(restartOperation);

		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/system/restart');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-value');
	});

	it('POST /system/suricata/reload parses 202 and sends CSRF', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse(reloadOperation, 202, {
				location: '/api/v1/system/operations/op-reload-1',
				'retry-after': '2'
			})
		);
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-reload' });

		await expect(reloadSuricataRules(client)).resolves.toEqual(reloadOperation);

		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/system/suricata/reload');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-reload');
	});

	it('GET /system/operations/{id} reads running and finished states', async () => {
		const finished: ServiceOperation = {
			...reloadOperation,
			status: 'failed',
			message: 'suricata rejected reload',
			finished_at: '2026-12-19T00:00:05Z'
		};
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(reloadOperation))
			.mockResolvedValueOnce(jsonResponse(finished));
		const client = makeClient(fetchMock);

		await expect(getServiceOperation('op-reload-1', client)).resolves.toEqual(reloadOperation);
		await expect(getServiceOperation('op-reload-1', client)).resolves.toEqual(finished);

		expect(requestFrom(fetchMock, 0).method).toBe('GET');
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe(
			'/api/v1/system/operations/op-reload-1'
		);
	});

	it('surfaces 409, 429 Retry-After and 503 errors as ApiError', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				errorResponse(409, 'conflict', 'another service operation is in progress')
			)
			.mockResolvedValueOnce(errorResponse(429, 'rate_limited', 'retry later', { 'retry-after': '9' }))
			.mockResolvedValueOnce(
				errorResponse(503, 'unavailable', 'service control channel is not installed')
			);
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf' });

		await expect(restartSentinel(client)).rejects.toMatchObject({
			status: 409,
			code: 'conflict'
		});
		await expect(reloadSuricataRules(client)).rejects.toMatchObject({
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 9
		});
		await expect(reloadSuricataRules(client)).rejects.toMatchObject({
			status: 503,
			code: 'unavailable',
			detail: 'service control channel is not installed'
		});
	});

	it('forwards AbortSignal to openapi-fetch and aborts the request', async () => {
		const controller = new AbortController();
		let startedResolve: (() => void) | undefined;
		const started = new Promise<void>((resolve) => {
			startedResolve = resolve;
		});
		let seenSignal: AbortSignal | undefined;
		const fetchMock = vi.fn(async (request: Request) => {
			seenSignal = request.signal;
			startedResolve!();
			return await new Promise<Response>((_, reject) => {
				request.signal.addEventListener(
					'abort',
					() => reject(new DOMException('The operation was aborted', 'AbortError')),
					{ once: true }
				);
			});
		});
		const client = makeClient(fetchMock);

		const promise = restartSentinel(client, { signal: controller.signal });
		await started;
		expect(seenSignal?.aborted).toBe(false);
		controller.abort();
		await expect(promise).rejects.toMatchObject({ name: 'AbortError' });
		expect(seenSignal?.aborted).toBe(true);
	});

	it('uses cache: no-store for operation polling GET', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(reloadOperation));
		const client = makeClient(fetchMock);

		await getServiceOperation('op-reload-1', client);

		expect(requestFrom(fetchMock).cache).toBe('no-store');
	});
});

describe('probeHealth', () => {
	const okHealth: Health = {
		status: 'ok',
		version: '1.0.0',
		clickhouse: 'ok',
		schema_ready: true,
		uptime_seconds: 12
	};

	it('returns ok data for 200 responses', async () => {
		const client = makeClient(async () => jsonResponse(okHealth, 200));

		await expect(probeHealth(client)).resolves.toEqual({
			ok: true,
			status: 200,
			data: okHealth
		});
	});

	it('keeps the HealthResponse body on 503 degraded responses', async () => {
		const degraded: Health = {
			...okHealth,
			status: 'degraded',
			clickhouse: 'degraded',
			schema_ready: false,
			uptime_seconds: 3
		};
		const fetchMock = vi.fn(async () => jsonResponse(degraded, 503));
		const client = makeClient(fetchMock);

		await expect(probeHealth(client)).resolves.toEqual({
			ok: false,
			status: 503,
			data: degraded,
			error: 'HTTP 503'
		});
		expect(requestUrl(requestFrom(fetchMock))).toBe('/api/v1/health');
		expect(requestFrom(fetchMock).cache).toBe('no-store');
	});

	it('aborts a pending probeHealth fetch through the caller signal', async () => {
		const controller = new AbortController();
		let startedResolve: (() => void) | undefined;
		const started = new Promise<void>((resolve) => {
			startedResolve = resolve;
		});
		let seenSignal: AbortSignal | undefined;
		const client = makeClient(async (request) => {
			seenSignal = request.signal;
			startedResolve!();
			return await new Promise<Response>((_, reject) => {
				request.signal.addEventListener(
					'abort',
					() => reject(new DOMException('The operation was aborted', 'AbortError')),
					{ once: true }
				);
			});
		});

		const promise = probeHealth(client, { signal: controller.signal });
		await started;
		controller.abort();
		await expect(promise).resolves.toMatchObject({ ok: false, status: null });
		expect(seenSignal?.aborted).toBe(true);
	});

	it('does not throw on network errors', async () => {
		const client = makeClient(async () => {
			throw new TypeError('fetch failed');
		});

		await expect(probeHealth(client)).resolves.toEqual({
			ok: false,
			status: null,
			error: 'fetch failed'
		});
	});

	it('does not treat a non-health error body as data', async () => {
		const client = makeClient(async () =>
			errorResponse(503, 'unavailable', 'temporarily unavailable')
		);

		await expect(probeHealth(client)).resolves.toEqual({
			ok: false,
			status: 503,
			error: 'HTTP 503'
		});
	});
});
