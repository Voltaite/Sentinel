import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	clearCsrfToken,
	createApiClient,
	applyNtpToHost,
	getNtpStatus,
	resyncNtp,
	type ApiClientOptions,
	type NtpApplyResponse,
	type NtpResyncResponse,
	type NtpStatusResponse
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

const statusFixture: NtpStatusResponse = {
	service: 'systemd-timesyncd',
	available: true,
	active: true,
	synchronized: true,
	server: 'ntp.aliyun.com',
	server_address: '203.0.113.10',
	offset_ms: 52.094,
	last_sync: '2026-12-20T01:02:03Z',
	managed: true,
	message: null
};

const degradedFixture: NtpStatusResponse = {
	service: null,
	available: false,
	active: false,
	synchronized: null,
	server: null,
	server_address: null,
	offset_ms: null,
	last_sync: null,
	managed: false,
	message: 'service control channel is not installed'
};

const applyFixture: NtpApplyResponse = {
	applied: true,
	enabled: true,
	servers: ['ntp.aliyun.com', 'time.cloudflare.com']
};

const resyncFixture: NtpResyncResponse = { resynced: true };

describe('NTP endpoints', () => {
	it('GET /system/ntp/status uses no-store and returns synced/degraded payloads', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(statusFixture))
			.mockResolvedValueOnce(jsonResponse(degradedFixture, 200));
		const client = makeClient(fetchMock);

		await expect(getNtpStatus(client)).resolves.toEqual(statusFixture);
		expect(requestFrom(fetchMock, 0).method).toBe('GET');
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/system/ntp/status');
		expect(requestFrom(fetchMock, 0).cache).toBe('no-store');
		expect(requestFrom(fetchMock, 0).headers.get('x-csrf-token')).toBeNull();

		await expect(getNtpStatus(client)).resolves.toEqual(degradedFixture);
		expect(requestFrom(fetchMock, 1).cache).toBe('no-store');
	});

	it('POST /system/ntp/apply sends CSRF, no body, and returns the apply result', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(applyFixture, 200));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-apply' });

		await expect(applyNtpToHost(client)).resolves.toEqual(applyFixture);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/system/ntp/apply');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-apply');
		expect(await request.clone().text()).toBe('');
	});

	it('POST /system/ntp/resync sends CSRF, no body, and returns resynced', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(resyncFixture, 200));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-resync' });

		await expect(resyncNtp(client)).resolves.toEqual(resyncFixture);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/system/ntp/resync');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-resync');
		expect(await request.clone().text()).toBe('');
	});

	it('surfaces 409 pending changes, 429 Retry-After, 503 host_control_failed and unavailable', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				errorResponse(
					409,
					'conflict',
					'pending settings changes must be applied before pushing NTP configuration to the host'
				)
			)
			.mockResolvedValueOnce(errorResponse(429, 'rate_limited', 'retry later', { 'retry-after': '7' }))
			.mockResolvedValueOnce(
				errorResponse(503, 'host_control_failed', 'ntp_no_service: no supported NTP service found')
			)
			.mockResolvedValueOnce(
				errorResponse(503, 'unavailable', 'service control channel is not installed')
			);
		const client = makeClient(fetchMock);

		await expect(applyNtpToHost(client)).rejects.toMatchObject({
			status: 409,
			code: 'conflict',
			detail: 'pending settings changes must be applied before pushing NTP configuration to the host'
		});
		await expect(applyNtpToHost(client)).rejects.toMatchObject({
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 7
		});
		await expect(resyncNtp(client)).rejects.toMatchObject({
			status: 503,
			code: 'host_control_failed',
			detail: 'ntp_no_service: no supported NTP service found'
		});
		await expect(resyncNtp(client)).rejects.toMatchObject({
			status: 503,
			code: 'unavailable',
			detail: 'service control channel is not installed'
		});
	});

	it('surfaces 403 and 500 status errors as ApiError', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(errorResponse(403, 'forbidden', 'admin only'))
			.mockResolvedValueOnce(errorResponse(500, 'internal', 'boom'));
		const client = makeClient(fetchMock);

		await expect(getNtpStatus(client)).rejects.toMatchObject({ status: 403, code: 'forbidden' });
		await expect(getNtpStatus(client)).rejects.toMatchObject({ status: 500, code: 'internal' });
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

		const promise = getNtpStatus(client, { signal: controller.signal });
		await started;
		expect(seenSignal?.aborted).toBe(false);
		controller.abort();
		await expect(promise).rejects.toMatchObject({ name: 'AbortError' });
		expect(seenSignal?.aborted).toBe(true);
	});
});
