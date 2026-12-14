import createClient from 'openapi-fetch';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { getHealth, listAlerts } from './client';
import type { paths } from './schema';

// Node's fetch (and Request) rejects relative URLs, so the tests hand the
// helpers a client with an absolute base. The browser client uses '' so the
// SPA and the API share an origin. The client is built after `fetch` is
// stubbed because openapi-fetch captures `globalThis.fetch` at construction.
function makeClient() {
	return createClient<paths>({ baseUrl: 'http://sentinel.test' });
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function requestUrl(fetchMock: ReturnType<typeof vi.fn>): string {
	const request = fetchMock.mock.calls[0]?.[0] as Request;
	return new URL(request.url).pathname + new URL(request.url).search;
}

afterEach(() => {
	vi.unstubAllGlobals();
});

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
		vi.stubGlobal('fetch', fetchMock);

		await expect(getHealth(makeClient())).resolves.toMatchObject({
			status: 'ok',
			clickhouse: 'ok',
			uptime_seconds: 12
		});
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(requestUrl(fetchMock)).toBe('/api/v1/health');
	});

	it('throws when the backend is unreachable', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => {
				throw new TypeError('fetch failed');
			})
		);

		await expect(getHealth(makeClient())).rejects.toThrow('fetch failed');
	});
});

describe('listAlerts', () => {
	it('passes limit as a query parameter and parses the page', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(listAlerts({ limit: 2 }, makeClient())).resolves.toEqual({
			items: [],
			next_cursor: null
		});
		expect(requestUrl(fetchMock)).toBe('/api/v1/alerts?limit=2');
	});

	it('forwards the keyset cursor', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse({ items: [], next_cursor: '1766000000000000:9' })
		);
		vi.stubGlobal('fetch', fetchMock);

		const page = await listAlerts({ limit: 1, cursor: '1766000000000000:9' }, makeClient());
		expect(page.next_cursor).toBe('1766000000000000:9');
		expect(requestUrl(fetchMock)).toBe(
			'/api/v1/alerts?limit=1&cursor=1766000000000000%3A9'
		);
	});

	it('surfaces the error envelope', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async () =>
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
			)
		);

		await expect(listAlerts({ limit: 0 }, makeClient())).rejects.toThrow(
			'invalid_argument: limit must be an integer between 1 and 500 (HTTP 400)'
		);
	});
});
