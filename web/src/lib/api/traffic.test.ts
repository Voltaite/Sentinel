import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	clearCsrfToken,
	createApiClient,
	describeApiError,
	listEvents,
	listFlows,
	type ApiClientOptions,
	type EventList,
	type FlowList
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

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function errorResponse(status: number, code: string, message: string): Response {
	return jsonResponse({ error: { code, message, field: null } }, status);
}

function requestFrom(fetchMock: ReturnType<typeof vi.fn>): Request {
	return fetchMock.mock.calls[0]?.[0] as Request;
}

afterEach(() => {
	clearCsrfToken();
});

describe('flows/events endpoints', () => {
	it('GET /api/v1/flows passes filters, limit and cursor and omits empty values', async () => {
		const payload = {
			items: [],
			next_cursor: '1765680000123456:7:sensor-a'
		} as FlowList;
		const fetchMock = vi.fn(async () => jsonResponse(payload));
		const result = await listFlows(
			{
				limit: 50,
				cursor: '1:2:sensor-a',
				from: '2026-12-16T00:00:00Z',
				to: '2026-12-16T01:00:00Z',
				sensor_id: 'sensor-a',
				flow_id: '123',
				ip: '10.0.0.1',
				src_ip: '10.0.0.2',
				dst_ip: '2001:db8::1',
				src_port: '12345',
				dst_port: '443',
				port: '53',
				proto: 'TCP',
				app_proto: 'tls'
			},
			makeClient(fetchMock)
		);
		expect(result).toEqual(payload);
		const request = requestFrom(fetchMock);
		const url = new URL(request.url);
		expect(request.method).toBe('GET');
		expect(url.pathname).toBe('/api/v1/flows');
		expect(url.searchParams.get('limit')).toBe('50');
		expect(url.searchParams.get('cursor')).toBe('1:2:sensor-a');
		expect(url.searchParams.get('from')).toBe('2026-12-16T00:00:00Z');
		expect(url.searchParams.get('to')).toBe('2026-12-16T01:00:00Z');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('flow_id')).toBe('123');
		expect(url.searchParams.get('ip')).toBe('10.0.0.1');
		expect(url.searchParams.get('src_ip')).toBe('10.0.0.2');
		expect(url.searchParams.get('dst_ip')).toBe('2001:db8::1');
		expect(url.searchParams.get('src_port')).toBe('12345');
		expect(url.searchParams.get('dst_port')).toBe('443');
		expect(url.searchParams.get('port')).toBe('53');
		expect(url.searchParams.get('proto')).toBe('TCP');
		expect(url.searchParams.get('app_proto')).toBe('tls');
		expect(request.headers.get('x-csrf-token')).toBeNull();

		const secondFetch = vi.fn(async () => jsonResponse({ items: [] } as FlowList));
		await listFlows({ ip: '', proto: undefined }, makeClient(secondFetch));
		expect(new URL(requestFrom(secondFetch).url).search).toBe('');
	});

	it('GET /api/v1/events/{event_type} uses the path kind and event filters', async () => {
		const payload = {
			items: [],
			next_cursor: null
		} as EventList;
		const fetchMock = vi.fn(async () => jsonResponse(payload));
		const result = await listEvents(
			'tls',
			{
				limit: 10,
				cursor: '1:2:sensor-a',
				from: '2026-12-16T00:00:00Z',
				to: '2026-12-16T01:00:00Z',
				sensor_id: 'sensor-a',
				flow_id: '9',
				ip: '10.0.0.1',
				src_ip: '10.0.0.2',
				dst_ip: '10.0.0.3',
				src_port: '1234',
				dst_port: '443',
				port: '443',
				domain: 'example.com'
			},
			makeClient(fetchMock)
		);
		expect(result).toEqual(payload);
		const request = requestFrom(fetchMock);
		const url = new URL(request.url);
		expect(request.method).toBe('GET');
		expect(url.pathname).toBe('/api/v1/events/tls');
		expect(url.searchParams.get('limit')).toBe('10');
		expect(url.searchParams.get('cursor')).toBe('1:2:sensor-a');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('flow_id')).toBe('9');
		expect(url.searchParams.get('ip')).toBe('10.0.0.1');
		expect(url.searchParams.get('src_ip')).toBe('10.0.0.2');
		expect(url.searchParams.get('dst_ip')).toBe('10.0.0.3');
		expect(url.searchParams.get('src_port')).toBe('1234');
		expect(url.searchParams.get('dst_port')).toBe('443');
		expect(url.searchParams.get('port')).toBe('443');
		expect(url.searchParams.get('domain')).toBe('example.com');

		const dnsFetch = vi.fn(async () => jsonResponse({ items: [] } as EventList));
		await listEvents('dns', {}, makeClient(dnsFetch));
		expect(new URL(requestFrom(dnsFetch).url).pathname).toBe('/api/v1/events/dns');
	});

	it('converts port filter strings to numbers for the generated query types', async () => {
		const flowFetch = vi.fn(async () => jsonResponse({ items: [] } as FlowList));
		await listFlows({ src_port: '00443', dst_port: '0', port: '53' }, makeClient(flowFetch));
		const flowUrl = new URL(requestFrom(flowFetch).url);
		expect(flowUrl.searchParams.get('src_port')).toBe('443');
		expect(flowUrl.searchParams.get('dst_port')).toBe('0');
		expect(flowUrl.searchParams.get('port')).toBe('53');

		const eventFetch = vi.fn(async () => jsonResponse({ items: [] } as EventList));
		await listEvents('dns', { src_port: '00443', port: '65535' }, makeClient(eventFetch));
		const eventUrl = new URL(requestFrom(eventFetch).url);
		expect(eventUrl.searchParams.get('src_port')).toBe('443');
		expect(eventUrl.searchParams.get('port')).toBe('65535');
	});

	it('surfaces 503 and reports 401 through the shared client wrapper', async () => {
		const bucketFetch = vi.fn(async () =>
			errorResponse(503, 'unavailable', 'clickhouse is unavailable')
		);
		let caught: unknown;
		try {
			await listFlows({ ip: '10.0.0.1' }, makeClient(bucketFetch));
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(ApiError);
		expect(caught).toMatchObject({ status: 503, code: 'unavailable' });
		expect(describeApiError(caught)).toBe('后端存储暂不可用（ClickHouse），请稍后重试');

		const onUnauthorized = vi.fn();
		const authFetch = vi.fn(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);
		await expect(
			listEvents('http', { domain: 'example.com' }, makeClient(authFetch, { onUnauthorized }))
		).rejects.toMatchObject({ status: 401 });
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
	});
});
