import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	clearCsrfToken,
	createApiClient,
	describeApiError,
	listDashboard,
	setBearerToken,
	type ApiClientOptions
} from '../api/client';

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
	setBearerToken(null);
});

describe('listDashboard', () => {
	it('requests /api/v1/dashboard with the shared filter query and returns the payload', async () => {
		const dashboard = {
			window: {
				from: '2026-12-15T00:00:00Z',
				to: '2026-12-16T00:00:00Z',
				bucket_seconds: 3600,
				previous_from: '2026-12-14T00:00:00Z',
				previous_to: '2026-12-15T00:00:00Z'
			},
			workbench: {
				total_alerts: 0,
				high_alerts: 0,
				compromised_hosts: 0,
				pending_alerts: 0,
				status_counts: [],
				triage_truncated: false
			},
			top_sources: [],
			top_targets: [],
			event_types: [],
			event_type_total: 0,
			trend: [],
			recent_events: [],
			sankey: { nodes: [], links: [], truncated: false }
		};
		const fetchMock = vi.fn(async () => jsonResponse(dashboard));
		const result = await listDashboard(
			{
				from: '2026-12-15T00:00:00Z',
				to: '2026-12-16T00:00:00Z',
				sensor_id: 'sensor-a',
				severity: '1,3',
				event_type: 'scan_probe',
				asset: 'db-1',
				src_ip: '10.0.0.5',
				dst_ip: '2001:db8::10',
				dst_port: '443',
				asset_group: 'dmz',
				signature_id: '2001',
				q: 'ssh'
			},
			makeClient(fetchMock)
		);
		expect(result).toEqual(dashboard);
		const request = requestFrom(fetchMock);
		const url = new URL(request.url);
		expect(request.method).toBe('GET');
		expect(url.pathname).toBe('/api/v1/dashboard');
		expect(url.searchParams.get('from')).toBe('2026-12-15T00:00:00Z');
		expect(url.searchParams.get('to')).toBe('2026-12-16T00:00:00Z');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('severity')).toBe('1,3');
		expect(url.searchParams.get('event_type')).toBe('scan_probe');
		expect(url.searchParams.get('asset')).toBe('db-1');
		expect(url.searchParams.get('src_ip')).toBe('10.0.0.5');
		expect(url.searchParams.get('dst_ip')).toBe('2001:db8::10');
		expect(url.searchParams.get('dst_port')).toBe('443');
		expect(url.searchParams.get('asset_group')).toBe('dmz');
		expect(url.searchParams.get('signature_id')).toBe('2001');
		expect(url.searchParams.get('q')).toBe('ssh');
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});

	it('omits empty filters', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse({
				window: {
					from: 'a',
					to: 'b',
					bucket_seconds: 60,
					previous_from: 'c',
					previous_to: 'd'
				},
				workbench: {},
				top_sources: [],
				top_targets: [],
				event_types: [],
				event_type_total: 0,
				trend: [],
				recent_events: [],
				sankey: { nodes: [], links: [], truncated: false }
			})
		);
		await listDashboard({ from: '', sensor_id: 's', asset: undefined }, makeClient(fetchMock));
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.search).toBe('?sensor_id=s');
	});

	it('surfaces a 503 as the fixed unavailable message and keeps the error envelope', async () => {
		const fetchMock = vi.fn(async () =>
			errorResponse(503, 'unavailable', 'clickhouse is unavailable')
		);
		let caught: unknown;
		try {
			await listDashboard({}, makeClient(fetchMock));
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(ApiError);
		expect(caught).toMatchObject({ status: 503, code: 'unavailable' });
		expect(describeApiError(caught)).toBe('数据服务暂不可用，请稍后重试');
	});

	it('reports 401 through the shared unauthorized handler', async () => {
		const onUnauthorized = vi.fn();
		const fetchMock = vi.fn(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);
		await expect(
			listDashboard({}, makeClient(fetchMock, { onUnauthorized }))
		).rejects.toMatchObject({ status: 401 });
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
	});
});
