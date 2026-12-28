import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	clearCsrfToken,
	createApiClient,
	describeApiError,
	listOverview,
	setBearerToken,
	type ApiClientOptions
} from '../api/client';
import { autoRefreshResetKey, shouldAutoRefreshTick } from './requests';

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

const overviewPayload = {
	window: {
		preset: '1h',
		from: '2026-12-20T00:00:00Z',
		to: '2026-12-20T01:00:00Z',
		bucket_seconds: 300
	},
	alerts: {
		total: 0,
		high: 0,
		compromised_hosts: 0,
		pending: 0,
		status_counts: [],
		triage_truncated: false,
		severity_distribution: [],
		trend: [],
		top_signatures: [],
		top_event_types: [],
		top_sources: [],
		top_targets: [],
		top_ports: [],
		recent_high: [],
		sankey: { nodes: [], links: [], truncated: false }
	},
	traffic: { flows: 0, bytes: 0, packets: 0, protocols: [] },
	events: {
		dns: { count: 0, top: [] },
		tls: { count: 0, top: [] },
		http: { count: 0, top: [] }
	}
};

afterEach(() => {
	clearCsrfToken();
	setBearerToken(null);
});

describe('listOverview', () => {
	it('requests /api/v1/overview with the window preset and returns the payload', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(overviewPayload));
		const result = await listOverview({ window: '1h' }, makeClient(fetchMock));
		expect(result).toEqual(overviewPayload);
		const request = requestFrom(fetchMock);
		const url = new URL(request.url);
		expect(request.method).toBe('GET');
		expect(url.pathname).toBe('/api/v1/overview');
		expect(url.searchParams.get('window')).toBe('1h');
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});

	it('omits the window query parameter when it is not given', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(overviewPayload));
		await listOverview({}, makeClient(fetchMock));
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.search).toBe('');
	});

	it('sends 7d as a query parameter', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(overviewPayload));
		await listOverview({ window: '7d' }, makeClient(fetchMock));
		expect(new URL(requestFrom(fetchMock).url).searchParams.get('window')).toBe('7d');
	});

	it('surfaces a 503 as the fixed unavailable message and keeps the error envelope', async () => {
		const fetchMock = vi.fn(async () =>
			errorResponse(503, 'unavailable', 'clickhouse is unavailable')
		);
		let caught: unknown;
		try {
			await listOverview({ window: '24h' }, makeClient(fetchMock));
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
			listOverview({ window: '24h' }, makeClient(fetchMock, { onUnauthorized }))
		).rejects.toMatchObject({ status: 401 });
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
	});
});

describe('shouldAutoRefreshTick', () => {
	it('only refreshes when enabled, visible and no request is in flight', () => {
		expect(
			shouldAutoRefreshTick({ autoRefresh: true, visibilityState: 'visible', inFlight: false })
		).toBe(true);
		expect(
			shouldAutoRefreshTick({ autoRefresh: false, visibilityState: 'visible', inFlight: false })
		).toBe(false);
		expect(
			shouldAutoRefreshTick({ autoRefresh: true, visibilityState: 'hidden', inFlight: false })
		).toBe(false);
		expect(
			shouldAutoRefreshTick({ autoRefresh: true, visibilityState: 'visible', inFlight: true })
		).toBe(false);
	});
});

describe('autoRefreshResetKey', () => {
	const base = { viewMode: 'overview', preset: '24h', filterKey: '', manualNonce: 0 };

	it('changes when the view, window preset, filters or a manual refresh changes', () => {
		expect(autoRefreshResetKey(base)).toBe(autoRefreshResetKey({ ...base }));
		expect(autoRefreshResetKey({ ...base, viewMode: 'filtered' })).not.toBe(autoRefreshResetKey(base));
		expect(autoRefreshResetKey({ ...base, preset: '7d' })).not.toBe(autoRefreshResetKey(base));
		expect(autoRefreshResetKey({ ...base, filterKey: 'event_type=scan_probe' })).not.toBe(
			autoRefreshResetKey(base)
		);
		expect(autoRefreshResetKey({ ...base, manualNonce: 1 })).not.toBe(autoRefreshResetKey(base));
	});
});
