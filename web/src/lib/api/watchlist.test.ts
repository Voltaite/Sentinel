import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	clearCsrfToken,
	createApiClient,
	createWatchGroup,
	createWatchTarget,
	deleteWatchGroup,
	deleteWatchTarget,
	exportWatchTargets,
	getWatchTargetHits,
	importWatchTargets,
	listAlerts,
	listFlows,
	listWatchGroups,
	listWatchTargets,
	updateWatchGroup,
	updateWatchTarget,
	type ApiClientOptions,
	type WatchGroup,
	type WatchGroupList,
	type WatchHits,
	type WatchImportResult,
	type WatchTarget,
	type WatchTargetList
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

function errorResponse(
	status: number,
	code: string,
	message: string,
	field: string | null = null
): Response {
	return jsonResponse({ error: { code, message, field } }, status);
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

const targetFixture = {
	id: 't-1',
	target_type: 'ip',
	value: '203.0.113.10',
	name: '网关',
	note: '',
	tags: [],
	priority: 'normal',
	enabled: true,
	created_at: '2026-12-20T00:00:00Z',
	updated_at: '2026-12-20T00:00:00Z',
	stats: null
} as unknown as WatchTarget;

const groupFixture = {
	id: 'g-1',
	name: '核心',
	description: '',
	target_count: 2,
	created_at: '2026-12-20T00:00:00Z',
	updated_at: '2026-12-20T00:00:00Z'
} as unknown as WatchGroup;

describe('watchlist target endpoints', () => {
	it('GET /api/v1/watchlist/targets serializes filters, boolean enabled and trim rules', async () => {
		const payload = {
			items: [targetFixture],
			next_cursor: 'cursor-2',
			window_days: 14,
			stats_status: 'partial',
			stats_at: '2026-12-24T00:00:00Z'
		} as unknown as WatchTargetList;
		const fetchMock = vi.fn(async () => jsonResponse(payload));
		const result = await listWatchTargets(
			{
				limit: 50,
				cursor: 'cursor-1',
				q: '  gateway  ',
				target_type: 'cidr',
				group_id: 'ungrouped',
				enabled: false,
				priority: 'critical',
				tag: ' 生产 ',
				match: 'no_hit',
				days: 14
			},
			makeClient(fetchMock)
		);
		expect(result).toEqual(payload);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('GET');
		expect(requestUrl(request)).toBe(
			'/api/v1/watchlist/targets?limit=50&cursor=cursor-1&q=gateway' +
				'&target_type=cidr&group_id=ungrouped&enabled=false&priority=critical' +
				'&tag=%E7%94%9F%E4%BA%A7&match=no_hit&days=14'
		);
		expect(request.headers.get('x-csrf-token')).toBeNull();

		const blankFetch = vi.fn(async () => jsonResponse({ ...payload, items: [] }));
		await listWatchTargets({ q: '   ', tag: ' ', enabled: true, days: 7 }, makeClient(blankFetch));
		expect(requestUrl(requestFrom(blankFetch))).toBe(
			'/api/v1/watchlist/targets?enabled=true&days=7'
		);
	});

	it('GET /api/v1/watchlist/targets/{id}/hits encodes path and forwards days', async () => {
		const hits = { target: targetFixture, window: { days: 30 } } as unknown as WatchHits;
		const fetchMock = vi.fn(async () => jsonResponse(hits));
		await expect(
			getWatchTargetHits('t-1', { days: 30 }, makeClient(fetchMock))
		).resolves.toEqual(hits);
		expect(requestUrl(requestFrom(fetchMock))).toBe(
			'/api/v1/watchlist/targets/t-1/hits?days=30'
		);

		const badFetch = vi.fn(async () =>
			errorResponse(400, 'invalid_argument', 'days must be an integer between 1 and 90', 'days')
		);
		await expect(
			getWatchTargetHits('t-1', { days: 91 }, makeClient(badFetch))
		).rejects.toMatchObject({
			name: 'ApiError',
			status: 400,
			code: 'invalid_argument',
			field: 'days'
		});
	});

	it('POST /api/v1/watchlist/targets sends CSRF, body and surfaces conflicts', async () => {
		let calls = 0;
		let seenBody: unknown;
		const fetchMock = vi.fn(async (request: Request) => {
			calls += 1;
			if (calls === 1) {
				seenBody = await request.clone().json();
				return jsonResponse(targetFixture, 201);
			}
			return errorResponse(409, 'conflict', 'target ip "203.0.113.10" already exists', 'value');
		});
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });
		const body = {
			target_type: 'ip',
			value: '203.0.113.10',
			name: '网关',
			note: null,
			group_id: null,
			tags: ['生产'],
			priority: 'high',
			enabled: true
		};
		await expect(createWatchTarget(body, client)).resolves.toEqual(targetFixture);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/watchlist/targets');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		expect(seenBody).toEqual(body);

		await expect(createWatchTarget(body, client)).rejects.toMatchObject({
			status: 409,
			code: 'conflict',
			field: 'value'
		});
	});

	it('PUT and DELETE target endpoints use the right method and body', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(targetFixture))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });
		const body = {
			name: '网关 2',
			note: '',
			group_id: null,
			tags: [],
			priority: 'normal',
			enabled: false
		};
		await updateWatchTarget('t-1', body, client);
		const putRequest = requestFrom(fetchMock, 0);
		expect(putRequest.method).toBe('PUT');
		expect(requestUrl(putRequest)).toBe('/api/v1/watchlist/targets/t-1');
		expect(putRequest.headers.get('x-csrf-token')).toBe('csrf-token');
		await expect(putRequest.clone().json()).resolves.toEqual(body);

		await expect(deleteWatchTarget('t-1', client)).resolves.toBeUndefined();
		const deleteRequest = requestFrom(fetchMock, 1);
		expect(deleteRequest.method).toBe('DELETE');
		expect(requestUrl(deleteRequest)).toBe('/api/v1/watchlist/targets/t-1');
		expect(deleteRequest.headers.get('x-csrf-token')).toBe('csrf-token');

		const errorFetch = vi.fn(async () => errorResponse(404, 'not_found', 'target gone'));
		await expect(deleteWatchTarget('t-1', makeClient(errorFetch))).rejects.toBeInstanceOf(
			ApiError
		);
	});
});

describe('watchlist group, import and export endpoints', () => {
	it('lists, creates, updates and deletes groups', async () => {
		const list = { items: [groupFixture] } as WatchGroupList;
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(list))
			.mockResolvedValueOnce(jsonResponse(groupFixture, 201))
			.mockResolvedValueOnce(jsonResponse({ ...groupFixture, name: '核心 2' }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });
		await expect(listWatchGroups(client)).resolves.toEqual(list);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/watchlist/groups');

		await createWatchGroup({ name: '核心', description: null }, client);
		expect(requestFrom(fetchMock, 1).method).toBe('POST');
		expect(requestFrom(fetchMock, 1).headers.get('x-csrf-token')).toBe('csrf-token');

		await updateWatchGroup('g-1', { name: '核心 2', description: '' }, client);
		const putRequest = requestFrom(fetchMock, 2);
		expect(putRequest.method).toBe('PUT');
		expect(requestUrl(putRequest)).toBe('/api/v1/watchlist/groups/g-1');
		await expect(putRequest.clone().json()).resolves.toEqual({
			name: '核心 2',
			description: ''
		});

		await expect(deleteWatchGroup('g-1', client)).resolves.toBeUndefined();
		expect(requestFrom(fetchMock, 3).method).toBe('DELETE');
		expect(requestUrl(requestFrom(fetchMock, 3))).toBe('/api/v1/watchlist/groups/g-1');
	});

	it('POST /api/v1/watchlist/import forwards dry_run and body', async () => {
		const result = {
			format: 'csv',
			dry_run: true,
			total_rows: 1,
			created: 1,
			skipped: 0,
			failed: 0,
			issues: []
		} as WatchImportResult;
		const fetchMock = vi.fn(async () => jsonResponse(result));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });
		const body = { format: 'csv', content: 'target_type,value\nip,203.0.113.10', dry_run: true };
		await expect(importWatchTargets(body, client)).resolves.toEqual(result);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/watchlist/import');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		await expect(request.clone().json()).resolves.toEqual(body);

		const badFetch = vi.fn(async () =>
			errorResponse(400, 'invalid_argument', 'content must be at most 262144 bytes', 'content')
		);
		await expect(importWatchTargets(body, makeClient(badFetch))).rejects.toMatchObject({
			status: 400,
			field: 'content'
		});
	});

	it('GET /api/v1/watchlist/export decodes text, filename and errors', async () => {
		const csv = 'target_type,value\r\nip,203.0.113.10\r\n';
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(csv, {
					status: 200,
					headers: {
						'content-type': 'text/csv; charset=utf-8',
						'content-disposition': 'attachment; filename="watchlist-20261224-120000.csv"'
					}
				})
			)
			.mockResolvedValueOnce(
				new Response('{"targets":[]}', {
					status: 200,
					headers: { 'content-type': 'application/json; charset=utf-8' }
				})
			);
		const client = makeClient(fetchMock);
		const first = await exportWatchTargets(
			{
				format: 'csv',
				q: ' gateway ',
				target_type: 'ip',
				group_id: 'ungrouped',
				enabled: true,
				priority: 'high',
				tag: '生产'
			},
			client
		);
		expect(first).toEqual({
			filename: 'watchlist-20261224-120000.csv',
			text: csv,
			contentType: 'text/csv; charset=utf-8'
		});
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe(
			'/api/v1/watchlist/export?format=csv&q=gateway&target_type=ip' +
				'&group_id=ungrouped&enabled=true&priority=high&tag=%E7%94%9F%E4%BA%A7'
		);

		const second = await exportWatchTargets({ format: 'json' }, client);
		expect(second.filename).toBe('watchlist.json');
		expect(second.text).toBe('{"targets":[]}');
		expect(second.contentType).toBe('application/json; charset=utf-8');
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/watchlist/export?format=json');

		const errorFetch = vi.fn(async () =>
			errorResponse(400, 'invalid_argument', 'format must be csv or json', 'format')
		);
		await expect(
			exportWatchTargets({ format: 'csv' }, makeClient(errorFetch))
		).rejects.toMatchObject({
			status: 400,
			code: 'invalid_argument',
			field: 'format'
		});
		const textErrorFetch = vi.fn(
			async () =>
				new Response('upstream failure', {
					status: 500,
					headers: { 'content-type': 'text/plain' }
				})
		);
		await expect(
			exportWatchTargets({ format: 'csv' }, makeClient(textErrorFetch))
		).rejects.toMatchObject({ status: 500, code: 'http_error' });
	});
});

describe('alerts and flows cidr query parameters', () => {
	it('passes cidr on listAlerts and listFlows', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse({ items: [], next_cursor: null }))
			.mockResolvedValueOnce(jsonResponse({ items: [], next_cursor: null }));
		const client = makeClient(fetchMock);
		await listAlerts({ cidr: '10.1.0.0/16', limit: 20 }, client);
		await listFlows({ cidr: '10.1.0.0/16', limit: 20 }, client);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe(
			'/api/v1/alerts?cidr=10.1.0.0%2F16&limit=20'
		);
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe(
			'/api/v1/flows?limit=20&cidr=10.1.0.0%2F16'
		);
	});
});
