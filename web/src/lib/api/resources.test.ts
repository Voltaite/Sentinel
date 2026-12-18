import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	addAssetNetwork,
	clearCsrfToken,
	createApiClient,
	createAsset,
	deleteAsset,
	getAsset,
	getAssetProfile,
	getRuleSources,
	getRulesStatus,
	getSensor,
	listAssets,
	patchAsset,
	removeAssetNetwork,
	rollbackRules,
	triggerRuleUpdate,
	updateAsset,
	type ApiClientOptions
} from './client';
import type { Asset, AssetInput, AssetNetwork, RuleAction, RuleSourceList, RulesStatus, Sensor } from './client';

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

const rulesStatusFixture = {
	enabled: true,
	current_version: '2026-12-16T00-00-00Z',
	rules: 42,
	sources: [],
	next_scheduled: null,
	next_retry: null,
	consecutive_failures: 0,
	last_error: null,
	last_update: null,
	task: null
} as unknown as RulesStatus;

const ruleActionFixture = {
	accepted: true,
	task: {
		id: 't-1',
		kind: 'update',
		state: 'running',
		check: false,
		started_at: '2026-12-16T00:00:00Z',
		finished_at: null,
		message: null,
		version: null
	}
} as unknown as RuleAction;

const assetFixture = {
	id: 'a-1',
	name: 'db-1',
	asset_type: 'host',
	criticality: 'high',
	group: 'core',
	owner: null,
	tags: ['pci'],
	description: null,
	networks: []
} as unknown as Asset;

describe('rules endpoints', () => {
	it('GET /rules and /rules/sources', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(rulesStatusFixture))
			.mockResolvedValueOnce(jsonResponse({ items: [] } as RuleSourceList));
		const client = makeClient(fetchMock);

		await expect(getRulesStatus(client)).resolves.toEqual(rulesStatusFixture);
		await expect(getRuleSources(client)).resolves.toEqual({ items: [] });

		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/rules');
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/rules/sources');
	});

	it('POST /rules/update sends only requested check/force flags', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(ruleActionFixture, 202));
		const client = makeClient(fetchMock);

		await expect(triggerRuleUpdate({ check: false, force: false }, client)).resolves.toEqual(
			ruleActionFixture
		);
		const plain = requestFrom(fetchMock, 0);
		expect(plain.method).toBe('POST');
		expect(requestUrl(plain)).toBe('/api/v1/rules/update');

		await triggerRuleUpdate({ check: true }, client);
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/rules/update?check=true');

		await triggerRuleUpdate({ check: true, force: true }, client);
		const flagged = requestFrom(fetchMock, 2);
		expect(requestUrl(flagged)).toBe('/api/v1/rules/update?check=true&force=true');
	});

	it('POST /rules/update adds CSRF on cookie writes and surfaces 409', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(ruleActionFixture, 202))
			.mockResolvedValueOnce(errorResponse(409, 'conflict', 'a rule update is already running'));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });

		await triggerRuleUpdate({}, client);
		expect(requestFrom(fetchMock, 0).headers.get('x-csrf-token')).toBe('csrf-token');

		await expect(triggerRuleUpdate({}, client)).rejects.toMatchObject({
			name: 'ApiError',
			status: 409,
			code: 'conflict',
			detail: 'a rule update is already running'
		});
	});

	it('POST /rules/rollback reports 401 to the epoch handler through the shared fetch', async () => {
		const onUnauthorized = vi.fn();
		const fetchMock = vi.fn(async () => errorResponse(401, 'unauthorized', 'authentication required'));
		const client = makeClient(fetchMock, {
			getEpoch: () => 7,
			onUnauthorized
		});

		await expect(rollbackRules(client)).rejects.toBeInstanceOf(ApiError);
		expect(onUnauthorized).toHaveBeenCalledWith(7);
		expect(requestUrl(requestFrom(fetchMock))).toBe('/api/v1/rules/rollback');
	});

	it('POST /rules/rollback adds CSRF on cookie writes and returns the accepted task', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(ruleActionFixture, 202));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });

		await expect(rollbackRules(client)).resolves.toEqual(ruleActionFixture);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/rules/rollback');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
	});
});

describe('assets endpoints', () => {
	it('lists, gets, creates, updates and patches assets by path', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse({ items: [assetFixture] }))
			.mockResolvedValueOnce(jsonResponse(assetFixture))
			.mockResolvedValueOnce(jsonResponse(assetFixture, 201))
			.mockResolvedValueOnce(jsonResponse(assetFixture))
			.mockResolvedValueOnce(jsonResponse(assetFixture));
		const client = makeClient(fetchMock);
		const body: AssetInput = {
			name: 'db-1',
			asset_type: 'host',
			criticality: 'high',
			group: 'core',
			owner: null,
			tags: ['pci'],
			description: null
		};

		await listAssets({}, client);
		await getAsset('a-1', client);
		await createAsset(body, client);
		await updateAsset('a-1', body, client);
		await patchAsset('a-1', body, client);

		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/assets');
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/assets/a-1');
		expect(requestFrom(fetchMock, 2).method).toBe('POST');
		expect(requestFrom(fetchMock, 3).method).toBe('PUT');
		expect(requestFrom(fetchMock, 4).method).toBe('PATCH');
		await expect(requestFrom(fetchMock, 2).clone().json()).resolves.toEqual(body);
		await expect(requestFrom(fetchMock, 3).clone().json()).resolves.toEqual(body);
		await expect(requestFrom(fetchMock, 4).clone().json()).resolves.toEqual(body);
	});

	it('sends asset list pagination/search and profile window parameters', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse({ items: [assetFixture], next_cursor: 'abc:1' }))
			.mockResolvedValueOnce(
				jsonResponse({
					asset: assetFixture,
					window: { from: '2026-11-18T00:00:00.000000Z', to: '2026-12-18T00:00:00.000000Z' },
					retention: {
						alerts_days: 180,
						flows_days: 14,
						dns_days: 90,
						tls_days: 90,
						http_days: 90
					},
					alerts: {
						total: 0,
						source_count: 0,
						destination_count: 0,
						by_severity: [],
						by_event_type: [],
						top_signatures: [],
						top_ports: [],
						top_targets: [],
						recent: []
					},
					events: {
						scope: 'no_asset_networks',
						networks_used: 0,
						truncated: false,
						flows: { total: 0, as_source: 0, as_destination: 0 },
						dns: { total: 0, as_source: 0, as_destination: 0 },
						tls: { total: 0, as_source: 0, as_destination: 0 },
						http: { total: 0, as_source: 0, as_destination: 0 }
					}
				})
			);
		const client = makeClient(fetchMock);

		await expect(
			listAssets({ limit: 20, cursor: 'abc:1', q: 'db 核心' }, client)
		).resolves.toMatchObject({ next_cursor: 'abc:1' });
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe(
			'/api/v1/assets?limit=20&cursor=abc%3A1&q=db%20%E6%A0%B8%E5%BF%83'
		);

		await expect(getAssetProfile('db-1', { days: 30 }, client)).resolves.toMatchObject({
			window: { from: '2026-11-18T00:00:00.000000Z' }
		});
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/assets/db-1/profile?days=30');
	});

	it('maps profile 404/503 envelopes to ApiError', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(errorResponse(404, 'not_found', 'asset x was not found'))
			.mockResolvedValueOnce(
				errorResponse(503, 'unavailable', 'clickhouse is unavailable')
			);
		const client = makeClient(fetchMock);

		await expect(getAssetProfile('x', {}, client)).rejects.toMatchObject({
			status: 404,
			code: 'not_found'
		});
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/assets/x/profile');

		await expect(
			getAssetProfile('x', { from: '2026-12-14T00:00:00Z', to: '2026-12-15T00:00:00Z' }, client)
		).rejects.toMatchObject({ status: 503, code: 'unavailable' });
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe(
			'/api/v1/assets/x/profile?from=2026-12-14T00%3A00%3A00Z&to=2026-12-15T00%3A00%3A00Z'
		);
	});

	it('DELETE asset treats only 204 as success', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(jsonResponse({}, 200));
		const client = makeClient(fetchMock);

		await expect(deleteAsset('a-1', client)).resolves.toBeUndefined();
		expect(requestFrom(fetchMock, 0).method).toBe('DELETE');
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/assets/a-1');

		await expect(deleteAsset('a-1', client)).rejects.toMatchObject({ status: 200 });
	});

	it('adds and removes asset networks and maps 400 field errors', async () => {
		const network = { id: 'n-1', cidr: '10.1.0.0/16', note: null } as AssetNetwork;
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(network, 201))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(errorResponse(400, 'invalid_argument', 'bad cidr', 'cidr'));
		const client = makeClient(fetchMock);

		await expect(
			addAssetNetwork('a-1', { cidr: '10.1.0.0/16', note: null }, client)
		).resolves.toEqual(network);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/assets/a-1/networks');
		expect(requestFrom(fetchMock, 0).method).toBe('POST');
		await expect(requestFrom(fetchMock, 0).clone().json()).resolves.toEqual({
			cidr: '10.1.0.0/16',
			note: null
		});

		await expect(removeAssetNetwork('a-1', 'n-1', client)).resolves.toBeUndefined();
		expect(requestFrom(fetchMock, 1).method).toBe('DELETE');
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/assets/a-1/networks/n-1');

		await expect(
			addAssetNetwork('a-1', { cidr: 'bad', note: null }, client)
		).rejects.toMatchObject({ status: 400, field: 'cidr' });
		await expect(requestFrom(fetchMock, 2).clone().json()).resolves.toEqual({
			cidr: 'bad',
			note: null
		});
	});

	it('adds CSRF only for writes on the shared fetch wrapper', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse({ items: [] }))
			.mockResolvedValueOnce(jsonResponse(assetFixture, 201));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-token' });

		await listAssets({}, client);
		expect(requestFrom(fetchMock, 0).headers.get('x-csrf-token')).toBeNull();

		await createAsset({ name: 'db-1', asset_type: 'host' }, client);
		expect(requestFrom(fetchMock, 1).headers.get('x-csrf-token')).toBe('csrf-token');
	});
});

describe('sensor endpoint', () => {
	it('GET /api/v1/sensor returns the response', async () => {
		const fixture = { id: 's1' } as unknown as Sensor;
		const fetchMock = vi.fn(async () => jsonResponse(fixture));
		await expect(getSensor(makeClient(fetchMock))).resolves.toEqual(fixture);
		expect(requestUrl(requestFrom(fetchMock))).toBe('/api/v1/sensor');
	});

	it('surfaces 503 as an ApiError', async () => {
		const fetchMock = vi.fn(async () =>
			errorResponse(503, 'unavailable', 'clickhouse is unavailable')
		);
		await expect(getSensor(makeClient(fetchMock))).rejects.toMatchObject({
			status: 503,
			code: 'unavailable'
		});
	});
});
