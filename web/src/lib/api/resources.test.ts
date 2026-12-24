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
	getPassiveHostProfile,
	getRuleSources,
	getRulesStatus,
	getSensor,
	listAssets,
	listPassiveCertificates,
	listPassiveDomains,
	listPassiveHosts,
	listPassiveServices,
	listPassiveUrls,
	patchAsset,
	removeAssetNetwork,
	rollbackRules,
	triggerRuleUpdate,
	updateAsset,
	type ApiClientOptions
} from './client';
import type {
	Asset,
	AssetInput,
	AssetNetwork,
	PassiveCertificateList,
	PassiveDomainList,
	PassiveHostList,
	PassiveHostProfile,
	PassiveServiceList,
	PassiveUrlList,
	RuleAction,
	RuleSourceList,
	RulesStatus,
	Sensor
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

describe('passive discovery endpoints', () => {
	it('GET the five list endpoints with query parameters and return typed responses', async () => {
		const hostList = { items: [], next_cursor: null } as unknown as PassiveHostList;
		const domainList = { items: [], next_cursor: null } as unknown as PassiveDomainList;
		const urlList = { items: [], next_cursor: null } as unknown as PassiveUrlList;
		const certList = { items: [], next_cursor: null } as unknown as PassiveCertificateList;
		const serviceList = { items: [], truncated: false } as unknown as PassiveServiceList;
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(hostList))
			.mockResolvedValueOnce(jsonResponse(domainList))
			.mockResolvedValueOnce(jsonResponse(urlList))
			.mockResolvedValueOnce(jsonResponse(certList))
			.mockResolvedValueOnce(jsonResponse(serviceList));
		const client = makeClient(fetchMock);

		await expect(
			listPassiveHosts(
				{ days: 30, q: ' 10.0.0.10 ', limit: 20, cursor: '123:10.0.0.10' },
				client
			)
		).resolves.toEqual(hostList);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe(
			'/api/v1/passive/hosts?days=30&q=10.0.0.10&limit=20&cursor=123%3A10.0.0.10'
		);

		await expect(
			listPassiveDomains({ days: 7, q: 'example.test', limit: 50 }, client)
		).resolves.toEqual(domainList);
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe(
			'/api/v1/passive/domains?days=7&q=example.test&limit=50'
		);

		await expect(
			listPassiveUrls({ days: 1, q: '  ' }, client)
		).resolves.toEqual(urlList);
		expect(requestUrl(requestFrom(fetchMock, 2))).toBe('/api/v1/passive/urls?days=1');

		await expect(
			listPassiveCertificates({ days: 30, q: 'fingerprint', cursor: '1:666f' }, client)
		).resolves.toEqual(certList);
		expect(requestUrl(requestFrom(fetchMock, 3))).toBe(
			'/api/v1/passive/certificates?days=30&q=fingerprint&cursor=1%3A666f'
		);

		await expect(
			listPassiveServices({ days: 7, port: 443, q: 'tls', limit: 100 }, client)
		).resolves.toEqual(serviceList);
		expect(requestUrl(requestFrom(fetchMock, 4))).toBe(
			'/api/v1/passive/services?days=7&port=443&q=tls&limit=100'
		);
	});

	it('forwards from/to and sensor_id on passive list and profile endpoints', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
		const client = makeClient(fetchMock);
		const filters = {
			from: '2026-12-01T00:00:00Z',
			to: '2026-12-02T00:00:00Z',
			sensor_id: 'sensor-x'
		};
		await listPassiveHosts(filters, client);
		await listPassiveDomains(filters, client);
		await listPassiveUrls(filters, client);
		await listPassiveCertificates(filters, client);
		await listPassiveServices(filters, client);
		await getPassiveHostProfile('10.0.0.10', filters, client);
		const query =
			'from=2026-12-01T00%3A00%3A00Z&to=2026-12-02T00%3A00%3A00Z&sensor_id=sensor-x';
		for (const [index, name] of [
			'hosts',
			'domains',
			'urls',
			'certificates',
			'services'
		].entries()) {
			expect(requestUrl(requestFrom(fetchMock, index))).toBe(
				`/api/v1/passive/${name}?${query}`
			);
		}
		expect(requestUrl(requestFrom(fetchMock, 5))).toBe(
			`/api/v1/passive/hosts/10.0.0.10/profile?${query}`
		);
	});

	it('GET /api/v1/passive/hosts/{ip}/profile encodes the IP path and surfaces 400 errors', async () => {
		const profile = { host: { ip: '10.0.0.10' } } as unknown as PassiveHostProfile;
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(profile))
			.mockResolvedValueOnce(jsonResponse(profile))
			.mockResolvedValueOnce(errorResponse(400, 'invalid_argument', 'ip must be an IPv4 or IPv6 address', 'ip'));
		const client = makeClient(fetchMock);

		await expect(
			getPassiveHostProfile('10.0.0.10', { days: 30 }, client)
		).resolves.toEqual(profile);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe(
			'/api/v1/passive/hosts/10.0.0.10/profile?days=30'
		);

		await expect(
			getPassiveHostProfile(' 2001:db8::1 ', { days: 90, sensor_id: 'sensor-e2e' }, client)
		).resolves.toEqual(profile);
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe(
			'/api/v1/passive/hosts/2001%3Adb8%3A%3A1/profile?days=90&sensor_id=sensor-e2e'
		);

		await expect(getPassiveHostProfile('not-an-ip', {}, client)).rejects.toMatchObject({
			name: 'ApiError',
			status: 400,
			code: 'invalid_argument',
			field: 'ip'
		});
		expect(requestUrl(requestFrom(fetchMock, 2))).toBe(
			'/api/v1/passive/hosts/not-an-ip/profile'
		);
	});

	it('surfaces passive list failures as ApiError', async () => {
		const fetchMock = vi.fn(async () =>
			errorResponse(503, 'unavailable', 'clickhouse is unavailable')
		);
		await expect(listPassiveHosts({}, makeClient(fetchMock))).rejects.toMatchObject({
			status: 503,
			code: 'unavailable'
		});
		await expect(listPassiveServices({}, makeClient(fetchMock))).rejects.toMatchObject({
			status: 503,
			code: 'unavailable'
		});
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
