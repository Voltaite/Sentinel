import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	applySettings,
	clearCsrfToken,
	createApiClient,
	createToken,
	deleteToken,
	exportSettings,
	getSettings,
	getSettingsVersion,
	importSettings,
	listAudit,
	listSettingsVersions,
	listTokens,
	patchSettings,
	rollbackSettings,
	testSyslog,
	type ApiClientOptions,
	type AuditList,
	type SettingsApplyResult,
	type SettingsExport,
	type SettingsSummary,
	type SettingsVersionDetail,
	type SettingsVersionList,
	type SyslogTestResult,
	type TokenCreated,
	type TokenList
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

const settingsFixture = { sensor_id: 'sensor-1', applied_version: 3 } as unknown as SettingsSummary;
const applyFixture = { version: 4, status: 'applied' } as unknown as SettingsApplyResult;
const versionListFixture = { items: [] } as SettingsVersionList;
const versionDetailFixture = { version: 3, status: 'applied' } as SettingsVersionDetail;
const exportFixture = {
	format: 'sentinel-settings/v1',
	config_toml: '[sensor]\n',
	secrets_configured: []
} as unknown as SettingsExport;
const syslogFixture = {
	sent: true,
	host: '127.0.0.1',
	port: 514,
	protocol: 'udp'
} as unknown as SyslogTestResult;
const auditFixture = { items: [], next_cursor: null } as AuditList;
const tokenFixture = { items: [] } as TokenList;
const tokenCreatedFixture = {
	id: 't-1',
	name: 'ci',
	scope: 'read',
	created_at: '2026-12-16T00:00:00Z',
	expires_at: null,
	token: 'snl_plain'
} as unknown as TokenCreated;

describe('settings endpoints', () => {
	it('GET /settings and PATCH /settings send the expected body with CSRF', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(settingsFixture))
			.mockResolvedValueOnce(jsonResponse(settingsFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(getSettings(client)).resolves.toEqual(settingsFixture);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/settings');
		expect(requestFrom(fetchMock, 0).headers.get('x-csrf-token')).toBeNull();

		const patch = {
			capture_threads: 4,
			storage_clickhouse_password: '',
			capture_promisc: true
		};
		await expect(patchSettings(patch, client)).resolves.toEqual(settingsFixture);
		const patchRequest = requestFrom(fetchMock, 1);
		expect(patchRequest.method).toBe('PATCH');
		expect(requestUrl(patchRequest)).toBe('/api/v1/settings');
		expect(patchRequest.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(patchRequest.clone().json()).resolves.toEqual(patch);
	});

	it('PATCH /settings passes rule_source_auth_keys through unchanged', async () => {
		const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse(settingsFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });
		const patch = { rule_source_auth_keys: { 'feed-a': 'new-key', 'feed-b': '' } };
		await expect(patchSettings(patch, client)).resolves.toEqual(settingsFixture);
		const patchRequest = requestFrom(fetchMock, 0);
		expect(patchRequest.method).toBe('PATCH');
		expect(requestUrl(patchRequest)).toBe('/api/v1/settings');
		expect(patchRequest.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(patchRequest.clone().json()).resolves.toEqual(patch);
	});

	it('PATCH /settings surfaces 400 field errors and does not send omitted secrets', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				errorResponse(
					400,
					'invalid_argument',
					'capture.threads: must be greater than 0',
					'capture.threads'
				)
			)
			.mockResolvedValueOnce(jsonResponse(settingsFixture));
		const client = makeClient(fetchMock);

		await expect(patchSettings({ capture_threads: 0 }, client)).rejects.toMatchObject({
			status: 400,
			code: 'invalid_argument',
			field: 'capture.threads'
		});
		await expect(patchSettings({ sensor_id: 'sensor-2' }, client)).resolves.toEqual(
			settingsFixture
		);
		await expect(requestFrom(fetchMock, 1).clone().json()).resolves.toEqual({
			sensor_id: 'sensor-2'
		});
	});

	it('POST /settings/apply uses the regenerate query only when requested', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(applyFixture))
			.mockResolvedValueOnce(jsonResponse(applyFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await applySettings({}, client);
		const plain = requestFrom(fetchMock, 0);
		expect(plain.method).toBe('POST');
		expect(requestUrl(plain)).toBe('/api/v1/settings/apply');
		expect(plain.headers.get('x-csrf-token')).toBe('csrf-1');

		await applySettings({ regenerate: true }, client);
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/settings/apply?regenerate=true');
	});

	it('GET versions, GET version detail and POST rollback use the right paths/body', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(versionListFixture))
			.mockResolvedValueOnce(jsonResponse(versionListFixture))
			.mockResolvedValueOnce(jsonResponse(versionDetailFixture))
			.mockResolvedValueOnce(jsonResponse(applyFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await listSettingsVersions({}, client);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/settings/versions');
		await listSettingsVersions({ limit: 25 }, client);
		expect(requestUrl(requestFrom(fetchMock, 1))).toBe('/api/v1/settings/versions?limit=25');

		await getSettingsVersion(3, client);
		expect(requestUrl(requestFrom(fetchMock, 2))).toBe('/api/v1/settings/versions/3');

		await expect(rollbackSettings(3, client)).resolves.toEqual(applyFixture);
		const rollback = requestFrom(fetchMock, 3);
		expect(rollback.method).toBe('POST');
		expect(requestUrl(rollback)).toBe('/api/v1/settings/rollback');
		expect(rollback.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(rollback.clone().json()).resolves.toEqual({ version: 3 });
	});

	it('rollback surfaces 409/404 errors', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(errorResponse(409, 'conflict', 'configuration version 2 is rejected'))
			.mockResolvedValueOnce(errorResponse(404, 'not_found', 'configuration version 9 not found'));
		const client = makeClient(fetchMock);

		await expect(rollbackSettings(2, client)).rejects.toMatchObject({ status: 409 });
		await expect(rollbackSettings(9, client)).rejects.toMatchObject({ status: 404 });
	});

	it('exports and imports configuration, mapping import 400 fields', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(exportFixture))
			.mockResolvedValueOnce(jsonResponse(applyFixture))
			.mockResolvedValueOnce(
				errorResponse(400, 'invalid_argument', 'config_toml is not valid TOML', 'config_toml')
			);
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(exportSettings(client)).resolves.toEqual(exportFixture);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/settings/export');

		const body = {
			config_toml: '[sensor]\nid = "s1"\n',
			secrets: { 'storage.clickhouse.password': '***' }
		};
		await expect(importSettings(body, client)).resolves.toEqual(applyFixture);
		const importRequest = requestFrom(fetchMock, 1);
		expect(importRequest.method).toBe('POST');
		expect(requestUrl(importRequest)).toBe('/api/v1/settings/import');
		expect(importRequest.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(importRequest.clone().json()).resolves.toEqual(body);

		await expect(importSettings(body, client)).rejects.toMatchObject({
			status: 400,
			field: 'config_toml'
		});
	});

	it('POST /settings/syslog/test sends no body and surfaces 409/503', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(syslogFixture))
			.mockResolvedValueOnce(
				errorResponse(409, 'conflict', 'syslog.enabled is false; apply a configuration first')
			)
			.mockResolvedValueOnce(errorResponse(503, 'unavailable', 'test message failed: refused'));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(testSyslog(client)).resolves.toEqual(syslogFixture);
		const request = requestFrom(fetchMock, 0);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/settings/syslog/test');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-1');

		await expect(testSyslog(client)).rejects.toMatchObject({ status: 409 });
		await expect(testSyslog(client)).rejects.toMatchObject({ status: 503 });
	});

	it('reports 401 on settings writes through the shared epoch handler', async () => {
		const onUnauthorized = vi.fn();
		const fetchMock = vi.fn(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);
		const client = makeClient(fetchMock, { getEpoch: () => 9, onUnauthorized });

		await expect(applySettings({}, client)).rejects.toBeInstanceOf(ApiError);
		expect(onUnauthorized).toHaveBeenCalledWith(9);
	});
});

describe('audit and token endpoints', () => {
	it('GET /audit passes compact filters, limit and cursor', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(auditFixture))
			.mockResolvedValueOnce(jsonResponse(auditFixture));
		const client = makeClient(fetchMock);

		await listAudit({ limit: 50, action: 'auth.login', actor_id: 'u-1', cursor: '' }, client);
		const first = new URL(requestUrl(requestFrom(fetchMock, 0)), 'http://sentinel.test');
		expect(first.pathname).toBe('/api/v1/audit');
		expect(first.searchParams.get('limit')).toBe('50');
		expect(first.searchParams.get('action')).toBe('auth.login');
		expect(first.searchParams.get('actor_id')).toBe('u-1');
		expect(first.searchParams.has('cursor')).toBe(false);

		await listAudit({ cursor: '123:abc' }, client);
		const secondUrl = new URL(requestUrl(requestFrom(fetchMock, 1)), 'http://sentinel.test');
		expect(secondUrl.searchParams.get('cursor')).toBe('123:abc');
		expect(secondUrl.searchParams.has('limit')).toBe(false);
	});

	it('lists and creates tokens, returning the one-time plaintext', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(tokenFixture))
			.mockResolvedValueOnce(jsonResponse(tokenCreatedFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(listTokens(client)).resolves.toEqual(tokenFixture);
		expect(requestUrl(requestFrom(fetchMock, 0))).toBe('/api/v1/auth/tokens');

		const input = { name: 'ci', scope: 'write' as const, ttl_days: 30 };
		await expect(createToken(input, client)).resolves.toEqual(tokenCreatedFixture);
		const createRequest = requestFrom(fetchMock, 1);
		expect(createRequest.method).toBe('POST');
		expect(requestUrl(createRequest)).toBe('/api/v1/auth/tokens');
		expect(createRequest.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(createRequest.clone().json()).resolves.toEqual(input);
	});

	it('DELETE token treats only 204 as revoked', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(errorResponse(404, 'not_found', 'no token t-1'));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(deleteToken('t-1', client)).resolves.toBeUndefined();
		const request = requestFrom(fetchMock, 0);
		expect(request.method).toBe('DELETE');
		expect(requestUrl(request)).toBe('/api/v1/auth/tokens/t-1');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-1');

		await expect(deleteToken('t-1', client)).rejects.toMatchObject({
			status: 404,
			code: 'not_found'
		});
	});
});
