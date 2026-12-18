import { describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	createApiClient,
	getRuleEffectiveness,
	getRuleVersion,
	getRuleVersionDiff,
	listRuleVersions,
	type RuleDiff,
	type RuleEffectiveness,
	type RuleVersionDetail,
	type RuleVersionList
} from './client';

function makeClient(fetchMock: (request: Request) => Promise<Response>) {
	return createApiClient({
		baseUrl: 'http://sentinel.test',
		fetch: fetchMock,
		getOrigin: () => 'http://sentinel.test'
	});
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function requestFrom(fetchMock: ReturnType<typeof vi.fn>): Request {
	return fetchMock.mock.calls[0]?.[0] as Request;
}

describe('rule effectiveness/version/diff endpoints', () => {
	it('GET /api/v1/rules/effectiveness passes filters, pagination and boolean enabled', async () => {
		const payload = { items: [], total: 0 } as unknown as RuleEffectiveness;
		const fetchMock = vi.fn(async () => jsonResponse(payload));
		const result = await getRuleEffectiveness(
			{
				days: 30,
				q: '  trojan  ',
				source: 'et/open',
				status: 'active',
				enabled: true,
				sensor_id: 'sensor-a',
				sort: 'hits',
				order: 'desc',
				limit: 20,
				offset: 40
			},
			makeClient(fetchMock)
		);
		expect(result).toEqual(payload);
		const request = requestFrom(fetchMock);
		const url = new URL(request.url);
		expect(request.method).toBe('GET');
		expect(url.pathname).toBe('/api/v1/rules/effectiveness');
		expect(url.searchParams.get('days')).toBe('30');
		expect(url.searchParams.get('q')).toBe('trojan');
		expect(url.searchParams.get('source')).toBe('et/open');
		expect(url.searchParams.get('status')).toBe('active');
		expect(url.searchParams.get('enabled')).toBe('true');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('sort')).toBe('hits');
		expect(url.searchParams.get('order')).toBe('desc');
		expect(url.searchParams.get('limit')).toBe('20');
		expect(url.searchParams.get('offset')).toBe('40');
		expect(request.headers.get('x-csrf-token')).toBeNull();

		const secondFetch = vi.fn(
			async () => jsonResponse({ items: [] } as unknown as RuleEffectiveness)
		);
		await getRuleEffectiveness({ q: '   ', source: '' }, makeClient(secondFetch));
		expect(new URL(requestFrom(secondFetch).url).search).toBe('');
	});

	it('lists versions with limit/offset and fetches one version detail', async () => {
		const listPayload = { total: 0, offset: 0, limit: 50, items: [] } as unknown as RuleVersionList;
		const fetchMock = vi.fn(async () => jsonResponse(listPayload));
		const list = await listRuleVersions({ limit: 10, offset: 20 }, makeClient(fetchMock));
		expect(list).toEqual(listPayload);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/rules/versions');
		expect(url.searchParams.get('limit')).toBe('10');
		expect(url.searchParams.get('offset')).toBe('20');

		const detailPayload = { version: '20260102T000000Z' } as unknown as RuleVersionDetail;
		const detailFetch = vi.fn(async () => jsonResponse(detailPayload));
		const detail = await getRuleVersion('20260102T000000Z', makeClient(detailFetch));
		expect(detail).toEqual(detailPayload);
		const detailRequest = requestFrom(detailFetch);
		expect(new URL(detailRequest.url).pathname).toBe(
			'/api/v1/rules/versions/20260102T000000Z'
		);
	});

	it('GET /api/v1/rules/versions/{version}/diff omits empty change and surfaces errors', async () => {
		const payload = { items: [], counts: { added: 0, removed: 0, changed: 0, total: 0 } } as unknown as RuleDiff;
		const fetchMock = vi.fn(async () => jsonResponse(payload));
		const result = await getRuleVersionDiff(
			'20260102T000000Z',
			{ against: 'previous', change: 'removed', limit: 25, offset: 5 },
			makeClient(fetchMock)
		);
		expect(result).toEqual(payload);
		const request = requestFrom(fetchMock);
		const url = new URL(request.url);
		expect(url.pathname).toBe('/api/v1/rules/versions/20260102T000000Z/diff');
		expect(url.searchParams.get('against')).toBe('previous');
		expect(url.searchParams.get('change')).toBe('removed');
		expect(url.searchParams.get('limit')).toBe('25');
		expect(url.searchParams.get('offset')).toBe('5');

		const defaultFetch = vi.fn(async () => jsonResponse(payload));
		await getRuleVersionDiff('v1', {}, makeClient(defaultFetch));
		expect(new URL(requestFrom(defaultFetch).url).search).toBe('');

		const notFound = vi.fn(async () =>
			jsonResponse({ error: { code: 'not_found', message: 'missing' } }, 404)
		);
		await expect(
			getRuleVersionDiff('20260103T000000Z', {}, makeClient(notFound))
		).rejects.toBeInstanceOf(ApiError);
	});
});
