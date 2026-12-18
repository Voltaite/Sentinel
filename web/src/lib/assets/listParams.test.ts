import { describe, expect, it } from 'vitest';

import {
	ASSET_LIMIT_OPTIONS,
	DEFAULT_ASSET_LIMIT,
	MAX_ASSET_CURSOR_BYTES,
	MAX_ASSET_QUERY_BYTES,
	assetListQueryEqual,
	defaultAssetListQuery,
	isValidAssetCursor,
	parseAssetListSearch,
	serializeAssetListQuery,
	validateAssetListQuery
} from './listParams';

const VALID_CURSOR = '6162:31';

describe('asset list URL parameters', () => {
	it('parses defaults, trims q and treats empty q as no search', () => {
		expect(parseAssetListSearch('')).toEqual({
			query: { q: '', limit: DEFAULT_ASSET_LIMIT, cursor: '' },
			error: null
		});
		expect(parseAssetListSearch(`?q=%20db-1%20&limit=20&cursor=${VALID_CURSOR}`)).toEqual({
			query: { q: 'db-1', limit: 20, cursor: VALID_CURSOR },
			error: null
		});
		expect(parseAssetListSearch('q=%20%20')).toEqual({
			query: { q: '', limit: DEFAULT_ASSET_LIMIT, cursor: '' },
			error: null
		});
		expect(parseAssetListSearch(new URLSearchParams('limit=75')).query.limit).toBe(75);
	});

	it('rejects bad limit and malformed/empty cursor values with Chinese messages', () => {
		for (const raw of ['limit=0', 'limit=501', 'limit=abc', 'limit=', 'limit=%20']) {
			const parsed = parseAssetListSearch(raw);
			expect(parsed.error, raw).toContain('每页数量');
			expect(parsed.query).toEqual({ q: '', limit: DEFAULT_ASSET_LIMIT, cursor: '' });
		}
		for (const raw of ['cursor=', 'cursor=%20%20']) {
			const parsed = parseAssetListSearch(raw);
			expect(parsed.error, raw).toContain('分页游标');
		}
		for (const bad of [
			'bad',
			'6162',
			':31',
			'6162:',
			'zz:31',
			'6162:z1',
			'616:31',
			'6162:31:extra'
		]) {
			const parsed = parseAssetListSearch(`cursor=${encodeURIComponent(bad)}`);
			expect(parsed.error, bad).toContain('分页游标');
		}
	});

	it('enforces backend q and cursor byte/format limits before sending', () => {
		expect(isValidAssetCursor(VALID_CURSOR)).toBe(true);
		expect(isValidAssetCursor('bad')).toBe(false);
		expect(isValidAssetCursor(`${'61'.repeat(MAX_ASSET_CURSOR_BYTES)}:31`)).toBe(false);

		const longQ = 'a'.repeat(MAX_ASSET_QUERY_BYTES + 1);
		expect(parseAssetListSearch(`q=${longQ}`).error).toContain('256');
		expect(validateAssetListQuery({ q: longQ, limit: 50, cursor: '' })).toContain('256');
		expect(validateAssetListQuery({ q: 'x', limit: 50, cursor: '' })).toBeNull();
		expect(validateAssetListQuery({ q: 'x', limit: 50, cursor: 'bad' })).toContain('分页游标');
		const longCursor = `${'61'.repeat(MAX_ASSET_CURSOR_BYTES / 2 + 1)}:31`;
		expect(parseAssetListSearch(`cursor=${longCursor}`).error).toContain('2048');
	});

	it('serializes defaults away and round-trips q/limit/cursor', () => {
		expect(serializeAssetListQuery(defaultAssetListQuery()).toString()).toBe('');
		const query = { q: ' 核心 ', limit: 20, cursor: VALID_CURSOR };
		const params = serializeAssetListQuery(query);
		expect(params.get('q')).toBe('核心');
		expect(params.get('limit')).toBe('20');
		expect(params.get('cursor')).toBe(VALID_CURSOR);
		expect(parseAssetListSearch(params.toString()).query).toEqual({
			q: '核心',
			limit: 20,
			cursor: VALID_CURSOR
		});
		const custom = serializeAssetListQuery({ q: '', limit: 75, cursor: '' });
		expect(custom.get('limit')).toBe('75');
		expect(custom.has('q')).toBe(false);
		expect(custom.has('cursor')).toBe(false);
	});

	it('compares normalized query state and exposes limit options', () => {
		expect(assetListQueryEqual(defaultAssetListQuery(), { q: ' ', limit: 50, cursor: '' })).toBe(
			true
		);
		expect(
			assetListQueryEqual(defaultAssetListQuery(), { q: '', limit: 50, cursor: VALID_CURSOR })
		).toBe(false);
		expect(
			assetListQueryEqual(defaultAssetListQuery(), { q: '', limit: 20, cursor: '' })
		).toBe(false);
		expect(ASSET_LIMIT_OPTIONS).toContain(DEFAULT_ASSET_LIMIT);
	});
});
