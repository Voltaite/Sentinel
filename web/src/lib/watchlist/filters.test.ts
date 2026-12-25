import { describe, expect, it } from 'vitest';

import {
	activeWatchlistFilterCount,
	defaultWatchlistQuery,
	hasActiveWatchlistFilters,
	normalizeWatchlistQuery,
	parseWatchlistSearch,
	serializeWatchlistQuery,
	toApiParams,
	toExportFilters,
	validateWatchlistQuery,
	watchlistFiltersEqual,
	watchlistQueryEqual,
	withWatchlistTarget,
	type WatchlistQuery
} from './filters';

const GROUP_ID = '11111111-2222-3333-4444-555555555555';
const TARGET_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

function fullQuery(overrides: Partial<WatchlistQuery> = {}): WatchlistQuery {
	return {
		...defaultWatchlistQuery(),
		q: '  gateway  ',
		type: 'ip',
		group: GROUP_ID,
		priority: 'high',
		enabled: 'true',
		match: 'hit',
		days: 14,
		target: TARGET_ID,
		...overrides
	};
}

describe('watchlist URL filters', () => {
	it('parses empty and full query strings into normalized state', () => {
		expect(parseWatchlistSearch('')).toEqual({
			query: defaultWatchlistQuery(),
			error: null
		});
		const parsed = parseWatchlistSearch(
			`?q=%20gateway%20&type=cidr&group=${GROUP_ID}&priority=critical&enabled=false` +
				`&match=no_traffic&days=30&target=${TARGET_ID}`
		);
		expect(parsed.error).toBeNull();
		expect(parsed.query).toEqual({
			q: 'gateway',
			type: 'cidr',
			group: GROUP_ID,
			priority: 'critical',
			enabled: 'false',
			match: 'no_traffic',
			days: 30,
			target: TARGET_ID
		});
		expect(parseWatchlistSearch('group=ungrouped&match=any&days=7').query.group).toBe(
			'ungrouped'
		);
		// match=any is accepted even though serialization omits the default.
		expect(parseWatchlistSearch('match=any').query.match).toBe('any');
	});

	it('rejects invalid values with Chinese errors instead of requesting', () => {
		expect(parseWatchlistSearch(`q=${'a'.repeat(129)}`).error).toContain('128');
		expect(parseWatchlistSearch('type=url').error).toContain('目标类型');
		expect(parseWatchlistSearch('type=').error).toContain('目标类型');
		for (const bad of ['urgent', 'p1', '']) {
			expect(parseWatchlistSearch(`priority=${bad}`).error, bad).toContain('关注级别');
		}
		for (const bad of ['yes', '1', '']) {
			expect(parseWatchlistSearch(`enabled=${bad}`).error, bad).toContain('启用状态');
		}
		for (const bad of ['bogus', '']) {
			expect(parseWatchlistSearch(`match=${bad}`).error, bad).toContain('命中筛选');
		}
		for (const bad of ['0', '1', '7d', '31', '']) {
			expect(parseWatchlistSearch(`days=${bad}`).error, bad).toContain('统计窗口');
		}
		expect(parseWatchlistSearch('group=core').error).toContain('分组筛选');
		expect(parseWatchlistSearch('group=').error).toContain('分组筛选');
		expect(parseWatchlistSearch('target=not-a-uuid').error).toContain('目标 ID');
		expect(parseWatchlistSearch('target=').error).toContain('目标 ID');
	});

	it('serializes only non-default values and can omit the drawer target', () => {
		expect(serializeWatchlistQuery(defaultWatchlistQuery()).toString()).toBe('');
		const query = fullQuery();
		const params = serializeWatchlistQuery(query);
		expect(params.toString()).toBe(
			`q=gateway&type=ip&group=${GROUP_ID}&priority=high&enabled=true` +
				`&match=hit&days=14&target=${TARGET_ID}`
		);
		const withoutTarget = serializeWatchlistQuery(query, { includeTarget: false });
		expect(withoutTarget.has('target')).toBe(false);
		expect(withoutTarget.toString()).toContain('days=14');
		const roundTrip = serializeWatchlistQuery(query).toString();
		expect(parseWatchlistSearch(roundTrip)).toEqual({
			query: normalizeWatchlistQuery(query),
			error: null
		});
	});

	it('maps state to API params and export filters', () => {
		expect(toApiParams(defaultWatchlistQuery())).toEqual({ days: 7 });
		expect(
			toApiParams(
				fullQuery({
					q: ' gateway ',
					group: 'ungrouped',
					enabled: 'false',
					match: 'alerts'
				})
			)
		).toEqual({
			q: 'gateway',
			target_type: 'ip',
			group_id: 'ungrouped',
			priority: 'high',
			enabled: false,
			match: 'alerts',
			days: 14
		});
		expect(toApiParams(fullQuery({ match: 'any', enabled: 'true' }))).toMatchObject({
			enabled: true,
			days: 14
		});
		expect(toApiParams(fullQuery({ match: 'any' }))).not.toHaveProperty('match');
		expect(toExportFilters(fullQuery({ match: 'hit' }))).toEqual({
			q: 'gateway',
			target_type: 'ip',
			group_id: GROUP_ID,
			priority: 'high',
			enabled: true
		});
		expect(toExportFilters(defaultWatchlistQuery())).toEqual({});
	});

	it('counts active filters without the drawer target', () => {
		const defaults = defaultWatchlistQuery();
		expect(hasActiveWatchlistFilters(defaults)).toBe(false);
		expect(activeWatchlistFilterCount(defaults)).toBe(0);
		const targetOnly = withWatchlistTarget(defaults, TARGET_ID);
		expect(hasActiveWatchlistFilters(targetOnly)).toBe(false);
		expect(activeWatchlistFilterCount(targetOnly)).toBe(0);
		expect(watchlistQueryEqual(targetOnly, defaults)).toBe(false);
		expect(watchlistFiltersEqual(targetOnly, defaults)).toBe(true);

		const active = fullQuery();
		expect(hasActiveWatchlistFilters(active)).toBe(true);
		expect(activeWatchlistFilterCount(active)).toBe(7);
		expect(validateWatchlistQuery(normalizeWatchlistQuery(active))).toBeNull();
		expect(validateWatchlistQuery({ ...active, days: 9 as never })).toContain('统计窗口');
		expect(withWatchlistTarget(active, '')).toMatchObject({ target: '' });
	});
});
