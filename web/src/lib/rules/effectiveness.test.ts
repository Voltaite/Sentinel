import { describe, expect, it } from 'vitest';

import {
	EFFECTIVENESS_PAGE_SIZE,
	buildEffectivenessQuery,
	dailyBarHeights,
	dailyTrendTitle,
	defaultEffectivenessFilters,
	effectivenessWindowLabel,
	maxDailyCount,
	verdictMeta
} from './effectiveness';

describe('rule effectiveness helpers', () => {
	it('defaults to 7 days, SID ascending and page 50; trims text filters', () => {
		const defaults = defaultEffectivenessFilters();
		expect(defaults.days).toBe(7);
		const query = buildEffectivenessQuery(defaults);
		expect(query).toEqual({
			days: 7,
			sort: 'signature_id',
			order: 'asc',
			limit: EFFECTIVENESS_PAGE_SIZE,
			offset: 0
		});
		expect('q' in query).toBe(false);
		expect('source' in query).toBe(false);
		expect('status' in query).toBe(false);
		expect('enabled' in query).toBe(false);

		const filtered = buildEffectivenessQuery(
			{
				...defaults,
				days: 30,
				q: '  trojan  ',
				source: ' et/open ',
				status: 'stale',
				enabled: 'false',
				sort: 'hits',
				order: 'desc'
			},
			100
		);
		expect(filtered).toEqual({
			days: 30,
			q: 'trojan',
			source: 'et/open',
			status: 'stale',
			enabled: false,
			sort: 'hits',
			order: 'desc',
			limit: 50,
			offset: 100
		});
		expect(
			buildEffectivenessQuery({ ...defaults, enabled: 'true' }, 0, 20).enabled
		).toBe(true);
	});

	it('maps verdicts to Chinese badges', () => {
		expect(verdictMeta('active').label).toBe('有效');
		expect(verdictMeta('stale').label).toBe('低频');
		expect(verdictMeta('no_hits').label).toBe('零检出');
		expect(verdictMeta('custom').label).toBe('custom');
		expect(verdictMeta('active').className).toContain('bg-ok-bg');
		expect(verdictMeta('active').className).toContain('text-ok');
		expect(verdictMeta('stale').className).toContain('bg-warn-bg');
		expect(verdictMeta('stale').className).toContain('text-warn');
		expect(verdictMeta('no_hits').className).toContain('bg-sunken');
		expect(verdictMeta('no_hits').className).toContain('text-ink');
		expect(verdictMeta('custom').className).toContain('text-ink');
	});

	it('scales inline daily bars and renders hover text', () => {
		const daily = [
			{ date: '2026-12-17', count: 0 },
			{ date: '2026-12-18', count: 5 },
			{ date: '2026-12-19', count: 10 }
		];
		expect(maxDailyCount(daily)).toBe(10);
		expect(dailyBarHeights(daily)).toEqual([4, 50, 100]);
		expect(dailyBarHeights([{ date: '2026-12-18', count: 0 }])).toEqual([0]);
		expect(dailyTrendTitle(daily)).toContain('2026-12-18: 5 次');
		expect(effectivenessWindowLabel({
			days: 7,
			from: '2026-12-12T00:00:00Z',
			to: '2026-12-18T09:00:00Z',
			timezone: 'UTC',
			active_min_hits: 10
		})).toContain('≥ 10 次');
	});
});
