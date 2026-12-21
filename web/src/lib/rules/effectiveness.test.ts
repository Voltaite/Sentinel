import { describe, expect, it } from 'vitest';

import {
	EFFECTIVENESS_PAGE_SIZE,
	buildEffectivenessQuery,
	dailyBarHeights,
	dailyTrendTitle,
	defaultEffectivenessFilters,
	effectivenessOrderLabel,
	effectivenessSortLabel,
	effectivenessWindowLabel,
	maxDailyCount,
	resolveEffectivenessSourceInput,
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

	it('resolves source display names and raw keys for the exact source filter', () => {
		expect(resolveEffectivenessSourceInput('通用威胁检测规则')).toBe('et/open');
		expect(resolveEffectivenessSourceInput(' 本地自定义规则 ')).toBe('local');
		expect(resolveEffectivenessSourceInput('et/open')).toBe('et/open');
		expect(resolveEffectivenessSourceInput('  custom-source  ')).toBe('custom-source');
		expect(resolveEffectivenessSourceInput('未知来源')).toBe('未知来源');
		expect(resolveEffectivenessSourceInput('   ')).toBe('');

		const defaults = defaultEffectivenessFilters();
		expect(buildEffectivenessQuery({ ...defaults, q: '通用威胁检测规则' }).q).toBe('et/open');
		expect(buildEffectivenessQuery({ ...defaults, q: ' 恶意 URL 拦截规则 ' }).q).toBe(
			'abuse.ch/urlhaus'
		);
		expect(buildEffectivenessQuery({ ...defaults, q: '恶意 URL' }).q).toBe('恶意 URL');
		expect(buildEffectivenessQuery({ ...defaults, q: 'trojan' }).q).toBe('trojan');
		expect(
			buildEffectivenessQuery({ ...defaults, source: '恶意软件情报规则' }).source
		).toBe('abuse.ch/threatfox');
		expect(buildEffectivenessQuery({ ...defaults, source: 'abuse.ch/urlhaus' }).source).toBe(
			'abuse.ch/urlhaus'
		);
		expect(buildEffectivenessQuery({ ...defaults, source: 'unknown-source' }).source).toBe(
			'unknown-source'
		);
		expect('source' in buildEffectivenessQuery({ ...defaults, source: '   ' })).toBe(false);
	});

	it('maps verdicts to Chinese badges', () => {
		expect(verdictMeta('active').label).toBe('有效');
		expect(verdictMeta('stale').label).toBe('低频');
		expect(verdictMeta('no_hits').label).toBe('零检出');
		expect(verdictMeta('custom').label).toBe('未知');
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
		const windowLabel = effectivenessWindowLabel({
			days: 7,
			from: '2026-12-12T00:00:00Z',
			to: '2026-12-18T09:00:00Z',
			timezone: 'UTC',
			active_min_hits: 10
		});
		expect(windowLabel).toContain('≥ 10 次');
		expect(windowLabel).not.toContain('UTC');
		expect(windowLabel).not.toContain('timezone');
		expect(effectivenessSortLabel('signature_id')).toBe('按规则编号');
		expect(effectivenessSortLabel('hits')).toBe('按窗口命中数');
		expect(effectivenessOrderLabel('asc')).toBe('升序');
		expect(effectivenessOrderLabel('desc')).toBe('降序');
	});
});
