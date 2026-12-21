import { describe, expect, it } from 'vitest';

import type { OverviewTrendPoint } from '../api/client';
import {
	buildTimelineBuckets,
	buildTimelineTicks,
	formatTimelineBucketAria,
	formatTimelineBucketRange,
	formatTimelineSummary,
	formatTimelineTooltip,
	timelineIsEmpty,
	TIMELINE_MAX_BUCKETS,
	TIMELINE_MAX_TICKS,
	type TimelineTrafficPoint
} from './timeline';

function iso(ms: number): string {
	return new Date(ms).toISOString();
}

function gridStarts(from: string, to: string, bucketSeconds: number): number[] {
	const bucketMs = bucketSeconds * 1000;
	const fromMs = Date.parse(from);
	const toMs = Date.parse(to);
	const first = Math.floor(fromMs / bucketMs) * bucketMs;
	const starts: number[] = [];
	for (let start = first; start < toMs; start += bucketMs) starts.push(start);
	return starts;
}

function makeTrends(
	from: string,
	to: string,
	bucketSeconds: number,
	alerts: Record<number, { count: number; severity_counts?: number[] }> = {},
	traffic: Record<number, { flows: number; bytes: number }> = {}
): { alertsTrend: OverviewTrendPoint[]; trafficTrend: TimelineTrafficPoint[] } {
	const starts = gridStarts(from, to, bucketSeconds);
	const alertsTrend: OverviewTrendPoint[] = starts.map((start, index) => {
		const value = alerts[index];
		const count = value?.count ?? 0;
		return {
			bucket: index === 0 ? from : iso(start),
			count,
			high_count: value?.severity_counts?.[0] ?? 0,
			severity_counts: value?.severity_counts ?? [0, 0, 0, 0]
		};
	});
	const trafficTrend: TimelineTrafficPoint[] = starts.map((start, index) => {
		const value = traffic[index];
		return {
			bucket: index === 0 ? from : iso(start),
			flows: value?.flows ?? 0,
			bytes: value?.bytes ?? 0
		};
	});
	return { alertsTrend, trafficTrend };
}

describe('overview timeline bucket merging', () => {
	it('merges alert and traffic points on the epoch grid and clips partial edge buckets', () => {
		const from = '2026-12-20T01:23:00Z';
		const to = '2026-12-20T02:23:00Z';
		const { alertsTrend, trafficTrend } = makeTrends(
			from,
			to,
			300,
			{
				0: { count: 2, severity_counts: [1, 1, 0, 0] },
				4: { count: 5, severity_counts: [0, 2, 2, 1] },
				12: { count: 1, severity_counts: [1, 0, 0, 0] }
			},
			{
				0: { flows: 7, bytes: 1024 },
				6: { flows: 3, bytes: 2048 },
				12: { flows: 1, bytes: 512 }
			}
		);

		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 300);
		expect(buckets).toHaveLength(13);
		expect(buckets.map((bucket) => bucket.index)).toEqual([
			0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
		]);
		expect(buckets[0].gridStartMs).toBe(Date.parse('2026-12-20T01:20:00Z'));
		expect(buckets[0].startMs).toBe(Date.parse(from));
		expect(buckets[0].endMs).toBe(Date.parse('2026-12-20T01:25:00Z'));
		expect(buckets[0].leftPct).toBe(0);
		expect(buckets[0].widthPct).toBeCloseTo((2 / 60) * 100, 6);
		expect(buckets[0]).toMatchObject({ alertTotal: 2, flows: 7, bytes: 1024 });

		const last = buckets[12];
		expect(last.gridStartMs).toBe(Date.parse('2026-12-20T02:20:00Z'));
		expect(last.startMs).toBe(Date.parse('2026-12-20T02:20:00Z'));
		expect(last.endMs).toBe(Date.parse(to));
		expect(last.leftPct).toBeCloseTo(95, 6);
		expect(last.widthPct).toBeCloseTo((3 / 60) * 100, 6);
		expect(last.alertTotal).toBe(1);
		expect(last.flows).toBe(1);

		// Oldest first, full window coverage, and alert/traffic rows merge per bucket.
		expect(buckets[0].gridStartMs).toBeLessThan(buckets[12].gridStartMs);
		expect(buckets.reduce((sum, bucket) => sum + bucket.widthPct, 0)).toBeCloseTo(100, 6);
		expect(buckets[0].leftPct + buckets[0].widthPct).toBeCloseTo(buckets[1].leftPct, 6);
		expect(buckets[4]).toMatchObject({ alertTotal: 5, flows: 0, bytes: 0 });
		expect(buckets[6]).toMatchObject({ alertTotal: 0, flows: 3, bytes: 2048 });
	});

	it('builds 24h windows with 25 buckets and a real partial first bucket', () => {
		const from = '2026-12-19T08:23:00Z';
		const to = '2026-12-20T08:23:00Z';
		const { alertsTrend, trafficTrend } = makeTrends(from, to, 3600, {}, {});
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(buckets).toHaveLength(25);
		expect(buckets[0].gridStartMs).toBe(Date.parse('2026-12-19T08:00:00Z'));
		expect(buckets[0].startMs).toBe(Date.parse(from));
		expect(buckets[0].endMs).toBe(Date.parse('2026-12-19T09:00:00Z'));
		expect(buckets[0].widthPct).toBeCloseTo((37 / 1440) * 100, 6);
		expect(buckets[24].endMs).toBe(Date.parse(to));
		expect(buckets[24].widthPct).toBeCloseTo((23 / 1440) * 100, 6);
		expect(buckets.reduce((sum, bucket) => sum + bucket.widthPct, 0)).toBeCloseTo(100, 6);
	});

	it('builds 7d UTC day buckets and displays their boundaries at 08:00 Beijing time', () => {
		const from = '2026-12-13T05:30:00Z';
		const to = '2026-12-20T05:30:00Z';
		const { alertsTrend, trafficTrend } = makeTrends(from, to, 86400, {}, {});
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 86400);
		expect(buckets).toHaveLength(8);
		expect(buckets[0].gridStartMs).toBe(Date.parse('2026-12-13T00:00:00Z'));
		expect(buckets[0].startMs).toBe(Date.parse(from));
		expect(buckets[0].endMs).toBe(Date.parse('2026-12-14T00:00:00Z'));
		expect(buckets[0].widthPct).toBeCloseTo((18.5 / 168) * 100, 6);
		expect(buckets[7].gridStartMs).toBe(Date.parse('2026-12-20T00:00:00Z'));
		expect(buckets[7].startMs).toBe(Date.parse('2026-12-20T00:00:00Z'));
		expect(buckets[7].endMs).toBe(Date.parse(to));
		expect(buckets[7].widthPct).toBeCloseTo((5.5 / 168) * 100, 6);
		expect(buckets.reduce((sum, bucket) => sum + bucket.widthPct, 0)).toBeCloseTo(100, 6);

		expect(formatTimelineBucketRange(buckets[1].startMs, buckets[1].endMs)).toBe(
			'12-14 08:00 – 12-15 08:00（北京时间）'
		);
		expect(formatTimelineBucketRange(buckets[7].startMs, buckets[7].endMs)).toBe(
			'12-20 08:00 – 12-20 13:30（北京时间）'
		);
	});

	it('handles a single bucket, empty arrays, invalid times and invalid bucket widths', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T01:00:00Z';
		const single = makeTrends(
			from,
			to,
			3600,
			{ 0: { count: 3, severity_counts: [1, 1, 1, 0] } },
			{ 0: { flows: 4, bytes: 4096 } }
		);
		const buckets = buildTimelineBuckets(
			single.alertsTrend,
			single.trafficTrend,
			from,
			to,
			3600
		);
		expect(buckets).toHaveLength(1);
		expect(buckets[0]).toMatchObject({
			leftPct: 0,
			widthPct: 100,
			alertTotal: 3,
			flows: 4,
			bytes: 4096,
			alertHeight: 22,
			trafficHeight: 6
		});

		expect(buildTimelineBuckets([], [], from, to, 3600)).toEqual([]);
		expect(buildTimelineBuckets(null, null, null, null, 3600)).toEqual([]);
		expect(buildTimelineBuckets(single.alertsTrend, null, from, to, 0)).toEqual([]);
		expect(buildTimelineBuckets(single.alertsTrend, null, from, to, Number.NaN)).toEqual([]);

		// Invalid from/to falls back to the span of the returned buckets.
		const two = makeTrends(
			'2026-12-20T00:00:00Z',
			'2026-12-20T02:00:00Z',
			3600,
			{ 0: { count: 1, severity_counts: [1, 0, 0, 0] } },
			{}
		);
		const fallback = buildTimelineBuckets(two.alertsTrend, two.trafficTrend, 'bad', null, 3600);
		expect(fallback).toHaveLength(2);
		expect(fallback[0]).toMatchObject({ leftPct: 0, widthPct: 50 });
		expect(fallback[1]).toMatchObject({ leftPct: 50, widthPct: 50 });

		// Malformed bucket labels are ignored rather than poisoning the grid.
		const malformed: OverviewTrendPoint[] = [
			{ bucket: 'bad', count: 9, high_count: 0, severity_counts: [9, 0, 0, 0] },
			...single.alertsTrend
		];
		expect(buildTimelineBuckets(malformed, null, from, to, 3600)).toHaveLength(1);
	});
});

describe('overview timeline scaling', () => {
	it('scales alert stacks to 22px with a 2px floor and stacks sev1..sev4 bottom-up', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T03:00:00Z';
		const { alertsTrend, trafficTrend } = makeTrends(
			from,
			to,
			3600,
			{
				0: { count: 100, severity_counts: [10, 30, 20, 40] },
				1: { count: 1, severity_counts: [1, 0, 0, 0] },
				2: { count: 0, severity_counts: [0, 0, 0, 0] }
			},
			{}
		);
		const [peak, tiny, zero] = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(peak.alertHeight).toBe(22);
		expect(peak.alertSegments.map((segment) => segment.severity)).toEqual([1, 2, 3, 4]);
		peak.alertSegments.forEach((segment, index) => {
			expect(segment.height).toBeCloseTo([2.2, 6.6, 4.4, 8.8][index], 6);
		});
		expect(
			peak.alertSegments.reduce((sum, segment) => sum + segment.height, 0)
		).toBeCloseTo(22, 6);
		expect(peak.alertSegments[0].y + peak.alertSegments[0].height).toBeCloseTo(22, 6);
		expect(peak.alertSegments[1].y + peak.alertSegments[1].height).toBeCloseTo(
			peak.alertSegments[0].y,
			6
		);
		expect(peak.alertSegments[3].y).toBeCloseTo(0, 6);

		expect(tiny.alertHeight).toBe(2);
		expect(tiny.alertSegments).toHaveLength(1);
		expect(tiny.alertSegments[0].height).toBeCloseTo(2, 6);
		expect(zero.alertHeight).toBe(0);
		expect(zero.alertSegments).toEqual([]);
	});

	it('scales traffic by flows (6px max, 1px floor), not bytes', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T04:00:00Z';
		const { alertsTrend, trafficTrend } = makeTrends(
			from,
			to,
			3600,
			{},
			{
				0: { flows: 100, bytes: 0 },
				1: { flows: 1, bytes: 999_999_999 },
				2: { flows: 0, bytes: 999_999_999 },
				3: { flows: 0, bytes: 0 }
			}
		);
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(buckets[0].trafficHeight).toBe(6);
		expect(buckets[1].trafficHeight).toBe(1);
		expect(buckets[2].trafficHeight).toBe(0);
		expect(buckets[3].trafficHeight).toBe(0);
		expect(buckets[1].bytes).toBe(999_999_999);
		expect(buckets[1].flows).toBe(1);

		// Same flows with different bytes keep identical heights (no bytes jitter).
		const other = makeTrends(
			from,
			to,
			3600,
			{},
			{ 0: { flows: 100, bytes: 0 }, 1: { flows: 1, bytes: 1 } }
		);
		const otherBuckets = buildTimelineBuckets(
			other.alertsTrend,
			other.trafficTrend,
			from,
			to,
			3600
		);
		expect(otherBuckets[0].trafficHeight).toBe(buckets[0].trafficHeight);
		expect(otherBuckets[1].trafficHeight).toBe(buckets[1].trafficHeight);
	});

	it('keeps zero heights for all-zero buckets and marks the timeline empty', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T02:00:00Z';
		const { alertsTrend, trafficTrend } = makeTrends(from, to, 3600, {}, {});
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(buckets).toHaveLength(2);
		expect(buckets.every((bucket) => bucket.alertHeight === 0 && bucket.trafficHeight === 0))
			.toBe(true);
		expect(buckets.every((bucket) => bucket.alertSegments.length === 0)).toBe(true);
		expect(timelineIsEmpty(buckets)).toBe(true);
		expect(timelineIsEmpty([])).toBe(true);
	});
});

describe('overview timeline ticks', () => {
	it('generates epoch-aligned ticks for 1h, 24h and 7d windows including endpoints', () => {
		const hour = buildTimelineTicks(
			'2026-12-20T01:00:00Z',
			'2026-12-20T02:00:00Z',
			300
		);
		expect(hour).toHaveLength(61);
		expect(hour.filter((tick) => tick.major)).toHaveLength(13);
		expect(hour[0]).toMatchObject({ position: 0, major: true });
		expect(hour.at(-1)).toMatchObject({ position: 1000, major: true });
		expect(hour[1].major).toBe(false);
		expect(hour[1].position).toBeCloseTo(1000 / 60, 6);

		const day = buildTimelineTicks(
			'2026-12-20T00:00:00Z',
			'2026-12-21T00:00:00Z',
			3600
		);
		expect(day).toHaveLength(49);
		expect(day.filter((tick) => tick.major)).toHaveLength(25);
		expect(day[1].major).toBe(false);
		expect(day[1].position).toBeCloseTo((30 / 1440) * 1000, 6);

		const week = buildTimelineTicks(
			'2026-12-13T00:00:00Z',
			'2026-12-20T00:00:00Z',
			86400
		);
		expect(week).toHaveLength(29);
		expect(week.filter((tick) => tick.major)).toHaveLength(8);
		expect(week[1].major).toBe(false);
		expect(week[1].position).toBeCloseTo((6 / 168) * 1000, 6);
	});

	it('aligns 7d major ticks to UTC day boundaries and shows 08:00 Beijing time', () => {
		const week = buildTimelineTicks(
			'2026-12-13T00:00:00Z',
			'2026-12-20T00:00:00Z',
			86400
		);
		const dayBoundary = week.find(
			(tick) => tick.epochMs === Date.parse('2026-12-14T00:00:00Z')
		);
		expect(dayBoundary?.major).toBe(true);
		expect(dayBoundary?.position).toBeCloseTo((24 / 168) * 1000, 6);
		expect(
			dayBoundary ? formatTimelineBucketRange(dayBoundary.epochMs, dayBoundary.epochMs) : ''
		).toContain('12-14 08:00');
	});

	it('keeps unaligned window endpoints as major ticks and returns [] for invalid input', () => {
		const ticks = buildTimelineTicks(
			'2026-12-20T01:00:30Z',
			'2026-12-20T01:10:30Z',
			300
		);
		expect(ticks[0]).toMatchObject({ position: 0, major: true });
		expect(ticks.at(-1)).toMatchObject({ position: 1000, major: true });
		expect(ticks).toHaveLength(12);
		for (let index = 1; index < ticks.length; index += 1) {
			expect(ticks[index].epochMs).toBeGreaterThan(ticks[index - 1].epochMs);
		}

		expect(buildTimelineTicks(null, null, 300)).toEqual([]);
		expect(buildTimelineTicks('bad', '2026-12-20T01:00:00Z', 300)).toEqual([]);
		expect(buildTimelineTicks('2026-12-20T02:00:00Z', '2026-12-20T01:00:00Z', 300)).toEqual(
			[]
		);
		expect(
			buildTimelineTicks('2026-12-20T01:00:00Z', '2026-12-20T02:00:00Z', 123)
		).toEqual([]);
	});
});

describe('overview timeline tooltip, aria and summary', () => {
	const from = '2026-12-20T00:00:00Z';
	const to = '2026-12-20T02:00:00Z';
	const trends = makeTrends(
		from,
		to,
		3600,
		{
			0: { count: 2, severity_counts: [1, 1, 0, 0] },
			1: { count: 5, severity_counts: [0, 2, 1, 2] }
		},
		{
			0: { flows: 3, bytes: 1024 },
			1: { flows: 4, bytes: 1024 }
		}
	);
	const buckets = buildTimelineBuckets(
		trends.alertsTrend,
		trends.trafficTrend,
		from,
		to,
		3600
	);

	it('formats the bucket range in Beijing time', () => {
		expect(formatTimelineBucketRange(buckets[0].startMs, buckets[0].endMs)).toBe(
			'12-20 08:00 – 12-20 09:00（北京时间）'
		);
	});

	it('builds the tooltip payload with totals, four severities, bytes and flows', () => {
		const tooltip = formatTimelineTooltip(buckets[0]);
		expect(tooltip.range).toBe('12-20 08:00 – 12-20 09:00（北京时间）');
		expect(tooltip.alertTotal).toBe(2);
		expect(tooltip.alertTotalLabel).toBe('2');
		expect(tooltip.severities.map((row) => row.label)).toEqual(['高危', '中危', '低危', '信息']);
		expect(tooltip.severities.map((row) => row.severity)).toEqual([1, 2, 3, 4]);
		expect(tooltip.severities.map((row) => row.count)).toEqual([1, 1, 0, 0]);
		expect(tooltip.severities.map((row) => row.countLabel)).toEqual(['1', '1', '0', '0']);
		expect(tooltip.bytes).toBe(1024);
		expect(tooltip.bytesLabel).toBe('1.0 KiB');
		expect(tooltip.flows).toBe(3);
		expect(tooltip.flowsLabel).toBe('3');
		expect(tooltip.other).toBeNull();
	});

	it('writes a complete Chinese aria-label for each bucket', () => {
		expect(formatTimelineBucketAria(buckets[0])).toBe(
			'12-20 08:00 – 12-20 09:00（北京时间）：告警 2 条（高危 1，中危 1，低危 0，信息 0）；流量 1.0 KiB（3 条流记录）'
		);
	});

	it('summarizes alert/traffic totals and peaks across the window', () => {
		expect(formatTimelineSummary(buckets)).toBe(
			'时间分布（北京时间）：窗口内告警 7 条，峰值在 12-20 09:00（5 条）；流量 2.0 KiB（7 条流记录），峰值在 12-20 09:00（4 条流记录）。'
		);
	});

	it('distinguishes zero buckets, no traffic and missing timeline data', () => {
		const zero = makeTrends(from, to, 3600, {}, {});
		const zeroBuckets = buildTimelineBuckets(
			zero.alertsTrend,
			zero.trafficTrend,
			from,
			to,
			3600
		);
		expect(formatTimelineSummary(zeroBuckets)).toBe('时间分布（北京时间）：窗口内告警 0 条；无流量。');

		const alertsOnly = makeTrends(
			from,
			to,
			3600,
			{ 0: { count: 2, severity_counts: [1, 1, 0, 0] } },
			{}
		);
		const alertsOnlyBuckets = buildTimelineBuckets(
			alertsOnly.alertsTrend,
			alertsOnly.trafficTrend,
			from,
			to,
			3600
		);
		expect(formatTimelineSummary(alertsOnlyBuckets)).toBe(
			'时间分布（北京时间）：窗口内告警 2 条，峰值在 12-20 08:00（2 条）；无流量。'
		);

		expect(formatTimelineSummary([])).toBe('当前视图暂无时间分布数据');
	});
});

describe('overview timeline defensive input handling', () => {
	it('parses six-digit microsecond RFC3339 timestamps', () => {
		const from = '2026-12-20T01:23:45.123456Z';
		const to = '2026-12-20T01:25:45.654321Z';
		const alertsTrend: OverviewTrendPoint[] = [
			{
				bucket: '2026-12-20T01:20:00.999999Z',
				count: 2,
				high_count: 1,
				severity_counts: [1, 1, 0, 0]
			}
		];
		const buckets = buildTimelineBuckets(alertsTrend, [], from, to, 300);
		expect(buckets).toHaveLength(1);
		expect(buckets[0].gridStartMs).toBe(Date.parse('2026-12-20T01:20:00.000Z'));
		expect(buckets[0].startMs).toBe(Date.parse('2026-12-20T01:23:45.123Z'));
		expect(buckets[0].endMs).toBe(Date.parse('2026-12-20T01:25:00.000Z'));
		expect(buckets[0].leftPct).toBe(0);
		const windowMs =
			Date.parse('2026-12-20T01:25:45.654Z') - Date.parse('2026-12-20T01:23:45.123Z');
		const visibleMs =
			Date.parse('2026-12-20T01:25:00.000Z') - Date.parse('2026-12-20T01:23:45.123Z');
		expect(buckets[0].widthPct).toBeCloseTo((visibleMs / windowMs) * 100, 6);
		expect(formatTimelineBucketRange(buckets[0].startMs, buckets[0].endMs)).toBe(
			'12-20 09:23 – 12-20 09:25（北京时间）'
		);
	});

	it('sorts out-of-order input oldest first and keeps bucket indexes contiguous', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T03:00:00Z';
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: '2026-12-20T02:00:00Z', count: 3, high_count: 0, severity_counts: [0, 0, 3, 0] },
			{ bucket: '2026-12-20T00:00:00Z', count: 1, high_count: 1, severity_counts: [1, 0, 0, 0] },
			{ bucket: '2026-12-20T01:00:00Z', count: 2, high_count: 0, severity_counts: [0, 2, 0, 0] }
		];
		const trafficTrend: TimelineTrafficPoint[] = [
			{ bucket: '2026-12-20T02:00:00Z', flows: 6, bytes: 600 },
			{ bucket: '2026-12-20T01:00:00Z', flows: 4, bytes: 400 },
			{ bucket: '2026-12-20T00:00:00Z', flows: 2, bytes: 200 }
		];
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(buckets.map((bucket) => bucket.index)).toEqual([0, 1, 2]);
		expect(buckets.map((bucket) => bucket.gridStartMs)).toEqual([
			Date.parse('2026-12-20T00:00:00Z'),
			Date.parse('2026-12-20T01:00:00Z'),
			Date.parse('2026-12-20T02:00:00Z')
		]);
		expect(buckets.map((bucket) => bucket.alertTotal)).toEqual([1, 2, 3]);
		expect(buckets.map((bucket) => bucket.flows)).toEqual([2, 4, 6]);
		expect(buckets.map((bucket) => bucket.bytes)).toEqual([200, 400, 600]);
	});

	it('sums duplicate alert and traffic points on the same grid cell', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T01:00:00Z';
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: '2026-12-20T00:00:00Z', count: 2, high_count: 1, severity_counts: [1, 1, 0, 0] },
			{ bucket: '2026-12-20T00:30:00Z', count: 3, high_count: 1, severity_counts: [1, 0, 0, 2] }
		];
		const trafficTrend: TimelineTrafficPoint[] = [
			{ bucket: '2026-12-20T00:00:00Z', flows: 1, bytes: 100 },
			{ bucket: '2026-12-20T00:30:00Z', flows: 2, bytes: 200 }
		];
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(buckets).toHaveLength(1);
		expect(buckets[0]).toMatchObject({
			alertTotal: 5,
			severityCounts: [2, 1, 0, 2],
			unknownCount: 0,
			flows: 3,
			bytes: 300,
			leftPct: 0,
			widthPct: 100
		});
	});

	it('drops points outside the window and rejects oversized bucket grids', () => {
		const from = '2026-12-20T01:00:00Z';
		const to = '2026-12-20T02:00:00Z';
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: '2026-12-20T00:00:00Z', count: 9, high_count: 9, severity_counts: [9, 0, 0, 0] },
			{ bucket: '2026-12-20T01:30:00Z', count: 2, high_count: 1, severity_counts: [1, 1, 0, 0] },
			{ bucket: '2026-12-20T02:00:00Z', count: 7, high_count: 7, severity_counts: [7, 0, 0, 0] },
			{ bucket: '2026-12-20T03:00:00Z', count: 8, high_count: 8, severity_counts: [8, 0, 0, 0] }
		];
		const trafficTrend: TimelineTrafficPoint[] = [
			{ bucket: '2026-12-20T00:10:00Z', flows: 99, bytes: 99 },
			{ bucket: '2026-12-20T01:10:00Z', flows: 4, bytes: 400 },
			{ bucket: '2026-12-20T03:10:00Z', flows: 88, bytes: 88 }
		];
		const buckets = buildTimelineBuckets(alertsTrend, trafficTrend, from, to, 3600);
		expect(buckets).toHaveLength(1);
		expect(buckets[0]).toMatchObject({
			gridStartMs: Date.parse('2026-12-20T01:00:00Z'),
			alertTotal: 2,
			flows: 4,
			bytes: 400,
			leftPct: 0,
			widthPct: 100
		});

		expect(TIMELINE_MAX_BUCKETS).toBe(60);
		const capFrom = '2026-12-20T00:00:00Z';
		const start = Date.parse(capFrom);
		const points = (count: number): TimelineTrafficPoint[] =>
			Array.from({ length: count }, (_, index) => ({
				bucket: new Date(start + index * 60_000).toISOString(),
				flows: 1,
				bytes: 10
			}));
		const sixty = buildTimelineBuckets(
			[],
			points(60),
			capFrom,
			new Date(start + 3600_000).toISOString(),
			60
		);
		expect(sixty).toHaveLength(60);
		const sixtyOne = buildTimelineBuckets(
			[],
			points(61),
			capFrom,
			new Date(start + 3660_000).toISOString(),
			60
		);
		expect(sixtyOne).toEqual([]);
		const huge = buildTimelineBuckets(
			[],
			points(2000),
			capFrom,
			new Date(start + 2000 * 60_000).toISOString(),
			60
		);
		expect(huge).toEqual([]);
	});

	it('falls back when only from or only to is invalid', () => {
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: '2026-12-20T00:00:00Z', count: 1, high_count: 1, severity_counts: [1, 0, 0, 0] },
			{ bucket: '2026-12-20T01:00:00Z', count: 2, high_count: 0, severity_counts: [0, 2, 0, 0] }
		];
		const onlyFromBad = buildTimelineBuckets(
			alertsTrend,
			null,
			'bad',
			'2026-12-20T02:00:00Z',
			3600
		);
		expect(onlyFromBad.map((bucket) => [bucket.leftPct, bucket.widthPct])).toEqual([
			[0, 50],
			[50, 50]
		]);
		const onlyToBad = buildTimelineBuckets(
			alertsTrend,
			null,
			'2026-12-20T00:00:00Z',
			'bad',
			3600
		);
		expect(onlyToBad.map((bucket) => [bucket.leftPct, bucket.widthPct])).toEqual([
			[0, 50],
			[50, 50]
		]);
	});

	it('builds aligned 1h/12, 24h/24 and 7d/7 bucket grids', () => {
		const oneHour = makeTrends(
			'2026-12-20T04:00:00Z',
			'2026-12-20T05:00:00Z',
			300
		);
		expect(
			buildTimelineBuckets(
				oneHour.alertsTrend,
				oneHour.trafficTrend,
				'2026-12-20T04:00:00Z',
				'2026-12-20T05:00:00Z',
				300
			)
		).toHaveLength(12);
		const day = makeTrends(
			'2026-12-20T00:00:00Z',
			'2026-12-21T00:00:00Z',
			3600
		);
		expect(
			buildTimelineBuckets(
				day.alertsTrend,
				day.trafficTrend,
				'2026-12-20T00:00:00Z',
				'2026-12-21T00:00:00Z',
				3600
			)
		).toHaveLength(24);
		const week = makeTrends(
			'2026-12-14T00:00:00Z',
			'2026-12-21T00:00:00Z',
			86400
		);
		expect(
			buildTimelineBuckets(
				week.alertsTrend,
				week.trafficTrend,
				'2026-12-14T00:00:00Z',
				'2026-12-21T00:00:00Z',
				86400
			)
		).toHaveLength(7);
	});
});

describe('overview timeline unknown severities', () => {
	const from = '2026-12-20T00:00:00Z';
	const to = '2026-12-20T01:00:00Z';

	it('stacks partial unknown counts as a top neutral other segment', () => {
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: from, count: 5, high_count: 1, severity_counts: [1, 1, 0, 0] }
		];
		const [bucket] = buildTimelineBuckets(alertsTrend, null, from, to, 3600);
		expect(bucket.alertTotal).toBe(5);
		expect(bucket.unknownCount).toBe(3);
		expect(bucket.alertHeight).toBe(22);
		expect(bucket.alertSegments.map((segment) => segment.severity)).toEqual([1, 2, 'other']);
		expect(bucket.alertSegments.map((segment) => segment.count)).toEqual([1, 1, 3]);
		const heights = bucket.alertSegments.map((segment) => segment.height);
		heights.forEach((height, index) => {
			expect(height).toBeCloseTo([4.4, 4.4, 13.2][index], 6);
		});
		expect(heights.reduce((sum, height) => sum + height, 0)).toBeCloseTo(bucket.alertHeight, 9);
		expect(bucket.alertSegments[0].y + bucket.alertSegments[0].height).toBeCloseTo(22, 9);
		expect(bucket.alertSegments[2].y).toBeCloseTo(0, 9);

		const tooltip = formatTimelineTooltip(bucket);
		expect(tooltip.alertTotal).toBe(5);
		expect(tooltip.other).toEqual({
			severity: 'other',
			label: '其他级别',
			count: 3,
			countLabel: '3'
		});
		expect(formatTimelineBucketAria(bucket)).toBe(
			'12-20 08:00 – 12-20 09:00（北京时间）：告警 5 条（高危 1，中危 1，低危 0，信息 0，其他级别 3）；流量 0 B（0 条流记录）'
		);
		expect(formatTimelineSummary([bucket])).toContain('窗口内告警 5 条，峰值在 12-20 08:00（5 条）');
	});

	it('keeps an all-unknown bucket visible and scales known buckets by alertTotal', () => {
		const threeHours = '2026-12-20T03:00:00Z';
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: from, count: 100, high_count: 0, severity_counts: [0, 0, 0, 0] },
			{ bucket: '2026-12-20T01:00:00Z', count: 50, high_count: 50, severity_counts: [50, 0, 0, 0] },
			{ bucket: '2026-12-20T02:00:00Z', count: 0, high_count: 0, severity_counts: [0, 0, 0, 0] }
		];
		const buckets = buildTimelineBuckets(alertsTrend, null, from, threeHours, 3600);
		expect(buckets).toHaveLength(3);
		expect(buckets[0]).toMatchObject({
			alertTotal: 100,
			unknownCount: 100,
			alertHeight: 22
		});
		expect(buckets[0].alertSegments).toHaveLength(1);
		expect(buckets[0].alertSegments[0]).toMatchObject({
			severity: 'other',
			count: 100
		});
		expect(buckets[0].alertSegments[0].height).toBeCloseTo(22, 9);
		expect(buckets[0].alertSegments[0].y).toBeCloseTo(0, 9);

		expect(buckets[1]).toMatchObject({
			alertTotal: 50,
			unknownCount: 0,
			alertHeight: 11
		});
		expect(buckets[1].alertSegments).toHaveLength(1);
		expect(buckets[1].alertSegments[0].severity).toBe(1);
		expect(buckets[1].alertSegments[0].height).toBeCloseTo(11, 6);
		expect(buckets[1].alertSegments[0].y).toBeCloseTo(11, 6);
		for (const bucket of buckets) {
			const sum = bucket.alertSegments.reduce((total, segment) => total + segment.height, 0);
			expect(sum).toBeCloseTo(bucket.alertHeight, 9);
		}
		expect(buckets[2].alertHeight).toBe(0);
		expect(buckets[2].alertSegments).toEqual([]);
	});

	it('uses stackedTotal when count is smaller than the severity sum', () => {
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: from, count: 2, high_count: 5, severity_counts: [5, 2, 0, 0] }
		];
		const [bucket] = buildTimelineBuckets(alertsTrend, null, from, to, 3600);
		expect(bucket.alertTotal).toBe(7);
		expect(bucket.unknownCount).toBe(0);
		expect(bucket.alertHeight).toBe(22);
		expect(bucket.alertSegments.map((segment) => segment.severity)).toEqual([1, 2]);
		expect(bucket.alertSegments.map((segment) => segment.count)).toEqual([5, 2]);
		const heights = bucket.alertSegments.map((segment) => segment.height);
		heights.forEach((height, index) => {
			expect(height).toBeCloseTo((22 * [5, 2][index]) / 7, 6);
		});
		expect(heights.reduce((sum, height) => sum + height, 0)).toBeCloseTo(22, 9);
		const tooltip = formatTimelineTooltip(bucket);
		expect(tooltip.other).toBeNull();
		expect(formatTimelineBucketAria(bucket)).not.toContain('其他级别');
	});

	it('merges duplicate same-grid points with mixed unknown and count<sum totals', () => {
		const alertsTrend: OverviewTrendPoint[] = [
			{ bucket: from, count: 9, high_count: 1, severity_counts: [1, 1, 0, 0] },
			{
				bucket: '2026-12-20T00:30:00Z',
				count: 2,
				high_count: 3,
				severity_counts: [3, 1, 2, 0]
			}
		];
		const [bucket] = buildTimelineBuckets(alertsTrend, null, from, to, 3600);
		// Point one: 9 vs stacked 2 => total 9, unknown 7.
		// Point two: 2 vs stacked 6 => total 6, unknown 0 (defensive max).
		expect(bucket.alertTotal).toBe(15);
		expect(bucket.severityCounts).toEqual([4, 2, 2, 0]);
		expect(bucket.unknownCount).toBe(7);
		expect(bucket.alertHeight).toBe(22);

		expect(bucket.alertSegments.map((segment) => segment.severity)).toEqual([
			1,
			2,
			3,
			'other'
		]);
		expect(bucket.alertSegments.map((segment) => segment.count)).toEqual([4, 2, 2, 7]);
		const heights = bucket.alertSegments.map((segment) => segment.height);
		heights.forEach((height, index) => {
			expect(height).toBeCloseTo((22 * [4, 2, 2, 7][index]) / 15, 6);
		});
		expect(heights.reduce((sum, height) => sum + height, 0)).toBeCloseTo(22, 9);
		const last = bucket.alertSegments[bucket.alertSegments.length - 1];
		expect(last.severity).toBe('other');
		expect(last.height).toBeCloseTo((22 * 7) / 15, 9);
		expect(last.y).toBeCloseTo(0, 9);
		expect(bucket.alertSegments[0].y + bucket.alertSegments[0].height).toBeCloseTo(22, 9);
		for (let index = 1; index < bucket.alertSegments.length; index += 1) {
			expect(
				bucket.alertSegments[index].y + bucket.alertSegments[index].height
			).toBeCloseTo(bucket.alertSegments[index - 1].y, 9);
		}

		const tooltip = formatTimelineTooltip(bucket);
		expect(tooltip.alertTotal).toBe(15);
		expect(tooltip.alertTotalLabel).toBe('15');
		expect(tooltip.severities.map((row) => row.count)).toEqual([4, 2, 2, 0]);
		expect(tooltip.other).toEqual({
			severity: 'other',
			label: '其他级别',
			count: 7,
			countLabel: '7'
		});
		expect(formatTimelineBucketAria(bucket)).toBe(
			'12-20 08:00 – 12-20 09:00（北京时间）：告警 15 条（高危 4，中危 2，低危 2，信息 0，其他级别 7）；流量 0 B（0 条流记录）'
		);
	});
});

describe('overview timeline additional ticks and summaries', () => {
	it('generates non-aligned 24h and 7d ticks with aligned grid ticks and endpoints', () => {
		const day = buildTimelineTicks(
			'2026-12-20T00:15:00Z',
			'2026-12-21T00:15:00Z',
			3600
		);
		expect(day).toHaveLength(50);
		expect(day.filter((tick) => tick.major)).toHaveLength(26);
		expect(day[0]).toMatchObject({ position: 0, major: true });
		expect(day.at(-1)).toMatchObject({ position: 1000, major: true });
		expect(day[1].epochMs).toBe(Date.parse('2026-12-20T00:30:00Z'));
		expect(day[1].major).toBe(false);
		expect(day[1].position).toBeCloseTo((15 / (24 * 60)) * 1000, 6);

		const week = buildTimelineTicks(
			'2026-12-14T06:00:00Z',
			'2026-12-21T06:00:00Z',
			86400
		);
		expect(week).toHaveLength(29);
		expect(week.filter((tick) => tick.major)).toHaveLength(9);
		expect(week[0]).toMatchObject({ position: 0, major: true });
		expect(week.at(-1)).toMatchObject({ position: 1000, major: true });
		expect(week[1].epochMs).toBe(Date.parse('2026-12-14T12:00:00Z'));
		expect(week[1].major).toBe(false);
		const dayBoundary = week.find(
			(tick) => tick.epochMs === Date.parse('2026-12-15T00:00:00Z')
		);
		expect(dayBoundary?.major).toBe(true);
		expect(dayBoundary?.position).toBeCloseTo((18 / 168) * 1000, 6);
		expect(
			dayBoundary
				? formatTimelineBucketRange(dayBoundary.epochMs, dayBoundary.epochMs)
				: ''
		).toContain('12-15 08:00');
	});

	it('caps the tick count for abnormal windows', () => {
		expect(TIMELINE_MAX_TICKS).toBe(400);
		expect(
			buildTimelineTicks('2026-12-20T00:00:00Z', '2026-12-22T00:00:00Z', 300)
		).toEqual([]);
		expect(
			buildTimelineTicks('2000-01-01T00:00:00Z', '2100-01-01T00:00:00Z', 300)
		).toEqual([]);
	});

	it('summarizes traffic-only windows and flows=0 with positive bytes', () => {
		const from = '2026-12-20T00:00:00Z';
		const to = '2026-12-20T02:00:00Z';
		const trafficOnly = makeTrends(
			from,
			to,
			3600,
			{},
			{
				0: { flows: 3, bytes: 1024 },
				1: { flows: 5, bytes: 1024 }
			}
		);
		const trafficOnlyBuckets = buildTimelineBuckets(
			[],
			trafficOnly.trafficTrend,
			from,
			to,
			3600
		);
		expect(formatTimelineSummary(trafficOnlyBuckets)).toBe(
			'时间分布（北京时间）：窗口内告警 0 条；流量 2.0 KiB（8 条流记录），峰值在 12-20 09:00（5 条流记录）。'
		);

		const zeroFlows = makeTrends(
			from,
			to,
			3600,
			{},
			{
				0: { flows: 0, bytes: 2048 },
				1: { flows: 0, bytes: 1024 }
			}
		);
		const zeroFlowBuckets = buildTimelineBuckets(
			[],
			zeroFlows.trafficTrend,
			from,
			to,
			3600
		);
		expect(zeroFlowBuckets.every((bucket) => bucket.trafficHeight === 0)).toBe(true);
		expect(timelineIsEmpty(zeroFlowBuckets)).toBe(false);
		expect(formatTimelineSummary(zeroFlowBuckets)).toBe(
			'时间分布（北京时间）：窗口内告警 0 条；流量 3.0 KiB（0 条流记录），峰值在 12-20 08:00（0 条流记录）。'
		);
	});
});
