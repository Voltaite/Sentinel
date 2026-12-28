import { afterEach, describe, expect, it } from 'vitest';

import type { DashboardWorkbench } from '../api/client';
import {
	bucketLabel,
	changeRateClass,
	changeRateTone,
	formatAssetGroup,
	formatBucketAxis,
	formatChangeRate,
	formatDashboardTime,
	formatHostPort,
	formatPercent,
	sankeyNodeDisplayLabel,
	workbenchSummary
} from './format';

function makeWorkbench(overrides: Partial<DashboardWorkbench> = {}): DashboardWorkbench {
	return {
		total_alerts: 10,
		high_alerts: 3,
		compromised_hosts: 1,
		pending_alerts: 6,
		triage_truncated: false,
		status_counts: [
			{ status: 'open', count: 6 },
			{ status: 'acknowledged', count: 2 },
			{ status: 'closed', count: 1 },
			{ status: 'false_positive', count: 1 }
		],
		...overrides
	};
}

describe('workbenchSummary', () => {
	it('orders statuses and computes handled count/rate', () => {
		const summary = workbenchSummary(makeWorkbench());
		expect(summary.handled).toBe(4);
		expect(summary.handledRate).toBeCloseTo(0.4);
		expect(summary.segments.map((segment) => segment.status)).toEqual([
			'open',
			'acknowledged',
			'closed',
			'false_positive'
		]);
		expect(summary.segments.map((segment) => segment.label)).toEqual([
			'待处理',
			'已确认',
			'已关闭',
			'误报'
		]);
		expect(summary.segments[0].count).toBe(6);
		expect(summary.segments[0].ratio).toBeCloseTo(0.6);
		expect(summary.segments.map((segment) => segment.color)).toEqual([
			'var(--color-st-open)',
			'var(--color-st-ack)',
			'var(--color-st-closed)',
			'var(--color-st-fp)'
		]);
	});

	it('treats a legal zero window as 0% without NaN and fills missing statuses', () => {
		const summary = workbenchSummary(
			makeWorkbench({
				total_alerts: 0,
				high_alerts: 0,
				pending_alerts: 0,
				status_counts: [{ status: 'open', count: 0 }]
			})
		);
		expect(summary.handled).toBe(0);
		expect(summary.handledRate).toBe(0);
		expect(summary.segments).toHaveLength(4);
		expect(summary.segments.map((segment) => segment.count)).toEqual([0, 0, 0, 0]);
		expect(summary.segments.every((segment) => segment.ratio === 0)).toBe(true);
	});
});

describe('dashboard value formatting', () => {
	it('formats change_rate and renders null as an em dash', () => {
		expect(formatChangeRate(null)).toBe('—');
		expect(formatChangeRate(undefined)).toBe('—');
		expect(formatChangeRate(Number.NaN)).toBe('—');
		expect(formatChangeRate(Number.POSITIVE_INFINITY)).toBe('—');
		expect(formatChangeRate(0.125)).toBe('+12.5%');
		expect(formatChangeRate(-0.05)).toBe('-5.0%');
		expect(formatChangeRate(0)).toBe('0.0%');
		expect(formatChangeRate(-0.0001)).toBe('0.0%');
	});

	it('maps change_rate tone and text class', () => {
		expect(changeRateTone(0.2)).toBe('up');
		expect(changeRateTone(-0.2)).toBe('down');
		expect(changeRateTone(0)).toBe('flat');
		expect(changeRateTone(null)).toBe('unknown');
		expect(changeRateClass(0.2)).toContain('danger');
		expect(changeRateClass(-0.2)).toContain('ok');
		expect(changeRateClass(0)).toContain('ink-3');
		expect(changeRateClass(null)).toContain('ink-4');
	});

	it('formats shares/rates and guards null/non-finite values', () => {
		expect(formatPercent(0.5)).toBe('50.0%');
		expect(formatPercent(0.1234, 0)).toBe('12%');
		expect(formatPercent(0)).toBe('0.0%');
		expect(formatPercent(null)).toBe('—');
		expect(formatPercent(undefined)).toBe('—');
		expect(formatPercent(Number.NaN)).toBe('—');
	});

	it('normalizes empty asset groups and formats host:port including IPv6', () => {
		expect(formatAssetGroup('')).toBe('未分组');
		expect(formatAssetGroup(null)).toBe('未分组');
		expect(formatAssetGroup('   ')).toBe('未分组');
		expect(formatAssetGroup(' core ')).toBe('core');
		expect(formatHostPort('10.0.0.5', 443)).toBe('10.0.0.5:443');
		expect(formatHostPort('2001:db8::1', 443)).toBe('[2001:db8::1]:443');
		expect(formatHostPort('[2001:db8::1]', 80)).toBe('[2001:db8::1]:80');
	});

	it('labels Sankey nodes and falls back to 未分组 for empty asset groups', () => {
		expect(sankeyNodeDisplayLabel({ id: 'group:x', kind: 'asset_group', label: '' })).toBe(
			'未分组'
		);
		expect(
			sankeyNodeDisplayLabel({ id: 'group:x', kind: 'asset_group', label: '__ungrouped__' })
		).toBe('未分组');
		expect(sankeyNodeDisplayLabel({ id: 'group:x', kind: 'asset_group', label: '核心区' })).toBe(
			'核心区'
		);
		expect(sankeyNodeDisplayLabel({ id: 'src:1.2.3.4', kind: 'source', label: '' })).toBe(
			'src:1.2.3.4'
		);
	});

	it('uses Chinese event type labels for Sankey nodes with raw fallback', () => {
		expect(
			sankeyNodeDisplayLabel({ id: 'type:scan_probe', kind: 'event_type', label: 'scan_probe' })
		).toBe('扫描探测');
		expect(
			sankeyNodeDisplayLabel({ id: 'type:custom_type', kind: 'event_type', label: 'custom_type' })
		).toBe('custom_type');
		expect(sankeyNodeDisplayLabel({ id: 'type:', kind: 'event_type', label: '' })).toBe('未分类');
		expect(
			sankeyNodeDisplayLabel({ id: 'type:__proto__', kind: 'event_type', label: '__proto__' })
		).toBe('__proto__');
		expect(
			sankeyNodeDisplayLabel({ id: 'type:other', kind: 'event_type', label: 'other' })
		).toBe('其他');
		expect(
			sankeyNodeDisplayLabel({ id: 'type:__other__', kind: 'event_type', label: '其他（合并）' })
		).toBe('其他（合并）');
		expect(sankeyNodeDisplayLabel({ id: 'src:__other__', kind: 'source', label: '其他（合并）' })).toBe(
			'其他（合并）'
		);
		for (const [id, kind] of [
			['src:__other__', 'source'],
			['type:__other__', 'event_type'],
			['target:__other__', 'target'],
			['group:__other__', 'asset_group']
		] as const) {
			expect(sankeyNodeDisplayLabel({ id, kind, label: '' })).toBe('其他（合并）');
		}
	});

	it('labels bucket granularity and chooses axis formats per bucket_seconds', () => {
		expect(bucketLabel(60)).toBe('1 分钟');
		expect(bucketLabel(300)).toBe('5 分钟');
		expect(bucketLabel(900)).toBe('15 分钟');
		expect(bucketLabel(3600)).toBe('1 小时');
		expect(bucketLabel(21600)).toBe('6 小时');
		expect(bucketLabel(86400)).toBe('1 天');
		expect(bucketLabel(604800)).toBe('1 周');
		expect(bucketLabel(42)).toBe('42 秒');

		const iso = '2026-12-16T03:04:05.123456Z';
		expect(formatBucketAxis(iso, 60)).toBe('11:04');
		expect(formatBucketAxis(iso, 900)).toBe('11:04');
		expect(formatBucketAxis(iso, 3600)).toBe('12-16 11:04');
		expect(formatBucketAxis(iso, 21600)).toBe('12-16 11:04');
		expect(formatBucketAxis(iso, 86400)).toBe('12-16');
		expect(formatBucketAxis(iso, 604800)).toBe('2026-12-16');
		expect(formatBucketAxis('bad', 3600)).toBe('bad');
	});

	it('computes bucket axis labels across Beijing day/year boundaries', () => {
		const late = '2026-12-31T16:00:00Z';
		expect(formatBucketAxis(late, 60)).toBe('00:00');
		expect(formatBucketAxis(late, 3600)).toBe('01-01 00:00');
		expect(formatBucketAxis(late, 86400)).toBe('01-01');
		expect(formatBucketAxis(late, 604800)).toBe('2027-01-01');
	});

	it('formats dashboard timestamps in Beijing time and shows an em dash for bad values', () => {
		expect(formatDashboardTime(null)).toBe('—');
		expect(formatDashboardTime(undefined)).toBe('—');
		expect(formatDashboardTime('nope')).toBe('—');
		expect(formatDashboardTime('2026-12-16T03:04:05Z')).toBe('2026-12-16 11:04:05');
	});
});

describe('dashboard time timezone independence', () => {
	const originalTz = process.env.TZ;

	afterEach(() => {
		if (originalTz === undefined) {
			delete process.env.TZ;
		} else {
			process.env.TZ = originalTz;
		}
	});

	const hostOffsets: Record<string, number> = {
		UTC: 0,
		'America/New_York': 300,
		'Asia/Tokyo': -540
	};

	for (const tz of ['UTC', 'America/New_York', 'Asia/Tokyo']) {
		it(`formats axis labels and timestamps identically under TZ=${tz}`, () => {
			process.env.TZ = 'UTC';
			const utcOffset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
			expect(utcOffset).toBe(0);
			process.env.TZ = tz;
			const offset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
			expect(offset).toBe(hostOffsets[tz]);
			if (tz !== 'UTC') expect(offset).not.toBe(utcOffset);

			const iso = '2026-12-16T03:04:05.123456Z';
			expect(formatBucketAxis(iso, 3600)).toBe('12-16 11:04');
			expect(formatBucketAxis('2026-12-31T16:00:00Z', 604800)).toBe('2027-01-01');
			expect(formatDashboardTime(iso)).toBe('2026-12-16 11:04:05');
			expect(formatDashboardTime('2026-12-16T11:04:05')).toBe('—');
		});
	}
});
