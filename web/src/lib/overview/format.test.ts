import { describe, expect, it } from 'vitest';

import type { OverviewEvents, OverviewTraffic, OverviewTrendPoint } from '../api/client';
import {
	appEventColumns,
	captureStatus,
	formatOverviewEveLag,
	formatOverviewRange,
	formatProtocolLabel,
	formatShanghaiClock,
	formatShanghaiMinute,
	formatShanghaiShort,
	overviewProtocolRows,
	severityDistributionRows,
	severityRowLabel,
	summarizeOverviewTrend,
	timelineTicks,
	trendHasUnknownSeverity
} from './format';

const trend: OverviewTrendPoint[] = [
	{
		bucket: '2026-12-19T16:00:00Z',
		count: 4,
		high_count: 1,
		severity_counts: [1, 1, 2, 0]
	},
	{
		bucket: '2026-12-19T17:00:00Z',
		count: 9,
		high_count: 2,
		severity_counts: [2, 3, 2, 2]
	}
];

describe('overview time formatting', () => {
	it('renders Beijing wall-clock values', () => {
		expect(formatShanghaiMinute('2026-12-19T01:00:00Z')).toBe('2026-12-19 09:00');
		expect(formatShanghaiClock('2026-12-20T01:31:42Z')).toBe('09:31:42');
		expect(formatShanghaiShort('2026-12-19T16:00:00Z')).toBe('12-20 00:00');
		expect(formatShanghaiMinute('bad')).toBe('—');
		expect(formatShanghaiClock(null)).toBe('—');
	});

	it('formats the overview range label', () => {
		expect(formatOverviewRange('2026-12-19T01:00:00Z', '2026-12-20T01:00:00Z')).toBe(
			'北京时间 2026-12-19 09:00 — 2026-12-20 09:00 窗口'
		);
		expect(formatOverviewRange(null, '2026-12-20T01:00:00Z')).toBe('—');
	});
});

describe('overview metric formatting', () => {
	it('formats EVE lag in ms and seconds, with a dash for missing values', () => {
		expect(formatOverviewEveLag(null)).toBe('—');
		expect(formatOverviewEveLag(undefined)).toBe('—');
		expect(formatOverviewEveLag(Number.NaN)).toBe('—');
		expect(formatOverviewEveLag(-1)).toBe('—');
		expect(formatOverviewEveLag(0)).toBe('0 ms');
		expect(formatOverviewEveLag(450)).toBe('450 ms');
		expect(formatOverviewEveLag(1200)).toBe('1.2 s');
	});

	it('summarizes trend totals and peaks', () => {
		expect(summarizeOverviewTrend(trend)).toEqual({ total: 13, peak: 9, hasAlerts: true });
		expect(
			summarizeOverviewTrend([
				{ bucket: '2026-12-19T16:00:00Z', count: 0, high_count: 0, severity_counts: [0, 0, 0, 0] }
			])
		).toEqual({ total: 0, peak: 0, hasAlerts: false });
		expect(summarizeOverviewTrend([])).toEqual({ total: 0, peak: 0, hasAlerts: false });
	});

	it('labels protocol pairs and severity rows', () => {
		expect(formatProtocolLabel('tcp', 'tls')).toBe('tcp/tls');
		expect(formatProtocolLabel('tcp', '')).toBe('tcp');
		expect(formatProtocolLabel('tcp', 'tcp')).toBe('tcp');
		expect(formatProtocolLabel(' tcp ', null)).toBe('tcp');
		expect(formatProtocolLabel('', '')).toBe('未知');
		expect(formatProtocolLabel('ip', '')).toBe('IP');
		expect(formatProtocolLabel('other', '')).toBe('其他');
		expect(formatProtocolLabel('unknown', '')).toBe('未知');
		expect(severityRowLabel(1)).toBe('高危');
		expect(severityRowLabel(2)).toBe('中危');
		expect(severityRowLabel(3)).toBe('低危');
		expect(severityRowLabel(4)).toBe('信息');
		expect(severityRowLabel(9)).toBe('其他');
	});

	it('derives capture health from interface_up and eve connectivity', () => {
		expect(captureStatus(null)).toEqual({ label: '未知', tone: 'unknown' });
		expect(captureStatus({ interface_up: false, capture: { eve_connected: true } })).toEqual({
			label: '异常',
			tone: 'danger'
		});
		expect(captureStatus({ interface_up: true, capture: { eve_connected: false } })).toEqual({
			label: '异常',
			tone: 'danger'
		});
		expect(captureStatus({ interface_up: null, capture: { eve_connected: true } })).toEqual({
			label: '正常',
			tone: 'ok'
		});
	});
});

describe('overview timeline ticks', () => {
	it('uses preset-specific tick density with major ticks at both ends', () => {
		const oneHour = timelineTicks('1h');
		const day = timelineTicks('24h');
		const week = timelineTicks('7d');
		expect(oneHour).toHaveLength(61);
		expect(day).toHaveLength(49);
		expect(week).toHaveLength(29);
		expect(oneHour[0]).toEqual({ position: 0, major: true });
		expect(oneHour.at(-1)).toEqual({ position: 1000, major: true });
		expect(oneHour.filter((tick) => tick.major)).toHaveLength(13);
		expect(day.filter((tick) => tick.major)).toHaveLength(25);
		expect(week.filter((tick) => tick.major)).toHaveLength(8);
		expect(day[1].major).toBe(false);
		expect(day[1].position).toBeCloseTo(1000 / 48);
	});
});

describe('severity and unknown-severity rows', () => {
	it('adds an 未知 row from total minus sev1..4 so shares reconcile with KPI total', () => {
		const rows = severityDistributionRows(
			[
				{ severity: 1, count: 2 },
				{ severity: 2, count: 1 },
				{ severity: 5, count: 1 },
				{ severity: 0, count: 1 }
			],
			5
		);
		expect(rows.map((row) => row.key)).toEqual(['sev-1', 'sev-2', 'sev-3', 'sev-4', 'unknown']);
		expect(rows.map((row) => row.label)).toEqual(['高危', '中危', '低危', '信息', '未知']);
		expect(rows.map((row) => row.count)).toEqual([2, 1, 0, 0, 2]);
		expect(rows.reduce((sum, row) => sum + row.share, 0)).toBeCloseTo(1);
		expect(rows.find((row) => row.key === 'unknown')?.share).toBeCloseTo(0.4);
	});

	it('keeps exactly four zero rows for an empty window and omits 未知 when counts match', () => {
		const empty = severityDistributionRows([], 0);
		expect(empty).toHaveLength(4);
		expect(empty.every((row) => row.count === 0 && row.share === 0)).toBe(true);
		const complete = severityDistributionRows(
			[
				{ severity: 1, count: 1 },
				{ severity: 2, count: 1 },
				{ severity: 3, count: 1 },
				{ severity: 4, count: 1 }
			],
			4
		);
		expect(complete).toHaveLength(4);
	});

	it('detects trend points whose count exceeds the sev1..4 stack', () => {
		expect(trendHasUnknownSeverity(trend)).toBe(false);
		expect(
			trendHasUnknownSeverity([
				{ bucket: '2026-12-19T16:00:00Z', count: 3, high_count: 0, severity_counts: [0, 1, 1, 0] }
			])
		).toBe(true);
	});
});

describe('traffic protocol rows', () => {
	it('keeps all returned protocols (up to the backend limit of 12) without truncation', () => {
		const protocols = Array.from({ length: 12 }, (_, index) => ({
			proto: index % 2 === 0 ? 'tcp' : 'udp',
			app_proto: index < 10 ? `app${index}` : '',
			flows: 12 - index,
			bytes: (12 - index) * 100,
			packets: (12 - index) * 10
		}));
		const traffic: Pick<OverviewTraffic, 'flows' | 'protocols'> = {
			flows: protocols.reduce((sum, item) => sum + item.flows, 0),
			protocols
		};
		const rows = overviewProtocolRows(traffic);
		expect(rows).toHaveLength(12);
		expect(rows[0]).toMatchObject({ label: 'tcp/app0', flows: 12, bytes: 1200, packets: 120 });
		expect(rows[11].label).toBe('udp');
		expect(rows.reduce((sum, row) => sum + row.share, 0)).toBeCloseTo(1);
	});
});

describe('application event columns', () => {
	const events: OverviewEvents = {
		dns: { count: 3, top: [] },
		tls: { count: 0, top: [] },
		http: { count: 2, top: [{ value: 'intranet.example', count: 2 }] }
	};

	it('labels empty top lists differently from a zero count', () => {
		const columns = appEventColumns(events);
		expect(columns.map((column) => column.key)).toEqual(['dns', 'tls', 'http']);
		expect(columns[0]).toMatchObject({ data: events.dns, emptyTop: '暂无有效域名' });
		expect(columns[1]).toMatchObject({ data: events.tls, emptyTop: '暂无有效 SNI' });
		expect(columns[2]).toMatchObject({ data: events.http, emptyTop: '暂无有效 Host' });
	});
});
