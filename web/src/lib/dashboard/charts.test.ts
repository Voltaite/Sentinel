import { describe, expect, it } from 'vitest';

import type { EventTypeStats, SankeyData, TrendPoint } from '../api/client';
import {
	EVENT_TYPE_PALETTE,
	SANKEY_FALLBACK_META,
	SANKEY_KIND_META,
	buildDistributionOption,
	buildSankeyOption,
	buildTrendOption,
	escapeHtml,
	eventTypeColor,
	sankeyKindMeta,
	type ChartOption
} from './charts';

type SeriesRecord = Record<string, unknown> & {
	type?: string;
	data?: Array<Record<string, unknown>>;
	links?: Array<Record<string, unknown>>;
	label?: {
		show?: boolean;
		formatter?: (params: { data?: { displayLabel?: string }; name?: string }) => string;
	};
};

function firstSeries(option: ChartOption): SeriesRecord {
	return (option.series as SeriesRecord[])[0];
}

function xAxisData(option: ChartOption): string[] | undefined {
	return (option.xAxis as { data?: string[] } | undefined)?.data;
}

function tooltipFormatter(option: ChartOption): (params: unknown) => string {
	const tooltip = option.tooltip as { formatter: (params: unknown) => string };
	return tooltip.formatter;
}

const sankeyFixture: SankeyData = {
	nodes: [
		{ id: 'src:10.0.0.1', kind: 'source', label: '10.0.0.1' },
		{ id: 'type:scan_probe', kind: 'event_type', label: 'scan_probe' },
		{ id: 'target:10.0.0.5:443', kind: 'target', label: '10.0.0.5:443' },
		{ id: 'group:__ungrouped__', kind: 'asset_group', label: '' }
	],
	links: [
		{ source: 'src:10.0.0.1', target: 'type:scan_probe', value: 5 },
		{ source: 'type:scan_probe', target: 'target:10.0.0.5:443', value: 5 },
		{ source: 'target:10.0.0.5:443', target: 'group:__ungrouped__', value: 5 },
		{ source: 'missing', target: 'type:scan_probe', value: 7 },
		{ source: 'src:10.0.0.1', target: 'type:scan_probe', value: 0 }
	],
	truncated: false
};

const eventTypeFixture: EventTypeStats[] = [
	{
		event_type: 'scan_probe',
		alert_count: 10,
		share: 0.6667,
		high_count: 2,
		handled_count: 4,
		handled_rate: 0.4,
		previous_count: 8,
		change_rate: 0.25
	},
	{
		event_type: 'brute_force',
		alert_count: 5,
		share: 0.3333,
		high_count: 1,
		handled_count: 0,
		handled_rate: 0,
		previous_count: 0,
		change_rate: null
	}
];

const trendFixture: TrendPoint[] = [
	{ bucket: '2026-12-16T00:00:00Z', alert_count: 2, high_count: 1 },
	{ bucket: '2026-12-16T01:00:00Z', alert_count: 0, high_count: 0 },
	{ bucket: '2026-12-16T02:00:00Z', alert_count: 3, high_count: 2 }
];

describe('escapeHtml', () => {
	it('escapes HTML-sensitive characters in tooltip content', () => {
		expect(escapeHtml('<img src="x" onerror=\'a&b\'>')).toBe(
			'&lt;img src=&quot;x&quot; onerror=&#39;a&amp;b&#39;&gt;'
		);
		expect(escapeHtml(null)).toBe('');
	});
});

function fallbackColor(value: string): string {
	let hash = 0;
	for (const char of value) {
		hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
	}
	return EVENT_TYPE_PALETTE[hash % EVENT_TYPE_PALETTE.length];
}

describe('eventTypeColor', () => {
	it('uses the chart-1..10 palette in fixed order', () => {
		expect(EVENT_TYPE_PALETTE).toEqual([
			'#0B6E4F',
			'#1F5FBF',
			'#B04A0B',
			'#8A6200',
			'#3D5A73',
			'#6B4FA3',
			'#0F7C89',
			'#8B3A62',
			'#7A5C2E',
			'#4B5563'
		]);
	});

	it('maps every known event type to its exact chart token', () => {
		const expected: Record<string, string> = {
			scan_probe: '#0B6E4F',
			brute_force: '#1F5FBF',
			network_attack: '#B04A0B',
			malware_c2: '#8A6200',
			anomalous_service: '#3D5A73',
			anomalous_traffic: '#6B4FA3',
			exfiltration: '#0F7C89',
			dns_event: '#8B3A62',
			mining: '#7A5C2E',
			other: '#4B5563'
		};
		for (const [eventType, color] of Object.entries(expected)) {
			expect(eventTypeColor(eventType)).toBe(color);
		}
	});

	it('is deterministic for unknown event types with the hash fallback', () => {
		const first = eventTypeColor('custom_type');
		expect(first).toBe(eventTypeColor('custom_type'));
		expect(first).toBe(fallbackColor('custom_type'));
		expect(EVENT_TYPE_PALETTE).toContain(first);
		expect(eventTypeColor('constructor')).toBe(fallbackColor('constructor'));
		expect(eventTypeColor('__proto__')).toBe(fallbackColor('__proto__'));
	});

	it('falls back to the default meta for prototype-chain kind keys', () => {
		expect(sankeyKindMeta('constructor')).toBe(SANKEY_FALLBACK_META);
		expect(sankeyKindMeta('__proto__')).toBe(SANKEY_FALLBACK_META);
	});
});

describe('buildSankeyOption', () => {
	it('maps nodes by kind to depth/color/label and keeps 未分组 for empty groups', () => {
		const option = buildSankeyOption(sankeyFixture);
		const series = firstSeries(option);
		expect(series.type).toBe('sankey');
		const nodes = series.data ?? [];
		expect(nodes).toHaveLength(4);
		expect(nodes.map((node) => node.depth)).toEqual([0, 1, 2, 3]);
		expect(nodes[0].name).toBe('src:10.0.0.1');
		expect(nodes[0].displayLabel).toBe('10.0.0.1');
		expect(nodes[0].kind).toBe('source');
		expect(nodes[0].value).toBe(5);
		expect((nodes[0].itemStyle as { color: string }).color).toBe('#B04A0B');
		expect(nodes[0].itemStyle).toMatchObject({ borderColor: '#FFFFFF', borderWidth: 1 });
		expect((nodes[1].itemStyle as { color: string }).color).toBe('#1F5FBF');
		expect(nodes[1].eventType).toBe('scan_probe');
		expect(nodes[1].displayLabel).toBe('扫描探测');
		expect(nodes[1].value).toBe(5);
		expect(nodes[2].kind).toBe('target');
		expect(nodes[2].depth).toBe(2);
		expect(nodes[2].value).toBe(5);
		expect((nodes[2].itemStyle as { color: string }).color).toBe('#8A6200');
		expect(nodes[3].displayLabel).toBe('未分组');
		expect(nodes[3].value).toBe(5);
		expect((nodes[3].itemStyle as { color: string }).color).toBe('#5B6B78');
		expect(nodes[3].label).toEqual({ position: 'left' });
		expect(SANKEY_KIND_META.asset_group.color).toBe('#0B6E4F');
		expect(series.label?.show).toBe(true);
		expect(series.label?.formatter?.({ data: { displayLabel: '10.0.0.1' } })).toBe('10.0.0.1');
	});

	it('only treats asset_group nodes labelled 未分组 as the muted ungrouped color', () => {
		const option = buildSankeyOption({
			nodes: [
				{ id: 'src:x', kind: 'source', label: '未分组' },
				{ id: 'group:missing', kind: 'asset_group', label: '__ungrouped__' }
			],
			links: [],
			truncated: false
		});
		const nodes = firstSeries(option).data ?? [];
		expect((nodes[0].itemStyle as { color: string }).color).toBe('#B04A0B');
		expect((nodes[1].itemStyle as { color: string }).color).toBe('#5B6B78');
	});

	it('keeps the independent fallback meta for unknown kinds', () => {
		const option = buildSankeyOption({
			nodes: [{ id: 'x:1', kind: 'mystery', label: 'Mystery' }],
			links: [],
			truncated: false
		});
		const nodes = firstSeries(option).data ?? [];
		expect(nodes[0].displayLabel).toBe('Mystery');
		expect(nodes[0].kind).toBe('mystery');
		expect(nodes[0].depth).toBe(0);
		expect((nodes[0].itemStyle as { color: string }).color).toBe('#94A3AE');
		expect(SANKEY_FALLBACK_META.label).toBe('其他');
		const html = tooltipFormatter(option)({ dataType: 'node', data: nodes[0] });
		expect(html).toContain('其他');
		expect(html).toContain('Mystery');
	});

	it('uses the flat square tooltip style', () => {
		const option = buildSankeyOption(sankeyFixture);
		expect(option.tooltip).toMatchObject({
			backgroundColor: '#FFFFFF',
			borderColor: '#D7DFE7',
			borderWidth: 1,
			borderRadius: 0,
			extraCssText: 'border-radius:0;box-shadow:none;'
		});
	});

	it('computes node counts from the aggregated links instead of relying on ECharts', () => {
		const option = buildSankeyOption({
			nodes: [
				{ id: 'src:a', kind: 'source', label: 'a' },
				{ id: 'type:t', kind: 'event_type', label: 't' },
				{ id: 'src:isolated', kind: 'source', label: 'isolated' }
			],
			links: [
				{ source: 'src:a', target: 'type:t', value: 3 },
				{ source: 'src:a', target: 'type:t', value: 4 },
				{ source: 'src:a', target: 'missing', value: 99 }
			],
			truncated: false
		});
		const nodes = firstSeries(option).data ?? [];
		expect(nodes.map((node) => node.value)).toEqual([7, 7, 0]);
	});

	it('filters links with unknown nodes or zero value and carries display labels', () => {
		const series = firstSeries(buildSankeyOption(sankeyFixture));
		const links = series.links ?? [];
		expect(links).toHaveLength(3);
		expect(links[0]).toMatchObject({
			source: 'src:10.0.0.1',
			target: 'type:scan_probe',
			value: 5,
			sourceLabel: '10.0.0.1',
			targetLabel: '扫描探测'
		});
		expect(links[2].targetLabel).toBe('未分组');
	});

	it('hides labels when the graph has too many nodes', () => {
		const nodes = Array.from({ length: 49 }, (_, index) => ({
			id: `src:10.0.0.${index + 1}`,
			kind: 'source',
			label: `10.0.0.${index + 1}`
		}));
		const option = buildSankeyOption({ nodes, links: [], truncated: false });
		expect(firstSeries(option).label?.show).toBe(false);
	});

	it('handles an empty graph', () => {
		const series = firstSeries(buildSankeyOption({ nodes: [], links: [], truncated: false }));
		expect(series.data).toEqual([]);
		expect(series.links).toEqual([]);
	});

	it('labels an empty event_type node as 未分类', () => {
		const nodes =
			firstSeries(
				buildSankeyOption({
					nodes: [{ id: 'type:', kind: 'event_type', label: '' }],
					links: [],
					truncated: false
				})
			).data ?? [];
		expect(nodes[0].displayLabel).toBe('未分类');
	});

	it('renders escaped node and edge tooltips with the node link count', () => {
		const option = buildSankeyOption(sankeyFixture);
		const formatter = tooltipFormatter(option);
		const series = firstSeries(option);
		const nodeHtml = formatter({
			dataType: 'node',
			data: series.data?.[0],
			value: 12
		});
		expect(nodeHtml).toContain('威胁来源');
		expect(nodeHtml).toContain('10.0.0.1');
		expect(nodeHtml).toContain('告警数');
		expect(nodeHtml).toContain('5');
		expect(nodeHtml).toContain('点击写入对应筛选');
		expect(nodeHtml).not.toContain('告警数：<b>12</b>');

		const existingNodeHtml = formatter({
			dataType: 'node',
			data: series.data?.[1]
		});
		expect(existingNodeHtml).toContain('事件类型');
		expect(existingNodeHtml).toContain('扫描探测');
		expect(existingNodeHtml).not.toContain('scan_probe');
		expect(existingNodeHtml).toContain('5');

		const edgeHtml = formatter({ dataType: 'edge', data: series.links?.[0] });
		expect(edgeHtml).toContain('10.0.0.1');
		expect(edgeHtml).toContain('→');
		expect(edgeHtml).toContain('扫描探测');
		expect(edgeHtml).not.toContain('scan_probe');
		expect(edgeHtml).toContain('5');

		const escaped = formatter({
			dataType: 'node',
			data: { kind: 'source', displayLabel: '<script>', value: 1 }
		});
		expect(escaped).toContain('&lt;script&gt;');
		expect(escaped).not.toContain('<script>');
	});
});

describe('buildDistributionOption', () => {
	it('maps event types to donut slices with Chinese labels and stable colors', () => {
		const option = buildDistributionOption(eventTypeFixture, 15);
		const series = firstSeries(option);
		expect(series.type).toBe('pie');
		expect(series.radius).toEqual(['58%', '82%']);
		const data = series.data ?? [];
		expect(data).toHaveLength(2);
		expect(data[0]).toMatchObject({
			name: '扫描探测',
			value: 10,
			eventType: 'scan_probe'
		});
		expect((data[0].itemStyle as { color: string }).color).toBe('#0B6E4F');
		expect((data[0].itemStyle as { color: string }).color).toBe(eventTypeColor('scan_probe'));
		expect(data[1]).toMatchObject({
			name: '暴力破解',
			value: 5,
			eventType: 'brute_force'
		});
		expect((data[1].itemStyle as { color: string }).color).toBe('#1F5FBF');
		expect(option.tooltip).toMatchObject({
			backgroundColor: '#FFFFFF',
			borderColor: '#D7DFE7',
			borderWidth: 1,
			borderRadius: 0,
			extraCssText: 'border-radius:0;box-shadow:none;'
		});
	});

	it('drops zero-count types and handles a zero total safely', () => {
		const withZero: EventTypeStats[] = [
			...eventTypeFixture,
			{
				event_type: 'other',
				alert_count: 0,
				share: 0,
				high_count: 0,
				handled_count: 0,
				handled_rate: 0,
				previous_count: 0,
				change_rate: null
			}
		];
		expect(firstSeries(buildDistributionOption(withZero, 15)).data).toHaveLength(2);
		const empty = buildDistributionOption([], 0);
		expect(firstSeries(empty).data).toEqual([]);
		const html = tooltipFormatter(empty)({
			data: { name: '未知', value: 0 },
			percent: 0
		});
		expect(html).toContain('0.0%');
		expect(html).not.toContain('NaN');
	});

	it('renders an escaped tooltip with count and percent', () => {
		const option = buildDistributionOption(eventTypeFixture, 15);
		const html = tooltipFormatter(option)({
			data: { name: '<b>扫描</b>', value: 10, eventType: 'scan_probe' }
		});
		expect(html).toContain('&lt;b&gt;扫描&lt;/b&gt;');
		expect(html).toContain('10');
		expect(html).toContain('66.7%');
	});
});

describe('buildTrendOption', () => {
	it('builds category labels from bucket_seconds and maps both series', () => {
		const option = buildTrendOption(trendFixture, 3600);
		expect(xAxisData(option)).toEqual(['12-16 08:00', '12-16 09:00', '12-16 10:00']);
		const seriesList = option.series as SeriesRecord[];
		expect(seriesList).toHaveLength(2);
		expect(seriesList[0]).toMatchObject({
			name: '告警总数',
			type: 'bar',
			data: [2, 0, 3],
			itemStyle: { color: '#2E7D5B', borderRadius: 0 }
		});
		expect(seriesList[1]).toMatchObject({
			name: '高危告警',
			type: 'line',
			data: [1, 0, 2],
			lineStyle: { color: '#A51F15', width: 2 },
			itemStyle: { color: '#A51F15' }
		});
		expect(option.color).toEqual(['#2E7D5B', '#A51F15']);
		expect(option.tooltip).toMatchObject({
			backgroundColor: '#FFFFFF',
			borderColor: '#D7DFE7',
			borderWidth: 1,
			borderRadius: 0,
			extraCssText: 'border-radius:0;box-shadow:none;'
		});
		expect((option.xAxis as { axisLine?: { lineStyle?: { color?: string } } }).axisLine?.lineStyle?.color).toBe(
			'#D7DFE7'
		);
		expect((option.yAxis as { splitLine?: { lineStyle?: { color?: string; type?: string } } }).splitLine?.lineStyle).toMatchObject({
			color: '#E4E9EE',
			type: 'dashed'
		});

		expect(xAxisData(buildTrendOption(trendFixture, 60))).toEqual(['08:00', '09:00', '10:00']);
		expect(xAxisData(buildTrendOption(trendFixture, 86400))).toEqual(['12-16', '12-16', '12-16']);
	});

	it('renders an axis tooltip with the full bucket timestamp and escaped series names', () => {
		const option = buildTrendOption(trendFixture, 3600);
		const html = tooltipFormatter(option)([
			{ dataIndex: 0, seriesName: '告警总数', value: 2 },
			{ dataIndex: 0, seriesName: '<高危>', value: 1 }
		]);
		expect(html).toContain('2026-12-16 08:00:00');
		expect(html).toContain('告警总数');
		expect(html).toContain('2');
		expect(html).toContain('&lt;高危&gt;');
		expect(html).not.toContain('<高危>');
	});

	it('handles an empty trend without throwing', () => {
		const option = buildTrendOption([], 3600);
		const seriesList = option.series as SeriesRecord[];
		expect(xAxisData(option)).toEqual([]);
		expect(seriesList[0].data).toEqual([]);
		expect(seriesList[1].data).toEqual([]);
	});
});
