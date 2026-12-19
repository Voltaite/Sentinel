import type { EventTypeStats, SankeyData, TrendPoint } from '../api/client';
import { eventTypeLabel } from '../alerts/format';
import { formatNumber } from '../utils/format';
import {
	formatBucketAxis,
	formatDashboardTime,
	sankeyNodeDisplayLabel
} from './format';

/** ECharts click callback payload fields the dashboard actually inspects. */
export interface ChartClickParams {
	componentType?: string;
	seriesType?: string;
	dataType?: string;
	name?: string;
	dataIndex?: number;
	data?: unknown;
	value?: unknown;
}

/**
 * Plain option object passed to ECharts. Keeping the builders free of runtime
 * ECharts imports lets Vitest exercise them in the node environment.
 */
export type ChartOption = Record<string, unknown>;

/** Escape user/backend text before interpolating it into an HTML tooltip. */
export function escapeHtml(value: unknown): string {
	return String(value ?? '')
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

export const EVENT_TYPE_PALETTE = [
	'#0e5a8a',
	'#c25e1a',
	'#b42318',
	'#6b4fa8',
	'#0e7c6b',
	'#9a7412',
	'#a63d73',
	'#3f5ea8',
	'#2f7d3c',
	'#5b6b78'
];

const EVENT_TYPE_PALETTE_INDEX: Record<string, number> = {
	scan_probe: 0,
	brute_force: 1,
	network_attack: 2,
	malware_c2: 3,
	anomalous_service: 4,
	anomalous_traffic: 5,
	exfiltration: 6,
	dns_event: 7,
	mining: 8,
	other: 9
};

/** Stable event-type color shared by the donut, its legend and the type table. */
export function eventTypeColor(eventType: string): string {
	const known = Object.hasOwn(EVENT_TYPE_PALETTE_INDEX, eventType)
		? EVENT_TYPE_PALETTE_INDEX[eventType]
		: undefined;
	if (known !== undefined) return EVENT_TYPE_PALETTE[known];
	let hash = 0;
	for (const char of eventType) {
		hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
	}
	return EVENT_TYPE_PALETTE[hash % EVENT_TYPE_PALETTE.length];
}

export interface SankeyKindMeta {
	label: string;
	color: string;
	depth: number;
	labelPosition: 'left' | 'right';
}

export const SANKEY_KIND_META: Record<string, SankeyKindMeta> = {
	source: { label: '威胁来源', color: '#b42318', depth: 0, labelPosition: 'right' },
	event_type: { label: '事件类型', color: '#0e5a8a', depth: 1, labelPosition: 'right' },
	target: { label: '受害目标', color: '#b77400', depth: 2, labelPosition: 'right' },
	asset_group: { label: '资产组', color: '#0e7c6b', depth: 3, labelPosition: 'left' }
};

export const SANKEY_FALLBACK_META: SankeyKindMeta = {
	label: '其他',
	color: '#94a3ae',
	depth: 0,
	labelPosition: 'right'
};

export function sankeyKindMeta(kind: string): SankeyKindMeta {
	return Object.hasOwn(SANKEY_KIND_META, kind) ? SANKEY_KIND_META[kind] : SANKEY_FALLBACK_META;
}

export const SANKEY_KIND_LEGEND: Array<{ kind: string; label: string; color: string }> = [
	{ kind: 'source', label: SANKEY_KIND_META.source.label, color: SANKEY_KIND_META.source.color },
	{
		kind: 'event_type',
		label: SANKEY_KIND_META.event_type.label,
		color: SANKEY_KIND_META.event_type.color
	},
	{ kind: 'target', label: SANKEY_KIND_META.target.label, color: SANKEY_KIND_META.target.color },
	{
		kind: 'asset_group',
		label: SANKEY_KIND_META.asset_group.label,
		color: SANKEY_KIND_META.asset_group.color
	}
];

const SANKEY_LABEL_LIMIT = 48;

function sankeyTooltip(params: unknown): string {
	const p = (params ?? {}) as {
		dataType?: string;
		data?: Record<string, unknown>;
		name?: string;
		value?: unknown;
	};
	const data = p.data ?? {};
	if (p.dataType === 'edge') {
		const source = escapeHtml(data.sourceLabel ?? data.source ?? '');
		const target = escapeHtml(data.targetLabel ?? data.target ?? '');
		const raw = data.value ?? p.value;
		const value =
			typeof raw === 'number' && Number.isFinite(raw) ? formatNumber(raw) : escapeHtml(raw);
		return `<div style="font-size:12px">${source} → ${target}<br/>告警数：<b>${value}</b></div>`;
	}
	const label = escapeHtml(data.displayLabel ?? p.name ?? '');
	const kind = escapeHtml(sankeyKindMeta(String(data.kind ?? '')).label);
	const raw = data.value ?? p.value;
	const suffix =
		typeof raw === 'number' && Number.isFinite(raw)
			? `<br/>告警数：<b>${formatNumber(raw)}</b>`
			: '';
	const nodeKind = String(data.kind ?? '');
	const nodeId = String(data.nodeId ?? '');
	const clickable =
		nodeKind === 'event_type' ||
		(nodeKind === 'source' && nodeId.startsWith('src:')) ||
		(nodeKind === 'target' && nodeId.startsWith('target:')) ||
		(nodeKind === 'asset_group' &&
			nodeId.startsWith('group:') &&
			nodeId !== 'group:__ungrouped__');
	const hint = clickable
		? '<div style="color:#566673">点击写入对应筛选</div>'
		: '';
	return `<div style="font-size:12px"><span style="color:#566673">${kind}</span><br/><b>${label}</b>${suffix}${hint}</div>`;
}

export function buildSankeyOption(data: SankeyData): ChartOption {
	const nodeIds = new Set(data.nodes.map((node) => node.id));
	const validLinks = data.links.filter(
		(link) => nodeIds.has(link.source) && nodeIds.has(link.target) && link.value > 0
	);
	const nodeTotals = new Map<string, { incoming: number; outgoing: number }>();
	for (const node of data.nodes) {
		nodeTotals.set(node.id, { incoming: 0, outgoing: 0 });
	}
	for (const link of validLinks) {
		const source = nodeTotals.get(link.source);
		const target = nodeTotals.get(link.target);
		if (source) source.outgoing += link.value;
		if (target) target.incoming += link.value;
	}

	const nodeMeta = new Map<string, { label: string; kind: string }>();
	const nodes = data.nodes.map((node) => {
		const meta = sankeyKindMeta(node.kind);
		const displayLabel = sankeyNodeDisplayLabel(node);
		const totals = nodeTotals.get(node.id);
		const value = totals ? Math.max(totals.incoming, totals.outgoing) : 0;
		nodeMeta.set(node.id, { label: displayLabel, kind: node.kind });
		const eventType = node.kind === 'event_type' ? node.id.replace(/^type:/, '') : '';
		return {
			name: node.id,
			nodeId: node.id,
			rawLabel: node.label,
			displayLabel,
			kind: node.kind,
			eventType: eventType || undefined,
			value,
			depth: meta.depth,
			itemStyle: { color: meta.color, borderColor: '#ffffff', borderWidth: 1 },
			label: { position: meta.labelPosition }
		};
	});

	const links = validLinks.map((link) => {
		const source = nodeMeta.get(link.source);
		const target = nodeMeta.get(link.target);
		return {
			source: link.source,
			target: link.target,
			value: link.value,
			sourceLabel: source?.label ?? link.source,
			targetLabel: target?.label ?? link.target,
			sourceKind: source?.kind ?? '',
			targetKind: target?.kind ?? ''
		};
	});

	return {
		animationDuration: 250,
		tooltip: {
			trigger: 'item',
			confine: true,
			backgroundColor: '#ffffff',
			borderColor: '#dde4e9',
			borderWidth: 1,
			formatter: sankeyTooltip
		},
		series: [
			{
				type: 'sankey',
				left: 8,
				right: 8,
				top: 8,
				bottom: 8,
				nodeWidth: 12,
				nodeGap: 7,
				layoutIterations: 32,
				draggable: false,
				emphasis: { focus: 'adjacency' },
				label: {
					show: data.nodes.length <= SANKEY_LABEL_LIMIT,
					fontSize: 11,
					color: '#36454f',
					formatter: (params: { data?: { displayLabel?: string }; name?: string }) =>
						params.data?.displayLabel ?? params.name ?? ''
				},
				lineStyle: { color: 'source', opacity: 0.18, curveness: 0.5 },
				data: nodes,
				links
			}
		]
	};
}

function distributionTooltip(total: number, params: unknown): string {
	const p = (params ?? {}) as {
		name?: string;
		value?: unknown;
		percent?: number;
		data?: { name?: string; value?: unknown; eventType?: string };
	};
	const data = p.data ?? {};
	const name = escapeHtml(data.name ?? p.name ?? '');
	const raw = data.value ?? p.value;
	const value = typeof raw === 'number' && Number.isFinite(raw) ? raw : 0;
	const percent =
		typeof p.percent === 'number' && Number.isFinite(p.percent)
			? p.percent
			: total > 0
				? (value / total) * 100
				: 0;
	return `<div style="font-size:12px"><b>${name}</b><br/>告警数：${formatNumber(value)}（${percent.toFixed(1)}%）</div>`;
}

export function buildDistributionOption(
	eventTypes: EventTypeStats[],
	total: number
): ChartOption {
	const items = eventTypes
		.filter((item) => item.alert_count > 0)
		.map((item) => ({
			name: eventTypeLabel(item.event_type),
			value: item.alert_count,
			eventType: item.event_type,
			itemStyle: {
				color: eventTypeColor(item.event_type),
				borderColor: '#ffffff',
				borderWidth: 2
			}
		}));
	const effectiveTotal = total > 0 ? total : items.reduce((sum, item) => sum + item.value, 0);
	return {
		animationDuration: 250,
		tooltip: {
			trigger: 'item',
			confine: true,
			backgroundColor: '#ffffff',
			borderColor: '#dde4e9',
			borderWidth: 1,
			formatter: (params: unknown) => distributionTooltip(effectiveTotal, params)
		},
		series: [
			{
				name: '事件类型',
				type: 'pie',
				radius: ['58%', '82%'],
				center: ['50%', '50%'],
				avoidLabelOverlap: true,
				minAngle: 2,
				label: { show: false },
				labelLine: { show: false },
				emphasis: { scale: true, scaleSize: 4 },
				data: items
			}
		]
	};
}

function trendTooltip(trend: TrendPoint[], params: unknown): string {
	const list = Array.isArray(params) ? params : [params];
	const first = (list[0] ?? {}) as { dataIndex?: number; axisValue?: string };
	const index = typeof first.dataIndex === 'number' ? first.dataIndex : -1;
	const point = index >= 0 ? trend[index] : undefined;
	const header = point ? formatDashboardTime(point.bucket) : String(first.axisValue ?? '');
	const lines = list
		.map((entry) => {
			const p = (entry ?? {}) as { seriesName?: string; value?: unknown };
			const raw = p.value;
			const value =
				typeof raw === 'number' && Number.isFinite(raw) ? formatNumber(raw) : escapeHtml(raw);
			return `<div>${escapeHtml(p.seriesName ?? '')}：<b>${value}</b></div>`;
		})
		.join('');
	return `<div style="font-size:12px"><div style="color:#566673">${escapeHtml(header)}</div>${lines}</div>`;
}

export function buildTrendOption(trend: TrendPoint[], bucketSeconds: number): ChartOption {
	const categories = trend.map((point) => formatBucketAxis(point.bucket, bucketSeconds));
	return {
		animationDuration: 250,
		color: ['#0e5a8a', '#b42318'],
		tooltip: {
			trigger: 'axis',
			confine: true,
			backgroundColor: '#ffffff',
			borderColor: '#dde4e9',
			borderWidth: 1,
			axisPointer: { type: 'shadow' },
			formatter: (params: unknown) => trendTooltip(trend, params)
		},
		legend: {
			top: 0,
			right: 0,
			itemWidth: 10,
			itemHeight: 8,
			textStyle: { fontSize: 11, color: '#36454f' }
		},
		grid: { left: 8, right: 8, top: 28, bottom: 8, containLabel: true },
		xAxis: {
			type: 'category',
			data: categories,
			boundaryGap: true,
			axisTick: { show: false },
			axisLine: { lineStyle: { color: '#dde4e9' } },
			axisLabel: { color: '#566673', fontSize: 11, hideOverlap: true }
		},
		yAxis: {
			type: 'value',
			minInterval: 1,
			axisLabel: { color: '#566673', fontSize: 11 },
			splitLine: { lineStyle: { color: '#e6ebef', type: 'dashed' } }
		},
		series: [
			{
				name: '告警总数',
				type: 'bar',
				barMaxWidth: 18,
				itemStyle: { color: '#9fc3dc', borderRadius: [2, 2, 0, 0] },
				data: trend.map((point) => point.alert_count)
			},
			{
				name: '高危告警',
				type: 'line',
				symbol: 'circle',
				symbolSize: 4,
				lineStyle: { color: '#b42318', width: 2 },
				itemStyle: { color: '#b42318' },
				data: trend.map((point) => point.high_count)
			}
		]
	};
}
