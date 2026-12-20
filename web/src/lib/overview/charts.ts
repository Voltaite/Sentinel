import type { OverviewTrendPoint } from '../api/client';
import { escapeHtml, type ChartOption } from '../dashboard/charts';
import { formatBucketAxis } from '../dashboard/format';
import { chartPalette, type ThemePalette } from '../theme/palette';
import { DEFAULT_THEME, type Theme } from '../theme/theme';
import { formatNumber, formatShanghai } from '../utils/format';
import { SEVERITY_ROW_LABELS } from './format';

const MONO_FONT =
	'ui-monospace, SFMono-Regular, Cascadia Mono, Menlo, Consolas, Liberation Mono, monospace';
const TOOLTIP_EXTRA_CSS = 'border-radius:0;box-shadow:none;';

export interface OverviewSeveritySeries {
	severity: 1 | 2 | 3 | 4;
	name: string;
}

export const OVERVIEW_SEVERITY_SERIES: readonly OverviewSeveritySeries[] = [
	{ severity: 1, name: '高危 sev1' },
	{ severity: 2, name: '中危 sev2' },
	{ severity: 3, name: '低危 sev3' },
	{ severity: 4, name: '信息 sev4' }
];

export interface TrendTooltipEntry {
	seriesName?: string;
	value?: unknown;
	dataIndex?: number;
	axisValue?: string;
}

function trendTooltip(
	palette: ThemePalette,
	trend: readonly OverviewTrendPoint[],
	params: unknown
): string {
	const list = Array.isArray(params) ? params : [params];
	const first = (list[0] ?? {}) as TrendTooltipEntry;
	const index = typeof first.dataIndex === 'number' ? first.dataIndex : -1;
	const point = index >= 0 ? trend[index] : undefined;
	const header = point ? formatShanghai(point.bucket) : String(first.axisValue ?? '');
	const rows = OVERVIEW_SEVERITY_SERIES.map((series) => {
		const raw = point
			? point.severity_counts?.[series.severity - 1]
			: list
					.map((entry) => entry as TrendTooltipEntry)
					.find((entry) => entry.seriesName === series.name)?.value;
		const value =
			typeof raw === 'number' && Number.isFinite(raw) ? formatNumber(raw) : escapeHtml(raw ?? 0);
		const color = palette.severity[series.severity];
		return `<div><span style="display:inline-block;width:6px;height:6px;background:${color};margin-right:4px"></span>${SEVERITY_ROW_LABELS[series.severity]} sev${series.severity}：<b>${value}</b></div>`;
	}).join('');
	const totalRaw = point ? point.count : list.reduce((sum, entry) => {
		const value = (entry as TrendTooltipEntry).value;
		return sum + (typeof value === 'number' && Number.isFinite(value) ? value : 0);
	}, 0);
	const total = formatNumber(totalRaw);
	return `<div style="font-size:12px"><div style="color:${palette.axisLabel}">${escapeHtml(header)}</div>${rows}<div style="margin-top:2px">总数：<b>${total}</b></div></div>`;
}

/** Stacked sev1–sev4 bars for the overview trend in Beijing time. */
export function buildOverviewTrendOption(
	trend: readonly OverviewTrendPoint[],
	bucketSeconds: number,
	theme: Theme = DEFAULT_THEME
): ChartOption {
	const palette = chartPalette(theme);
	const categories = trend.map((point) => formatBucketAxis(point.bucket, bucketSeconds));
	const series = OVERVIEW_SEVERITY_SERIES.map((entry) => ({
		name: entry.name,
		type: 'bar',
		stack: 'severity',
		barMaxWidth: 18,
		itemStyle: {
			color: palette.severity[entry.severity],
			borderRadius: 0
		},
		emphasis: { focus: 'series' },
		data: trend.map((point) => {
			const value = point.severity_counts?.[entry.severity - 1];
			return typeof value === 'number' && Number.isFinite(value) ? value : 0;
		})
	}));

	return {
		animationDuration: 250,
		color: OVERVIEW_SEVERITY_SERIES.map((entry) => palette.severity[entry.severity]),
		tooltip: {
			trigger: 'axis',
			confine: true,
			backgroundColor: palette.tooltipBg,
			borderColor: palette.tooltipBorder,
			borderWidth: 1,
			borderRadius: 0,
			textStyle: { color: palette.tooltipText },
			extraCssText: TOOLTIP_EXTRA_CSS,
			axisPointer: { type: 'shadow' },
			formatter: (params: unknown) => trendTooltip(palette, trend, params)
		},
		legend: {
			top: 0,
			right: 0,
			itemWidth: 10,
			itemHeight: 8,
			textStyle: { fontSize: 11, color: palette.text }
		},
		grid: { left: 8, right: 8, top: 28, bottom: 8, containLabel: true },
		xAxis: {
			type: 'category',
			data: categories,
			boundaryGap: true,
			axisTick: { show: false },
			axisLine: { lineStyle: { color: palette.axisLine, width: 1 } },
			axisLabel: {
				color: palette.axisLabel,
				fontSize: 11,
				fontFamily: MONO_FONT,
				hideOverlap: true
			}
		},
		yAxis: {
			type: 'value',
			minInterval: 1,
			axisLine: { lineStyle: { color: palette.axisLine, width: 1 } },
			axisTick: { show: false },
			axisLabel: { color: palette.axisLabel, fontSize: 11, fontFamily: MONO_FONT },
			splitLine: { lineStyle: { color: palette.gridLine, type: 'dashed' } }
		},
		series
	};
}
