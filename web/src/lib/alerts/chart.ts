import type { AlertTimeseriesPoint } from '../api/client';
import { escapeHtml, type ChartOption } from '../dashboard/charts';
import { formatBucketAxis, formatDashboardTime } from '../dashboard/format';
import { chartPalette, type ThemePalette } from '../theme/palette';
import { DEFAULT_THEME, type Theme } from '../theme/theme';
import { formatNumber } from '../utils/format';

export const ALERT_TIMESERIES_BUCKET_SECONDS = 300;

const MONO_FONT = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

export const ALERT_TIMESERIES_RANGES = [
	{ label: '最近 7 天', days: 7 },
	{ label: '最近 15 天', days: 15 },
	{ label: '最近 30 天', days: 30 }
] as const;

export function highSeverityCount(point: AlertTimeseriesPoint): number {
	return point.severity_counts?.find((item) => item.severity === 1)?.count ?? 0;
}

export function hasTimeseriesData(points: AlertTimeseriesPoint[]): boolean {
	return points.some((point) => point.count > 0);
}

function seriesTooltip(palette: ThemePalette, points: AlertTimeseriesPoint[], params: unknown): string {
	const list = Array.isArray(params) ? params : [params];
	const first = (list[0] ?? {}) as { dataIndex?: number; axisValue?: string };
	const index = typeof first.dataIndex === 'number' ? first.dataIndex : -1;
	const point = index >= 0 ? points[index] : undefined;
	const header = point
		? formatDashboardTime(point.bucket_start)
		: String(first.axisValue ?? '');
	const lines = list
		.map((entry) => {
			const p = (entry ?? {}) as { seriesName?: string; value?: unknown };
			const raw = p.value;
			const value =
				typeof raw === 'number' && Number.isFinite(raw) ? formatNumber(raw) : escapeHtml(raw);
			return `<div>${escapeHtml(p.seriesName ?? '')}：<b>${value}</b></div>`;
		})
		.join('');
	return `<div style="font-size:12px"><div style="color:${palette.axisLabel}">${escapeHtml(header)}</div>${lines}</div>`;
}

/**
 * ECharts option for `/alerts/timeseries`: 5-minute total alert bars with a
 * high-severity (severity = 1) line, matching the dashboard trend styling.
 */
export function buildAlertTimeseriesOption(
	points: AlertTimeseriesPoint[],
	bucketSeconds = ALERT_TIMESERIES_BUCKET_SECONDS,
	theme: Theme = DEFAULT_THEME
): ChartOption {
	const palette = chartPalette(theme);
	const categories = points.map((point) => formatBucketAxis(point.bucket_start, bucketSeconds));
	return {
		animationDuration: 250,
		color: [palette.trend, palette.high],
		tooltip: {
			trigger: 'axis',
			confine: true,
			backgroundColor: palette.tooltipBg,
			borderColor: palette.tooltipBorder,
			borderWidth: 1,
			borderRadius: 0,
			textStyle: { color: palette.tooltipText },
			extraCssText: 'border-radius:0;box-shadow:none;',
			axisPointer: { type: 'shadow' },
			formatter: (params: unknown) => seriesTooltip(palette, points, params)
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
			axisLabel: { color: palette.axisLabel, fontSize: 11, fontFamily: MONO_FONT },
			splitLine: { lineStyle: { color: palette.gridLine, width: 1, type: 'dashed' } }
		},
		series: [
			{
				name: '告警总数',
				type: 'bar',
				barMaxWidth: 18,
				itemStyle: { color: palette.trend, borderRadius: 0 },
				data: points.map((point) => point.count)
			},
			{
				name: '严重告警',
				type: 'line',
				symbol: 'circle',
				symbolSize: 4,
				showSymbol: false,
				lineStyle: { color: palette.high, width: 2 },
				itemStyle: { color: palette.high },
				data: points.map((point) => highSeverityCount(point))
			}
		]
	};
}

/** Query window for the selected range: open-ended end, `days` before now. */
export function timeseriesRangeWindow(days: number, now = Date.now()): {
	from: string;
	to?: string;
} {
	return { from: new Date(now - days * 86_400_000).toISOString() };
}
