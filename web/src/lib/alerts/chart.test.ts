import { describe, expect, it } from 'vitest';

import {
	ALERT_TIMESERIES_RANGES,
	buildAlertTimeseriesOption,
	hasTimeseriesData,
	highSeverityCount,
	timeseriesRangeWindow
} from './chart';

const points = [
	{
		bucket_start: '2026-12-14T03:00:00.000000Z',
		count: 3,
		severity_counts: [
			{ severity: 1, count: 2 },
			{ severity: 3, count: 1 }
		]
	},
	{
		bucket_start: '2026-12-14T03:05:00.000000Z',
		count: 0
	}
];

describe('alert timeseries chart helpers', () => {
	it('exposes 7/15/30 day selectors and computes high severity counts', () => {
		expect(ALERT_TIMESERIES_RANGES.map((range) => range.days)).toEqual([7, 15, 30]);
		expect(highSeverityCount(points[0])).toBe(2);
		expect(highSeverityCount(points[1])).toBe(0);
		expect(hasTimeseriesData(points)).toBe(true);
		expect(hasTimeseriesData([points[1]])).toBe(false);
	});

	it('builds an ECharts option with total bars and high severity line (light)', () => {
		const option = buildAlertTimeseriesOption(points, 300, 'light');
		expect(option.color).toEqual(['#2e7d5b', '#a51f15']);
		const series = option.series as Array<{
			name: string;
			type: string;
			data: number[];
			itemStyle?: { color?: string; borderRadius?: number };
			lineStyle?: { color?: string };
		}>;
		expect(series[0].name).toBe('告警总数');
		expect(series[0].type).toBe('bar');
		expect(series[0].data).toEqual([3, 0]);
		expect(series[0].itemStyle).toEqual({ color: '#2e7d5b', borderRadius: 0 });
		expect(series[1].name).toBe('严重告警');
		expect(series[1].type).toBe('line');
		expect(series[1].data).toEqual([2, 0]);
		expect(series[1].itemStyle?.color).toBe('#a51f15');
		expect(series[1].lineStyle?.color).toBe('#a51f15');
		const xAxis = option.xAxis as { data: string[]; axisLabel?: { color?: string } };
		expect(xAxis.data).toHaveLength(2);
		expect(xAxis.axisLabel?.color).toBe('#52616e');
		const tooltip = option.tooltip as {
			backgroundColor?: string;
			borderColor?: string;
			textStyle?: { color?: string };
			borderRadius?: number;
			extraCssText?: string;
			formatter: (params: unknown) => string;
		};
		expect(tooltip.backgroundColor).toBe('#ffffff');
		expect(tooltip.borderColor).toBe('#d7dfe7');
		expect(tooltip.textStyle?.color).toBe('#33424f');
		expect(tooltip.borderRadius).toBe(0);
		expect(tooltip.extraCssText).toBe('border-radius:0;box-shadow:none;');
		const html = tooltip.formatter([{ dataIndex: 0, seriesName: '告警总数', value: 3 }]);
		expect(html).toContain('告警总数');
		expect(html).toContain('3');
		expect(html).toContain('#52616e');
	});

	it('uses the dark deck palette by default', () => {
		const option = buildAlertTimeseriesOption(points, 300);
		expect(option.color).toEqual(['#5ef4bd', '#ff8a80']);
		const series = option.series as Array<{
			itemStyle?: { color?: string };
			lineStyle?: { color?: string };
		}>;
		expect(series[0].itemStyle?.color).toBe('#5ef4bd');
		expect(series[1].itemStyle?.color).toBe('#ff8a80');
		expect(series[1].lineStyle?.color).toBe('#ff8a80');
		const xAxis = option.xAxis as {
			axisLabel?: { color?: string };
			axisLine?: { lineStyle?: { color?: string } };
		};
		expect(xAxis.axisLabel?.color).toBe('#9db2c2');
		expect(xAxis.axisLine?.lineStyle?.color).toBe('#1c3142');
		const yAxis = option.yAxis as {
			axisLabel?: { color?: string };
			splitLine?: { lineStyle?: { color?: string } };
		};
		expect(yAxis.axisLabel?.color).toBe('#9db2c2');
		expect(yAxis.splitLine?.lineStyle?.color).toBe('#142635');
		const tooltip = option.tooltip as {
			backgroundColor?: string;
			borderColor?: string;
			textStyle?: { color?: string };
			formatter: (params: unknown) => string;
		};
		expect(tooltip.backgroundColor).toBe('#0b1723');
		expect(tooltip.borderColor).toBe('#54738a');
		expect(tooltip.textStyle?.color).toBe('#c2d4e0');
		const html = tooltip.formatter([{ dataIndex: 0, seriesName: '告警总数', value: 3 }]);
		expect(html).toContain('告警总数');
		expect(html).toContain('3');
		expect(html).toContain('#9db2c2');
	});

	it('creates an open-ended window for the selected range', () => {
		const now = Date.parse('2026-12-16T12:00:00Z');
		const window = timeseriesRangeWindow(7, now);
		expect(window.from).toBe('2026-12-09T12:00:00.000Z');
		expect(window.to).toBeUndefined();
	});
});
