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

	it('builds an ECharts option with total bars and high severity line', () => {
		const option = buildAlertTimeseriesOption(points, 300);
		expect(option.color).toEqual(['#2E7D5B', '#A51F15']);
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
		expect(series[0].itemStyle).toEqual({ color: '#2E7D5B', borderRadius: 0 });
		expect(series[1].name).toBe('严重告警');
		expect(series[1].type).toBe('line');
		expect(series[1].data).toEqual([2, 0]);
		expect(series[1].itemStyle?.color).toBe('#A51F15');
		expect(series[1].lineStyle?.color).toBe('#A51F15');
		const xAxis = option.xAxis as { data: string[]; axisLabel?: { color?: string } };
		expect(xAxis.data).toHaveLength(2);
		expect(xAxis.axisLabel?.color).toBe('#52616E');
		const tooltip = option.tooltip as {
			borderColor?: string;
			borderRadius?: number;
			extraCssText?: string;
			formatter: (params: unknown) => string;
		};
		expect(tooltip.borderColor).toBe('#D7DFE7');
		expect(tooltip.borderRadius).toBe(0);
		expect(tooltip.extraCssText).toBe('border-radius:0;box-shadow:none;');
		const html = tooltip.formatter([{ dataIndex: 0, seriesName: '告警总数', value: 3 }]);
		expect(html).toContain('告警总数');
		expect(html).toContain('3');
	});

	it('creates an open-ended window for the selected range', () => {
		const now = Date.parse('2026-12-16T12:00:00Z');
		const window = timeseriesRangeWindow(7, now);
		expect(window.from).toBe('2026-12-09T12:00:00.000Z');
		expect(window.to).toBeUndefined();
	});
});
