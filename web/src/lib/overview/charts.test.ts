import { describe, expect, it } from 'vitest';

import type { OverviewTrendPoint } from '../api/client';
import type { ChartOption } from '../dashboard/charts';
import { buildOverviewTrendOption } from './charts';

type SeriesRecord = Record<string, unknown> & {
	name?: string;
	type?: string;
	stack?: string;
	data?: number[];
	itemStyle?: { color?: string; borderRadius?: number };
};

const trend: OverviewTrendPoint[] = [
	{
		bucket: '2026-12-16T00:00:00Z',
		count: 6,
		high_count: 1,
		severity_counts: [1, 2, 3, 0]
	},
	{
		bucket: '2026-12-16T01:00:00Z',
		count: 3,
		high_count: 0,
		severity_counts: [0, 1, 0, 2]
	}
];

const LIGHT_SEVERITY = ['#d92d20', '#c4510a', '#8a6200', '#3d5a73'];
const DARK_SEVERITY = ['#ff6b5e', '#f7a34b', '#e8c14a', '#5cc8f5'];

function series(option: ChartOption): SeriesRecord[] {
	return option.series as SeriesRecord[];
}

function tooltipFormatter(option: ChartOption): (params: unknown) => string {
	return (option.tooltip as { formatter: (params: unknown) => string }).formatter;
}

describe('buildOverviewTrendOption', () => {
	it('stacks severity 1..4 bars with the light palette', () => {
		const option = buildOverviewTrendOption(trend, 3600, 'light');
		const list = series(option);
		expect(list).toHaveLength(4);
		expect(list.map((entry) => entry.name)).toEqual([
			'高危 sev1',
			'中危 sev2',
			'低危 sev3',
			'信息 sev4'
		]);
		expect(list.every((entry) => entry.type === 'bar' && entry.stack === 'severity')).toBe(true);
		expect(list.map((entry) => entry.data)).toEqual([
			[1, 0],
			[2, 1],
			[3, 0],
			[0, 2]
		]);
		expect(list.map((entry) => entry.itemStyle?.color)).toEqual(LIGHT_SEVERITY);
		expect(list.every((entry) => entry.itemStyle?.borderRadius === 0)).toBe(true);
		expect(option.color).toEqual(LIGHT_SEVERITY);
	});

	it('uses the dark palette for the selected theme', () => {
		const option = buildOverviewTrendOption(trend, 3600, 'dark');
		expect(series(option).map((entry) => entry.itemStyle?.color)).toEqual(DARK_SEVERITY);
		expect(option.color).toEqual(DARK_SEVERITY);
	});

	it('labels the x axis in Beijing time and keeps integer y ticks', () => {
		const option = buildOverviewTrendOption(trend, 3600, 'light');
		expect((option.xAxis as { data?: string[] }).data).toEqual([
			'12-16 08:00',
			'12-16 09:00'
		]);
		expect((option.yAxis as { minInterval?: number }).minInterval).toBe(1);
	});

	it('shows per-severity counts and the total in a square tooltip', () => {
		const light = buildOverviewTrendOption(trend, 3600, 'light');
		expect(light.tooltip).toMatchObject({
			backgroundColor: '#ffffff',
			borderColor: '#d7dfe7',
			textStyle: { color: '#33424f' },
			borderRadius: 0,
			extraCssText: 'border-radius:0;box-shadow:none;'
		});
		const html = tooltipFormatter(light)([
			{ dataIndex: 0, axisValue: '12-16 08:00', seriesName: '高危 sev1', value: 1 }
		]);
		expect(html).toContain('2026-12-16 08:00:00');
		expect(html).toContain('高危 sev1');
		expect(html).toContain('中危 sev2');
		expect(html).toContain('低危 sev3');
		expect(html).toContain('信息 sev4');
		expect(html).toContain('总数：<b>6</b>');
		expect(html).toContain('#d92d20');

		const dark = buildOverviewTrendOption(trend, 3600, 'dark');
		expect(dark.tooltip).toMatchObject({
			backgroundColor: '#0b1723',
			borderColor: '#54738a',
			textStyle: { color: '#c2d4e0' },
			borderRadius: 0
		});
		const darkHtml = tooltipFormatter(dark)([{ dataIndex: 1, seriesName: '信息 sev4', value: 2 }]);
		expect(darkHtml).toContain('2026-12-16 09:00:00');
		expect(darkHtml).toContain('总数：<b>3</b>');
		expect(darkHtml).toContain('#5cc8f5');
	});

	it('handles an empty window without throwing', () => {
		const option = buildOverviewTrendOption([], 300, 'light');
		expect((option.xAxis as { data?: string[] }).data).toEqual([]);
		expect(series(option).every((entry) => Array.isArray(entry.data) && entry.data.length === 0)).toBe(
			true
		);
		const html = tooltipFormatter(option)([]);
		expect(html).toContain('总数：<b>0</b>');
	});
});
