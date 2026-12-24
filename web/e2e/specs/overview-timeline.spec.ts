import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Locator, type Page, type Route } from '@playwright/test';

import { readState } from '../state';

type Preset = '1h' | '24h' | '7d';
type Theme = 'dark' | 'light';

const VIEWPORTS = [
	{ width: 1440, height: 900 },
	{ width: 1080, height: 1080 },
	{ width: 720, height: 900 }
] as const;

const THEMES: readonly Theme[] = ['dark', 'light'];

const BUCKET_SECONDS: Record<Preset, number> = {
	'1h': 300,
	'24h': 3600,
	'7d': 86_400
};

const TIMELINE = '[data-testid="overview-timeline"]';

interface BucketValue {
	severities: [number, number, number, number];
	flows: number;
	bytes: number;
	alertTotal?: number;
}

interface Scenario {
	preset: Preset;
	from: string;
	to: string;
	values: BucketValue[];
}

interface OverviewTrendPoint {
	bucket: string;
	count: number;
	high_count: number;
	severity_counts: number[];
}

interface TrafficTrendPoint {
	bucket: string;
	flows: number;
	bytes: number;
}

const ZERO_BUCKET: BucketValue = { severities: [0, 0, 0, 0], flows: 0, bytes: 0 };

function isoZ(ms: number): string {
	return new Date(ms).toISOString();
}

/** Epoch-aligned bucket starts touched by `[from, to)`, matching the backend grid. */
function gridStarts(fromIso: string, toIso: string, bucketSeconds: number): number[] {
	const bucketMs = bucketSeconds * 1000;
	const fromMs = Date.parse(fromIso);
	const toMs = Date.parse(toIso);
	const first = Math.floor(fromMs / bucketMs) * bucketMs;
	const starts: number[] = [];
	for (let start = first; start < toMs; start += bucketMs) starts.push(start);
	return starts;
}

function makeTrends(scenario: Scenario): {
	alertsTrend: OverviewTrendPoint[];
	trafficTrend: TrafficTrendPoint[];
} {
	const starts = gridStarts(scenario.from, scenario.to, BUCKET_SECONDS[scenario.preset]);
	expect(
		starts.length,
		`${scenario.preset} scenario bucket count for ${scenario.from}..${scenario.to}`
	).toBe(scenario.values.length);
	const fromMs = Date.parse(scenario.from);
	const label = (start: number) => isoZ(Math.max(start, fromMs));
	const alertsTrend = starts.map((start, index) => {
		const value = scenario.values[index] ?? ZERO_BUCKET;
		const stacked = value.severities.reduce((sum, count) => sum + count, 0);
		const total = Math.max(stacked, value.alertTotal ?? 0);
		return {
			bucket: label(start),
			count: total,
			high_count: value.severities[0],
			severity_counts: [...value.severities]
		};
	});
	const trafficTrend = starts.map((start, index) => {
		const value = scenario.values[index] ?? ZERO_BUCKET;
		return {
			bucket: label(start),
			flows: value.flows,
			bytes: value.bytes
		};
	});
	expect(trafficTrend.map((point) => point.bucket)).toEqual(
		alertsTrend.map((point) => point.bucket)
	);
	return { alertsTrend, trafficTrend };
}

function emptyValues(count: number): BucketValue[] {
	return Array.from({ length: count }, () => ({ ...ZERO_BUCKET, severities: [0, 0, 0, 0] }));
}

function valuesWith(
	count: number,
	overrides: Record<number, Partial<BucketValue>>
): BucketValue[] {
	const values = emptyValues(count);
	for (const [indexText, override] of Object.entries(overrides)) {
		const index = Number(indexText);
		if (!Number.isInteger(index) || index < 0 || index >= count) {
			throw new Error(`bucket override index ${indexText} outside 0..${count - 1}`);
		}
		values[index] = {
			severities: (override.severities ?? [0, 0, 0, 0]) as [number, number, number, number],
			flows: override.flows ?? 0,
			bytes: override.bytes ?? 0,
			...(override.alertTotal !== undefined ? { alertTotal: override.alertTotal } : {})
		};
	}
	return values;
}

/**
 * High/low 24h peaks scenario. Peak bucket 17 has every severity and the max
 * alert/traffic height; bucket 3 is a trough; bucket 10 is the tiny value
 * (1 alert, 1 flow) that still has to clear the minimum bar heights.
 */
const PEAKS_24H: Scenario = {
	preset: '24h',
	from: '2026-12-20T00:00:00.000Z',
	to: '2026-12-21T00:00:00.000Z',
	values: valuesWith(24, {
		17: {
			severities: [60, 30, 20, 10],
			flows: 5000,
			bytes: 5 * 1024 * 1024
		},
		3: {
			severities: [6, 6, 6, 6],
			flows: 1000,
			bytes: 1_000_000
		},
		10: {
			severities: [0, 0, 0, 1],
			flows: 1,
			bytes: 512
		}
	})
};

function singlePeakScenario(
	preset: Preset,
	from: string,
	to: string,
	peakIndex: number
): Scenario {
	const count = gridStarts(from, to, BUCKET_SECONDS[preset]).length;
	return {
		preset,
		from,
		to,
		values: valuesWith(count, {
			[peakIndex]: {
				severities: [200, 150, 100, 50],
				flows: 10_000,
				bytes: 10 * 1024 * 1024
			}
		})
	};
}

const PEAK_1H_ALIGNED = singlePeakScenario(
	'1h',
	'2026-12-20T04:00:00.000Z',
	'2026-12-20T05:00:00.000Z',
	7
);
const PEAK_24H_ALIGNED = singlePeakScenario(
	'24h',
	'2026-12-20T00:00:00.000Z',
	'2026-12-21T00:00:00.000Z',
	11
);
const PEAK_7D_ALIGNED = singlePeakScenario(
	'7d',
	'2026-12-14T00:00:00.000Z',
	'2026-12-21T00:00:00.000Z',
	4
);

const PEAK_1H_NONALIGNED = singlePeakScenario(
	'1h',
	'2026-12-20T04:02:00.000Z',
	'2026-12-20T05:02:00.000Z',
	6
);
const PEAK_24H_NONALIGNED = singlePeakScenario(
	'24h',
	'2026-12-20T00:15:00.000Z',
	'2026-12-21T00:15:00.000Z',
	12
);
const PEAK_7D_NONALIGNED = singlePeakScenario(
	'7d',
	'2026-12-14T06:00:00.000Z',
	'2026-12-21T06:00:00.000Z',
	4
);

const EMPTY_24H: Scenario = {
	preset: '24h',
	from: '2026-12-20T00:00:00.000Z',
	to: '2026-12-21T00:00:00.000Z',
	values: emptyValues(24)
};

/** Bucket 5 mixes known severities with an unknown remainder; bucket 9 is all unknown. */
const OTHER_24H: Scenario = {
	preset: '24h',
	from: '2026-12-20T00:00:00.000Z',
	to: '2026-12-21T00:00:00.000Z',
	values: valuesWith(24, {
		5: {
			severities: [1, 1, 0, 0],
			alertTotal: 5,
			flows: 4,
			bytes: 2048
		},
		9: {
			severities: [0, 0, 0, 0],
			alertTotal: 2
		}
	})
};

function applyScenario(base: Record<string, unknown>, scenario: Scenario): Record<string, unknown> {
	const payload = base as Record<string, unknown> & {
		alerts?: Record<string, unknown>;
		traffic?: Record<string, unknown>;
	};
	if (!payload.alerts || typeof payload.alerts !== 'object') {
		throw new Error('overview response is missing alerts');
	}
	if (!payload.traffic || typeof payload.traffic !== 'object') {
		throw new Error('overview response is missing traffic');
	}
	const { alertsTrend, trafficTrend } = makeTrends(scenario);
	const alertTotal = alertsTrend.reduce((sum, point) => sum + point.count, 0);
	const severityTotals = [0, 1, 2, 3].map((index) =>
		alertsTrend.reduce((sum, point) => sum + (point.severity_counts[index] ?? 0), 0)
	);
	const totalFlows = trafficTrend.reduce((sum, point) => sum + point.flows, 0);
	const totalBytes = trafficTrend.reduce((sum, point) => sum + point.bytes, 0);
	const severityDistribution = severityTotals
		.map((count, index) => ({ severity: index + 1, count }))
		.filter((row) => row.count > 0);

	return {
		...payload,
		window: {
			preset: scenario.preset,
			from: scenario.from,
			to: scenario.to,
			bucket_seconds: BUCKET_SECONDS[scenario.preset]
		},
		alerts: {
			...payload.alerts,
			total: alertTotal,
			high: severityTotals[0],
			pending: alertTotal,
			severity_distribution: severityDistribution,
			trend: alertsTrend
		},
		traffic: {
			...payload.traffic,
			flows: totalFlows,
			bytes: totalBytes,
			packets: totalFlows * 4,
			trend: trafficTrend
		}
	};
}

/** Mock `/api/v1/overview` per requested `window`, rewriting the real response. */
async function mockOverview(
	page: Page,
	scenarios: Partial<Record<Preset, Scenario>>,
	options: { gate?: () => Promise<void> | null } = {}
): Promise<void> {
	await page.route('**/api/v1/overview**', async (route: Route) => {
		const requestUrl = new URL(route.request().url());
		if (requestUrl.pathname !== '/api/v1/overview') {
			await route.continue();
			return;
		}
		const raw = requestUrl.searchParams.get('window');
		const preset: Preset = raw === '1h' || raw === '7d' ? raw : '24h';
		const scenario = scenarios[preset];
		if (!scenario) {
			await route.continue();
			return;
		}
		const response = await route.fetch();
		expect(response.status(), `GET ${route.request().url()}`).toBe(200);
		const payload = applyScenario(
			(await response.json()) as Record<string, unknown>,
			scenario
		);
		const gate = options.gate?.();
		if (gate) await gate;
		await route.fulfill({ response, json: payload });
	});
}

async function ensureTheme(page: Page, theme: Theme): Promise<void> {
	const html = page.locator('html');
	if ((await html.getAttribute('data-theme')) === theme) return;
	const label =
		theme === 'light'
			? '当前为深色主题，切换到浅色主题'
			: '当前为浅色主题，切换到深色主题';
	await page.getByRole('button', { name: label }).click();
	await expect(html).toHaveAttribute('data-theme', theme);
}

async function settleLayout(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

function timelineRoot(page: Page): Locator {
	return page.locator(TIMELINE);
}

async function waitForTimeline(
	page: Page,
	windowPreset: Preset,
	options: { buckets: number; empty: boolean }
): Promise<void> {
	const root = timelineRoot(page);
	await expect(root).toBeVisible();
	await expect(root).toHaveAttribute('data-bucket-count', String(options.buckets));
	await expect(root).toHaveAttribute('data-empty', options.empty ? 'true' : 'false');
}

async function openDashboard(
	page: Page,
	windowPreset: Preset,
	expectBuckets: number,
	expectEmpty: boolean
): Promise<void> {
	const state = readState();
	await page.goto(`${state.open.url}/dashboard?window=${windowPreset}`);
	await waitForTimeline(page, windowPreset, {
		buckets: expectBuckets,
		empty: expectEmpty
	});
}

async function barNumbers(page: Page, testId: string): Promise<number[]> {
	return page
		.locator(`[data-testid="${testId}"]`)
		.evaluateAll((elements) => elements.map((element) => Number(element.getAttribute('data-height'))));
}

interface BoxGeometry {
	x: number;
	y: number;
	width: number;
	height: number;
}

interface HeaderGeometry {
	refresh: BoxGeometry;
	bigScreen: BoxGeometry;
	presetGroup: BoxGeometry;
	auto: BoxGeometry;
	timeline: BoxGeometry;
	presetButtons: Array<{ text: string; width: number; height: number }>;
}

async function readHeaderGeometry(page: Page): Promise<HeaderGeometry> {
	return await page.evaluate(() => {
		const rect = (element: Element | null): BoxGeometry => {
			if (!element) throw new Error('missing header element');
			const box = element.getBoundingClientRect();
			return { x: box.x, y: box.y, width: box.width, height: box.height };
		};
		const header = document.querySelector('header.ov-panel');
		if (!header) throw new Error('overview header missing');
		const refresh = header.querySelector('button[aria-busy]');
		const bigScreen =
			[...header.querySelectorAll('a')].find((link) =>
				(link.textContent ?? '').includes('大屏展示')
			) ?? null;
		const group = header.querySelector('[role="group"][aria-label="时间窗口"]');
		const auto =
			[...header.querySelectorAll('button')].find((button) =>
				(button.textContent ?? '').includes('自动 60s')
			) ?? null;
		const timeline = document.querySelector('[data-testid="overview-timeline"]');
		const presetButtons = group
			? [...group.querySelectorAll('button')].map((button) => {
					const box = button.getBoundingClientRect();
					return { text: (button.textContent ?? '').trim(), width: box.width, height: box.height };
				})
			: [];
		return {
			refresh: rect(refresh),
			bigScreen: rect(bigScreen),
			presetGroup: rect(group),
			auto: rect(auto),
			timeline: rect(timeline),
			presetButtons
		};
	});
}

function expectBoxClose(actual: BoxGeometry, expected: BoxGeometry, label: string): void {
	for (const key of ['x', 'y', 'width', 'height'] as const) {
		expect(
			Math.abs(actual[key] - expected[key]),
			`${label}.${key} (${actual[key]} vs ${expected[key]})`
		).toBeLessThanOrEqual(0.5);
	}
}

function expectControlWidthsClose(
	actual: HeaderGeometry,
	expected: HeaderGeometry,
	label: string
): void {
	for (const key of ['refresh', 'bigScreen', 'presetGroup', 'auto'] as const) {
		expect(
			Math.abs(actual[key].width - expected[key].width),
			`${label}.${key}.width (${actual[key].width} vs ${expected[key].width})`
		).toBeLessThanOrEqual(0.5);
		expect(
			Math.abs(actual[key].x - expected[key].x),
			`${label}.${key}.x (${actual[key].x} vs ${expected[key].x})`
		).toBeLessThanOrEqual(0.5);
	}
	expect(actual.presetButtons.length, `${label}: preset button count`).toBe(
		expected.presetButtons.length
	);
	for (const [index, button] of actual.presetButtons.entries()) {
		expect(
			Math.abs(button.width - expected.presetButtons[index].width),
			`${label}: preset button ${button.text} width`
		).toBeLessThanOrEqual(0.5);
	}
}

async function waitForHeaderIdle(page: Page): Promise<void> {
	const refresh = page.locator('header.ov-panel button[aria-busy]');
	await expect(refresh).toHaveAttribute('aria-busy', 'false');
	await expect(refresh).toBeEnabled();
}

test('high/low 24h peaks keep the bucket grid, scale bar heights and cover the full window', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await mockOverview(page, { '24h': PEAKS_24H });

	const [response] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/overview' &&
				res.request().method() === 'GET'
		),
		page.goto(`${state.open.url}/dashboard?window=24h`)
	]);
	expect(response.status()).toBe(200);
	const payload = (await response.json()) as {
		window: { from: string; to: string; bucket_seconds: number };
		alerts: { trend: OverviewTrendPoint[]; total: number };
		traffic: { trend: TrafficTrendPoint[]; flows: number; bytes: number };
	};
	expect(payload.window.bucket_seconds).toBe(3600);
	expect(payload.alerts.trend).toHaveLength(24);
	expect(payload.traffic.trend).toHaveLength(24);
	expect(payload.alerts.trend.map((point) => point.bucket)).toEqual(
		payload.traffic.trend.map((point) => point.bucket)
	);

	await waitForTimeline(page, '24h', { buckets: 24, empty: false });
	const root = timelineRoot(page);
	await expect(root).toHaveAttribute('role', 'group');
	await expect(root).toHaveAttribute('aria-label', '时间分布');
	expect(await root.evaluate((element) => element.hasAttribute('aria-hidden'))).toBe(false);
	await expect(root.locator('svg')).toHaveAttribute('aria-hidden', 'true');
	await expect(root.locator('svg')).toHaveAttribute('viewBox', '0 0 1000 40');

	const alertBars = page.locator('[data-testid="overview-timeline-alert-bar"]');
	const trafficBars = page.locator('[data-testid="overview-timeline-traffic-bar"]');
	const buttons = page.locator('[data-testid="overview-timeline-bucket"]');
	await expect(alertBars).toHaveCount(24);
	await expect(trafficBars).toHaveCount(24);
	await expect(buttons).toHaveCount(24);

	// Every bucket gets one alert bar and one traffic bar carrying its values.
	for (let index = 0; index < 24; index += 1) {
		const value = PEAKS_24H.values[index] ?? ZERO_BUCKET;
		const alertTotal = value.severities.reduce((sum, count) => sum + count, 0);
		await expect(alertBars.nth(index)).toHaveAttribute('data-bucket-index', String(index));
		await expect(alertBars.nth(index)).toHaveAttribute('data-total', String(alertTotal));
		await expect(trafficBars.nth(index)).toHaveAttribute('data-bucket-index', String(index));
		await expect(trafficBars.nth(index)).toHaveAttribute('data-flows', String(value.flows));
		await expect(trafficBars.nth(index)).toHaveAttribute('data-bytes', String(value.bytes));
		await expect(buttons.nth(index)).toHaveAttribute('data-bucket-index', String(index));
	}

	const alertHeights = await barNumbers(page, 'overview-timeline-alert-bar');
	const trafficHeights = await barNumbers(page, 'overview-timeline-traffic-bar');
	expect(alertHeights).toHaveLength(24);
	expect(trafficHeights).toHaveLength(24);

	const peakAlert = alertHeights[17];
	const troughAlert = alertHeights[3];
	const tinyAlert = alertHeights[10];
	const peakTraffic = trafficHeights[17];
	const troughTraffic = trafficHeights[3];
	const tinyTraffic = trafficHeights[10];
	expect(peakAlert).toBeCloseTo(22, 5);
	expect(troughAlert).toBeCloseTo((24 / 120) * 22, 2);
	expect(peakTraffic).toBeCloseTo(6, 5);
	expect(troughTraffic).toBeCloseTo((1000 / 5000) * 6, 2);
	expect(tinyAlert).toBeGreaterThanOrEqual(2);
	expect(tinyAlert).toBeLessThanOrEqual(peakAlert);
	expect(tinyTraffic).toBeGreaterThanOrEqual(1);
	expect(tinyTraffic).toBeLessThanOrEqual(peakTraffic);
	expect(peakAlert).toBeGreaterThan(troughAlert);
	expect(troughAlert).toBeGreaterThan(tinyAlert);
	expect(peakTraffic).toBeGreaterThan(troughTraffic);
	expect(tinyTraffic).toBeLessThanOrEqual(troughTraffic);
	// Zero buckets draw no positive bars.
	for (const [index, height] of alertHeights.entries()) {
		if (![3, 10, 17].includes(index)) expect(height).toBe(0);
	}
	for (const [index, height] of trafficHeights.entries()) {
		if (![3, 10, 17].includes(index)) expect(height).toBe(0);
	}

	// Peak bucket segments are stacked sev1 bottom -> sev4 top, all four nonzero.
	const peakBar = alertBars.nth(17);
	const segments = peakBar.locator('[data-testid="overview-timeline-alert-segment"]');
	await expect(segments).toHaveCount(4);
	const segmentInfo = await segments.evaluateAll((elements) =>
		elements.map((element) => ({
			severity: Number(element.getAttribute('data-severity')),
			height: Number(element.getAttribute('data-height')),
			y: Number(element.getAttribute('y')),
			fill: element.getAttribute('fill')
		}))
	);
	expect(segmentInfo.map((segment) => segment.severity)).toEqual([1, 2, 3, 4]);
	for (const segment of segmentInfo) {
		expect(segment.height).toBeGreaterThan(0);
		expect(segment.fill).toBe(`var(--color-sev${segment.severity}-signal)`);
	}
	for (let index = 1; index < segmentInfo.length; index += 1) {
		expect(
			segmentInfo[index].y,
			`sev${segmentInfo[index].severity} should sit above sev${segmentInfo[index - 1].severity}`
		).toBeLessThan(segmentInfo[index - 1].y);
	}
	const bottom = Math.max(...segmentInfo.map((segment) => segment.y + segment.height));
	expect(bottom).toBeCloseTo(22, 1);
	// Only the three nonzero buckets have segments; counts match severity totals.
	await expect(page.locator('[data-testid="overview-timeline-alert-segment"]')).toHaveCount(9);

	// Baselines are present at y=22 (alerts) and y=30 (traffic), spanning the viewBox.
	for (const [testId, y] of [
		['overview-timeline-alert-baseline', '22'],
		['overview-timeline-traffic-baseline', '30']
	] as const) {
		const line = page.locator(`[data-testid="${testId}"]`);
		await expect(line).toHaveAttribute('x1', '0');
		await expect(line).toHaveAttribute('x2', '1000');
		await expect(line).toHaveAttribute('y1', y);
		await expect(line).toHaveAttribute('y2', y);
		const lineInfo = await line.evaluate((element) => {
			const box = element.getBoundingClientRect();
			const style = getComputedStyle(element);
			return { width: box.width, stroke: style.stroke, visibility: style.visibility };
		});
		expect(lineInfo.width, `${testId} visible width`).toBeGreaterThan(20);
		expect(lineInfo.stroke).not.toBe('none');
		expect(lineInfo.visibility).not.toBe('hidden');
	}

	// 24h aligned: hourly major ticks line up with every bucket boundary.
	const ticks = await page
		.locator('[data-testid="overview-timeline-tick"]')
		.evaluateAll((elements) =>
			elements.map((element) => ({
				x: Number(element.getAttribute('x1')),
				major: element.getAttribute('data-major') === 'true'
			}))
		);
	expect(ticks).toHaveLength(49);
	const majorTicks = ticks.filter((tick) => tick.major);
	expect(majorTicks).toHaveLength(25);
	expect(majorTicks[0].x).toBeCloseTo(0, 5);
	expect(majorTicks[majorTicks.length - 1].x).toBeCloseTo(1000, 5);
	for (let index = 0; index <= 24; index += 1) {
		const expected = (index / 24) * 1000;
		expect(
			majorTicks.some((tick) => Math.abs(tick.x - expected) < 0.01),
			`major tick at bucket boundary ${index} (x=${expected})`
		).toBe(true);
	}
	// Bars sit on the same bucket grid: centers match each bucket's midpoint.
	const barCenters = await trafficBars.evaluateAll((elements) =>
		elements.map((element) => {
			const x = Number(element.getAttribute('x'));
			const width = Number(element.getAttribute('width'));
			return x + width / 2;
		})
	);
	for (let index = 0; index < 24; index += 1) {
		expect(barCenters[index]).toBeCloseTo(((index + 0.5) / 24) * 1000, 1);
	}

	// Buttons cover the full timeline width: first/last touch the edges and widths sum to 100%.
	const svgBox = await root.locator('svg').boundingBox();
	 expect(svgBox, 'timeline svg box').not.toBeNull();
	if (!svgBox) return;
	const buttonBoxes = await buttons.evaluateAll((elements) =>
		elements.map((element) => {
			const box = element.getBoundingClientRect();
			return { left: box.left, right: box.right, width: box.width };
		})
	);
	const totalWidth = buttonBoxes.reduce((sum, box) => sum + box.width, 0);
	expect(Math.abs(totalWidth - svgBox.width)).toBeLessThanOrEqual(2);
	expect(Math.abs(buttonBoxes[0].left - svgBox.x)).toBeLessThanOrEqual(1.5);
	expect(
		Math.abs(buttonBoxes[buttonBoxes.length - 1].right - (svgBox.x + svgBox.width))
	).toBeLessThanOrEqual(1.5);
});

test('non-aligned 1h/24h/7d windows produce 13/25/8 buckets with narrower edge buckets', async ({
	page
}) => {
	test.setTimeout(180_000);
	const cases = [
		{ preset: '1h' as const, scenario: PEAK_1H_NONALIGNED, buckets: 13 },
		{ preset: '24h' as const, scenario: PEAK_24H_NONALIGNED, buckets: 25 },
		{ preset: '7d' as const, scenario: PEAK_7D_NONALIGNED, buckets: 8 }
	];
	await mockOverview(page, {
		'1h': PEAK_1H_NONALIGNED,
		'24h': PEAK_24H_NONALIGNED,
		'7d': PEAK_7D_NONALIGNED
	});

	for (const entry of cases) {
		await openDashboard(page, entry.preset, entry.buckets, false);
		const buttons = page.locator('[data-testid="overview-timeline-bucket"]');
		await expect(buttons).toHaveCount(entry.buckets);
		await expect(page.locator('[data-testid="overview-timeline-alert-bar"]')).toHaveCount(
			entry.buckets
		);
		await expect(page.locator('[data-testid="overview-timeline-traffic-bar"]')).toHaveCount(
			entry.buckets
		);

		const boxes = await buttons.evaluateAll((elements) =>
			elements.map((element) => {
				const box = element.getBoundingClientRect();
				return { left: box.left, right: box.right, width: box.width };
			})
		);
		const middle = boxes[Math.floor(entry.buckets / 2)];
		expect(boxes[0].width, `${entry.preset}: first partial bucket narrower`).toBeLessThan(
			middle.width
		);
		expect(
			boxes[entry.buckets - 1].width,
			`${entry.preset}: last partial bucket narrower`
		).toBeLessThan(middle.width);
		const totalWidth = boxes.reduce((sum, box) => sum + box.width, 0);
		const rootBox = await timelineRoot(page).boundingBox();
		expect(rootBox, `${entry.preset}: root box`).not.toBeNull();
		if (rootBox) {
			expect(Math.abs(totalWidth - rootBox.width)).toBeLessThanOrEqual(2);
			expect(Math.abs(boxes[0].left - rootBox.x)).toBeLessThanOrEqual(1.5);
			expect(
				Math.abs(boxes[boxes.length - 1].right - (rootBox.x + rootBox.width))
			).toBeLessThanOrEqual(1.5);
		}

		const ticks = page.locator('[data-testid="overview-timeline-tick"]');
		await expect(ticks.first()).toHaveAttribute('data-major', 'true');
		await expect(ticks.last()).toHaveAttribute('data-major', 'true');
		expect(Number(await ticks.first().getAttribute('x1'))).toBeCloseTo(0, 5);
		expect(Number(await ticks.last().getAttribute('x1'))).toBeCloseTo(1000, 5);

		const alertHeights = await barNumbers(page, 'overview-timeline-alert-bar');
		const trafficHeights = await barNumbers(page, 'overview-timeline-traffic-bar');
		const peak = alertHeights.findIndex((height) => height > 20);
		expect(peak, `${entry.preset}: single peak bucket`).toBeGreaterThanOrEqual(0);
		expect(alertHeights[peak]).toBeCloseTo(22, 5);
		expect(trafficHeights[peak]).toBeCloseTo(6, 5);
		expect(alertHeights.filter((height) => height > 0)).toHaveLength(1);
		expect(trafficHeights.filter((height) => height > 0)).toHaveLength(1);
		expect(entry.scenario.values.filter((value) => value.flows > 0)).toHaveLength(1);
	}
});

test('switching 1h/24h/7d updates the timeline data, bucket count and ticks', async ({ page }) => {
	test.setTimeout(180_000);
	const state = readState();
	await mockOverview(page, {
		'1h': PEAK_1H_ALIGNED,
		'24h': PEAK_24H_ALIGNED,
		'7d': PEAK_7D_ALIGNED
	});

	const root = timelineRoot(page);
	await openDashboard(page, '1h', 12, false);
	await expect(page.locator('[data-testid="overview-timeline-alert-bar"]')).toHaveCount(12);
	await expect(page.locator('[data-testid="overview-timeline-traffic-bar"]')).toHaveCount(12);
	await expect(page.locator('[data-testid="overview-timeline-bucket"]')).toHaveCount(12);
	expect((await barNumbers(page, 'overview-timeline-alert-bar')).filter((h) => h > 0)).toEqual([
		22
	]);
	await expect(root.locator('[data-testid="overview-timeline-summary"]')).toContainText(
		'峰值在 12-20 12:35'
	);

	const windowGroup = page.getByRole('group', { name: '时间窗口' });
	await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/overview' &&
				new URL(res.url()).searchParams.get('window') === '24h'
		),
		windowGroup.getByRole('button', { name: '24 小时' }).click()
	]);
	await expect(root).toHaveAttribute('data-bucket-count', '24');
	await expect(page.locator('[data-testid="overview-timeline-alert-bar"]')).toHaveCount(24);
	await expect(page.locator('[data-testid="overview-timeline-traffic-bar"]')).toHaveCount(24);
	await expect(page.locator('[data-testid="overview-timeline-bucket"]')).toHaveCount(24);
	expect((await barNumbers(page, 'overview-timeline-alert-bar')).filter((h) => h > 0)).toEqual([
		22
	]);
	const ticks24 = await page.locator('[data-testid="overview-timeline-tick"]').count();
	await expect(root.locator('[data-testid="overview-timeline-summary"]')).toContainText(
		'峰值在 12-20 19:00'
	);

	await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/overview' &&
				new URL(res.url()).searchParams.get('window') === '7d'
		),
		windowGroup.getByRole('button', { name: '7 天' }).click()
	]);
	await expect(page).toHaveURL(/[?&]window=7d(?:&|$)/);
	await expect(root).toHaveAttribute('data-bucket-count', '7');
	await expect(page.locator('[data-testid="overview-timeline-alert-bar"]')).toHaveCount(7);
	await expect(page.locator('[data-testid="overview-timeline-traffic-bar"]')).toHaveCount(7);
	await expect(page.locator('[data-testid="overview-timeline-bucket"]')).toHaveCount(7);
	expect((await barNumbers(page, 'overview-timeline-alert-bar')).filter((h) => h > 0)).toEqual([
		22
	]);
	await expect(root.locator('[data-testid="overview-timeline-summary"]')).toContainText(
		'峰值在 12-18 08:00'
	);
	const ticks7d = await page.locator('[data-testid="overview-timeline-tick"]').count();
	expect(ticks7d).not.toBe(ticks24);

	await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/overview' &&
				new URL(res.url()).searchParams.get('window') === '1h'
		),
		windowGroup.getByRole('button', { name: '1 小时' }).click()
	]);
	await expect(page).toHaveURL(/[?&]window=1h(?:&|$)/);
	await expect(root).toHaveAttribute('data-bucket-count', '12');
	await expect(page.locator('[data-testid="overview-timeline-bucket"]')).toHaveCount(12);
	expect((await barNumbers(page, 'overview-timeline-alert-bar')).filter((h) => h > 0)).toEqual([
		22
	]);

	// Direct URL loads for each preset keep the same counts.
	for (const [preset, count] of [
		['24h', 24],
		['7d', 7],
		['1h', 12]
	] as const) {
		await page.goto(`${state.open.url}/dashboard?window=${preset}`);
		await waitForTimeline(page, preset, { buckets: count, empty: false });
		await expect(page.locator('[data-testid="overview-timeline-alert-bar"]')).toHaveCount(count);
		await expect(page.locator('[data-testid="overview-timeline-traffic-bar"]')).toHaveCount(count);
		await expect(page.locator('[data-testid="overview-timeline-bucket"]')).toHaveCount(count);
	}
});

test('all-zero data and timeline-less filtered view render safe empty states', async ({ page }) => {
	test.setTimeout(150_000);
	const state = readState();
	const pageErrors: string[] = [];
	page.on('pageerror', (error) => pageErrors.push(error.message));
	await mockOverview(page, { '24h': EMPTY_24H });

	await openDashboard(page, '24h', 24, true);
	const root = timelineRoot(page);
	const alertBars = page.locator('[data-testid="overview-timeline-alert-bar"]');
	const trafficBars = page.locator('[data-testid="overview-timeline-traffic-bar"]');
	const buttons = page.locator('[data-testid="overview-timeline-bucket"]');
	await expect(alertBars).toHaveCount(24);
	await expect(trafficBars).toHaveCount(24);
	await expect(buttons).toHaveCount(24);
	await expect(page.locator('[data-testid="overview-timeline-alert-segment"]')).toHaveCount(0);

	expect(await barNumbers(page, 'overview-timeline-alert-bar')).toEqual(Array(24).fill(0));
	expect(await barNumbers(page, 'overview-timeline-traffic-bar')).toEqual(Array(24).fill(0));
	const positiveBars = await page
		.locator(
			'[data-testid="overview-timeline-alert-segment"], [data-testid="overview-timeline-traffic-bar"]'
		)
		.evaluateAll((elements) =>
			elements.filter((element) => {
				const height = Number(element.getAttribute('height'));
				return Number.isFinite(height) && height > 0;
			}).length
		);
	expect(positiveBars).toBe(0);

	for (const testId of [
		'overview-timeline-alert-baseline',
		'overview-timeline-traffic-baseline'
	]) {
		const line = page.locator(`[data-testid="${testId}"]`);
		const info = await line.evaluate((element) => {
			const box = element.getBoundingClientRect();
			const style = getComputedStyle(element);
			return { width: box.width, stroke: style.stroke, visibility: style.visibility };
		});
		expect(info.width, `${testId} visible in empty state`).toBeGreaterThan(20);
		expect(info.stroke).not.toBe('none');
		expect(info.visibility).not.toBe('hidden');
	}

	const summary = root.locator('[data-testid="overview-timeline-summary"]');
	await expect(summary).toContainText('时间分布（北京时间）：窗口内告警 0 条');
	await expect(summary).toContainText('无流量');
	await expect(summary).not.toContainText('暂无时间分布数据');
	await expect(buttons.first()).toHaveAttribute('aria-label', /告警 0 条/);
	await expect(buttons.first()).toHaveAttribute('aria-label', /0 条流记录/);
	await expect(buttons.first()).toHaveAttribute('aria-label', /北京时间/);

	// Buttons still exist for zero buckets and expose zero-valued tooltips.
	await buttons.first().focus();
	const tooltip = page.locator('[data-testid="overview-timeline-tooltip"]');
	await expect(tooltip).toBeVisible();
	await expect(tooltip).toContainText(/告警总数：\s*0/);
	await expect(tooltip).toContainText(/高危：\s*0/);
	await expect(tooltip).toContainText(/中危：\s*0/);
	await expect(tooltip).toContainText(/低危：\s*0/);
	await expect(tooltip).toContainText(/信息：\s*0/);
	await expect(tooltip).toContainText('0 B');
	await expect(tooltip).toContainText('0 条流记录');
	await page.keyboard.press('Escape');
	await expect(tooltip).toHaveCount(0);

	// Endpoints remain populated with Beijing time.
	await expect(root).toContainText('12-20 08:00');
	await expect(root).toContainText('12-21 08:00');

	// Filtered view passes timeline=null: zero buckets, no buttons, still safe.
	await page.goto(`${state.open.url}/dashboard?event_type=network_attack`);
	await waitForTimeline(page, '24h', { buckets: 0, empty: true });
	await expect(page.locator('[data-testid="overview-timeline-bucket"]')).toHaveCount(0);
	await expect(page.locator('[data-testid="overview-timeline-alert-bar"]')).toHaveCount(0);
	await expect(page.locator('[data-testid="overview-timeline-traffic-bar"]')).toHaveCount(0);
	await expect(
		page.locator('[data-testid="overview-timeline-summary"]')
	).toContainText('当前视图暂无时间分布数据');
	await expect(page.locator('[data-testid="overview-timeline-alert-segment"]')).toHaveCount(0);
	for (const testId of [
		'overview-timeline-alert-baseline',
		'overview-timeline-traffic-baseline'
	]) {
		const lineInfo = await page.locator(`[data-testid="${testId}"]`).evaluate((element) => {
			const box = element.getBoundingClientRect();
			const style = getComputedStyle(element);
			return {
				width: box.width,
				stroke: style.stroke,
				display: style.display,
				visibility: style.visibility
			};
		});
		expect(lineInfo.width, `${testId} baseline in filtered view`).toBeGreaterThan(20);
		expect(lineInfo.stroke).not.toBe('none');
		expect(lineInfo.display).not.toBe('none');
		expect(lineInfo.visibility).not.toBe('hidden');
	}
	expect(pageErrors).toEqual([]);
});

test('tooltip, keyboard focus, Escape and screen-reader summary follow the bucket', async ({
	page
}) => {
	test.setTimeout(150_000);
	await mockOverview(page, { '24h': PEAKS_24H });
	await openDashboard(page, '24h', 24, false);

	const root = timelineRoot(page);
	const buttons = page.locator('[data-testid="overview-timeline-bucket"]');
	const tooltip = page.locator('[data-testid="overview-timeline-tooltip"]');
	const activeBand = page.locator('[data-testid="overview-timeline-active-band"]');
	await expect(buttons).toHaveCount(24);

	expect(await root.evaluate((element) => element.hasAttribute('aria-hidden'))).toBe(false);
	await expect(root).toHaveAttribute('role', 'group');
	await expect(root).toHaveAttribute('aria-label', '时间分布');
	await expect(root.locator('svg')).toHaveAttribute('aria-hidden', 'true');

	const labels = await buttons.evaluateAll((elements) =>
		elements.map((element) => element.getAttribute('aria-label') ?? '')
	);
	for (const label of labels) {
		expect(label).toContain('北京时间');
		expect(label).toContain('告警');
		expect(label).toContain('流量');
		expect(label).toMatch(/\d{2}-\d{2} \d{2}:\d{2} – \d{2}-\d{2} \d{2}:\d{2}（北京时间）/);
	}
	await expect(buttons.nth(17)).toHaveAttribute(
		'aria-label',
		'12-21 01:00 – 12-21 02:00（北京时间）：告警 120 条（高危 60，中危 30，低危 20，信息 10）；流量 5.0 MiB（5,000 条流记录）'
	);

	// Hover shows the tooltip with Beijing range, four severities, bytes and flows.
	await buttons.nth(17).hover();
	await expect(tooltip).toBeVisible();
	await expect(tooltip).toHaveAttribute('role', 'tooltip');
	await expect(tooltip).toHaveAttribute('id', 'overview-timeline-tooltip');
	await expect(buttons.nth(17)).toHaveAttribute(
		'aria-describedby',
		'overview-timeline-tooltip'
	);
	expect(
		await buttons.nth(0).evaluate((element) => element.getAttribute('aria-describedby'))
	).toBeNull();
	await expect(tooltip).toContainText('12-21 01:00 – 12-21 02:00（北京时间）');
	await expect(tooltip).toContainText('告警总数：');
	await expect(tooltip).toContainText('120');
	await expect(tooltip).toContainText('高危：');
	await expect(tooltip).toContainText('60');
	await expect(tooltip).toContainText('中危：');
	await expect(tooltip).toContainText('30');
	await expect(tooltip).toContainText('低危：');
	await expect(tooltip).toContainText('20');
	await expect(tooltip).toContainText('信息：');
	await expect(tooltip).toContainText('10');
	await expect(tooltip).toContainText('5.0 MiB');
	await expect(tooltip).toContainText('5,000 条流记录');
	await expect(activeBand).toBeVisible();
	const bandWidth = Number(await activeBand.getAttribute('width'));
	expect(bandWidth).toBeGreaterThan(0);
	expect(bandWidth).toBeLessThan(100);

	// Tooltip sits below the endpoint time row and centers on the bucket.
	const placement = await page.evaluate(() => {
		const root = document.querySelector('[data-testid="overview-timeline"]');
		if (!root) throw new Error('timeline missing');
		const tooltip = root.querySelector('[data-testid="overview-timeline-tooltip"]');
		const endpoints = root.querySelector(':scope > div.mt-1.flex');
		const bucket = root.querySelector(
			'[data-testid="overview-timeline-bucket"][data-bucket-index="17"]'
		);
		if (!tooltip || !endpoints || !bucket) throw new Error('tooltip placement elements missing');
		const tooltipBox = tooltip.getBoundingClientRect();
		const endpointBox = endpoints.getBoundingClientRect();
		const rootBox = root.getBoundingClientRect();
		const bucketBox = bucket.getBoundingClientRect();
		return {
			tooltip: {
				left: tooltipBox.left,
				right: tooltipBox.right,
				top: tooltipBox.top,
				center: (tooltipBox.left + tooltipBox.right) / 2
			},
			endpointBottom: endpointBox.bottom,
			root: { left: rootBox.left, right: rootBox.right },
			bucketCenter: (bucketBox.left + bucketBox.right) / 2
		};
	});
	expect(placement.tooltip.top, 'tooltip below the endpoint row').toBeGreaterThanOrEqual(
		placement.endpointBottom - 1
	);
	expect(
		Math.abs(placement.tooltip.center - placement.bucketCenter),
		'tooltip centered on the bucket'
	).toBeLessThanOrEqual(2);
	expect(placement.tooltip.left).toBeGreaterThanOrEqual(placement.root.left - 1);
	expect(placement.tooltip.right).toBeLessThanOrEqual(placement.root.right + 1);

	// Edge buckets clamp to the timeline bounds instead of overflowing it.
	for (const edgeIndex of [0, 23]) {
		await buttons.nth(edgeIndex).hover();
		await expect(tooltip).toBeVisible();
		const edge = await page.evaluate(() => {
			const root = document.querySelector('[data-testid="overview-timeline"]');
			const tooltip = root?.querySelector('[data-testid="overview-timeline-tooltip"]');
			const endpoints = root?.querySelector(':scope > div.mt-1.flex');
			if (!root || !tooltip || !endpoints) return null;
			const tooltipBox = tooltip.getBoundingClientRect();
			const endpointBox = endpoints.getBoundingClientRect();
			const rootBox = root.getBoundingClientRect();
			return {
				left: tooltipBox.left,
				right: tooltipBox.right,
				top: tooltipBox.top,
				rootLeft: rootBox.left,
				rootRight: rootBox.right,
				endpointBottom: endpointBox.bottom
			};
		});
		expect(edge, `edge bucket ${edgeIndex}: tooltip box`).not.toBeNull();
		if (edge) {
			expect(edge.left, `edge bucket ${edgeIndex}: left clamp`).toBeGreaterThanOrEqual(
				edge.rootLeft - 1
			);
			expect(edge.right, `edge bucket ${edgeIndex}: right clamp`).toBeLessThanOrEqual(
				edge.rootRight + 1
			);
			expect(edge.top, `edge bucket ${edgeIndex}: below endpoints`).toBeGreaterThanOrEqual(
				edge.endpointBottom - 1
			);
		}
	}

	// Hover leave closes the tooltip (the hovered button was not focused).
	await page.mouse.move(4, 4);
	await expect(tooltip).toHaveCount(0);
	await expect(activeBand).toHaveCount(0);
	expect(
		await buttons.nth(17).evaluate((element) => element.getAttribute('aria-describedby'))
	).toBeNull();

	// Click focuses the bucket, so moving the mouse away keeps it open.
	await buttons.nth(17).click();
	await expect(tooltip).toBeVisible();
	await expect(buttons.nth(17)).toHaveAttribute(
		'aria-describedby',
		'overview-timeline-tooltip'
	);
	await page.mouse.move(4, 4);
	await expect(tooltip, 'click + mouseleave keeps the tooltip open while focused').toBeVisible();
	await expect(activeBand).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(tooltip).toHaveCount(0);
	await expect(activeBand).toHaveCount(0);
	expect(
		await buttons.nth(17).evaluate((element) => element.getAttribute('aria-describedby'))
	).toBeNull();

	// Buttons are keyboard focusable; Tab moves focus and updates the tooltip.
	await buttons.nth(16).focus();
	await expect(tooltip).toBeVisible();
	expect(await page.evaluate(() => document.activeElement?.getAttribute('data-bucket-index'))).toBe(
		'16'
	);
	await page.keyboard.press('Tab');
	await expect.poll(() =>
		page.evaluate(() => document.activeElement?.getAttribute('data-bucket-index'))
	).toBe('17');
	await expect(tooltip).toBeVisible();
	await expect(tooltip).toContainText('12-21 01:00 – 12-21 02:00（北京时间）');
	await expect(tooltip).toContainText('120');

	// Escape closes while focus stays; blur also closes.
	await page.keyboard.press('Escape');
	await expect(tooltip).toHaveCount(0);
	await page.evaluate(() => {
		if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
	});
	await buttons.nth(17).focus();
	await expect(tooltip).toBeVisible();
	await page.evaluate(() => {
		if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
	});
	await expect(tooltip).toHaveCount(0);

	// Screen-reader summary carries totals and peak Beijing time.
	const summary = root.locator('[data-testid="overview-timeline-summary"]');
	await expect(summary).toContainText('时间分布（北京时间）：窗口内告警 145 条');
	await expect(summary).toContainText('窗口内告警 145 条');
	await expect(summary).toContainText('峰值在 12-21 01:00（120 条）');
	await expect(summary).toContainText('6,001 条流记录');
	await expect(summary).toContainText('峰值在 12-21 01:00（5,000 条流记录）');
	await expect(root).toContainText('12-20 08:00');
	await expect(root).toContainText('12-21 08:00');
});

test('unknown severities render a neutral other segment and tooltip row', async ({ page }) => {
	test.setTimeout(120_000);
	await mockOverview(page, { '24h': OTHER_24H });
	await openDashboard(page, '24h', 24, false);

	const root = timelineRoot(page);
	const bars = page.locator('[data-testid="overview-timeline-alert-bar"]');
	const buttons = page.locator('[data-testid="overview-timeline-bucket"]');
	const tooltip = page.locator('[data-testid="overview-timeline-tooltip"]');
	await expect(bars.nth(5)).toHaveAttribute('data-total', '5');
	await expect(bars.nth(9)).toHaveAttribute('data-total', '2');
	await expect(buttons.nth(5)).toHaveAttribute(
		'aria-label',
		'12-20 13:00 – 12-20 14:00（北京时间）：告警 5 条（高危 1，中危 1，低危 0，信息 0，其他级别 3）；流量 2.0 KiB（4 条流记录）'
	);
	await expect(buttons.nth(9)).toHaveAttribute('aria-label', /其他级别 2/);

	const partial = bars.nth(5).locator('[data-testid="overview-timeline-alert-segment"]');
	await expect(partial).toHaveCount(3);
	const partialInfo = await partial.evaluateAll((elements) =>
		elements.map((element) => ({
			severity: element.getAttribute('data-severity'),
			height: Number(element.getAttribute('data-height')),
			y: Number(element.getAttribute('y')),
			fill: element.getAttribute('fill')
		}))
	);
	expect(partialInfo.map((segment) => segment.severity)).toEqual(['1', '2', 'other']);
	expect(partialInfo[2].fill).toBe('var(--color-ink-4)');
	expect(partialInfo[2].height).toBeGreaterThan(0);
	expect(partialInfo[2].y).toBeCloseTo(0, 1);
	const barHeight = Number(await bars.nth(5).getAttribute('data-height'));
	const segmentSum = partialInfo.reduce((sum, segment) => sum + segment.height, 0);
	expect(Math.abs(segmentSum - barHeight), 'partial other segment heights sum to bar height').toBeLessThanOrEqual(0.05);
	const otherComputedFill = await partial
		.nth(2)
		.evaluate((element) => getComputedStyle(element).fill);
	expect(otherComputedFill).toMatch(/^rgb\(|^color\(/);
	expect(otherComputedFill).not.toBe('none');

	const allUnknown = bars.nth(9).locator('[data-testid="overview-timeline-alert-segment"]');
	await expect(allUnknown).toHaveCount(1);
	await expect(allUnknown.first()).toHaveAttribute('data-severity', 'other');
	const allUnknownHeight = Number(await allUnknown.first().getAttribute('data-height'));
	const allUnknownBarHeight = Number(await bars.nth(9).getAttribute('data-height'));
	expect(allUnknownBarHeight).toBeCloseTo(8.8, 1);
	expect(allUnknownHeight).toBeCloseTo(allUnknownBarHeight, 1);

	await buttons.nth(5).hover();
	await expect(tooltip).toBeVisible();
	await expect(tooltip).toContainText(/告警总数：\s*5/);
	await expect(tooltip).toContainText('其他级别');
	await expect(tooltip).toContainText(/其他级别：\s*3/);
	await expect(tooltip).toContainText('2.0 KiB');
	await expect(tooltip).toContainText('4 条流记录');
	const summary = root.locator('[data-testid="overview-timeline-summary"]');
	await expect(summary).toContainText('时间分布（北京时间）：窗口内告警 7 条');
	await expect(summary).toContainText('峰值在 12-20 13:00（5 条）');
});

test('dark/light themes resolve distinct signal fills and keep bars and axes visible', async ({
	page
}) => {
	test.setTimeout(150_000);
	await mockOverview(page, { '24h': PEAKS_24H });
	await openDashboard(page, '24h', 24, false);

	const computed = new Map<
		Theme,
		{ fills: string[]; strokes: string[]; boxes: Array<{ width: number; height: number }> }
	>();
	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		await settleLayout(page);
		const result = await page.evaluate(() => {
			const root = document.querySelector('[data-testid="overview-timeline"]');
			if (!root) throw new Error('overview timeline missing');
			const peak = root.querySelector(
				'[data-testid="overview-timeline-alert-bar"][data-bucket-index="17"]'
			);
			if (!peak) throw new Error('peak alert bar missing');
			const segments = Array.from(
				peak.querySelectorAll('[data-testid="overview-timeline-alert-segment"]')
			).sort(
				(a, b) =>
					Number(a.getAttribute('data-severity')) - Number(b.getAttribute('data-severity'))
			);
			const traffic = root.querySelector(
				'[data-testid="overview-timeline-traffic-bar"][data-bucket-index="17"]'
			);
			if (!traffic) throw new Error('peak traffic bar missing');
			const alertBaseline = root.querySelector(
				'[data-testid="overview-timeline-alert-baseline"]'
			);
			const trafficBaseline = root.querySelector(
				'[data-testid="overview-timeline-traffic-baseline"]'
			);
			const majorTick = root.querySelector(
				'[data-testid="overview-timeline-tick"][data-major="true"]'
			);
			if (!alertBaseline || !trafficBaseline || !majorTick) {
				throw new Error('baseline or major tick missing');
			}
			const fills = [
				...segments.map((segment) => getComputedStyle(segment).fill),
				getComputedStyle(traffic).fill
			];
			const strokes = [alertBaseline, trafficBaseline, majorTick].map(
				(element) => getComputedStyle(element).stroke
			);
			const boxes = [...segments, traffic].map((element) => {
				const box = element.getBoundingClientRect();
				return { width: box.width, height: box.height };
			});
			return { fills, strokes, boxes };
		});

		expect(result.fills, `${theme}: fills`).toHaveLength(5);
		for (const fill of result.fills) {
			expect(fill, `${theme}: computed fill`).toMatch(/^rgb\(|^color\(/);
			expect(fill).not.toBe('none');
			expect(fill).not.toContain('var(');
		}
		for (const stroke of result.strokes) {
			expect(stroke, `${theme}: computed stroke`).toMatch(/^rgb\(|^color\(/);
			expect(stroke).not.toBe('none');
		}
		for (const box of result.boxes) {
			expect(box.width, `${theme}: bar width visible`).toBeGreaterThan(0);
			expect(box.height, `${theme}: bar height visible`).toBeGreaterThan(0);
		}
		computed.set(theme, result);
	}

	const dark = computed.get('dark');
	const light = computed.get('light');
	expect(dark && light).toBeTruthy();
	if (!dark || !light) return;
	// Severity segments (indices 0..3) and traffic bar (index 4) change with theme.
	for (const index of [0, 1, 2, 3, 4]) {
		expect(
			dark.fills[index],
			`dark/light fill ${index} should change with theme`
		).not.toBe(light.fills[index]);
	}
	for (const [index, label] of ['alert baseline', 'traffic baseline', 'major tick'].entries()) {
		expect(
			dark.strokes[index],
			`dark/light ${label} stroke should change with theme`
		).not.toBe(light.strokes[index]);
	}
});

test('1440x900, 1080x1080 and 720x900 have no horizontal overflow and timeline fits its card', async ({
	page
}) => {
	test.setTimeout(180_000);
	await mockOverview(page, { '24h': PEAKS_24H });
	const state = readState();
	const pageErrors: string[] = [];
	const consoleErrors: string[] = [];
	page.on('pageerror', (error) => pageErrors.push(error.message));
	page.on('console', (message) => {
		if (message.type() === 'error') consoleErrors.push(message.text());
	});

	await page.goto(`${state.open.url}/dashboard?window=24h`);
	await waitForTimeline(page, '24h', { buckets: 24, empty: false });
	const buttons = page.locator('[data-testid="overview-timeline-bucket"]');
	const tooltip = page.locator('[data-testid="overview-timeline-tooltip"]');

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await settleLayout(page);
			const context = `${theme}/${viewport.width}x${viewport.height}`;

			const layout = await page.evaluate(() => {
				const root = document.querySelector('[data-testid="overview-timeline"]');
				const card = root?.closest('header');
				const svg = root?.querySelector('svg');
				if (!root || !card || !svg) return null;
				const rootBox = root.getBoundingClientRect();
				const cardBox = card.getBoundingClientRect();
				const svgBox = svg.getBoundingClientRect();
				const buttons = Array.from(
					root.querySelectorAll('[data-testid="overview-timeline-bucket"]')
				).map((element) => element.getBoundingClientRect());
				return {
					scrollWidth: document.documentElement.scrollWidth,
					innerWidth: window.innerWidth,
					root: {
						left: rootBox.left,
						right: rootBox.right,
						top: rootBox.top,
						bottom: rootBox.bottom,
						width: rootBox.width
					},
					card: { left: cardBox.left, right: cardBox.right },
					svg: { left: svgBox.left, right: svgBox.right, width: svgBox.width },
					buttonMinLeft: Math.min(...buttons.map((box) => box.left)),
					buttonMaxRight: Math.max(...buttons.map((box) => box.right))
				};
			});
			expect(layout, `${context}: timeline layout metrics`).not.toBeNull();
			if (!layout) continue;
			expect(
				layout.scrollWidth,
				`${context}: horizontal overflow (scrollWidth=${layout.scrollWidth}, innerWidth=${layout.innerWidth})`
			).toBeLessThanOrEqual(layout.innerWidth + 1);
			expect(layout.root.left, `${context}: timeline left inside card`).toBeGreaterThanOrEqual(
				layout.card.left - 1
			);
			expect(layout.root.right, `${context}: timeline right inside card`).toBeLessThanOrEqual(
				layout.card.right + 1
			);
			expect(layout.root.right, `${context}: timeline inside viewport`).toBeLessThanOrEqual(
				layout.innerWidth + 1
			);
			expect(layout.root.left).toBeGreaterThanOrEqual(-1);
			expect(layout.svg.width, `${context}: svg width`).toBeGreaterThan(50);
			expect(layout.buttonMinLeft).toBeGreaterThanOrEqual(layout.root.left - 1.5);
			expect(layout.buttonMaxRight).toBeLessThanOrEqual(layout.root.right + 1.5);

			// Tooltip must stay inside the viewport and not create horizontal overflow.
			await buttons.nth(17).focus();
			await expect(tooltip).toBeVisible();
			const tooltipLayout = await page.evaluate(() => {
				const root = document.querySelector('[data-testid="overview-timeline"]');
				const tooltip = document.querySelector('[data-testid="overview-timeline-tooltip"]');
				const endpoints = root?.querySelector(':scope > div.mt-1.flex');
				if (!root || !tooltip || !endpoints) return null;
				const box = tooltip.getBoundingClientRect();
				const endpointBox = endpoints.getBoundingClientRect();
				const rootBox = root.getBoundingClientRect();
				return {
					left: box.left,
					right: box.right,
					top: box.top,
					rootLeft: rootBox.left,
					rootRight: rootBox.right,
					endpointBottom: endpointBox.bottom,
					scrollWidth: document.documentElement.scrollWidth,
					innerWidth: window.innerWidth
				};
			});
			expect(tooltipLayout, `${context}: tooltip box`).not.toBeNull();
			if (tooltipLayout) {
				expect(tooltipLayout.left, `${context}: tooltip left`).toBeGreaterThanOrEqual(
					tooltipLayout.rootLeft - 1
				);
				expect(tooltipLayout.right, `${context}: tooltip right`).toBeLessThanOrEqual(
					tooltipLayout.rootRight + 1
				);
				expect(tooltipLayout.right, `${context}: tooltip inside viewport`).toBeLessThanOrEqual(
					tooltipLayout.innerWidth + 1
				);
				expect(tooltipLayout.top, `${context}: tooltip below endpoints`).toBeGreaterThanOrEqual(
					tooltipLayout.endpointBottom - 1
				);
				expect(
					tooltipLayout.scrollWidth,
					`${context}: tooltip causes horizontal overflow`
				).toBeLessThanOrEqual(tooltipLayout.innerWidth + 1);
			}
			await page.evaluate(() => {
				if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
			});
			await expect(tooltip).toHaveCount(0);
		}
	}

	if (consoleErrors.length > 0) {
		test.info().annotations.push({
			type: 'console-error',
			description: `${consoleErrors.length} console error(s): ${consoleErrors.slice(0, 3).join(' | ')}`
		});
	}
	expect(pageErrors).toEqual([]);
});

test('refresh keeps header controls and timeline geometry stable while busy in dark and light themes', async ({
	page
}) => {
	let releaseOverview: (() => void) | null = null;
	let holdNextOverview = false;
	const overviewGate = (): Promise<void> | null => {
		if (!holdNextOverview) return null;
		holdNextOverview = false;
		return new Promise<void>((resolve) => {
			releaseOverview = resolve;
		});
	};
	await mockOverview(page, { '24h': PEAKS_24H }, { gate: overviewGate });
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto(`${state.open.url}/dashboard?window=24h`);
	await waitForTimeline(page, '24h', { buckets: 24, empty: false });
	await waitForHeaderIdle(page);

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		await settleLayout(page);
		await waitForHeaderIdle(page);
		const refresh = page.locator('header.ov-panel button[aria-busy]');
		await expect(page.getByRole('button', { name: '刷新', exact: true })).toBeVisible();
		const idle = await readHeaderGeometry(page);

		holdNextOverview = true;
		await refresh.click();
		await expect(refresh).toHaveAttribute('aria-busy', 'true');
		await expect.poll(() => releaseOverview !== null, { timeout: 5000 }).toBe(true);
		await expect(refresh).toBeDisabled();
		await expect(page.getByRole('button', { name: '刷新中…', exact: true })).toBeVisible();
		await expect(page.getByRole('button', { name: '刷新', exact: true })).toHaveCount(0);
		const busy = await readHeaderGeometry(page);
		expectBoxClose(busy.refresh, idle.refresh, `${theme}: busy refresh`);
		expectBoxClose(busy.bigScreen, idle.bigScreen, `${theme}: busy big-screen`);
		expectBoxClose(busy.presetGroup, idle.presetGroup, `${theme}: busy preset group`);
		expectBoxClose(busy.auto, idle.auto, `${theme}: busy auto`);
		expectBoxClose(busy.timeline, idle.timeline, `${theme}: busy timeline`);

		const release = releaseOverview as (() => void) | null;
		releaseOverview = null;
		release?.();
		await expect(refresh).toHaveAttribute('aria-busy', 'false', { timeout: 10_000 });
		await expect(refresh).toBeEnabled();
		await expect(page.getByRole('button', { name: '刷新', exact: true })).toBeVisible();
		await expect(page.getByRole('button', { name: '刷新中…', exact: true })).toHaveCount(0);
		await settleLayout(page);
		const after = await readHeaderGeometry(page);
		expectBoxClose(after.refresh, idle.refresh, `${theme}: after refresh`);
		expectBoxClose(after.bigScreen, idle.bigScreen, `${theme}: after big-screen`);
		expectBoxClose(after.presetGroup, idle.presetGroup, `${theme}: after preset group`);
		expectBoxClose(after.auto, idle.auto, `${theme}: after auto`);
		expectBoxClose(after.timeline, idle.timeline, `${theme}: after timeline`);
	}
});

test('selected preset button paints primary borders above neighbors and wins right-edge hit tests', async ({
	page
}) => {
	await mockOverview(page, {
		'1h': PEAK_1H_ALIGNED,
		'24h': PEAKS_24H,
		'7d': PEAK_7D_ALIGNED
	});
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto(`${state.open.url}/dashboard?window=24h`);
	await waitForTimeline(page, '24h', { buckets: 24, empty: false });
	await waitForHeaderIdle(page);

	const presets: Array<{ preset: Preset; label: string; buckets: number }> = [
		{ preset: '1h', label: '1 小时', buckets: 12 },
		{ preset: '24h', label: '24 小时', buckets: 24 },
		{ preset: '7d', label: '7 天', buckets: 7 }
	];
	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		await settleLayout(page);
		const primary = await page.evaluate(() => {
			const probe = document.createElement('span');
			probe.style.color = 'var(--color-primary)';
			document.body.appendChild(probe);
			const color = getComputedStyle(probe).color;
			probe.remove();
			return color;
		});
		const buttons = page.locator(
			'header.ov-panel [role="group"][aria-label="时间窗口"] button'
		);
		const baselineWidths = await buttons.evaluateAll((elements) =>
			elements.map((element) => element.getBoundingClientRect().width)
		);
		for (const { preset, label, buckets } of presets) {
			const target = page.getByRole('button', { name: label, exact: true });
			if ((await target.getAttribute('aria-pressed')) !== 'true') await target.click();
			await waitForTimeline(page, preset, { buckets, empty: false });
			await waitForHeaderIdle(page);
			await expect(target).toHaveAttribute('aria-pressed', 'true');
			await settleLayout(page);
			// Border colors transition-colors; wait until the selected border settles on primary.
			await expect
				.poll(
					async () =>
						await target.evaluate((element) => {
							const style = getComputedStyle(element);
							return [
								style.borderTopColor,
								style.borderRightColor,
								style.borderBottomColor,
								style.borderLeftColor
							];
						}),
					{ timeout: 3000 }
				)
				.toEqual([primary, primary, primary, primary]);

			const widths = await buttons.evaluateAll((elements) =>
				elements.map((element) => element.getBoundingClientRect().width)
			);
			widths.forEach((width, index) => {
				expect(
					Math.abs(width - baselineWidths[index]),
					`${theme} ${preset}: button ${index} width (${width} vs ${baselineWidths[index]})`
				).toBeLessThanOrEqual(0.5);
			});

			const info = await target.evaluate((element, expectedPrimary) => {
				const selected = element as HTMLElement;
				const style = getComputedStyle(selected);
				const rect = selected.getBoundingClientRect();
				const midY = rect.top + rect.height / 2;
				const hit = document.elementFromPoint(rect.right - 0.5, midY);
				const group = selected.parentElement;
				const other = group
					? ([...group.querySelectorAll('button')].find((button) => button !== selected) ?? null)
					: null;
				const otherStyle = other ? getComputedStyle(other) : null;
				return {
					borderWidths: [
						style.borderTopWidth,
						style.borderRightWidth,
						style.borderBottomWidth,
						style.borderLeftWidth
					],
					borderColors: [
						style.borderTopColor,
						style.borderRightColor,
						style.borderBottomColor,
						style.borderLeftColor
					],
					neighborColors: otherStyle
						? [
								otherStyle.borderTopColor,
								otherStyle.borderRightColor,
								otherStyle.borderBottomColor,
								otherStyle.borderLeftColor
							]
						: [],
					hitIsSelected: hit === selected || (hit !== null && selected.contains(hit)),
					hitText: hit ? (hit.textContent ?? '').trim() : null,
					expectedPrimary
				};
			}, primary);

			expect(info.borderWidths, `${theme} ${preset}: border widths`).toEqual([
				'1px',
				'1px',
				'1px',
				'1px'
			]);
			for (const color of info.borderColors) {
				expect(color, `${theme} ${preset}: border color`).toBe(primary);
				expect(color, `${theme} ${preset}: border color matches expectation`).toBe(
					info.expectedPrimary
				);
			}
			for (const color of info.neighborColors) {
				expect(color, `${theme} ${preset}: unselected border differs`).not.toBe(primary);
			}
			expect(info.hitIsSelected, `${theme} ${preset}: right-edge hit`).toBe(true);
			expect(info.hitText, `${theme} ${preset}: right-edge hit text`).toBe(label);

			if (preset === '24h') {
				// Keyboard focus uses an inset outline so the selected border stays intact.
				await target.focus();
				await page.keyboard.press('Tab');
				const adjacent = page.getByRole('button', { name: '7 天', exact: true });
				await expect(adjacent).toBeFocused();
				const focusState = await adjacent.evaluate((element) => {
					const style = getComputedStyle(element);
					const selectedElement = document.querySelector(
						'header.ov-panel [role="group"][aria-label="时间窗口"] button[aria-pressed="true"]'
					);
					const selectedStyle = selectedElement ? getComputedStyle(selectedElement) : null;
					const selectedRect = selectedElement?.getBoundingClientRect();
					const hit = selectedRect
						? document.elementFromPoint(
								selectedRect.right - 0.5,
								selectedRect.top + selectedRect.height / 2
							)
						: null;
					return {
						outlineWidth: style.outlineWidth,
						outlineStyle: style.outlineStyle,
						outlineOffset: style.outlineOffset,
						selectedBorderColors: selectedStyle
							? [
									selectedStyle.borderTopColor,
									selectedStyle.borderRightColor,
									selectedStyle.borderBottomColor,
									selectedStyle.borderLeftColor
								]
							: [],
						selectedHit:
							hit !== null &&
							selectedElement !== null &&
							(hit === selectedElement || selectedElement.contains(hit))
					};
				});
				expect(focusState.outlineStyle, `${theme}: focused neighbor outline style`).toBe(
					'solid'
				);
				expect(focusState.outlineWidth, `${theme}: focused neighbor outline width`).toBe('2px');
				expect(focusState.outlineOffset, `${theme}: focused neighbor outline offset`).toBe(
					'-2px'
				);
				expect(
					focusState.selectedBorderColors,
					`${theme}: selected borders remain primary while neighbor is focused`
				).toEqual([primary, primary, primary, primary]);
				expect(
					focusState.selectedHit,
					`${theme}: selected right edge hit while neighbor is focused`
				).toBe(true);
				await page.evaluate(() => {
					if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
				});
			}
		}
	}
});

test('preset and auto-refresh toggles keep header control widths stable', async ({ page }) => {
	await mockOverview(page, {
		'1h': PEAK_1H_ALIGNED,
		'24h': PEAKS_24H,
		'7d': PEAK_7D_ALIGNED
	});
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto(`${state.open.url}/dashboard?window=24h`);
	await waitForTimeline(page, '24h', { buckets: 24, empty: false });
	await waitForHeaderIdle(page);
	const baseline = await readHeaderGeometry(page);

	for (const { preset, label, buckets } of [
		{ preset: '1h' as Preset, label: '1 小时', buckets: 12 },
		{ preset: '7d' as Preset, label: '7 天', buckets: 7 },
		{ preset: '24h' as Preset, label: '24 小时', buckets: 24 }
	]) {
		const target = page.getByRole('button', { name: label, exact: true });
		if ((await target.getAttribute('aria-pressed')) !== 'true') await target.click();
		await waitForTimeline(page, preset, { buckets, empty: false });
		await waitForHeaderIdle(page);
		await settleLayout(page);
		expectControlWidthsClose(await readHeaderGeometry(page), baseline, `switch ${preset}`);
	}

	const auto = page.locator('header.ov-panel button').filter({ hasText: '自动 60s' });
	const pressedBefore = await auto.getAttribute('aria-pressed');
	await auto.click();
	await expect(auto).toHaveAttribute(
		'aria-pressed',
		pressedBefore === 'true' ? 'false' : 'true'
	);
	await settleLayout(page);
	expectControlWidthsClose(await readHeaderGeometry(page), baseline, 'auto toggled');
	await auto.click();
	await expect(auto).toHaveAttribute('aria-pressed', pressedBefore ?? 'true');
	await settleLayout(page);
	expectControlWidthsClose(await readHeaderGeometry(page), baseline, 'auto restored');
});

const SHOTS_DIR = process.env.SENTINEL_TIMELINE_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture overview timeline screenshots across viewports and themes', async ({ page }) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const state = readState();

		async function install(scenarios: Partial<Record<Preset, Scenario>>): Promise<void> {
			await page.unroute('**/api/v1/overview**');
			await mockOverview(page, scenarios);
		}

		async function capture(options: {
			file: string;
			preset: Preset;
			scenario: Scenario;
			viewport: { width: number; height: number };
			theme: Theme;
			activateBucket?: number;
		}): Promise<void> {
			await install({ [options.preset]: options.scenario });
			await page.setViewportSize(options.viewport);
			const bucketCount = options.scenario.values.length;
			await page.goto(`${state.open.url}/dashboard?window=${options.preset}`);
			await waitForTimeline(page, options.preset, {
				buckets: bucketCount,
				empty: options.scenario === EMPTY_24H
			});
			await ensureTheme(page, options.theme);
			await settleLayout(page);
			if (options.activateBucket !== undefined) {
				const bucket = page.locator(
					`[data-testid="overview-timeline-bucket"][data-bucket-index="${options.activateBucket}"]`
				);
				await bucket.focus();
				await expect(page.locator('[data-testid="overview-timeline-tooltip"]')).toBeVisible();
				await settleLayout(page);
			}
			await page.evaluate(() => window.scrollTo(0, 0));
			const filePath = path.join(SHOTS_DIR, options.file);
			await page.screenshot({ path: filePath, fullPage: true });
			console.log(`[timeline-shots] ${filePath}`);
		}

		const desktop = { width: 1440, height: 900 };
		const square = { width: 1080, height: 1080 };
		const narrow = { width: 720, height: 900 };

		await capture({
			file: 'dark-1440x900-24h-peaks.png',
			preset: '24h',
			scenario: PEAKS_24H,
			viewport: desktop,
			theme: 'dark'
		});
		await capture({
			file: 'light-1440x900-24h-peaks.png',
			preset: '24h',
			scenario: PEAKS_24H,
			viewport: desktop,
			theme: 'light'
		});
		await capture({
			file: 'dark-1080x1080-1h-peak.png',
			preset: '1h',
			scenario: PEAK_1H_ALIGNED,
			viewport: square,
			theme: 'dark'
		});
		await capture({
			file: 'light-1080x1080-1h-peak.png',
			preset: '1h',
			scenario: PEAK_1H_ALIGNED,
			viewport: square,
			theme: 'light'
		});
		await capture({
			file: 'dark-720x900-24h-empty.png',
			preset: '24h',
			scenario: EMPTY_24H,
			viewport: narrow,
			theme: 'dark'
		});
		await capture({
			file: 'light-720x900-24h-empty.png',
			preset: '24h',
			scenario: EMPTY_24H,
			viewport: narrow,
			theme: 'light'
		});
		await capture({
			file: 'dark-1440x900-24h-tooltip.png',
			preset: '24h',
			scenario: PEAKS_24H,
			viewport: desktop,
			theme: 'dark',
			activateBucket: 17
		});
		await capture({
			file: 'light-720x900-7d.png',
			preset: '7d',
			scenario: PEAK_7D_ALIGNED,
			viewport: narrow,
			theme: 'light'
		});

		for (const name of [
			'dark-1440x900-24h-peaks.png',
			'light-1440x900-24h-peaks.png',
			'dark-1080x1080-1h-peak.png',
			'light-1080x1080-1h-peak.png',
			'dark-720x900-24h-empty.png',
			'light-720x900-24h-empty.png',
			'dark-1440x900-24h-tooltip.png',
			'light-720x900-7d.png'
		]) {
			const filePath = path.join(SHOTS_DIR, name);
			expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
			expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
		}
	});
}
