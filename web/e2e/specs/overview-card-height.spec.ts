import { expect, test, type Locator, type Page, type Route } from '@playwright/test';

import { readState } from '../state';

const VIEWPORTS = [
	{ width: 1440, height: 900 },
	{ width: 1080, height: 1080 },
	{ width: 1024, height: 900 },
	{ width: 720, height: 900 }
] as const;

// Tailwind's default `lg` breakpoint: below this the overview grid stacks to one column.
const SIDE_BY_SIDE_MIN_WIDTH = 1024;

const THEMES = ['dark', 'light'] as const;

const RULES_STATUS = {
	enabled: false,
	current_version: null,
	rules: 0,
	consecutive_failures: 0,
	last_error: null,
	last_update: null,
	next_retry: null,
	next_scheduled: null,
	sources: [],
	task: null
};

const RULES_WITH_SOURCES = {
	...RULES_STATUS,
	enabled: true,
	current_version: '20261220T010000Z',
	rules: 12345,
	last_update: {
		added: 1,
		at: '2026-12-20T01:00:00Z',
		changed: 0,
		message: 'rules updated',
		removed: 0,
		rules: 12345,
		status: 'success',
		version: '20261220T010000Z'
	},
	sources: [
		{
			consecutive_failures: 0,
			enabled: true,
			format: 'rules',
			last_success: '2026-12-20T01:00:00Z',
			message: null,
			name: 'et/open',
			next_retry: null,
			rules: 5000,
			status: 'success',
			url: 'https://example.test/et.rules'
		},
		{
			consecutive_failures: 2,
			enabled: true,
			format: 'feodo-csv',
			last_success: '2026-12-19T01:00:00Z',
			message: null,
			name: 'abuse.ch/feodotracker',
			next_retry: null,
			rules: 800,
			status: 'cached',
			url: 'https://example.test/feodo.csv'
		},
		{
			consecutive_failures: 1,
			enabled: true,
			format: 'ip-list',
			last_success: null,
			message: null,
			name: 'ipsum',
			next_retry: null,
			rules: 400,
			status: 'failed',
			url: 'https://example.test/ipsum.txt'
		}
	]
};

interface RecentHighRow {
	alert_id: string;
	dst_ip: string;
	dst_port: number;
	event_type: string;
	proto: string;
	severity: number;
	signature: string;
	signature_zh: string | null;
	src_ip: string;
	src_port: number;
	status: string;
	ts: string;
}

interface Box {
	top: number;
	bottom: number;
	left: number;
	right: number;
	width: number;
	height: number;
}

function recentHighRows(count: number): RecentHighRow[] {
	const statuses = ['open', 'acknowledged', 'closed', 'false_positive'];
	return Array.from({ length: count }, (_, index) => ({
		alert_id: `900719925474${String(993 + index).padStart(4, '0')}`,
		ts: new Date(Date.now() - index * 45_000).toISOString(),
		severity: 1,
		signature: `ET EXPLOIT Possible Remote Code Execution Attempt Against Public Facing Gateway ${index + 1}`,
		signature_zh: `E2E 高危漏洞利用 ${index + 1}`,
		event_type: 'network_attack',
		status: statuses[index % statuses.length],
		src_ip: '10.0.0.5',
		src_port: 40000 + index,
		dst_ip: '10.0.0.10',
		dst_port: 443,
		proto: 'TCP'
	}));
}

async function mockRules(
	page: Page,
	status: Record<string, unknown> = RULES_STATUS
): Promise<void> {
	await page.route('**/api/v1/rules**', async (route) => {
		if (new URL(route.request().url()).pathname !== '/api/v1/rules') {
			await route.continue();
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(status)
		});
	});
}

async function mockOverviewRecentHigh(page: Page, rows: RecentHighRow[]): Promise<void> {
	await page.route('**/api/v1/overview**', async (route: Route) => {
		if (new URL(route.request().url()).pathname !== '/api/v1/overview') {
			await route.continue();
			return;
		}
		const response = await route.fetch();
		expect(response.status(), `GET ${route.request().url()}`).toBe(200);
		const payload = (await response.json()) as Record<string, unknown> & {
			alerts?: Record<string, unknown>;
		};
		if (!payload.alerts || typeof payload.alerts !== 'object') {
			throw new Error('overview response is missing alerts');
		}
		payload.alerts.recent_high = rows;
		payload.alerts.compromised_hosts ??= 0;
		await route.fulfill({ response, json: payload });
	});
}

async function ensureTheme(page: Page, theme: 'dark' | 'light'): Promise<void> {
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

async function boxOf(locator: Locator): Promise<Box> {
	return await locator.evaluate((element) => {
		const rect = element.getBoundingClientRect();
		return {
			top: rect.top,
			bottom: rect.bottom,
			left: rect.left,
			right: rect.right,
			width: rect.width,
			height: rect.height
		};
	});
}

async function assertNoPageOverflow(page: Page, context: string): Promise<void> {
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		metrics.scrollWidth,
		`${context}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

async function assertCardFits(card: Locator, context: string): Promise<void> {
	const metrics = await card.evaluate((element) => ({
		scrollWidth: element.scrollWidth,
		clientWidth: element.clientWidth
	}));
	expect(
		metrics.scrollWidth,
		`${context}: card content overflows its width (${metrics.scrollWidth} > ${metrics.clientWidth})`
	).toBeLessThanOrEqual(metrics.clientWidth + 1);
}

async function assertCardHeights(
	left: Locator,
	right: Locator,
	viewport: (typeof VIEWPORTS)[number],
	context: string
): Promise<void> {
	const [leftBox, rightBox] = await Promise.all([boxOf(left), boxOf(right)]);
	if (viewport.width >= SIDE_BY_SIDE_MIN_WIDTH) {
		expect(
			Math.abs(leftBox.top - rightBox.top),
			`${context}: cards should share a grid row`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(leftBox.height - rightBox.height),
			`${context}: card heights differ (left=${leftBox.height}, right=${rightBox.height})`
		).toBeLessThanOrEqual(1);
	} else {
		// Below lg the grid stacks to one column; each card keeps its own row height.
		expect(
			leftBox.bottom,
			`${context}: cards should stack vertically (left.bottom=${leftBox.bottom}, right.top=${rightBox.top})`
		).toBeLessThanOrEqual(rightBox.top + 1);
		expect(leftBox.width, `${context}: stacked card should fit the grid column`).toBeGreaterThan(0);
	}
}

async function waitForDashboard(
	page: Page,
	base: string,
	path: string,
	rulesReadyText = '尚未配置规则源'
): Promise<void> {
	await page.goto(`${base}${path}`);
	const left = page.locator('section[aria-label="最近告警"]');
	const right = page.locator('section[aria-label="规则与规则源"]');
	await expect(left).toBeVisible();
	await expect(right).toBeVisible();
	await expect(right.getByText(rulesReadyText)).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
}

test('empty recent-alert card matches rules height, centers its body and avoids horizontal scroll', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.open.url;

	await mockRules(page);
	await mockOverviewRecentHigh(page, []);
	await waitForDashboard(page, base, '/dashboard');

	const left = page.locator('section[aria-label="最近告警"]');
	const right = page.locator('section[aria-label="规则与规则源"]');
	await expect(left.getByText('窗口内没有告警')).toBeVisible();

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await settleLayout(page);
			const context = `empty/${theme}/${viewport.width}x${viewport.height}`;

			await assertCardHeights(left, right, viewport, context);
			await assertNoPageOverflow(page, context);
			await assertCardFits(left, context);

			const empty = await left.evaluate((section) => {
				const card = section.getBoundingClientRect();
				const body = Array.from(section.querySelectorAll('div')).find((element) =>
					element.textContent?.includes('窗口内没有告警')
				);
				if (!body) return null;
				const bodyRect = body.getBoundingClientRect();
				const childRects = Array.from(body.children).map((element) =>
					element.getBoundingClientRect()
				);
				const contentTop = Math.min(...childRects.map((rect) => rect.top));
				const contentBottom = Math.max(...childRects.map((rect) => rect.bottom));
				return {
					childCount: childRects.length,
					cardHeight: card.height,
					cardBottom: card.bottom,
					bodyHeight: bodyRect.height,
					bodyCenter: (bodyRect.top + bodyRect.bottom) / 2,
					bodyBottom: bodyRect.bottom,
					contentCenter: (contentTop + contentBottom) / 2
				};
			});
			expect(empty, `${context}: empty state body not found`).not.toBeNull();
			if (!empty) continue;
			expect(empty.childCount, `${context}: empty state children`).toBeGreaterThanOrEqual(2);
			const centeringOffset = Math.abs(empty.contentCenter - empty.bodyCenter);
			const centeringTolerance = Math.max(4, empty.bodyHeight * 0.03);
			expect(
				centeringOffset,
				`${context}: empty body content is not vertically centered (offset=${centeringOffset.toFixed(2)}px, tolerance=${centeringTolerance.toFixed(2)}px)`
			).toBeLessThanOrEqual(centeringTolerance);
			expect(
				Math.abs(empty.bodyBottom - empty.cardBottom),
				`${context}: empty body should fill the remaining card height`
			).toBeLessThanOrEqual(2);
		}
	}
});

test('populated 7d recent-alert card matches rules height and keeps the long list inside the card', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.open.url;
	const rows = recentHighRows(10);

	await mockRules(page);
	await mockOverviewRecentHigh(page, rows);
	await waitForDashboard(page, base, '/dashboard?window=7d');

	const left = page.locator('section[aria-label="最近告警"]');
	const right = page.locator('section[aria-label="规则与规则源"]');
	await expect(left.locator('ul > li')).toHaveCount(rows.length);

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await settleLayout(page);
			const context = `data-7d/${theme}/${viewport.width}x${viewport.height}`;

			await assertCardHeights(left, right, viewport, context);
			await assertNoPageOverflow(page, context);
			await assertCardFits(left, context);

			const list = await left.evaluate((section) => {
				const scroller = section.querySelector('div.overflow-x-auto');
				if (!scroller) return null;
				return {
					scrollWidth: scroller.scrollWidth,
					clientWidth: scroller.clientWidth,
					scrollHeight: scroller.scrollHeight,
					clientHeight: scroller.clientHeight,
					rows: section.querySelectorAll('ul > li').length
				};
			});
			expect(list, `${context}: table scroller not found`).not.toBeNull();
			if (!list) continue;
			expect(list.rows, `${context}: visible rows`).toBe(rows.length);
			expect(
				list.scrollWidth,
				`${context}: list overflows the card width (${list.scrollWidth} > ${list.clientWidth})`
			).toBeLessThanOrEqual(list.clientWidth + 1);
			expect(
				list.scrollHeight,
				`${context}: list is clipped instead of growing the card`
			).toBeLessThanOrEqual(list.clientHeight + 1);
		}
	}
});

test('rules taller than a one-row recent-alert card keep equal heights without clipping the list', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.open.url;
	const rows = recentHighRows(1);

	await mockRules(page, RULES_WITH_SOURCES);
	await mockOverviewRecentHigh(page, rows);
	await waitForDashboard(page, base, '/dashboard?window=7d', '通用威胁检测规则');

	const left = page.locator('section[aria-label="最近告警"]');
	const right = page.locator('section[aria-label="规则与规则源"]');
	await expect(left.locator('ul > li')).toHaveCount(rows.length);
	await expect(right.locator('ul > li')).toHaveCount(3);

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await settleLayout(page);
			const context = `data-1-row/${theme}/${viewport.width}x${viewport.height}`;

			await assertCardHeights(left, right, viewport, context);
			await assertNoPageOverflow(page, context);
			await assertCardFits(left, context);

			const list = await left.evaluate((section) => {
				const scroller = section.querySelector('div.overflow-x-auto');
				if (!scroller) return null;
				const cardRect = section.getBoundingClientRect();
				const scrollerRect = scroller.getBoundingClientRect();
				const rowRects = Array.from(section.querySelectorAll('ul > li')).map((element) =>
					element.getBoundingClientRect()
				);
				return {
					rows: rowRects.length,
					scrollWidth: scroller.scrollWidth,
					clientWidth: scroller.clientWidth,
					scrollHeight: scroller.scrollHeight,
					clientHeight: scroller.clientHeight,
					cardScrollHeight: section.scrollHeight,
					cardClientHeight: section.clientHeight,
					rowsInsideScroller: rowRects.every(
						(rect) =>
							rect.top >= scrollerRect.top - 1 && rect.bottom <= scrollerRect.bottom + 1
					),
					scrollerInsideCard:
						scrollerRect.top >= cardRect.top - 1 &&
						scrollerRect.bottom <= cardRect.bottom + 1
				};
			});
			expect(list, `${context}: table scroller not found`).not.toBeNull();
			if (!list) continue;
			expect(list.rows, `${context}: visible rows`).toBe(rows.length);
			expect(
				list.scrollWidth,
				`${context}: list overflows the card width (${list.scrollWidth} > ${list.clientWidth})`
			).toBeLessThanOrEqual(list.clientWidth + 1);
			expect(
				list.scrollHeight,
				`${context}: list overflows vertically (${list.scrollHeight} > ${list.clientHeight})`
			).toBeLessThanOrEqual(list.clientHeight + 1);
			expect(
				list.cardScrollHeight,
				`${context}: card content overflows vertically (${list.cardScrollHeight} > ${list.cardClientHeight})`
			).toBeLessThanOrEqual(list.cardClientHeight + 1);
			expect(list.rowsInsideScroller, `${context}: row is clipped outside the list scroller`).toBe(
				true
			);
			expect(list.scrollerInsideCard, `${context}: list scroller is clipped outside the card`).toBe(
				true
			);
		}
	}
});
