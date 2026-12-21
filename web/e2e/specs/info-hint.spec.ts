import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Locator, type Page, type Route } from '@playwright/test';

import { selectSettingsTab } from '../flows';
import { readState } from '../state';

const DEFAULT_SERVERS = ['ntp.aliyun.com', 'ntp.tencent.com', 'cn.pool.ntp.org'];

const SYNCED_STATUS = {
	service: 'systemd-timesyncd',
	available: true,
	active: true,
	synchronized: true,
	server: 'ntp.aliyun.com',
	server_address: '203.0.113.10',
	offset_ms: 52.094,
	last_sync: '2026-12-20T01:02:03Z',
	managed: true,
	message: null
};

const CONFIG_HELP =
	'更改先保存为草稿（PATCH /api/v1/settings），再到“应用与版本”页应用到主机；NTP 无认证，可被欺骗，建议使用可信服务器。';
const SERVER_HELP = '主机名、IPv4 或 IPv6 地址（不允许方括号、端口或 %zone）。';

const THEMES = ['dark', 'light'] as const;
const SHOT_VIEWPORTS = [
	{ width: 1440, height: 900 },
	{ width: 720, height: 900 },
	{ width: 320, height: 720 }
] as const;

type Theme = (typeof THEMES)[number];

function titleHint(page: Page): Locator {
	return page.getByRole('button', { name: '查看「NTP 服务器配置」说明' });
}

function serverHint(page: Page, index = 0): Locator {
	return page.getByRole('button', { name: `查看「NTP 服务器 ${index + 1}」说明` });
}

function tooltip(page: Page): Locator {
	return page.getByRole('tooltip');
}

async function fulfillJson(route: Route, body: unknown): Promise<void> {
	await route.fulfill({
		status: 200,
		contentType: 'application/json',
		body: JSON.stringify(body)
	});
}

async function mockApis(page: Page, base: string): Promise<void> {
	const response = await page.request.get(`${base}/api/v1/settings`);
	expect(response.status(), 'GET /api/v1/settings fixture').toBe(200);
	const currentSettings = (await response.json()) as Record<string, unknown>;
	const mockSettings = {
		...currentSettings,
		ntp_enabled: true,
		ntp_servers: [...DEFAULT_SERVERS],
		draft_pending: false
	};

	await page.route('**/api/v1/settings**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (pathname === '/api/v1/settings' && request.method() === 'GET') {
			await fulfillJson(route, mockSettings);
			return;
		}
		await route.continue();
	});

	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() === 'GET' && pathname === '/api/v1/system/ntp/status') {
			await fulfillJson(route, SYNCED_STATUS);
			return;
		}
		await route.abort();
	});
}

async function openNtpTab(page: Page, base: string): Promise<Locator> {
	await mockApis(page, base);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true })).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const panel = page.getByTestId('ntp-panel');
	await expect(panel).toBeVisible();
	await expect(titleHint(page)).toBeVisible();
	return panel;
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

// Bring the target to the middle of the viewport before interacting so the
// browser's own scroll-into-view event settles before the tooltip opens.
async function reveal(page: Page, target: Locator): Promise<void> {
	await target.evaluate((element) =>
		element.scrollIntoView({ block: 'center', inline: 'nearest' })
	);
	await settleLayout(page);
	await settleLayout(page);
}

interface RgbaColor {
	r: number;
	g: number;
	b: number;
	a: number;
}

function parseRgba(color: string): RgbaColor {
	const match = color.match(
		/rgba?\(\s*(\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?)(?:,\s*(\d+(?:\.\d+)?))?\s*\)/
	);
	if (!match) throw new Error(`unexpected color: ${color}`);
	return {
		r: Number(match[1]),
		g: Number(match[2]),
		b: Number(match[3]),
		a: match[4] === undefined ? 1 : Number(match[4])
	};
}

interface TooltipMetrics {
	left: number;
	right: number;
	top: number;
	bottom: number;
	width: number;
	height: number;
	innerWidth: number;
	innerHeight: number;
	scrollWidth: number;
	position: string;
	visibility: string;
	display: string;
	opacity: string;
	clippingAncestors: string[];
}

async function readTooltipMetrics(page: Page): Promise<TooltipMetrics | null> {
	return await page.evaluate(() => {
		const element = document.querySelector('[role="tooltip"]');
		if (!element) return null;
		const box = element.getBoundingClientRect();
		const style = getComputedStyle(element);
		const clippingAncestors: string[] = [];
		let node = element.parentElement;
		while (node && node !== document.documentElement) {
			const nodeStyle = getComputedStyle(node);
			const createsContainingBlock =
				nodeStyle.transform !== 'none' ||
				nodeStyle.perspective !== 'none' ||
				nodeStyle.filter !== 'none' ||
				(nodeStyle.backdropFilter && nodeStyle.backdropFilter !== 'none') ||
				/(paint|layout|strict|content)/.test(nodeStyle.contain) ||
				nodeStyle.willChange.includes('transform');
			const clips = nodeStyle.overflowX !== 'visible' || nodeStyle.overflowY !== 'visible';
			if (createsContainingBlock && clips) {
				clippingAncestors.push(`${node.tagName.toLowerCase()}.${node.className}`);
			}
			node = node.parentElement;
		}
		return {
			left: box.left,
			right: box.right,
			top: box.top,
			bottom: box.bottom,
			width: box.width,
			height: box.height,
			innerWidth: window.innerWidth,
			innerHeight: window.innerHeight,
			scrollWidth: document.documentElement.scrollWidth,
			position: style.position,
			visibility: style.visibility,
			display: style.display,
			opacity: style.opacity,
			clippingAncestors
		};
	});
}

async function expectTooltipInsideViewport(page: Page, context: string): Promise<TooltipMetrics> {
	await expect(tooltip(page), `${context}: tooltip visible`).toBeVisible();
	await settleLayout(page);
	await expect
		.poll(
			async () => {
				const metrics = await readTooltipMetrics(page);
				if (!metrics || metrics.width <= 0 || metrics.height <= 0) return false;
				return (
					metrics.left >= 0 &&
					metrics.top >= 0 &&
					metrics.right <= metrics.innerWidth &&
					metrics.bottom <= metrics.innerHeight
				);
			},
			{ message: `${context}: tooltip fully inside viewport`, timeout: 5_000 }
		)
		.toBe(true);
	const metrics = await readTooltipMetrics(page);
	if (!metrics) throw new Error(`${context}: tooltip metrics missing`);
	expect(metrics.position, `${context}: tooltip position`).toBe('fixed');
	expect(metrics.visibility, `${context}: tooltip visibility`).toBe('visible');
	expect(metrics.display, `${context}: tooltip display`).not.toBe('none');
	expect(Number(metrics.opacity), `${context}: tooltip opacity`).toBe(1);
	expect(metrics.left, `${context}: tooltip left`).toBeGreaterThanOrEqual(0);
	expect(metrics.right, `${context}: tooltip right`).toBeLessThanOrEqual(metrics.innerWidth);
	expect(metrics.top, `${context}: tooltip top`).toBeGreaterThanOrEqual(0);
	expect(metrics.bottom, `${context}: tooltip bottom`).toBeLessThanOrEqual(metrics.innerHeight);
	expect(
		metrics.scrollWidth,
		`${context}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
	return metrics;
}

async function expectTriggerHitArea(trigger: Locator, context: string): Promise<void> {
	const box = await trigger.boundingBox();
	expect(box, `${context}: trigger bounding box`).not.toBeNull();
	if (!box) return;
	expect(box.width, `${context}: trigger width`).toBeGreaterThanOrEqual(24);
	expect(box.height, `${context}: trigger height`).toBeGreaterThanOrEqual(24);
}

const INFO_HINT_GAP = 6;
const INFO_HINT_MARGIN = 8;

interface TooltipGeometry {
	trigger: {
		top: number;
		left: number;
		right: number;
		bottom: number;
		width: number;
		height: number;
		centerX: number;
	};
	tooltip: {
		top: number;
		left: number;
		right: number;
		bottom: number;
		width: number;
		height: number;
		centerX: number;
	};
	placement: string | null;
	clientWidth: number;
	clientHeight: number;
	innerWidth: number;
	innerHeight: number;
}

async function readTooltipGeometry(page: Page, trigger: Locator): Promise<TooltipGeometry | null> {
	return await trigger.evaluate((element) => {
		const tip = document.querySelector<HTMLElement>('[data-info-hint-tooltip]');
		if (!tip) return null;
		const tr = element.getBoundingClientRect();
		const pr = tip.getBoundingClientRect();
		const root = document.documentElement;
		return {
			trigger: {
				top: tr.top,
				left: tr.left,
				right: tr.right,
				bottom: tr.bottom,
				width: tr.width,
				height: tr.height,
				centerX: tr.left + tr.width / 2
			},
			tooltip: {
				top: pr.top,
				left: pr.left,
				right: pr.right,
				bottom: pr.bottom,
				width: pr.width,
				height: pr.height,
				centerX: pr.left + pr.width / 2
			},
			placement: tip.getAttribute('data-placement'),
			clientWidth: root.clientWidth,
			clientHeight: root.clientHeight,
			innerWidth: window.innerWidth,
			innerHeight: window.innerHeight
		};
	});
}

async function expectTooltipGeometry(
	page: Page,
	trigger: Locator,
	context: string,
	options: { placement?: string } = {}
): Promise<TooltipGeometry> {
	let last: TooltipGeometry | null = null;
	await expect
		.poll(
			async () => {
				last = await readTooltipGeometry(page, trigger);
				if (!last || last.tooltip.width <= 0 || last.tooltip.height <= 0) return false;
				if (options.placement && last.placement !== options.placement) return false;
				const rawLeft = last.trigger.centerX - last.tooltip.width / 2;
				const maxLeft = Math.max(
					INFO_HINT_MARGIN,
					last.clientWidth - last.tooltip.width - INFO_HINT_MARGIN
				);
				const expectedLeft = Math.min(
					Math.max(rawLeft, INFO_HINT_MARGIN),
					maxLeft
				);
				const rawTop =
					last.placement === 'bottom'
						? last.trigger.bottom + INFO_HINT_GAP
						: last.trigger.top - INFO_HINT_GAP - last.tooltip.height;
				const maxTop = Math.max(
					INFO_HINT_MARGIN,
					last.clientHeight - last.tooltip.height - INFO_HINT_MARGIN
				);
				const expectedTop = Math.min(Math.max(rawTop, INFO_HINT_MARGIN), maxTop);
				return (
					Math.abs(last.tooltip.left - expectedLeft) <= 1 &&
					Math.abs(last.tooltip.top - expectedTop) <= 1
				);
			},
			{ message: `${context}: tooltip matches trigger center with 8px clamps`, timeout: 5_000 }
		)
		.toBe(true);
	if (!last) throw new Error(`${context}: tooltip geometry missing`);
	const geometry: TooltipGeometry = last;
	if (options.placement) {
		expect(geometry.placement, `${context}: data-placement`).toBe(options.placement);
	}
	expect(geometry.tooltip.left, `${context}: left margin`).toBeGreaterThanOrEqual(
		INFO_HINT_MARGIN - 1
	);
	expect(geometry.tooltip.right, `${context}: right margin`).toBeLessThanOrEqual(
		geometry.clientWidth - INFO_HINT_MARGIN + 1
	);
	expect(geometry.tooltip.top, `${context}: top margin`).toBeGreaterThanOrEqual(
		INFO_HINT_MARGIN - 1
	);
	expect(geometry.tooltip.bottom, `${context}: bottom margin`).toBeLessThanOrEqual(
		geometry.clientHeight - INFO_HINT_MARGIN + 1
	);
	const rawLeft = geometry.trigger.centerX - geometry.tooltip.width / 2;
	const maxLeft = Math.max(
		INFO_HINT_MARGIN,
		geometry.clientWidth - geometry.tooltip.width - INFO_HINT_MARGIN
	);
	if (rawLeft >= INFO_HINT_MARGIN && rawLeft <= maxLeft) {
		expect(
			Math.abs(geometry.tooltip.centerX - geometry.trigger.centerX),
			`${context}: centered on trigger`
		).toBeLessThanOrEqual(1);
	}
	const expectedTop =
		geometry.placement === 'bottom'
			? geometry.trigger.bottom + INFO_HINT_GAP
			: geometry.trigger.top - INFO_HINT_GAP - geometry.tooltip.height;
	const maxTop = Math.max(
		INFO_HINT_MARGIN,
		geometry.clientHeight - geometry.tooltip.height - INFO_HINT_MARGIN
	);
	const clampedTop = Math.min(Math.max(expectedTop, INFO_HINT_MARGIN), maxTop);
	expect(
		Math.abs(geometry.tooltip.top - clampedTop),
		`${context}: vertical gap ${INFO_HINT_GAP}px`
	).toBeLessThanOrEqual(1);
	return geometry;
}

async function installEscapeProbe(page: Page): Promise<void> {
	await page.evaluate(() => {
		const target = window as Window & { __infoHintEscCount?: number };
		target.__infoHintEscCount = 0;
		window.addEventListener('keydown', (event) => {
			if (event.key === 'Escape') {
				target.__infoHintEscCount = (target.__infoHintEscCount ?? 0) + 1;
			}
		});
	});
}

async function readEscapeProbe(page: Page): Promise<number> {
	return await page.evaluate(() => {
		const target = window as Window & { __infoHintEscCount?: number };
		return target.__infoHintEscCount ?? -1;
	});
}

test('NTP pilot keeps descriptions accessible and removes the old always-visible copy', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	const section = page.locator('section[aria-labelledby="ntp-config-title"]');
	await expect(section).toBeVisible();
	await expect(section.locator('h2#ntp-config-title')).toHaveText('NTP 服务器配置');

	// Title hint replaces the old always-visible paragraph; copy lives in the
	// sr-only description and the tooltip only.
	await expect(page.locator('p', { hasText: '更改先保存为草稿' })).toHaveCount(0);
	await expect(tooltip(page)).toHaveCount(0);
	const configTrigger = titleHint(page);
	await expect(configTrigger).toHaveAttribute('aria-expanded', 'false');
	await expect(configTrigger).not.toHaveAttribute('aria-controls', /.+/);
	expect(
		await configTrigger.evaluate((element) => element.closest('label') === null),
		'title InfoHint trigger must not sit inside a label'
	).toBe(true);
	const configDescribedBy = await configTrigger.getAttribute('aria-describedby');
	expect(configDescribedBy, 'string tooltip keeps aria-describedby').toBeTruthy();
	if (configDescribedBy) {
		const configDesc = page.locator(`#${configDescribedBy}`);
		await expect(configDesc).toHaveCount(1);
		expect(await configDesc.evaluate((element) => element.tagName)).toBe('SPAN');
		expect(await configDesc.evaluate((element) => element.className)).toContain('sr-only');
		await expect(configDesc).toHaveText(CONFIG_HELP);
	}

	// Each row keeps its accessible description on a DOM node without visible help text.
	for (let index = 0; index < DEFAULT_SERVERS.length; index += 1) {
		const input = page.getByTestId(`ntp-server-input-${index}`);
		await expect(input).toHaveAttribute('aria-describedby', `ntp-server-${index}-help`);
		const help = page.locator(`#ntp-server-${index}-help`);
		await expect(help).toHaveCount(1);
		expect(await help.evaluate((element) => element.tagName)).toBe('SPAN');
		expect(await help.evaluate((element) => element.className)).toContain('sr-only');
		expect(await help.textContent()).toBe(SERVER_HELP);
		await expect(page.locator(`p#ntp-server-${index}-help`)).toHaveCount(0);
		const trigger = serverHint(page, index);
		await expect(trigger).toBeVisible();
		const describedBy = await trigger.getAttribute('aria-describedby');
		expect(describedBy, `row ${index} InfoHint sr-only description`).toBeTruthy();
		if (describedBy) {
			const desc = page.locator(`#${describedBy}`);
			await expect(desc).toHaveText(SERVER_HELP);
			expect(await desc.evaluate((element) => element.className)).toContain('sr-only');
		}
		expect(
			await trigger.evaluate((element) => element.closest('label') === null),
			`server row ${index} trigger must not sit inside a label`
		).toBe(true);
	}

	const inputRow = page.getByTestId('ntp-server-row-1');
	const inputBox = await page.getByTestId('ntp-server-input-1').boundingBox();
	const triggerBox = await serverHint(page, 1).boundingBox();
	expect(inputBox, 'server input box').not.toBeNull();
	expect(triggerBox, 'server hint box').not.toBeNull();
	if (inputBox && triggerBox) {
		expect(Math.abs(triggerBox.y + triggerBox.height / 2 - (inputBox.y + inputBox.height / 2))).toBeLessThanOrEqual(
			6
		);
	}
	await expect(inputRow).toBeVisible();
});

test('hover shows the tooltip with the original copy and leaving hides it', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	const configTrigger = titleHint(page);
	await reveal(page, configTrigger);
	await configTrigger.hover();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveAttribute('role', 'tooltip');
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);
	await page.mouse.move(4, 4);
	await expect(tooltip(page)).toHaveCount(0);

	const rowTrigger = serverHint(page);
	await reveal(page, rowTrigger);
	await rowTrigger.hover();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveText(SERVER_HELP);
	await page.mouse.move(4, 4);
	await expect(tooltip(page)).toHaveCount(0);
});

test('keyboard focus shows the tooltip and blur hides it', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	const configTrigger = titleHint(page);
	await reveal(page, configTrigger);
	await configTrigger.focus();
	await expect(configTrigger).toBeFocused();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);
	await expect(configTrigger).toHaveAttribute('aria-expanded', 'true');
	await expect(configTrigger).toHaveAttribute('aria-describedby', /info-hint-/);

	const firstInput = page.getByTestId('ntp-server-input-0');
	await reveal(page, firstInput);
	await firstInput.focus();
	await settleLayout(page);
	await expect(configTrigger).toHaveAttribute('aria-expanded', 'false');
	await page.keyboard.press('Tab');
	await expect(serverHint(page), 'Tab lands on the row InfoHint trigger').toBeFocused();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveText(SERVER_HELP);

	await page.evaluate(() => {
		if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
	});
	await expect(tooltip(page)).toHaveCount(0);
	await expect(configTrigger).toHaveAttribute('aria-expanded', 'false');
});

test('click pins the tooltip open across mouse leave and a second click closes it', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	const trigger = titleHint(page);
	await reveal(page, trigger);
	await trigger.click();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);
	await page.mouse.move(4, 4);
	await expect(tooltip(page), 'pinned tooltip stays open after mouse leaves').toBeVisible();
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);

	await trigger.click();
	await expect(tooltip(page)).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
});

test('Escape closes the tooltip, returns focus to the trigger and stops propagation', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	await page.evaluate(() => {
		const target = window as Window & { __infoHintEscCount?: number };
		target.__infoHintEscCount = 0;
		window.addEventListener('keydown', (event) => {
			if (event.key === 'Escape') {
				target.__infoHintEscCount = (target.__infoHintEscCount ?? 0) + 1;
			}
		});
	});

	const trigger = serverHint(page);
	await reveal(page, trigger);
	await trigger.click();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveText(SERVER_HELP);
	await expect(trigger).toHaveAttribute('aria-controls', /info-hint-/);

	await page.keyboard.press('Escape');
	await expect(tooltip(page)).toHaveCount(0);
	await expect(trigger).toBeFocused();
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
	await expect(trigger).not.toHaveAttribute('aria-controls', /.+/);
	expect(
		await page.evaluate(() => {
			const target = window as Window & { __infoHintEscCount?: number };
			return target.__infoHintEscCount ?? -1;
		}),
		'InfoHint Escape handler must stop propagation before page listeners'
	).toBe(0);
});

test('clicking outside closes a pinned tooltip', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	const outside = page.locator('section[aria-labelledby="ntp-config-title"] h2');
	await reveal(page, titleHint(page));
	await titleHint(page).click();
	await expect(tooltip(page)).toBeVisible();
	await outside.click();
	await expect(tooltip(page)).toHaveCount(0);

	await reveal(page, serverHint(page));
	await serverHint(page).click();
	await expect(tooltip(page)).toBeVisible();
	await outside.click();
	await expect(tooltip(page)).toHaveCount(0);
});

test('only one InfoHint stays open at a time and the content switches', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	await reveal(page, titleHint(page));
	await titleHint(page).click();
	await expect(tooltip(page)).toHaveCount(1);
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);

	await serverHint(page).hover();
	await expect(tooltip(page), 'one tooltip after hovering the row hint').toHaveCount(1);
	await expect(tooltip(page)).toHaveText(SERVER_HELP);

	await serverHint(page).click();
	await page.mouse.move(4, 4);
	await expect(tooltip(page)).toHaveCount(1);
	await expect(tooltip(page)).toHaveText(SERVER_HELP);

	await titleHint(page).hover();
	await expect(tooltip(page), 'one tooltip after hovering the title hint again').toHaveCount(1);
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);
});

test('tooltip colors are opaque and follow the dark and light themes', async ({ page }) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const state = readState();
	await openNtpTab(page, state.open.url);

	const colors = new Map<Theme, { background: string; color: string; border: string }>();
	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		await settleLayout(page);
		await titleHint(page).click();
		await expect(tooltip(page)).toBeVisible();
		await settleLayout(page);
		const styles = await tooltip(page).evaluate((element) => {
			const style = getComputedStyle(element);
			return {
				background: style.backgroundColor,
				color: style.color,
				border: style.borderColor
			};
		});
		expect(parseRgba(styles.background).a, `${theme}: tooltip background opaque`).toBe(1);
		expect(parseRgba(styles.color).a, `${theme}: tooltip text opaque`).toBe(1);
		expect(parseRgba(styles.border).a, `${theme}: tooltip border opaque`).toBe(1);
		expect(styles.background, `${theme}: background not transparent`).not.toBe(
			'rgba(0, 0, 0, 0)'
		);
		colors.set(theme, styles);
		await page.keyboard.press('Escape');
		await expect(tooltip(page)).toHaveCount(0);
	}

	const dark = colors.get('dark');
	const light = colors.get('light');
	expect(dark && light).toBeTruthy();
	if (!dark || !light) return;
	expect(dark.background, 'dark/light tooltip background differ').not.toBe(light.background);
	expect(dark.color, 'dark/light tooltip text differ').not.toBe(light.color);
});

test('1440, 720 and 320 viewports keep the page and tooltip inside the viewport', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	for (const viewport of SHOT_VIEWPORTS) {
		await page.setViewportSize({ width: viewport.width, height: viewport.height });
		await settleLayout(page);
		const label = `${viewport.width}x${viewport.height}`;

		for (const [name, trigger] of [
			['title', titleHint(page)],
			['server', serverHint(page)]
		] as const) {
			await reveal(page, trigger);
			await expectTriggerHitArea(trigger, `${label}/${name}`);
			await trigger.click();
			await expect(tooltip(page), `${label}/${name}: tooltip opens`).toBeVisible();
			await expect(tooltip(page)).toHaveText(name === 'title' ? CONFIG_HELP : SERVER_HELP);
			const metrics = await expectTooltipInsideViewport(page, `${label}/${name}`);
			expect(metrics.clippingAncestors, `${label}/${name}: no clipping ancestor`).toEqual([]);
			await expectTooltipGeometry(page, trigger, `${label}/${name}`, { placement: 'bottom' });
			await page.keyboard.press('Escape');
			await expect(tooltip(page), `${label}/${name}: Escape closes`).toHaveCount(0);
		}
	}
});

test('tooltip is not clipped by overflow ancestors while open', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await openNtpTab(page, state.open.url);

	for (const viewport of [
		{ width: 1440, height: 900 },
		{ width: 320, height: 720 }
	] as const) {
		await page.setViewportSize({ width: viewport.width, height: viewport.height });
		await settleLayout(page);
		const label = `${viewport.width}x${viewport.height}`;

		for (const [name, trigger] of [
			['title', titleHint(page)],
			['server', serverHint(page)]
		] as const) {
			await reveal(page, trigger);
			await trigger.click();
			await expect(tooltip(page), `${label}/${name}: tooltip opens`).toBeVisible();
			const metrics = await expectTooltipInsideViewport(page, `${label}/${name}`);
			expect(metrics.clippingAncestors, `${label}/${name}: no clipping ancestor`).toEqual([]);
			expect(metrics.visibility).toBe('visible');
			expect(Number(metrics.opacity)).toBe(1);
			expect(metrics.left).toBeGreaterThanOrEqual(0);
			expect(metrics.right).toBeLessThanOrEqual(metrics.innerWidth);
			expect(metrics.top).toBeGreaterThanOrEqual(0);
			expect(metrics.bottom).toBeLessThanOrEqual(metrics.innerHeight);
			await page.keyboard.press('Escape');
			await expect(tooltip(page)).toHaveCount(0);
		}
	}
});

test('keyboard focus leaving a pinned tooltip closes it and Escape reaches the page', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await openNtpTab(page, state.open.url);
	await installEscapeProbe(page);

	const trigger = serverHint(page);
	await reveal(page, trigger);
	await trigger.click();
	await expect(tooltip(page)).toBeVisible();
	await expect(trigger).toBeFocused();

	const input = page.getByTestId('ntp-server-input-0');
	await input.focus();
	await expect(tooltip(page), 'focus leaving pinned tooltip closes it').toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');

	await page.keyboard.press('Escape');
	expect(
		await readEscapeProbe(page),
		'Escape after focus moved out is not swallowed'
	).toBeGreaterThanOrEqual(1);
	await expect(input).toBeFocused();
	await expect(trigger).not.toBeFocused();

	// Hover-open while keyboard focus is already outside: Escape closes the hint
	// without preventing the event or pulling focus back to the trigger.
	const title = titleHint(page);
	await reveal(page, title);
	await title.hover();
	await expect(tooltip(page)).toBeVisible();
	const before = await readEscapeProbe(page);
	await page.keyboard.press('Escape');
	await expect(tooltip(page), 'outside-focus Escape closes the hover tooltip').toHaveCount(0);
	expect(
		await readEscapeProbe(page),
		'outside-focus Escape reaches page listeners'
	).toBeGreaterThan(before);
	await expect(input).toBeFocused();
	await expect(title).not.toBeFocused();
	await page.mouse.move(4, 4);
});

test('NTP confirmation dialog closes on Escape while an InfoHint is open', async ({ page }) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const state = readState();
	await openNtpTab(page, state.open.url);

	const resync = page.getByTestId('ntp-resync-button');
	await reveal(page, resync);
	await resync.focus();
	expect(await resync.isEnabled(), 'resync button enabled without saving').toBe(true);

	const trigger = titleHint(page);
	await reveal(page, trigger);
	// Pin the tooltip through its click handler without focusing the trigger or
	// moving the pointer, so it stays open while focus stays on the opener.
	await trigger.evaluate((element) => (element as HTMLElement).click());
	await expect(tooltip(page), 'tooltip open before dialog').toBeVisible();
	await expect(resync).toBeFocused();

	await page.keyboard.press('Enter');
	const dialog = page.getByTestId('ntp-resync-dialog');
	await expect(dialog).toBeVisible();
	await expect(dialog).toHaveAttribute('role', 'alertdialog');
	await expect(tooltip(page), 'tooltip still open over the dialog').toBeVisible();

	await page.keyboard.press('Escape');
	await expect(dialog, 'Escape is handled by the dialog').toHaveCount(0);
	await expect(tooltip(page), 'InfoHint does not linger after Escape').toHaveCount(0);
	await expect(resync, 'focus returns to the dialog opener').toBeFocused();
});

test('keyboard focus on an off-screen trigger keeps the tooltip open past the scroll guard', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 320, height: 720 });
	const state = readState();
	await openNtpTab(page, state.open.url);

	await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
	await settleLayout(page);
	const trigger = titleHint(page);
	const rect = await trigger.evaluate((element) => {
		const box = element.getBoundingClientRect();
		return { top: box.top, bottom: box.bottom };
	});
	expect(rect.bottom, 'title trigger starts above the viewport').toBeLessThan(0);

	await trigger.focus();
	await page.waitForTimeout(200);
	await expect(trigger).toBeFocused();
	await expect(tooltip(page), 'tooltip survives the focus-triggered scroll').toBeVisible();
	await expect(tooltip(page)).toHaveText(CONFIG_HELP);

	await page.keyboard.press('Escape');
	await expect(tooltip(page)).toHaveCount(0);
});

test('short viewport flips the tooltip above a trigger near the bottom edge', async ({ page }) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 720, height: 360 });
	const state = readState();
	await openNtpTab(page, state.open.url);

	const trigger = titleHint(page);
	await trigger.evaluate((element) =>
		element.scrollIntoView({ block: 'end', inline: 'nearest' })
	);
	await settleLayout(page);
	const rect = await trigger.evaluate((element) => {
		const box = element.getBoundingClientRect();
		return { top: box.top, bottom: box.bottom };
	});
	const viewportHeight = await page.evaluate(() => document.documentElement.clientHeight);
	expect(rect.bottom, 'trigger placed near the bottom edge').toBeGreaterThan(viewportHeight - 40);

	await trigger.hover();
	await expect(tooltip(page)).toBeVisible();
	await expect(tooltip(page)).toHaveAttribute('data-placement', 'top');
	const geometry = await expectTooltipGeometry(page, trigger, 'flip to top', {
		placement: 'top'
	});
	expect(
		geometry.tooltip.bottom,
		'flipped tooltip sits above the trigger'
	).toBeLessThanOrEqual(geometry.trigger.top - INFO_HINT_GAP + 1);
	expect(
		Math.abs(geometry.tooltip.top - (geometry.trigger.top - INFO_HINT_GAP - geometry.tooltip.height)),
		'flipped tooltip uses the 6px gap'
	).toBeLessThanOrEqual(1);
	await page.mouse.move(4, 4);
});

test('measured tooltip width follows a 20px root font without overflowing 1024 and 320 viewports', async ({
	page
}) => {
	test.setTimeout(150_000);
	const state = readState();
	await openNtpTab(page, state.open.url);
	await page.evaluate(() => {
		document.documentElement.style.fontSize = '20px';
	});
	await settleLayout(page);

	for (const viewport of [
		{ width: 1024, height: 900 },
		{ width: 320, height: 720 }
	] as const) {
		await page.setViewportSize(viewport);
		await settleLayout(page);
		const label = `${viewport.width}x${viewport.height}@20px`;
		for (const [name, trigger] of [
			['title', titleHint(page)],
			['server', serverHint(page)]
		] as const) {
			await reveal(page, trigger);
			await trigger.hover();
			await expect(tooltip(page), `${label}/${name}: tooltip opens`).toBeVisible();
			const geometry = await expectTooltipGeometry(page, trigger, `${label}/${name}`);
			if (viewport.width === 1024) {
				expect(
					geometry.tooltip.width,
					`${label}/${name}: 18rem at 20px root font`
				).toBeGreaterThanOrEqual(350);
			}
			await page.keyboard.press('Escape');
			await expect(tooltip(page), `${label}/${name}: Escape closes`).toHaveCount(0);
			await page.mouse.move(4, 4);
		}
	}
});

const SHOTS_DIR = process.env.SENTINEL_INFOHINT_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture InfoHint pilot screenshots across viewports and themes', async ({ page }) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const state = readState();
		await page.setViewportSize({ width: 1440, height: 900 });
		await openNtpTab(page, state.open.url);
		const files: string[] = [];

		for (const theme of THEMES) {
			await ensureTheme(page, theme);
			for (const viewport of SHOT_VIEWPORTS) {
				await page.setViewportSize({ width: viewport.width, height: viewport.height });
				await settleLayout(page);
				for (const [name, trigger] of [
					['title', titleHint(page)],
					['server', serverHint(page)]
				] as const) {
					await reveal(page, trigger);
					await trigger.click();
					await expect(tooltip(page)).toBeVisible();
					await settleLayout(page);
					const file = `infohint-${theme}-${viewport.width}x${viewport.height}-${name}.png`;
					const filePath = path.join(SHOTS_DIR, file);
					await page.screenshot({ path: filePath, fullPage: false });
					console.log(`[infohint-shots] ${filePath}`);
					files.push(file);
					await page.keyboard.press('Escape');
					await expect(tooltip(page)).toHaveCount(0);
				}
			}
		}

		for (const name of files) {
			const filePath = path.join(SHOTS_DIR, name);
			expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
			expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
		}
	});
}
