import { expect, test, type Page } from '@playwright/test';

import { readState } from '../state';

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

function rgbBrightness(color: string): number {
	const { r, g, b } = parseRgba(color);
	return r + g + b;
}

function expectOpaque(color: string, label: string): void {
	expect(parseRgba(color).a, `${label} should be opaque (${color})`).toBe(1);
}

interface TopbarColors {
	headerBackground: string;
	activeNavColor: string;
	themeToggleBackground: string;
	themeToggleBorder: string;
	searchTriggerBackground: string;
	searchTriggerBorder: string;
}

async function readTopbarColors(page: Page): Promise<TopbarColors> {
	return await page.evaluate(() => {
		const header = document.querySelector('header');
		const activeNav = document.querySelector('nav[aria-label="主导航"] a[aria-current="page"]');
		const themeToggle = document.querySelector('button[aria-label^="当前为"]');
		const searchTrigger = document.querySelector('header button[aria-label="统一检索"]');
		if (!header || !activeNav || !themeToggle || !searchTrigger) {
			throw new Error('topbar elements missing');
		}
		const headerStyle = getComputedStyle(header);
		const activeNavStyle = getComputedStyle(activeNav);
		const themeToggleStyle = getComputedStyle(themeToggle);
		const searchTriggerStyle = getComputedStyle(searchTrigger);
		return {
			headerBackground: headerStyle.backgroundColor,
			activeNavColor: activeNavStyle.color,
			themeToggleBackground: themeToggleStyle.backgroundColor,
			themeToggleBorder: themeToggleStyle.borderColor,
			searchTriggerBackground: searchTriggerStyle.backgroundColor,
			searchTriggerBorder: searchTriggerStyle.borderColor
		};
	});
}

async function settleTopbarTransitions(page: Page): Promise<void> {
	// Topbar controls use transition-colors and hover states. Move the pointer
	// away and poll until running transitions finish and the computed colors
	// hold steady across two consecutive samples (no fixed wall-clock sleep).
	await page.mouse.move(0, 0);
	let previousColors = '';
	await expect
		.poll(
			async () => {
				const runningTransitions = await page.evaluate(() => {
					const header = document.querySelector('header');
					if (!header) return 0;
					return document.getAnimations().filter((animation) => {
						const target = (animation.effect as KeyframeEffect | null)?.target ?? null;
						if (!(target instanceof Element) || !header.contains(target)) return false;
						return animation.playState === 'running' || animation.playState === 'pending';
					}).length;
				});
				const colors = JSON.stringify(await readTopbarColors(page));
				const settled = runningTransitions === 0 && colors === previousColors;
				previousColors = colors;
				return settled;
			},
			{
				message: 'topbar color transitions should settle before reading computed styles',
				timeout: 5_000,
				intervals: [50, 100, 100, 150, 200]
			}
		)
		.toBe(true);
}

async function readSearchInputBackground(page: Page): Promise<string> {
	return await page.locator('#global-search').evaluate((element) => {
		return getComputedStyle(element).backgroundColor;
	});
}

function assertDifferentTopbarColors(
	dark: TopbarColors,
	light: TopbarColors
): void {
	for (const key of Object.keys(dark) as (keyof TopbarColors)[]) {
		expect(light[key], `topbar ${key} should change between dark and light`).not.toBe(dark[key]);
	}
}

test('first visit defaults to dark, toggling persists light, and charts redraw', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.open.url;

	await page.goto(`${base}/dashboard`);
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBeNull();
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#071019');
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(
		page.locator('nav[aria-label="主导航"] a[aria-current="page"]')
	).toBeVisible();

	await settleTopbarTransitions(page);
	const darkTopbar = await readTopbarColors(page);
	expect(
		rgbBrightness(darkTopbar.headerBackground),
		`dark header background should be dark (${darkTopbar.headerBackground})`
	).toBeLessThan(250);
	expect(
		rgbBrightness(darkTopbar.activeNavColor),
		`dark active nav text should be light (${darkTopbar.activeNavColor})`
	).toBeGreaterThan(600);
	for (const [label, color] of [
		['dark header background', darkTopbar.headerBackground],
		['dark theme toggle background', darkTopbar.themeToggleBackground],
		['dark search trigger background', darkTopbar.searchTriggerBackground]
	] as const) {
		expectOpaque(color, label);
	}

	// Search overlay input surface follows the dark topbar tokens.
	const searchTrigger = page.getByRole('button', { name: '统一检索', exact: true });
	await searchTrigger.click();
	await expect(page.locator('#global-search')).toBeVisible();
	const darkSearchInputBackground = await readSearchInputBackground(page);
	expect(
		darkSearchInputBackground,
		'dark search input should not be transparent'
	).not.toBe('rgba(0, 0, 0, 0)');
	expectOpaque(darkSearchInputBackground, 'dark search input background');
	expect(
		rgbBrightness(darkSearchInputBackground),
		`dark search input background should be dark (${darkSearchInputBackground})`
	).toBeLessThan(250);
	await page.keyboard.press('Escape');
	await expect(page.locator('#global-search')).toHaveCount(0);

	const trendChart = page.locator('[role="img"][aria-label="告警趋势堆叠柱状图"]');
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(trendChart.locator('svg')).toBeVisible({ timeout: 20_000 });

	const darkBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);
	expect(
		rgbBrightness(darkBackground),
		`dark body background should be dark (${darkBackground})`
	).toBeLessThan(250);
	const darkChartMarkup = await trendChart.locator('svg').evaluate((el) => el.innerHTML);

	const toLight = page.getByRole('button', { name: '当前为深色主题，切换到浅色主题' });
	await expect(toLight).toHaveAttribute('aria-pressed', 'true');
	await toLight.click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('light');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#F8FAFC');
	await expect(
		page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' })
	).toHaveAttribute('aria-pressed', 'false');

	await settleTopbarTransitions(page);
	const lightTopbar = await readTopbarColors(page);
	assertDifferentTopbarColors(darkTopbar, lightTopbar);
	expect(
		rgbBrightness(lightTopbar.headerBackground),
		`light header background should be light (${lightTopbar.headerBackground})`
	).toBeGreaterThan(600);
	expect(
		rgbBrightness(lightTopbar.activeNavColor),
		`light active nav text should be dark (${lightTopbar.activeNavColor})`
	).toBeLessThan(250);
	for (const [label, color] of [
		['light header background', lightTopbar.headerBackground],
		['light theme toggle background', lightTopbar.themeToggleBackground],
		['light search trigger background', lightTopbar.searchTriggerBackground]
	] as const) {
		expectOpaque(color, label);
	}

	const lightBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);
	expect(lightBackground).not.toBe(darkBackground);
	expect(
		rgbBrightness(lightBackground),
		`light body background should be light (${lightBackground})`
	).toBeGreaterThan(500);

	// The chart is redrawn with the light palette and stays rendered.
	await expect(trendChart.locator('svg')).toBeVisible();
	await expect
		.poll(async () => await trendChart.locator('svg').evaluate((el) => el.innerHTML), {
			timeout: 15_000
		})
		.not.toBe(darkChartMarkup);
	expect(await trendChart.locator('svg').evaluate((el) => el.innerHTML)).not.toHaveLength(0);

	// Search overlay input surface follows the light topbar tokens.
	await searchTrigger.click();
	await expect(page.locator('#global-search')).toBeVisible();
	const lightSearchInputBackground = await readSearchInputBackground(page);
	expect(lightSearchInputBackground).not.toBe(darkSearchInputBackground);
	expectOpaque(lightSearchInputBackground, 'light search input background');
	expect(
		rgbBrightness(lightSearchInputBackground),
		`light search input background should be light (${lightSearchInputBackground})`
	).toBeGreaterThan(600);
	await page.keyboard.press('Escape');
	await expect(page.locator('#global-search')).toHaveCount(0);

	// The choice survives a reload (pre-paint script + persisted storage).
	await page.reload();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#F8FAFC');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('light');
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(trendChart.locator('svg')).toBeVisible({ timeout: 20_000 });
	await settleTopbarTransitions(page);
	const reloadedTopbar = await readTopbarColors(page);
	expect(reloadedTopbar.headerBackground).toBe(lightTopbar.headerBackground);
	expect(
		rgbBrightness(reloadedTopbar.headerBackground),
		`reloaded light header background should stay light (${reloadedTopbar.headerBackground})`
	).toBeGreaterThan(600);

	await page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' }).click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('dark');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#071019');
	const darkAgain = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
	expect(darkAgain).toBe(darkBackground);
	await settleTopbarTransitions(page);
	const darkAgainTopbar = await readTopbarColors(page);
	expect(darkAgainTopbar.headerBackground).toBe(darkTopbar.headerBackground);
});

test('login page starts dark in a fresh context and toggles to light', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();

	await page.setViewportSize({ width: 320, height: 640 });
	await page.goto(`${state.auth.url}/login`);
	await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBeNull();
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#071019');
	const darkBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);

	const toLight = page.getByRole('button', { name: '当前为深色主题，切换到浅色主题' });
	await expect(toLight).toBeVisible();
	// The page-variant toggle still labels the current theme at 320px.
	await expect(toLight.getByText('深色', { exact: true })).toBeVisible();

	await toLight.click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('light');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#F8FAFC');
	const lightBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);
	expect(lightBackground).not.toBe(darkBackground);
	expect(rgbBrightness(lightBackground)).toBeGreaterThan(500);

	const toDark = page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' });
	await expect(toDark).toBeVisible();
	await expect(toDark.getByText('浅色', { exact: true })).toBeVisible();
});
