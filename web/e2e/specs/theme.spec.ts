import { expect, test } from '@playwright/test';

import { readState } from '../state';

function rgbBrightness(color: string): number {
	const match = color.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
	if (!match) throw new Error(`unexpected background color: ${color}`);
	return Number(match[1]) + Number(match[2]) + Number(match[3]);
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
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#0B1219');
	await expect(
		page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' })
	).toHaveAttribute('aria-pressed', 'false');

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

	// The choice survives a reload (pre-paint script + persisted storage).
	await page.reload();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#0B1219');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('light');
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(trendChart.locator('svg')).toBeVisible({ timeout: 20_000 });

	await page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' }).click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('dark');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#071019');
	const darkAgain = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
	expect(darkAgain).toBe(darkBackground);
});

test('login page starts dark in a fresh context and toggles to light', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();

	await page.goto(`${state.auth.url}/login`);
	await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBeNull();
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#071019');
	const darkBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);

	await page.getByRole('button', { name: '当前为深色主题，切换到浅色主题' }).click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('light');
	await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#0B1219');
	const lightBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);
	expect(lightBackground).not.toBe(darkBackground);
	expect(rgbBrightness(lightBackground)).toBeGreaterThan(500);
});
