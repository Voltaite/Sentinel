import { expect, test, type Page } from '@playwright/test';

import { loginAs } from '../flows';
import { HIGH_ALERT } from '../seed-data';
import { readState } from '../state';

const VIEWPORTS = [
	{ width: 1920, height: 1080 },
	{ width: 1440, height: 900 },
	{ width: 1366, height: 768 },
	{ width: 1080, height: 1080 },
	{ width: 720, height: 900 }
] as const;

const PAGES = [
	{ path: '/alerts', label: '告警' },
	{ path: '/dashboard', label: '总览' },
	{ path: '/settings', label: '设置' },
	{ path: '/rules', label: '规则' },
	{ path: '/assets', label: '资产' },
	{ path: '/tracking', label: '追踪' },
	{ path: '/sensor', label: '传感器' }
] as const;

async function waitPageReady(page: Page, pagePath: string): Promise<void> {
	switch (pagePath) {
		case '/alerts':
			await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
			await expect(
				page.locator('main li button').filter({ hasText: HIGH_ALERT.signatureZh }).first()
			).toBeVisible();
			break;
		case '/dashboard':
			await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
			await expect(page.getByText('待处理告警').first()).toBeVisible();
			await expect(page.getByRole('heading', { name: '告警趋势' })).toBeVisible();
			await expect(page.getByRole('heading', { name: '最近告警' })).toBeVisible();
			break;
		case '/settings':
			await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
			await expect(page.getByTestId('settings-page')).toBeVisible();
			break;
		case '/rules':
			await expect(page.getByRole('heading', { name: '规则管理' })).toBeVisible();
			await expect(page.getByText('当前版本', { exact: true })).toBeVisible();
			break;
		case '/assets':
			await expect(page.getByRole('heading', { name: '资产管理' })).toBeVisible();
			await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();
			break;
		case '/tracking':
			await expect(page.getByRole('heading', { name: '追踪清单', exact: true })).toBeVisible();
			await expect(page.getByText('正在加载追踪目标…')).toHaveCount(0);
			await expect(page.getByTestId('watchlist-stats-line')).toBeVisible();
			break;
		case '/sensor':
			await expect(page.getByRole('heading', { name: '传感器状态' })).toBeVisible();
			await expect(page.getByRole('heading', { name: '传感器身份' })).toBeVisible();
			break;
		default:
			throw new Error(`unknown page ${pagePath}`);
	}
}

async function assertNoHorizontalOverflow(
	page: Page,
	pagePath: string,
	viewport: { width: number; height: number }
): Promise<void> {
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		metrics.scrollWidth,
		`${pagePath} @ ${viewport.width}x${viewport.height}: horizontal overflow ` +
			`(scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

async function nextLayoutFrame(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

test.describe('responsive layout', () => {
	for (const { path: pagePath, label } of PAGES) {
		test(`${label} (${pagePath}) has no horizontal scroll at all target viewports`, async ({
			page
		}) => {
			test.setTimeout(120_000);
			const state = readState();
			await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
			for (const viewport of VIEWPORTS) {
				await page.setViewportSize({ width: viewport.width, height: viewport.height });
				await page.goto(`${state.auth.url}${pagePath}`);
				await waitPageReady(page, pagePath);
				await assertNoHorizontalOverflow(page, pagePath, viewport);
			}
		});
	}

	test('overview KPI grid is 5-in-a-row at 1920/1440, 2-per-row at 1366/1080 and single column at 720', async ({
		page
	}) => {
		test.setTimeout(120_000);
		const state = readState();
		await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
		await page.setViewportSize({ width: 1920, height: 1080 });
		await page.goto(`${state.auth.url}/dashboard`);
		await waitPageReady(page, '/dashboard');

		const grid = page
			.locator('main div.grid.grid-cols-1.gap-2.md\\:grid-cols-2.wide\\:grid-cols-5')
			.first();
		const cards = grid.locator(':scope > div');
		await expect(cards).toHaveCount(5);

		async function rowGroups(): Promise<number[][]> {
			const boxes = await cards.evaluateAll((elements) =>
				elements.map((element) => {
					const rect = element.getBoundingClientRect();
					return { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
				})
			);
			const rows: number[][] = [];
			const rowTops: number[] = [];
			for (const box of boxes) {
				const index = rowTops.findIndex((top) => Math.abs(top - box.y) <= 2);
				if (index === -1) {
					rowTops.push(box.y);
					rows.push([box.x]);
				} else {
					rows[index].push(box.x);
				}
			}
			return rows.map((row) => row.sort((a, b) => a - b));
		}

		const rows1920 = await rowGroups();
		expect(rows1920, '1920 should be one row of 5 cards').toHaveLength(1);
		expect(rows1920[0]).toHaveLength(5);

		await page.setViewportSize({ width: 1440, height: 900 });
		await nextLayoutFrame(page);
		const rows1440 = await rowGroups();
		expect(rows1440, '1440 should keep one row of 5 cards').toHaveLength(1);
		expect(rows1440[0]).toHaveLength(5);

		await page.setViewportSize({ width: 1366, height: 768 });
		await nextLayoutFrame(page);
		const rows1366 = await rowGroups();
		expect(rows1366, '1366 should wrap into rows of 2, 2 and 1').toHaveLength(3);
		expect(rows1366[0]).toHaveLength(2);
		expect(rows1366[1]).toHaveLength(2);
		expect(rows1366[2]).toHaveLength(1);

		await page.setViewportSize({ width: 1080, height: 1080 });
		await nextLayoutFrame(page);
		const rows1080 = await rowGroups();
		expect(rows1080, '1080 should wrap into rows of 2, 2 and 1').toHaveLength(3);
		expect(rows1080[0]).toHaveLength(2);
		expect(rows1080[1]).toHaveLength(2);
		expect(rows1080[2]).toHaveLength(1);

		await page.setViewportSize({ width: 720, height: 900 });
		await nextLayoutFrame(page);
		const rows720 = await rowGroups();
		expect(rows720, '720 should stack to one column').toHaveLength(5);
		for (const row of rows720) expect(row).toHaveLength(1);
	});
});
