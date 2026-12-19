import { expect, test, type Page } from '@playwright/test';

import { readState } from '../state';

async function apiLogin(page: Page, base: string): Promise<string> {
	const state = readState();
	const response = await page.request.post(`${base}/api/v1/auth/login`, {
		data: { username: state.admin.username, password: state.admin.password }
	});
	expect(response.status(), 'API login').toBe(200);
	const body = (await response.json()) as { csrf_token?: string };
	expect(body.csrf_token).toBeTruthy();
	return body.csrf_token!;
}

async function createAsset(
	page: Page,
	base: string,
	csrf: string,
	name: string,
	group = 'e2e-assets'
): Promise<void> {
	const response = await page.request.post(`${base}/api/v1/assets`, {
		headers: { 'X-CSRF-Token': csrf },
		data: { name, asset_type: 'host', group, criticality: 'medium' }
	});
	expect(response.status(), `create asset ${name}`).toBe(201);
}

async function cardNames(page: Page): Promise<string[]> {
	return await page.locator('article h2').allTextContents();
}

test('asset list pagination, URL recovery and profile links stay consistent', async ({ page }) => {
	test.setTimeout(150_000);
	const state = readState();
	const base = state.auth.url;
	const csrf = await apiLogin(page, base);

	for (let index = 1; index <= 4; index += 1) {
		await createAsset(page, base, csrf, `e2e-page-${String(index).padStart(2, '0')}`);
	}
	// Comma-containing name matching existing asset names when split by the old
	// list parameter (`asset=db-1,web-1` would return seeded alerts; the exact
	// `asset_name` filter must not).
	await createAsset(page, base, csrf, 'db-1,web-1', 'dmz');

	// M1: invalid limit/cursor enters a recoverable parameter error state.
	await page.goto(`${base}/assets?limit=0`);
	await expect(page.getByRole('heading', { name: '资产管理' })).toBeVisible();
	await expect(page.getByText('列表参数无效')).toBeVisible();
	await expect(page.getByRole('button', { name: '刷新', exact: true })).toBeDisabled();
	await page.getByRole('button', { name: '重置筛选' }).click();
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await expect(page.getByText('列表参数无效')).toHaveCount(0);
	await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();

	await page.goto(`${base}/assets?cursor=bad`);
	await expect(page.getByText('列表参数无效')).toBeVisible();
	await expect(page.getByText('分页游标无效（格式不正确）')).toBeVisible();
	await page.getByRole('button', { name: '重置筛选' }).click();
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await expect(page.getByText('列表参数无效')).toHaveCount(0);
	await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();

	// Search and page-size changes also clear the invalid-parameter state.
	await page.goto(`${base}/assets?limit=0`);
	await expect(page.getByText('列表参数无效')).toBeVisible();
	await page.getByPlaceholder('输入关键词后回车或点搜索').fill('web-1');
	await page.getByRole('button', { name: '搜索', exact: true }).click();
	await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('web-1');
	await expect(page.getByText('列表参数无效')).toHaveCount(0);
	await expect(page.getByRole('heading', { name: 'web-1', exact: true })).toBeVisible();

	await page.goto(`${base}/assets?limit=0`);
	await expect(page.getByText('列表参数无效')).toBeVisible();
	await page.locator('label').filter({ hasText: '每页数量' }).locator('select').selectOption('20');
	await expect.poll(() => new URL(page.url()).searchParams.get('limit')).toBe('20');
	await expect(page.getByText('列表参数无效')).toHaveCount(0);
	await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();

	// M2: three+ pages with limit=2, preserving the cursor stack and making
	// exactly one list request per navigation (no stale reload).
	const listRequests: string[] = [];
	page.on('request', (request) => {
		if (request.method() !== 'GET') return;
		const url = new URL(request.url());
		if (url.pathname === '/api/v1/assets') listRequests.push(request.url());
	});
	await page.goto(`${base}/assets?limit=2`);
	await expect(page.getByText('第 1 页 · 本页 2 个资产')).toBeVisible();
	await expect.poll(() => listRequests.length).toBe(1);
	const page1Names = await cardNames(page);
	const page1Url = page.url();

	await page.getByRole('button', { name: '下一页' }).click();
	await expect(page.getByText('第 2 页 · 本页 2 个资产')).toBeVisible();
	await expect.poll(() => listRequests.length).toBe(2);
	const page2Names = await cardNames(page);
	expect(page2Names).not.toEqual(page1Names);
	const page2Url = page.url();
	expect(new URL(page2Url).searchParams.get('cursor')).toBeTruthy();
	expect(new URL(listRequests[1]!).searchParams.get('cursor')).toBeTruthy();

	await page.getByRole('button', { name: '下一页' }).click();
	await expect(page.getByText('第 3 页 · 本页 2 个资产')).toBeVisible();
	await expect.poll(() => listRequests.length).toBe(3);
	const page3Names = await cardNames(page);
	expect(page3Names).not.toEqual(page2Names);
	expect(new URL(page.url()).searchParams.get('cursor')).not.toBe(
		new URL(page2Url).searchParams.get('cursor')
	);

	await page.getByRole('button', { name: '上一页' }).click();
	await expect(page.getByText('第 2 页 · 本页 2 个资产')).toBeVisible();
	await expect.poll(() => listRequests.length).toBe(4);
	expect(await cardNames(page)).toEqual(page2Names);
	expect(new URL(page.url()).searchParams.get('cursor')).toBe(
		new URL(page2Url).searchParams.get('cursor')
	);

	await page.reload();
	await expect(page.getByText('第 2 页 · 本页 2 个资产')).toBeVisible();
	expect(await cardNames(page)).toEqual(page2Names);
	expect(page.url()).toBe(page2Url);

	await page.getByRole('button', { name: '上一页' }).click();
	await expect(page.getByText('第 1 页 · 本页 2 个资产')).toBeVisible();
	expect(await cardNames(page)).toEqual(page1Names);
	expect(page.url()).toBe(page1Url);

	// M3: comma-containing asset name uses exact asset_name links, not the
	// comma-splitting `asset` list parameter.
	await page.getByPlaceholder('输入关键词后回车或点搜索').fill('db-1,web-1');
	await page.getByRole('button', { name: '搜索', exact: true }).click();
	await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('db-1,web-1');
	await expect(page.getByRole('heading', { name: 'db-1,web-1', exact: true })).toBeVisible();
	await page.getByRole('button', { name: '画像', exact: true }).click();
	await expect(page.getByRole('heading', { name: '资产画像' })).toBeVisible();
	await expect(page.getByText('数据保留期：告警 180 天、流量 14 天')).toBeVisible();
	await expect(page.getByText('该时间窗口内暂无此资产的告警记录。')).toBeVisible();
	const assetLink = page.getByRole('link', { name: '查看该资产相关告警' });
	const href = await assetLink.getAttribute('href');
	expect(href).toBeTruthy();
	const linkUrl = new URL(href!, base);
	expect(linkUrl.pathname).toBe('/alerts');
	expect(linkUrl.searchParams.get('asset_name')).toBe('db-1,web-1');
	expect(linkUrl.searchParams.has('asset')).toBe(false);
	await assetLink.click();
	await page.waitForURL(/\/alerts\?/);
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await expect.poll(() => new URL(page.url()).searchParams.get('asset_name')).toBe(
		'db-1,web-1'
	);
	// Splitting on the comma would match the seeded db-1/web-1 alerts; exact
	// asset_name returns none.
	await expect(
		page.locator('main li button').filter({ hasText: 'E2E High Severity Exploit' })
	).toHaveCount(0);
	await expect(
		page.locator('main li button').filter({ hasText: 'E2E DNS Tunnel Query' })
	).toHaveCount(0);
	const exactAssetInput = page
		.locator('label')
		.filter({ hasText: '精确资产名（asset_name' })
		.locator('input');
	await expect(exactAssetInput).toHaveValue('db-1,web-1');
});
