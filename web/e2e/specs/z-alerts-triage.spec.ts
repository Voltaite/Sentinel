import { expect, test } from '@playwright/test';

import { loginAs, openAlertDrawer, readDownloadedFile, waitForAlertRow } from '../flows';
import { DNS_ALERT, RELATED_ALERT } from '../seed-data';
import { readState } from '../state';

test('batch triage, status filter, timeseries and export work on the alerts page', async ({
	page
}) => {
	test.setTimeout(150_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await waitForAlertRow(page, DNS_ALERT.signatureZh);

	// --- timeseries chart and 7/15/30-day range selector ---
	await expect(page.getByRole('heading', { name: '告警时序' })).toBeVisible();
	const [seriesResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes('/api/v1/alerts/timeseries') && res.request().method() === 'GET'
		),
		page.getByRole('button', { name: '最近 15 天' }).click()
	]);
	expect(seriesResponse.status()).toBe(200);
	const seriesUrl = new URL(seriesResponse.url());
	expect(seriesUrl.searchParams.get('bucket_seconds')).toBe('300');
	expect(seriesUrl.searchParams.get('from')).toBeTruthy();
	await expect(page.getByText(/告警时序/).first()).toBeVisible();

	// --- multi-select and batch triage ---
	const dnsCheckbox = page.getByLabel(`选择告警 ${DNS_ALERT.signature}`);
	const relatedCheckbox = page.getByLabel(`选择告警 ${RELATED_ALERT.signature}`);
	await dnsCheckbox.check();
	await relatedCheckbox.check();
	await expect(page.getByText('已选 2 条')).toBeVisible();
	await page.getByLabel('批量处置状态').selectOption('closed');
	await page.getByLabel('批量处置备注').fill('e2e batch note');
	const [batchResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().endsWith('/api/v1/alerts/batch-state') &&
				res.request().method() === 'POST'
		),
		page.getByRole('button', { name: /批量处置（2）/ }).click()
	]);
	expect(batchResponse.status()).toBe(200);
	const batchBody = (await batchResponse.json()) as { updated: number };
	expect(batchBody.updated).toBe(2);
	await expect(page.getByText('已批量更新 2 条告警')).toBeVisible();
	await expect(page.getByText('已选 0 条')).toBeVisible();

	// --- status filter writes URL, shows merged state without opening the drawer, survives reload ---
	await page
		.locator('label')
		.filter({ hasText: '处置状态（status）' })
		.locator('select')
		.selectOption('closed');
	await expect.poll(() => new URL(page.url()).searchParams.get('status')).toBe('closed');
	await waitForAlertRow(page, DNS_ALERT.signatureZh);
	await expect(
		page.locator('main li').filter({ hasText: DNS_ALERT.signatureZh }).first()
	).toContainText('已关闭');
	await page.reload();
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await waitForAlertRow(page, DNS_ALERT.signatureZh);
	expect(new URL(page.url()).searchParams.get('status')).toBe('closed');

	// --- column visibility control persists in localStorage ---
	await page.getByText('列显示').click();
	const statusColumn = page.locator('label').filter({ hasText: '处置状态' }).locator('input');
	await statusColumn.uncheck();
	await expect.poll(() => page.evaluate(() => localStorage.getItem('sentinel.alerts.columns.v1'))).toContain(
		'"status":false'
	);
	await statusColumn.check();
	await page.getByText('列显示').click();

	// --- export JSON from the drawer ---
	const drawer = await openAlertDrawer(page, DNS_ALERT.signatureZh);
	const downloadPromise = page.waitForEvent('download');
	const exportResponsePromise = page.waitForResponse(
		(res) =>
			res.url().includes(`/api/v1/alerts/${DNS_ALERT.alertId}/export`) &&
			res.request().method() === 'GET'
	);
	await drawer.getByRole('button', { name: '导出 JSON' }).click();
	const exportResponse = await exportResponsePromise;
	const exportStatus = exportResponse.status();
	const exportBody = await exportResponse.text();
	expect(exportStatus, `export response: ${exportBody.slice(0, 400)}`).toBe(200);
	const download = await downloadPromise;
	expect(download.suggestedFilename()).toBe(`alert-${DNS_ALERT.alertId}.json`);
	expect(await download.failure()).toBeNull();
	const report = JSON.parse(
		readDownloadedFile(await download.path()).toString('utf8')
	) as {
		alert: { alert_id: string };
		raw: string;
		state: { status: string; note: string | null };
		related: { same_flow: unknown[] };
		timeline: { items: unknown[] };
		pcap: { items: unknown[] };
	};
	expect(report.alert.alert_id).toBe(DNS_ALERT.alertId);
	expect(report.state.status).toBe('closed');
	expect(report.state.note).toBe('e2e batch note');
	expect(typeof report.raw).toBe('string');
	expect(Array.isArray(report.related.same_flow)).toBe(true);
	expect(Array.isArray(report.timeline.items)).toBe(true);
	expect(Array.isArray(report.pcap.items)).toBe(true);

	await drawer.locator('summary').filter({ hasText: '扩展字段与原始数据' }).click();
	const rawResponsePromise = page.waitForResponse(
		(res) =>
			res.url().includes(`/api/v1/alerts/${DNS_ALERT.alertId}/raw`) &&
			res.request().method() === 'GET'
	);
	await drawer.getByRole('button', { name: '查看原始 EVE' }).click();
	const rawResponse = await rawResponsePromise;
	expect(rawResponse.status()).toBe(200);
	await expect(drawer.locator('pre').filter({ hasText: '{}' }).first()).toBeVisible();

	// Triage the open drawer alert into a state excluded by the current
	// `status=closed` filter: the row disappears, but the drawer keeps the new
	// state and note saving remains enabled.
	const [triageResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${DNS_ALERT.alertId}/state`) &&
				res.request().method() === 'PATCH'
		),
		drawer.getByRole('button', { name: '标记为误报' }).click()
	]);
	expect(triageResponse.status()).toBe(200);
	await expect(drawer.getByRole('button', { name: '重新打开' })).toBeVisible();
	await expect(drawer.getByText('误报').first()).toBeVisible();
	await drawer.locator('#alert-note').fill('after filter disappear');
	const saveButton = drawer.getByRole('button', { name: '保存备注' });
	await expect(saveButton).toBeEnabled();
	const [saveResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${DNS_ALERT.alertId}/state`) &&
				res.request().method() === 'PATCH'
		),
		saveButton.click()
	]);
	expect(saveResponse.status()).toBe(200);
	await expect(drawer.getByText('已保存备注：after filter disappear')).toBeVisible();
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(page.locator('main li').filter({ hasText: DNS_ALERT.signatureZh })).toHaveCount(0);
});
