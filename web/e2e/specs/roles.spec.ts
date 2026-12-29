import { expect, test } from '@playwright/test';

import {
	expandGroupForSignature,
	loginAs,
	openAlertDrawer,
	selectAlertDrawerTab,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT, SCAN_ALERT } from '../seed-data';
import { readState } from '../state';

test('viewer is read-only in alerts and cannot open settings', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await expect(page.getByText('只读', { exact: true })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	await expect(
		page.getByText(/当前账号为只读账号，可查看告警与下载 PCAP，但不能确认、关闭、备注或创建抑制规则。/)
	).toBeVisible();

	const writes: string[] = [];
	page.on('request', (request) => {
		if (request.method() === 'GET' || request.method() === 'HEAD') return;
		const pathname = new URL(request.url()).pathname;
		if (pathname.startsWith('/api/v1/alerts')) {
			writes.push(`${request.method()} ${pathname}`);
		}
	});

	const groupItem = await expandGroupForSignature(page, HIGH_ALERT.signatureZh);
	await expect(groupItem.getByTestId('alert-group-actions')).toContainText('只读账号');
	await expect(groupItem.locator('[data-testid^="alert-group-action-"]')).toHaveCount(0);
	const batchBar = page.getByTestId('alert-group-batch-bar');
	await expect(batchBar).toContainText('只读账号不可批量处置');
	await expect(page.getByTestId('alert-group-batch-submit')).toHaveCount(0);
	await expect(page.getByLabel(/^选择告警组 /).first()).toBeEnabled();

	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	await expect(drawer.getByRole('button', { name: '已确认', exact: true })).toBeDisabled();
	await expect(drawer.getByRole('button', { name: '已关闭', exact: true })).toBeDisabled();
	await expect(drawer.locator('#alert-note')).toBeDisabled();
	await expect(drawer.getByRole('button', { name: '保存备注' })).toBeDisabled();
	await drawer.getByTestId('alert-suppression-section').locator('summary').click();
	await expect(drawer.getByRole('button', { name: '创建抑制规则' })).toBeDisabled();
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	expect(writes, 'viewer must not issue alert write requests').toEqual([]);

	await page.goto(`${base}/settings`);
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '仅管理员可访问配置管理' })).toBeVisible();
	await expect(
		page.getByText(/当前账号为只读，仅管理员可访问配置管理与审计日志。/)
	).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(page.getByRole('tab', { name: '应用与版本' })).toHaveCount(0);
	await expect(page.getByRole('button', { name: '重新生成配置文件' })).toHaveCount(0);
	const denied = await page.request.get(`${base}/api/v1/settings`);
	expect(denied.status()).toBe(403);
});

test('analyst can triage alerts but cannot open settings', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await expect(page.getByText('分析员', { exact: true })).toBeVisible();
	await waitForAlertRow(page, SCAN_ALERT.signatureZh);

	const drawer = await openAlertDrawer(page, SCAN_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const ackButton = drawer.getByRole('button', { name: '已确认', exact: true });
	await expect(ackButton).toBeEnabled();
	const [response] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${SCAN_ALERT.alertId}/state`) &&
				res.request().method() === 'PATCH'
		),
		ackButton.click()
	]);
	expect(response.status()).toBe(200);
	await expect(drawer.locator('p[role="status"]')).toHaveText('已确认');
	await expect(page.getByText('已已确认')).toHaveCount(0);
	await expect(drawer.getByRole('button', { name: '重新打开' })).toBeVisible();
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '仅管理员可访问配置管理' })).toBeVisible();
	await expect(
		page.getByText(/当前账号为分析员，仅管理员可访问配置管理与审计日志。/)
	).toBeVisible();
	const denied = await page.request.get(`${base}/api/v1/settings`);
	expect(denied.status()).toBe(403);
});
