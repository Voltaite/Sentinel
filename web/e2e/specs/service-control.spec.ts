import { expect, test } from '@playwright/test';

import { loginAs } from '../flows';
import { readState } from '../state';

// This spec only opens and cancels the confirmation dialogs. It must never
// confirm: the test host may have the real control helper installed.
test('admin sees service control dialogs and can cancel them without side effects', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	const systemRequests: string[] = [];
	page.on('request', (request) => {
		if (new URL(request.url()).pathname.startsWith('/api/v1/system/')) {
			systemRequests.push(`${request.method()} ${new URL(request.url()).pathname}`);
		}
	});
	// Network-level guard: even a UI regression must not reach a real control helper.
	await page.route('**/api/v1/system/**', (route) => route.abort());

	await loginAs(page, base, state.admin.username, state.admin.password);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true })).toBeVisible();

	const panel = page.getByTestId('service-control-panel');
	await expect(panel).toBeVisible();
	await expect(panel.getByRole('heading', { name: '服务控制' })).toBeVisible();
	const restartButton = page.getByTestId('restart-sentinel-button');
	const reloadButton = page.getByTestId('reload-suricata-button');
	await expect(restartButton).toHaveText('重启 Sentinel 服务');
	await expect(reloadButton).toHaveText('重载 Suricata 规则');
	await expect(restartButton).toBeEnabled();
	await expect(reloadButton).toBeEnabled();

	// Restart dialog: open, assert the caveats, cancel with the button.
	await restartButton.click();
	let restartDialog = page.getByRole('alertdialog', { name: '确认重启 Sentinel 服务' });
	await expect(restartDialog).toBeVisible();
	await expect(restartDialog).toContainText('WebUI 与 API 会短暂中断');
	await expect(restartDialog).toContainText('通常数秒，最长可能接近 90 秒或更久');
	await expect(restartDialog).toContainText('Suricata 继续抓包');
	await expect(restartDialog).toContainText('配置、规则与数据不变');
	await expect(restartDialog).toContainText('已应用并标记「待重启」的设置会在服务恢复后生效');
	await expect(restartDialog).toContainText('不会重新加载 Suricata 主配置');
	await restartDialog.getByRole('button', { name: '取消', exact: true }).click();
	await expect(restartDialog).toHaveCount(0);
	await expect(restartButton).toBeFocused();

	// Reopen and close with Escape; focus returns to the trigger.
	await restartButton.click();
	restartDialog = page.getByRole('alertdialog', { name: '确认重启 Sentinel 服务' });
	await expect(restartDialog).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(restartDialog).toHaveCount(0);
	await expect(restartButton).toBeFocused();

	// Reload dialog: open, assert the caveats, cancel.
	await reloadButton.click();
	const reloadDialog = page.getByRole('alertdialog', { name: '确认重载 Suricata 规则' });
	await expect(reloadDialog).toBeVisible();
	await expect(reloadDialog).toContainText('重新加载当前规则集');
	await expect(reloadDialog).toContainText('不中断抓包，也不重启 Sentinel 服务');
	await expect(reloadDialog).toContainText('不会重新读取 Suricata 主配置');
	await reloadDialog.getByRole('button', { name: '取消', exact: true }).click();
	await expect(reloadDialog).toHaveCount(0);
	await expect(reloadButton).toBeFocused();

	expect(systemRequests, 'cancelling must not call system control endpoints').toEqual([]);
});

test('viewer cannot see service control on the settings page', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '仅管理员可访问配置管理' })).toBeVisible();
	await expect(page.getByTestId('service-control-panel')).toHaveCount(0);
	await expect(page.getByTestId('restart-sentinel-button')).toHaveCount(0);
	await expect(page.getByTestId('reload-suricata-button')).toHaveCount(0);
});
