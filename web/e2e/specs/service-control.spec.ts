import { expect, test } from '@playwright/test';

import { loginAs, openSavePanel, savePanelLocator, topbarSaveButton } from '../flows';
import { readState } from '../state';

test('admin sees service control dialogs, cancels without side effects, and queues actions only on confirm', async ({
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
	await expect(page.getByText('已应用版本', { exact: true }).first()).toBeVisible();

	const panel = page.getByTestId('service-control-panel');
	await expect(panel).toBeVisible();
	await expect(panel.getByRole('heading', { name: '服务控制' })).toBeVisible();
	const restartButton = page.getByTestId('restart-sentinel-button');
	const reloadButton = page.getByTestId('reload-rules-button');
	const saveButton = topbarSaveButton(page);
	await expect(restartButton).toHaveText('重启 Sentinel 服务');
	await expect(reloadButton).toHaveText('重载检测规则');
	await expect(restartButton).toBeEnabled();
	await expect(reloadButton).toBeEnabled();

	// Restart dialog: open, assert the staged-queue caveats, cancel with the button.
	await restartButton.click();
	let restartDialog = page.getByRole('alertdialog', { name: '确认重启 Sentinel 服务' });
	await expect(restartDialog).toBeVisible();
	await expect(restartDialog).toContainText('确认后将加入待保存队列');
	await expect(restartDialog).toContainText('点击顶栏保存后');
	await expect(restartDialog).toContainText('最长约 90 秒');
	await expect(restartDialog).toContainText('请勿关闭页面');
	await expect(restartDialog).toContainText('检测引擎继续抓包');
	await expect(restartDialog).toContainText('配置、规则与数据不变');
	await expect(restartDialog).toContainText('已应用并标记「待重启」的设置会在服务恢复后生效');
	await expect(restartDialog).toContainText('不会重新加载检测引擎主配置');
	await restartDialog.getByRole('button', { name: '取消', exact: true }).click();
	await expect(restartDialog).toHaveCount(0);
	await expect(restartButton).toBeFocused();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');

	// Reopen and close with Escape; focus returns to the trigger.
	await restartButton.click();
	restartDialog = page.getByRole('alertdialog', { name: '确认重启 Sentinel 服务' });
	await expect(restartDialog).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(restartDialog).toHaveCount(0);
	await expect(restartButton).toBeFocused();

	// Confirm restart: only enqueued, no system request.
	await restartButton.click();
	restartDialog = page.getByRole('alertdialog', { name: '确认重启 Sentinel 服务' });
	await expect(restartDialog).toBeVisible();
	await restartDialog.getByRole('button', { name: '确认重启', exact: true }).click();
	await expect(restartDialog).toHaveCount(0);
	await expect(panel.getByTestId('service-control-notice')).toContainText(
		'已加入待保存队列，点击顶栏保存后执行'
	);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	expect(systemRequests, 'confirming restart must not call system control endpoints').toEqual([]);

	// The save panel lists it as a dangerous item; undo removes it.
	let savePanel = await openSavePanel(page);
	await expect(savePanel.getByTestId('save-item')).toHaveCount(1);
	const restartItem = savePanel.getByTestId('save-item').first();
	await expect(restartItem).toHaveAttribute('data-domain', 'service');
	await expect(restartItem).toHaveAttribute('data-item-danger', 'true');
	await expect(restartItem).toContainText('重启服务');
	await expect(savePanel.getByTestId('save-danger-summary')).toContainText('危险操作');
	await restartItem.getByTestId('save-item-undo').click();
	await expect(savePanel.getByTestId('save-item')).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');
	await expect(panel.getByTestId('service-control-notice')).toHaveCount(0);
	await savePanel.getByTestId('save-panel-close').click();
	await expect(savePanelLocator(page)).toHaveCount(0);

	// Reload dialog: open, assert the caveats, cancel.
	await reloadButton.click();
	const reloadDialog = page.getByRole('alertdialog', { name: '确认重载检测规则' });
	await expect(reloadDialog).toBeVisible();
	await expect(reloadDialog).toContainText('确认后将加入待保存队列');
	await expect(reloadDialog).toContainText('重新加载当前规则集');
	await expect(reloadDialog).toContainText('不中断抓包，也不重启 Sentinel 服务');
	await expect(reloadDialog).toContainText('不会重新读取检测引擎主配置');
	await reloadDialog.getByRole('button', { name: '取消', exact: true }).click();
	await expect(reloadDialog).toHaveCount(0);
	await expect(reloadButton).toBeFocused();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');

	// Confirm reload: only enqueued, no system request; the notice clears on undo.
	await reloadButton.click();
	const reloadConfirm = page.getByRole('alertdialog', { name: '确认重载检测规则' });
	await reloadConfirm.getByRole('button', { name: '确认重载', exact: true }).click();
	await expect(reloadConfirm).toHaveCount(0);
	await expect(panel.getByTestId('service-control-notice')).toBeVisible();
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	savePanel = await openSavePanel(page);
	await expect(savePanel.getByTestId('save-item')).toHaveCount(1);
	const reloadItem = savePanel.getByTestId('save-item').first();
	await expect(reloadItem).toHaveAttribute('data-domain', 'rules');
	await expect(reloadItem).toContainText('重载检测规则');
	await expect(reloadItem).toHaveAttribute('data-item-danger', 'true');
	await reloadItem.getByTestId('save-item-undo').click();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');
	await expect(panel.getByTestId('service-control-notice')).toHaveCount(0);

	expect(systemRequests, 'cancelling or queueing must not call system control endpoints').toEqual([]);
});

test('viewer cannot see service control on the settings page', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '仅管理员可访问配置管理' })).toBeVisible();
	await expect(page.getByTestId('service-control-panel')).toHaveCount(0);
	await expect(page.getByTestId('restart-sentinel-button')).toHaveCount(0);
	await expect(page.getByTestId('reload-rules-button')).toHaveCount(0);
});
