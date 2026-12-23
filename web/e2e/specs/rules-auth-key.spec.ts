import { expect, test } from '@playwright/test';

import {
	openSavePanel,
	ruleSourceAuthKeyInput,
	ruleSourceClearCheckbox,
	ruleSourceRow,
	saveAll,
	selectSettingsGroup,
	selectSettingsTab,
	topbarSaveButton
} from '../flows';
import { installRestartMocks } from '../mocks';
import { RULE_SOURCE } from '../seed-data';
import { readState } from '../state';

const FAKE_KEY = 'e2e-test-auth-key-123';

test('settings rules source access key is write-only across save, apply and clear', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	// Dedicated open-mode server: isolated from auth-flow/open-mode version state.
	const base = state.rules.url;
	const settingsWrites: string[] = [];
	page.on('request', (request) => {
		const url = new URL(request.url());
		const method = request.method();
		if (
			method !== 'GET' &&
			method !== 'HEAD' &&
			(url.pathname === '/api/v1/settings' ||
				url.pathname === '/api/v1/settings/apply')
		) {
			settingsWrites.push(`${method} ${url.pathname}`);
		}
	});
	// rules.sources changes are not hot: the save auto-restarts the service.
	// Mock restart/operations/health so the host control helper is never called.
	const restartMocks = await installRestartMocks(page);

	await page.goto(`${base}/settings`);
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();

	const saveButton = topbarSaveButton(page);
	await selectSettingsGroup(page, '规则调度');
	const row = ruleSourceRow(page, RULE_SOURCE.name);
	await expect(row).toBeVisible();
	await expect(row, 'source URL must stay hidden').not.toContainText(RULE_SOURCE.url);
	await expect(row.getByText('未配置', { exact: true })).toBeVisible();
	await expect(row.getByText('保持不变', { exact: true })).toBeVisible();
	await expect(ruleSourceClearCheckbox(page, RULE_SOURCE.name)).toBeDisabled();

	const input = ruleSourceAuthKeyInput(page, RULE_SOURCE.name);
	await expect(input).toHaveAttribute('type', 'password');
	await expect(input).toHaveAttribute('autocomplete', 'new-password');
	await expect(input).toHaveValue('');

	// Local validation rejects the literal placeholder in real time and queues a
	// validation issue; saving blocks at the validate stage without any request.
	await input.fill('***');
	await expect(row.getByText('本次将设置', { exact: true })).toBeVisible();
	await expect(row.getByRole('alert')).toContainText('***');
	const describedBy = await input.getAttribute('aria-describedby');
	expect(describedBy, 'error id is wired through aria-describedby').toBeTruthy();
	await expect(page.locator(`#${describedBy}`)).toContainText('***');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');

	await saveAll(page, { expectState: 'error', timeout: 15_000 });
	expect(settingsWrites, 'validation failure must not send PATCH/apply').toEqual([]);
	expect(restartMocks.restartPosts, 'validation failure must not restart').toBe(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');
	const panel = await openSavePanel(page);
	await expect(panel.getByTestId('save-global-notice')).toContainText('校验');
	const failedItem = panel.getByTestId('save-item').first();
	await expect(failedItem).toHaveAttribute('data-item-status', 'failed');
	await expect(failedItem).toContainText('校验未通过');
	await expect(failedItem).toContainText('***');

	// Locating the failed item focuses the offending credential input.
	await failedItem.getByTestId('save-item-locate').click();
	await expect(panel).toHaveCount(0);
	await expect(ruleSourceAuthKeyInput(page, RULE_SOURCE.name)).toBeFocused();

	// Filling a new key clears the validation error and stages the item again.
	await input.fill(FAKE_KEY);
	await expect(row.getByText('本次将设置', { exact: true })).toBeVisible();
	await expect(row.getByRole('alert')).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');

	const [patchResponse, applyResponse] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().endsWith('/api/v1/settings') && res.request().method() === 'PATCH'
		),
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings/apply' &&
				res.request().method() === 'POST'
		),
		saveAll(page, { timeout: 30_000 })
	]);
	expect(patchResponse.status()).toBe(200);
	expect(applyResponse.status()).toBe(200);
	expect(settingsWrites, 'first valid save sends one PATCH then one apply').toEqual([
		'PATCH /api/v1/settings',
		'POST /api/v1/settings/apply'
	]);
	const patchBody = patchResponse.request().postDataJSON() as {
		rule_source_auth_keys?: Record<string, string>;
	};
	expect(patchBody.rule_source_auth_keys).toEqual({ [RULE_SOURCE.name]: FAKE_KEY });
	expect(await patchResponse.text()).not.toContain(FAKE_KEY);
	const applyBody = (await applyResponse.json()) as Record<string, unknown>;
	expect(applyBody.message).toBe('configuration applied');
	expect(applyBody.needs_restart ?? []).toContain('rules.sources');
	for (const removed of ['version', 'status', 'diff', 'draft_pending', 'source_version']) {
		expect(applyBody, `apply response must not include ${removed}`).not.toHaveProperty(removed);
	}
	expect(restartMocks.restartPosts, 'needs_restart auto-restarts once').toBe(1);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(page.locator('body')).not.toContainText(FAKE_KEY);
	const panelAfterSave = await openSavePanel(page);
	await expect(panelAfterSave.getByTestId('save-summary')).toContainText('成功 2');
	await expect(panelAfterSave.getByTestId('save-summary')).toContainText('失败 0');
	await expect(panelAfterSave.getByTestId('save-summary')).toContainText('服务已重启');
	await panelAfterSave.getByTestId('save-panel-close').click();

	// The remounted form shows configured state with an empty input.
	await selectSettingsGroup(page, '规则调度');
	const configuredRow = ruleSourceRow(page, RULE_SOURCE.name);
	await expect(configuredRow.getByText('已配置', { exact: true })).toBeVisible();
	await expect(configuredRow.getByText('保持不变', { exact: true })).toBeVisible();
	await expect(ruleSourceAuthKeyInput(page, RULE_SOURCE.name)).toHaveValue('');
	await expect(ruleSourceClearCheckbox(page, RULE_SOURCE.name)).toBeEnabled();

	const settingsText = await (await page.request.get(`${base}/api/v1/settings`)).text();
	expect(settingsText).not.toContain(FAKE_KEY);
	const exportText = await (await page.request.get(`${base}/api/v1/settings/export`)).text();
	expect(exportText).not.toContain(FAKE_KEY);
	const auditText = await (await page.request.get(`${base}/api/v1/audit?limit=100`)).text();
	expect(auditText).not.toContain(FAKE_KEY);

	// Clearing sends an empty string and disables the password input while checked.
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, '规则调度');
	const clearRow = ruleSourceRow(page, RULE_SOURCE.name);
	await expect(clearRow.getByText('已配置', { exact: true })).toBeVisible();
	const clearBox = ruleSourceClearCheckbox(page, RULE_SOURCE.name);
	await clearBox.check();
	await expect(clearRow.getByText('清除', { exact: true })).toBeVisible();
	const lockedInput = ruleSourceAuthKeyInput(page, RULE_SOURCE.name);
	await expect(lockedInput).toBeDisabled();
	await expect(lockedInput).toHaveValue('');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');

	const [clearResponse, clearApplyResponse] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().endsWith('/api/v1/settings') && res.request().method() === 'PATCH'
		),
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings/apply' &&
				res.request().method() === 'POST'
		),
		saveAll(page, { timeout: 30_000 })
	]);
	expect(clearResponse.status()).toBe(200);
	expect(clearApplyResponse.status()).toBe(200);
	const clearBody = clearResponse.request().postDataJSON() as {
		rule_source_auth_keys?: Record<string, string>;
	};
	expect(clearBody.rule_source_auth_keys).toEqual({ [RULE_SOURCE.name]: '' });
	expect(restartMocks.restartPosts, 'clearing restores startup config so no second restart').toBe(1);

	await selectSettingsGroup(page, '规则调度');
	const clearedRow = ruleSourceRow(page, RULE_SOURCE.name);
	await expect(clearedRow.getByText('未配置', { exact: true })).toBeVisible();
	await expect(ruleSourceAuthKeyInput(page, RULE_SOURCE.name)).toHaveValue('');
	await expect(ruleSourceClearCheckbox(page, RULE_SOURCE.name)).toBeDisabled();
	await expect(page.locator('body')).not.toContainText(FAKE_KEY);
	const finalSettingsText = await (
		await page.request.get(`${base}/api/v1/settings`)
	).text();
	expect(finalSettingsText).not.toContain(FAKE_KEY);
	const finalExportText = await (
		await page.request.get(`${base}/api/v1/settings/export`)
	).text();
	expect(finalExportText).not.toContain(FAKE_KEY);
	const finalAuditText = await (
		await page.request.get(`${base}/api/v1/audit?limit=100`)
	).text();
	expect(finalAuditText).not.toContain(FAKE_KEY);
});
