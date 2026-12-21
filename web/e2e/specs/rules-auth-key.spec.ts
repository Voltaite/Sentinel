import { expect, test } from '@playwright/test';

import {
	applySettingsFromBanner,
	ruleSourceAuthKeyInput,
	ruleSourceClearCheckbox,
	ruleSourceRow,
	selectSettingsGroup,
	selectSettingsTab
} from '../flows';
import { RULE_SOURCE } from '../seed-data';
import { readState } from '../state';

const FAKE_KEY = 'e2e-test-auth-key-123';

test('settings rules source access key is write-only across save, apply and clear', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	// Dedicated open-mode server: isolated from auth-flow/open-mode version state.
	const base = state.rules.url;
	let patchRequests = 0;
	page.on('request', (request) => {
		if (
			request.method() === 'PATCH' &&
			new URL(request.url()).pathname === '/api/v1/settings'
		) {
			patchRequests += 1;
		}
	});

	await page.goto(`${base}/settings`);
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true }).first()).toBeVisible();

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

	// Local validation rejects the literal placeholder without sending a PATCH.
	await input.fill('***');
	await expect(row.getByText('本次将设置', { exact: true })).toBeVisible();
	await page.getByRole('button', { name: '保存草稿', exact: true }).click();
	await expect(row.getByRole('alert')).toContainText('***');
	const describedBy = await input.getAttribute('aria-describedby');
	expect(describedBy, 'error id is wired through aria-describedby').toBeTruthy();
	await expect(page.locator(`#${describedBy}`)).toContainText('***');

	// Filling a new key enables the set semantics and sends it once.
	await input.fill(FAKE_KEY);
	await expect(row.getByText('本次将设置', { exact: true })).toBeVisible();
	await expect(row.getByRole('alert')).toHaveCount(0);
	const [patchResponse] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().endsWith('/api/v1/settings') && res.request().method() === 'PATCH'
		),
		page.getByRole('button', { name: '保存草稿', exact: true }).click()
	]);
	expect(patchResponse.status()).toBe(200);
	expect(patchRequests, 'only the valid draft triggered PATCH').toBe(1);
	const patchBody = patchResponse.request().postDataJSON() as {
		rule_source_auth_keys?: Record<string, string>;
	};
	expect(patchBody.rule_source_auth_keys).toEqual({ [RULE_SOURCE.name]: FAKE_KEY });
	expect(await patchResponse.text()).not.toContain(FAKE_KEY);
	await expect(page.getByText(/草稿已保存/).first()).toBeVisible();
	await expect(page.locator('body')).not.toContainText(FAKE_KEY);

	// The remounted form shows configured state with an empty input.
	await selectSettingsGroup(page, '规则调度');
	const configuredRow = ruleSourceRow(page, RULE_SOURCE.name);
	await expect(configuredRow.getByText('已配置', { exact: true })).toBeVisible();
	await expect(configuredRow.getByText('保持不变', { exact: true })).toBeVisible();
	await expect(ruleSourceAuthKeyInput(page, RULE_SOURCE.name)).toHaveValue('');
	await expect(ruleSourceClearCheckbox(page, RULE_SOURCE.name)).toBeEnabled();

	const applyResult = await applySettingsFromBanner(page);
	expect(applyResult.status).toBe('applied');
	const settingsText = await (await page.request.get(`${base}/api/v1/settings`)).text();
	expect(settingsText).not.toContain(FAKE_KEY);
	const versionsText = await (
		await page.request.get(`${base}/api/v1/settings/versions?limit=5`)
	).text();
	expect(versionsText).not.toContain(FAKE_KEY);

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

	const [clearResponse] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().endsWith('/api/v1/settings') && res.request().method() === 'PATCH'
		),
		page.getByRole('button', { name: '保存草稿', exact: true }).click()
	]);
	expect(clearResponse.status()).toBe(200);
	const clearBody = clearResponse.request().postDataJSON() as {
		rule_source_auth_keys?: Record<string, string>;
	};
	expect(clearBody.rule_source_auth_keys).toEqual({ [RULE_SOURCE.name]: '' });
	await expect(page.getByText(/草稿已保存/).first()).toBeVisible();

	await selectSettingsGroup(page, '规则调度');
	const clearedRow = ruleSourceRow(page, RULE_SOURCE.name);
	await expect(clearedRow.getByText('未配置', { exact: true })).toBeVisible();
	await expect(ruleSourceAuthKeyInput(page, RULE_SOURCE.name)).toHaveValue('');
	await expect(ruleSourceClearCheckbox(page, RULE_SOURCE.name)).toBeDisabled();
	await expect(page.locator('body')).not.toContainText(FAKE_KEY);
});
