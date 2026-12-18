import fs from 'node:fs';
import path from 'node:path';

import { expect, test } from '@playwright/test';

import {
	applySettingsFromBanner,
	clickNav,
	fetchJson,
	openAlertDrawer,
	saveSettingsDraft,
	selectSettingsGroup,
	selectSettingsTab,
	syslogHostInput,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT, SYSLOG_HOST_OPEN } from '../seed-data';
import { readState } from '../state';

test('open mode (require_auth=false): anonymous app shell, triage, dashboard and settings writes', async ({
	page
}) => {
	test.setTimeout(150_000);
	const state = readState();
	const base = state.open.url;

	// No login redirect: the anonymous identity goes straight into the app shell.
	const me = await fetchJson(page, `${base}/api/v1/auth/me`);
	expect(me.auth).toBe('anonymous');
	expect(me.effective_role).toBe('admin');

	await page.goto(`${base}/`);
	await expect(page).toHaveURL(/\/alerts$/);
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await expect(page.getByText('开放模式 · 匿名')).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	// Alert triage is operable without a login.
	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await expect(drawer.getByRole('button', { name: '已确认', exact: true })).toBeEnabled();
	const [triageResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${HIGH_ALERT.alertId}/state`) &&
				res.request().method() === 'PATCH'
		),
		drawer.getByRole('button', { name: '已确认', exact: true }).click()
	]);
	expect(triageResponse.status()).toBe(200);
	await expect(drawer.locator('p[role="status"]')).toHaveText('已确认');
	await expect(page.getByText('已已确认')).toHaveCount(0);
	await expect(drawer.getByRole('button', { name: '重新打开' })).toBeVisible();
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	const triageState = await fetchJson(
		page,
		`${base}/api/v1/alerts/${HIGH_ALERT.alertId}/state`
	);
	expect(triageState.status).toBe('acknowledged');

	// Dashboard works with the anonymous identity.
	await clickNav(page, '统计');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '统计驾驶舱' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '最近事件' })).toBeVisible();

	// Settings page loads and PATCH + apply work in open mode (anonymous admin).
	await clickNav(page, '设置');
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true })).toBeVisible();

	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(SYSLOG_HOST_OPEN);
	await saveSettingsDraft(page);
	await expect(page.getByText('草稿待应用')).toBeVisible();
	const applyResult = await applySettingsFromBanner(page);
	expect(applyResult.version).toBe(1);
	expect(applyResult.status).toBe('applied');
	await expect(page.getByText(/版本 v1 · applied/)).toBeVisible();

	const settings = await fetchJson(page, `${base}/api/v1/settings`);
	expect(settings.applied_version).toBe(1);
	expect(settings.syslog_host).toBe(SYSLOG_HOST_OPEN);
	const syslogJson = JSON.parse(
		fs.readFileSync(
			path.join(state.open.dir, 'data', 'generated', 'syslog.json'),
			'utf8'
		)
	) as { host: string };
	expect(syslogJson.host).toBe(SYSLOG_HOST_OPEN);

	// Token creation is explicitly unavailable for the anonymous identity.
	await selectSettingsTab(page, 'API 令牌');
	await expect(page.getByText(/开放模式匿名身份不能管理 API 令牌/)).toBeVisible();
});
