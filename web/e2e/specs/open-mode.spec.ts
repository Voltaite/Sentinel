import fs from 'node:fs';
import path from 'node:path';

import { expect, test } from '@playwright/test';

import {
	clickNav,
	closeSavePanel,
	fetchJson,
	openAlertDrawer,
	saveAll,
	selectAlertDrawerTab,
	selectSettingsGroup,
	selectSettingsTab,
	syslogHostInput,
	topbarSaveButton,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT, SYSLOG_HOST_OPEN } from '../seed-data';
import { readState } from '../state';

test('open mode (require_auth=false): anonymous app shell, overview, triage and settings writes', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.open.url;

	// No login redirect: the anonymous identity goes straight into the app shell.
	const me = await fetchJson(page, `${base}/api/v1/auth/me`);
	expect(me.auth).toBe('anonymous');
	expect(me.effective_role).toBe('admin');

	await page.goto(`${base}/`);
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByText('开放模式 · 匿名')).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(page.getByRole('heading', { name: '告警趋势' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '最近告警' })).toBeVisible();

	// Anonymous visitors can drill into the filtered view and reset back.
	const overviewEventTypes = page.locator('section[aria-label="事件类型分布"]');
	const [openEventType] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('event_type') === HIGH_ALERT.eventType
			);
		}),
		overviewEventTypes
			.getByRole('button')
			.filter({ hasText: HIGH_ALERT.eventTypeLabel })
			.first()
			.click()
	]);
	expect(openEventType.status()).toBe(200);
	await expect
		.poll(() => new URL(page.url()).searchParams.get('event_type'))
		.toBe(HIGH_ALERT.eventType);
	const openFilterBar = page.locator('section[aria-label="筛选视图"]');
	await expect(openFilterBar).toBeVisible();
	await expect(openFilterBar.getByText(`事件类型：${HIGH_ALERT.eventTypeLabel}`)).toBeVisible();
	const [openReset] = await Promise.all([
		page.waitForResponse(
			(res) => new URL(res.url()).pathname === '/api/v1/overview'
		),
		openFilterBar.getByRole('button', { name: '重置筛选' }).click()
	]);
	expect(openReset.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByRole('heading', { name: '最近告警' })).toBeVisible();

	// Alert triage is operable without a login.
	await clickNav(page, '告警处置');
	await expect(page).toHaveURL(/\/alerts$/);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await expect(page.getByText('开放模式 · 匿名')).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '处置与 AI');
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

	// Overview still works with the anonymous identity.
	await clickNav(page, '总览');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '最近告警' })).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();

	// Settings page loads and PATCH + apply work in open mode (anonymous admin).
	await clickNav(page, '设置');
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();

	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(SYSLOG_HOST_OPEN);
	await expect(topbarSaveButton(page)).toHaveAttribute('data-pending-count', '1');
	await expect(topbarSaveButton(page)).toHaveAttribute('data-save-state', 'staged');
	const [applyResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings/apply' &&
				res.request().method() === 'POST'
		),
		saveAll(page, { closePanel: false })
	]);
	expect(applyResponse.status(), 'POST /api/v1/settings/apply').toBe(200);
	const applyResult = (await applyResponse.json()) as Record<string, unknown>;
	expect(applyResult.message).toBe('configuration applied');
	expect(applyResult.needs_restart ?? []).toEqual([]);
	for (const removed of ['version', 'status', 'diff', 'draft_pending', 'source_version']) {
		expect(applyResult, `apply response must not include ${removed}`).not.toHaveProperty(removed);
	}
	await expect(page.getByTestId('save-summary')).toContainText('配置已应用');
	await closeSavePanel(page);
	await expect(page.getByText('草稿待应用')).toHaveCount(0);
	await expect(page.getByRole('tab', { name: '应用与版本' })).toHaveCount(0);
	await expect(topbarSaveButton(page)).toHaveAttribute('data-save-state', 'success');
	await expect(topbarSaveButton(page)).toHaveAttribute('data-pending-count', '0');

	const settings = await fetchJson(page, `${base}/api/v1/settings`);
	expect(settings.syslog_host).toBe(SYSLOG_HOST_OPEN);
	expect((settings.last_apply as { status?: string } | null)?.status).toBe('applied');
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
