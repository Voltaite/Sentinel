import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Page } from '@playwright/test';

import {
	applySettingsFromBanner,
	clickNav,
	fetchJson,
	insertLiveAlert,
	openAlertDrawer,
	readDownloadedFile,
	saveSettingsDraft,
	selectSettingsGroup,
	selectSettingsTab,
	syslogHostInput,
	waitForAlertRow
} from '../flows';
import {
	HIGH_ALERT,
	LIVE_ALERT,
	PCAP_CONTENT,
	RELATED_ALERT,
	SCAN_ALERT,
	SYSLOG_HOST_A,
	SYSLOG_HOST_B
} from '../seed-data';
import { readState } from '../state';

function searchParam(page: Page, key: string): string | null {
	return new URL(page.url()).searchParams.get(key);
}

test('authenticated main flow: login, alerts, SSE, triage, PCAP, dashboard, settings and audit', async ({
	page
}) => {
	test.setTimeout(240_000);
	const state = readState();
	const base = state.auth.url;
	let authMeRequests = 0;
	page.on('request', (request) => {
		if (new URL(request.url()).pathname === '/api/v1/auth/me') authMeRequests += 1;
	});

	// --- 1. Unauthenticated visit redirects to /login, then admin logs in ---
	await page.goto(`${base}/`);
	await expect(page).toHaveURL(/\/login\?redirectTo=/);
	await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
	await page.locator('#username').fill(state.admin.username);
	await page.locator('#password').fill(state.admin.password);
	await page.getByRole('button', { name: '登录', exact: true }).click();
	await expect(page).toHaveURL(/\/alerts$/);
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	await expect(
		page.locator('main li button').filter({ hasText: HIGH_ALERT.signature })
	).toHaveCount(0);
	await expect(page.getByText(`已加载 ${state.seedAlertCount} 条`)).toBeVisible();
	await expect(page.getByText(state.admin.username)).toBeVisible();

	// --- 2. SSE: live insert shows the pending banner, no auto-jump, refresh adds it ---
	await expect(page.getByText('实时已连接')).toBeVisible({ timeout: 20_000 });
	await insertLiveAlert(state);
	await expect(page.getByText(/1 条新告警/).first()).toBeVisible({ timeout: 20_000 });
	await expect(page.locator('main li button').filter({ hasText: LIVE_ALERT.signatureZh })).toHaveCount(0);
	expect(new URL(page.url()).pathname).toBe('/alerts');
	await page.locator('[aria-live="polite"] button').click();
	await waitForAlertRow(page, LIVE_ALERT.signatureZh);
	await expect(page.getByText(/1 条新告警/)).toHaveCount(0);

	// --- 3. Filters write URL, survive reload and browser back/forward ---
	await page.getByRole('button', { name: '严重', exact: true }).click();
	await expect.poll(() => searchParam(page, 'severity')).toBe('1');
	await expect(page.getByText('已加载 1 条')).toBeVisible();
	await expect(page.locator('main li button').filter({ hasText: HIGH_ALERT.signatureZh })).toHaveCount(1);
	await expect(page.locator('main li button').filter({ hasText: RELATED_ALERT.signatureZh })).toHaveCount(0);
	await expect(page.locator('main li button').filter({ hasText: LIVE_ALERT.signatureZh })).toHaveCount(0);

	const eventTypeInput = page.locator('label').filter({ hasText: '事件类型' }).locator('input').first();
	await eventTypeInput.fill('network_attack');
	await eventTypeInput.press('Enter');
	await expect.poll(() => searchParam(page, 'event_type')).toBe('network_attack');
	await expect(page.getByText('已加载 1 条')).toBeVisible();
	await expect(page.locator('main li button').filter({ hasText: HIGH_ALERT.signatureZh })).toHaveCount(1);

	await page.reload();
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	expect(new URL(page.url()).searchParams.get('severity')).toBe('1');
	expect(new URL(page.url()).searchParams.get('event_type')).toBe('network_attack');
	await expect(
		page.locator('label').filter({ hasText: '事件类型' }).locator('input').first()
	).toHaveValue('network_attack');
	const severityFilterSection = page.locator('section').filter({ hasText: '严重级别' });
	await expect(severityFilterSection.locator('button[aria-pressed="true"]')).toHaveText('严重');

	await clickNav(page, '统计');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '统计驾驶舱' })).toBeVisible();
	await page.goBack();
	await expect(page).toHaveURL(/\/alerts\?.*severity=1.*event_type=network_attack/);
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	await expect(page.getByText('已加载 1 条')).toBeVisible();
	expect(new URL(page.url()).searchParams.get('event_type')).toBe('network_attack');

	await page.getByRole('button', { name: '重置筛选' }).click();
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await waitForAlertRow(page, LIVE_ALERT.signatureZh);
	await expect(page.getByText(/已加载 \d+ 条/)).toBeVisible();

	// --- 4. Detail drawer: related alerts, timeline, triage persistence ---
	let drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await expect(drawer.getByText(RELATED_ALERT.signatureZh).first()).toBeVisible();
	await expect(drawer.getByText('尝试获取管理员权限').first()).toBeVisible();
	await expect(drawer.getByText(/流 1234567890123456789/).first()).toBeVisible();
	await expect(
		drawer.getByText(/流 已关闭（发往服务器 1200 字节，发往客户端 3400 字节）/)
	).toBeVisible();

	await drawer.getByRole('button', { name: '已确认', exact: true }).click();
	await expect(drawer.locator('p[role="status"]')).toHaveText('已确认');
	await expect(page.getByText('已已确认')).toHaveCount(0);
	await expect(drawer.getByRole('button', { name: '重新打开' })).toBeVisible();

	await drawer.locator('#alert-note').fill('e2e triage note');
	const [noteResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${HIGH_ALERT.alertId}/state`) &&
				res.request().method() === 'PATCH'
		),
		drawer.getByRole('button', { name: '保存备注' }).click()
	]);
	expect(noteResponse.status()).toBe(200);
	await expect(drawer.getByText('已保存备注：e2e triage note')).toBeVisible();

	const [closeResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${HIGH_ALERT.alertId}/state`) &&
				res.request().method() === 'PATCH'
		),
		drawer.getByRole('button', { name: '已关闭', exact: true }).click()
	]);
	expect(closeResponse.status()).toBe(200);
	await expect(drawer.locator('header').getByText('已关闭', { exact: true })).toBeVisible();
	await expect(drawer.locator('p[role="status"]')).toHaveText('已关闭');
	await expect(page.getByText('已已关闭')).toHaveCount(0);
	await expect
		.poll(async () => {
			const body = await fetchJson(
				page,
				`${base}/api/v1/alerts/${HIGH_ALERT.alertId}/state`
			);
			return `${String(body.status)}|${String(body.note)}`;
		})
		.toBe('closed|e2e triage note');

	// --- 5. PCAP download (19-digit flow_id string, real bytes) ---
	await expect(drawer.getByText(/1234567890123456789/).first()).toBeVisible();
	const downloadButton = drawer.getByRole('button', { name: '下载 PCAP' });
	await expect(downloadButton).toBeVisible();
	const [download] = await Promise.all([page.waitForEvent('download'), downloadButton.click()]);
	expect(download.suggestedFilename()).toBe(`${HIGH_ALERT.flowId}.pcap.zst`);
	expect(await download.failure()).toBeNull();
	const downloaded = readDownloadedFile(await download.path());
	expect(downloaded.length).toBe(state.pcapSize);
	expect(downloaded.toString('utf8')).toBe(PCAP_CONTENT);

	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);

	// Reload and re-open: the triage state and note are persisted in the backend.
	await page.reload();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await expect(drawer.getByRole('button', { name: '重新打开' })).toBeVisible();
	await expect(drawer.getByText('已保存备注：e2e triage note')).toBeVisible();
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();

	// --- 6. Dashboard modules and click-to-filter URL updates ---
	await clickNav(page, '统计');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '统计驾驶舱' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(page.getByText('总告警').first()).toBeVisible();
	await expect(page.getByText('高危告警').first()).toBeVisible();
	await expect(page.getByText('处置进度').first()).toBeVisible();
	await expect(page.getByRole('heading', { name: '攻击关系 Sankey' })).toBeVisible();
	await expect(page.getByRole('heading', { name: 'Top 10 威胁来源' })).toBeVisible();
	await expect(page.getByRole('heading', { name: 'Top 10 受害目标' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '最近事件' })).toBeVisible();

	const distribution = page.locator('section').filter({
		has: page.getByRole('heading', { name: '事件类型分布' })
	});
	const authMeBeforeFilter = authMeRequests;
	const [dashEventType] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes('/api/v1/dashboard') && res.url().includes('event_type=network_attack')
		),
		distribution.getByRole('button').filter({ hasText: HIGH_ALERT.eventTypeLabel }).click()
	]);
	expect(dashEventType.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'event_type')).toBe('network_attack');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	expect(authMeRequests, 'query-only goto should not re-fetch /auth/me').toBe(authMeBeforeFilter);

	const [dashReset1] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().includes('/api/v1/dashboard') && !res.url().includes('event_type=')
		),
		page.getByRole('button', { name: '重置筛选' }).click()
	]);
	expect(dashReset1.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	const [dashSource] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes('/api/v1/dashboard') && res.url().includes('src_ip=10.0.0.5')
		),
		page.locator('button[title^="按来源 IP 10.0.0.5 筛选"]').click()
	]);
	expect(dashSource.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'src_ip')).toBe('10.0.0.5');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	const [dashReset2] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().includes('/api/v1/dashboard') && !res.url().includes('src_ip=')
		),
		page.getByRole('button', { name: '重置筛选' }).click()
	]);
	expect(dashReset2.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	const [dashTarget] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes('/api/v1/dashboard') &&
				res.url().includes('dst_ip=10.0.0.10') &&
				res.url().includes('dst_port=443')
		),
		page.locator('button[title^="按目标 10.0.0.10:443 筛选"]').click()
	]);
	expect(dashTarget.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe('10.0.0.10');
	await expect.poll(() => searchParam(page, 'dst_port')).toBe('443');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	// Dashboard filtered URL survives browser back/forward when leaving for
	// /alerts via the carry-filters link and returning.
	await page.getByRole('button', { name: '在告警页查看当前筛选' }).click();
	await expect(page).toHaveURL(/\/alerts\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe('10.0.0.10');
	await expect.poll(() => searchParam(page, 'dst_port')).toBe('443');
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	await page.goBack();
	await expect(page).toHaveURL(/\/dashboard\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe('10.0.0.10');
	await expect.poll(() => searchParam(page, 'dst_port')).toBe('443');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	await expect(
		page.locator('label').filter({ hasText: '目标 IP（dst_ip）' }).locator('input').first()
	).toHaveValue('10.0.0.10');
	await expect(
		page.locator('label').filter({ hasText: '目标端口（dst_port）' }).locator('input').first()
	).toHaveValue('443');

	await page.goForward();
	await expect(page).toHaveURL(/\/alerts\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe('10.0.0.10');
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	await page.goBack();
	await expect(page).toHaveURL(/\/dashboard\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe('10.0.0.10');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	const [dashReset3] = await Promise.all([
		page.waitForResponse(
			(res) => res.url().includes('/api/v1/dashboard') && !res.url().includes('dst_ip=')
		),
		page.getByRole('button', { name: '重置筛选' }).click()
	]);
	expect(dashReset3.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	// Recent events deep-link to /alerts?...&alert_id=... and open the drawer.
	const recentSection = page.locator('section').filter({
		has: page.getByRole('heading', { name: '最近事件' })
	});
	await recentSection
		.locator('button')
		.filter({ hasText: HIGH_ALERT.signatureZh })
		.first()
		.click();
	await expect(page).toHaveURL(/\/alerts\?/);
	await expect.poll(() => searchParam(page, 'alert_id')).toBe(HIGH_ALERT.alertId);
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	const deepDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(deepDrawer).toBeVisible();
	await expect(deepDrawer.getByRole('heading', { name: HIGH_ALERT.signatureZh })).toBeVisible();
	await deepDrawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(deepDrawer).toHaveCount(0);

	// --- 7. Settings: edit -> PATCH draft -> apply -> version diff -> rollback -> audit ---
	await clickNav(page, '设置');
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true })).toBeVisible();

	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(SYSLOG_HOST_A);
	await saveSettingsDraft(page);
	await expect(page.getByText('草稿待应用')).toBeVisible();

	const applyV1 = await applySettingsFromBanner(page);
	expect(applyV1.version).toBe(1);
	expect(applyV1.status).toBe('applied');
	await expect(page.getByText(/版本 v1 · applied/)).toBeVisible();

	const settingsV1 = await fetchJson(page, `${base}/api/v1/settings`);
	expect(settingsV1.applied_version).toBe(1);
	expect(settingsV1.syslog_host).toBe(SYSLOG_HOST_A);

	const generatedDir = path.join(state.auth.dir, 'data', 'generated');
	for (const file of [
		'retention-policy.json',
		'rules-include.yaml',
		'syslog.json',
		'sentinel.toml'
	]) {
		expect(fs.existsSync(path.join(generatedDir, file)), `${file} exists`).toBe(true);
	}
	expect(fs.existsSync(path.join(state.auth.dir, 'run', 'suricata.yaml'))).toBe(true);
	const syslogJson = JSON.parse(
		fs.readFileSync(path.join(generatedDir, 'syslog.json'), 'utf8')
	) as { host: string };
	expect(syslogJson.host).toBe(SYSLOG_HOST_A);
	if (state.clickhouse.password) {
		expect(fs.readFileSync(path.join(generatedDir, 'sentinel.toml'), 'utf8')).not.toContain(
			state.clickhouse.password
		);
	}

	await selectSettingsTab(page, '应用与版本');
	const versionsSection = page.locator('section').filter({
		has: page.getByRole('heading', { name: '配置版本历史' })
	});
	await expect(versionsSection.getByRole('heading', { name: '配置版本历史' })).toBeVisible();
	const v1Item = versionsSection
		.locator('ul > li')
		.filter({ hasText: 'v1' })
		.filter({ has: page.locator('button', { hasText: '查看详情' }) })
		.first();
	await v1Item.getByRole('button', { name: '查看详情' }).click();
	await expect(page.getByRole('heading', { name: '版本 v1 详情' })).toBeVisible();
	await expect(page.getByText('版本差异（相对其上一已应用版本）')).toBeVisible();
	await expect(page.getByText(new RegExp(SYSLOG_HOST_A.replaceAll('.', '\\.'))).first()).toBeVisible();
	await page.getByRole('button', { name: '关闭详情' }).click();

	// Second version, then roll back to v1.
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(SYSLOG_HOST_B);
	await saveSettingsDraft(page);
	const applyV2 = await applySettingsFromBanner(page);
	expect(applyV2.version).toBe(2);
	expect(applyV2.status).toBe('applied');
	await expect(page.getByText(/版本 v2 · applied/)).toBeVisible();
	const settingsV2 = await fetchJson(page, `${base}/api/v1/settings`);
	expect(settingsV2.applied_version).toBe(2);
	expect(settingsV2.syslog_host).toBe(SYSLOG_HOST_B);

	await selectSettingsTab(page, '应用与版本');
	await expect(versionsSection.getByRole('heading', { name: '配置版本历史' })).toBeVisible();
	const rollbackItem = versionsSection
		.locator('ul > li')
		.filter({ hasText: 'v1' })
		.filter({ has: page.locator('button', { hasText: '回滚到此版本' }) })
		.first();
	await rollbackItem.getByRole('button', { name: '回滚到此版本…' }).click();
	const rollbackDialog = page.getByRole('alertdialog', { name: '确认回滚配置版本' });
	await expect(rollbackDialog).toBeVisible();
	const [rollbackResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().endsWith('/api/v1/settings/rollback') && res.request().method() === 'POST'
		),
		rollbackDialog.getByRole('button', { name: '确认回滚' }).click()
	]);
	expect(rollbackResponse.status()).toBe(200);
	const rollbackBody = (await rollbackResponse.json()) as {
		version: number;
		status: string;
		source_version?: number;
	};
	expect(rollbackBody.version).toBe(3);
	expect(rollbackBody.status).toBe('applied');
	expect(rollbackBody.source_version).toBe(1);
	await expect(page.getByText(/版本 v3 · applied/)).toBeVisible();
	await expect(page.getByText('回滚来源 v1').first()).toBeVisible();

	const settingsV3 = await fetchJson(page, `${base}/api/v1/settings`);
	expect(settingsV3.applied_version).toBe(3);
	expect(settingsV3.syslog_host).toBe(SYSLOG_HOST_A);

	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'syslog 外发');
	await expect(syslogHostInput(page)).toHaveValue(SYSLOG_HOST_A);

	// Audit log exposes the settings apply and rollback entries.
	await selectSettingsTab(page, '审计日志');
	const auditSection = page.locator('section').filter({
		has: page.getByRole('heading', { name: '审计日志' })
	});
	await expect(auditSection.getByRole('heading', { name: '审计日志' })).toBeVisible();
	await expect(auditSection.getByText(/已加载 \d+ 条/)).toBeVisible();

	const actionInput = auditSection.locator('input[placeholder="例如 settings.apply"]');
	await actionInput.fill('settings.apply');
	const [auditApplyResponse] = await Promise.all([
		page.waitForResponse((res) => res.url().includes('/api/v1/audit') && res.url().includes('action=settings.apply')),
		auditSection.getByRole('button', { name: '查询' }).click()
	]);
	expect(auditApplyResponse.status()).toBe(200);
	await expect(auditSection.getByText(/settings\.apply/).first()).toBeVisible();

	await actionInput.fill('settings.rollback');
	const [auditRollbackResponse] = await Promise.all([
		page.waitForResponse((res) => res.url().includes('/api/v1/audit') && res.url().includes('action=settings.rollback')),
		auditSection.getByRole('button', { name: '查询' }).click()
	]);
	expect(auditRollbackResponse.status()).toBe(200);
	await expect(auditSection.getByText(/settings\.rollback/).first()).toBeVisible();

	const auditApi = await fetchJson(page, `${base}/api/v1/audit?action=settings.apply&limit=20`);
	const auditItems = auditApi.items as { action: string }[];
	expect(auditItems.some((item) => item.action === 'settings.apply')).toBe(true);
	const rollbackAuditApi = await fetchJson(
		page,
		`${base}/api/v1/audit?action=settings.rollback&limit=20`
	);
	const rollbackAuditItems = rollbackAuditApi.items as { action: string }[];
	expect(rollbackAuditItems.some((item) => item.action === 'settings.rollback')).toBe(true);

	// --- 8. CSRF rejection and logout through the real shell ---
	const csrfRejected = await page.request.post(
		`${base}/api/v1/alerts/${SCAN_ALERT.alertId}/state`,
		{ data: { status: 'acknowledged' } }
	);
	expect(csrfRejected.status(), 'cookie write without X-CSRF-Token').toBe(403);
	const csrfBody = (await csrfRejected.json()) as {
		error?: { code?: string };
	};
	expect(csrfBody.error?.code).toBe('csrf_failed');

	const [logoutResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().endsWith('/api/v1/auth/logout') && res.request().method() === 'POST'
		),
		page.getByRole('button', { name: '退出登录' }).click()
	]);
	expect(logoutResponse.status()).toBe(204);
	await expect(page).toHaveURL(/\/login\?redirectTo=/);
	await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
});
