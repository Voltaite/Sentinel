import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Page } from '@playwright/test';

import {
	clickNav,
	fetchJson,
	insertLiveAlert,
	openAlertDrawer,
	readDownloadedFile,
	saveAll,
	selectSettingsGroup,
	selectSettingsTab,
	syslogHostInput,
	topbarSaveButton,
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

test('authenticated main flow: login, overview, alerts, SSE, triage, PCAP, settings and audit', async ({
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
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByText(state.admin.username)).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(page.getByRole('heading', { name: '告警趋势' })).toBeVisible();

	await clickNav(page, '告警处置');
	await expect(page).toHaveURL(/\/alerts$/);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	await expect(
		page.locator('main li button').filter({ hasText: HIGH_ALERT.signature })
	).toHaveCount(0);
	await expect(page.getByText(`已加载 ${state.seedAlertCount} 条`)).toBeVisible();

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
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	expect(new URL(page.url()).searchParams.get('severity')).toBe('1');
	expect(new URL(page.url()).searchParams.get('event_type')).toBe('network_attack');
	await expect(
		page.locator('label').filter({ hasText: '事件类型' }).locator('input').first()
	).toHaveValue('network_attack');
	const severityFilterSection = page
		.locator('section')
		.filter({ has: page.getByRole('heading', { name: '筛选', exact: true }) });
	await expect(severityFilterSection.locator('button[aria-pressed="true"]')).toHaveText('严重');

	await clickNav(page, '总览');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await page.goBack();
	await expect(page).toHaveURL(/\/alerts\?.*severity=1.*event_type=network_attack/);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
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
	await expect(drawer.getByText(/流记录 1234567890123456789/).first()).toBeVisible();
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
	const downloadButton = drawer.getByRole('button', { name: '下载抓包文件' });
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

	// --- 6. Overview modules, filtered view, drill-down links and deep-links ---
	const [overviewResponse] = await Promise.all([
		page.waitForResponse(
			(res) => new URL(res.url()).pathname === '/api/v1/overview'
		),
		clickNav(page, '总览')
	]);
	expect(overviewResponse.status()).toBe(200);
	expect(
		new URL(overviewResponse.url()).searchParams.get('window'),
		'24h default overview request'
	).toBe('24h');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByRole('heading', { name: '告警趋势' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '告警级别分布' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '攻击关系' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '高频规则签名' })).toBeVisible();
	await expect(page.getByRole('heading', { name: 'Top 威胁来源' })).toBeVisible();
	await expect(page.getByRole('heading', { name: 'Top 受害目标' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '流量与协议' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '应用层信号' })).toBeVisible();
	await expect(page.getByRole('heading', { name: 'Top 目的端口' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '最近告警' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '规则与规则源' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '传感器与采集健康' })).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	await expect(page.getByText('总告警').first()).toBeVisible();
	await expect(page.getByText('高危告警').first()).toBeVisible();
	await expect(page.getByText('处置进度').first()).toBeVisible();
	await expect(
		page.locator('[role="img"][aria-label="告警趋势堆叠柱状图"] svg')
	).toBeVisible({ timeout: 20_000 });

	// Window presets update the URL and request; 24h is omitted from the URL.
	const [oneHourResponse] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/overview' &&
				url.searchParams.get('window') === '1h'
			);
		}),
		page.getByRole('button', { name: '1 小时', exact: true }).click()
	]);
	expect(oneHourResponse.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('?window=1h');
	await expect(page.getByRole('button', { name: '1 小时', exact: true })).toHaveAttribute(
		'aria-pressed',
		'true'
	);
	const [dayResponse] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/overview' &&
				url.searchParams.get('window') === '24h'
			);
		}),
		page.getByRole('button', { name: '24 小时', exact: true }).click()
	]);
	expect(dayResponse.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('');

	// Clicking an event type row writes event_type and opens the filtered view.
	const authMeBeforeFilter = authMeRequests;
	const overviewEventTypes = page.locator('section[aria-label="事件类型分布"]');
	const [dashEventType] = await Promise.all([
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
	expect(dashEventType.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'event_type')).toBe(HIGH_ALERT.eventType);
	const filterBar = page.locator('section[aria-label="筛选视图"]');
	await expect(filterBar).toBeVisible();
	await expect(filterBar.getByText(`事件类型：${HIGH_ALERT.eventTypeLabel}`)).toBeVisible();
	await expect(filterBar.getByRole('button', { name: '重置筛选' })).toBeVisible();
	await expect(
		filterBar.getByRole('button', { name: '在告警页查看当前筛选' })
	).toBeVisible();
	await expect(
		filterBar.getByText(
			'筛选视图仅展示可筛选的告警模块；全局流量、应用层信号、Top 目的端口与最近告警模块在总览中查看，清除筛选后回到总览。'
		)
	).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
	expect(authMeRequests, 'query-only goto should not re-fetch /auth/me').toBe(authMeBeforeFilter);

	async function resetToOverview(): Promise<void> {
		const [response] = await Promise.all([
			page.waitForResponse(
				(res) => new URL(res.url()).pathname === '/api/v1/overview'
			),
			filterBar.getByRole('button', { name: '重置筛选' }).click()
		]);
		expect(response.status()).toBe(200);
		await expect.poll(() => new URL(page.url()).search).toBe('');
		await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
		await expect(page.getByText('待处理告警').first()).toBeVisible();
		await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();
		await expect(page.getByRole('heading', { name: 'Top 威胁来源' })).toBeVisible();
	}
	await resetToOverview();

	// Overview window=7d carries into the filtered view as the dashboard range.
	const [sevenDayOverview] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return url.pathname === '/api/v1/overview' && url.searchParams.get('window') === '7d';
		}),
		page.getByRole('button', { name: '7 天', exact: true }).click()
	]);
	expect(sevenDayOverview.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'window')).toBe('7d');

	const [filteredSevenDay] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('event_type') === HIGH_ALERT.eventType
			);
		}),
		page
			.locator('section[aria-label="事件类型分布"]')
			.getByRole('button')
			.filter({ hasText: HIGH_ALERT.eventTypeLabel })
			.first()
			.click()
	]);
	expect(filteredSevenDay.status()).toBe(200);
	const filteredSevenUrl = new URL(filteredSevenDay.url());
	const sevenFrom = Date.parse(filteredSevenUrl.searchParams.get('from') ?? '');
	const sevenTo = Date.parse(filteredSevenUrl.searchParams.get('to') ?? '');
	expect(Number.isFinite(sevenFrom) && Number.isFinite(sevenTo)).toBe(true);
	expect(Math.abs(sevenTo - sevenFrom - 7 * 24 * 3600 * 1000)).toBeLessThan(120_000);
	await expect.poll(() => searchParam(page, 'window')).toBe('7d');
	await expect(page.getByRole('button', { name: '7 天', exact: true })).toHaveAttribute(
		'aria-pressed',
		'true'
	);

	// Changing the window inside the filtered view reloads /api/v1/dashboard with a 1h range.
	const [filteredOneHour] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('event_type') === HIGH_ALERT.eventType &&
				url.searchParams.get('from') !== null
			);
		}),
		page.getByRole('button', { name: '1 小时', exact: true }).click()
	]);
	expect(filteredOneHour.status()).toBe(200);
	const filteredOneUrl = new URL(filteredOneHour.url());
	const oneFrom = Date.parse(filteredOneUrl.searchParams.get('from') ?? '');
	const oneTo = Date.parse(filteredOneUrl.searchParams.get('to') ?? '');
	expect(Number.isFinite(oneFrom) && Number.isFinite(oneTo)).toBe(true);
	expect(Math.abs(oneTo - oneFrom - 3600 * 1000)).toBeLessThan(120_000);
	await expect.poll(() => searchParam(page, 'window')).toBe('1h');
	await expect(page.getByRole('button', { name: '1 小时', exact: true })).toHaveAttribute(
		'aria-pressed',
		'true'
	);

	// Reset filters preserves window=1h and returns to the overview.
	const [overviewOneHour] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return url.pathname === '/api/v1/overview' && url.searchParams.get('window') === '1h';
		}),
		filterBar.getByRole('button', { name: '重置筛选' }).click()
	]);
	expect(overviewOneHour.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'window')).toBe('1h');

	// Back to the default 24h window for the rest of the flow.
	const [overviewTwentyFour] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return url.pathname === '/api/v1/overview' && url.searchParams.get('window') === '24h';
		}),
		page.getByRole('button', { name: '24 小时', exact: true }).click()
	]);
	expect(overviewTwentyFour.status()).toBe(200);
	await expect.poll(() => new URL(page.url()).search).toBe('');

	// Top source row writes src_ip.
	const [dashSource] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('src_ip') === HIGH_ALERT.srcIp
			);
		}),
		page.locator(`button[title^="按来源 IP ${HIGH_ALERT.srcIp} 筛选"]`).click()
	]);
	expect(dashSource.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'src_ip')).toBe(HIGH_ALERT.srcIp);
	await expect(filterBar.getByText(`来源 IP：${HIGH_ALERT.srcIp}`)).toBeVisible();
	await resetToOverview();

	// Top signature row writes signature_id.
	const [dashSignature] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('signature_id') === String(HIGH_ALERT.signatureId)
			);
		}),
		page.locator(`button[title^="按规则编号 ${HIGH_ALERT.signatureId} 筛选"]`).click()
	]);
	expect(dashSignature.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'signature_id')).toBe(
		String(HIGH_ALERT.signatureId)
	);
	await expect(filterBar.getByText(`规则编号：${HIGH_ALERT.signatureId}`)).toBeVisible();
	await resetToOverview();

	// Top destination port row writes dst_port only.
	const [dashPort] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('dst_port') === String(HIGH_ALERT.dstPort) &&
				url.searchParams.get('dst_ip') === null
			);
		}),
		page.locator(`button[title^="按目的端口 ${HIGH_ALERT.dstPort} 筛选"]`).click()
	]);
	expect(dashPort.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'dst_port')).toBe(String(HIGH_ALERT.dstPort));
	await expect(searchParam(page, 'dst_ip')).toBeNull();
	await expect(filterBar.getByText(`目的端口：${HIGH_ALERT.dstPort}`)).toBeVisible();
	await resetToOverview();

	// Top target row writes dst_ip + dst_port.
	const [dashTarget] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				url.pathname === '/api/v1/dashboard' &&
				url.searchParams.get('dst_ip') === HIGH_ALERT.dstIp &&
				url.searchParams.get('dst_port') === String(HIGH_ALERT.dstPort)
			);
		}),
		page.locator(
			`button[title^="按目标 ${HIGH_ALERT.dstIp}:${HIGH_ALERT.dstPort} 筛选"]`
		).click()
	]);
	expect(dashTarget.status()).toBe(200);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe(HIGH_ALERT.dstIp);
	await expect.poll(() => searchParam(page, 'dst_port')).toBe(String(HIGH_ALERT.dstPort));
	await expect(filterBar.getByText(`目标 IP：${HIGH_ALERT.dstIp}`)).toBeVisible();
	await expect(filterBar.getByText(`目的端口：${HIGH_ALERT.dstPort}`)).toBeVisible();

	// Filtered URL survives browser back/forward when leaving for /alerts via
	// the carry-filters link and returning.
	await filterBar.getByRole('button', { name: '在告警页查看当前筛选' }).click();
	await expect(page).toHaveURL(/\/alerts\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe(HIGH_ALERT.dstIp);
	await expect.poll(() => searchParam(page, 'dst_port')).toBe(String(HIGH_ALERT.dstPort));
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	await page.goBack();
	await expect(page).toHaveURL(/\/dashboard\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe(HIGH_ALERT.dstIp);
	await expect.poll(() => searchParam(page, 'dst_port')).toBe(String(HIGH_ALERT.dstPort));
	await expect(filterBar).toBeVisible();
	await expect(filterBar.getByText(`目标 IP：${HIGH_ALERT.dstIp}`)).toBeVisible();
	await expect(filterBar.getByText(`目的端口：${HIGH_ALERT.dstPort}`)).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	await page.goForward();
	await expect(page).toHaveURL(/\/alerts\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe(HIGH_ALERT.dstIp);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);

	await page.goBack();
	await expect(page).toHaveURL(/\/dashboard\?/);
	await expect.poll(() => searchParam(page, 'dst_ip')).toBe(HIGH_ALERT.dstIp);
	await expect(filterBar).toBeVisible();
	await expect(page.getByRole('heading', { name: '事件类型分布' })).toBeVisible();

	await resetToOverview();

	// Recent alert rows (any severity) deep-link to /alerts?...&alert_id=... and open the drawer.
	const recentSection = page.locator('section[aria-label="最近告警"]');
	await recentSection
		.locator('button')
		.filter({ hasText: HIGH_ALERT.signatureZh })
		.first()
		.click();
	await expect(page).toHaveURL(/\/alerts\?/);
	await expect.poll(() => searchParam(page, 'alert_id')).toBe(HIGH_ALERT.alertId);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	const deepDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(deepDrawer).toBeVisible();
	await expect(deepDrawer.getByRole('heading', { name: HIGH_ALERT.signatureZh })).toBeVisible();
	await deepDrawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(deepDrawer).toHaveCount(0);

	// --- 7. Settings: edit -> staged queue -> topbar save PATCH+apply -> version diff -> rollback -> audit ---
	await clickNav(page, '设置');
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true }).first()).toBeVisible();

	const saveButton = topbarSaveButton(page);
	const settingsWrites: string[] = [];
	page.on('request', (request) => {
		const url = new URL(request.url());
		const method = request.method();
		if (
			method !== 'GET' &&
			method !== 'HEAD' &&
			(url.pathname === '/api/v1/settings' ||
				url.pathname.startsWith('/api/v1/settings/'))
		) {
			settingsWrites.push(`${method} ${url.pathname}`);
		}
	});

	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(SYSLOG_HOST_A);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	expect(settingsWrites, 'editing must only stage the change').toEqual([]);

	const [applyResponseV1] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings/apply' &&
				res.request().method() === 'POST'
		),
		saveAll(page)
	]);
	expect(applyResponseV1.status(), 'POST /api/v1/settings/apply').toBe(200);
	const applyV1 = (await applyResponseV1.json()) as {
		version: number;
		status: string;
		needs_restart?: string[];
	};
	expect(applyV1.version).toBe(1);
	expect(applyV1.status).toBe('applied');
	expect(applyV1.needs_restart ?? []).toEqual([]);
	expect(settingsWrites, 'save must PATCH then apply').toEqual([
		'PATCH /api/v1/settings',
		'POST /api/v1/settings/apply'
	]);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(page.getByText('草稿待应用')).toHaveCount(0);
	await expect(page.getByText(/版本 v1 · 已应用/)).toBeVisible();
	await expect(page.locator('[data-config-key]')).toHaveCount(0);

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
	await expect(versionsSection.getByText('Syslog 配置').first()).toBeVisible();
	await expect(page.getByText(/syslog\.host/)).toHaveCount(0);
	await expect(page.getByText(/syslog\.json/)).toHaveCount(0);
	await page.getByRole('button', { name: '关闭详情' }).click();

	// Second version, then roll back to v1.
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(SYSLOG_HOST_B);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	expect(settingsWrites, 'second edit must not send writes').toHaveLength(2);
	const [applyResponseV2] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings/apply' &&
				res.request().method() === 'POST'
		),
		saveAll(page)
	]);
	expect(applyResponseV2.status(), 'POST /api/v1/settings/apply').toBe(200);
	const applyV2 = (await applyResponseV2.json()) as { version: number; status: string };
	expect(applyV2.version).toBe(2);
	expect(applyV2.status).toBe('applied');
	await expect(page.getByText(/版本 v2 · 已应用/)).toBeVisible();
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
	await rollbackDialog.getByRole('button', { name: '确认回滚' }).click();
	await expect(rollbackDialog).toHaveCount(0);
	// Confirming only queues the rollback; nothing is sent until the topbar save.
	await expect(page.getByTestId('versions-queued-notice')).toBeVisible();
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	expect(settingsWrites, 'rollback confirmation must not send a request').toHaveLength(4);

	const [rollbackResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().endsWith('/api/v1/settings/rollback') && res.request().method() === 'POST'
		),
		saveAll(page)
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
	await expect(page.getByText(/版本 v3 · 已应用/)).toBeVisible();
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
	await expect(auditSection.getByText(/已加载 \d+ 条/).first()).toBeVisible();
	await expect(auditSection.getByText('操作者用户 ID', { exact: true })).toBeVisible();

	const actionInput = auditSection.locator('input[placeholder="例如 应用配置"]');
	await actionInput.fill('应用配置');
	const [auditApplyResponse] = await Promise.all([
		page.waitForResponse((res) => res.url().includes('/api/v1/audit') && res.url().includes('action=settings.apply')),
		auditSection.getByRole('button', { name: '查询' }).click()
	]);
	expect(auditApplyResponse.status()).toBe(200);
	await expect(auditSection.locator('li').filter({ hasText: '应用配置' }).first()).toBeVisible();

	await actionInput.fill('回滚配置');
	const [auditRollbackResponse] = await Promise.all([
		page.waitForResponse((res) => res.url().includes('/api/v1/audit') && res.url().includes('action=settings.rollback')),
		auditSection.getByRole('button', { name: '查询' }).click()
	]);
	expect(auditRollbackResponse.status()).toBe(200);
	await expect(auditSection.locator('li').filter({ hasText: '回滚配置' }).first()).toBeVisible();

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
