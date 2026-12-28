import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Page } from '@playwright/test';

import {
	deleteAlerts,
	deleteCompromisedAlerts,
	deleteDnsByQuery,
	deleteFlowsByFlowIds,
	deleteHttpByHostname,
	deleteTlsBySni,
	insertAlert,
	insertDns,
	insertFlow,
	insertHttp,
	insertTls,
	type SeedAlert
} from '../ch';
import { loginAs, openAlertDrawer, selectAlertDrawerTab, waitForAlertRow } from '../flows';
import { HIGH_ALERT } from '../seed-data';
import { readState } from '../state';

const DOMAIN = 'passive-e2e.example.test';
const HTTP_URI = '/passive-e2e/unique-path';
const CERT_FINGERPRINT = 'passivee2efingerprint0123456789abcdef';
const CERT_SUBJECT = 'CN=passive-e2e.example.test';
const CERT_ISSUER = 'CN=Passive E2E Test CA';
const JA3 = 'e2e-passive-ja3';
const JA4 = 'e2e_passive_ja4';
const SERVICE_PORT = 8443;
const OLD_HOST_IP = '10.0.0.60';
const ALERT_1_ID = '9007199254741901';
const ALERT_2_ID = '9007199254741902';
const SIGNATURE_1 = 'E2E Passive Suspicious Beacon';
const SIGNATURE_2 = '行为检测：周期性信标通信';
const FLOW_IDS = {
	recent: '5234567890123456781',
	outbound: '5234567890123456782',
	old: '5234567890123456783'
} as const;

const BASE_TS = new Date(Date.now() - 12 * 60_000);
const OLD_TS = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000);

const FORBIDDEN_UPSTREAM = /suricata|clickhouse|\beve\b|emerging\s*threats|\bet\s+open\b|\bet\/open\b|abuse\.ch|sslbl|threatfox|urlhaus|feodo|ipsum|maxmind|geolite|db-?ip/i;

function flow(id: string, ts: Date, srcIp: string, dstIp: string, dstPort: number, appProto: string): SeedAlert {
	return {
		ts,
		alertId: '0',
		flowId: id,
		signature: 'e2e passive seed',
		signatureId: 9_100_090,
		eventType: 'flow',
		severity: 4,
		srcIp,
		srcPort: 56000,
		dstIp,
		dstPort,
		proto: 'TCP',
		appProto,
		category: 'e2e passive test'
	};
}

async function seedPassiveData(): Promise<void> {
	const state = readState();
	const { clickhouse, dbName } = state;
	await insertFlow(
		clickhouse,
		dbName,
		flow(FLOW_IDS.recent, BASE_TS, '10.0.0.5', '10.0.0.10', 443, 'http')
	);
	await insertFlow(
		clickhouse,
		dbName,
		flow(
			FLOW_IDS.outbound,
			new Date(BASE_TS.getTime() + 60_000),
			'10.0.0.10',
			'198.51.100.10',
			SERVICE_PORT,
			'tls'
		)
	);
	await insertFlow(
		clickhouse,
		dbName,
		flow(FLOW_IDS.old, OLD_TS, OLD_HOST_IP, '10.0.0.10', 443, 'http')
	);
	await insertDns(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 2 * 60_000),
		flowId: '5234567890123456784',
		srcIp: '10.0.0.10',
		srcPort: 53001,
		dstIp: '10.0.0.1',
		dstPort: 53,
		query: DOMAIN,
		answers: ['198.51.100.10']
	});
	await insertHttp(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 3 * 60_000),
		flowId: '5234567890123456785',
		srcIp: '10.0.0.5',
		srcPort: 54001,
		dstIp: '10.0.0.10',
		dstPort: 8080,
		hostname: DOMAIN,
		uri: HTTP_URI,
		method: 'GET',
		status: 200
	});
	await insertTls(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 4 * 60_000),
		flowId: '5234567890123456786',
		srcIp: '10.0.0.10',
		srcPort: 55001,
		dstIp: '198.51.100.10',
		dstPort: 443,
		sni: DOMAIN,
		tlsVersion: 'TLSv1.3',
		ja3: JA3,
		ja4: JA4,
		fingerprint: CERT_FINGERPRINT,
		subject: CERT_SUBJECT,
		issuer: CERT_ISSUER,
		notBefore: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000),
		notAfter: new Date(Date.now() + 60 * 24 * 60 * 60 * 1000),
		subjectAltNames: [DOMAIN]
	});
	await insertAlert(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 5 * 60_000),
		alertId: ALERT_1_ID,
		flowId: FLOW_IDS.recent,
		signature: SIGNATURE_1,
		signatureId: 9_100_091,
		eventType: 'network_attack',
		severity: 1,
		srcIp: '10.0.0.5',
		srcPort: 56100,
		dstIp: '10.0.0.10',
		dstPort: 443,
		proto: 'TCP',
		appProto: 'http',
		category: 'E2E passive test',
		ruleSource: 'abuse.ch/threatfox',
		action: 'blocked',
		dstAsset: 'db-1',
		assetGroup: 'core'
	});
	await insertAlert(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 6 * 60_000),
		alertId: ALERT_2_ID,
		flowId: '0',
		signature: SIGNATURE_2,
		signatureId: 9_100_092,
		eventType: 'behavior',
		severity: 3,
		srcIp: '10.0.0.10',
		srcPort: 56200,
		dstIp: '198.51.100.10',
		dstPort: 443,
		proto: 'TCP',
		appProto: '',
		category: '行为检测',
		ruleSource: 'behavior',
		action: 'allowed',
		tags: ['行为检测', '周期信标']
	});
}

async function cleanupPassiveData(): Promise<void> {
	const state = readState();
	const { clickhouse, dbName } = state;
	await deleteCompromisedAlerts(clickhouse, dbName, [ALERT_1_ID, ALERT_2_ID]);
	await deleteAlerts(clickhouse, dbName, [ALERT_1_ID, ALERT_2_ID]);
	await deleteDnsByQuery(clickhouse, dbName, DOMAIN);
	await deleteHttpByHostname(clickhouse, dbName, DOMAIN);
	await deleteTlsBySni(clickhouse, dbName, DOMAIN);
	await deleteFlowsByFlowIds(clickhouse, dbName, Object.values(FLOW_IDS));
}

async function waitPassiveListReady(page: Page): Promise<void> {
	await expect(page.getByText('正在加载被动发现数据…')).toHaveCount(0);
	await expect(page.getByTestId('passive-list-summary')).toBeVisible();
}

async function submitAndWait(
	page: Page,
	action: () => Promise<void>,
	pathname: string
): Promise<void> {
	const responsePromise = page.waitForResponse(
		(response) =>
			response.request().method() === 'GET' &&
			new URL(response.url()).pathname === pathname
	);
	await action();
	const response = await responsePromise;
	expect(response.status(), `GET ${pathname}`).toBe(200);
	await waitPassiveListReady(page);
}

function passiveTypeTab(page: Page, label: string) {
	return page.getByRole('tablist', { name: '被动发现类型' }).getByRole('tab', {
		name: label,
		exact: true
	});
}

async function assertNoHorizontalOverflow(page: Page, label: string): Promise<void> {
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		metrics.scrollWidth,
		`${label}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

async function settleLayout(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

async function ensureTheme(page: Page, theme: 'dark' | 'light'): Promise<void> {
	const html = page.locator('html');
	if ((await html.getAttribute('data-theme')) === theme) return;
	const label =
		theme === 'light'
			? '当前为深色主题，切换到浅色主题'
			: '当前为浅色主题，切换到深色主题';
	await page.getByRole('button', { name: label }).click();
	await expect(html).toHaveAttribute('data-theme', theme);
}

test.describe('passive asset discovery', () => {
	test.beforeAll(async () => {
		await seedPassiveData();
	});

	test.afterAll(async () => {
		await cleanupPassiveData();
	});

	test('passive tab lists internal hosts with manual asset badge, search, window and load more', async ({
		page
	}) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/assets`);
		await expect(page.getByRole('heading', { name: '资产管理' })).toBeVisible();
		await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();

		const tabs = page.getByRole('tablist', { name: '资产管理标签页' });
		await expect(tabs.getByRole('tab')).toHaveCount(2);
		await expect(tabs.getByRole('tab', { name: '手工资产' })).toHaveAttribute(
			'aria-selected',
			'true'
		);
		await tabs.getByRole('tab', { name: '被动发现' }).click();
		await expect.poll(() => new URL(page.url()).searchParams.get('view')).toBe('passive');
		await expect(page.getByTestId('passive-discovery-panel')).toBeVisible();
		await expect(page.getByText('正在加载被动发现数据…')).toHaveCount(0);
		await expect(page.getByTestId('passive-list-summary')).toBeVisible();

		const hostItems = page.getByTestId('passive-host-item');
		const host10 = hostItems.filter({ hasText: '10.0.0.10' });
		await expect(host10).toBeVisible();
		await expect(hostItems.filter({ hasText: '10.0.0.5' })).toBeVisible();
		await expect(host10.getByTestId('passive-host-manual-asset')).toHaveText('已手工录入：db-1');
		await expect(hostItems.filter({ hasText: '10.0.0.20' })).toHaveCount(0);
		await expect(page.getByTestId('passive-list')).not.toContainText('198.51.100.10');

		// Search resets the cursor and filters the host list.
		await page.getByTestId('passive-search-input').fill('10.0.0.10');
		await submitAndWait(
			page,
			() => page.getByRole('button', { name: '搜索', exact: true }).click(),
			'/api/v1/passive/hosts'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('10.0.0.10');
		await expect(hostItems).toHaveCount(1);
		await expect(hostItems.first()).toContainText('10.0.0.10');
		await submitAndWait(
			page,
			() => page.getByRole('button', { name: '清空搜索' }).click(),
			'/api/v1/passive/hosts'
		);
		await expect.poll(() => new URL(page.url()).searchParams.has('q')).toBe(false);
		await expect(hostItems.filter({ hasText: '10.0.0.5' })).toBeVisible();

		// Time window: 24h hides the 3-day-old host, 30 days brings it back.
		await submitAndWait(
			page,
			() => page.getByTestId('passive-days-select').selectOption('1'),
			'/api/v1/passive/hosts'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('days')).toBe('1');
		await expect(hostItems.filter({ hasText: OLD_HOST_IP })).toHaveCount(0);
		await expect(hostItems.filter({ hasText: '10.0.0.10' })).toBeVisible();

		await submitAndWait(
			page,
			() => page.getByTestId('passive-days-select').selectOption('30'),
			'/api/v1/passive/hosts'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('days')).toBe('30');
		await expect(hostItems.filter({ hasText: OLD_HOST_IP })).toBeVisible();

		// Cursor pagination via "load more" appends the next page.
		await page.goto(`${base}/assets?view=passive&type=hosts&days=30&limit=1`);
		await waitPassiveListReady(page);
		await expect(hostItems).toHaveCount(1);
		const loadMore = page.getByTestId('passive-load-more');
		await expect(loadMore).toBeVisible();
		const moreResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/passive/hosts' &&
				response.url().includes('cursor=')
		);
		await loadMore.click();
		expect((await moreResponse).status()).toBe(200);
		await expect(hostItems).toHaveCount(2);
	});

	test('subtype lists show domains, URLs, certificates and services', async ({ page }) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/assets?view=passive&type=hosts&days=7`);
		await waitPassiveListReady(page);

		await submitAndWait(
			page,
			() => passiveTypeTab(page, '域名').click(),
			'/api/v1/passive/domains'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('domains');
		const domainItems = page.getByTestId('passive-domain-item');
		const domainItem = domainItems.filter({ hasText: DOMAIN });
		await expect(domainItem).toBeVisible();
		await expect(domainItem).toContainText('DNS 查询');
		await expect(domainItem).toContainText('HTTP 请求');
		await expect(domainItem).toContainText('TLS 连接');

		await page.getByTestId('passive-search-input').fill('passive-e2e');
		await submitAndWait(
			page,
			() => page.getByRole('button', { name: '搜索', exact: true }).click(),
			'/api/v1/passive/domains'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('passive-e2e');
		await expect(domainItems).toHaveCount(1);
		await submitAndWait(
			page,
			() => page.getByRole('button', { name: '清空搜索' }).click(),
			'/api/v1/passive/domains'
		);

		await submitAndWait(
			page,
			() => passiveTypeTab(page, 'URL').click(),
			'/api/v1/passive/urls'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('urls');
		const urlItem = page.getByTestId('passive-url-item').filter({ hasText: DOMAIN });
		await expect(urlItem).toBeVisible();
		await expect(urlItem).toContainText(HTTP_URI);
		await expect(urlItem).toContainText('GET');
		await expect(urlItem).toContainText('200');

		await submitAndWait(
			page,
			() => passiveTypeTab(page, '证书').click(),
			'/api/v1/passive/certificates'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('certificates');
		const certificateItem = page
			.getByTestId('passive-certificate-item')
			.filter({ hasText: CERT_FINGERPRINT });
		await expect(certificateItem).toBeVisible();
		await expect(certificateItem).toContainText(DOMAIN);
		await expect(certificateItem).toContainText(CERT_SUBJECT);
		await expect(certificateItem).toContainText(CERT_ISSUER);

		await submitAndWait(
			page,
			() => passiveTypeTab(page, '服务').click(),
			'/api/v1/passive/services'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('services');
		const serviceItems = page.getByTestId('passive-service-item');
		await expect(
			serviceItems.filter({ hasText: '443/TCP' }).filter({ hasText: 'http' })
		).toBeVisible();
		await expect(serviceItems.filter({ hasText: `${SERVICE_PORT}/TCP` })).toContainText('tls');

		await page.getByTestId('passive-search-input').fill('tls');
		await submitAndWait(
			page,
			() => page.getByRole('button', { name: '搜索', exact: true }).click(),
			'/api/v1/passive/services'
		);
		await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('tls');
		await expect(serviceItems).toHaveCount(1);
		await expect(serviceItems.first()).toContainText(`${SERVICE_PORT}/TCP`);
	});

	test('host profile deep link shows neutral sections, alert links and closes cleanly', async ({
		page
	}) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/assets?view=passive&host=10.0.0.10&days=7`);
		const drawer = page.getByRole('dialog', { name: '主机画像' });
		await expect(drawer).toBeVisible();
		await expect(drawer.getByTestId('host-profile-overview')).toBeVisible();
		await expect(drawer.getByRole('heading', { name: '10.0.0.10' })).toBeVisible();
		await expect(drawer.getByTestId('host-profile-manual-asset')).toHaveText('已手工录入：db-1');

		await expect(drawer.getByTestId('host-profile-overview')).toContainText('往来会话');
		await expect(drawer.getByTestId('host-profile-geo')).toContainText('地理位置');
		await expect(drawer.getByTestId('host-profile-geo-notice')).toHaveText(
			'内网地址，无地理位置信息'
		);

		const services = drawer.getByTestId('host-profile-services');
		await expect(services).toContainText('443/TCP');
		await expect(services).toContainText(`${SERVICE_PORT}/TCP`);
		await expect(services).toContainText('监听');
		await expect(services).toContainText('外联');

		await expect(drawer.getByTestId('host-profile-domains')).toContainText(DOMAIN);
		await expect(drawer.getByTestId('host-profile-domains')).toContainText('DNS 查询');

		const http = drawer.getByTestId('host-profile-http');
		await expect(http).toContainText(HTTP_URI);
		await expect(http).toContainText('GET');

		const tls = drawer.getByTestId('host-profile-tls');
		await expect(tls).toContainText(CERT_FINGERPRINT);
		await expect(tls).toContainText(CERT_SUBJECT);
		await expect(tls).toContainText(CERT_ISSUER);
		await expect(tls).toContainText('TLSv1.3');
		await expect(tls).toContainText(JA3);
		await expect(tls).toContainText(JA4);

		const alerts = drawer.getByTestId('host-profile-alerts');
		await expect(alerts).toContainText('恶意软件情报规则');
		await expect(alerts).toContainText('行为检测规则');
		await expect(alerts).toContainText('其他规则');
		await expect(alerts).not.toContainText('e2e/rules');
		await expect(alerts).toContainText(SIGNATURE_1);
		await expect(alerts).toContainText('规则来源仅统计命中该主机告警的检测规则来源');
		await expect(alerts).toContainText('规则来源（最多 20 条）');
		await expect(alerts).toContainText('高频规则签名（最多 10 条）');
		await expect(alerts).toContainText('拦截');
		await expect(alerts).toContainText('允许');
		await expect(drawer.getByTestId('host-profile-behavior')).toContainText('行为检测告警');
		const triage = drawer.getByTestId('host-profile-triage');
		for (const label of ['待处理', '已确认', '已关闭', '误报']) {
			await expect(triage).toContainText(label);
		}

		const alertLink = drawer.locator(
			`a[data-testid="host-profile-open-alert"][href*="alert_id=${ALERT_1_ID}"]`
		);
		await expect(alertLink).toBeVisible();
		const href = await alertLink.getAttribute('href');
		expect(href).toBeTruthy();
		const linkUrl = new URL(href!, base);
		expect(linkUrl.pathname).toBe('/alerts');
		expect(linkUrl.searchParams.get('alert_id')).toBe(ALERT_1_ID);

		await expect(drawer.getByTestId('host-profile-retention')).toContainText(
			'列表时间窗口最长 30 天'
		);
		await expect(drawer.getByTestId('host-profile-retention')).toContainText(
			'主机画像最长 90 天'
		);
		await expect(drawer.getByTestId('host-profile-retention')).toContainText(
			'告警 180 天、流量 14 天'
		);

		const drawerText = await drawer.innerText();
		expect(drawerText, 'host profile neutral wording').not.toMatch(FORBIDDEN_UPSTREAM);

		// Profile window selector updates the URL.
		const daysSelect = drawer.locator('label').filter({ hasText: '时间窗口' }).locator('select');
		const profileResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/passive/hosts/10.0.0.10/profile'
		);
		await daysSelect.selectOption('30');
		expect((await profileResponse).status()).toBe(200);
		await expect.poll(() => new URL(page.url()).searchParams.get('days')).toBe('30');
		await expect(drawer.getByTestId('host-profile-overview')).toBeVisible();

		// Recent alert link opens the alert page focused on the alert id and opens its drawer.
		await alertLink.click();
		await expect.poll(() => new URL(page.url()).pathname).toBe('/alerts');
		await expect.poll(() => new URL(page.url()).searchParams.get('alert_id')).toBe(ALERT_1_ID);
		await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
		const alertDetail = page.getByRole('dialog', { name: '告警详情' });
		await expect(alertDetail).toBeVisible();
		await expect(alertDetail.getByRole('heading', { name: SIGNATURE_1 })).toBeVisible();

		// Closing a deep-linked drawer clears only the host parameter.
		await page.goto(`${base}/assets?view=passive&host=10.0.0.10&days=7`);
		const reopened = page.getByRole('dialog', { name: '主机画像' });
		await expect(reopened.getByTestId('host-profile-overview')).toBeVisible();
		await reopened.getByRole('button', { name: '关闭', exact: true }).click();
		await expect(reopened).toHaveCount(0);
		await expect.poll(() => new URL(page.url()).searchParams.has('host')).toBe(false);
		const closedUrl = new URL(page.url());
		expect(closedUrl.searchParams.get('view')).toBe('passive');
		expect(closedUrl.searchParams.get('type')).toBe('hosts');
		expect(closedUrl.searchParams.get('days')).toBe('7');

		// Invalid host still opens the drawer and shows the backend 400 message.
		await page.goto(`${base}/assets?view=passive&host=not-an-ip&days=7`);
		const invalidDrawer = page.getByRole('dialog', { name: '主机画像' });
		await expect(invalidDrawer).toBeVisible();
		await expect(invalidDrawer.getByTestId('host-profile-error')).toBeVisible();
		await expect(invalidDrawer.getByTestId('host-profile-error')).toContainText('400');
		await invalidDrawer.getByRole('button', { name: '关闭', exact: true }).click();
		await expect(invalidDrawer).toHaveCount(0);
	});

	test('alert drawer geo links open the passive host profile', async ({ page }) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await waitForAlertRow(page, HIGH_ALERT.signatureZh);
		const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
		await selectAlertDrawerTab(drawer, '详情');
		const geo = drawer.getByTestId('alert-geo-section');
		await expect(geo).toBeVisible();

		const srcLink = geo.getByTestId('alert-src-ip-profile');
		await expect(srcLink).toHaveText('查看 IP 画像');
		const srcUrl = new URL((await srcLink.getAttribute('href')) ?? '', base);
		expect(srcUrl.pathname).toBe('/assets');
		expect(srcUrl.searchParams.get('view')).toBe('passive');
		expect(srcUrl.searchParams.get('host')).toBe(HIGH_ALERT.srcIp);
		expect(srcUrl.searchParams.get('days')).toBe('7');

		const dstLink = geo.getByTestId('alert-dst-ip-profile');
		await expect(dstLink).toHaveText('查看 IP 画像');
		const dstUrl = new URL((await dstLink.getAttribute('href')) ?? '', base);
		expect(dstUrl.pathname).toBe('/assets');
		expect(dstUrl.searchParams.get('view')).toBe('passive');
		expect(dstUrl.searchParams.get('host')).toBe(HIGH_ALERT.dstIp);
		expect(dstUrl.searchParams.get('days')).toBe('7');

		await dstLink.click();
		await expect.poll(() => new URL(page.url()).pathname).toBe('/assets');
		await expect.poll(() => new URL(page.url()).searchParams.get('host')).toBe(HIGH_ALERT.dstIp);
		const hostDrawer = page.getByRole('dialog', { name: '主机画像' });
		await expect(hostDrawer).toBeVisible();
		await expect(hostDrawer.getByTestId('host-profile-overview')).toBeVisible();
		await expect(hostDrawer.getByRole('heading', { name: HIGH_ALERT.dstIp })).toBeVisible();
		await hostDrawer.getByRole('button', { name: '关闭', exact: true }).click();
		await expect(hostDrawer).toHaveCount(0);
		await expect.poll(() => new URL(page.url()).searchParams.has('host')).toBe(false);
	});

	test('changing subtype during pending load-more does not leave controls stuck', async ({
		page
	}) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/assets?view=passive&type=hosts&days=30&limit=1`);
		await waitPassiveListReady(page);
		const loadMore = page.getByTestId('passive-load-more');
		await expect(loadMore).toBeVisible();

		let release: (() => void) | null = null;
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		let intercepted = false;
		let resolveOldResponse: (() => void) | null = null;
		const oldResponseSeen = new Promise<void>((resolve) => {
			resolveOldResponse = resolve;
		});
		await page.route('**/api/v1/passive/hosts**', async (route) => {
			const request = route.request();
			const url = new URL(request.url());
			if (
				!intercepted &&
				request.method() === 'GET' &&
				url.pathname === '/api/v1/passive/hosts' &&
				url.searchParams.has('cursor')
			) {
				intercepted = true;
				await gate;
			}
			await route.continue();
		});
		page.on('response', (response) => {
			const url = new URL(response.url());
			if (url.pathname === '/api/v1/passive/hosts' && url.searchParams.has('cursor')) {
				resolveOldResponse?.();
			}
		});

		try {
			await loadMore.click();
			await expect.poll(() => intercepted).toBe(true);

			// Switch subtype while the load-more request is still pending.
			const domainsResponse = page.waitForResponse(
				(response) =>
					response.request().method() === 'GET' &&
					new URL(response.url()).pathname === '/api/v1/passive/domains'
			);
			await passiveTypeTab(page, '域名').click();
			expect((await domainsResponse).status()).toBe(200);
			await waitPassiveListReady(page);
			await expect(
				page.getByTestId('passive-domain-item').filter({ hasText: DOMAIN })
			).toBeVisible();

			release?.();
			await oldResponseSeen;

			// Returning to hosts must leave load-more and refresh controls usable.
			const hostsResponse = page.waitForResponse(
				(response) =>
					response.request().method() === 'GET' &&
					new URL(response.url()).pathname === '/api/v1/passive/hosts'
			);
			await passiveTypeTab(page, '主机').click();
			expect((await hostsResponse).status()).toBe(200);
			await waitPassiveListReady(page);
			await expect(page.getByTestId('passive-refresh')).toBeEnabled();
			const nextLoadMore = page.getByTestId('passive-load-more');
			await expect(nextLoadMore).toHaveText('加载更多');
			await expect(nextLoadMore).toBeEnabled();
		} finally {
			release?.();
		}
	});

	test('switching to passive during initial manual load and back reloads manual assets', async ({
		page
	}) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);

		let release: (() => void) | null = null;
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		let intercepted = false;
		await page.route('**/api/v1/assets**', async (route) => {
			const request = route.request();
			const url = new URL(request.url());
			if (
				!intercepted &&
				request.method() === 'GET' &&
				url.pathname === '/api/v1/assets'
			) {
				intercepted = true;
				await gate;
			}
			await route.continue();
		});
		try {
			await page.goto(`${base}/assets`);
			await expect.poll(() => intercepted).toBe(true);
			await page.getByRole('tab', { name: '被动发现' }).click();
			await expect.poll(() => new URL(page.url()).searchParams.get('view')).toBe('passive');
			await expect(page.getByTestId('passive-discovery-panel')).toBeVisible();
			await waitPassiveListReady(page);

			release?.();
			await page.getByRole('tab', { name: '手工资产' }).click();
			await expect.poll(() => new URL(page.url()).searchParams.has('view')).toBe(false);
			await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();
		} finally {
			release?.();
		}
	});

	test('asset tablists support keyboard navigation and preserve hash and passive filters', async ({
		page
	}) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(
			`${base}/assets?view=passive&type=domains&days=30&q=passive-e2e#assets-anchor`
		);
		await waitPassiveListReady(page);
		const typeTabs = page.getByRole('tablist', { name: '被动发现类型' });
		const hostsTab = typeTabs.getByRole('tab', { name: '主机', exact: true });
		const domainsTab = typeTabs.getByRole('tab', { name: '域名', exact: true });
		const servicesTab = typeTabs.getByRole('tab', { name: '服务', exact: true });
		await expect(domainsTab).toHaveAttribute('tabindex', '0');
		await expect(hostsTab).toHaveAttribute('tabindex', '-1');

		await domainsTab.focus();
		const hostsResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/passive/hosts'
		);
		await page.keyboard.press('ArrowLeft');
		expect((await hostsResponse).status()).toBe(200);
		await waitPassiveListReady(page);
		await expect(hostsTab).toBeFocused();
		await expect(hostsTab).toHaveAttribute('aria-selected', 'true');
		await expect(hostsTab).toHaveAttribute('tabindex', '0');
		await expect(domainsTab).toHaveAttribute('tabindex', '-1');
		await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('hosts');

		const servicesResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/passive/services'
		);
		await page.keyboard.press('End');
		expect((await servicesResponse).status()).toBe(200);
		await waitPassiveListReady(page);
		await expect(servicesTab).toBeFocused();
		await expect(servicesTab).toHaveAttribute('aria-selected', 'true');

		const homeResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/passive/hosts'
		);
		await page.keyboard.press('Home');
		expect((await homeResponse).status()).toBe(200);
		await waitPassiveListReady(page);
		await expect(hostsTab).toBeFocused();

		const domainsResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/passive/domains'
		);
		await page.keyboard.press('ArrowRight');
		expect((await domainsResponse).status()).toBe(200);
		await waitPassiveListReady(page);
		await expect(domainsTab).toBeFocused();

		// Top-level roving tabs: ArrowLeft switches to manual, preserves hash,
		// and ArrowRight restores the passive filters.
		const topTabs = page.getByRole('tablist', { name: '资产管理标签页' });
		const manualTab = topTabs.getByRole('tab', { name: '手工资产' });
		const passiveTab = topTabs.getByRole('tab', { name: '被动发现' });
		await expect(passiveTab).toHaveAttribute('tabindex', '0');
		await expect(manualTab).toHaveAttribute('tabindex', '-1');
		await passiveTab.focus();
		const manualResponse = page.waitForResponse(
			(response) =>
				response.request().method() === 'GET' &&
				new URL(response.url()).pathname === '/api/v1/assets'
		);
		await page.keyboard.press('ArrowLeft');
		expect((await manualResponse).status()).toBe(200);
		await expect(manualTab).toBeFocused();
		await expect(manualTab).toHaveAttribute('aria-selected', 'true');
		await expect(page.getByRole('heading', { name: 'db-1', exact: true })).toBeVisible();
		let current = new URL(page.url());
		expect(current.searchParams.has('view')).toBe(false);
		expect(current.hash).toBe('#assets-anchor');

		await page.keyboard.press('ArrowRight');
		await expect(passiveTab).toBeFocused();
		await expect(passiveTab).toHaveAttribute('aria-selected', 'true');
		await expect.poll(() => new URL(page.url()).searchParams.get('view')).toBe('passive');
		await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('domains');
		await expect.poll(() => new URL(page.url()).searchParams.get('days')).toBe('30');
		await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('passive-e2e');
		current = new URL(page.url());
		expect(current.hash).toBe('#assets-anchor');
		await waitPassiveListReady(page);
		await expect(
			page.getByTestId('passive-domain-item').filter({ hasText: DOMAIN })
		).toBeVisible();
	});

	test('invalid passive cursor offers a recoverable clear-and-retry action', async ({ page }) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/assets?view=passive&type=hosts&cursor=not-a-cursor&days=30`);
		const error = page.getByTestId('passive-load-error');
		await expect(error).toBeVisible();
		await expect(error).toContainText('400');
		await submitAndWait(
			page,
			() => page.getByTestId('passive-clear-filters').click(),
			'/api/v1/passive/hosts'
		);
		await expect.poll(() => new URL(page.url()).searchParams.has('cursor')).toBe(false);
		await expect.poll(() => new URL(page.url()).searchParams.get('days')).toBe('7');
		await expect(
			page.getByTestId('passive-host-item').filter({ hasText: '10.0.0.10' })
		).toBeVisible();
	});

	test('viewer can read passive discovery and host profile without writes', async ({ page }) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.viewer.username, state.viewer.password);
		const writes: string[] = [];
		page.on('request', (request) => {
			if (request.method() === 'GET' || request.method() === 'HEAD') return;
			const pathname = new URL(request.url()).pathname;
			if (pathname.startsWith('/api/v1/passive') || pathname.startsWith('/api/v1/assets')) {
				writes.push(`${request.method()} ${pathname}`);
			}
		});
		await page.goto(`${base}/assets?view=passive`);
		await waitPassiveListReady(page);
		const card = page.getByTestId('passive-host-item').filter({ hasText: '10.0.0.10' });
		await expect(card).toBeVisible();
		await card.getByTestId('passive-host-open-profile').click();
		const drawer = page.getByRole('dialog', { name: '主机画像' });
		await expect(drawer).toBeVisible();
		await expect(drawer.getByTestId('host-profile-overview')).toBeVisible();
		expect(writes, 'viewer passive requests must stay read-only').toEqual([]);
	});

	test('passive page and host profile fit 320/720 and use neutral wording', async ({ page }) => {
		test.setTimeout(180_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);

		for (const viewport of [
			{ width: 320, height: 700 },
			{ width: 720, height: 900 }
		]) {
			await page.setViewportSize(viewport);
			const label = `passive ${viewport.width}x${viewport.height}`;
			const paths = [
				{ type: 'hosts', path: '/api/v1/passive/hosts' },
				{ type: 'domains', path: '/api/v1/passive/domains' },
				{ type: 'urls', path: '/api/v1/passive/urls' },
				{ type: 'certificates', path: '/api/v1/passive/certificates' },
				{ type: 'services', path: '/api/v1/passive/services' }
			] as const;
			for (const entry of paths) {
				await page.goto(`${base}/assets?view=passive&type=${entry.type}&days=7`);
				await waitPassiveListReady(page);
				await assertNoHorizontalOverflow(page, `${label} ${entry.type}`);
				const text = await page.locator('main').innerText();
				expect(text, `${label} ${entry.type} upstream names`).not.toMatch(FORBIDDEN_UPSTREAM);
			}

			await page.goto(`${base}/assets?view=passive&host=10.0.0.10&days=7`);
			const drawer = page.getByRole('dialog', { name: '主机画像' });
			await expect(drawer.getByTestId('host-profile-overview')).toBeVisible();
			await assertNoHorizontalOverflow(page, `${label} host profile`);
			const drawerMetrics = await drawer.evaluate((element) => ({
				scrollWidth: element.scrollWidth,
				clientWidth: element.clientWidth
			}));
			expect(
				drawerMetrics.scrollWidth,
				`${label} drawer overflow (scrollWidth=${drawerMetrics.scrollWidth}, clientWidth=${drawerMetrics.clientWidth})`
			).toBeLessThanOrEqual(drawerMetrics.clientWidth + 1);
			const drawerText = await drawer.innerText();
			expect(drawerText, `${label} host profile upstream names`).not.toMatch(FORBIDDEN_UPSTREAM);
			await drawer.getByRole('button', { name: '关闭', exact: true }).click();
		}
	});

	const SHOTS_DIR = process.env.SENTINEL_PASSIVE_SHOTS_DIR;

	if (SHOTS_DIR) {
		test('capture passive discovery and host profile screenshots', async ({ page }) => {
			test.setTimeout(300_000);
			fs.mkdirSync(SHOTS_DIR, { recursive: true });
			const state = readState();
			const base = state.auth.url;
			await loginAs(page, base, state.admin.username, state.admin.password);
			const files: string[] = [];
			const shot = async (name: string): Promise<void> => {
				const filePath = path.join(SHOTS_DIR, name);
				await settleLayout(page);
				await page.screenshot({ path: filePath, fullPage: false });
				console.log(`[passive-shots] ${filePath}`);
				files.push(name);
			};

			await page.setViewportSize({ width: 1440, height: 900 });
			await page.goto(`${base}/assets?view=passive&type=hosts&days=7`);
			await waitPassiveListReady(page);
			await ensureTheme(page, 'light');
			await expect(
				page.getByTestId('passive-host-item').filter({ hasText: '10.0.0.10' })
			).toBeVisible();
			await shot('passive-hosts-light-1440x900.png');

			await ensureTheme(page, 'dark');
			await shot('passive-hosts-dark-1440x900.png');
			await ensureTheme(page, 'light');

			await page.goto(`${base}/assets?view=passive&type=domains&days=7`);
			await waitPassiveListReady(page);
			await ensureTheme(page, 'light');
			await expect(
				page.getByTestId('passive-domain-item').filter({ hasText: DOMAIN })
			).toBeVisible();
			await shot('passive-domains-light-1440x900.png');

			for (const theme of ['light', 'dark'] as const) {
				await page.setViewportSize({ width: 1440, height: 900 });
				await page.goto(`${base}/assets?view=passive&days=7`);
				await waitPassiveListReady(page);
				await ensureTheme(page, theme);
				await page
					.getByTestId('passive-host-item')
					.filter({ hasText: '10.0.0.10' })
					.getByTestId('passive-host-open-profile')
					.click();
				const drawer = page.getByRole('dialog', { name: '主机画像' });
				await expect(drawer.getByTestId('host-profile-overview')).toBeVisible();
				await expect(drawer.getByTestId('host-profile-geo')).toBeVisible();
				await shot(`passive-host-profile-${theme}-1440x900.png`);
				await drawer.getByRole('button', { name: '关闭', exact: true }).click();
			}

			for (const viewport of [
				{ width: 720, height: 900, suffix: '720x900' },
				{ width: 320, height: 700, suffix: '320x700' }
			]) {
				await page.setViewportSize({ width: viewport.width, height: viewport.height });
				await page.goto(`${base}/assets?view=passive&days=7`);
				await waitPassiveListReady(page);
				await ensureTheme(page, 'light');
				await page
					.getByTestId('passive-host-item')
					.filter({ hasText: '10.0.0.10' })
					.getByTestId('passive-host-open-profile')
					.click();
				const drawer = page.getByRole('dialog', { name: '主机画像' });
				await expect(drawer.getByTestId('host-profile-overview')).toBeVisible();
				await shot(`passive-host-profile-light-${viewport.suffix}.png`);
				await drawer.getByRole('button', { name: '关闭', exact: true }).click();
			}

			for (const name of files) {
				const filePath = path.join(SHOTS_DIR, name);
				expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
				expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
			}
		});
	}
});
