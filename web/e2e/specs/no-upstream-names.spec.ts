import { expect, test, type Page, type Route } from '@playwright/test';

import {
	openAlertDrawer,
	selectAlertDrawerTab,
	selectSettingsGroup,
	selectSettingsTab,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT } from '../seed-data';
import { readState } from '../state';

const FORBIDDEN_NAMES: ReadonlyArray<{ name: string; pattern: RegExp }> = [
	{ name: 'Suricata', pattern: /suricata/i },
	{ name: 'ClickHouse', pattern: /clickhouse/i },
	{ name: 'EVE', pattern: /\beve\b/i },
	{ name: 'ET Open', pattern: /\bET\s+Open\b/i },
	{ name: 'Emerging Threats', pattern: /emerging\s*threats/i },
	{ name: 'abuse.ch', pattern: /abuse\.ch/i },
	{ name: 'SSLBL', pattern: /sslbl/i },
	{ name: 'ThreatFox', pattern: /threatfox/i },
	{ name: 'URLhaus', pattern: /urlhaus/i },
	{ name: 'Feodo', pattern: /feodo/i },
	{ name: 'IPsum', pattern: /ipsum/i },
	{ name: 'MaxMind', pattern: /maxmind/i },
	{ name: 'GeoLite', pattern: /geolite/i },
	{ name: 'DB-IP', pattern: /db-?ip/i },
	{ name: 'et/open', pattern: /\bet\/open\b/i },
	{ name: 'pawpatrules', pattern: /pawpatrules/i },
	{ name: 'PAW', pattern: /\bpaw\b/i },
	{ name: 'hunters-ledger', pattern: /hunters-ledger/i },
	{ name: 'offseq', pattern: /offseq/i },
	{ name: 'mirage', pattern: /mirage/i },
	{ name: 'ipfire', pattern: /ipfire/i },
	{ name: 'DBL', pattern: /\bdbl\b/i },
	{ name: 'julioliraup', pattern: /julioliraup/i },
	{ name: 'antiphishing', pattern: /antiphishing/i }
];

const SOURCES = [
	{
		name: 'et/open',
		url: 'https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz',
		format: 'tar.gz',
		enabled: true,
		authKeyConfigured: true,
		status: 'success',
		rules: 52000,
		lastSuccess: '2026-12-20T01:00:00Z',
		message: null
	},
	{
		name: 'abuse.ch/sslbl-cert',
		url: 'https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules',
		format: 'rules',
		enabled: true,
		authKeyConfigured: true,
		status: 'success',
		rules: 11000,
		lastSuccess: '2026-12-20T01:00:00Z',
		message: null
	},
	{
		name: 'abuse.ch/threatfox',
		url: 'https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules',
		format: 'rules',
		enabled: true,
		authKeyConfigured: false,
		status: 'needs_auth_key',
		rules: 0,
		lastSuccess: null,
		message: null
	},
	{
		name: 'abuse.ch/urlhaus',
		url: 'https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules',
		format: 'rules',
		enabled: false,
		authKeyConfigured: false,
		status: 'disabled',
		rules: 0,
		lastSuccess: null,
		message: null
	},
	{
		name: 'ipsum',
		url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt',
		format: 'ip-list',
		enabled: true,
		authKeyConfigured: true,
		status: 'success',
		rules: 400,
		lastSuccess: '2026-12-20T01:00:00Z',
		message: null
	},
	{
		name: 'local',
		url: 'https://example.test/local.rules',
		format: 'rules',
		enabled: true,
		authKeyConfigured: true,
		status: 'success',
		rules: 120,
		lastSuccess: '2026-12-20T01:00:00Z',
		message: null
	},
	{
		name: 'abuse.ch/feodotracker',
		url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.csv',
		format: 'feodo-csv',
		enabled: false,
		authKeyConfigured: true,
		status: 'disabled',
		rules: 0,
		lastSuccess: null,
		message: null
	},
	{
		name: 'abuse.ch/sslbl-ja3',
		url: 'https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules',
		format: 'rules',
		enabled: false,
		authKeyConfigured: true,
		status: 'disabled',
		rules: 0,
		lastSuccess: null,
		message: null
	}
] as const;

const SETTINGS_SOURCES = SOURCES.map((source) => ({
	name: source.name,
	url: source.url,
	format: source.format,
	enabled: source.enabled,
	auth_key_configured: source.authKeyConfigured
}));

const RULE_SOURCE_VIEWS = SOURCES.map((source) => ({
	name: source.name,
	url: source.url,
	format: source.format,
	enabled: source.enabled,
	consecutive_failures: 0,
	last_success: source.lastSuccess,
	message: source.message,
	next_retry: null,
	rules: source.rules,
	status: source.status
}));

const RULES_STATUS = {
	enabled: true,
	current_version: '20261220T010000Z',
	rules: 63000,
	sources: RULE_SOURCE_VIEWS,
	next_scheduled: '2026-12-21T01:00:00Z',
	next_retry: null,
	consecutive_failures: 0,
	last_error: null,
	last_update: null,
	task: null
};

const NTP_STATUS = {
	service: 'chrony',
	available: true,
	active: true,
	synchronized: true,
	server: 'ntp.example.test',
	server_address: '203.0.113.10',
	offset_ms: 12.5,
	last_sync: '2026-12-20T01:02:03Z',
	managed: true,
	message: null
};

const GEOIP_ATTRIBUTION =
	'This product includes GeoLite Data created by MaxMind, available from';

const RAW_ALERT_NOTE = 'keep   spacing';
const RAW_ALERT_RECORD = JSON.stringify(
	{
		event_type: 'alert',
		alert: {
			signature:
				'PAW Patrules The Hunters Ledger OFFSEQ Mirage IPFire DBL julioliraup AntiPhishing',
			rule_source: 'the-hunters-ledger/open'
		},
		rule_source: 'pawpatrules',
		scanner_source: 'offseq/mirage',
		domain_source: 'ipfire/dbl',
		phishing_source: 'julioliraup/antiphishing',
		source_url: 'https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz',
		feed_url: 'https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules',
		mirror_url: 'https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz',
		blocklist_url: 'https://dbl.ipfire.org/lists/suricata.tar.gz',
		github_url:
			'https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz',
		note: RAW_ALERT_NOTE
	},
	null,
	2
);

async function fulfillJson(route: Route, body: unknown): Promise<void> {
	await route.fulfill({
		status: 200,
		contentType: 'application/json',
		body: JSON.stringify(body)
	});
}

async function mockRulesApis(page: Page): Promise<void> {
	await page.route('**/api/v1/rules**', async (route) => {
		const request = route.request();
		if (request.method() !== 'GET') {
			await route.continue();
			return;
		}
		const pathname = new URL(request.url()).pathname;
		if (pathname === '/api/v1/rules') {
			await fulfillJson(route, RULES_STATUS);
			return;
		}
		if (pathname === '/api/v1/rules/sources') {
			await fulfillJson(route, { items: RULE_SOURCE_VIEWS });
			return;
		}
		await route.continue();
	});
}

async function mockAlertRaw(page: Page): Promise<void> {
	await page.route('**/api/v1/alerts/*/raw**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() === 'GET' && /^\/api\/v1\/alerts\/[^/]+\/raw$/.test(pathname)) {
			await fulfillJson(route, {
				alert_id: HIGH_ALERT.alertId,
				raw: RAW_ALERT_RECORD
			});
			return;
		}
		await route.continue();
	});
}

async function mockNtpStatus(page: Page): Promise<void> {
	await page.route('**/api/v1/system/ntp/status**', async (route) => {
		const request = route.request();
		if (
			request.method() === 'GET' &&
			new URL(request.url()).pathname === '/api/v1/system/ntp/status'
		) {
			await fulfillJson(route, NTP_STATUS);
			return;
		}
		await route.continue();
	});
}

async function mockSettings(page: Page, base: string): Promise<void> {
	const response = await page.request.get(`${base}/api/v1/settings`);
	expect(response.status(), 'GET /api/v1/settings fixture').toBe(200);
	const current = (await response.json()) as Record<string, unknown>;

	await page.route('**/api/v1/settings**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() === 'GET' && pathname === '/api/v1/settings') {
			await fulfillJson(route, { ...current, rule_sources: SETTINGS_SOURCES });
			return;
		}
		await route.continue();
	});
}

/**
 * Collect visible text nodes outside the compliance footer, skipping hidden,
 * script/style and aria-hidden subtrees so technical details are not mixed in.
 */
async function visibleTextOutsideFooter(page: Page): Promise<string> {
	return await page.evaluate(() => {
		const skippedTags = new Set([
			'SCRIPT',
			'STYLE',
			'NOSCRIPT',
			'TEMPLATE',
			'HEAD',
			'META',
			'LINK',
			'TITLE'
		]);
		const isSkippedElement = (element: Element): boolean => {
			if (element.closest('footer')) return true;
			if (element.getAttribute('aria-hidden') === 'true') return true;
			if (element.hasAttribute('hidden')) return true;
			const style = getComputedStyle(element);
			return (
				style.display === 'none' ||
				style.visibility === 'hidden' ||
				style.visibility === 'collapse'
			);
		};

		const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
			acceptNode(node) {
				if (!node.nodeValue || node.nodeValue.trim().length === 0) {
					return NodeFilter.FILTER_REJECT;
				}
				let element = node.parentElement;
				while (element && element !== document.body) {
					if (skippedTags.has(element.tagName)) return NodeFilter.FILTER_REJECT;
					if (isSkippedElement(element)) return NodeFilter.FILTER_REJECT;
					element = element.parentElement;
				}
				return NodeFilter.FILTER_ACCEPT;
			}
		});

		const chunks: string[] = [];
		while (walker.nextNode()) {
			const value = walker.currentNode.nodeValue?.trim();
			if (value) chunks.push(value);
		}
		return chunks.join(' ');
	});
}

const SETTINGS_FORBIDDEN_COPY = /应用与版本|配置版本历史|草稿状态|已应用版本|草稿待应用|版本历史|版本差异|来源版本|配置编辑（草稿）|放弃草稿|保存配置草稿|保存草稿|上一版本|新版本|回滚来源|回滚配置|回滚到/;

async function expectNoLegacySettingsCopy(page: Page, context: string): Promise<void> {
	const text = await visibleTextOutsideFooter(page);
	const match = text.match(SETTINGS_FORBIDDEN_COPY);
	expect(
		match?.[0] ?? null,
		`${context}: settings page must not expose version/draft/rollback copy`
	).toBeNull();
}

async function expectNoUpstreamNames(page: Page, context: string, expectedText?: string): Promise<void> {
	const text = await visibleTextOutsideFooter(page);
	if (expectedText) {
		expect(text, `${context}: expected visible content to be scanned`).toContain(expectedText);
	}
	for (const { name, pattern } of FORBIDDEN_NAMES) {
		const match = text.match(pattern);
		expect(
			match?.[0] ?? null,
			`${context}: visible customer text must not contain upstream name ${name}`
		).toBeNull();
	}
}

const FORBIDDEN_ATTRIBUTE_PATTERNS: ReadonlyArray<{ name: string; source: string }> = [
	{ name: 'Suricata', source: 'suricata' },
	{ name: 'ClickHouse', source: 'clickhouse' },
	{ name: 'EVE token', source: '(^|[^a-z0-9])eve([^a-z0-9]|$)' },
	{ name: 'ET Open', source: '(^|[^a-z0-9])et/open([^a-z0-9]|$)' },
	{ name: 'Emerging Threats', source: 'emerging\\s*threats' },
	{ name: 'abuse.ch', source: 'abuse\\.ch' },
	{ name: 'SSLBL', source: 'sslbl' },
	{ name: 'ThreatFox', source: 'threatfox' },
	{ name: 'URLhaus', source: 'urlhaus' },
	{ name: 'Feodo', source: 'feodo' },
	{ name: 'IPsum', source: 'ipsum' },
	{ name: 'MaxMind', source: 'maxmind' },
	{ name: 'GeoLite', source: 'geolite' },
	{ name: 'DB-IP', source: 'db-?ip' },
	{ name: 'pawpatrules', source: 'pawpatrules' },
	{ name: 'PAW', source: '(^|[^a-z0-9])paw([^a-z0-9]|$)' },
	{ name: 'hunters-ledger', source: 'hunters-ledger' },
	{ name: 'offseq', source: 'offseq' },
	{ name: 'mirage', source: 'mirage' },
	{ name: 'ipfire', source: 'ipfire' },
	{ name: 'DBL', source: '(^|[^a-z0-9])dbl([^a-z0-9]|$)' },
	{ name: 'julioliraup', source: 'julioliraup' },
	{ name: 'antiphishing', source: 'antiphishing' },
	{ name: 'auth_key/auth-key', source: 'auth[-_]?key' },
	{ name: 'storage_clickhouse', source: 'storage_clickhouse' },
	{ name: 'ingest_eve', source: 'ingest_eve' }
];

async function expectNoLegacyRawAttributes(page: Page, context: string): Promise<void> {
	const result = await page.evaluate(
		({ patterns, exactLegacyAttributes }) => {
			const relevantAttributeNames = new Set(['id', 'name', 'for', 'title', 'placeholder']);
			const isRelevantAttribute = (name: string): boolean =>
				relevantAttributeNames.has(name) ||
				name.startsWith('data-') ||
				name.startsWith('aria-');
			const compiled = patterns.map(({ name, source }) => ({
				name,
				regex: new RegExp(source, 'i')
			}));
			const legacyNames: string[] = [];
			const violations: string[] = [];
			for (const element of Array.from(document.querySelectorAll('body *'))) {
				if (element.closest('footer, style, script, noscript, template')) continue;
				for (const attr of Array.from(element.attributes)) {
					if (exactLegacyAttributes.includes(attr.name)) {
						legacyNames.push(`${element.tagName.toLowerCase()} ${attr.name}=${attr.value}`);
					}
					if (!isRelevantAttribute(attr.name)) continue;
					for (const { name, regex } of compiled) {
						if (regex.test(attr.name) || regex.test(attr.value)) {
							violations.push(
								`${element.tagName.toLowerCase()} ${attr.name}="${attr.value}" matches ${name}`
							);
						}
					}
				}
			}
			return { legacyNames, violations };
		},
		{
			patterns: FORBIDDEN_ATTRIBUTE_PATTERNS,
			exactLegacyAttributes: ['data-rule-source', 'data-config-key']
		}
	);
	expect(
		result.legacyNames,
		`${context}: raw source/config data attributes must not remain`
	).toEqual([]);
	expect(
		result.violations,
		`${context}: raw config key, upstream brand or implementation name leaked in DOM attributes`
	).toEqual([]);
}

async function expectFooterCompliance(page: Page) {
	const footer = page.locator('footer');
	await expect(footer).toBeVisible();
	await expect(footer.getByRole('link', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(footer).toContainText(GEOIP_ATTRIBUTION);
	const maxmind = footer.getByRole('link', { name: 'https://www.maxmind.com' });
	await expect(maxmind).toHaveAttribute('href', 'https://www.maxmind.com');
	const dbIp = footer.getByRole('link', { name: 'IP Geolocation by DB-IP' });
	await expect(dbIp).toBeVisible();
	await expect(dbIp).toHaveAttribute('href', 'https://db-ip.com');
	return footer;
}

async function expectAboutCompliance(page: Page): Promise<void> {
	await expect(page).toHaveURL(/\/about$/);
	const main = page.locator('main');
	await expect(main.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(main).toContainText(GEOIP_ATTRIBUTION);
	const dbIp = main.getByRole('link', { name: 'IP Geolocation by DB-IP' });
	await expect(dbIp).toBeVisible();
	await expect(dbIp).toHaveAttribute('href', 'https://db-ip.com');
	await expect(main).toContainText('MaxMind GeoLite2');
	await expect(main).toContainText('Suricata');
	await expect(main).toContainText('ClickHouse');
}

test('customer pages hide upstream and open-source component names outside /about and footer', async ({
	page
}) => {
	test.setTimeout(300_000);
	const state = readState();
	const base = state.auth.url;

	await mockRulesApis(page);
	await mockAlertRaw(page);
	await mockNtpStatus(page);

	// --- Anonymous login page ---
	await page.goto(`${base}/login`);
	await expect(page.getByRole('heading', { name: '登录', exact: true })).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/login');
	await expectNoUpstreamNames(page, '/login', '登录');

	await page.locator('#username').fill(state.admin.username);
	await page.locator('#password').fill(state.admin.password);
	await Promise.all([
		page.waitForURL(/\/dashboard$/),
		page.getByRole('button', { name: '登录', exact: true }).click()
	]);

	// --- Dashboard ---
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	const rulesCard = page.locator('section[aria-label="规则与规则源"]');
	await expect(rulesCard).toBeVisible();
	await expect(rulesCard.getByText('通用威胁检测规则')).toBeVisible();
	await expect(page.getByText('正在加载总览…')).toHaveCount(0);
	await expectNoLegacyRawAttributes(page, '/dashboard');
	await expectNoUpstreamNames(page, '/dashboard', '最近告警');
	await expectFooterCompliance(page);

	// --- Alerts list, drawer, extended fields and raw alert record ---
	await page.goto(`${base}/alerts`);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	await expectNoLegacyRawAttributes(page, '/alerts');
	await expectNoUpstreamNames(page, '/alerts', HIGH_ALERT.signatureZh);

	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	await expectNoLegacyRawAttributes(page, '/alerts drawer');
	await expectNoUpstreamNames(page, '/alerts drawer', HIGH_ALERT.signatureZh);
	await selectAlertDrawerTab(drawer, '详情');
	const pcapStatus = drawer
		.locator('dd')
		.filter({ hasText: '已生成，可在交互内容页签的抓包取证中下载' })
		.first();
	await expect(pcapStatus).toBeVisible();
	await expect(pcapStatus).not.toContainText(/\.pcap\.zst/);
	const rawResponsePromise = page.waitForResponse(
		(res) =>
			res.url().includes(`/api/v1/alerts/${HIGH_ALERT.alertId}/raw`) &&
			res.request().method() === 'GET'
	);
	await drawer.getByRole('button', { name: '查看原始告警记录' }).click();
	const rawResponse = await rawResponsePromise;
	expect(rawResponse.status()).toBe(200);
	const rawPayload = (await rawResponse.json()) as { raw: string };
	expect(rawPayload.raw).toContain('pawpatrules');
	expect(rawPayload.raw).toContain('julioliraup');
	const rawPreview = drawer.locator('pre').filter({ hasText: RAW_ALERT_NOTE }).first();
	await expect(rawPreview).toBeVisible();
	await expect(rawPreview).not.toContainText(
		/pawpatrules|\bpaw\b|hunters-ledger|offseq|mirage|ipfire|\bdbl\b|julioliraup|antiphishing/i
	);
	await expectNoLegacyRawAttributes(page, '/alerts drawer raw record');
	await expectNoUpstreamNames(page, '/alerts drawer raw record', '原始告警记录');
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);

	// --- Rules: sources, effectiveness and versions ---
	await page.goto(`${base}/rules`);
	await expect(page.getByRole('heading', { name: '规则管理' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '规则源状态', exact: true })).toBeVisible();
	await expect(page.getByText('通用威胁检测规则')).toBeVisible();
	await expect(
		page.getByText('需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。').first()
	).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/rules overview');
	await expectNoUpstreamNames(page, '/rules overview', '规则源状态');

	await selectSettingsTab(page, '有效性');
	await expect(page.getByRole('heading', { name: '规则有效性' })).toBeVisible();
	await expect(page.getByText('正在加载规则有效性…')).toHaveCount(0);
	await expect(page.getByText('来源（显示名或标识，精确匹配）')).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/rules effectiveness');
	await expectNoUpstreamNames(page, '/rules effectiveness', '规则有效性');

	await selectSettingsTab(page, '版本历史');
	await expect(page.getByRole('heading', { name: '版本历史与逐条差异' })).toBeVisible();
	await expect(page.getByText('正在加载规则版本历史…')).toHaveCount(0);
	await expectNoLegacyRawAttributes(page, '/rules versions');
	await expectNoUpstreamNames(page, '/rules versions', '版本历史与逐条差异');

	// --- Sensor ---
	await page.goto(`${base}/sensor`);
	await expect(page.getByRole('heading', { name: '传感器状态' })).toBeVisible();
	await expect(page.getByRole('heading', { name: '传感器身份' })).toBeVisible();
	await expect(page.getByText('正在加载传感器状态…')).toHaveCount(0);
	await expectNoLegacyRawAttributes(page, '/sensor');
	await expectNoUpstreamNames(page, '/sensor', '传感器身份');

	// --- Settings: config edit/rule scheduling, apply/versions, transfer, NTP, users, audit, tokens ---
	await mockSettings(page, base);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(page.getByText('正在加载系统配置…')).toHaveCount(0);
	const settingsTablist = page.getByRole('tablist', { name: '系统设置分区' });
	await expect(settingsTablist.getByRole('tab')).toHaveCount(6);
	const settingsTabLabels = (await settingsTablist.getByRole('tab').allTextContents()).map((label) =>
		label.replace(/\s+/g, ' ').trim()
	);
	expect(settingsTabLabels).toEqual([
		'配置编辑',
		'时间同步',
		'导入导出',
		'用户',
		'审计日志',
		'API 令牌'
	]);
	await expectNoLegacyRawAttributes(page, '/settings config edit');
	await expectNoUpstreamNames(page, '/settings config edit', '系统设置');
	await expectNoLegacySettingsCopy(page, '/settings config edit');

	await selectSettingsGroup(page, '行为检测');
	await expect(page.locator('[role="tabpanel"][aria-label="行为检测"]')).toBeVisible();
	await expect(page.getByText('启用行为检测')).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/settings behavior');
	await expectNoUpstreamNames(page, '/settings behavior', '行为检测');
	await expectNoLegacySettingsCopy(page, '/settings behavior');

	await selectSettingsGroup(page, '协议异常');
	await expect(page.locator('[role="tabpanel"][aria-label="协议异常"]')).toBeVisible();
	await expect(page.getByText('启用协议异常告警')).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/settings anomaly');
	await expectNoUpstreamNames(page, '/settings anomaly', '协议异常');
	await expectNoLegacySettingsCopy(page, '/settings anomaly');

	await selectSettingsGroup(page, '规则调度');
	const sourceList = page.getByRole('list', { name: '规则源列表' });
	await expect(sourceList).toBeVisible();
	await expect(sourceList.getByText('通用威胁检测规则').first()).toBeVisible();
	await expect(page.getByTestId('rule-source-row')).toHaveCount(8);
	await expectNoLegacyRawAttributes(page, '/settings rule sources');
	await expectNoUpstreamNames(page, '/settings rule sources', '规则调度');
	await expectNoLegacySettingsCopy(page, '/settings rule sources');

	await selectSettingsTab(page, '导入导出');
	await expect(page.getByRole('heading', { name: '导出配置', exact: true })).toBeVisible();
	await expect(page.getByRole('heading', { name: '导入配置', exact: true })).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/settings transfer');
	await expectNoUpstreamNames(page, '/settings transfer', '导出配置');
	await expectNoLegacySettingsCopy(page, '/settings transfer');

	await selectSettingsTab(page, '时间同步');
	await expect(page.getByTestId('ntp-panel')).toBeVisible();
	await expect(page.getByTestId('ntp-status-card')).toBeVisible();
	await expect(page.getByTestId('ntp-enabled-label')).toHaveText('启用系统时间同步');
	await expectNoLegacyRawAttributes(page, '/settings ntp');
	await expectNoUpstreamNames(page, '/settings ntp', 'NTP 服务器配置');
	await expectNoLegacySettingsCopy(page, '/settings ntp');

	await selectSettingsTab(page, '用户');
	await expect(page.getByRole('heading', { name: '用户列表' })).toBeVisible();
	await expect(page.getByText('正在加载用户列表…')).toHaveCount(0);
	await expect(page.getByText(/（(?:admin|viewer|analyst)）|\((?:admin|viewer|analyst)\)/i)).toHaveCount(
		0
	);
	await expectNoLegacyRawAttributes(page, '/settings users');
	await expectNoUpstreamNames(page, '/settings users', '用户列表');
	await expectNoLegacySettingsCopy(page, '/settings users');

	await selectSettingsTab(page, '审计日志');
	await expect(page.getByRole('heading', { name: '审计日志' })).toBeVisible();
	await expect(page.getByText('正在加载审计日志…')).toHaveCount(0);
	await expect(page.getByText('操作者用户 ID', { exact: true })).toBeVisible();
	await expect(
		page.getByPlaceholder('留空表示全部；填写用户 ID，不是用户名')
	).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/settings audit');
	await expectNoUpstreamNames(page, '/settings audit', '审计日志');
	await expectNoLegacySettingsCopy(page, '/settings audit');

	await selectSettingsTab(page, 'API 令牌');
	await expect(page.getByRole('heading', { name: '我的 API 令牌' })).toBeVisible();
	await expect(page.getByText('正在加载令牌列表…')).toHaveCount(0);
	await expectNoLegacyRawAttributes(page, '/settings tokens');
	await expectNoUpstreamNames(page, '/settings tokens', '我的 API 令牌');
	await expectNoLegacySettingsCopy(page, '/settings tokens');

	// --- Assets, flows and events ---
	await page.goto(`${base}/assets`);
	await expect(page.getByRole('heading', { name: '资产管理' })).toBeVisible();
	await expect(page.getByText('正在加载资产…')).toHaveCount(0);
	await expectNoLegacyRawAttributes(page, '/assets');
	await expectNoUpstreamNames(page, '/assets', 'db-1');

	// --- Passive discovery tab and host profile drawer ---
	await page.getByRole('tab', { name: '被动发现' }).click();
	await expect(page.getByTestId('passive-discovery-panel')).toBeVisible();
	await expect(page.getByText('正在加载被动发现数据…')).toHaveCount(0);
	await expect(page.getByTestId('passive-list-summary')).toBeVisible();
	await expect(page.getByText('已手工录入：db-1')).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/assets passive');
	await expectNoUpstreamNames(page, '/assets passive', '被动发现');
	const passiveHost = page.getByTestId('passive-host-item').filter({ hasText: '10.0.0.10' });
	await passiveHost.getByTestId('passive-host-open-profile').click();
	const hostProfile = page.getByRole('dialog', { name: '主机画像' });
	await expect(hostProfile).toBeVisible();
	await expect(hostProfile.getByTestId('host-profile-overview')).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/assets passive host profile');
	await expectNoUpstreamNames(page, '/assets passive host profile', '主机画像');
	await hostProfile.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(hostProfile).toHaveCount(0);

	// --- Tracking list: visible copy and DOM attributes stay debranded ---
	await page.goto(`${base}/tracking`);
	await expect(page.getByRole('heading', { name: '追踪清单', exact: true })).toBeVisible();
	await expect(page.getByText('正在加载追踪目标…')).toHaveCount(0);
	await expect(page.getByTestId('watchlist-stats-line')).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/tracking');
	await expectNoUpstreamNames(page, '/tracking', '追踪清单');

	await page.goto(`${base}/flows`);
	await expect(page.getByRole('heading', { name: '流量', exact: true })).toBeVisible();
	await expect(page.getByText('正在加载流量…')).toHaveCount(0);
	await expect(page.getByText('流编号', { exact: true }).first()).toBeVisible();
	await expect(page.getByText('抓包文件已生成')).toBeVisible();
	await expect(page.getByText(/\.pcap\.zst/)).toHaveCount(0);
	await expectNoLegacyRawAttributes(page, '/flows');
	await expectNoUpstreamNames(page, '/flows', '抓包文件已生成');

	await page.goto(`${base}/events`);
	await expect(page.getByRole('heading', { name: '事件', exact: true })).toBeVisible();
	await expect(page.getByText('正在加载事件…')).toHaveCount(0);
	await expect(page.getByText('流编号', { exact: true }).first()).toBeVisible();
	await expectNoLegacyRawAttributes(page, '/events');
	await expectNoUpstreamNames(page, '/events', '流编号');

	// --- /about stays reachable from the compliant footer and keeps the license content ---
	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	const dashboardFooter = await expectFooterCompliance(page);
	await Promise.all([
		page.waitForURL((url) => url.pathname === '/about'),
		dashboardFooter.getByRole('link', { name: '关于与许可', exact: true }).click()
	]);
	await expectAboutCompliance(page);
	await expectFooterCompliance(page);
});
