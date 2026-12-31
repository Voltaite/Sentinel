import { expect, test, type Locator, type Page, type Route } from '@playwright/test';

import { ruleSourceDisplayName, ruleSourceRow, selectSettingsGroup } from '../flows';
import { readState } from '../state';

const DESCRIPTIONS: Record<string, string> = {
	'et/open': '覆盖常见攻击与恶意行为的通用检测规则',
	'abuse.ch/sslbl-cert': '按 TLS 证书指纹拦截已知恶意证书',
	'abuse.ch/threatfox': '按 IP、域名、URL 等指标识别恶意软件活动',
	'abuse.ch/urlhaus': '精确匹配并拦截恶意 URL'
};

const UNKNOWN_SOURCE = {
	name: 'custom/rules',
	url: 'https://example.test/custom.rules',
	format: 'rules',
	enabled: true,
	authKeyConfigured: true,
	status: 'success',
	rules: 120,
	lastSuccess: '2026-12-20T01:00:00Z',
	message: null
} as const;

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
	UNKNOWN_SOURCE
] as const;

const KNOWN_SOURCES = [SOURCES[0], SOURCES[1], SOURCES[2], SOURCES[3]] as const;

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

const VIEWPORTS = [
	{ width: 1920, height: 1080 },
	{ width: 720, height: 900 }
] as const;

const THEMES = ['dark', 'light'] as const;

async function fulfillJson(route: Route, body: unknown): Promise<void> {
	await route.fulfill({
		status: 200,
		contentType: 'application/json',
		body: JSON.stringify(body)
	});
}

async function mockApis(page: Page, base: string): Promise<void> {
	const response = await page.request.get(`${base}/api/v1/settings`);
	expect(response.status(), 'GET /api/v1/settings fixture').toBe(200);
	const currentSettings = (await response.json()) as Record<string, unknown>;

	await page.route('**/api/v1/settings**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (pathname === '/api/v1/settings' && request.method() === 'GET') {
			await fulfillJson(route, { ...currentSettings, rule_sources: SETTINGS_SOURCES });
			return;
		}
		await route.continue();
	});

	await page.route('**/api/v1/rules**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() !== 'GET') {
			await route.continue();
			return;
		}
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

async function ensureTheme(page: Page, theme: 'dark' | 'light'): Promise<void> {
	const html = page.locator('html');
	if ((await html.getAttribute('data-theme')) === theme) return;
	const label =
		theme === 'light' ? '当前为深色主题，切换到浅色主题' : '当前为浅色主题，切换到深色主题';
	await page.getByRole('button', { name: label }).click();
	await expect(html).toHaveAttribute('data-theme', theme);
}

async function settleLayout(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

async function assertNoPageOverflow(page: Page, context: string): Promise<void> {
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		metrics.scrollWidth,
		`${context}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

async function assertFits(locator: Locator, context: string): Promise<void> {
	const metrics = await locator.evaluate((element) => ({
		scrollWidth: element.scrollWidth,
		clientWidth: element.clientWidth
	}));
	expect(
		metrics.scrollWidth,
		`${context}: content overflows its box (${metrics.scrollWidth} > ${metrics.clientWidth})`
	).toBeLessThanOrEqual(metrics.clientWidth + 1);
}

async function expectRuleSourceGroups(root: Locator | Page): Promise<void> {
	const groups = root.locator('[data-rule-source-group]');
	await expect(groups).toHaveCount(4);
	expect(
		await groups.evaluateAll((elements) =>
			elements.map((element) => element.getAttribute('data-rule-source-group'))
		)
	).toEqual(['ips', 'url', 'tool', 'other']);
	expect(
		(await groups.allTextContents()).map((label) => label.replace(/\s+/g, ' ').trim())
	).toEqual(['IPS 规则', 'URL', '恶意工具', '其他']);
}

test('settings rule sources show Chinese descriptions for all default sources, including disabled and unconfigured ones', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.open.url;
	await mockApis(page, base);

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await selectSettingsGroup(page, '规则调度');
	await expect(page.getByRole('list', { name: '规则源列表' })).toBeVisible();
	await expectRuleSourceGroups(page);

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await settleLayout(page);
			const context = `settings/${theme}/${viewport.width}x${viewport.height}`;
			await assertNoPageOverflow(page, context);

			for (const source of KNOWN_SOURCES) {
				const row = ruleSourceRow(page, source.name);
				await expect(row).toBeVisible();
				await expect(row).toContainText(ruleSourceDisplayName(source.name));
				await expect(
					row.getByText(DESCRIPTIONS[source.name], { exact: true }),
					`${context}: description for ${source.name}`
				).toBeVisible();
				await expect(row, `${context}: raw source key ${source.name} must stay hidden`).not.toContainText(
					source.name
				);
				await expect(row, `${context}: upstream URL for ${source.name} must stay hidden`).not.toContainText(
					source.url
				);
				await assertFits(row, `${context}/${source.name}`);
			}
			const unknownRow = ruleSourceRow(page, UNKNOWN_SOURCE.name);
			await expect(unknownRow).toBeVisible();
			await expect(
				unknownRow.locator('[data-rule-source-description]'),
				`${context}: unknown source must not render a description`
			).toHaveCount(0);
			for (const description of Object.values(DESCRIPTIONS)) {
				await expect(unknownRow).not.toContainText(description);
			}
			await expect(unknownRow).not.toContainText(/未知|无法识别|暂无说明/);
			await assertFits(unknownRow, `${context}/${UNKNOWN_SOURCE.name}`);
			await expect(
				ruleSourceRow(page, 'abuse.ch/threatfox').getByText('未配置', { exact: true })
			).toBeVisible();
			await expect(
				ruleSourceRow(page, 'abuse.ch/threatfox').getByText('需要访问密钥', { exact: true })
			).toBeVisible();
			await expect(
				ruleSourceRow(page, 'abuse.ch/urlhaus').getByText('已禁用', { exact: true })
			).toBeVisible();
		}
	}
});

test('rules page source table shows Chinese descriptions and stays inside the viewport', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.open.url;
	await mockApis(page, base);

	await page.goto(`${base}/rules`);
	await expect(page.getByRole('heading', { name: '规则管理' })).toBeVisible();
	const panel = page
		.locator('section')
		.filter({ has: page.getByRole('heading', { name: '规则源状态', exact: true }) });
	await expect(panel).toBeVisible();
	await expectRuleSourceGroups(panel);

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await settleLayout(page);
			const context = `rules/${theme}/${viewport.width}x${viewport.height}`;
			await assertNoPageOverflow(page, context);
			await assertFits(panel, `${context}/panel`);

			for (const source of KNOWN_SOURCES) {
				const displayName = ruleSourceDisplayName(source.name);
				const row = panel.getByRole('listitem').filter({ hasText: displayName }).first();
				await expect(row).toBeVisible();
				await expect(row).toContainText(displayName);
				await expect(
					row.getByText(DESCRIPTIONS[source.name], { exact: true }),
					`${context}: description for ${source.name}`
				).toBeVisible();
				await expect(row, `${context}: raw source key ${source.name} must stay hidden`).not.toContainText(
					source.name
				);
				await expect(row, `${context}: upstream URL for ${source.name} must stay hidden`).not.toContainText(
					source.url
				);
				const aboutLink = row.getByRole('link', { name: '关于与许可' });
				await expect(aboutLink).toHaveAttribute('href', '/about');
				await assertFits(row, `${context}/${source.name}`);
			}
			const unknownRow = panel
				.getByRole('listitem')
				.filter({ hasText: UNKNOWN_SOURCE.name })
				.first();
			await expect(unknownRow).toBeVisible();
			await expect(
				unknownRow.locator('[data-rule-source-description]'),
				`${context}: unknown source must not render a description`
			).toHaveCount(0);
			for (const description of Object.values(DESCRIPTIONS)) {
				await expect(unknownRow).not.toContainText(description);
			}
			await expect(unknownRow).not.toContainText(/未知|无法识别|暂无说明/);
			await assertFits(unknownRow, `${context}/${UNKNOWN_SOURCE.name}`);
			const threatFoxRow = panel
				.getByRole('listitem')
				.filter({ hasText: ruleSourceDisplayName('abuse.ch/threatfox') })
				.first();
			await expect(threatFoxRow).toContainText('需要访问密钥');
			await expect(threatFoxRow).toContainText(
				'需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。'
			);
			await expect(
				panel
					.getByRole('listitem')
					.filter({ hasText: ruleSourceDisplayName('abuse.ch/urlhaus') })
					.first()
			).toContainText('已禁用');
		}
	}
});

test('empty rule source groups are hidden', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.open.url;
	await mockApis(page, base);
	await page.route('**/api/v1/rules/sources**', async (route) => {
		if (route.request().method() !== 'GET') {
			await route.continue();
			return;
		}
		await fulfillJson(route, {
			items: RULE_SOURCE_VIEWS.filter(
				(source) => source.name === 'et/open' || source.name === 'abuse.ch/urlhaus'
			)
		});
	});

	await page.goto(`${base}/rules`);
	await expect(page.getByRole('heading', { name: '规则管理' })).toBeVisible();
	const panel = page
		.locator('section')
		.filter({ has: page.getByRole('heading', { name: '规则源状态', exact: true }) });
	await expect(panel).toBeVisible();
	const groups = panel.locator('[data-rule-source-group]');
	await expect(groups).toHaveCount(2);
	expect(
		await groups.evaluateAll((elements) =>
			elements.map((element) => element.getAttribute('data-rule-source-group'))
		)
	).toEqual(['ips', 'url']);
	expect((await groups.allTextContents()).map((label) => label.trim())).toEqual(['IPS 规则', 'URL']);
	await expect(panel).not.toContainText('恶意工具');
	await expect(panel).not.toContainText('其他');
});
