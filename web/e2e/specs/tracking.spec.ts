import fs from 'node:fs';
import path from 'node:path';

import { expect, request, test, type Locator, type Page } from '@playwright/test';

import {
	deleteAlerts,
	deleteDnsByQuery,
	deleteFlowsByFlowIds,
	deleteHttpByHostname,
	deleteTlsBySni,
	insertAlert,
	insertDns,
	insertFlow,
	insertHttp,
	insertTls
} from '../ch';
import { clickNav, loginAs, readDownloadedFile } from '../flows';
import { readState } from '../state';

const PREFIX = 'E2E 追踪';
const TARGET_IP = '203.0.113.231';
const CIDR_VALUE = '203.0.113.0/24';
const PORT_VALUE = '443';
const DOMAIN_VALUE = 'tracking-e2e.example';
const EMPTY_IP = '203.0.113.240';
const IMPORT_IP = '198.51.100.77';
const JSON_IP = '198.51.100.78';
const JSON_DOMAIN = 'tracking-e2e-json.example';
const ANALYST_IP = '198.51.100.81';
const TEMP_PORT = '8080';

const ALERT_ID = '9007199254742101';
const FLOW_ID = '9234567890123456781';
const DNS_FLOW_ID = '9234567890123456782';
const TLS_FLOW_ID = '9234567890123456783';
const HTTP_FLOW_ID = '9234567890123456784';
const SIGNATURE = 'E2E Watchlist Suspicious Beacon';

const GROUP_NAME = '核心';
const GROUP_RENAMED = '核心业务';

const NAMES = {
	ip: `${PREFIX}-边界 IP`,
	ipEdited: `${PREFIX}-边界 IP 已编辑`,
	cidr: `${PREFIX}-办公网段`,
	port: `${PREFIX}-HTTPS 端口`,
	domain: `${PREFIX}-示例域名`,
	empty: `${PREFIX}-无流量`,
	temp: `${PREFIX}-临时删除`,
	import: `${PREFIX}-导入目标`,
	json: `${PREFIX}-JSON 目标`,
	analyst: `${PREFIX}-分析员目标`
} as const;

const BASE_TS = new Date(Date.now() - 12 * 60_000);

async function seedTrackingData(): Promise<void> {
	const state = readState();
	const { clickhouse, dbName } = state;
	await insertAlert(clickhouse, dbName, {
		ts: BASE_TS,
		alertId: ALERT_ID,
		flowId: FLOW_ID,
		signature: SIGNATURE,
		signatureId: 9_200_001,
		eventType: 'network_attack',
		severity: 1,
		srcIp: TARGET_IP,
		srcPort: 56100,
		dstIp: '10.0.0.10',
		dstPort: 443,
		proto: 'TCP',
		appProto: 'http',
		category: 'E2E watchlist hit',
		ruleSource: 'e2e/rules',
		action: 'blocked',
		tags: ['e2e', 'watchlist']
	});
	await insertFlow(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 30_000),
		alertId: '0',
		flowId: FLOW_ID,
		signature: SIGNATURE,
		signatureId: 9_200_001,
		eventType: 'network_attack',
		severity: 1,
		srcIp: TARGET_IP,
		srcPort: 56100,
		dstIp: '10.0.0.10',
		dstPort: 443,
		proto: 'TCP',
		appProto: 'http',
		category: 'E2E watchlist hit'
	});
	await insertDns(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 60_000),
		flowId: DNS_FLOW_ID,
		srcIp: TARGET_IP,
		srcPort: 53001,
		dstIp: '10.0.0.1',
		dstPort: 53,
		query: DOMAIN_VALUE,
		answers: [TARGET_IP]
	});
	await insertTls(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 120_000),
		flowId: TLS_FLOW_ID,
		srcIp: TARGET_IP,
		srcPort: 55001,
		dstIp: '10.0.0.2',
		dstPort: 443,
		sni: DOMAIN_VALUE,
		tlsVersion: 'TLSv1.3',
		subject: `CN=${DOMAIN_VALUE}`,
		issuer: 'CN=E2E Tracking CA',
		subjectAltNames: [DOMAIN_VALUE]
	});
	await insertHttp(clickhouse, dbName, {
		ts: new Date(BASE_TS.getTime() + 180_000),
		flowId: HTTP_FLOW_ID,
		srcIp: TARGET_IP,
		srcPort: 54001,
		dstIp: '10.0.0.3',
		dstPort: 80,
		hostname: DOMAIN_VALUE,
		uri: '/tracking-e2e',
		method: 'GET',
		status: 200
	});
}

async function cleanupTrackingClickHouse(): Promise<void> {
	const state = readState();
	const { clickhouse, dbName } = state;
	await deleteAlerts(clickhouse, dbName, [ALERT_ID]);
	await deleteDnsByQuery(clickhouse, dbName, DOMAIN_VALUE);
	await deleteHttpByHostname(clickhouse, dbName, DOMAIN_VALUE);
	await deleteTlsBySni(clickhouse, dbName, DOMAIN_VALUE);
	await deleteFlowsByFlowIds(clickhouse, dbName, [FLOW_ID]);
}

async function cleanupTrackingWatchlist(): Promise<void> {
	const state = readState();
	const api = await request.newContext({ baseURL: state.auth.url });
	try {
		const login = await api.post('/api/v1/auth/login', {
			data: { username: state.admin.username, password: state.admin.password }
		});
		expect(login.status(), 'cleanup admin login').toBe(200);
		const loginBody = (await login.json()) as { csrf_token?: string };
		const headers = loginBody.csrf_token
			? { 'X-CSRF-Token': loginBody.csrf_token }
			: {};
		const targetsResponse = await api.get('/api/v1/watchlist/targets?limit=200');
		if (targetsResponse.ok()) {
			const body = (await targetsResponse.json()) as {
				items?: Array<{ id: string; name: string }>;
			};
			for (const target of body.items ?? []) {
				if (!target.name.startsWith(PREFIX)) continue;
				const response = await api.delete(`/api/v1/watchlist/targets/${target.id}`, {
					headers
				});
				expect([204, 404], `cleanup delete target ${target.name}`).toContain(response.status());
			}
		}
		const groupsResponse = await api.get('/api/v1/watchlist/groups');
		if (groupsResponse.ok()) {
			const body = (await groupsResponse.json()) as {
				items?: Array<{ id: string; name: string }>;
			};
			for (const group of body.items ?? []) {
				if (!group.name.startsWith('核心')) continue;
				const response = await api.delete(`/api/v1/watchlist/groups/${group.id}`, {
					headers
				});
				expect([204, 404], `cleanup delete group ${group.name}`).toContain(response.status());
			}
		}
	} finally {
		await api.dispose();
	}
}

test.beforeAll(async () => {
	await seedTrackingData();
});

test.afterAll(async () => {
	await cleanupTrackingClickHouse();
	await cleanupTrackingWatchlist();
});

function filterSection(page: Page): Locator {
	return page.locator('section[aria-label="筛选追踪目标"]');
}

function tableRow(page: Page, value: string): Locator {
	return page.getByTestId('watchlist-table').locator('tbody tr').filter({ hasText: value });
}

function card(page: Page, value: string): Locator {
	return page
		.getByTestId('watchlist-cards')
		.locator('[data-testid="watchlist-card"]')
		.filter({ hasText: value });
}

function targetDialog(page: Page): Locator {
	return page.getByTestId('watch-target-form-dialog');
}

function newTargetButton(page: Page): Locator {
	return page.getByRole('button', { name: '新建目标', exact: true }).first();
}

function drawerLocator(page: Page): Locator {
	return page.getByRole('dialog', { name: '追踪目标详情' });
}

async function waitTrackingReady(page: Page): Promise<void> {
	await expect(page.getByText('正在加载追踪目标…')).toHaveCount(0);
	await expect(page.getByTestId('watchlist-stats-line')).toBeVisible();
}

async function settleLayout(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

async function assertNoHorizontalOverflow(page: Page, label: string): Promise<void> {
	await settleLayout(page);
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		metrics.scrollWidth,
		`${label}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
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

async function selectOptionByText(select: Locator, text: string): Promise<void> {
	const option = select.locator('option').filter({ hasText: text }).first();
	const value = await option.getAttribute('value');
	if (value === null) {
		throw new Error(`option containing ${text} not found`);
	}
	await select.selectOption(value);
}

function fieldControl(dialog: Locator, label: string): Locator {
	return dialog.locator('label').filter({ hasText: label }).locator('select').first();
}

async function createTarget(
	page: Page,
	options: {
		type: 'ip' | 'cidr' | 'port' | 'domain';
		value: string;
		name: string;
		note?: string;
		tags?: string;
		priority?: string;
		group?: string;
		enabled?: boolean;
	}
): Promise<void> {
	await newTargetButton(page).click();
	const dialog = targetDialog(page);
	await expect(dialog).toBeVisible();
	await fieldControl(dialog, '目标类型').selectOption(options.type);
	await dialog.getByLabel(/^值/).fill(options.value);
	await dialog.getByLabel(/^名称/).fill(options.name);
	if (options.note) await dialog.getByLabel(/^备注/).fill(options.note);
	if (options.tags) await dialog.getByLabel(/^标签/).fill(options.tags);
	if (options.priority) {
		await fieldControl(dialog, '关注级别').selectOption(options.priority);
	}
	if (options.group) {
		await selectOptionByText(fieldControl(dialog, '分组'), options.group);
	}
	if (options.enabled === false) {
		await dialog.getByRole('checkbox').uncheck();
	}
	await dialog.getByRole('button', { name: '创建目标', exact: true }).click();
	await expect(dialog).toHaveCount(0);
	await waitTrackingReady(page);
}

async function openTargetFromRow(page: Page, value: string): Promise<Locator> {
	const row = tableRow(page, value);
	await expect(row).toBeVisible();
	await row.getByRole('button', { name: '查看', exact: true }).click();
	const drawer = drawerLocator(page);
	await expect(drawer).toBeVisible();
	await expect(drawer.getByText('正在加载命中统计…')).toHaveCount(0);
	await expect(drawer.getByTestId('watch-target-stats')).toBeVisible();
	return drawer;
}

async function resetFilters(page: Page): Promise<void> {
	await filterSection(page).getByRole('button', { name: '重置筛选', exact: true }).click();
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await waitTrackingReady(page);
}

test('admin opens tracking page from the top nav and sees the empty state', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await clickNav(page, '追踪');
	await expect(page).toHaveURL(/\/tracking$/);
	await expect(page.getByRole('heading', { name: '追踪清单', exact: true })).toBeVisible();
	await expect(page.getByTestId('tracking-page')).toBeVisible();
	await expect(page.locator('nav[aria-label="主导航"] a[aria-current="page"]')).toHaveText('追踪');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-stats-line')).toContainText('统计窗口：最近 7 天');
	await expect(page.getByTestId('watchlist-stats-line')).toContainText('状态：');
	await expect(page.getByTestId('watchlist-stats-line')).toContainText('已加载 0 个目标');
	const empty = page.getByTestId('watchlist-empty');
	await expect(empty).toContainText('暂无追踪目标');
	await expect(empty.getByRole('button', { name: '新建目标', exact: true })).toBeVisible();
});

test('admin creates and renames a tracking group', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await page.goto(`${state.auth.url}/tracking`);
	await waitTrackingReady(page);

	await page.getByRole('button', { name: '分组管理', exact: true }).click();
	const dialog = page.getByTestId('watch-group-manager');
	await expect(dialog).toBeVisible();
	await dialog.getByPlaceholder('例如 核心业务（1-64 个字符）').fill(GROUP_NAME);
	await dialog.getByPlaceholder('可选，最多 200 个字符').fill('初始分组描述');
	await dialog.getByRole('button', { name: '新建分组', exact: true }).click();
	let row = dialog.getByTestId('watch-group-row').filter({ hasText: GROUP_NAME });
	await expect(row).toBeVisible();
	await expect(row).toContainText('初始分组描述');
	await expect(row).toContainText('目标数：0');

	await row.getByRole('button', { name: '编辑', exact: true }).click();
	const editRow = dialog.getByTestId('watch-group-row').filter({ hasText: '保存修改' });
	await editRow.getByLabel(/^分组名称/).fill(GROUP_RENAMED);
	await editRow.getByLabel(/^描述/).fill('已更新的分组描述');
	await editRow.getByRole('button', { name: '保存修改', exact: true }).click();
	row = dialog.getByTestId('watch-group-row').filter({ hasText: GROUP_RENAMED });
	await expect(row).toBeVisible();
	await expect(row).toContainText('已更新的分组描述');
	await dialog.getByRole('button', { name: '关闭', exact: true }).first().click();
	await expect(dialog).toHaveCount(0);
});

test('admin creates, edits, toggles and deletes targets with client validation', async ({
	page
}) => {
	test.setTimeout(240_000);
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await page.goto(`${state.auth.url}/tracking`);
	await waitTrackingReady(page);

	await createTarget(page, {
		type: 'ip',
		value: TARGET_IP,
		name: NAMES.ip,
		note: '边界出口设备',
		tags: 'e2e, 重点',
		priority: 'high'
	});
	await createTarget(page, {
		type: 'cidr',
		value: CIDR_VALUE,
		name: NAMES.cidr,
		note: '办公网段',
		tags: '办公',
		priority: 'normal',
		group: GROUP_RENAMED
	});
	await createTarget(page, {
		type: 'port',
		value: PORT_VALUE,
		name: NAMES.port,
		note: 'HTTPS 服务端口',
		priority: 'low'
	});
	await createTarget(page, {
		type: 'domain',
		value: DOMAIN_VALUE,
		name: NAMES.domain,
		note: '示例域名',
		priority: 'normal'
	});
	await createTarget(page, {
		type: 'ip',
		value: EMPTY_IP,
		name: NAMES.empty,
		note: '无命中的目标',
		priority: 'low'
	});
	await createTarget(page, {
		type: 'port',
		value: TEMP_PORT,
		name: NAMES.temp
	});

	for (const value of [TARGET_IP, CIDR_VALUE, PORT_VALUE, DOMAIN_VALUE, EMPTY_IP, TEMP_PORT]) {
		await expect(tableRow(page, value), `created target ${value}`).toBeVisible();
	}
	await expect(tableRow(page, TARGET_IP)).toContainText(NAMES.ip);
	await expect(tableRow(page, TARGET_IP)).toContainText('高');
	await expect(tableRow(page, CIDR_VALUE)).toContainText(GROUP_RENAMED);

	// Edit IP: name, tags, priority and group.
	await tableRow(page, TARGET_IP).getByRole('button', { name: '编辑', exact: true }).click();
	const editDialog = targetDialog(page);
	await expect(editDialog).toBeVisible();
	await expect(editDialog.getByRole('heading', { name: `编辑追踪目标：${NAMES.ip}` })).toBeVisible();
	await expect(editDialog.getByLabel(/^值/)).toHaveValue(TARGET_IP);
	await expect(editDialog.getByLabel(/^值/)).toBeDisabled();
	await editDialog.getByLabel(/^名称/).fill(NAMES.ipEdited);
	await editDialog.getByLabel(/^标签/).fill('e2e, 重点, 已编辑');
	await fieldControl(editDialog, '关注级别').selectOption('critical');
	await selectOptionByText(fieldControl(editDialog, '分组'), GROUP_RENAMED);
	await editDialog.getByRole('button', { name: '保存修改', exact: true }).click();
	await expect(editDialog).toHaveCount(0);
	await expect(tableRow(page, TARGET_IP)).toContainText(NAMES.ipEdited);
	await expect(tableRow(page, TARGET_IP)).toContainText('紧急');
	await expect(tableRow(page, TARGET_IP)).toContainText(GROUP_RENAMED);
	await expect(tableRow(page, TARGET_IP)).toContainText('已编辑');

	// Enable/disable persists across reloads.
	await tableRow(page, TARGET_IP).getByRole('button', { name: '停用', exact: true }).click();
	await expect(
		tableRow(page, TARGET_IP).getByRole('button', { name: '启用', exact: true })
	).toBeVisible();
	await page.reload();
	await waitTrackingReady(page);
	await expect(
		tableRow(page, TARGET_IP).getByRole('button', { name: '启用', exact: true })
	).toBeVisible();
	await tableRow(page, TARGET_IP).getByRole('button', { name: '启用', exact: true }).click();
	await expect(
		tableRow(page, TARGET_IP).getByRole('button', { name: '停用', exact: true })
	).toBeVisible();
	await page.reload();
	await waitTrackingReady(page);
	await expect(
		tableRow(page, TARGET_IP).getByRole('button', { name: '停用', exact: true })
	).toBeVisible();

	// Invalid input stays client-side and produces Chinese messages.
	const writes: string[] = [];
	page.on('request', (request) => {
		if (request.method() === 'GET' || request.method() === 'HEAD') return;
		const pathname = new URL(request.url()).pathname;
		if (pathname.startsWith('/api/v1/watchlist')) {
			writes.push(`${request.method()} ${pathname}`);
		}
	});
	await newTargetButton(page).click();
	const invalidDialog = targetDialog(page);
	await expect(invalidDialog).toBeVisible();
	const typeSelect = fieldControl(invalidDialog, '目标类型');
	await invalidDialog.getByLabel(/^值/).fill('999.1.1.1');
	await invalidDialog.getByRole('button', { name: '创建目标', exact: true }).click();
	await expect(invalidDialog.getByText(/请输入有效的 IPv4 或 IPv6 地址/)).toBeVisible();

	await typeSelect.selectOption('port');
	await invalidDialog.getByLabel(/^值/).fill('99999');
	await invalidDialog.getByRole('button', { name: '创建目标', exact: true }).click();
	await expect(invalidDialog.getByText(/端口需为 1-65535 的整数/)).toBeVisible();

	await typeSelect.selectOption('domain');
	await invalidDialog.getByLabel(/^值/).fill('*.example.com');
	await invalidDialog.getByRole('button', { name: '创建目标', exact: true }).click();
	await expect(invalidDialog.getByText(/请输入有效的域名/)).toBeVisible();

	await typeSelect.selectOption('ip');
	await invalidDialog.getByLabel(/^值/).fill('198.51.100.90');
	await invalidDialog.getByLabel(/^名称/).fill(`${PREFIX}-校验`);
	await invalidDialog.getByLabel(/^标签/).fill('a;b');
	await invalidDialog.getByRole('button', { name: '创建目标', exact: true }).click();
	await expect(invalidDialog.getByText(/标签不能包含分号/)).toBeVisible();

	await invalidDialog.getByLabel(/^标签/).fill('ok');
	await invalidDialog.getByLabel(/^名称/).evaluate((element, value) => {
		const input = element as HTMLInputElement;
		input.value = value;
		input.dispatchEvent(new Event('input', { bubbles: true }));
	}, `${PREFIX}\u0001非法`);
	await invalidDialog.getByRole('button', { name: '创建目标', exact: true }).click();
	await expect(invalidDialog.getByText(/名称不能包含换行、Tab 或其他 ASCII 控制字符/)).toBeVisible();
	await expect(invalidDialog).toBeVisible();
	expect(writes, 'client validation must not send write requests').toEqual([]);
	await invalidDialog.getByRole('button', { name: '取消', exact: true }).click();
	await expect(invalidDialog).toHaveCount(0);

	// Delete confirmation: cancel keeps the row, confirm removes it.
	const tempRow = tableRow(page, NAMES.temp);
	await tempRow.getByRole('button', { name: '删除', exact: true }).click();
	const confirm = page.getByTestId('watch-target-delete-dialog');
	await expect(confirm).toBeVisible();
	await expect(confirm).toContainText('删除后不可恢复');
	await confirm.getByRole('button', { name: '取消', exact: true }).click();
	await expect(confirm).toHaveCount(0);
	await expect(tempRow).toBeVisible();
	await tempRow.getByRole('button', { name: '删除', exact: true }).click();
	await confirm.getByRole('button', { name: '确认删除', exact: true }).click();
	await expect(confirm).toHaveCount(0);
	await expect(tableRow(page, NAMES.temp)).toHaveCount(0);
	await expect(page.getByText(/已删除目标/).first()).toBeVisible();
});

test('admin filters targets through URL state, invalid parameters and 503 errors', async ({
	page
}) => {
	test.setTimeout(240_000);
	const state = readState();
	const base = state.auth.url;
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, base, state.admin.username, state.admin.password);
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);

	const searchInput = filterSection(page).locator('input[type="search"]');
	await searchInput.fill(NAMES.ipEdited);
	await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe(NAMES.ipEdited);
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(1);
	await expect(tableRow(page, TARGET_IP)).toBeVisible();
	await resetFilters(page);

	await fieldControl(filterSection(page), '目标类型').selectOption('cidr');
	await expect.poll(() => new URL(page.url()).searchParams.get('type')).toBe('cidr');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(1);
	await expect(tableRow(page, CIDR_VALUE)).toBeVisible();
	await resetFilters(page);

	await selectOptionByText(fieldControl(filterSection(page), '分组'), GROUP_RENAMED);
	await expect.poll(() => new URL(page.url()).searchParams.get('group')).not.toBeNull();
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(2);
	await expect(tableRow(page, TARGET_IP)).toBeVisible();
	await expect(tableRow(page, CIDR_VALUE)).toBeVisible();
	await selectOptionByText(fieldControl(filterSection(page), '分组'), '未分组');
	await expect.poll(() => new URL(page.url()).searchParams.get('group')).toBe('ungrouped');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(3);
	await expect(tableRow(page, DOMAIN_VALUE)).toBeVisible();
	await expect(tableRow(page, EMPTY_IP)).toBeVisible();
	await resetFilters(page);

	await fieldControl(filterSection(page), '关注级别').selectOption('critical');
	await expect.poll(() => new URL(page.url()).searchParams.get('priority')).toBe('critical');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(1);
	await expect(tableRow(page, TARGET_IP)).toBeVisible();
	await resetFilters(page);

	await fieldControl(filterSection(page), '启用状态').selectOption('false');
	await expect.poll(() => new URL(page.url()).searchParams.get('enabled')).toBe('false');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-empty')).toContainText('没有符合筛选条件的追踪目标');
	await resetFilters(page);

	await fieldControl(filterSection(page), '命中筛选').selectOption('hit');
	await expect.poll(() => new URL(page.url()).searchParams.get('match')).toBe('hit');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(4);
	await expect(tableRow(page, EMPTY_IP)).toHaveCount(0);
	await resetFilters(page);

	await fieldControl(filterSection(page), '命中筛选').selectOption('no_traffic');
	await expect.poll(() => new URL(page.url()).searchParams.get('match')).toBe('no_traffic');
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(1);
	await expect(tableRow(page, EMPTY_IP)).toBeVisible();
	await resetFilters(page);

	const directUrl = `${base}/tracking?type=domain&priority=normal&group=ungrouped&days=14`;
	await page.goto(directUrl);
	await waitTrackingReady(page);
	await expect(page.getByTestId('watchlist-table').locator('tbody tr')).toHaveCount(1);
	await expect(tableRow(page, DOMAIN_VALUE)).toBeVisible();
	await expect(fieldControl(filterSection(page), '目标类型')).toHaveValue('domain');
	await expect(fieldControl(filterSection(page), '关注级别')).toHaveValue('normal');
	await expect(fieldControl(filterSection(page), '分组')).toHaveValue('ungrouped');
	await expect(fieldControl(filterSection(page), '统计窗口')).toHaveValue('14');
	await expect(page.getByTestId('watchlist-stats-line')).toContainText('统计窗口：最近 14 天');
	await page.reload();
	await waitTrackingReady(page);
	await expect(tableRow(page, DOMAIN_VALUE)).toBeVisible();
	await resetFilters(page);

	// Invalid URL: recoverable Chinese error with no list request.
	const listRequests: string[] = [];
	page.on('request', (request) => {
		if (request.method() !== 'GET') return;
		const url = new URL(request.url());
		if (url.pathname === '/api/v1/watchlist/targets') listRequests.push(request.url());
	});
	await page.goto(`${base}/tracking?type=bogus`);
	const paramError = page.getByTestId('watchlist-param-error');
	await expect(paramError).toBeVisible();
	await expect(paramError).toHaveAttribute('role', 'alert');
	await expect(paramError).toContainText('筛选条件无效');
	await expect(paramError).toContainText('目标类型筛选无效');
	await expect(page.getByTestId('watchlist-table')).toHaveCount(0);
	expect(listRequests, 'invalid URL must not request the list').toEqual([]);
	await paramError.getByRole('button', { name: '重置筛选', exact: true }).click();
	await expect.poll(() => new URL(page.url()).search).toBe('');
	await waitTrackingReady(page);

	// match filter + 503 shows the dedicated Chinese error state and retry works.
	let failMatch = true;
	await page.route('**/api/v1/watchlist/targets*', async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (
			request.method() === 'GET' &&
			url.pathname === '/api/v1/watchlist/targets' &&
			url.searchParams.get('match') === 'hit' &&
			failMatch
		) {
			await route.fulfill({
				status: 503,
				contentType: 'application/json',
				body: JSON.stringify({
					error: {
						code: 'unavailable',
						message: 'watchlist hit statistics are unavailable for match filtering',
						field: null
					}
				})
			});
			return;
		}
		await route.continue();
	});
	await fieldControl(filterSection(page), '命中筛选').selectOption('hit');
	const errorPanel = page.getByTestId('watchlist-error');
	await expect(errorPanel).toBeVisible();
	await expect(errorPanel).toHaveAttribute('role', 'alert');
	await expect(errorPanel).toContainText('命中统计暂不可用，无法按命中条件筛选');
	await expect.poll(() => new URL(page.url()).searchParams.get('match')).toBe('hit');
	failMatch = false;
	await errorPanel.getByRole('button', { name: '重试', exact: true }).click();
	await waitTrackingReady(page);
	await expect(errorPanel).toHaveCount(0);
	await expect(tableRow(page, TARGET_IP)).toBeVisible();
	await page.unroute('**/api/v1/watchlist/targets*');
	await resetFilters(page);
});

test('admin views hit details, passive summaries and cross-page links in the drawer', async ({
	page
}) => {
	test.setTimeout(240_000);
	const state = readState();
	const base = state.auth.url;
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, base, state.admin.username, state.admin.password);
	await page.goto(`${base}/tracking?type=ip`);
	await waitTrackingReady(page);
	await expect(tableRow(page, TARGET_IP)).toContainText('有命中');
	await expect(tableRow(page, EMPTY_IP)).toContainText('无命中');

	// Open the IP target drawer from the filtered list.
	const drawer = await openTargetFromRow(page, TARGET_IP);
	const openedUrl = new URL(page.url());
	const targetId = openedUrl.searchParams.get('target');
	expect(targetId, 'drawer target id in URL').toBeTruthy();
	expect(openedUrl.searchParams.get('type')).toBe('ip');

	await expect(drawer.getByTestId('watch-target-overview')).toContainText(NAMES.ipEdited);
	await expect(drawer.getByTestId('watch-target-overview')).toContainText(GROUP_RENAMED);
	await expect(drawer.getByTestId('watch-target-overview')).toContainText('已编辑');
	await expect(drawer.getByTestId('watch-target-overview')).toContainText('边界出口设备');
	await expect(drawer.getByRole('link', { name: '查看告警', exact: true })).toBeVisible();
	await expect(drawer.getByRole('link', { name: '查看流量', exact: true })).toBeVisible();

	const statsSection = drawer.getByTestId('watch-target-stats');
	await expect(statsSection).toContainText('命中概览');
	await expect(statsSection).toContainText('最近 7 天');
	await expect(statsSection).toContainText('有命中');
	await expect(statsSection).toContainText('流量记录保留 14 天');

	const alertsSection = drawer.getByTestId('watch-target-alerts');
	await expect(alertsSection).toContainText('最近告警');
	await expect(alertsSection).toContainText('严重级别分布');
	await expect(alertsSection).toContainText('处置状态分布');
	const alertSample = alertsSection.getByTestId('watch-target-alert-sample').first();
	await expect(alertSample).toContainText('严重');
	await expect(alertSample).toContainText(SIGNATURE);
	await expect(alertSample).toContainText(`${TARGET_IP}:56100`);
	await expect(alertSample).toContainText('10.0.0.10:443');
	await expect(alertSample).toContainText('待处理');

	const trafficSection = drawer.getByTestId('watch-target-traffic');
	await expect(trafficSection).toContainText('最近流量');
	await expect(trafficSection.getByTestId('watch-target-traffic-sample').first()).toContainText(
		TARGET_IP
	);
	await expect(trafficSection.getByRole('link', { name: '查看详情', exact: true }).first()).toBeVisible();

	const passiveSection = drawer.getByTestId('watch-target-passive');
	await expect(passiveSection.getByText('服务 / 端口（前 3）')).toBeVisible();
	await expect(passiveSection).toContainText('往来会话');
	await expect(passiveSection).toContainText('443/TCP');
	await expect(passiveSection).toContainText(DOMAIN_VALUE);
	await expect(passiveSection.getByRole('link', { name: '打开资产画像', exact: true })).toBeVisible();
	await expect(drawer.getByRole('link', { name: '打开资产画像', exact: true })).toHaveCount(2);

	// Esc closes the drawer and returns focus to the row action; filter stays.
	const viewButton = tableRow(page, TARGET_IP).getByRole('button', { name: '查看', exact: true });
	await page.keyboard.press('Escape');
	await expect(drawer).toHaveCount(0);
	await expect(viewButton).toBeFocused();
	expect(new URL(page.url()).searchParams.get('target')).toBeNull();
	expect(new URL(page.url()).searchParams.get('type')).toBe('ip');

	// Direct URL with ?target= opens the drawer; closing keeps other filters.
	await page.goto(`${base}/tracking?type=ip&target=${targetId}`);
	await expect(drawerLocator(page)).toBeVisible();
	await expect(drawerLocator(page).getByTestId('watch-target-stats')).toBeVisible();
	await drawerLocator(page).getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawerLocator(page)).toHaveCount(0);
	expect(new URL(page.url()).searchParams.get('target')).toBeNull();
	expect(new URL(page.url()).searchParams.get('type')).toBe('ip');

	// Alert quick link → alerts page with CIDR chip and matching alert row.
	let currentDrawer = await openTargetFromRow(page, TARGET_IP);
	await Promise.all([
		page.waitForURL(/\/alerts\?.*cidr=/),
		currentDrawer.getByRole('link', { name: '查看告警', exact: true }).click()
	]);
	await expect(page.getByRole('heading', { name: '告警处置', exact: true })).toBeVisible();
	const cidrChip = page.getByTestId('alert-cidr-filter');
	await expect(cidrChip).toBeVisible();
	await expect(cidrChip).toContainText(`${TARGET_IP}/32`);
	await expect(
		page
			.locator('main li button[data-testid="alert-group-row"]')
			.filter({ hasText: SIGNATURE })
			.first()
	).toBeVisible();

	// Flow quick link from the CIDR target → flows page with CIDR chip.
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);
	currentDrawer = await openTargetFromRow(page, CIDR_VALUE);
	await Promise.all([
		page.waitForURL(/\/flows\?.*cidr=/),
		currentDrawer.getByRole('link', { name: '查看流量', exact: true }).click()
	]);
	await expect(page.getByRole('heading', { name: '流量', exact: true })).toBeVisible();
	const flowChip = page.getByTestId('flow-cidr-filter');
	await expect(flowChip).toBeVisible();
	await expect(flowChip).toContainText(CIDR_VALUE);
	await expect(page.getByText(`${TARGET_IP}:56100`).first()).toBeVisible();

	// Alert sample link opens the alert detail deep link.
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);
	currentDrawer = await openTargetFromRow(page, TARGET_IP);
	await Promise.all([
		page.waitForURL(new RegExp(`/alerts\\?alert_id=${ALERT_ID}`)),
		currentDrawer.getByRole('link', { name: '在告警页打开', exact: true }).first().click()
	]);
	const alertDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(alertDrawer).toBeVisible();
	await expect(alertDrawer).toContainText(SIGNATURE);
	await alertDrawer.getByRole('button', { name: '关闭', exact: true }).click();

	// Domain target: alerts unsupported, event samples, passive summary and links.
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);
	currentDrawer = await openTargetFromRow(page, DOMAIN_VALUE);
	await expect(currentDrawer.getByTestId('watch-target-alerts')).toContainText(
		'域名目标不关联告警：告警数据不含域名字段'
	);
	await expect(currentDrawer.getByTestId('watch-target-traffic')).toContainText('最近事件');
	await expect(currentDrawer.getByTestId('watch-target-traffic')).toContainText(DOMAIN_VALUE);
	await expect(currentDrawer.getByTestId('watch-target-traffic')).toContainText('DNS');
	await expect(currentDrawer.getByTestId('watch-target-traffic')).toContainText('TLS');
	await expect(currentDrawer.getByTestId('watch-target-traffic')).toContainText('HTTP');
	const domainPassive = currentDrawer.getByTestId('watch-target-passive');
	await expect(domainPassive.getByText(/匹配域名/)).toBeVisible();
	await expect(domainPassive).toContainText(DOMAIN_VALUE);
	await expect(
		domainPassive.getByRole('link', { name: '查看被动域名列表', exact: true })
	).toHaveAttribute('href', /view=passive&type=domains&q=tracking-e2e\.example/);
	await Promise.all([
		page.waitForURL(/\/events\?.*type=dns.*domain=tracking-e2e\.example/),
		currentDrawer.getByRole('link', { name: '查看事件（精确域名）', exact: true }).click()
	]);
	await expect(page.getByRole('heading', { name: '事件', exact: true })).toBeVisible();
	await expect(page.getByText(DOMAIN_VALUE).first()).toBeVisible();
});

test('admin deletes a group and assigned targets become ungrouped', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await page.goto(`${state.auth.url}/tracking`);
	await waitTrackingReady(page);

	await page.getByRole('button', { name: '分组管理', exact: true }).click();
	const dialog = page.getByTestId('watch-group-manager');
	await expect(dialog).toBeVisible();
	const row = dialog.getByTestId('watch-group-row').filter({ hasText: GROUP_RENAMED });
	await expect(row).toContainText('目标数：2');
	await row.getByRole('button', { name: '删除', exact: true }).click();
	const confirm = row.getByRole('alertdialog');
	await expect(confirm).toBeVisible();
	await expect(confirm).toContainText('删除分组后，该分组下的 2 个目标将归为未分组');
	await confirm.getByRole('button', { name: '取消', exact: true }).click();
	await expect(confirm).toHaveCount(0);
	await expect(row).toBeVisible();
	await row.getByRole('button', { name: '删除', exact: true }).click();
	await row.getByRole('alertdialog').getByRole('button', { name: '确认删除', exact: true }).click();
	await expect(dialog.getByTestId('watch-group-row').filter({ hasText: GROUP_RENAMED })).toHaveCount(0);
	await expect(dialog.getByText(/已删除分组/)).toBeVisible();
	await dialog.getByRole('button', { name: '关闭', exact: true }).first().click();
	await expect(dialog).toHaveCount(0);
	await expect(tableRow(page, TARGET_IP)).toContainText('未分组');
	await expect(tableRow(page, CIDR_VALUE)).toContainText('未分组');
});

test('admin imports CSV/JSON with dry-run report, exports files and uses the file picker', async ({
	page
}) => {
	test.setTimeout(240_000);
	const state = readState();
	const base = state.auth.url;
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, base, state.admin.username, state.admin.password);
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);

	const csv = [
		'target_type,value,name,note,group,tags,priority,enabled',
		`ip,${IMPORT_IP},${NAMES.import},来自 CSV 导入,,e2e;imported,high,true`,
		`port,99999,${PREFIX}-非法行,,,bad,normal,true`,
		`ip,${TARGET_IP},${PREFIX}-重复行,,,dup,normal,true`
	].join('\n');

	await page.getByRole('button', { name: '导入 / 导出', exact: true }).click();
	const dialog = page.getByTestId('watch-import-export-dialog');
	await expect(dialog).toBeVisible();
	await expect(dialog).toContainText('导出当前筛选（不含命中筛选）');
	const contentArea = dialog.getByLabel(/^导入内容/);
	await contentArea.fill(csv);
	await dialog.getByRole('button', { name: '校验', exact: true }).click();
	const report = dialog.getByTestId('watch-import-report');
	await expect(report).toBeVisible();
	await expect(report).toContainText('校验报告');
	await expect(report).toContainText('共 3 行，新建 1，跳过 1，失败 1');
	await expect(report.locator('tbody tr')).toHaveCount(2);
	await expect(report).toContainText('目标值');
	await expect(report).toContainText('目标值无效或格式不正确');
	await expect(report).toContainText('与已有目标重复，已跳过');
	const beforeImport = await page.request.get(
		`${base}/api/v1/watchlist/targets?q=${encodeURIComponent(IMPORT_IP)}`
	);
	expect(beforeImport.status()).toBe(200);
	expect(((await beforeImport.json()) as { items: unknown[] }).items).toHaveLength(0);

	await dialog.getByRole('button', { name: '导入', exact: true }).click();
	await expect(report).toContainText('导入结果');
	await expect(report).toContainText('共 3 行，新建 1，跳过 1，失败 1');
	await expect
		.poll(async () => {
			const response = await page.request.get(
				`${base}/api/v1/watchlist/targets?q=${encodeURIComponent(IMPORT_IP)}`
			);
			const body = (await response.json()) as { items: Array<{ name: string }> };
			return body.items.map((item) => item.name);
		})
		.toEqual([NAMES.import]);

	// Export CSV and JSON downloads.
	const [csvDownload] = await Promise.all([
		page.waitForEvent('download'),
		dialog.getByRole('button', { name: '导出 CSV', exact: true }).click()
	]);
	expect(csvDownload.suggestedFilename()).toMatch(/^watchlist-.*\.csv$/);
	expect(await csvDownload.failure()).toBeNull();
	const csvText = readDownloadedFile(await csvDownload.path()).toString('utf8');
	expect(csvText).toContain('target_type,value,name,note,group,tags,priority,enabled');
	expect(csvText).toContain(IMPORT_IP);
	expect(csvText).toContain(NAMES.ipEdited);

	const [jsonDownload] = await Promise.all([
		page.waitForEvent('download'),
		dialog.getByRole('button', { name: '导出 JSON', exact: true }).click()
	]);
	expect(jsonDownload.suggestedFilename()).toMatch(/^watchlist-.*\.json$/);
	expect(await jsonDownload.failure()).toBeNull();
	const exportJson = readDownloadedFile(await jsonDownload.path()).toString('utf8');
	const parsedExport = JSON.parse(exportJson) as {
		version: number;
		targets: Array<{ target_type: string; value: string; name: string }>;
	};
	expect(parsedExport.version).toBe(1);
	expect(
		parsedExport.targets.some(
			(target) => target.value === IMPORT_IP && target.name === NAMES.import
		)
	).toBe(true);

	// JSON import creates one domain target.
	const jsonPayload = JSON.stringify([
		{
			target_type: 'domain',
			value: JSON_DOMAIN,
			name: NAMES.json,
			note: '来自 JSON 导入',
			group: null,
			tags: ['json'],
			priority: 'normal',
			enabled: true
		},
		{
			target_type: 'ip',
			value: JSON_IP,
			name: `${PREFIX}-JSON IP`,
			note: '',
			group: null,
			tags: [],
			priority: 'normal',
			enabled: true
		}
	]);
	await dialog.getByLabel('格式').selectOption('json');
	await contentArea.fill(jsonPayload);
	await dialog.getByRole('button', { name: '校验', exact: true }).click();
	await expect(report).toContainText('校验报告');
	await expect(report).toContainText('共 2 行，新建 2，跳过 0，失败 0');
	await dialog.getByRole('button', { name: '导入', exact: true }).click();
	await expect(report).toContainText('导入结果');
	await expect
		.poll(async () => {
			const response = await page.request.get(
				`${base}/api/v1/watchlist/targets?q=${encodeURIComponent(JSON_DOMAIN)}`
			);
			const body = (await response.json()) as { items: Array<{ name: string }> };
			return body.items.map((item) => item.name);
		})
		.toEqual([NAMES.json]);

	// File picker reads text and infers the format from the extension.
	await dialog
		.locator('input[type="file"]')
		.setInputFiles({ name: 'targets.csv', mimeType: 'text/csv', buffer: Buffer.from(csv) });
	await expect(contentArea).toHaveValue(csv);
	await expect(dialog.getByLabel('格式')).toHaveValue('csv');
	await dialog.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(dialog).toHaveCount(0);
	await waitTrackingReady(page);
	await expect(tableRow(page, IMPORT_IP)).toContainText(NAMES.import);
	await expect(tableRow(page, JSON_DOMAIN)).toContainText(NAMES.json);
});

test('viewer is read-only in tracking while export remains available', async ({ page }) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.auth.url;
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);

	await expect(page.getByTestId('watchlist-readonly')).toContainText('只读');
	await expect(newTargetButton(page)).toBeDisabled();
	await expect(page.getByRole('button', { name: '分组管理', exact: true })).toBeDisabled();
	const row = tableRow(page, IMPORT_IP);
	await expect(row).toBeVisible();
	await expect(row.getByRole('button', { name: '查看', exact: true })).toBeVisible();
	await expect(row.getByRole('button', { name: '编辑', exact: true })).toHaveCount(0);
	await expect(row.getByRole('button', { name: /^(停用|启用)$/ })).toHaveCount(0);
	await expect(row.getByRole('button', { name: '删除', exact: true })).toHaveCount(0);

	const writes: string[] = [];
	page.on('request', (request) => {
		if (request.method() === 'GET' || request.method() === 'HEAD') return;
		const pathname = new URL(request.url()).pathname;
		if (pathname.startsWith('/api/v1/watchlist')) {
			writes.push(`${request.method()} ${pathname}`);
		}
	});

	const drawer = await openTargetFromRow(page, IMPORT_IP);
	await expect(drawer.getByTestId('watch-target-overview')).toContainText('当前账号为只读');
	await expect(drawer.getByRole('button', { name: '编辑', exact: true })).toHaveCount(0);
	await expect(drawer.getByRole('button', { name: '删除', exact: true })).toHaveCount(0);
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);

	await page.getByRole('button', { name: '导入 / 导出', exact: true }).click();
	const dialog = page.getByTestId('watch-import-export-dialog');
	await expect(dialog).toBeVisible();
	await expect(dialog).toContainText('当前账号为只读');
	await expect(dialog.getByRole('button', { name: '校验', exact: true })).toHaveCount(0);
	await expect(dialog.getByRole('button', { name: '导入', exact: true })).toHaveCount(0);
	await expect(dialog.getByLabel(/^导入内容/)).toHaveCount(0);
	const [download] = await Promise.all([
		page.waitForEvent('download'),
		dialog.getByRole('button', { name: '导出 CSV', exact: true }).click()
	]);
	expect(download.suggestedFilename()).toMatch(/^watchlist-.*\.csv$/);
	expect(readDownloadedFile(await download.path()).toString('utf8')).toContain(IMPORT_IP);
	await dialog.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(dialog).toHaveCount(0);
	expect(writes, 'viewer must not issue watchlist write requests').toEqual([]);
});

test('analyst can create and delete tracking targets', async ({ page }) => {
	test.setTimeout(150_000);
	const state = readState();
	const base = state.auth.url;
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, base, state.analyst.username, state.analyst.password);
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);
	await expect(newTargetButton(page)).toBeEnabled();
	await expect(page.getByRole('button', { name: '分组管理', exact: true })).toBeEnabled();
	await createTarget(page, {
		type: 'ip',
		value: ANALYST_IP,
		name: NAMES.analyst,
		note: '分析员创建',
		priority: 'low'
	});
	await expect(tableRow(page, ANALYST_IP)).toContainText(NAMES.analyst);
	const row = tableRow(page, ANALYST_IP);
	await row.getByRole('button', { name: '删除', exact: true }).click();
	const confirm = page.getByTestId('watch-target-delete-dialog');
	await confirm.getByRole('button', { name: '确认删除', exact: true }).click();
	await expect(confirm).toHaveCount(0);
	await expect(tableRow(page, ANALYST_IP)).toHaveCount(0);
});

test('tracking fits narrow viewports, supports theme switching and keyboard focus', async ({
	page
}) => {
	test.setTimeout(240_000);
	const state = readState();
	const base = state.auth.url;
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAs(page, base, state.admin.username, state.admin.password);
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);

	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	await page.getByRole('button', { name: '当前为深色主题，切换到浅色主题' }).click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	await expect(page.getByRole('heading', { name: '追踪清单', exact: true })).toBeVisible();
	await page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' }).click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

	// Tab reaches both the filter search input and the new-target button.
	await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
	let sawSearch = false;
	let reachedNew = false;
	for (let step = 0; step < 45 && !(sawSearch && reachedNew); step += 1) {
		await page.keyboard.press('Tab');
		const info = await page.evaluate(() => {
			const element = document.activeElement as HTMLElement | null;
			return {
				tag: element?.tagName ?? '',
				placeholder: element?.getAttribute('placeholder') ?? '',
				text: (element?.textContent ?? '').replace(/\s+/g, ' ').trim()
			};
		});
		if (info.tag === 'INPUT' && info.placeholder.includes('输入关键词')) sawSearch = true;
		if (info.tag === 'BUTTON' && info.text === '新建目标') reachedNew = true;
	}
	expect(sawSearch, 'Tab should reach the search filter').toBe(true);
	expect(reachedNew, 'Tab should reach the new target button').toBe(true);

	const headerNewTargetButton = newTargetButton(page);
	await headerNewTargetButton.focus();
	await page.keyboard.press('Enter');
	const dialog = targetDialog(page);
	await expect(dialog).toBeVisible();
	await expect(dialog).toHaveAttribute('role', 'dialog');
	await expect(dialog).toHaveAttribute('aria-modal', 'true');
	expect(
		await dialog.evaluate((element) => element.contains(document.activeElement)),
		'focus should move into the dialog'
	).toBe(true);
	await page.keyboard.press('Escape');
	await expect(dialog).toHaveCount(0);
	await expect(headerNewTargetButton).toBeFocused();

	for (const viewport of [
		{ width: 1440, height: 900 },
		{ width: 720, height: 900 },
		{ width: 320, height: 700 }
	]) {
		await page.setViewportSize(viewport);
		await page.goto(`${base}/tracking`);
		await waitTrackingReady(page);
		await assertNoHorizontalOverflow(page, `tracking ${viewport.width}x${viewport.height}`);
	}

	await page.setViewportSize({ width: 320, height: 700 });
	await page.goto(`${base}/tracking`);
	await waitTrackingReady(page);
	const ipCard = card(page, TARGET_IP);
	await expect(ipCard).toBeVisible();
	await ipCard.getByRole('button', { name: '查看', exact: true }).click();
	const drawer = drawerLocator(page);
	await expect(drawer).toBeVisible();
	await expect(drawer.getByTestId('watch-target-stats')).toBeVisible();
	await assertNoHorizontalOverflow(page, 'tracking 320 drawer');
	const drawerMetrics = await drawer.evaluate((element) => ({
		scrollWidth: element.scrollWidth,
		clientWidth: element.clientWidth
	}));
	expect(drawerMetrics.scrollWidth).toBeLessThanOrEqual(drawerMetrics.clientWidth + 1);
	await page.keyboard.press('Escape');
	await expect(drawer).toHaveCount(0);

	await newTargetButton(page).click();
	const dialog320 = targetDialog(page);
	await expect(dialog320).toBeVisible();
	await assertNoHorizontalOverflow(page, 'tracking 320 new target dialog');
	const panelMetrics = await dialog320.locator('.dialog-panel').evaluate((element) => ({
		scrollWidth: element.scrollWidth,
		clientWidth: element.clientWidth
	}));
	expect(panelMetrics.scrollWidth).toBeLessThanOrEqual(panelMetrics.clientWidth + 1);
	await page.keyboard.press('Escape');
	await expect(dialog320).toHaveCount(0);
});

const SHOTS_DIR = process.env.SENTINEL_TRACKING_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture tracking list, drawer, dialogs and narrow screenshots', async ({ page }) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const state = readState();
		const base = state.auth.url;
		const files: string[] = [];
		const shot = async (name: string): Promise<void> => {
			const filePath = path.join(SHOTS_DIR, name);
			await settleLayout(page);
			await page.screenshot({ path: filePath, fullPage: false });
			console.log(`[tracking-shots] ${filePath}`);
			files.push(name);
		};

		await page.setViewportSize({ width: 1440, height: 900 });
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/tracking`);
		await waitTrackingReady(page);
		await expect(tableRow(page, TARGET_IP)).toContainText('有命中');
		await ensureTheme(page, 'dark');
		await shot('tracking-list-dark-1440x900.png');
		await ensureTheme(page, 'light');
		await shot('tracking-list-light-1440x900.png');

		await ensureTheme(page, 'dark');
		let drawer = await openTargetFromRow(page, TARGET_IP);
		await expect(drawer.getByTestId('watch-target-passive')).toContainText('往来会话');
		await shot('tracking-drawer-1440x900.png');
		await drawer.getByRole('button', { name: '关闭', exact: true }).click();
		await expect(drawerLocator(page)).toHaveCount(0);

		await page.setViewportSize({ width: 720, height: 900 });
		await page.goto(`${base}/tracking`);
		await waitTrackingReady(page);
		await ensureTheme(page, 'light');
		await shot('tracking-list-720x900.png');

		await page.setViewportSize({ width: 320, height: 700 });
		await page.goto(`${base}/tracking`);
		await waitTrackingReady(page);
		await ensureTheme(page, 'light');
		await shot('tracking-list-320x700.png');
		const ipCard = card(page, TARGET_IP);
		await ipCard.getByRole('button', { name: '查看', exact: true }).click();
		drawer = drawerLocator(page);
		await expect(drawer).toBeVisible();
		await expect(drawer.getByTestId('watch-target-stats')).toBeVisible();
		await shot('tracking-drawer-320x700.png');
		await page.keyboard.press('Escape');
		await expect(drawer).toHaveCount(0);

		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto(`${base}/tracking`);
		await waitTrackingReady(page);
		await ensureTheme(page, 'light');
		await newTargetButton(page).click();
		const formDialog = targetDialog(page);
		await expect(formDialog).toBeVisible();
		await shot('tracking-new-target-dialog-1440x900.png');
		await page.keyboard.press('Escape');
		await expect(formDialog).toHaveCount(0);

		await page.getByRole('button', { name: '分组管理', exact: true }).click();
		const groupDialog = page.getByTestId('watch-group-manager');
		await expect(groupDialog).toBeVisible();
		await groupDialog.getByPlaceholder('例如 核心业务（1-64 个字符）').fill(GROUP_RENAMED);
		await groupDialog.getByPlaceholder('可选，最多 200 个字符').fill('截图分组');
		await groupDialog.getByRole('button', { name: '新建分组', exact: true }).click();
		await expect(
			groupDialog.getByTestId('watch-group-row').filter({ hasText: GROUP_RENAMED })
		).toBeVisible();
		await shot('tracking-group-manager-1440x900.png');
		await groupDialog.getByRole('button', { name: '关闭', exact: true }).first().click();
		await expect(groupDialog).toHaveCount(0);

		await page.getByRole('button', { name: '导入 / 导出', exact: true }).click();
		const importDialog = page.getByTestId('watch-import-export-dialog');
		await expect(importDialog).toBeVisible();
		await importDialog
			.getByLabel(/^导入内容/)
			.fill(
				[
					'target_type,value,name,note,group,tags,priority,enabled',
					`ip,198.51.100.95,${PREFIX}-截图目标,截图用,,shot,normal,true`,
					`port,99999,${PREFIX}-截图非法行,,,bad,normal,true`
				].join('\n')
			);
		await importDialog.getByRole('button', { name: '校验', exact: true }).click();
		await expect(importDialog.getByTestId('watch-import-report')).toBeVisible();
		await shot('tracking-import-report-1440x900.png');
		await importDialog.getByRole('button', { name: '关闭', exact: true }).click();
		await expect(importDialog).toHaveCount(0);

		for (const name of files) {
			const filePath = path.join(SHOTS_DIR, name);
			expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
			expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
		}
	});
}
