import fs from 'node:fs';

import { expect, type Locator, type Page } from '@playwright/test';

import { insertAlert, type SeedAlert } from './ch';
import { LIVE_ALERT } from './seed-data';
import type { E2EState } from './types';

export async function loginAs(
	page: Page,
	baseUrl: string,
	username: string,
	password: string
): Promise<void> {
	await page.goto(`${baseUrl}/alerts`);
	await expect(page).toHaveURL(/\/login\?redirectTo=/);
	await expect(page.locator('#username')).toBeVisible();
	await page.locator('#username').fill(username);
	await page.locator('#password').fill(password);
	await page.getByRole('button', { name: '登录', exact: true }).click();
	await expect(page).toHaveURL(/\/alerts(?:\?.*)?$/);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
}

export async function clickNav(page: Page, label: string): Promise<void> {
	const link = page
		.locator('nav[aria-label="主导航"] a:visible')
		.filter({ hasText: label })
		.first();
	await link.click();
}

/** The folded group row whose rules include the given signature label. */
export function alertGroupRow(page: Page, signature: string): Locator {
	return page
		.locator('main li button[data-testid="alert-group-row"]')
		.filter({ hasText: signature })
		.first();
}

export async function waitForAlertRow(page: Page, signature: string): Promise<void> {
	await expect(alertGroupRow(page, signature)).toBeVisible();
	await expect(page.getByText('正在加载告警…')).toHaveCount(0);
}

/** Expand the folded group row containing `signature` and return its `<li>`. */
export async function expandGroupForSignature(page: Page, signature: string): Promise<Locator> {
	const row = alertGroupRow(page, signature);
	await expect(row).toBeVisible();
	const groupItem = row.locator('xpath=ancestor::li[1]');
	if ((await row.getAttribute('aria-expanded')) !== 'true') {
		await row.click();
		await expect(row).toHaveAttribute('aria-expanded', 'true');
	}
	return groupItem;
}

/** Expand the first event (or the first event containing `signature`) of a group. */
export async function openFirstEvent(
	page: Page,
	groupItem: Locator,
	signature?: string
): Promise<Locator> {
	const rows = groupItem.locator('button[data-testid="alert-group-event-row"]');
	const eventRow = signature ? rows.filter({ hasText: signature }).first() : rows.first();
	await expect(eventRow).toBeVisible();
	if ((await eventRow.getAttribute('aria-expanded')) !== 'true') {
		await eventRow.click();
		await expect(eventRow).toHaveAttribute('aria-expanded', 'true');
	}
	return eventRow.locator('xpath=ancestor::li[1]');
}

/** Expand group and its first matching event, returning the raw alert row button. */
export async function revealRawAlertRow(
	page: Page,
	signature: string,
	groupRow: Locator = alertGroupRow(page, signature)
): Promise<Locator> {
	await expect(groupRow).toBeVisible();
	const groupItem = groupRow.locator('xpath=ancestor::li[1]');
	if ((await groupRow.getAttribute('aria-expanded')) !== 'true') {
		await groupRow.click();
		await expect(groupRow).toHaveAttribute('aria-expanded', 'true');
	}
	const eventItem = await openFirstEvent(page, groupItem, signature);
	const rawRows = eventItem.locator('button[data-testid="alert-group-alert-row"]');
	await expect(rawRows.first()).toBeVisible();
	if (signature) {
		const matching = rawRows.filter({ hasText: signature }).first();
		if ((await matching.count()) > 0) return matching;
	}
	return rawRows.first();
}

/** Expand a known group row and open the first event/raw alert inside it. */
export async function openAlertFromGroupRow(
	page: Page,
	groupRow: Locator,
	signature?: string,
	expectedHeading?: string
): Promise<Locator> {
	const target = await revealRawAlertRow(page, signature ?? '', groupRow);
	await target.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	const heading = expectedHeading ?? signature;
	if (heading) {
		await expect(drawer.getByRole('heading', { name: heading })).toBeVisible();
	}
	return drawer;
}

/** Expand group -> first event -> click the matching raw alert row. */
export async function openAlertFromGroup(page: Page, signature: string): Promise<Locator> {
	const groupRow = alertGroupRow(page, signature);
	await expect(groupRow).toBeVisible();
	return await openAlertFromGroupRow(page, groupRow, signature);
}

export async function openAlertDrawer(page: Page, signature: string): Promise<Locator> {
	return await openAlertFromGroup(page, signature);
}

export type AlertDrawerTabLabel = '交互内容' | '时间线' | '关联' | '处置与 AI' | '详情';

/** Switch the alert drawer to one of its five tabs and wait until selected. */
export async function selectAlertDrawerTab(
	drawer: Locator,
	label: AlertDrawerTabLabel
): Promise<void> {
	const tab = drawer.getByRole('tab', { name: label, exact: true });
	await expect(tab).toBeVisible();
	await tab.click();
	await expect(tab).toHaveAttribute('aria-selected', 'true');
}

export async function selectSettingsGroup(page: Page, label: string): Promise<void> {
	await page.getByRole('tab').filter({ hasText: label }).first().click();
}

export async function selectSettingsTab(page: Page, label: string): Promise<void> {
	await page.getByRole('tab').filter({ hasText: label }).first().click();
}

export function syslogHostInput(page: Page) {
	return page.getByTestId('setting-syslog-host').locator('input').first();
}

const RULE_SOURCE_DISPLAY_NAMES: Record<string, string> = {
	'et/open': '通用威胁检测规则',
	'abuse.ch/sslbl-cert': '恶意证书指纹规则',
	'abuse.ch/threatfox': '恶意软件情报规则',
	'abuse.ch/urlhaus': '恶意 URL 拦截规则',
	pawpatrules: '扩展检测规则',
	'the-hunters-ledger/open': '威胁活动检测规则',
	'offseq/mirage': '攻击者情报规则',
	'ipfire/dbl': '恶意域名拦截规则',
	'julioliraup/antiphishing': '钓鱼站点拦截规则',
	ipsum: '恶意扫描 IP 规则',
	local: '本地自定义规则',
	'abuse.ch/feodotracker': '僵尸网络 C2 规则（历史兼容）',
	'abuse.ch/sslbl-ja3': '恶意 TLS 指纹规则（历史兼容）'
};

/** Customer-facing name for a configured rule source key. */
export function ruleSourceDisplayName(name: string): string {
	return RULE_SOURCE_DISPLAY_NAMES[name] ?? name;
}

export function ruleSourceRow(page: Page, name: string) {
	return page
		.getByTestId('rule-source-row')
		.filter({ hasText: ruleSourceDisplayName(name) })
		.first();
}

export function ruleSourceAuthKeyInput(page: Page, name: string) {
	return ruleSourceRow(page, name).getByTestId(/^rule-source-credential-\d+$/);
}

export function ruleSourceClearCheckbox(page: Page, name: string) {
	return ruleSourceRow(page, name).getByTestId(/^rule-source-clear-\d+$/);
}

export function topbarSaveButton(page: Page): Locator {
	return page.getByTestId('topbar-save');
}

export function savePanelLocator(page: Page): Locator {
	return page.getByTestId('save-panel');
}

export async function openSavePanel(page: Page): Promise<Locator> {
	const panel = savePanelLocator(page);
	if ((await panel.count()) === 0) {
		await page.getByTestId('topbar-save-queue').click();
	}
	await expect(panel).toBeVisible();
	return panel;
}

export async function closeSavePanel(page: Page): Promise<void> {
	const panel = savePanelLocator(page);
	if ((await panel.count()) > 0) {
		await page.getByTestId('save-panel-close').click();
		await expect(panel).toHaveCount(0);
	}
}

export interface SaveAllOptions {
	expectState?: 'success' | 'partial-failure' | 'error';
	/** Close the save panel after a successful save (default true). */
	closePanel?: boolean;
	timeout?: number;
}

/**
 * Click the topbar save button and wait for the save state to settle.
 * `success` also waits for the pending/failed counters to clear.
 */
export async function saveAll(page: Page, options: SaveAllOptions = {}): Promise<void> {
	const expected = options.expectState ?? 'success';
	const timeout = options.timeout ?? 30_000;
	const button = topbarSaveButton(page);
	await expect(button).toBeEnabled();
	await button.click();
	await expect(button).toHaveAttribute('data-save-state', expected, { timeout });
	if (expected === 'success') {
		await expect(button).toHaveAttribute('data-pending-count', '0', { timeout });
		await expect(button).toHaveAttribute('data-failed-count', '0', { timeout });
	}
	if (expected === 'success' && options.closePanel !== false) {
		await closeSavePanel(page);
	}
}

export async function fetchJson(page: Page, url: string): Promise<Record<string, unknown>> {
	const response = await page.request.get(url);
	expect(response.status(), `GET ${url}`).toBe(200);
	return (await response.json()) as Record<string, unknown>;
}

/** Insert the live alert used by the SSE test with a timestamp at call time. */
export async function insertLiveAlert(state: E2EState, overrides: Partial<SeedAlert> = {}): Promise<void> {
	const alert: SeedAlert = {
		ts: new Date(),
		alertId: LIVE_ALERT.alertId,
		flowId: LIVE_ALERT.flowId,
		signature: LIVE_ALERT.signature,
		signatureId: LIVE_ALERT.signatureId,
		eventType: LIVE_ALERT.eventType,
		severity: LIVE_ALERT.severity,
		srcIp: LIVE_ALERT.srcIp,
		srcPort: 52000,
		dstIp: LIVE_ALERT.dstIp,
		dstPort: LIVE_ALERT.dstPort,
		proto: 'TCP',
		appProto: 'http',
		category: 'E2E live stream test',
		...overrides
	};
	// Match the seeded sensor id used by the server's EventSource stream.
	await insertAlert(state.clickhouse, state.dbName, { ...alert });
}

export function readDownloadedFile(downloadPath: string | null): Buffer {
	if (!downloadPath) throw new Error('download.path() returned null');
	return fs.readFileSync(downloadPath);
}
