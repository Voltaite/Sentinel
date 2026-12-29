import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Locator, type Page } from '@playwright/test';

import { deleteAlerts, insertAlert, type SeedAlert } from '../ch';
import { loginAs, selectAlertDrawerTab } from '../flows';
import { readState } from '../state';

const ET1_SIGNATURE = 'ET REMOTE_ACCESS NetSupport Remote Admin Checkin';
const ET1_SIGNATURE_ID = 2035892;
const ET1_ZH = 'ET 远程访问 NetSupport 远程管理签入';

const ET2_SIGNATURE = 'ET INFO HTTP traffic on port 443 (POST)';
const ET2_SIGNATURE_ID = 2013926;
const ET2_ZH = 'ET 信息 443 端口上的 HTTP 通信（POST）';

const THREATFOX_SIGNATURE =
	'ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)';
const THREATFOX_SIGNATURE_ID = 92024574;
const THREATFOX_ZH =
	'恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）';

const SRC_IP = '10.0.0.71';
const DST_IP = '10.0.0.81';
const GROUP_A_PORT = 9443;
const GROUP_B_PORT = 9444;
const GROUP_C_PORT = 9455;
const GROUP_C_SRC_IP = '10.0.0.72';
const GROUP_C_DST_IP = '10.0.0.82';

/** Four fixed 60-second UTC buckets, all safely in the recent past. */
const BASE_BUCKET_MS = Math.floor(Date.now() / 60_000) * 60_000 - 5 * 60_000;
const ALERT_IDS = Array.from({ length: 12 }, (_, index) =>
	String(index + 1).padStart(2, '0')
).map((suffix) => `90071992547413${suffix}`);
const ALL_ALERT_IDS = [...ALERT_IDS];

let flowCounter = 0;
function nextFlowId(): string {
	flowCounter += 1;
	return `82345678901234567${String(flowCounter).padStart(2, '0')}`;
}

function bucketTime(bucket: number, second: number): Date {
	return new Date(BASE_BUCKET_MS + bucket * 60_000 + second * 1000);
}

const BEIJING_TIME_FORMATTER = new Intl.DateTimeFormat('en-US', {
	timeZone: 'Asia/Shanghai',
	year: 'numeric',
	month: '2-digit',
	day: '2-digit',
	hour: '2-digit',
	minute: '2-digit',
	second: '2-digit',
	hourCycle: 'h23'
});

function formatBeijingTime(date: Date): string {
	const parts: Record<string, string> = {};
	for (const part of BEIJING_TIME_FORMATTER.formatToParts(date)) {
		if (part.type !== 'literal') parts[part.type] = part.value;
	}
	return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
}

interface GroupAlertSpec {
	alertId: string;
	bucket: number;
	second: number;
	signature: string;
	signatureId: number;
	severity: number;
	dstPort: number;
	ruleSource: string;
	srcIp?: string;
	dstIp?: string;
}

const INSERTED_ALERTS: GroupAlertSpec[] = [];

function addAlertSpec(spec: Omit<GroupAlertSpec, 'alertId'>, index: number): void {
	INSERTED_ALERTS.push({ ...spec, alertId: ALERT_IDS[index]! });
}

function buildGroupAlerts(): void {
	let index = 0;
	// Group A: 4 buckets x (ET1 + ET2) + one ThreatFox alert in bucket 0.
	for (let bucket = 0; bucket < 4; bucket += 1) {
		addAlertSpec(
			{
				bucket,
				second: 5,
				signature: ET1_SIGNATURE,
				signatureId: ET1_SIGNATURE_ID,
				severity: 2,
				dstPort: GROUP_A_PORT,
				ruleSource: 'et/open'
			},
			index++
		);
		addAlertSpec(
			{
				bucket,
				second: 6,
				signature: ET2_SIGNATURE,
				signatureId: ET2_SIGNATURE_ID,
				severity: 2,
				dstPort: GROUP_A_PORT,
				// Empty source falls back to the ET signature prefix.
				ruleSource: ''
			},
			index++
		);
	}
	addAlertSpec(
		{
			bucket: 0,
			second: 7,
			signature: THREATFOX_SIGNATURE,
			signatureId: THREATFOX_SIGNATURE_ID,
			severity: 1,
			dstPort: GROUP_A_PORT,
			// Empty source falls back to the ThreatFox signature prefix.
			ruleSource: ''
		},
		index++
	);
	// Group B: same signature/source/destination IP as A but a different
	// destination port, so it must fold into a separate group.
	for (const bucket of [0, 1]) {
		addAlertSpec(
			{
				bucket,
				second: 8,
				signature: ET1_SIGNATURE,
				signatureId: ET1_SIGNATURE_ID,
				severity: 2,
				dstPort: GROUP_B_PORT,
				ruleSource: 'et/open'
			},
			index++
		);
	}
	// Group C: one alert in one bucket, so group first_ts == last_ts and the
	// header must not render the duplicate 首次 line. A separate IP keeps the
	// flat alert counts in existing tests unchanged.
	addAlertSpec(
		{
			bucket: 0,
			second: 9,
			signature: ET1_SIGNATURE,
			signatureId: ET1_SIGNATURE_ID,
			severity: 2,
			dstPort: GROUP_C_PORT,
			srcIp: GROUP_C_SRC_IP,
			dstIp: GROUP_C_DST_IP,
			ruleSource: 'et/open'
		},
		index
	);
}

function toSeedAlert(spec: GroupAlertSpec): SeedAlert {
	const ts = bucketTime(spec.bucket, spec.second);
	return {
		ts,
		alertId: spec.alertId,
		flowId: nextFlowId(),
		signature: spec.signature,
		signatureId: spec.signatureId,
		eventType: 'network_attack',
		severity: spec.severity,
		srcIp: spec.srcIp ?? SRC_IP,
		srcPort: 41000,
		dstIp: spec.dstIp ?? DST_IP,
		dstPort: spec.dstPort,
		proto: 'TCP',
		appProto: 'http',
		category: 'E2E alert group test',
		ruleSource: spec.ruleSource,
		tags: ['e2e', 'alert-group']
	};
}

test.beforeAll(async () => {
	buildGroupAlerts();
	const state = readState();
	for (const spec of INSERTED_ALERTS) {
		await insertAlert(state.clickhouse, state.dbName, toSeedAlert(spec));
	}
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, ALL_ALERT_IDS);
});

function groupItem(page: Page, port: number, dstIp = DST_IP): Locator {
	return page
		.locator('main li[data-testid="alert-group-item"]')
		.filter({ hasText: `${dstIp}:${port}` })
		.first();
}

function groupRow(page: Page, port: number, dstIp = DST_IP): Locator {
	return groupItem(page, port, dstIp).locator('button[data-testid="alert-group-row"]').first();
}

async function expectPlainProtocol(locator: Locator): Promise<void> {
	const className = (await locator.getAttribute('class')) ?? '';
	expect(className).not.toMatch(/\bborder\b|\bbg-sunken\b|\bbadge\b/);
	const style = await locator.evaluate((element) => {
		const computed = getComputedStyle(element);
		return {
			borderTopWidth: computed.borderTopWidth,
			borderRightWidth: computed.borderRightWidth,
			borderBottomWidth: computed.borderBottomWidth,
			borderLeftWidth: computed.borderLeftWidth,
			backgroundColor: computed.backgroundColor,
			paddingLeft: computed.paddingLeft,
			paddingRight: computed.paddingRight
		};
	});
	expect(style.borderTopWidth).toBe('0px');
	expect(style.borderRightWidth).toBe('0px');
	expect(style.borderBottomWidth).toBe('0px');
	expect(style.borderLeftWidth).toBe('0px');
	expect(['rgba(0, 0, 0, 0)', 'transparent']).toContain(style.backgroundColor);
	expect(style.paddingLeft).toBe('0px');
	expect(style.paddingRight).toBe('0px');
}

function groupRule(group: Locator, text: string): Locator {
	return group
		.locator('[data-testid="alert-group-rule"]')
		.filter({ hasText: text })
		.first();
}

async function loginAlerts(page: Page, search = ''): Promise<string> {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);
	if (search) {
		await page.goto(`${base}/alerts?${search}`);
		await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	}
	return base;
}

async function fetchFlatStates(
	page: Page,
	base: string,
	query: Record<string, string>
): Promise<Array<{ alert_id: string; triage_status?: string | null }>> {
	const params = new URLSearchParams(query);
	const response = await page.request.get(`${base}/api/v1/alerts?${params.toString()}`);
	expect(response.status(), `GET /api/v1/alerts?${params.toString()}`).toBe(200);
	const body = (await response.json()) as {
		items: Array<{ alert_id: string; triage_status?: string | null }>;
	};
	return body.items;
}

test('grouped alert rows show rule breakdown, events, raw alerts and mixed triage state', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAlerts(page);
	await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();

	const itemA = groupItem(page, GROUP_A_PORT);
	const rowA = groupRow(page, GROUP_A_PORT);
	await expect(rowA).toContainText('事件 ×4');
	await expect(rowA).toContainText('告警 9 条');
	await expect(rowA.locator('[data-column="severity"]')).toContainText('严重');
	const groupProtocolA = rowA.locator('[data-column="protocol"]');
	await expect(groupProtocolA).toHaveText('TCP');
	await expectPlainProtocol(groupProtocolA);
	const groupProtocolBox = await groupProtocolA.boundingBox();
	expect(groupProtocolBox?.width ?? 0).toBeLessThanOrEqual(72.5);
	await expect(groupRule(itemA, ET1_ZH)).toBeVisible();
	await expect(groupRule(itemA, ET2_ZH)).toBeVisible();
	await expect(groupRule(itemA, THREATFOX_ZH)).toBeVisible();

	for (const [label, source, count] of [
		[ET1_ZH, '通用威胁检测规则', '×4'],
		[ET2_ZH, '通用威胁检测规则', '×4'],
		[THREATFOX_ZH, '恶意软件情报规则', '×1']
	] as const) {
		const rule = groupRule(itemA, label);
		await expect(rule.getByTestId('alert-signature-label')).toHaveText(label);
		await expect(rule.getByTestId('alert-group-rule-source')).toHaveText(source);
		await expect(rule).toContainText(count);
	}

	// The same signature under a different destination port stays a separate group.
	const itemB = groupItem(page, GROUP_B_PORT);
	const rowB = groupRow(page, GROUP_B_PORT);
	await expect(rowB).toBeVisible();
	await expect(rowB).toContainText('事件 ×2');
	await expect(rowB).toContainText('告警 2 条');
	await expect(groupRule(itemB, ET1_ZH)).toContainText('×2');
	await expect(groupRule(itemB, ET2_ZH)).toHaveCount(0);

	// No raw source key, target port change, or upstream brand name in the DOM.
	const groupHtml = await itemA.evaluate((element) => element.innerHTML);
	expect(groupHtml).not.toMatch(
		/rule_source|et\/open|abuse\.ch|threatfox|urlhaus|sslbl|\bipsum\b|data-rule-source/i
	);
	const visible = await page.locator('main').innerText();
	expect(visible).not.toMatch(/threatfox|abuse\.ch|urlhaus|sslbl|\bet\s+open\b|\bipsum\b/i);

	// Expand the group: events are newest-bucket first with merged rules.
	await rowA.click();
	await expect(rowA).toHaveAttribute('aria-expanded', 'true');
	const events = itemA.locator('button[data-testid="alert-group-event-row"]');
	await expect(events).toHaveCount(4);
	await expect(events.first()).toContainText('告警 2 条');
	const oldestEvent = events.last();
	await expect(oldestEvent).toContainText('告警 3 条');
	await expect(oldestEvent).toContainText(THREATFOX_ZH);
	await expect(oldestEvent).toContainText('恶意软件情报规则');
	await expect(oldestEvent).toContainText('×1');

	// Expand the newest event and open the original AlertDrawer from a raw row.
	await events.first().click();
	await expect(events.first()).toHaveAttribute('aria-expanded', 'true');
	const eventItem = events.first().locator('xpath=ancestor::li[1]');
	const rawRows = eventItem.locator('button[data-testid="alert-group-alert-row"]');
	await expect(rawRows).toHaveCount(2);
	const rawEt1 = rawRows.filter({ hasText: ET1_ZH }).first();
	await expect(rawEt1).toBeVisible();
	const rawProtocol = rawEt1.getByTestId('alert-group-alert-protocol');
	await expect(rawProtocol).toHaveText('TCP/http');
	await expectPlainProtocol(rawProtocol);
	await rawEt1.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: ET1_ZH })).toBeVisible();
	await selectAlertDrawerTab(drawer, '关联');
	await expect(drawer.getByRole('heading', { name: '关联告警' })).toBeVisible();
	await selectAlertDrawerTab(drawer, '详情');
	await expect(drawer.getByTestId('alert-geo-section')).toBeVisible();
	await selectAlertDrawerTab(drawer, '处置与 AI');

	// Single-alert triage leaves the rest open: the group row shows mixed state
	// and keeps the group expanded with freshly reloaded events.
	const [triageResponse] = await Promise.all([
		page.waitForResponse((res) => {
			const url = new URL(res.url());
			return (
				res.request().method() === 'PATCH' &&
				/^\/api\/v1\/alerts\/90071992547413\d\d\/state$/.test(url.pathname)
			);
		}),
		drawer.getByRole('button', { name: '已确认', exact: true }).click()
	]);
	expect(triageResponse.status()).toBe(200);
	await expect(drawer.locator('p[role="status"]')).toHaveText('已确认');
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);
	await expect(rowA).toHaveAttribute('aria-expanded', 'true');
	await expect(rowA.locator('[data-column="status"]')).toContainText('混合状态');
	await expect(rowA.getByTestId('alert-group-mixed-detail')).toHaveText(
		'待处理 8 · 已确认 1'
	);
	await expect(events).toHaveCount(4);
});

test('event rows use real alert times, single-alert headers drop the duplicate first line and protocol is plain text', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAlerts(page);

	// Group C has a single alert in a single bucket: group first_ts == last_ts.
	const rowC = groupRow(page, GROUP_C_PORT, GROUP_C_DST_IP);
	await expect(rowC).toBeVisible();
	const singleC = formatBeijingTime(bucketTime(0, 9));
	await expect(rowC.locator('[data-column="time"]')).toHaveAttribute(
		'title',
		`最近 ${singleC}`
	);
	await expect(rowC.locator('[data-column="time"]')).toContainText(singleC.slice(0, 10));
	await expect(rowC.locator('[data-column="time"]')).toContainText(singleC.slice(11));
	await expect(rowC.locator('[data-column="time"]')).not.toContainText('首次');
	const protocolC = rowC.locator('[data-column="protocol"]');
	await expect(protocolC).toHaveText('TCP');
	await expectPlainProtocol(protocolC);

	// Group A's header keeps the first line because its formatted times differ.
	const rowA = groupRow(page, GROUP_A_PORT);
	const latestA = formatBeijingTime(bucketTime(3, 6));
	const firstA = formatBeijingTime(bucketTime(0, 5));
	await expect(rowA.locator('[data-column="time"]')).toHaveAttribute(
		'title',
		`最近 ${latestA} / 首次 ${firstA}`
	);
	await expect(rowA.locator('[data-column="time"]')).toContainText(`首次 ${firstA}`);

	// Same-bucket alerts on different seconds show a real time range, never :00.
	await rowA.click();
	const eventsA = groupItem(page, GROUP_A_PORT).locator(
		'button[data-testid="alert-group-event-row"]'
	);
	await expect(eventsA).toHaveCount(4);
	const newestA = eventsA.first().getByTestId('alert-group-event-time');
	const newestFirst = formatBeijingTime(bucketTime(3, 5));
	const newestLast = formatBeijingTime(bucketTime(3, 6));
	await expect(newestA).toHaveText(`${newestFirst}–${newestLast.slice(11)}`);
	await expect(newestA).toHaveAttribute('title', `${newestFirst} 至 ${newestLast}`);
	await expect(newestA).not.toHaveText(/\b\d{2}:00$/);
	const oldestA = eventsA.last().getByTestId('alert-group-event-time');
	const oldestFirst = formatBeijingTime(bucketTime(0, 5));
	const oldestLast = formatBeijingTime(bucketTime(0, 7));
	await expect(oldestA).toHaveText(`${oldestFirst}–${oldestLast.slice(11)}`);

	// A single-alert event row shows its real second and no range.
	const rowB = groupRow(page, GROUP_B_PORT);
	await rowB.click();
	const eventsB = groupItem(page, GROUP_B_PORT).locator(
		'button[data-testid="alert-group-event-row"]'
	);
	await expect(eventsB).toHaveCount(2);
	const newestB = eventsB.first().getByTestId('alert-group-event-time');
	const singleB = formatBeijingTime(bucketTime(1, 8));
	await expect(newestB).toHaveText(singleB);
	await expect(newestB).toHaveAttribute('title', singleB);
	await expect(newestB).not.toHaveText(/\b\d{2}:00$/);

	// Mobile summary hides the duplicate first line for the single-alert group.
	await page.setViewportSize({ width: 720, height: 900 });
	const mobileC = rowC.getByTestId('alert-group-mobile-summary');
	await expect(mobileC).toBeVisible();
	await expect(mobileC).toContainText(singleC);
	await expect(mobileC).not.toContainText('首次');
	const mobileA = rowA.getByTestId('alert-group-mobile-summary');
	await expect(mobileA).toBeVisible();
	await expect(mobileA).toContainText(`首次 ${firstA}`);
});

test('whole-group quick triage and multi-group batch update every alert', async ({ page }) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const base = await loginAlerts(page);
	await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();

	const itemA = groupItem(page, GROUP_A_PORT);
	const rowA = groupRow(page, GROUP_A_PORT);
	await rowA.click();
	await expect(rowA).toHaveAttribute('aria-expanded', 'true');
	const noteInput = itemA.locator('input[aria-label="整组处置备注"]');
	await noteInput.fill('e2e group action note');
	const [groupResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/alerts/groups/state' &&
				res.request().method() === 'POST'
		),
		itemA.getByTestId('alert-group-action-closed').click()
	]);
	expect(groupResponse.status()).toBe(200);
	const groupRequest = groupResponse.request().postDataJSON() as {
		groups: Array<{ dst_port: number }>;
		status: string;
		note?: string;
		scope?: Record<string, unknown>;
	};
	expect(groupRequest.groups).toHaveLength(1);
	expect(groupRequest.groups[0]?.dst_port).toBe(GROUP_A_PORT);
	expect(groupRequest.status).toBe('closed');
	expect(groupRequest.note).toBe('e2e group action note');
	expect(groupRequest.scope).toEqual({});
	const groupBody = (await groupResponse.json()) as {
		updated: number;
		groups: Array<{ status: string; updated: number }>;
	};
	expect(groupBody.updated).toBe(9);
	expect(groupBody.groups).toEqual([
		expect.objectContaining({ status: 'closed', updated: 9 })
	]);
	await expect(rowA.locator('[data-column="status"]')).toContainText('已关闭');
	await expect(rowA).not.toContainText('混合状态');

	const closedItems = await fetchFlatStates(page, base, {
		src_ip: SRC_IP,
		dst_port: String(GROUP_A_PORT),
		proto: 'TCP'
	});
	expect(closedItems).toHaveLength(9);
	expect(closedItems.every((item) => item.triage_status === 'closed')).toBe(true);

	// Batch-select both groups and acknowledge every member.
	await groupItem(page, GROUP_A_PORT).locator('input[type="checkbox"]').check();
	await groupItem(page, GROUP_B_PORT).locator('input[type="checkbox"]').check();
	const batchBar = page.getByTestId('alert-group-batch-bar');
	await expect(batchBar).toContainText('已选 2 组');
	await page.getByLabel('批量处置状态').selectOption('acknowledged');
	await page.getByLabel('批量处置备注').fill('e2e group batch note');
	const [batchResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/alerts/groups/state' &&
				res.request().method() === 'POST'
		),
		page.getByTestId('alert-group-batch-submit').click()
	]);
	expect(batchResponse.status()).toBe(200);
	const batchRequest = batchResponse.request().postDataJSON() as {
		groups: Array<{ dst_port: number }>;
		status: string;
		note?: string;
	};
	expect(batchRequest.groups.map((group) => group.dst_port).sort()).toEqual([
		GROUP_A_PORT,
		GROUP_B_PORT
	]);
	expect(batchRequest.status).toBe('acknowledged');
	expect(batchRequest.note).toBe('e2e group batch note');
	const batchBody = (await batchResponse.json()) as {
		updated: number;
		groups: Array<{ status: string; updated: number }>;
	};
	expect(batchBody.updated).toBe(11);
	expect(batchBody.groups).toHaveLength(2);
	expect(batchBody.groups.every((group) => group.status === 'acknowledged')).toBe(true);
	await expect(page.getByText('已批量更新 2 个告警组，共 11 条告警')).toBeVisible();
	await expect(batchBar).toContainText('已选 0 组');
	await expect(groupRow(page, GROUP_A_PORT).locator('[data-column="status"]')).toContainText(
		'已确认'
	);
	await expect(groupRow(page, GROUP_B_PORT).locator('[data-column="status"]')).toContainText(
		'已确认'
	);
	// Expanded group state survives the mutation; its events reload from page one.
	await expect(groupRow(page, GROUP_A_PORT)).toHaveAttribute('aria-expanded', 'true');

	const allAcknowledged = await fetchFlatStates(page, base, {
		src_ip: SRC_IP,
		proto: 'TCP'
	});
	expect(allAcknowledged).toHaveLength(11);
	expect(allAcknowledged.every((item) => item.triage_status === 'acknowledged')).toBe(true);
});

test('time window and proto filters recompute group event and rule counts', async ({ page }) => {
	test.setTimeout(120_000);
	const from = new Date(BASE_BUCKET_MS + 2 * 60_000).toISOString();
	const search = new URLSearchParams({
		dst_port: String(GROUP_A_PORT),
		proto: 'TCP',
		from
	}).toString();
	await loginAlerts(page, search);
	await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();
	expect(new URL(page.url()).searchParams.get('dst_port')).toBe(String(GROUP_A_PORT));
	expect(new URL(page.url()).searchParams.get('proto')).toBe('TCP');
	expect(new URL(page.url()).searchParams.get('from')).toBe(from);

	const itemA = groupItem(page, GROUP_A_PORT);
	const rowA = groupRow(page, GROUP_A_PORT);
	await expect(rowA).toContainText('事件 ×2');
	await expect(rowA).toContainText('告警 4 条');
	const et1 = groupRule(itemA, ET1_ZH);
	const et2 = groupRule(itemA, ET2_ZH);
	await expect(et1).toContainText('×2');
	await expect(et2).toContainText('×2');
	await expect(groupRule(itemA, THREATFOX_ZH)).toHaveCount(0);
});

test('group rows and expanded events stay within 1440/720/320 viewports', async ({ page }) => {
	test.setTimeout(120_000);
	await loginAlerts(page);
	for (const viewport of [
		{ width: 1440, height: 900 },
		{ width: 720, height: 900 },
		{ width: 320, height: 700 }
	]) {
		await page.setViewportSize(viewport);
		await page.goto(`${readState().auth.url}/alerts`);
		await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();
		const rowA = groupRow(page, GROUP_A_PORT);
		if ((await rowA.getAttribute('aria-expanded')) !== 'true') {
			await rowA.click();
		}
		const events = groupItem(page, GROUP_A_PORT).locator(
			'button[data-testid="alert-group-event-row"]'
		);
		await expect(events).toHaveCount(4);
		await events.first().click();
		await expect(
			groupItem(page, GROUP_A_PORT).locator(
				'button[data-testid="alert-group-alert-row"]'
			).first()
		).toBeVisible();
		const metrics = await page.evaluate(() => ({
			scrollWidth: document.documentElement.scrollWidth,
			innerWidth: window.innerWidth
		}));
		expect(
			metrics.scrollWidth,
			`alerts @ ${viewport.width}: horizontal overflow`
		).toBeLessThanOrEqual(metrics.innerWidth + 1);
		if (viewport.width <= 720) {
			await expect(rowA.getByTestId('alert-group-mobile-summary')).toBeVisible();
		}
	}
});

test('collapsed group caches are refreshed after group triage and re-expanding', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await loginAlerts(page, `dst_port=${GROUP_A_PORT}&proto=TCP`);
	await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();
	const itemA = groupItem(page, GROUP_A_PORT);
	const rowA = groupRow(page, GROUP_A_PORT);

	// Load events and one event's raw alerts, then collapse the group.
	await rowA.click();
	await expect(rowA).toHaveAttribute('aria-expanded', 'true');
	const events = itemA.locator('button[data-testid="alert-group-event-row"]');
	await expect(events).toHaveCount(4);
	await events.first().click();
	await expect(events.first()).toHaveAttribute('aria-expanded', 'true');
	const firstEvent = events.first().locator('xpath=ancestor::li[1]');
	const initialRawRows = firstEvent.locator('button[data-testid="alert-group-alert-row"]');
	await expect(initialRawRows).toHaveCount(2);
	await rowA.click();
	await expect(rowA).toHaveAttribute('aria-expanded', 'false');

	// Batch-triage the collapsed group to false_positive.
	await itemA.locator('input[type="checkbox"]').check();
	const batchBar = page.getByTestId('alert-group-batch-bar');
	await expect(batchBar).toContainText('已选 1 组');
	await page.getByLabel('批量处置状态').selectOption('false_positive');
	await page.getByLabel('批量处置备注').fill('e2e collapsed refresh');
	const [batchResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/alerts/groups/state' &&
				res.request().method() === 'POST'
		),
		page.getByTestId('alert-group-batch-submit').click()
	]);
	expect(batchResponse.status()).toBe(200);
	const batchBody = (await batchResponse.json()) as {
		updated: number;
		groups: Array<{ status: string; updated: number }>;
	};
	expect(batchBody.updated).toBe(9);
	expect(batchBody.groups[0]?.status).toBe('false_positive');
	await expect(page.getByText('已批量更新 1 个告警组，共 9 条告警')).toBeVisible();
	await expect(batchBar).toContainText('已选 0 组');

	// Re-expanding must fetch events from the backend, not show the old cache.
	const eventsReload = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			res.request().method() === 'GET' &&
			url.pathname === '/api/v1/alerts/groups/events' &&
			url.searchParams.get('dst_port') === String(GROUP_A_PORT)
		);
	});
	await rowA.click();
	expect((await eventsReload).status()).toBe(200);
	await expect(rowA).toHaveAttribute('aria-expanded', 'true');
	const reloadedEvents = groupItem(page, GROUP_A_PORT).locator(
		'button[data-testid="alert-group-event-row"]'
	);
	await expect(reloadedEvents).toHaveCount(4);

	// Expanding the event again must fetch raw alerts with the new state.
	const rawReload = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			res.request().method() === 'GET' &&
			url.pathname === '/api/v1/alerts' &&
			url.searchParams.get('dst_port') === String(GROUP_A_PORT)
		);
	});
	await reloadedEvents.first().click();
	const rawResponse = await rawReload;
	expect(rawResponse.status()).toBe(200);
	const rawBody = (await rawResponse.json()) as {
		items: Array<{ triage_status?: string | null }>;
	};
	expect(rawBody.items.length).toBe(2);
	expect(rawBody.items.every((item) => item.triage_status === 'false_positive')).toBe(true);
	const reloadedEvent = reloadedEvents.first().locator('xpath=ancestor::li[1]');
	const rawRows = reloadedEvent.locator('button[data-testid="alert-group-alert-row"]');
	await expect(rawRows).toHaveCount(2);
	for (let index = 0; index < 2; index += 1) {
		await expect(rawRows.nth(index)).toContainText('误报');
	}
	await expect(rawRows.filter({ hasText: '已确认' })).toHaveCount(0);
});

const SHOTS_DIR = process.env.SENTINEL_ALERT_GROUP_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture alert group screenshots across states and narrow viewports', async ({ page }) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const base = await loginAlerts(page, `src_ip=${encodeURIComponent(SRC_IP)}`);
		await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.goto(`${base}/alerts?src_ip=${encodeURIComponent(SRC_IP)}`);
		await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();

		const files: string[] = [];
		const shot = async (name: string): Promise<void> => {
			const filePath = path.join(SHOTS_DIR, name);
			await page.screenshot({ path: filePath, fullPage: false });
			console.log(`[alert-group-shots] ${filePath}`);
			files.push(name);
		};

		// Collapsed folded list.
		await shot('alert-groups-collapsed-1440x900.png');

		// Expanded group events.
		const rowA = groupRow(page, GROUP_A_PORT);
		await rowA.click();
		await expect(
			groupItem(page, GROUP_A_PORT).locator(
				'button[data-testid="alert-group-event-row"]'
			)
		).toHaveCount(4);
		await shot('alert-groups-events-1440x900.png');

		// Expanded event with raw alert rows.
		const eventRows = groupItem(page, GROUP_A_PORT).locator(
			'button[data-testid="alert-group-event-row"]'
		);
		await eventRows.first().click();
		const eventItem = eventRows.first().locator('xpath=ancestor::li[1]');
		const rawRows = eventItem.locator('button[data-testid="alert-group-alert-row"]');
		await expect(rawRows.first()).toBeVisible();
		await shot('alert-groups-event-alerts-1440x900.png');

		// Drawer, then one single-alert triage so the group row turns mixed.
		await rawRows.filter({ hasText: ET1_ZH }).first().click();
		const drawer = page.getByRole('dialog', { name: '告警详情' });
		await expect(drawer).toBeVisible();
		await shot('alert-groups-drawer-1440x900.png');
		await selectAlertDrawerTab(drawer, '处置与 AI');
		await Promise.all([
			page.waitForResponse(
				(res) =>
					res.request().method() === 'PATCH' &&
					/^\/api\/v1\/alerts\/90071992547413\d\d\/state$/.test(
						new URL(res.url()).pathname
					)
			),
			drawer.getByRole('button', { name: '已关闭', exact: true }).click()
		]);
		await drawer.getByRole('button', { name: '关闭', exact: true }).click();
		await expect(rowA.locator('[data-column="status"]')).toContainText('混合状态');
		await expect(
			groupItem(page, GROUP_A_PORT).locator(
				'button[data-testid="alert-group-event-row"]'
			)
		).toHaveCount(4);
		await shot('alert-groups-mixed-1440x900.png');

		// Narrow viewports with the group and first event expanded.
		for (const viewport of [
			{ width: 320, height: 700, name: 'alert-groups-narrow-320x700.png' },
			{ width: 720, height: 900, name: 'alert-groups-narrow-720x900.png' }
		]) {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await expect(groupRow(page, GROUP_A_PORT)).toBeVisible();
			const narrowEvents = groupItem(page, GROUP_A_PORT).locator(
				'button[data-testid="alert-group-event-row"]'
			);
			if ((await narrowEvents.first().getAttribute('aria-expanded')) !== 'true') {
				await narrowEvents.first().click();
			}
			await expect(
				groupItem(page, GROUP_A_PORT)
					.locator('button[data-testid="alert-group-alert-row"]')
					.first()
			).toBeVisible();
			const metrics = await page.evaluate(() => ({
				scrollWidth: document.documentElement.scrollWidth,
				innerWidth: window.innerWidth
			}));
			expect(
				metrics.scrollWidth,
				`${viewport.name}: horizontal overflow`
			).toBeLessThanOrEqual(metrics.innerWidth + 1);
			await shot(viewport.name);
		}

		for (const name of files) {
			const filePath = path.join(SHOTS_DIR, name);
			expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
			expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
		}
	});
}
