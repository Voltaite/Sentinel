import { expect, test, type Locator, type Page } from '@playwright/test';

import { deleteAlerts, insertAlert, type SeedAlert } from '../ch';
import { alertGroupRow, loginAs, revealRawAlertRow } from '../flows';
import { readState } from '../state';

const REMOTE_SIGNATURE = 'ET REMOTE_ACCESS NetSupport Remote Admin Checkin';
const REMOTE_SIGNATURE_ID = 2035892;
const REMOTE_ZH = 'ET 远程访问 NetSupport 远程管理签入';

const INFO_SIGNATURE = 'ET INFO HTTP traffic on port 443 (POST)';
const INFO_SIGNATURE_ID = 2013926;
const INFO_ZH = 'ET 信息 443 端口上的 HTTP 通信（POST）';

const REMOTE_ALERT_ID = '9007199254741401';
const INFO_ALERT_ID = '9007199254741402';

const REMOTE_SRC = '10.0.0.111';
const REMOTE_DST = '10.0.0.121';
const REMOTE_DST_PORT = 8443;
const INFO_SRC = '10.0.0.112';
const INFO_DST = '10.0.0.122';
const INFO_DST_PORT = 443;

const BASE_BUCKET_MS = Math.floor(Date.now() / 60_000) * 60_000 - 5 * 60_000;

const REMOTE_ALERT: SeedAlert = {
	ts: new Date(BASE_BUCKET_MS + 5_000),
	alertId: REMOTE_ALERT_ID,
	flowId: '7234567890123456701',
	signature: REMOTE_SIGNATURE,
	signatureId: REMOTE_SIGNATURE_ID,
	eventType: 'remote_access',
	severity: 3,
	srcIp: REMOTE_SRC,
	srcPort: 43100,
	dstIp: REMOTE_DST,
	dstPort: REMOTE_DST_PORT,
	proto: 'TCP',
	appProto: '',
	category: 'Misc activity',
	ruleSource: 'et/open',
	tags: ['RemoteAccessTool']
};

const INFO_ALERT: SeedAlert = {
	ts: new Date(BASE_BUCKET_MS + 6_000),
	alertId: INFO_ALERT_ID,
	flowId: '7234567890123456702',
	signature: INFO_SIGNATURE,
	signatureId: INFO_SIGNATURE_ID,
	eventType: 'other',
	severity: 4,
	srcIp: INFO_SRC,
	srcPort: 43101,
	dstIp: INFO_DST,
	dstPort: INFO_DST_PORT,
	proto: 'TCP',
	appProto: 'http',
	category: 'Misc activity',
	ruleSource: 'et/open',
	tags: ['e2e']
};

test.beforeAll(async () => {
	const state = readState();
	await insertAlert(state.clickhouse, state.dbName, REMOTE_ALERT);
	await insertAlert(state.clickhouse, state.dbName, INFO_ALERT);
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, [REMOTE_ALERT_ID, INFO_ALERT_ID]);
});

async function login(page: Page): Promise<string> {
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	return state.auth.url;
}

function filterSection(page: Page): Locator {
	return page
		.locator('section')
		.filter({ has: page.getByRole('heading', { name: '筛选', exact: true }) })
		.first();
}

async function expectRawRowBadges(
	rawRow: Locator,
	expectedSeverity: string,
	expectedType: string
): Promise<void> {
	await expect(rawRow.getByText(expectedSeverity, { exact: true })).toBeVisible();
	await expect(rawRow.getByText(expectedType, { exact: true })).toBeVisible();
}

test('remote access and ET INFO alert rows show the new type and severity labels', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await login(page);

	const remoteRow = await revealRawAlertRow(page, REMOTE_ZH);
	await expectRawRowBadges(remoteRow, '中', '远程访问');

	const infoRow = await revealRawAlertRow(page, INFO_ZH);
	await expectRawRowBadges(infoRow, '低', '其他');
});

test('event type remote_access and severity 4 filters select the matching rows', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await login(page);
	const filters = filterSection(page);

	const eventTypeInput = filters
		.locator('label')
		.filter({ hasText: '事件类型' })
		.locator('input')
		.first();

	const remoteResponse = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/alerts/groups' &&
			res.url().includes('event_type=remote_access') &&
			res.request().method() === 'GET'
	);
	await eventTypeInput.fill('remote_access');
	await eventTypeInput.press('Enter');
	expect((await remoteResponse).status()).toBe(200);
	await expect
		.poll(() => new URL(page.url()).searchParams.get('event_type'))
		.toBe('remote_access');
	await expect(alertGroupRow(page, REMOTE_ZH)).toBeVisible();
	await expect(alertGroupRow(page, INFO_ZH)).toHaveCount(0);

	const clearResponse = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/alerts/groups' &&
			!res.url().includes('event_type=') &&
			res.request().method() === 'GET'
	);
	await eventTypeInput.fill('');
	await eventTypeInput.press('Enter');
	expect((await clearResponse).status()).toBe(200);
	await expect(alertGroupRow(page, INFO_ZH)).toBeVisible();

	const severityResponse = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/alerts/groups' &&
			res.url().includes('severity=4') &&
			res.request().method() === 'GET'
	);
	await filters.getByRole('button', { name: '低', exact: true }).click();
	expect((await severityResponse).status()).toBe(200);
	await expect
		.poll(() => new URL(page.url()).searchParams.get('severity'))
		.toBe('4');
	await expect(alertGroupRow(page, INFO_ZH)).toBeVisible();
	await expect(alertGroupRow(page, REMOTE_ZH)).toHaveCount(0);

	await filters.getByRole('button', { name: '重置筛选', exact: true }).click();
	await expect(alertGroupRow(page, REMOTE_ZH)).toBeVisible();
	await expect(alertGroupRow(page, INFO_ZH)).toBeVisible();
});
