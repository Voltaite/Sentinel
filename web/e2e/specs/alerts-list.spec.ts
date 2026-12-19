import { expect, test, type Page } from '@playwright/test';

import { deleteAlerts, insertAlert, type SeedAlert } from '../ch';
import { readState } from '../state';

const COUNT_SIGNATURE_ID = 9000090;
const COUNT_SIGNATURE = 'E2E Duplicate Count Alert';
const COUNT_ALERT_A_ID = '9007199254741090';
const COUNT_ALERT_B_ID = '9007199254741091';

function duplicateAlert(
	alertId: string,
	flowId: string,
	ts: Date,
	dstPort: number
): SeedAlert {
	return {
		ts,
		alertId,
		flowId,
		signature: COUNT_SIGNATURE,
		signatureId: COUNT_SIGNATURE_ID,
		eventType: 'network_attack',
		severity: 2,
		srcIp: '10.0.0.31',
		srcPort: 41000,
		dstIp: '10.0.0.41',
		dstPort,
		proto: 'TCP',
		appProto: 'http',
		category: 'E2E duplicate count test',
		tags: ['e2e', 'count']
	};
}

const XL_COLUMNS = [
	'时间',
	'级别',
	'签名',
	'告警次数',
	'源 → 目的',
	'协议',
	'确认状态'
];

const MD_COLUMNS = ['时间', '级别', '签名', '告警次数', '源 → 目的', '确认状态'];

function alertRow(page: Page, endpointText: string) {
	return page
		.locator('main li button')
		.filter({ hasText: COUNT_SIGNATURE })
		.filter({ hasText: endpointText })
		.first();
}

async function nextLayoutFrame(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

test.beforeAll(async () => {
	const state = readState();
	const baseTime = Date.now() - 20_000;
	await insertAlert(
		state.clickhouse,
		state.dbName,
		duplicateAlert(COUNT_ALERT_A_ID, '6234567890123456789', new Date(baseTime), 443)
	);
	await insertAlert(
		state.clickhouse,
		state.dbName,
		duplicateAlert(COUNT_ALERT_B_ID, '6234567890123456790', new Date(baseTime + 1000), 8443)
	);
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, [COUNT_ALERT_A_ID, COUNT_ALERT_B_ID]);
});

test('alert list shows count and persisted triage status columns with fixed notices', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.open.url;

	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto(`${base}/alerts`);
	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();

	const signatureInput = page
		.locator('label')
		.filter({ hasText: '签名 ID' })
		.locator('input')
		.first();
	const filteredResponse = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/alerts' &&
			res.url().includes(`signature_id=${COUNT_SIGNATURE_ID}`) &&
			res.request().method() === 'GET'
	);
	await signatureInput.fill(String(COUNT_SIGNATURE_ID));
	await signatureInput.press('Enter');
	await filteredResponse;
	await expect
		.poll(() => new URL(page.url()).searchParams.get('signature_id'))
		.toBe(String(COUNT_SIGNATURE_ID));

	const rows = page.locator('main li button').filter({ hasText: COUNT_SIGNATURE });
	await expect(rows).toHaveCount(2);

	const header = page.getByTestId('alerts-list-columns');
	await expect(header.locator(':scope > span:visible')).toHaveText(XL_COLUMNS);
	const countHeader = header.locator('[data-column="count"]');
	await expect(countHeader).toHaveAttribute('title', /不含端口与协议/);
	await expect(countHeader).toHaveAttribute('title', /不受其他筛选影响/);
	await expect(countHeader).toHaveAttribute('aria-label', /同一源 IP 与目的 IP 的告警条数/);
	await expect(countHeader).toHaveAttribute('aria-label', /不含端口与协议/);

	const rowA = alertRow(page, '10.0.0.41:443');
	const rowB = alertRow(page, '10.0.0.41:8443');
	await expect(rowA).toBeVisible();
	await expect(rowB).toBeVisible();
	for (const row of [rowA, rowB]) {
		await expect(row.locator('[data-column="severity"]')).toHaveText('高');
		await expect(row.locator('[data-column="severity"]')).not.toContainText('待处理');
		await expect(row.locator('[data-column="count"]')).toHaveText('2');
		await expect(row.locator('[data-column="status"]')).toHaveText('待处理');
	}

	await rowA.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: COUNT_SIGNATURE })).toBeVisible();

	const [ackResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${COUNT_ALERT_A_ID}/state`) &&
				res.request().method() === 'PATCH'
		),
		drawer.getByRole('button', { name: '已确认', exact: true }).click()
	]);
	expect(ackResponse.status()).toBe(200);
	await expect(drawer.locator('p[role="status"]')).toHaveText('已确认');
	await expect(page.getByText('已已确认')).toHaveCount(0);
	await expect(drawer.getByRole('button', { name: '重新打开' })).toBeVisible();
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);

	await expect(rowA.locator('[data-column="status"]')).toHaveText('已确认');
	await expect(rowB.locator('[data-column="status"]')).toHaveText('待处理');
	await expect(rowA.locator('[data-column="count"]')).toHaveText('2');
	await expect(rowB.locator('[data-column="count"]')).toHaveText('2');

	// Reload without opening the drawer: the list must show the persisted
	// triage_status and alert_count from GET /api/v1/alerts, not local cache.
	const reloadedResponsePromise = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/alerts' &&
			res.url().includes(`signature_id=${COUNT_SIGNATURE_ID}`) &&
			res.request().method() === 'GET'
	);
	await page.reload();
	const reloadedResponse = await reloadedResponsePromise;
	expect(reloadedResponse.status()).toBe(200);
	const reloadedBody = (await reloadedResponse.json()) as {
		items: Array<{
			alert_id: string;
			triage_status?: string | null;
			alert_count?: number | null;
		}>;
	};
	expect(reloadedBody.items).toHaveLength(2);
	const persistedA = reloadedBody.items.find((item) => item.alert_id === COUNT_ALERT_A_ID);
	const persistedB = reloadedBody.items.find((item) => item.alert_id === COUNT_ALERT_B_ID);
	expect(persistedA?.triage_status).toBe('acknowledged');
	expect(persistedA?.alert_count).toBe(2);
	expect(persistedB?.triage_status).toBe('open');
	expect(persistedB?.alert_count).toBe(2);

	await expect(page.getByRole('heading', { name: '告警 Triage' })).toBeVisible();
	await expect(rows).toHaveCount(2);
	await expect(rowA.locator('[data-column="status"]')).toHaveText('已确认');
	await expect(rowB.locator('[data-column="status"]')).toHaveText('待处理');
	await expect(rowA.locator('[data-column="count"]')).toHaveText('2');
	await expect(rowB.locator('[data-column="count"]')).toHaveText('2');

	await rowA.click();
	const reopenedDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(reopenedDrawer).toBeVisible();
	const reopenButton = reopenedDrawer.getByRole('button', { name: '重新打开' });
	await expect(reopenButton).toBeVisible();
	const [reopenResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				res.url().includes(`/api/v1/alerts/${COUNT_ALERT_A_ID}/state`) &&
				res.request().method() === 'PATCH'
		),
		reopenButton.click()
	]);
	expect(reopenResponse.status()).toBe(200);
	await expect(reopenedDrawer.locator('p[role="status"]')).toHaveText('已重新打开');
	await expect(page.getByText('已已重新打开')).toHaveCount(0);
	await reopenedDrawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(reopenedDrawer).toHaveCount(0);

	await expect(rowA.locator('[data-column="status"]')).toHaveText('待处理');
	await expect(rowB.locator('[data-column="status"]')).toHaveText('待处理');

	// lg / md breakpoint: six columns, protocol column stays hidden.
	await page.setViewportSize({ width: 1080, height: 1080 });
	await nextLayoutFrame(page);
	await expect(header.locator(':scope > span:visible')).toHaveText(MD_COLUMNS);
	await expect(header.locator('[data-column="protocol"]')).toBeHidden();
	await expect(rowA.locator('[data-column="protocol"]')).toBeHidden();

	await page.setViewportSize({ width: 720, height: 900 });
	await nextLayoutFrame(page);
	await expect(header).toBeHidden();
	const mobileSummary = rowA.getByTestId('alert-mobile-summary');
	await expect(mobileSummary).toBeVisible();
	await expect(mobileSummary).toContainText('告警次数 2');
	await expect(mobileSummary).toContainText('待处理');
	await expect(rowA.getByTestId('alert-mobile-count')).toHaveAttribute(
		'title',
		/不含端口与协议/
	);
	await expect(rowA.locator('[data-column="count"]')).toBeHidden();
	const overflow = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth + 1);
});
