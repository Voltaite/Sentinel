import { expect, test, type Locator, type Page } from '@playwright/test';

import {
	deleteAlertResponses,
	deleteAlerts,
	deleteDnsByQuery,
	deleteFlowsByFlowIds,
	deleteHttpByHostname,
	deleteTlsBySni,
	insertAlert,
	insertAlertResponse,
	insertDns,
	insertFlow,
	insertHttp,
	insertTls,
	type SeedAlert
} from '../ch';
import {
	loginAs,
	openAlertDrawer,
	selectAlertDrawerTab,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT, SCAN_ALERT } from '../seed-data';
import { readState } from '../state';

const PAYLOAD_ALERT_ID = '9007199254742201';
const TIMELINE_SECOND_ALERT_ID = '9007199254742202';
const BEHAVIOR_ALERT_ID = '9007199254742203';
const FLOW_ID = '6234567890123456701';
const BEHAVIOR_FLOW_ID = '0';
const PAYLOAD_SIGNATURE = 'E2E Payload Timeline Alert';
const PAYLOAD_SIGNATURE_ID = 9000221;
const SECOND_SIGNATURE = 'E2E Timeline Second Alert';
const SECOND_SIGNATURE_ID = 9000222;
const BEHAVIOR_SIGNATURE = 'E2E Payload Behavior Alert';
const BEHAVIOR_SIGNATURE_ID = 9000223;
const DNS_QUERY = 'tl-payload.e2e.test';
const HTTP_HOSTNAME = 'tl-http.e2e.test';
const TLS_SNI = 'tl-tls.e2e.test';
const FLOW_SRC = '10.0.0.201';
const FLOW_DST = '10.0.0.202';

const BASE_TIME = new Date(Math.floor(Date.now() / 60_000) * 60_000 - 4 * 60_000);

const RAW_PAYLOAD_TEXT =
	'GET /payload?token=plain-secret HTTP/1.1\r\nAuthorization: Bearer hdr-secret\r\n\r\n';
const RAW_PAYLOAD_BASE64 = Buffer.from(RAW_PAYLOAD_TEXT, 'utf8').toString('base64');
const SANITIZED_PAYLOAD_TEXT =
	'GET /payload?token=[REDACTED] HTTP/1.1\r\nAuthorization: [REDACTED]\r\n\r\n';
const RESPONSE_EXCERPT =
	'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true,"service":"db-1"}';
const RESPONSE_LENGTH = 4096;

function payloadRaw(): string {
	return JSON.stringify({
		timestamp: BASE_TIME.toISOString(),
		event_type: 'alert',
		direction: 'to_client',
		payload: RAW_PAYLOAD_BASE64,
		payload_length: Buffer.byteLength(RAW_PAYLOAD_TEXT, 'utf8'),
		payload_printable: RAW_PAYLOAD_TEXT,
		flow: {
			pkts_toserver: 3,
			pkts_toclient: 7,
			bytes_toserver: 300,
			bytes_toclient: 700,
			start: BASE_TIME.toISOString(),
			src_ip: FLOW_SRC,
			dest_ip: FLOW_DST,
			src_port: 40000,
			dest_port: 443
		}
	});
}

const PAYLOAD_ALERT: SeedAlert = {
	ts: BASE_TIME,
	alertId: PAYLOAD_ALERT_ID,
	flowId: FLOW_ID,
	signature: PAYLOAD_SIGNATURE,
	signatureId: PAYLOAD_SIGNATURE_ID,
	eventType: 'network_attack',
	severity: 1,
	// Alert triggered on the response packet: opposite of the flow initiator.
	srcIp: FLOW_DST,
	srcPort: 443,
	dstIp: FLOW_SRC,
	dstPort: 40000,
	proto: 'TCP',
	appProto: 'http',
	category: 'Web Application Attack',
	action: 'blocked',
	ruleSource: 'local',
	ruleDirection: 'to_client',
	raw: payloadRaw()
};

const SECOND_ALERT: SeedAlert = {
	ts: new Date(BASE_TIME.getTime() + 5_000),
	alertId: TIMELINE_SECOND_ALERT_ID,
	flowId: FLOW_ID,
	signature: SECOND_SIGNATURE,
	signatureId: SECOND_SIGNATURE_ID,
	eventType: 'network_attack',
	severity: 2,
	srcIp: FLOW_DST,
	srcPort: 443,
	dstIp: FLOW_SRC,
	dstPort: 40000,
	proto: 'TCP',
	appProto: 'http',
	category: 'Web Application Attack',
	action: 'allowed',
	ruleSource: 'local',
	ruleDirection: 'to_client',
	raw: '{}'
};

const BEHAVIOR_ALERT: SeedAlert = {
	ts: new Date(BASE_TIME.getTime() + 3_000),
	alertId: BEHAVIOR_ALERT_ID,
	flowId: BEHAVIOR_FLOW_ID,
	signature: BEHAVIOR_SIGNATURE,
	signatureId: BEHAVIOR_SIGNATURE_ID,
	eventType: 'behavior',
	severity: 3,
	srcIp: '10.0.0.203',
	srcPort: 51000,
	dstIp: '10.0.0.204',
	dstPort: 8080,
	proto: 'TCP',
	appProto: 'http',
	category: '行为检测',
	action: 'allowed',
	ruleSource: 'behavior',
	ruleDirection: 'to_server',
	raw: JSON.stringify({
		event_type: 'behavior',
		behavior: {
			model: 'beacon',
			model_name: '周期信标',
			confidence: 0.8,
			score: 80,
			summary: 'E2E 载荷空态行为证据',
			evidence: { connections: 4 }
		}
	})
};

test.beforeAll(async () => {
	const state = readState();
	await insertAlert(state.clickhouse, state.dbName, PAYLOAD_ALERT);
	await insertAlert(state.clickhouse, state.dbName, SECOND_ALERT);
	await insertAlert(state.clickhouse, state.dbName, BEHAVIOR_ALERT);
	await insertAlertResponse(state.clickhouse, state.dbName, {
		ts: BASE_TIME,
		alertId: PAYLOAD_ALERT_ID,
		flowId: FLOW_ID,
		httpStatus: 200,
		contentType: 'application/json',
		responseLength: RESPONSE_LENGTH,
		excerpt: RESPONSE_EXCERPT,
		truncated: true
	});
	await insertFlow(state.clickhouse, state.dbName, PAYLOAD_ALERT);
	await insertDns(state.clickhouse, state.dbName, {
		ts: new Date(BASE_TIME.getTime() + 10_000),
		flowId: FLOW_ID,
		srcIp: FLOW_SRC,
		dstIp: FLOW_DST,
		query: DNS_QUERY,
		queryType: 'A',
		rcode: 'NOERROR',
		answers: ['192.0.2.1', '192.0.2.2']
	});
	await insertHttp(state.clickhouse, state.dbName, {
		ts: new Date(BASE_TIME.getTime() + 20_000),
		flowId: FLOW_ID,
		srcIp: FLOW_SRC,
		dstIp: FLOW_DST,
		hostname: HTTP_HOSTNAME,
		uri: '/login?token=tl-secret&design=keep',
		method: 'POST',
		status: 200
	});
	await insertTls(state.clickhouse, state.dbName, {
		ts: new Date(BASE_TIME.getTime() + 30_000),
		flowId: FLOW_ID,
		srcIp: FLOW_SRC,
		dstIp: FLOW_DST,
		sni: TLS_SNI,
		tlsVersion: 'TLSv1.3',
		ja3: 'ja3-e2e',
		ja4: 'ja4-e2e'
	});
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlertResponses(state.clickhouse, state.dbName, [
		PAYLOAD_ALERT_ID,
		TIMELINE_SECOND_ALERT_ID,
		BEHAVIOR_ALERT_ID
	]);
	await deleteAlerts(state.clickhouse, state.dbName, [
		PAYLOAD_ALERT_ID,
		TIMELINE_SECOND_ALERT_ID,
		BEHAVIOR_ALERT_ID
	]);
	await deleteFlowsByFlowIds(state.clickhouse, state.dbName, [FLOW_ID]);
	await deleteDnsByQuery(state.clickhouse, state.dbName, DNS_QUERY);
	await deleteHttpByHostname(state.clickhouse, state.dbName, HTTP_HOSTNAME);
	await deleteTlsBySni(state.clickhouse, state.dbName, TLS_SNI);
});

async function openDrawerFor(page: Page, signature: string): Promise<Locator> {
	await page.goto(`${readState().auth.url}/alerts`);
	await waitForAlertRow(page, signature);
	return await openAlertDrawer(page, signature);
}

interface PayloadAuditRow {
	id: string;
	object_id?: string | null;
	result?: string | null;
}

async function fetchPayloadAudit(page: Page, base: string): Promise<PayloadAuditRow[]> {
	const response = await page.request.get(
		`${base}/api/v1/audit?action=alert.payload&limit=500`
	);
	expect(response.status()).toBe(200);
	const body = (await response.json()) as { items: PayloadAuditRow[] };
	return body.items;
}

test('interaction tab shows payload text/hex, empty reasons and writes one alert.payload audit', async ({
	page
}) => {
	test.setTimeout(150_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);
	await page.goto(`${base}/alerts`);
	await waitForAlertRow(page, PAYLOAD_SIGNATURE);
	const auditBefore = new Set((await fetchPayloadAudit(page, base)).map((item) => item.id));

	const payloadRequests: string[] = [];
	page.on('request', (request) => {
		if (request.url().includes(`/api/v1/alerts/${PAYLOAD_ALERT_ID}/payload`)) {
			payloadRequests.push(request.url());
		}
	});
	const payloadResponsePromise = page.waitForResponse(
		(res) =>
			res.url().includes(`/api/v1/alerts/${PAYLOAD_ALERT_ID}/payload`) &&
			res.request().method() === 'GET'
	);
	const drawer = await openAlertDrawer(page, PAYLOAD_SIGNATURE);
	await expect(drawer.getByRole('tab', { name: '交互内容', exact: true })).toHaveAttribute(
		'aria-selected',
		'true'
	);
	const payloadResponse = await payloadResponsePromise;
	expect(payloadResponse.status()).toBe(200);
	expect(payloadRequests).toHaveLength(1);

	const section = drawer.getByTestId('alert-payload-section');
	await expect(section).toBeVisible();
	await expect(section).toContainText(`载荷长度：${Buffer.byteLength(RAW_PAYLOAD_TEXT, 'utf8')} 字节`);
	await expect(section).toContainText('触发报文的载荷（单报文，上限 4KB）');
	const meter = section.getByTestId('alert-payload-meter');
	await expect(meter).toContainText(
		`载荷长度：${Buffer.byteLength(RAW_PAYLOAD_TEXT, 'utf8')} 字节 / 4 KB`
	);
	const text = await section.getByTestId('alert-payload-text').textContent();
	const normalized = (text ?? '').replaceAll('\r\n', '\n');
	expect(normalized).toBe(SANITIZED_PAYLOAD_TEXT.replaceAll('\r\n', '\n'));
	expect(normalized).not.toContain('plain-secret');
	expect(normalized).not.toContain('hdr-secret');
	expect(normalized).not.toContain(']]');

	await section.getByRole('button', { name: 'Hex + ASCII', exact: true }).click();
	const hex = section.getByTestId('alert-payload-hex');
	await expect(hex).toBeVisible();
	const rows = hex.getByTestId('alert-payload-hex-row');
	const byteLength = Buffer.byteLength(RAW_PAYLOAD_TEXT, 'utf8');
	await expect(rows).toHaveCount(Math.ceil(byteLength / 16));
	await expect(rows.first()).toContainText('00000000');
	await expect(rows.first()).toContainText('47 45 54 20 2F 70 61 79 6C 6F 61 64 3F 74 6F 6B');
	await expect(rows.first()).toContainText('GET /payload?tok');
	await expect(section.getByRole('button', { name: '可读文本', exact: true })).toHaveAttribute(
		'aria-pressed',
		'false'
	);

	// Persisted flow response excerpt from alert_responses.
	const responseSection = drawer.getByTestId('alert-response-section');
	await expect(responseSection).toBeVisible();
	await expect(responseSection).toContainText('响应内容');
	await expect(responseSection.getByTestId('alert-response-status')).toHaveText('200');
	await expect(responseSection.getByTestId('alert-response-content-type')).toHaveText(
		'application/json'
	);
	await expect(responseSection.getByTestId('alert-response-length')).toHaveText(
		`${RESPONSE_LENGTH} 字节`
	);
	await expect(responseSection.getByTestId('alert-response-truncated')).toContainText('截断');
	await expect(responseSection.getByTestId('alert-response-truncated')).toContainText('8 KiB');
	const responseText = await responseSection
		.getByTestId('alert-response-text')
		.textContent();
	expect((responseText ?? '').replaceAll('\r\n', '\n')).toBe(
		RESPONSE_EXCERPT.replaceAll('\r\n', '\n')
	);

	// Flow rail endpoints come from the response-direction alert five-tuple;
	// the traffic band keeps the flow first-packet direction (initiator/responder
	// can differ from the alert five-tuple).
	const flow = drawer.getByTestId('alert-flow-summary');
	await expect(flow).toHaveAttribute('data-state', 'ready');
	await expect(flow).toContainText('上行 300 B · 3 包');
	await expect(flow).toContainText('下行 700 B · 7 包');
	await expect(flow).toContainText('发起方 → 响应方');
	await expect(flow).toContainText('按流首包方向');
	await expect(flow).toContainText('来源：告警原始记录');
	await expect(flow).not.toContainText(FLOW_SRC);
	await expect(flow).not.toContainText(FLOW_DST);
	await expect(flow.getByTestId('alert-flow-provenance')).toBeVisible();
	const flowRail = drawer.getByTestId('alert-flow-rail');
	await expect(flowRail).toBeVisible();
	await expect(flowRail.getByTestId('alert-flow-src-ip')).toHaveText(FLOW_DST);
	await expect(flowRail.getByTestId('alert-flow-src-port')).toHaveText(':443');
	await expect(flowRail.getByTestId('alert-flow-src-meta')).toHaveCount(0);
	await expect(flowRail.getByTestId('alert-flow-dst-ip')).toHaveText(FLOW_SRC);
	await expect(flowRail.getByTestId('alert-flow-dst-port')).toHaveText(':40000');
	await expect(flowRail.getByTestId('alert-flow-event-badge')).toContainText('网络攻击');
	await expect(flowRail.getByTestId('alert-flow-kind-sub')).toContainText('告警方向');
	await expect(drawer.getByTestId('alert-rule-direction')).toContainText('发往客户端');
	await expect(drawer.getByTestId('alert-flow-ratio')).toHaveAttribute(
		'aria-label',
		/流字节比例：发往服务器 30%，发往客户端 70%/
	);

	const detailResponse = await page.request.get(
		`${base}/api/v1/alerts/${PAYLOAD_ALERT_ID}?sensor_id=sensor-e2e`
	);
	expect(detailResponse.status()).toBe(200);
	const detail = (await detailResponse.json()) as {
		flow_summary?: {
			source?: string;
			bytes_toserver?: number;
			bytes_toclient?: number;
			packets_toserver?: number;
			packets_toclient?: number;
			src_ip?: string;
			dest_ip?: string;
			flow_state?: string | null;
			flow_end?: string | null;
		};
	};
	expect(detail.flow_summary?.source).toBe('alert_flow');
	expect(detail.flow_summary?.bytes_toserver).toBe(300);
	expect(detail.flow_summary?.bytes_toclient).toBe(700);
	expect(detail.flow_summary?.packets_toserver).toBe(3);
	expect(detail.flow_summary?.packets_toclient).toBe(7);
	expect(detail.flow_summary?.src_ip).toBe(FLOW_SRC);
	expect(detail.flow_summary?.dest_ip).toBe(FLOW_DST);
	expect(detail.flow_summary?.flow_state ?? null).toBeNull();
	expect(detail.flow_summary?.flow_end ?? null).toBeNull();

	await expect
		.poll(async () => {
			const audit = await fetchPayloadAudit(page, base);
			return audit
				.filter((item) => !auditBefore.has(item.id) && item.object_id === PAYLOAD_ALERT_ID)
				.map((item) => item.result);
		})
		.toEqual(['success']);
});

test('flow summary falls back to flows table, shows no-stats and flowless empty states', async ({
	page
}) => {
	test.setTimeout(150_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	// HIGH_ALERT has a seeded flows row and raw "{}": flow_record fallback.
	await page.goto(`${base}/alerts`);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const highDrawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
	const highFlow = highDrawer.getByTestId('alert-flow-summary');
	await expect(highFlow).toHaveAttribute('data-state', 'ready');
	await expect(highFlow).toContainText('上行 1.2 KiB · 8 包');
	await expect(highFlow).toContainText('下行 3.3 KiB · 12 包');
	await expect(highFlow).toContainText('已关闭');
	await expect(highFlow).toContainText(`发起方 ${HIGH_ALERT.srcIp} → 响应方 ${HIGH_ALERT.dstIp}`);
	await expect(highFlow).toContainText('按流首包方向');
	await expect(highFlow).toContainText('来源：流记录表');
	await expect(highDrawer.getByTestId('alert-flow-src-ip')).toHaveText(HIGH_ALERT.srcIp);
	await expect(highDrawer.getByTestId('alert-flow-src-port')).toHaveText(':40000');
	await expect(highDrawer.getByTestId('alert-flow-src-meta')).toHaveCount(0);
	await expect(highDrawer.getByTestId('alert-flow-dst-ip')).toHaveText(HIGH_ALERT.dstIp);
	await expect(highDrawer.getByTestId('alert-flow-dst-asset')).toContainText(
		`资产 ${HIGH_ALERT.dstAsset} · 资产组 ${HIGH_ALERT.assetGroup}`
	);
	await expect(highDrawer.getByTestId('alert-flow-ratio')).toHaveAttribute(
		'aria-label',
		/流字节比例：发往服务器 26%，发往客户端 74%/
	);
	const highResponse = await page.request.get(
		`${base}/api/v1/alerts/${HIGH_ALERT.alertId}?sensor_id=sensor-e2e`
	);
	const highDetail = (await highResponse.json()) as {
		flow_summary?: {
			source?: string;
			flow_state?: string;
			bytes_toserver?: number;
			bytes_toclient?: number;
			packets_toserver?: number;
			packets_toclient?: number;
			src_ip?: string;
			dest_ip?: string;
		};
	};
	expect(highDetail.flow_summary?.source).toBe('flow_record');
	expect(highDetail.flow_summary?.flow_state).toBe('closed');
	expect(highDetail.flow_summary?.bytes_toserver).toBe(1200);
	expect(highDetail.flow_summary?.bytes_toclient).toBe(3400);
	expect(highDetail.flow_summary?.packets_toserver).toBe(8);
	expect(highDetail.flow_summary?.packets_toclient).toBe(12);
	expect(highDetail.flow_summary?.src_ip).toBe(HIGH_ALERT.srcIp);
	expect(highDetail.flow_summary?.dest_ip).toBe(HIGH_ALERT.dstIp);
	await highDrawer.getByRole('button', { name: '关闭', exact: true }).click();

	// SCAN_ALERT has no raw flow and no flows row: no flow stats + old/no payload.
	const scanDrawer = await openDrawerFor(page, SCAN_ALERT.signatureZh);
	await expect(scanDrawer.getByTestId('alert-flow-summary')).toHaveAttribute(
		'data-state',
		'no-stats'
	);
	await expect(scanDrawer.getByTestId('alert-flow-summary')).toContainText('无流量统计');
	await expect(scanDrawer.getByTestId('alert-payload-empty')).toContainText(
		'升级前未开启采集'
	);
	await expect(scanDrawer.getByTestId('alert-payload-empty')).toContainText('触发报文无载荷');
	await expect(scanDrawer.getByTestId('alert-response-empty')).toContainText('无回包摘录');
	await scanDrawer.getByRole('button', { name: '关闭', exact: true }).click();

	// Behavior alert: flow_id=0, behavior evidence visible, payload empty reason,
	// no timeline window buttons and the flowless timeline notice.
	const timelineRequests: string[] = [];
	page.on('request', (request) => {
		if (request.url().includes(`/api/v1/alerts/${BEHAVIOR_ALERT_ID}/timeline`)) {
			timelineRequests.push(request.url());
		}
	});
	const behaviorDrawer = await openDrawerFor(page, BEHAVIOR_SIGNATURE);
	await expect(behaviorDrawer.getByTestId('alert-behavior-section')).toContainText('周期信标');
	await expect(behaviorDrawer.getByTestId('alert-flow-summary')).toHaveAttribute(
		'data-state',
		'no-flow'
	);
	await expect(behaviorDrawer.getByTestId('alert-flow-summary')).toContainText('无流记录');
	await expect(behaviorDrawer.getByTestId('alert-payload-empty')).toContainText(
		'行为/异常告警'
	);
	await expect(behaviorDrawer.getByTestId('alert-response-empty')).toContainText('无回包摘录');
	await selectAlertDrawerTab(behaviorDrawer, '时间线');
	await expect(behaviorDrawer.getByTestId('alert-timeline-no-flow')).toHaveText(
		'该告警没有关联流，无时间线'
	);
	await expect(
		behaviorDrawer.getByRole('group', { name: '时间线窗口' })
	).toHaveCount(0);
	await expect(behaviorDrawer.getByRole('button', { name: '5 分钟', exact: true })).toHaveCount(0);
	expect(timelineRequests, 'flowless timeline must not request /timeline').toEqual([]);
});

test('timeline renders structured entries, window switching, highlight and alert switching', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);
	const drawer = await openDrawerFor(page, PAYLOAD_SIGNATURE);
	await selectAlertDrawerTab(drawer, '时间线');

	const list = drawer.getByTestId('alert-timeline-list');
	await expect(list).toBeVisible();
	await expect(drawer.getByTestId('alert-timeline-mini')).toBeVisible();
	await expect(drawer.getByTestId('alert-timeline-counts')).toContainText('告警 2');
	await expect(drawer.getByTestId('alert-timeline-counts')).toContainText('DNS 1');
	const alertEntry = list
		.locator('[data-testid="alert-timeline-entry"][data-kind="alert"]')
		.filter({ hasText: PAYLOAD_SIGNATURE });
	await expect(alertEntry).toHaveAttribute('data-current', 'true');
	await expect(alertEntry).toContainText('当前告警');
	await expect(alertEntry).toContainText('分类：Web Application Attack');
	await expect(alertEntry).toContainText('动作：拦截');
	await expect(alertEntry).toContainText('协议：TCP/http');

	const flowEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="flow"]');
	await expect(flowEntry).toContainText('流 已关闭');
	await expect(flowEntry).toContainText('发往服务器 1.2 KiB / 8 包');
	await expect(flowEntry).toContainText('发往客户端 3.3 KiB / 12 包');

	const dnsEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="dns"]');
	await expect(dnsEntry).toContainText(`${DNS_QUERY}（A）`);
	await expect(dnsEntry).toContainText('类型 A');
	await expect(dnsEntry).toContainText('响应码 NOERROR');
	await expect(dnsEntry).toContainText('应答 192.0.2.1, 192.0.2.2');

	const httpEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="http"]');
	await expect(httpEntry).toContainText(
		`POST ${HTTP_HOSTNAME}/login?token=[REDACTED]&design=keep`
	);
	await expect(httpEntry).toContainText('状态码 200');
	await expect(httpEntry).toContainText('请求体 0 B');
	await expect(httpEntry).toContainText('响应体 0 B');

	// The preview shows five entries; expand to reveal the sixth (TLS).
	const expandTimeline = drawer.getByRole('button', { name: '展开其余 1 条', exact: true });
	await expect(expandTimeline).toBeVisible();
	await expandTimeline.click();
	const tlsEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="tls"]');
	await expect(tlsEntry).toContainText(TLS_SNI);
	await expect(tlsEntry).toContainText('版本 TLSv1.3');
	await expect(tlsEntry).toContainText('JA3 ja3-e2e');
	await expect(tlsEntry).toContainText('JA4 ja4-e2e');

	// Window buttons re-request the timeline with 300/3600/86400.
	const fiveMinuteResponse = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			url.pathname === `/api/v1/alerts/${PAYLOAD_ALERT_ID}/timeline` &&
			url.searchParams.get('window_seconds') === '300'
		);
	});
	await drawer.getByRole('button', { name: '5 分钟', exact: true }).click();
	expect((await fiveMinuteResponse).status()).toBe(200);
	await expect(drawer.getByRole('button', { name: '5 分钟', exact: true })).toHaveAttribute(
		'aria-pressed',
		'true'
	);
	const dayResponse = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			url.pathname === `/api/v1/alerts/${PAYLOAD_ALERT_ID}/timeline` &&
			url.searchParams.get('window_seconds') === '86400'
		);
	});
	await drawer.getByRole('button', { name: '24 小时', exact: true }).click();
	expect((await dayResponse).status()).toBe(200);
	await expect(drawer.getByRole('button', { name: '24 小时', exact: true })).toHaveAttribute(
		'aria-pressed',
		'true'
	);

	// Clicking another alert timeline entry switches the drawer and resets the tab.
	const secondEntryButton = list
		.locator('[data-testid="alert-timeline-entry"][data-kind="alert"]')
		.filter({ hasText: SECOND_SIGNATURE })
		.getByRole('button');
	await secondEntryButton.click();
	const nextDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(
		nextDrawer.getByRole('heading', { name: SECOND_SIGNATURE })
	).toBeVisible();
	await expect(
		nextDrawer.getByRole('tab', { name: '交互内容', exact: true })
	).toHaveAttribute('aria-selected', 'true');
});

test('timeline cross-day entry stacks date and time without overlapping the body at 320px', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 320, height: 700 });
	const state = readState();
	const base = state.auth.url;
	const crossDayTs = new Date(BASE_TIME.getTime() + 24 * 60 * 60 * 1000 + 3_000).toISOString();
	await page.route(`**/api/v1/alerts/${PAYLOAD_ALERT_ID}/timeline**`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				alert_id: PAYLOAD_ALERT_ID,
				sensor_id: 'sensor-e2e',
				flow_id: FLOW_ID,
				window_seconds: 3600,
				truncated: false,
				items: [
					{
						ts: BASE_TIME.toISOString(),
						kind: 'alert',
						flow_id: FLOW_ID,
						summary: '告警旧版摘要',
						alert_id: PAYLOAD_ALERT_ID,
						severity: 1
					},
					{
						ts: crossDayTs,
						kind: 'flow',
						flow_id: FLOW_ID,
						summary: '跨天流事件'
					}
				]
			})
		});
	});
	await loginAs(page, base, state.admin.username, state.admin.password);
	const drawer = await openDrawerFor(page, PAYLOAD_SIGNATURE);
	await selectAlertDrawerTab(drawer, '时间线');
	const list = drawer.getByTestId('alert-timeline-list');
	const alertEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="alert"]');
	await expect(alertEntry).toHaveAttribute('data-current', 'true');
	await expect(alertEntry).toContainText('当前告警');
	await expect(drawer.getByTestId('alert-timeline-counts')).toContainText('告警 1');
	await expect(drawer.getByTestId('alert-timeline-counts')).toContainText('流 1');
	await expect(drawer.getByTestId('alert-timeline-mini')).toBeVisible();

	const flowEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="flow"]');
	await expect(flowEntry).toContainText('跨天流事件');
	const timeCell = flowEntry.getByTestId('alert-timeline-time');
	await expect(timeCell).toContainText(/\d{4}-\d{2}-\d{2}/);
	await expect(timeCell).toContainText(/\d{2}:\d{2}:\d{2}/);
	const timeBox = await timeCell.boundingBox();
	const bodyBox = await flowEntry.getByTestId('alert-timeline-body').boundingBox();
	expect(timeBox && bodyBox).toBeTruthy();
	expect(timeBox!.x + timeBox!.width).toBeLessThanOrEqual(bodyBox!.x + 1);
	const overflow = await page.evaluate(() => {
		const dialog = document.querySelector<HTMLElement>('[role="dialog"][aria-label="告警详情"]');
		const scroller = dialog?.querySelector<HTMLElement>('.overflow-y-auto');
		return {
			scrollWidth: scroller?.scrollWidth ?? 0,
			clientWidth: scroller?.clientWidth ?? 0
		};
	});
	expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.clientWidth + 1);
});

test('timeline shows truncated notice and legacy summary fallback', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await page.route(`**/api/v1/alerts/${PAYLOAD_ALERT_ID}/timeline**`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				alert_id: PAYLOAD_ALERT_ID,
				sensor_id: 'sensor-e2e',
				flow_id: FLOW_ID,
				window_seconds: 3600,
				truncated: true,
				items: [
					{
						ts: BASE_TIME.toISOString(),
						kind: 'alert',
						flow_id: FLOW_ID,
						summary: '告警：旧版摘要',
						alert_id: PAYLOAD_ALERT_ID,
						severity: 2
					},
					{
						ts: new Date(BASE_TIME.getTime() + 1_000).toISOString(),
						kind: 'flow',
						flow_id: FLOW_ID,
						summary: '流 旧版摘要'
					}
				]
			})
		});
	});
	await loginAs(page, base, state.admin.username, state.admin.password);
	const drawer = await openDrawerFor(page, PAYLOAD_SIGNATURE);
	await selectAlertDrawerTab(drawer, '时间线');
	await expect(drawer.getByTestId('alert-timeline-truncated')).toHaveText(
		'较早记录已截断（每类最多 200 条）'
	);
	const list = drawer.getByTestId('alert-timeline-list');
	const alertEntry = list.locator('[data-testid="alert-timeline-entry"][data-kind="alert"]');
	await expect(alertEntry).toContainText('告警：旧版摘要');
	await expect(alertEntry).toContainText('高');
	await expect(alertEntry).toHaveAttribute('data-current', 'true');
	await expect(
		list.locator('[data-testid="alert-timeline-entry"][data-kind="flow"]')
	).toContainText('流 旧版摘要');
});
