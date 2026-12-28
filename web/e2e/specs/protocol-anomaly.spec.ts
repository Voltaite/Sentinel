import { expect, test, type Locator, type Page } from '@playwright/test';

import { deleteAlerts, insertAlert, type SeedAlert } from '../ch';
import {
	alertGroupRow,
	loginAs,
	openAlertFromGroup,
	revealRawAlertRow,
	selectAlertDrawerTab,
	selectSettingsGroup,
	waitForAlertRow
} from '../flows';
import { readState } from '../state';

const SIGNATURE = '协议异常：IPv4 报文截断';
const SIGNATURE_ID = 9_200_005;
const ANOMALY_ALERT_ID = '9007199254741501';
const NO_TUPLE_SIGNATURE = '协议异常：未知异常代码 250';
const NO_TUPLE_SIGNATURE_ID = 9_200_094;
const NO_TUPLE_ALERT_ID = '9007199254741502';
const SRC_IP = '10.0.0.151';
const DST_IP = '198.51.100.51';
const DST_PORT = 80;
const PROTO = 'TCP';

const RAW_ANOMALY = {
	timestamp: '2026-12-16T00:00:00.000000+0000',
	event_type: 'anomaly',
	anomaly: {
		type: 'decode',
		event: 'decoder.ipv4.trunc_pkt'
	}
};

const ANOMALY_ALERT: SeedAlert = {
	ts: new Date(Math.floor(Date.now() / 60_000) * 60_000 - 4 * 60_000 + 5_000),
	alertId: ANOMALY_ALERT_ID,
	flowId: '0',
	signature: SIGNATURE,
	signatureId: SIGNATURE_ID,
	eventType: 'protocol_anomaly',
	severity: 3,
	srcIp: SRC_IP,
	srcPort: 0,
	dstIp: DST_IP,
	dstPort: DST_PORT,
	proto: PROTO,
	appProto: '',
	category: '协议异常（解码层）',
	ruleSource: 'protocol_anomaly',
	action: 'allowed',
	tags: ['协议异常', '解码'],
	raw: JSON.stringify(RAW_ANOMALY)
};

const RAW_DESCRIPTION_ONLY = {
	timestamp: '2026-12-16T00:00:01.000000+0000',
	event_type: 'anomaly',
	anomaly: {
		type: 'unknown',
		code: 250,
		description: '仅错误码与描述的协议异常证据'
	}
};

const NO_TUPLE_ALERT: SeedAlert = {
	ts: new Date(Math.floor(Date.now() / 60_000) * 60_000 - 4 * 60_000 + 6_000),
	alertId: NO_TUPLE_ALERT_ID,
	flowId: '0',
	signature: NO_TUPLE_SIGNATURE,
	signatureId: NO_TUPLE_SIGNATURE_ID,
	eventType: 'protocol_anomaly',
	severity: 4,
	srcIp: '0.0.0.0',
	srcPort: 0,
	dstIp: '0.0.0.0',
	dstPort: 0,
	proto: '',
	appProto: '',
	category: '协议异常（未知层）',
	ruleSource: 'protocol_anomaly',
	action: 'allowed',
	tags: ['协议异常', '未知'],
	raw: JSON.stringify(RAW_DESCRIPTION_ONLY)
};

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
	{ name: 'et/open', pattern: /\bet\/open\b/i }
];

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
	{ name: 'auth_key/auth-key', source: 'auth[-_]?key' },
	{ name: 'storage_clickhouse', source: 'storage_clickhouse' },
	{ name: 'ingest_eve', source: 'ingest_eve' },
	{ name: 'rule_source', source: 'rule_source' },
	{ name: 'raw anomaly config key', source: 'anomaly[._]' }
];

interface AnomalyField {
	key: string;
	label: string;
	kind: 'check' | 'text';
	checked?: boolean;
	value?: string;
	placeholder?: string;
}

const DEFAULT_ANOMALY_IGNORE_EVENTS = [
	'APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION',
	'DETECT_PROTOCOL_ONLY_ONE_DIRECTION',
	'RESPONSE_HEADER_REPETITION',
	'APPLAYER_RESPONSE_HEADER_REPETITION',
	'WRONG_DIRECTION_FIRST_DATA',
	'APPLAYER_WRONG_DIRECTION_FIRST_DATA',
	'UNABLE_TO_MATCH_RESPONSE_TO_REQUEST',
	'APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST'
];

const ANOMALY_FIELDS: readonly AnomalyField[] = [
	{ key: 'anomaly_enabled', label: '启用协议异常告警', kind: 'check', checked: true },
	{ key: 'anomaly_decode_enabled', label: '收录解码层异常', kind: 'check', checked: false },
	{ key: 'anomaly_stream_enabled', label: '收录流层异常', kind: 'check', checked: false },
	{ key: 'anomaly_applayer_enabled', label: '收录应用层异常', kind: 'check', checked: true },
	{
		key: 'anomaly_ignore_events',
		label: '忽略的事件列表',
		kind: 'text',
		value: DEFAULT_ANOMALY_IGNORE_EVENTS.join(', '),
		placeholder: '留空表示不过滤；多个事件名用逗号或空格分隔'
	},
	{
		key: 'anomaly_dedupe_window_secs',
		label: '去重冷却窗口（秒）',
		kind: 'text',
		value: '300'
	},
	{
		key: 'anomaly_max_alerts_per_minute',
		label: '每分钟入库上限（条）',
		kind: 'text',
		value: '20'
	}
] as const;

test.beforeAll(async () => {
	const state = readState();
	await insertAlert(state.clickhouse, state.dbName, ANOMALY_ALERT);
	await insertAlert(state.clickhouse, state.dbName, NO_TUPLE_ALERT);
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, [ANOMALY_ALERT_ID, NO_TUPLE_ALERT_ID]);
});

function anomalyFieldTestId(key: string): string {
	return `setting-${key.replaceAll('_', '-')}`;
}

async function login(page: Page): Promise<string> {
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	return state.auth.url;
}

function groupItem(page: Page): Locator {
	return alertGroupRow(page, SIGNATURE).locator('xpath=ancestor::li[1]');
}

function evidenceValue(section: Locator, label: string): Locator {
	return section
		.locator('dt')
		.filter({ hasText: new RegExp(`^${label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`) })
		.first()
		.locator('xpath=following-sibling::dd[1]');
}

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
				const nodeParent = node.parentElement;
				let element = node.parentElement;
				while (element && element !== document.body) {
					if (skippedTags.has(element.tagName)) return NodeFilter.FILTER_REJECT;
					if (element.tagName === 'DETAILS' && !element.hasAttribute('open')) {
						const summary = Array.from(element.children).find(
							(child) => child.tagName === 'SUMMARY'
						);
						if (!(summary && nodeParent && summary.contains(nodeParent))) {
							return NodeFilter.FILTER_REJECT;
						}
					}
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

async function expectNoUpstreamNames(
	page: Page,
	context: string,
	expectedText?: string
): Promise<void> {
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

async function expectNoRawAttributes(page: Page, context: string): Promise<void> {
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
		`${context}: raw config key, internal field or upstream brand leaked in DOM attributes`
	).toEqual([]);
}

test('protocol anomaly alerts show the source badge, type and severity in the grouped list', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const base = await login(page);
	await page.goto(`${base}/alerts?src_ip=${encodeURIComponent(SRC_IP)}`);
	await waitForAlertRow(page, SIGNATURE);

	const row = alertGroupRow(page, SIGNATURE);
	const item = groupItem(page);
	await expect(row).toContainText('事件 ×1');
	await expect(row).toContainText('告警 1 条');
	await expect(row.locator('[data-column="protocol"]')).toHaveText(PROTO);

	const rule = item.locator('[data-testid="alert-group-rule"]').filter({ hasText: SIGNATURE }).first();
	await expect(rule).toBeVisible();
	await expect(rule.getByTestId('alert-signature-label')).toHaveText(SIGNATURE);
	await expect(rule.getByTestId('alert-group-rule-source')).toHaveText('协议异常检测');
	await expect(rule).toContainText('×1');

	await expectNoUpstreamNames(page, '/alerts protocol anomaly list', SIGNATURE);
	await expectNoRawAttributes(page, '/alerts protocol anomaly list');
	const itemHtml = await item.evaluate((element) => element.innerHTML);
	expect(itemHtml).not.toMatch(/rule_source|\bprotocol_anomaly\b/i);

	await row.click();
	await expect(row).toHaveAttribute('aria-expanded', 'true');
	const events = item.locator('button[data-testid="alert-group-event-row"]');
	await expect(events).toHaveCount(1);
	const eventRow = events.first();
	await expect(eventRow).toContainText(SIGNATURE);
	await expect(eventRow).toContainText('协议异常检测');
	await expect(eventRow).toContainText('协议异常');

	await eventRow.click();
	await expect(eventRow).toHaveAttribute('aria-expanded', 'true');
	const rawRow = eventRow
		.locator('xpath=ancestor::li[1]')
		.locator('button[data-testid="alert-group-alert-row"]')
		.first();
	await expect(rawRow).toBeVisible();
	await expect(rawRow).toContainText(SIGNATURE);
	await expect(rawRow.getByText('协议异常', { exact: true })).toBeVisible();
	await expect(rawRow.getByText('中', { exact: true })).toBeVisible();
});

test('event type protocol_anomaly filters to the protocol anomaly alert', async ({ page }) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const base = await login(page);
	await page.goto(`${base}/alerts?src_ip=${encodeURIComponent(SRC_IP)}`);
	await waitForAlertRow(page, SIGNATURE);

	await expect(page.locator('#alert-event-types option[value="protocol_anomaly"]')).toHaveText(
		'协议异常'
	);
	const filters = page
		.locator('section')
		.filter({ has: page.getByRole('heading', { name: '筛选', exact: true }) })
		.first();
	const eventTypeInput = filters
		.locator('label')
		.filter({ hasText: '事件类型' })
		.locator('input')
		.first();

	const responsePromise = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/alerts/groups' &&
			res.url().includes('event_type=protocol_anomaly') &&
			res.request().method() === 'GET'
	);
	await eventTypeInput.fill('protocol_anomaly');
	await eventTypeInput.press('Enter');
	expect((await responsePromise).status()).toBe(200);
	await expect
		.poll(() => new URL(page.url()).searchParams.get('event_type'))
		.toBe('protocol_anomaly');
	await expect(alertGroupRow(page, SIGNATURE)).toBeVisible();
	await expectNoUpstreamNames(page, '/alerts protocol anomaly filtered', SIGNATURE);
});

test('protocol anomaly drawer shows the evidence section and keeps the raw record viewable', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const base = await login(page);
	await page.goto(`${base}/alerts?src_ip=${encodeURIComponent(SRC_IP)}`);
	await waitForAlertRow(page, SIGNATURE);

	const drawer = await openAlertFromGroup(page, SIGNATURE);
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: SIGNATURE })).toBeVisible();
	// The backend already returns signature_zh identical to the Chinese signature.
	await expect(drawer.getByTestId('alert-signature-original')).toHaveCount(0);

	const section = drawer.getByTestId('alert-anomaly-section');
	await expect(section).toBeVisible();
	await expect(section.getByRole('heading', { name: '协议异常证据' })).toBeVisible();
	await expect(drawer.getByTestId('alert-payload-empty')).toContainText('行为/异常告警');
	await expect(section).toContainText('解码');
	await expect(section).toContainText('decoder.ipv4.trunc_pkt');
	await expect(section).not.toContainText('正在加载协议异常证据');

	await expect(evidenceValue(section, '异常类型')).toHaveText('解码');
	await expect(evidenceValue(section, '事件标识')).toHaveText('decoder.ipv4.trunc_pkt');
	await expect(section.locator('dt')).toHaveCount(2);

	const sectionText = await section.innerText();
	expect(sectionText).not.toMatch(/rule_source|app_proto|anomaly/i);
	const sectionHtml = await section.evaluate((element) => element.innerHTML);
	expect(sectionHtml).not.toMatch(/rule_source|app_proto/);
	await expectNoUpstreamNames(page, '/alerts protocol anomaly drawer', '协议异常证据');
	await expectNoRawAttributes(page, '/alerts protocol anomaly drawer');

	await selectAlertDrawerTab(drawer, '详情');
	const basicBox = await drawer.getByRole('heading', { name: '基本信息' }).boundingBox();
	const geoBox = await drawer.getByRole('heading', { name: '地理信息' }).boundingBox();
	const extendedBox = await drawer.getByRole('heading', { name: '扩展信息' }).boundingBox();
	expect(basicBox && geoBox && extendedBox).toBeTruthy();
	expect(basicBox!.y).toBeLessThan(geoBox!.y);
	expect(geoBox!.y).toBeLessThan(extendedBox!.y);

	const rawRecord = drawer
		.locator('pre')
		.filter({ hasText: '"event_type":"anomaly"' })
		.first();
	await expect(rawRecord).toBeVisible();
	await expect(rawRecord).toContainText('"decoder.ipv4.trunc_pkt"');
	await expect(rawRecord).not.toContainText('rule_source');
	await expectNoUpstreamNames(page, '/alerts protocol anomaly drawer raw');
});

test('alerts without a five-tuple show placeholders, omit profile links and keep sparse evidence', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const base = await login(page);
	await page.goto(`${base}/alerts?event_type=protocol_anomaly`);
	await waitForAlertRow(page, NO_TUPLE_SIGNATURE);

	const groupRow = alertGroupRow(page, NO_TUPLE_SIGNATURE);
	const groupItem = groupRow.locator('xpath=ancestor::li[1]');
	await expect(groupItem.locator('[data-column="endpoints"]')).toContainText('—');
	await expect(groupItem.locator('[data-column="endpoints"]')).not.toContainText('0.0.0.0');
	await expect(groupItem).not.toContainText(':::0');

	const rawRow = await revealRawAlertRow(page, NO_TUPLE_SIGNATURE);
	await expect(rawRow).not.toContainText(':::0');
	await expect(rawRow).not.toContainText('0.0.0.0:0');
	await expect(rawRow).toContainText('—');

	await rawRow.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: NO_TUPLE_SIGNATURE })).toBeVisible();
	await expect(drawer.getByTestId('alert-signature-original')).toHaveCount(0);
	await expect(drawer).not.toContainText(':::0');
	await expect(drawer).not.toContainText('0.0.0.0:0');

	await selectAlertDrawerTab(drawer, '详情');
	const geo = drawer.getByTestId('alert-geo-section');
	await expect(geo.getByTestId('alert-geo-src-ip')).toHaveText('—');
	await expect(geo.getByTestId('alert-geo-dst-ip')).toHaveText('—');
	await expect(geo.getByTestId('alert-src-ip-profile')).toHaveCount(0);
	await expect(geo.getByTestId('alert-dst-ip-profile')).toHaveCount(0);
	await expect(geo).toContainText('无可用地理信息');
	await expect(geo).not.toContainText('0.0.0.0');
	await expect(geo.locator('a')).toHaveCount(0);

	await selectAlertDrawerTab(drawer, '交互内容');
	const section = drawer.getByTestId('alert-anomaly-section');
	await expect(section).toBeVisible();
	await expect(section.getByRole('heading', { name: '协议异常证据' })).toBeVisible();
	await expect(evidenceValue(section, '异常类型')).toHaveText('未知');
	await expect(evidenceValue(section, '事件标识')).toHaveText('—');
	await expect(evidenceValue(section, '错误码')).toHaveText('250');
	await expect(evidenceValue(section, '描述')).toHaveText('仅错误码与描述的协议异常证据');
	await expect(section.locator('dt')).toHaveCount(4);
	await expect(section).not.toContainText('触发层级');
	await expect(section).not.toContainText('应用协议');
	await expectNoUpstreamNames(page, '/alerts protocol anomaly no-tuple drawer', '协议异常证据');
	await expectNoRawAttributes(page, '/alerts protocol anomaly no-tuple drawer');
});

test('settings anomaly group shows all 7 fields with defaults and restart help', async ({ page }) => {
	test.setTimeout(180_000);
	const base = await login(page);
	const writes: string[] = [];
	page.on('request', (request) => {
		if (!['PATCH', 'POST', 'PUT', 'DELETE'].includes(request.method())) return;
		const url = new URL(request.url());
		if (
			url.pathname.startsWith('/api/v1/settings') ||
			url.pathname.startsWith('/api/v1/system/')
		) {
			writes.push(`${request.method()} ${url.pathname}`);
		}
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(page.getByText('正在加载系统配置…')).toHaveCount(0);

	await selectSettingsGroup(page, '协议异常');
	const panel = page.locator('[role="tabpanel"][aria-label="协议异常"]');
	await expect(panel).toBeVisible();
	await expect(panel.getByRole('heading', { name: '协议异常' })).toBeVisible();
	await expect(panel).toContainText('协议异常告警开关、分层收录、忽略事件与告警去重限流');
	await expect(panel.locator('[data-testid^="setting-anomaly-"]')).toHaveCount(7);

	for (const field of ANOMALY_FIELDS) {
		const container = panel.getByTestId(anomalyFieldTestId(field.key));
		await expect(container, field.key).toBeVisible();
		await expect(container, field.key).toContainText(field.label);
		await expect(container, field.key).toContainText('重启');
		if (field.kind === 'check') {
			const checkbox = container.locator('input[type="checkbox"]');
			if (field.checked) await expect(checkbox, field.key).toBeChecked();
			else await expect(checkbox, field.key).not.toBeChecked();
		} else {
			const input = container.locator('input');
			await expect(input, field.key).toHaveValue(field.value ?? '');
			if (field.placeholder) {
				await expect(input, field.key).toHaveAttribute('placeholder', field.placeholder);
			}
		}
	}

	await expect(page.getByText('没有待保存更改').first()).toBeVisible();
	expect(writes, 'settings/system write requests while only inspecting the form').toEqual([]);

	await expectNoUpstreamNames(page, '/settings anomaly', '协议异常');
	await expectNoRawAttributes(page, '/settings anomaly');
	const panelText = await panel.innerText();
	expect(panelText).not.toMatch(/anomaly[._]|rule_source/i);
});
