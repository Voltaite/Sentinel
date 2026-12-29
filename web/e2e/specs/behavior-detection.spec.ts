import fs from 'node:fs';
import path from 'node:path';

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

const SIGNATURE = '行为检测：周期性信标通信';
const SIGNATURE_ID = 9_100_001;
const BEHAVIOR_ALERT_ID = '9007199254741301';
const SRC_IP = '10.0.0.91';
const DST_IP = '198.51.100.20';
const DST_PORT = 443;
const PROTO = 'TCP';
const SUMMARY = '主机 10.0.0.91 存在周期性信标通信，连接间隔中位数 30 秒，抖动 5%';
const RAW_BEHAVIOR = {
	event_type: 'behavior',
	behavior: {
		model: 'beacon',
		model_name: '周期信标',
		confidence: 0.78,
		score: 78,
		summary: SUMMARY,
		window_start: '2026-12-16T00:00:00Z',
		window_end: '2026-12-16T01:00:00Z',
		evidence: {
			connections: 24,
			duration_secs: 720,
			interval_median_secs: 30,
			interval_stddev_secs: 1.5,
			jitter: 0.05,
			bytes_toserver: 2048,
			bytes_toclient: 4096,
			domain: 'beacon.example.test',
			dest_ip: DST_IP,
			dest_port: 443,
			proto: 'tcp'
		}
	}
};

const BEHAVIOR_ALERT: SeedAlert = {
	ts: new Date(Math.floor(Date.now() / 60_000) * 60_000 - 4 * 60_000 + 5_000),
	alertId: BEHAVIOR_ALERT_ID,
	flowId: '0',
	signature: SIGNATURE,
	signatureId: SIGNATURE_ID,
	eventType: 'behavior',
	severity: 3,
	srcIp: SRC_IP,
	srcPort: 0,
	dstIp: DST_IP,
	dstPort: DST_PORT,
	proto: PROTO,
	appProto: '',
	category: '行为检测',
	ruleSource: 'behavior',
	action: 'allowed',
	tags: ['行为检测', '周期信标'],
	raw: JSON.stringify(RAW_BEHAVIOR)
};

const NEW_DOMAIN_SIGNATURE = '行为检测：新增域名';
const NEW_DOMAIN_SIGNATURE_ID = 9_100_007;
const NEW_DOMAIN_ALERT_ID = '9007199254741302';
const NEW_DOMAIN_SRC_IP = '10.0.0.92';
const NEW_DOMAIN_DST_IP = '198.51.100.21';
const NEW_DOMAIN_SUMMARY = '内网主机首次查询域名 new.example.test，窗口内 12 次查询，涉及 2 个内网主机';
const RAW_NEW_DOMAIN = {
	event_type: 'behavior_new_domain',
	behavior: {
		model: 'new_domain',
		model_name: '新增域名',
		confidence: 0.72,
		score: 72,
		summary: NEW_DOMAIN_SUMMARY,
		window_start: '2026-12-16T00:00:00Z',
		window_end: '2026-12-16T01:00:00Z',
		evidence: {
			domain: 'new.example.test',
			queries: 12,
			hosts: 2,
			sample_hosts: ['10.0.0.91', '10.0.0.92'],
			first_seen: '2026-12-16T02:00:00Z'
		}
	}
};

const NEW_DOMAIN_ALERT: SeedAlert = {
	ts: new Date(Math.floor(Date.now() / 60_000) * 60_000 - 4 * 60_000 + 6_000),
	alertId: NEW_DOMAIN_ALERT_ID,
	flowId: '0',
	signature: NEW_DOMAIN_SIGNATURE,
	signatureId: NEW_DOMAIN_SIGNATURE_ID,
	eventType: 'behavior_new_domain',
	severity: 3,
	srcIp: NEW_DOMAIN_SRC_IP,
	srcPort: 0,
	dstIp: NEW_DOMAIN_DST_IP,
	dstPort: 443,
	proto: 'TCP',
	appProto: '',
	category: '行为检测',
	ruleSource: 'behavior',
	action: 'allowed',
	tags: ['行为检测', '新增域名'],
	raw: JSON.stringify(RAW_NEW_DOMAIN)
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
	{ name: 'raw behavior config key', source: 'behavior[._]' }
];

interface BehaviorField {
	key: string;
	label: string;
	kind: 'check' | 'text';
	checked?: boolean;
	value?: string;
}

const BEHAVIOR_FIELDS: readonly BehaviorField[] = [
	{ key: 'behavior_enabled', label: '启用行为检测', kind: 'check', checked: false },
	{ key: 'behavior_interval_secs', label: '行为分析周期（秒）', kind: 'text', value: '300' },
	{ key: 'behavior_lookback_secs', label: '行为分析回溯窗口（秒）', kind: 'text', value: '3600' },
	{ key: 'behavior_cooldown_secs', label: '行为告警冷却时间（秒）', kind: 'text', value: '21600' },
	{
		key: 'behavior_query_timeout_ms',
		label: '行为分析查询超时（毫秒）',
		kind: 'text',
		value: '10000'
	},
	{
		key: 'behavior_max_alerts_per_run',
		label: '单次分析最多告警数',
		kind: 'text',
		value: '100'
	},
	{
		key: 'behavior_beacon_enabled',
		label: '启用周期信标检测',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_beacon_min_connections',
		label: '信标检测最少连接数',
		kind: 'text',
		value: '12'
	},
	{
		key: 'behavior_beacon_max_jitter',
		label: '信标检测最大抖动比例',
		kind: 'text',
		value: '0.25'
	},
	{
		key: 'behavior_dns_tunnel_enabled',
		label: '启用 DNS 隧道检测',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_dns_tunnel_min_queries',
		label: 'DNS 隧道检测最少查询数',
		kind: 'text',
		value: '20'
	},
	{
		key: 'behavior_dns_tunnel_min_entropy',
		label: 'DNS 隧道检测最小熵值',
		kind: 'text',
		value: '3.5'
	},
	{
		key: 'behavior_mining_enabled',
		label: '启用疑似挖矿检测',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_mining_min_connections',
		label: '挖矿检测最少连接数',
		kind: 'text',
		value: '5'
	},
	{
		key: 'behavior_discovery_scan_enabled',
		label: '启用内网发现与端口扫描检测',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_scan_min_ports',
		label: '端口扫描最少端口数',
		kind: 'text',
		value: '15'
	},
	{
		key: 'behavior_scan_min_hosts',
		label: '扫描检测最少主机数',
		kind: 'text',
		value: '10'
	},
	{
		key: 'behavior_scan_window_secs',
		label: '扫描检测时间窗口（秒）',
		kind: 'text',
		value: '60'
	},
	{
		key: 'behavior_new_domain_enabled',
		label: '新增域名基线',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_new_asn_enabled',
		label: '新增外联 ASN 基线',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_new_fingerprint_enabled',
		label: '新增 TLS 指纹基线',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_self_signed_enabled',
		label: '自签证书检测',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_exfil_enabled',
		label: '长连接大流量外传检测',
		kind: 'check',
		checked: true
	},
	{
		key: 'behavior_exfil_min_duration_secs',
		label: '外传最小持续时间（秒）',
		kind: 'text',
		value: '1800'
	},
	{
		key: 'behavior_exfil_min_bytes',
		label: '外传最小上行字节数',
		kind: 'text',
		value: '104857600'
	},
	{
		key: 'behavior_exfil_min_ratio',
		label: '外传最小出站占比',
		kind: 'text',
		value: '0.8'
	},
	{
		key: 'behavior_baseline_seed_window_secs',
		label: '基线冷启动播种窗口（秒）',
		kind: 'text',
		value: '86400'
	}
] as const;

test.beforeAll(async () => {
	const state = readState();
	await insertAlert(state.clickhouse, state.dbName, BEHAVIOR_ALERT);
	await insertAlert(state.clickhouse, state.dbName, NEW_DOMAIN_ALERT);
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, [BEHAVIOR_ALERT_ID, NEW_DOMAIN_ALERT_ID]);
});

function behaviorFieldTestId(key: string): string {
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

async function settleLayout(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

test('behavior alerts show the rule badge, Chinese signature, protocol and event type in the grouped list', async ({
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
	await expect(rule.getByTestId('alert-group-rule-source')).toHaveText('行为检测规则');
	await expect(rule).toContainText('×1');

	// No raw source key or upstream brand in the visible list or DOM attributes.
	await expectNoUpstreamNames(page, '/alerts behavior list', SIGNATURE);
	await expectNoRawAttributes(page, '/alerts behavior list');
	const itemHtml = await item.evaluate((element) => element.innerHTML);
	expect(itemHtml).not.toMatch(/rule_source|\bbehavior\b/i);

	// Expand the group and its single fixed 60-second event.
	await row.click();
	await expect(row).toHaveAttribute('aria-expanded', 'true');
	const events = item.locator('button[data-testid="alert-group-event-row"]');
	await expect(events).toHaveCount(1);
	const eventRow = events.first();
	await expect(eventRow).toContainText(SIGNATURE);
	await expect(eventRow).toContainText('行为检测规则');
	await expect(eventRow).toContainText('×1');

	await eventRow.click();
	await expect(eventRow).toHaveAttribute('aria-expanded', 'true');
	const rawRow = eventRow
		.locator('xpath=ancestor::li[1]')
		.locator('button[data-testid="alert-group-alert-row"]')
		.first();
	await expect(rawRow).toBeVisible();
	await expect(rawRow).toContainText(SIGNATURE);
	await expect(rawRow).toContainText('行为检测');
	await expect(rawRow).toContainText(PROTO);
});

test('behavior alert drawer loads the evidence section and keeps the raw record viewable', async ({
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

	const section = drawer.getByTestId('alert-behavior-section');
	await expect(section).toBeVisible();
	await expect(drawer.getByTestId('alert-payload-empty')).toContainText('行为/异常告警');
	await expect(section.getByRole('heading', { name: '行为检测证据' })).toBeVisible();
	await expect(section).toContainText('周期信标');
	await expect(section).not.toContainText('正在加载行为检测证据');

	await expect(evidenceValue(section, '模型')).toHaveText('周期信标');
	await expect(evidenceValue(section, '置信度')).toHaveText('78%');
	await expect(evidenceValue(section, '评分')).toHaveText('78');
	await expect(evidenceValue(section, '分析窗口')).toHaveText(
		'2026-12-16 08:00:00 至 2026-12-16 09:00:00'
	);
	await expect(section).toContainText(SUMMARY);
	const entriesDetails = section.locator('details');
	await expect(entriesDetails).toHaveCount(1);
	await expect(entriesDetails).not.toHaveAttribute('open', '');
	await expect(entriesDetails.locator('summary')).toContainText('查看全部');
	await expect(evidenceValue(section, '连接数')).not.toBeVisible();
	await entriesDetails.locator('summary').click();
	await expect(entriesDetails).toHaveAttribute('open', '');
	await expect(evidenceValue(section, '连接数')).toHaveText('24');
	await expect(evidenceValue(section, '持续时长')).toHaveText('720 秒');
	await expect(evidenceValue(section, '连接间隔中位数')).toHaveText('30 秒');
	await expect(evidenceValue(section, '连接间隔标准差')).toHaveText('1.5 秒');
	await expect(evidenceValue(section, '间隔抖动')).toHaveText('5%');
	await expect(evidenceValue(section, '上行字节数')).toHaveText('2.0 KiB');
	await expect(evidenceValue(section, '下行字节数')).toHaveText('4.0 KiB');
	await expect(evidenceValue(section, '域名')).toHaveText('beacon.example.test');
	await expect(evidenceValue(section, '目的 IP')).toHaveText(DST_IP);
	await expect(evidenceValue(section, '目的端口')).toHaveText('443');
	await expect(evidenceValue(section, '协议')).toHaveText('TCP');

	// The evidence section is customer-readable: no internal evidence keys,
	// rule_source field, upstream names or raw source attributes.
	const sectionText = await section.innerText();
	expect(sectionText).not.toMatch(
		/connections|duration_secs|interval_median_secs|interval_stddev_secs|jitter|bytes_toserver|bytes_toclient|base_domain|dest_port|dest_ip|rule_source/i
	);
	const sectionHtml = await section.evaluate((element) => element.innerHTML);
	expect(sectionHtml).not.toMatch(/rule_source|connections|duration_secs|data-rule-source/i);
	await expectNoUpstreamNames(page, '/alerts behavior drawer', '行为检测证据');
	await expectNoRawAttributes(page, '/alerts behavior drawer');

	// Basic info and geo live in the detail tab, still ordered before extended fields.
	await selectAlertDrawerTab(drawer, '详情');
	const basicBox = await drawer.getByRole('heading', { name: '基本信息' }).boundingBox();
	const geoBox = await drawer.getByRole('heading', { name: '地理信息' }).boundingBox();
	const extendedBox = await drawer.getByRole('heading', { name: '扩展信息' }).boundingBox();
	expect(basicBox && geoBox && extendedBox).toBeTruthy();
	expect(basicBox!.y).toBeLessThan(geoBox!.y);
	expect(geoBox!.y).toBeLessThan(extendedBox!.y);

	// The raw record stays available and contains the behavior payload.
	const rawRecord = drawer
		.locator('pre')
		.filter({ hasText: '"event_type":"behavior"' })
		.first();
	await expect(rawRecord).toBeVisible();
	await expect(rawRecord).toContainText('"model_name":"周期信标"');
	await expect(rawRecord).toContainText('"connections":24');
	await expect(rawRecord).not.toContainText('rule_source');
	await expectNoUpstreamNames(page, '/alerts behavior drawer raw');
});

test('new-domain behavior alerts show the Chinese event type and baseline evidence', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	const base = await login(page);
	await page.goto(`${base}/alerts?src_ip=${encodeURIComponent(NEW_DOMAIN_SRC_IP)}`);
	await waitForAlertRow(page, NEW_DOMAIN_SIGNATURE);

	const rawRow = await revealRawAlertRow(page, NEW_DOMAIN_SIGNATURE);
	await expect(rawRow).toContainText(NEW_DOMAIN_SIGNATURE);
	await expect(rawRow).toContainText('新增域名');
	await expect(rawRow).toContainText('TCP');
	await expect(rawRow).not.toContainText('behavior_new_domain');

	await rawRow.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: NEW_DOMAIN_SIGNATURE })).toBeVisible();
	const section = drawer.getByTestId('alert-behavior-section');
	await expect(section).toBeVisible();
	await expect(evidenceValue(section, '模型')).toHaveText('新增域名');
	const newDomainDetails = section.locator('details');
	await expect(newDomainDetails).not.toHaveAttribute('open', '');
	await newDomainDetails.locator('summary').click();
	await expect(newDomainDetails).toHaveAttribute('open', '');
	await expect(evidenceValue(section, '域名')).toHaveText('new.example.test');
	await expect(evidenceValue(section, '查询次数')).toHaveText('12');
	await expect(evidenceValue(section, '涉及主机')).toHaveText('2 台主机');
	await expect(evidenceValue(section, '示例主机')).toHaveText('10.0.0.91、10.0.0.92');
	await expect(evidenceValue(section, '首次发现时间')).toHaveText('2026-12-16 10:00:00');
	await expect(section).toContainText(NEW_DOMAIN_SUMMARY);
	const sectionText = await section.innerText();
	expect(sectionText).not.toMatch(/sample_hosts|first_seen|rule_source/i);
	await expectNoUpstreamNames(page, '/alerts new-domain behavior drawer', '行为检测证据');
});

test('settings behavior group shows all 27 fields with defaults and behavior disabled', async ({
	page
}) => {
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

	await selectSettingsGroup(page, '行为检测');
	const panel = page.locator('[role="tabpanel"][aria-label="行为检测"]');
	await expect(panel).toBeVisible();
	await expect(panel.getByRole('heading', { name: '行为检测' })).toBeVisible();
	await expect(panel).toContainText('周期行为分析总开关、检测模型阈值与告警冷却');
	await expect(panel.locator('[data-testid^="setting-behavior-"]')).toHaveCount(27);

	for (const field of BEHAVIOR_FIELDS) {
		const container = panel.getByTestId(behaviorFieldTestId(field.key));
		await expect(container, field.key).toBeVisible();
		await expect(container, field.key).toContainText(field.label);
		if (field.kind === 'check') {
			const checkbox = container.locator('input[type="checkbox"]');
			if (field.checked) await expect(checkbox, field.key).toBeChecked();
			else await expect(checkbox, field.key).not.toBeChecked();
			await expect(container, field.key).toContainText('重启');
		} else {
			const input = container.locator('input');
			await expect(input, field.key).toHaveValue(field.value ?? '');
			await expect(container, field.key).toContainText('重启');
		}
	}

	// behavior.enabled defaults to false and the form is clean: nothing is
	// staged and no settings/system write request is sent by this test.
	const enabledField = panel.getByTestId('setting-behavior-enabled');
	await expect(enabledField.locator('input[type="checkbox"]')).not.toBeChecked();
	await expect(page.getByText('没有待保存更改').first()).toBeVisible();
	expect(writes, 'settings/system write requests while only inspecting the form').toEqual([]);

	await expectNoUpstreamNames(page, '/settings behavior', '行为检测');
	await expectNoRawAttributes(page, '/settings behavior');
	const panelText = await panel.innerText();
	expect(panelText).not.toMatch(/behavior[._]|rule_source/i);
});

const SHOTS_DIR = process.env.SENTINEL_BEHAVIOR_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture behavior detection alert list, evidence drawer and settings screenshots', async ({
		page
	}) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const base = await login(page);
		const files: string[] = [];
		const shot = async (name: string): Promise<void> => {
			const filePath = path.join(SHOTS_DIR, name);
			await settleLayout(page);
			await page.screenshot({ path: filePath, fullPage: false });
			console.log(`[behavior-shots] ${filePath}`);
			files.push(name);
		};
		const ensureTheme = async (theme: 'dark' | 'light'): Promise<void> => {
			const html = page.locator('html');
			if ((await html.getAttribute('data-theme')) === theme) return;
			const label =
				theme === 'light'
					? '当前为深色主题，切换到浅色主题'
					: '当前为浅色主题，切换到深色主题';
			await page.getByRole('button', { name: label }).click();
			await expect(html).toHaveAttribute('data-theme', theme);
		};

		for (const theme of ['dark', 'light'] as const) {
			await page.setViewportSize({ width: 1440, height: 900 });
			await page.goto(`${base}/alerts?src_ip=${encodeURIComponent(SRC_IP)}`);
			await waitForAlertRow(page, SIGNATURE);
			await ensureTheme(theme);
			await expect(alertGroupRow(page, SIGNATURE)).toBeVisible();
			await shot(`behavior-alerts-${theme}-1440x900.png`);

			const drawer = await openAlertFromGroup(page, SIGNATURE);
			const section = drawer.getByTestId('alert-behavior-section');
			await expect(section).toBeVisible();
			await expect(evidenceValue(section, '模型')).toHaveText('周期信标');
			await section.getByRole('heading', { name: '行为检测证据' }).evaluate((element) => {
				const scroller = element.closest('.overflow-y-auto');
				if (!scroller) return;
				const top = element.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
				scroller.scrollTop = Math.max(0, scroller.scrollTop + top - 8);
			});
			await shot(`behavior-alert-detail-${theme}-1440x900.png`);
			await drawer.getByRole('button', { name: '关闭', exact: true }).click();
			await expect(drawer).toHaveCount(0);

			await page.goto(`${base}/settings`);
			await expect(page.getByTestId('settings-page')).toBeVisible();
			await expect(page.getByText('正在加载系统配置…')).toHaveCount(0);
			await selectSettingsGroup(page, '行为检测');
			const panel = page.locator('[role="tabpanel"][aria-label="行为检测"]');
			await expect(panel).toBeVisible();
			await expect(panel.getByTestId('setting-behavior-enabled')).toBeVisible();
			await ensureTheme(theme);
			await shot(`behavior-settings-${theme}-1440x900.png`);
		}

		for (const name of files) {
			const filePath = path.join(SHOTS_DIR, name);
			expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
			expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
		}
	});
}
