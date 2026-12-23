import { expect, test, type Page } from '@playwright/test';

import { deleteAlerts, insertAlert, type SeedAlert } from '../ch';
import { loginAs, selectSettingsTab, waitForAlertRow } from '../flows';
import { readState } from '../state';

const TRANSLATED = {
	alertId: '9007199254741201',
	flowId: '7234567890123456781',
	signatureId: 2013926,
	signature: 'ET INFO HTTP traffic on port 443 (POST)',
	signatureZh: 'ET 信息 443 端口上的 HTTP 通信（POST）',
	category: 'Misc activity',
	categoryZh: '杂项活动',
	ruleSource: 'et/open',
	ruleSourceZh: '通用威胁检测规则'
} as const;

const TEMPLATE = {
	alertId: '9007199254741203',
	flowId: '7234567890123456783',
	signatureId: 92024574,
	signature: 'ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)',
	cleaned: 'NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)',
	signatureZh: '恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）',
	category: 'Misc activity',
	categoryZh: '杂项活动',
	ruleSource: 'abuse.ch/threatfox',
	ruleSourceZh: '恶意软件情报规则',
	raw: JSON.stringify({
		event_type: 'alert',
		alert: {
			action: 'allowed',
			signature_id: 92024574,
			signature:
				'ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)',
			category: 'Misc activity'
		},
		rule_source: 'abuse.ch/threatfox',
		scanner_source: 'ipsum',
		source_url: 'https://urlhaus.abuse.ch/downloads/a'
	})
} as const;

const UNMATCHED_BRANDED = {
	alertId: '9007199254741204',
	flowId: '7234567890123456784',
	signatureId: 92024575,
	signature: 'ThreatFox unknown action (domain - confidence level: 50%)',
	cleaned: 'unknown action (domain - confidence level: 50%)',
	category: 'Misc activity',
	categoryZh: '杂项活动',
	ruleSource: 'abuse.ch/threatfox',
	ruleSourceZh: '恶意软件情报规则'
} as const;

const UNMAPPED = {
	alertId: '9007199254741202',
	flowId: '7234567890123456782',
	signatureId: 2088001,
	signature: 'E2E Unmapped Signature Probe',
	category: 'Misc activity',
	categoryZh: '杂项活动',
	ruleSource: 'local',
	ruleSourceZh: '本地自定义规则'
} as const;

const ALL_ALERT_IDS = [
	TRANSLATED.alertId,
	TEMPLATE.alertId,
	UNMATCHED_BRANDED.alertId,
	UNMAPPED.alertId
];

const FORBIDDEN_SOURCE =
	'suricata|clickhouse|(^|[^a-z0-9])eve([^a-z0-9]|$)|(^|[^a-z0-9])et\\s+open([^a-z0-9]|$)|emerging\\s*threats|abuse\\.ch|sslbl|threatfox|urlhaus|feodo|ipsum|maxmind|geolite|db-?ip|(^|[^a-z0-9])et/open([^a-z0-9]|$)';

function makeAlert(
	alertId: string,
	flowId: string,
	offsetMs: number,
	signature: string,
	signatureId: number,
	category: string,
	ruleSource: string,
	raw?: string
): SeedAlert {
	return {
		ts: new Date(Date.now() - offsetMs),
		alertId,
		flowId,
		signature,
		signatureId,
		eventType: 'network_attack',
		severity: 2,
		srcIp: '10.0.0.51',
		srcPort: 41000,
		dstIp: '10.0.0.61',
		dstPort: 443,
		proto: 'TCP',
		appProto: 'http',
		category,
		ruleSource,
		raw
	};
}

test.beforeAll(async () => {
	const state = readState();
	for (const [alert, offset] of [
		[TRANSLATED, 40_000],
		[UNMAPPED, 30_000],
		[TEMPLATE, 20_000],
		[UNMATCHED_BRANDED, 10_000]
	] as const) {
		await insertAlert(
			state.clickhouse,
			state.dbName,
			makeAlert(
				alert.alertId,
				alert.flowId,
				offset,
				alert.signature,
				alert.signatureId,
				alert.category,
				alert.ruleSource,
				'raw' in alert ? alert.raw : undefined
			)
		);
	}
});

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, ALL_ALERT_IDS);
});

async function gotoAlerts(page: Page): Promise<string> {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);
	await waitForAlertRow(page, TRANSLATED.signatureZh);
	return base;
}

function alertRow(page: Page, text: string) {
	return page.locator('main li').filter({ hasText: text }).first();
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

async function expectNoBrandLeak(page: Page, context: string): Promise<void> {
	const source = FORBIDDEN_SOURCE;
	const visible = await visibleTextOutsideFooter(page);
	expect(visible, `${context}: customer-visible text must not contain upstream brand names`).not.toMatch(
		new RegExp(source, 'i')
	);
	const attributeLeaks = await page.evaluate((patternSource) => {
		const regex = new RegExp(patternSource, 'i');
		const relevant = (name: string): boolean =>
			['id', 'name', 'for', 'title', 'placeholder'].includes(name) ||
			name.startsWith('data-') ||
			name.startsWith('aria-');
		const leaks: string[] = [];
		for (const element of Array.from(document.querySelectorAll('body *'))) {
			if (element.closest('footer, style, script, noscript, template')) continue;
			for (const attr of Array.from(element.attributes)) {
				if (!relevant(attr.name)) continue;
				if (regex.test(attr.name) || regex.test(attr.value)) {
					leaks.push(
						`${element.tagName.toLowerCase()} ${attr.name}="${attr.value}"`
					);
				}
			}
		}
		return leaks;
	}, source);
	expect(attributeLeaks, `${context}: DOM attributes must not contain upstream brand names`).toEqual(
		[]
	);
}

test('alert list shows Chinese labels with debranded originals, and untranslated rows keep metadata', async ({
	page
}) => {
	test.setTimeout(120_000);
	await gotoAlerts(page);

	const translatedRow = alertRow(page, TRANSLATED.signatureZh);
	await expect(translatedRow).toBeVisible();
	const label = translatedRow.getByTestId('alert-signature-label');
	await expect(label).toHaveText(TRANSLATED.signatureZh);
	await expect(label).toHaveAttribute(
		'title',
		`${TRANSLATED.signatureZh} · ${TRANSLATED.signature}`
	);
	await expect(translatedRow.getByTestId('alert-signature-meta')).toHaveCount(0);
	await expect(translatedRow.locator('input[type="checkbox"]')).toHaveAttribute(
		'aria-label',
		`选择告警 ${TRANSLATED.signatureZh}`
	);

	const templateRow = alertRow(page, TEMPLATE.signatureZh);
	await expect(templateRow).toBeVisible();
	const templateLabel = templateRow.getByTestId('alert-signature-label');
	await expect(templateLabel).toHaveText(TEMPLATE.signatureZh);
	await expect(templateLabel).toHaveAttribute('title', `${TEMPLATE.signatureZh} · ${TEMPLATE.cleaned}`);
	await expect(templateRow.getByTestId('alert-signature-meta')).toHaveCount(0);
	await expect(templateRow.locator('input[type="checkbox"]')).toHaveAttribute(
		'aria-label',
		`选择告警 ${TEMPLATE.signatureZh}`
	);

	const brandedRow = alertRow(page, UNMATCHED_BRANDED.cleaned);
	await expect(brandedRow).toBeVisible();
	const brandedLabel = brandedRow.getByTestId('alert-signature-label');
	await expect(brandedLabel).toHaveText(UNMATCHED_BRANDED.cleaned);
	await expect(brandedLabel).toHaveAttribute('title', UNMATCHED_BRANDED.cleaned);
	await expect(brandedRow.getByTestId('alert-signature-meta')).toHaveText(
		`${UNMATCHED_BRANDED.categoryZh} · ${UNMATCHED_BRANDED.ruleSourceZh}`
	);
	await expect(brandedRow.locator('input[type="checkbox"]')).toHaveAttribute(
		'aria-label',
		`选择告警 ${UNMATCHED_BRANDED.cleaned}`
	);

	const untranslatedRow = alertRow(page, UNMAPPED.signature);
	await expect(untranslatedRow).toBeVisible();
	const untranslatedLabel = untranslatedRow.getByTestId('alert-signature-label');
	await expect(untranslatedLabel).toHaveText(UNMAPPED.signature);
	await expect(untranslatedLabel).toHaveAttribute('title', UNMAPPED.signature);
	const meta = untranslatedRow.getByTestId('alert-signature-meta');
	await expect(meta).toBeVisible();
	await expect(meta).toHaveText(`${UNMAPPED.categoryZh} · ${UNMAPPED.ruleSourceZh}`);

	await expectNoBrandLeak(page, '/alerts');
});

test('alert drawer shows Chinese heading with debranded original and keeps unknown English', async ({
	page
}) => {
	test.setTimeout(120_000);
	await gotoAlerts(page);

	await alertRow(page, TRANSLATED.signatureZh).locator('button').first().click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: TRANSLATED.signatureZh })).toBeVisible();
	const original = drawer.getByTestId('alert-signature-original');
	await expect(original).toBeVisible();
	await expect(original).toContainText(TRANSLATED.signature);
	await expect(drawer.getByText(TRANSLATED.categoryZh, { exact: true })).toBeVisible();
	await drawer.locator('summary').filter({ hasText: '扩展信息与原始告警记录' }).click();
	await expect(drawer.getByText(TRANSLATED.ruleSourceZh, { exact: true })).toBeVisible();
	await drawer.locator('summary').filter({ hasText: '原始数据' }).click();
	await expect(drawer.locator('pre').filter({ hasText: TRANSLATED.signature }).first()).toBeVisible();
	await expectNoBrandLeak(page, '/alerts drawer translated raw data');
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);

	await alertRow(page, TEMPLATE.signatureZh).locator('button').first().click();
	const templateDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(templateDrawer).toBeVisible();
	await expect(templateDrawer.getByRole('heading', { name: TEMPLATE.signatureZh })).toBeVisible();
	const templateOriginal = templateDrawer.getByTestId('alert-signature-original');
	await expect(templateOriginal).toContainText(TEMPLATE.cleaned);
	await expect(templateOriginal).not.toContainText(/threatfox/i);
	await expect(templateDrawer.getByText(TEMPLATE.categoryZh, { exact: true })).toBeVisible();
	await templateDrawer.locator('summary').filter({ hasText: '扩展信息与原始告警记录' }).click();
	await templateDrawer.locator('summary').filter({ hasText: '原始数据' }).click();
	const detailPre = templateDrawer.locator('pre.panel-sunken').first();
	await expect(detailPre).toBeVisible();
	await expect(detailPre).toContainText(TEMPLATE.cleaned);
	await expect(detailPre).toContainText('"rule_source": ""');
	await expect(detailPre).not.toContainText(/abuse\.ch|threatfox/i);
	await expectNoBrandLeak(page, '/alerts drawer template raw data');
	const rawRecordPromise = page.waitForResponse(
		(res) =>
			res.url().includes(`/api/v1/alerts/${TEMPLATE.alertId}/raw`) &&
			res.request().method() === 'GET'
	);
	await templateDrawer.getByRole('button', { name: '查看原始告警记录' }).click();
	expect((await rawRecordPromise).status()).toBe(200);
	const rawPre = templateDrawer.locator('pre.term-body').first();
	await expect(rawPre).toBeVisible();
	const rawText = (await rawPre.textContent()) ?? '';
	expect(rawText.trim()).not.toBe('');
	expect(rawText).toContain('"signature"');
	expect(rawText).toContain('NetSupportManager RAT botnet C2 traffic');
	expect(rawText).not.toMatch(/threatfox|abuse\.ch|urlhaus|ipsum/i);
	const rawParsed = JSON.parse(rawText) as {
		rule_source: string;
		scanner_source: string;
		source_url: string;
	};
	expect(rawParsed.rule_source).toBe('');
	expect(rawParsed.scanner_source).toBe('');
	expect(rawParsed.source_url).toBe('');
	await expectNoBrandLeak(page, '/alerts drawer template raw record');
	await templateDrawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(templateDrawer).toHaveCount(0);

	await alertRow(page, UNMATCHED_BRANDED.cleaned).locator('button').first().click();
	const brandedDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(brandedDrawer).toBeVisible();
	await expect(
		brandedDrawer.getByRole('heading', { name: UNMATCHED_BRANDED.cleaned })
	).toBeVisible();
	await expect(brandedDrawer.getByTestId('alert-signature-original')).toHaveCount(0);
	await expect(brandedDrawer.getByText(UNMATCHED_BRANDED.categoryZh, { exact: true })).toBeVisible();
	await brandedDrawer.locator('summary').filter({ hasText: '扩展信息与原始告警记录' }).click();
	await expect(
		brandedDrawer.getByText(UNMATCHED_BRANDED.ruleSourceZh, { exact: true })
	).toBeVisible();
	await brandedDrawer.locator('summary').filter({ hasText: '原始数据' }).click();
	await expect(
		brandedDrawer.locator('pre').filter({ hasText: UNMATCHED_BRANDED.cleaned }).first()
	).toBeVisible();
	await expectNoBrandLeak(page, '/alerts drawer branded raw data');
	await brandedDrawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(brandedDrawer).toHaveCount(0);

	await alertRow(page, UNMAPPED.signature).locator('button').first().click();
	const unknownDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(unknownDrawer).toBeVisible();
	await expect(unknownDrawer.getByRole('heading', { name: UNMAPPED.signature })).toBeVisible();
	await expect(unknownDrawer.getByTestId('alert-signature-original')).toHaveCount(0);
	await expect(unknownDrawer.getByText(UNMAPPED.categoryZh, { exact: true })).toBeVisible();
	await unknownDrawer.locator('summary').filter({ hasText: '扩展信息与原始告警记录' }).click();
	await expect(unknownDrawer.getByText(UNMAPPED.ruleSourceZh, { exact: true })).toBeVisible();
	await expectNoBrandLeak(page, '/alerts drawer unmapped');
});

test('rule effectiveness shows the Chinese description with original signature below', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	await page.goto(`${base}/rules`);
	await expect(page.getByRole('heading', { name: '规则管理' })).toBeVisible();
	await selectSettingsTab(page, '有效性');
	await expect(page.getByRole('heading', { name: '规则有效性' })).toBeVisible();
	await expect(page.getByText('正在加载规则有效性…')).toHaveCount(0);

	const search = page.getByPlaceholder('规则编号、描述、中文标签或来源');
	await search.fill(String(TRANSLATED.signatureId));
	await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/rules/effectiveness' &&
				res.url().includes(`q=${TRANSLATED.signatureId}`) &&
				res.request().method() === 'GET'
		),
		search.press('Enter')
	]);
	await expect(page.getByText('正在加载规则有效性…')).toHaveCount(0);
	const row = page.locator('main li').filter({ hasText: String(TRANSLATED.signatureId) }).first();
	await expect(row).toBeVisible();
	await expect(row).toContainText(TRANSLATED.signatureZh);
	const original = row.getByTestId('rule-description-original');
	await expect(original).toContainText(TRANSLATED.signature);

	// Chinese label search reaches the same row; English still works too.
	await search.fill('443 端口上的 HTTP');
	await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/rules/effectiveness' &&
				new URL(res.url()).searchParams.get('q') === '443 端口上的 HTTP' &&
				res.request().method() === 'GET'
		),
		search.press('Enter')
	]);
	await expect(page.getByText('正在加载规则有效性…')).toHaveCount(0);
	const chineseRow = page
		.locator('main li')
		.filter({ hasText: String(TRANSLATED.signatureId) })
		.first();
	await expect(chineseRow).toBeVisible();
	await expect(chineseRow).toContainText(TRANSLATED.signatureZh);
	await expectNoBrandLeak(page, '/rules effectiveness');
});
