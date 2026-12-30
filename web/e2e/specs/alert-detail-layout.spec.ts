import fs from 'node:fs';
import path from 'node:path';

import { expect, test, type Locator, type Page } from '@playwright/test';

import {
	alertGroupRow,
	loginAs,
	openAlertDrawer,
	revealRawAlertRow,
	selectAlertDrawerTab,
	waitForAlertRow
} from '../flows';
import { HIGH_ALERT, RELATED_ALERT, SENSOR_ID } from '../seed-data';
import { readState } from '../state';

type Theme = 'dark' | 'light';

const VIEWPORTS = [
	{ width: 1440, height: 900 },
	{ width: 720, height: 900 },
	{ width: 320, height: 700 }
] as const;

const THEMES: readonly Theme[] = ['dark', 'light'];

const RELATED_PATTERN = /\/api\/v1\/alerts\/(\d+)\/related\?/;
const TIMELINE_PATTERN = /\/api\/v1\/alerts\/(\d+)\/timeline\?/;

function padId(value: number): string {
	return `91000000000000${String(value).padStart(4, '0')}`;
}

function relatedAlertItem(
	index: number,
	overrides: Record<string, unknown> = {}
): Record<string, unknown> {
	const ts = new Date(Date.parse('2026-12-16T03:00:00.000Z') + index * 1000).toISOString();
	return {
		alert_id: padId(index),
		ts,
		sensor_id: SENSOR_ID,
		flow_id: HIGH_ALERT.flowId,
		community_id: '1:e2e',
		src_ip: HIGH_ALERT.srcIp,
		src_port: 40000,
		dest_ip: HIGH_ALERT.dstIp,
		dest_port: HIGH_ALERT.dstPort,
		proto: 'TCP',
		app_proto: 'http',
		signature_id: 9000100 + index,
		signature: `E2E Related Synthetic ${index}`,
		signature_zh: `同流合成告警 ${index}`,
		category: 'Attempted Administrator Privilege Gain',
		category_zh: '尝试获取管理员权限',
		severity: 3,
		action: 'blocked',
		event_type: 'network_attack',
		rule_source: 'local',
		rule_direction: 'to_server',
		src_country: '',
		src_asn: 0,
		dst_country: '',
		dst_asn: 0,
		mitre_tactic_id: '',
		mitre_tactic_name: '',
		mitre_technique_id: '',
		mitre_technique_name: '',
		tags: ['e2e'],
		cve: [],
		src_asset: '',
		dst_asset: HIGH_ALERT.dstAsset,
		asset_group: HIGH_ALERT.assetGroup,
		criticality: 'critical',
		pcap_ref: '',
		triage_status: 'open',
		assignee_id: null,
		triage_updated_at: null,
		...overrides
	};
}

function largeRelatedPayload(): Record<string, unknown> {
	const flowItems = Array.from({ length: 25 }, (_, offset) => {
		const index = offset + 1;
		if (index <= 20) {
			return relatedAlertItem(index, {
				signature: 'E2E High Frequency Flow Alert',
				signature_zh: '高频同流告警',
				severity: 3
			});
		}
		if (index <= 24) {
			return relatedAlertItem(index, {
				signature: 'E2E Tail Flow Alert',
				signature_zh: '长尾同流告警',
				severity: 4
			});
		}
		return relatedAlertItem(index, {
			alert_id: RELATED_ALERT.alertId,
			flow_id: RELATED_ALERT.flowId,
			signature: RELATED_ALERT.signature,
			signature_zh: RELATED_ALERT.signatureZh,
			signature_id: 9000002,
			severity: RELATED_ALERT.severity,
			event_type: RELATED_ALERT.eventType
		});
	});
	return {
		base: relatedAlertItem(0, {
			alert_id: HIGH_ALERT.alertId,
			flow_id: HIGH_ALERT.flowId,
			signature: HIGH_ALERT.signature,
			signature_zh: HIGH_ALERT.signatureZh,
			signature_id: HIGH_ALERT.signatureId,
			severity: HIGH_ALERT.severity
		}),
		window_seconds: 3600,
		same_flow: flowItems,
		same_five_tuple: flowItems,
		same_src: [],
		same_dst: [],
		truncated: true
	};
}

function screenshotRelatedPayload(): Record<string, unknown> {
	const flowItems = Array.from({ length: 12 }, (_, offset) => {
		const index = offset + 1;
		const signature = index % 3 === 0 ? '中频同流告警' : '高频同流告警';
		return relatedAlertItem(index, {
			signature: `E2E Synthetic Flow ${index}`,
			signature_zh: signature,
			severity: (index % 4) + 1
		});
	});
	const fiveTupleItems = flowItems.slice(0, 5);
	const srcItems = flowItems.slice(0, 2);
	const dstItems = flowItems.slice(0, 1);
	return {
		base: relatedAlertItem(0, {
			alert_id: HIGH_ALERT.alertId,
			flow_id: HIGH_ALERT.flowId,
			signature: HIGH_ALERT.signature,
			signature_zh: HIGH_ALERT.signatureZh,
			signature_id: HIGH_ALERT.signatureId,
			severity: HIGH_ALERT.severity
		}),
		window_seconds: 3600,
		same_flow: flowItems,
		same_five_tuple: fiveTupleItems,
		same_src: srcItems,
		same_dst: dstItems,
		truncated: false
	};
}

async function mockRelated(
	page: Page,
	alertId: string,
	payload: Record<string, unknown>
): Promise<void> {
	await page.route(RELATED_PATTERN, async (route) => {
		const url = new URL(route.request().url());
		if (!url.pathname.endsWith(`/api/v1/alerts/${alertId}/related`)) {
			await route.continue();
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(payload)
		});
	});
}

async function mockTimeline(
	page: Page,
	alertId: string,
	payload: Record<string, unknown>
): Promise<void> {
	await page.route(TIMELINE_PATTERN, async (route) => {
		const url = new URL(route.request().url());
		if (!url.pathname.endsWith(`/api/v1/alerts/${alertId}/timeline`)) {
			await route.continue();
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(payload)
		});
	});
}

/**
 * Override only the single-alert detail response while keeping the real seeded
 * row (state, related, timeline and raw endpoints stay untouched).
 */
async function mockDetailGeo(
	page: Page,
	alertId: string,
	overrides: Record<string, unknown>
): Promise<void> {
	await page.route(`**/api/v1/alerts/${alertId}**`, async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (request.method() !== 'GET' || url.pathname !== `/api/v1/alerts/${alertId}`) {
			await route.continue();
			return;
		}
		const response = await route.fetch();
		if (!response.ok()) {
			await route.fulfill({ response });
			return;
		}
		const body = (await response.json()) as Record<string, unknown>;
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ ...body, ...overrides })
		});
	});
}

function largeTimelinePayload(): Record<string, unknown> {
	return {
		alert_id: HIGH_ALERT.alertId,
		flow_id: HIGH_ALERT.flowId,
		sensor_id: SENSOR_ID,
		window_seconds: 3600,
		truncated: false,
		items: Array.from({ length: 8 }, (_, index) => ({
			ts: new Date(Date.parse('2026-12-16T03:00:00.000Z') + index * 1000).toISOString(),
			kind: 'flow',
			flow_id: HIGH_ALERT.flowId,
			summary: `E2E 时间线事件 ${index + 1}`
		}))
	};
}

async function ensureTheme(page: Page, theme: Theme): Promise<void> {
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

function rgbBrightness(color: string): number {
	const match = color.match(/rgba?\(\s*(\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?)/);
	if (!match) throw new Error(`unexpected color: ${color}`);
	return Number(match[1]) + Number(match[2]) + Number(match[3]);
}

async function openHighAlertDrawer(page: Page, base: string): Promise<Locator> {
	await page.goto(`${base}/alerts`);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	return await openAlertDrawer(page, HIGH_ALERT.signatureZh);
}

test('related summary, group folding, keyboard toggles and related navigation', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);

	// Layout: fixed header + fixed tab strip, and exactly one scrolling region.
	await expect(drawer.getByRole('tab', { name: '交互内容', exact: true })).toHaveAttribute(
		'aria-selected',
		'true'
	);
	const layout = await drawer.evaluate((dialog) => {
		const scrollers = dialog.querySelectorAll<HTMLElement>('.overflow-y-auto');
		const header = dialog.querySelector<HTMLElement>('header');
		const tablist = dialog.querySelector<HTMLElement>('[role="tablist"]');
		const scroller = scrollers[0];
		return {
			scrollerCount: scrollers.length,
			headerOutside: Boolean(header && scroller && !scroller.contains(header)),
			tablistOutside: Boolean(tablist && scroller && !scroller.contains(tablist)),
			panelCount: dialog.querySelectorAll('[role="tabpanel"]').length
		};
	});
	expect(layout.scrollerCount, 'drawer has a single scroll region').toBe(1);
	expect(layout.headerOutside, 'header is fixed outside the scroller').toBe(true);
	expect(layout.tablistOutside, 'tab strip is fixed outside the scroller').toBe(true);
	expect(layout.panelCount).toBe(5);

	const headerBefore = await drawer.locator('header').boundingBox();
	const tablistBefore = await drawer.getByRole('tablist').boundingBox();
	await drawer.getByTestId('alert-drawer-scroll').evaluate((element) => {
		element.scrollTop = 200;
	});
	await settleLayout(page);
	const headerAfter = await drawer.locator('header').boundingBox();
	const tablistAfter = await drawer.getByRole('tablist').boundingBox();
	expect(headerBefore && headerAfter).toBeTruthy();
	expect(tablistBefore && tablistAfter).toBeTruthy();
	expect(Math.abs(headerAfter!.y - headerBefore!.y)).toBeLessThan(1);
	expect(Math.abs(tablistAfter!.y - tablistBefore!.y)).toBeLessThan(1);

	// Switching tabs swaps the visible panel while the header/tab strip stay.
	await selectAlertDrawerTab(drawer, '时间线');
	await expect(drawer.getByRole('heading', { name: '时间线' })).toBeVisible();
	await selectAlertDrawerTab(drawer, '关联');
	await expect(drawer.getByTestId('related-summary')).toBeVisible();
	for (const key of ['flow', 'five-tuple', 'src', 'dst']) {
		await expect(drawer.getByTestId(`related-count-${key}`)).toContainText('1');
	}
	expect(await drawer.evaluate((element) => element.innerHTML)).not.toMatch(/same_/);
	const note = drawer.getByTestId('related-summary-note');
	await expect(note).toContainText('四组合计 4 条');
	await expect(note).toContainText('去重后 1 条');
	await expect(note).toContainText('同一告警可同时属于多组');
	await expect(note).not.toContainText('结果已截断');

	const flowGroup = drawer.getByTestId('related-group-flow');
	const flowHeader = flowGroup.locator('button').first();
	await expect(flowHeader).toHaveAttribute('aria-expanded', 'true');
	await expect(flowHeader).toContainText('同流记录');
	await expect(flowHeader).toContainText('1 条');
	await expect(flowHeader).toContainText('主要签名：E2E 关联流告警（1 条）');
	await expect(flowHeader).toContainText('最近 20');

	const visibleRelatedRows = drawer.locator('[id^="related-"][id$="-panel"] ul li button');
	await expect(visibleRelatedRows).toHaveCount(4);
	await expect(drawer.locator('#related-flow-panel')).toBeVisible();

	// Native button toggles with the keyboard.
	await flowHeader.focus();
	await page.keyboard.press('Enter');
	await expect(flowHeader).toHaveAttribute('aria-expanded', 'false');
	await expect(drawer.locator('#related-flow-panel')).toBeHidden();
	await expect(visibleRelatedRows).toHaveCount(3);
	await page.keyboard.press('Space');
	await expect(flowHeader).toHaveAttribute('aria-expanded', 'true');
	await expect(visibleRelatedRows).toHaveCount(4);

	// Clicking a related row opens that alert in the remounted drawer, reset to
	// the default interaction-content tab.
	await drawer.locator('#related-flow-panel ul li button').first().click();
	const nextDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(nextDrawer.getByRole('heading', { name: RELATED_ALERT.signatureZh })).toBeVisible();
	await expect(
		nextDrawer.getByRole('tab', { name: '交互内容', exact: true })
	).toHaveAttribute('aria-selected', 'true');
	await selectAlertDrawerTab(nextDrawer, '关联');
	await expect(nextDrawer.getByTestId('related-summary')).toBeVisible();
});

test('tab strip supports Arrow/Home/End keyboard navigation', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	const drawer = await openHighAlertDrawer(page, state.auth.url);

	const activeTab = drawer.getByRole('tab', { name: '交互内容', exact: true });
	await activeTab.focus();
	await page.keyboard.press('ArrowRight');
	await expect(drawer.getByRole('tab', { name: '时间线', exact: true })).toBeFocused();
	await expect(drawer.getByRole('tab', { name: '时间线', exact: true })).toHaveAttribute(
		'aria-selected',
		'true'
	);
	await expect(drawer.getByRole('heading', { name: '时间线' })).toBeVisible();
	await page.keyboard.press('End');
	const detailTab = drawer.getByRole('tab', { name: '详情', exact: true });
	await expect(detailTab).toBeFocused();
	await expect(detailTab).toHaveAttribute('aria-selected', 'true');
	await expect(drawer.getByRole('heading', { name: '基本信息' })).toBeVisible();
	await page.keyboard.press('Home');
	await expect(activeTab).toBeFocused();
	await expect(activeTab).toHaveAttribute('aria-selected', 'true');
	await page.keyboard.press('ArrowLeft');
	await expect(detailTab).toBeFocused();
	await expect(detailTab).toHaveAttribute('aria-selected', 'true');
	const triageTab = drawer.getByRole('tab', { name: '处置与 AI', exact: true });
	await page.keyboard.press('ArrowLeft');
	await expect(triageTab).toBeFocused();
	await expect(triageTab).toHaveAttribute('aria-selected', 'true');
	await expect(drawer.getByRole('button', { name: '已确认', exact: true })).toBeVisible();
	await page.keyboard.press('ArrowRight');
	await expect(detailTab).toBeFocused();
});

test('large related groups preview three rows and expand incrementally', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await mockRelated(page, HIGH_ALERT.alertId, largeRelatedPayload());
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	const drawer = await openHighAlertDrawer(page, state.auth.url);
	await selectAlertDrawerTab(drawer, '关联');

	await expect(drawer.getByTestId('related-count-flow')).toContainText('25');
	await expect(drawer.getByTestId('related-count-five-tuple')).toContainText('25');
	await expect(drawer.getByTestId('related-count-src')).toContainText('0');
	await expect(drawer.getByTestId('related-count-dst')).toContainText('0');
	const note = drawer.getByTestId('related-summary-note');
	await expect(note).toContainText('四组合计 50 条');
	await expect(note).toContainText('去重后 25 条');
	await expect(note).toContainText('结果已截断');
	await expect(note).toContainText('每组最多 200 条');

	const flowGroup = drawer.getByTestId('related-group-flow');
	const flowHeader = flowGroup.locator('button').first();
	await expect(flowHeader).toContainText('25 条');
	await expect(flowHeader).toContainText('主要签名：高频同流告警（20 条）');
	await expect(flowHeader).toContainText('最近 2026-12-16 11:00:25');
	const flowDistribution = drawer.getByTestId('related-sig-dist-flow');
	await expect(flowDistribution).toBeVisible();
	await expect(flowDistribution).toContainText('高频同流告警 20 条');
	await expect(flowDistribution).toContainText('长尾同流告警 4 条');

	const panel = drawer.locator('#related-flow-panel');
	const rows = panel.locator('ul li button');
	await expect(rows).toHaveCount(3);
	// Sorted newest first: the seeded related alert (index 25) leads the preview.
	await expect(rows.nth(0)).toContainText(RELATED_ALERT.signatureZh);
	await expect(rows.nth(1)).toContainText('长尾同流告警');
	await expect(rows.nth(2)).toContainText('长尾同流告警');

	const firstExpand = panel.getByRole('button', { name: '再显示 20 条（剩余 22 条）' });
	await expect(firstExpand).toBeVisible();
	await firstExpand.click();
	await expect(rows).toHaveCount(23);
	const finalExpand = panel.getByRole('button', { name: '展开其余 2 条' });
	await expect(finalExpand).toBeVisible();
	await finalExpand.focus();
	await page.keyboard.press('Enter');
	await expect(rows).toHaveCount(25);
	await expect(panel.getByRole('button', { name: /条/ })).toHaveCount(0);
	// The expand button disappears; focus lands on the last newly shown row.
	await expect(rows.last()).toBeFocused();

	// Collapse hides the rendered rows, expanding again keeps the full list; the
	// signature distribution stays visible in the group header area.
	await flowHeader.click();
	await expect(flowHeader).toHaveAttribute('aria-expanded', 'false');
	await expect(panel).toBeHidden();
	await expect(flowDistribution).toBeVisible();
	await flowHeader.click();
	await expect(flowHeader).toHaveAttribute('aria-expanded', 'true');
	await expect(rows).toHaveCount(25);

	// Clicking a row switches the drawer to that alert.
	await rows.filter({ hasText: RELATED_ALERT.signatureZh }).first().click();
	const nextDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(nextDrawer.getByRole('heading', { name: RELATED_ALERT.signatureZh })).toBeVisible();
});

test('geo section sits between basic info and related alerts with country and ASN labels', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await mockDetailGeo(page, HIGH_ALERT.alertId, {
		src_ip: '203.0.113.10',
		dest_ip: '223.5.5.5',
		src_country: 'US',
		src_asn: 64500,
		dst_country: 'CN',
		dst_asn: 37963
	});
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	const drawer = await openHighAlertDrawer(page, state.auth.url);
	await selectAlertDrawerTab(drawer, '详情');
	const geo = drawer.getByTestId('alert-geo-section');
	await expect(geo).toBeVisible();
	await expect(geo.getByRole('heading', { name: '地理信息' })).toBeVisible();

	const basicBox = await drawer.getByRole('heading', { name: '基本信息' }).boundingBox();
	const geoBox = await drawer.getByRole('heading', { name: '地理信息' }).boundingBox();
	const extendedBox = await drawer.getByRole('heading', { name: '扩展信息' }).boundingBox();
	expect(basicBox && geoBox && extendedBox).toBeTruthy();
	expect(basicBox!.y).toBeLessThan(geoBox!.y);
	expect(geoBox!.y).toBeLessThan(extendedBox!.y);

	await expect(drawer.getByTestId('alert-geo-src-ip')).toHaveText('203.0.113.10');
	await expect(drawer.getByTestId('alert-geo-src-country')).toHaveText('美国（US）');
	await expect(drawer.getByTestId('alert-geo-src-asn')).toHaveText('AS64500');
	await expect(drawer.getByTestId('alert-geo-dst-ip')).toHaveText('223.5.5.5');
	await expect(drawer.getByTestId('alert-geo-dst-country')).toHaveText('中国（CN）');
	await expect(drawer.getByTestId('alert-geo-dst-asn')).toHaveText('AS37963');
	await expect(drawer.getByTestId('alert-flow-src-port')).toHaveText(':40000');
	await expect(drawer.getByTestId('alert-flow-src-meta')).toContainText('US · AS64500');
	await expect(drawer.getByTestId('alert-flow-src-meta')).not.toContainText('端口');
	await expect(drawer.getByTestId('alert-flow-dst-location')).toContainText('CN · AS37963');
	await expect(drawer.getByTestId('alert-flow-dst-asset')).toContainText('资产 db-1 · 资产组 core');

	// The extended fields no longer repeat raw country/ASN codes.
	await expect(drawer.getByText('源国家 / ASN')).toHaveCount(0);
	await expect(drawer.getByText('目标国家 / ASN')).toHaveCount(0);
});

test('geo section keeps the private-address hint and raw IP when the country is empty', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	const drawer = await openHighAlertDrawer(page, state.auth.url);
	await selectAlertDrawerTab(drawer, '详情');
	await expect(drawer.getByTestId('alert-geo-section')).toBeVisible();
	await expect(drawer.getByTestId('alert-geo-src-ip')).toHaveText(HIGH_ALERT.srcIp);
	await expect(drawer.getByTestId('alert-geo-src-country')).toHaveText('内网地址，无地理归属');
	await expect(drawer.getByTestId('alert-geo-src-asn')).toHaveText('—');
	await expect(drawer.getByTestId('alert-geo-dst-ip')).toHaveText(HIGH_ALERT.dstIp);
	await expect(drawer.getByTestId('alert-geo-dst-country')).toHaveText('内网地址，无地理归属');
	await expect(drawer.getByTestId('alert-geo-dst-asn')).toHaveText('—');
});

test('drawer focus trap, Escape close and triage actions still work', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const row = await revealRawAlertRow(page, HIGH_ALERT.signatureZh);
	await row.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();

	// Initial focus moves to the drawer heading.
	await expect
		.poll(() =>
			page.evaluate(() => {
				const active = document.activeElement;
				return (
					active instanceof HTMLElement &&
					active.matches('[role="dialog"] [data-drawer-title]') &&
					(active.textContent ?? '').includes('E2E 高危漏洞利用')
				);
			})
		)
		.toBe(true);

	// Tab cycles within the drawer at both boundaries.
	await drawer.evaluate((dialog) => {
		const selector =
			'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';
		const focusables = Array.from(dialog.querySelectorAll<HTMLElement>(selector)).filter(
			(element) => {
				if (element.getClientRects().length === 0) return false;
				let current: HTMLElement | null = element;
				while (current) {
					const closed = current.closest<HTMLElement>('details:not([open])');
					if (!closed) return true;
					if (!(current.tagName === 'SUMMARY' && current.parentElement === closed)) {
						return false;
					}
					current = closed.parentElement;
				}
				return true;
			}
		);
		if (focusables.length < 2) throw new Error('expected focusable drawer controls');
		focusables[0].setAttribute('data-focus-probe', 'first');
		focusables[focusables.length - 1].setAttribute('data-focus-probe', 'last');
	});
	await page.locator('[data-focus-probe="last"]').focus();
	await page.keyboard.press('Tab');
	await expect(page.locator('[data-focus-probe="first"]')).toBeFocused();
	await page.keyboard.press('Shift+Tab');
	await expect(page.locator('[data-focus-probe="last"]')).toBeFocused();
	await drawer.locator('[data-drawer-title]').focus();
	await page.keyboard.press('Shift+Tab');
	await expect(page.locator('[data-focus-probe="last"]')).toBeFocused();

	// Triage and note saving live in the 处置与 AI tab.
	await selectAlertDrawerTab(drawer, '处置与 AI');
	const triageCurrent = drawer.getByTestId('alert-triage-current');
	await expect(triageCurrent).toContainText('待处理');
	await drawer.getByRole('button', { name: '已确认', exact: true }).click();
	await expect(drawer.locator('p[role="status"]')).toHaveText('已确认');
	await expect(triageCurrent).toContainText('已确认');
	await expect(drawer.getByRole('button', { name: '已确认', exact: true })).toHaveAttribute(
		'aria-pressed',
		'true'
	);
	await drawer.locator('#alert-note').fill('抽屉布局测试备注');
	await drawer.getByRole('button', { name: '保存备注' }).click();
	await expect(drawer.getByText('已保存备注：抽屉布局测试备注')).toBeVisible();
	await drawer.getByRole('button', { name: '重新打开' }).click();
	await expect(drawer.locator('p[role="status"]')).toHaveText('已重新打开');
	await expect(triageCurrent).toContainText('待处理');
	await drawer.locator('#alert-note').fill('');
	await drawer.getByRole('button', { name: '保存备注' }).click();
	await expect(drawer.getByText(/已保存备注/)).toHaveCount(0);

	// Escape from inside the note textarea closes the drawer. Triage invalidated
	// and collapsed the event rows, so focus falls back to the origin group row.
	await drawer.locator('#alert-note').focus();
	await page.keyboard.press('Escape');
	await expect(drawer).toHaveCount(0);
	await expect(alertGroupRow(page, HIGH_ALERT.signatureZh)).toBeFocused();
});


test('open drawer blocks page-level shortcuts until Escape closes it once', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const row = await revealRawAlertRow(page, HIGH_ALERT.signatureZh);
	await row.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();

	const writes: string[] = [];
	page.on('request', (request) => {
		if (request.method() === 'GET' || request.method() === 'HEAD') return;
		if (request.url().includes('/api/v1/alerts/')) {
			writes.push(`${request.method()} ${request.url()}`);
		}
	});

	const focusInsideDrawer = () =>
		page.evaluate(() => {
			const active = document.activeElement;
			const dialog = document.querySelector('[role="dialog"][aria-label="告警详情"]');
			return Boolean(active && dialog && active instanceof Node && dialog.contains(active));
		});

	// `/` must not move focus to the search input outside the modal.
	await page.keyboard.press('/');
	await expect.poll(focusInsideDrawer).toBe(true);
	// `a`/`c` must not acknowledge or close the selected alert under the modal.
	await page.keyboard.press('a');
	await page.keyboard.press('c');
	// `j`/`k` must not switch the underlying selection or remount the drawer.
	await page.keyboard.press('j');
	await page.keyboard.press('k');
	await expect.poll(focusInsideDrawer).toBe(true);
	await expect(drawer.getByRole('heading', { name: HIGH_ALERT.signatureZh })).toBeVisible();
	await expect(drawer.locator('p[role="status"]')).toHaveCount(0);
	expect(writes, 'page-level triage requests while drawer open').toEqual([]);

	// Escape still closes the drawer exactly once and returns focus to the row.
	await page.keyboard.press('Escape');
	await expect(drawer).toHaveCount(0);
	await expect(row).toBeFocused();
	await expect(page.locator('[role="dialog"][aria-label="告警详情"]')).toHaveCount(0);
});

test('Escape inside an open drawer InfoHint closes the hint before the drawer', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const row = await revealRawAlertRow(page, HIGH_ALERT.signatureZh);
	await row.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await selectAlertDrawerTab(drawer, '关联');
	const hint = drawer.getByRole('button', { name: '查看「关联告警」说明' });
	await expect(hint).toHaveAttribute('aria-expanded', 'false');
	await hint.click();
	const tooltip = page.getByRole('tooltip');
	await expect(tooltip).toBeVisible();
	await expect(hint).toHaveAttribute('aria-expanded', 'true');

	await page.keyboard.press('Escape');
	await expect(tooltip).toHaveCount(0);
	await expect(hint).toHaveAttribute('aria-expanded', 'false');
	await expect(hint).toBeFocused();
	await expect(drawer).toBeVisible();

	await page.keyboard.press('Escape');
	await expect(drawer).toHaveCount(0);
	await expect(row).toBeFocused();
});

test('empty related groups show a single empty-state message', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await mockRelated(page, HIGH_ALERT.alertId, {
		base: relatedAlertItem(0, {
			alert_id: HIGH_ALERT.alertId,
			flow_id: HIGH_ALERT.flowId,
			signature: HIGH_ALERT.signature,
			signature_zh: HIGH_ALERT.signatureZh,
			signature_id: HIGH_ALERT.signatureId,
			severity: HIGH_ALERT.severity
		}),
		window_seconds: 3600,
		same_flow: [],
		same_five_tuple: [],
		same_src: [],
		same_dst: [],
		truncated: false
	});
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	const drawer = await openHighAlertDrawer(page, state.auth.url);
	await selectAlertDrawerTab(drawer, '关联');
	await expect(drawer.getByTestId('related-empty')).toHaveText('窗口内未发现关联告警。');
	await expect(drawer.getByText('窗口内未发现关联告警。')).toHaveCount(1);
	await expect(drawer.getByTestId('related-summary-note')).toHaveCount(0);
	for (const key of ['flow', 'five-tuple', 'src', 'dst']) {
		await expect(drawer.getByTestId(`related-count-${key}`)).toContainText('0');
	}
});

test('closing after switching alerts via a related row returns focus to the list row', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const row = await revealRawAlertRow(page, HIGH_ALERT.signatureZh);
	await row.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await selectAlertDrawerTab(drawer, '关联');
	await drawer.locator('#related-flow-panel ul li button').first().click();
	const nextDrawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(nextDrawer.getByRole('heading', { name: RELATED_ALERT.signatureZh })).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(nextDrawer).toHaveCount(0);
	await expect(row).toBeFocused();
});

test('final timeline expansion keeps focus on the last newly shown entry', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	await mockTimeline(page, HIGH_ALERT.alertId, largeTimelinePayload());
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	const drawer = await openHighAlertDrawer(page, state.auth.url);
	await selectAlertDrawerTab(drawer, '时间线');
	const entries = drawer.getByTestId('alert-timeline-list').locator('li');
	await expect(entries).toHaveCount(5);
	const expand = drawer.getByRole('button', { name: '展开其余 3 条' });
	await expect(expand).toBeVisible();
	await expand.focus();
	await page.keyboard.press('Enter');
	await expect(entries).toHaveCount(8);
	await expect(entries.last()).toBeFocused();
	await expect(drawer.getByRole('button', { name: /展开其余|再显示/ })).toHaveCount(0);
});

test('drawer fits 1440, 720 and 320 widths in both themes without horizontal overflow', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const backgrounds: Record<Theme, string> = { dark: '', light: '' };

	for (const theme of THEMES) {
		await ensureTheme(page, theme);
		for (const viewport of VIEWPORTS) {
			await page.setViewportSize(viewport);
			await settleLayout(page);
			await page.goto(`${state.auth.url}/alerts`);
			await waitForAlertRow(page, HIGH_ALERT.signatureZh);
			const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
			await selectAlertDrawerTab(drawer, '关联');
			await expect(drawer.getByTestId('related-summary')).toBeVisible();
			await settleLayout(page);

			const metrics = await page.evaluate(() => {
				const dialog = document.querySelector<HTMLElement>(
					'[role="dialog"][aria-label="告警详情"]'
				);
				if (!dialog) throw new Error('drawer missing');
				const scroller = dialog.querySelector<HTMLElement>('.overflow-y-auto');
				if (!scroller) throw new Error('drawer scroller missing');
				const rect = dialog.getBoundingClientRect();
				return {
					innerWidth: window.innerWidth,
					pageScrollWidth: document.documentElement.scrollWidth,
					dialogLeft: rect.left,
					dialogRight: rect.right,
					dialogWidth: rect.width,
					dialogScrollWidth: dialog.scrollWidth,
					dialogClientWidth: dialog.clientWidth,
					scrollerScrollWidth: scroller.scrollWidth,
					scrollerClientWidth: scroller.clientWidth,
					background: getComputedStyle(dialog).backgroundColor
				};
			});
			expect(
				metrics.pageScrollWidth,
				`${theme} ${viewport.width}: page horizontal overflow`
			).toBeLessThanOrEqual(metrics.innerWidth + 1);
			expect(metrics.dialogLeft, `${theme} ${viewport.width}: drawer left edge`).toBeGreaterThanOrEqual(
				-1
			);
			expect(
				metrics.dialogRight,
				`${theme} ${viewport.width}: drawer right edge`
			).toBeLessThanOrEqual(metrics.innerWidth + 1);
			expect(
				metrics.dialogScrollWidth,
				`${theme} ${viewport.width}: drawer horizontal overflow`
			).toBeLessThanOrEqual(metrics.dialogClientWidth + 1);
			expect(
				metrics.scrollerScrollWidth,
				`${theme} ${viewport.width}: drawer content horizontal overflow`
			).toBeLessThanOrEqual(metrics.scrollerClientWidth + 1);
			// Drawer max-width is `max-w-[min(94vw,680px)]`: 680px at 1440,
			// 0.94 * 720 = 676.8px at 720 and 0.94 * 320 = 300.8px at 320.
			// Allow ±2px for subpixel rounding/scrollbar differences so the
			// old 560px cap would fail here.
			const expectedDialogWidth = Math.min(680, viewport.width * 0.94);
			expect(
				metrics.dialogWidth,
				`${theme} ${viewport.width}: drawer width`
			).toBeGreaterThanOrEqual(expectedDialogWidth - 2);
			expect(
				metrics.dialogWidth,
				`${theme} ${viewport.width}: drawer width`
			).toBeLessThanOrEqual(expectedDialogWidth + 2);

			for (const name of ['导出 JSON', '关闭']) {
				const box = await drawer.getByRole('button', { name, exact: true }).boundingBox();
				expect(box, `${theme} ${viewport.width}: ${name} visible`).toBeTruthy();
				expect(box!.x, `${theme} ${viewport.width}: ${name} left`).toBeGreaterThanOrEqual(0);
				expect(
					box!.x + box!.width,
					`${theme} ${viewport.width}: ${name} right`
				).toBeLessThanOrEqual(viewport.width + 1);
			}
			if (viewport.width === 320) {
				const summaryBox = await drawer.getByTestId('related-summary').boundingBox();
				expect(summaryBox, 'related summary visible at 320').toBeTruthy();
				expect(summaryBox!.x + summaryBox!.width).toBeLessThanOrEqual(viewport.width + 1);
			}
			if (backgrounds[theme] === '') backgrounds[theme] = metrics.background;
			await drawer.getByRole('button', { name: '关闭', exact: true }).click();
			await expect(drawer).toHaveCount(0);
		}
	}
	expect(backgrounds.dark).not.toBe(backgrounds.light);
	expect(rgbBrightness(backgrounds.dark), `dark drawer background ${backgrounds.dark}`).toBeLessThan(
		250
	);
	expect(
		rgbBrightness(backgrounds.light),
		`light drawer background ${backgrounds.light}`
	).toBeGreaterThan(500);
});

const SHOTS_DIR = process.env.SENTINEL_ALERT_DETAIL_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture alert drawer screenshots across viewports and themes', async ({ page }) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const state = readState();
		await mockRelated(page, HIGH_ALERT.alertId, screenshotRelatedPayload());
		await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
		await waitForAlertRow(page, HIGH_ALERT.signatureZh);
		const files: string[] = [];

		for (const theme of THEMES) {
			for (const viewport of VIEWPORTS) {
				await page.setViewportSize({ width: viewport.width, height: viewport.height });
				await ensureTheme(page, theme);
				await page.goto(`${state.auth.url}/alerts`);
				await waitForAlertRow(page, HIGH_ALERT.signatureZh);
				const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
				await selectAlertDrawerTab(drawer, '关联');
				await expect(drawer.getByTestId('related-summary')).toBeVisible();
				await settleLayout(page);

				const previewName = `alert-detail-${theme}-${viewport.width}x${viewport.height}-preview.png`;
				const previewPath = path.join(SHOTS_DIR, previewName);
				await page.screenshot({ path: previewPath, fullPage: false });
				console.log(`[alert-detail-shots] ${previewPath}`);
				files.push(previewName);

				if (viewport.width !== 720) {
					await selectAlertDrawerTab(drawer, '详情');
					await scrollDrawerToGeo(drawer);
					await settleLayout(page);
					const privateName = `alert-geo-private-${theme}-${viewport.width}x${viewport.height}.png`;
					const privatePath = path.join(SHOTS_DIR, privateName);
					await page.screenshot({ path: privatePath, fullPage: false });
					console.log(`[alert-detail-shots] ${privatePath}`);
					files.push(privateName);
					await selectAlertDrawerTab(drawer, '关联');
				}

				const flowPanel = drawer.locator('#related-flow-panel');
				const expand = flowPanel.getByRole('button', { name: /展开其余|再显示/ });
				await expect(expand).toBeVisible();
				await expand.click();
				await expect(flowPanel.locator('ul li button')).toHaveCount(12);
				await drawScrollToRelated(drawer);
				await settleLayout(page);

				const expandedName = `alert-detail-${theme}-${viewport.width}x${viewport.height}-expanded.png`;
				const expandedPath = path.join(SHOTS_DIR, expandedName);
				await page.screenshot({ path: expandedPath, fullPage: false });
				console.log(`[alert-detail-shots] ${expandedPath}`);
				files.push(expandedName);

				await drawer.getByRole('button', { name: '关闭', exact: true }).click();
				await expect(drawer).toHaveCount(0);
			}
		}

		await mockDetailGeo(page, HIGH_ALERT.alertId, {
			src_ip: '203.0.113.10',
			dest_ip: '223.5.5.5',
			src_country: 'US',
			src_asn: 64500,
			dst_country: 'CN',
			dst_asn: 37963
		});
		for (const theme of THEMES) {
			for (const viewport of [VIEWPORTS[0], VIEWPORTS[2]]) {
				await page.setViewportSize({ width: viewport.width, height: viewport.height });
				await ensureTheme(page, theme);
				await page.goto(`${state.auth.url}/alerts`);
				await waitForAlertRow(page, HIGH_ALERT.signatureZh);
				const drawer = await openAlertDrawer(page, HIGH_ALERT.signatureZh);
				await selectAlertDrawerTab(drawer, '详情');
				await expect(drawer.getByTestId('alert-geo-dst-ip')).toHaveText('223.5.5.5');
				await expect(drawer.getByTestId('alert-geo-dst-country')).toHaveText('中国（CN）');
				await expect(drawer.getByTestId('alert-geo-dst-asn')).toHaveText('AS37963');
				await scrollDrawerToGeo(drawer);
				await settleLayout(page);

				const geoName = `alert-geo-${theme}-${viewport.width}x${viewport.height}.png`;
				const geoPath = path.join(SHOTS_DIR, geoName);
				await page.screenshot({ path: geoPath, fullPage: false });
				console.log(`[alert-detail-shots] ${geoPath}`);
				files.push(geoName);

				await drawer.getByRole('button', { name: '关闭', exact: true }).click();
				await expect(drawer).toHaveCount(0);
			}
		}

		for (const name of files) {
			const filePath = path.join(SHOTS_DIR, name);
			expect(fs.existsSync(filePath), `screenshot ${filePath}`).toBe(true);
			expect(fs.statSync(filePath).size, `screenshot ${filePath} size`).toBeGreaterThan(1000);
		}
	});
}

async function scrollDrawerToGeo(drawer: Locator): Promise<void> {
	await drawer.getByRole('heading', { name: '地理信息' }).evaluate((element) => {
		const scroller = element.closest('.overflow-y-auto');
		if (!scroller) return;
		const top = element.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
		scroller.scrollTop = Math.max(0, scroller.scrollTop + top - 8);
	});
}

async function drawScrollToRelated(drawer: Locator): Promise<void> {
	await drawer.getByRole('heading', { name: '关联告警' }).evaluate((element) => {
		const scroller = element.closest('.overflow-y-auto');
		if (!scroller) return;
		const top = element.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
		scroller.scrollTop = Math.max(0, scroller.scrollTop + top - 8);
	});
}
