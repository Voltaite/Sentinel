import { expect, test, type Locator, type Page } from '@playwright/test';

import { alertGroupRow, loginAs, waitForAlertRow } from '../flows';
import { DNS_ALERT, HIGH_ALERT, RELATED_ALERT } from '../seed-data';
import { readState } from '../state';

async function expectCompromisedCard(card: Locator): Promise<void> {
	await expect(card).toHaveCount(1);
	await expect(card.getByText('已失陷主机', { exact: true })).toBeVisible();
	await expect(card.locator('p.font-mono')).toHaveText('1');
	await expect(card).toContainText('响应命中高危内容 · 资产去重');
	const link = card.locator('a');
	await expect(link).toHaveCount(1);
	await expect(link).toHaveAttribute('href', /host_compromised=true/);
	await expect(link).toHaveAttribute('title', '查看失陷主机相关告警');
}

async function expandAllGroupEvents(page: Page, groupRow: Locator): Promise<Locator> {
	const groupItem = groupRow.locator('xpath=ancestor::li[1]');
	if ((await groupRow.getAttribute('aria-expanded')) !== 'true') {
		await groupRow.click();
		await expect(groupRow).toHaveAttribute('aria-expanded', 'true');
	}
	const eventRows = groupItem.locator('button[data-testid="alert-group-event-row"]');
	await expect(eventRows.first()).toBeVisible();
	const count = await eventRows.count();
	for (let index = 0; index < count; index += 1) {
		const eventRow = eventRows.nth(index);
		if ((await eventRow.getAttribute('aria-expanded')) !== 'true') {
			await eventRow.click();
			await expect(eventRow).toHaveAttribute('aria-expanded', 'true');
		}
	}
	return groupItem;
}

test('host compromise KPI card, alert badges and drawer banner', async ({ page }) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	// Default overview: the fifth KPI card counts unique compromised assets.
	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByText('待处理告警').first()).toBeVisible();
	const overviewCards = page.locator('section[aria-label="关键指标"] > div > div');
	const overviewCompromised = overviewCards.filter({ hasText: '已失陷主机' });
	await expectCompromisedCard(overviewCompromised);
	await expect(overviewCards).toHaveCount(5);

	// Filtered workbench uses the same fifth card with the same count.
	const filteredResponsePromise = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			url.pathname === '/api/v1/dashboard' &&
			url.searchParams.get('event_type') === HIGH_ALERT.eventType
		);
	});
	await page.goto(
		`${base}/dashboard?event_type=${encodeURIComponent(HIGH_ALERT.eventType)}`
	);
	const filteredResponse = await filteredResponsePromise;
	expect(filteredResponse.status()).toBe(200);
	const filteredBody = (await filteredResponse.json()) as {
		workbench?: { compromised_hosts?: number };
	};
	expect(filteredBody.workbench?.compromised_hosts).toBe(1);
	await expect(page.locator('section[aria-label="筛选视图"]')).toBeVisible();
	const filteredCompromised = page
		.locator('div.relative.overflow-hidden.border.border-line.bg-surface.p-3')
		.filter({ hasText: '已失陷主机' });
	await expectCompromisedCard(filteredCompromised);

	// Alerts page: group row badge, expanded raw alert row badges and drawer banner.
	await page.setViewportSize({ width: 1440, height: 900 });
	await page.goto(`${base}/alerts`);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const groupRow = alertGroupRow(page, HIGH_ALERT.signatureZh);
	const groupBadge = groupRow.getByTestId('alert-group-host-compromised');
	await expect(groupBadge).toBeVisible();
	await expect(groupBadge).toHaveText('主机已失陷');
	await expect(groupBadge).toHaveAttribute('title', /高危内容/);

	const groupItem = await expandAllGroupEvents(page, groupRow);
	const highAlertRow = groupItem.locator(
		`button[data-testid="alert-group-alert-row"][data-alert-row-id="${HIGH_ALERT.alertId}"]`
	);
	const relatedAlertRow = groupItem.locator(
		`button[data-testid="alert-group-alert-row"][data-alert-row-id="${RELATED_ALERT.alertId}"]`
	);
	for (const row of [highAlertRow, relatedAlertRow]) {
		await expect(row).toBeVisible();
		const badge = row.getByTestId('alert-host-compromised');
		await expect(badge).toBeVisible();
		await expect(badge).toHaveText('主机已失陷');
	}

	await highAlertRow.click();
	const drawer = page.getByRole('dialog', { name: '告警详情' });
	await expect(drawer).toBeVisible();
	await expect(drawer.getByRole('heading', { name: HIGH_ALERT.signatureZh })).toBeVisible();
	const banner = drawer.getByTestId('alert-host-compromised-banner');
	await expect(banner).toBeVisible();
	await expect(banner).toHaveAttribute('role', 'alert');
	await expect(banner).toContainText(
		`主机已失陷 —— 该告警关联流内容命中高危内容（系统凭据、私钥、数据库连接串等），涉及资产：${HIGH_ALERT.dstAsset}`
	);
	await drawer.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(drawer).toHaveCount(0);

	// Narrow viewport shows only the mobile summary badge, never two.
	await page.setViewportSize({ width: 720, height: 900 });
	await page.goto(`${base}/alerts`);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	const narrowRow = alertGroupRow(page, HIGH_ALERT.signatureZh);
	await expect(narrowRow.getByTestId('alert-group-host-compromised')).toBeHidden();
	await expect(narrowRow.getByTestId('alert-group-mobile-host-compromised')).toBeVisible();
	await expect(narrowRow.getByTestId('alert-group-mobile-host-compromised')).toHaveText(
		'主机已失陷'
	);
});

test('compromised KPI card links to the host_compromised alert filter', async ({ page }) => {
	test.setTimeout(180_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	// Overview card: carries the API window and host_compromised=true.
	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	const overviewLink = page.getByTestId('overview-compromised-link');
	await expect(overviewLink).toHaveAttribute(
		'href',
		/^\/alerts\?.*host_compromised=true.*from=.*to=/
	);

	// Clicking navigates to /alerts with the filter checked and only groups
	// containing compromised alerts returned by the server.
	const groupsResponse = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			url.pathname === '/api/v1/alerts/groups' &&
			url.searchParams.get('host_compromised') === 'true'
		);
	});
	await overviewLink.click();
	await expect(page).toHaveURL(/\/alerts\?.*host_compromised=true/);
	await expect(page.getByRole('heading', { name: '告警处置' })).toBeVisible();
	const checkbox = page.getByTestId('filter-host-compromised');
	await expect(checkbox).toBeChecked();
	const groups = await groupsResponse;
	expect(groups.status()).toBe(200);
	const body = (await groups.json()) as { items?: Array<{ host_compromised?: boolean }> };
	expect(body.items?.length ?? 0).toBeGreaterThan(0);
	expect(body.items?.every((item) => item.host_compromised === true)).toBe(true);
	await waitForAlertRow(page, HIGH_ALERT.signatureZh);
	await expect(alertGroupRow(page, DNS_ALERT.signatureZh)).toHaveCount(0);

	// Unchecking the filter restores the unfiltered groups list.
	const unfilteredGroups = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return url.pathname === '/api/v1/alerts/groups' && !url.searchParams.has('host_compromised');
	});
	await checkbox.uncheck();
	expect((await unfilteredGroups).status()).toBe(200);
	await waitForAlertRow(page, DNS_ALERT.signatureZh);
	await expect(page).not.toHaveURL(/host_compromised=true/);

	// Filtered workbench card: keeps the active filters and effective window.
	const filteredResponse = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			url.pathname === '/api/v1/dashboard' &&
			url.searchParams.get('event_type') === HIGH_ALERT.eventType
		);
	});
	await page.goto(
		`${base}/dashboard?event_type=${encodeURIComponent(HIGH_ALERT.eventType)}`
	);
	expect((await filteredResponse).status()).toBe(200);
	const workbenchLink = page.getByTestId('workbench-compromised-link');
	const workbenchHref = await workbenchLink.getAttribute('href');
	expect(workbenchHref).toContain('host_compromised=true');
	expect(workbenchHref).toContain(`event_type=${HIGH_ALERT.eventType}`);
	expect(workbenchHref).toContain('from=');
	expect(workbenchHref).toContain('to=');
	const scopedGroups = page.waitForResponse((res) => {
		const url = new URL(res.url());
		return (
			url.pathname === '/api/v1/alerts/groups' &&
			url.searchParams.get('host_compromised') === 'true' &&
			url.searchParams.get('event_type') === HIGH_ALERT.eventType
		);
	});
	await workbenchLink.click();
	await expect(page).toHaveURL(/\/alerts\?.*host_compromised=true/);
	await expect(page).toHaveURL(/event_type=network_attack/);
	await expect(page.getByTestId('filter-host-compromised')).toBeChecked();
	expect((await scopedGroups).status()).toBe(200);
});
