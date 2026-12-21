import { expect, test, type Page, type Route } from '@playwright/test';

import { fetchJson, loginAs, selectSettingsTab } from '../flows';
import { readState } from '../state';

const DEFAULT_SERVERS = [
	'ntp.aliyun.com',
	'ntp.tencent.com',
	'cn.pool.ntp.org',
	'time.cloudflare.com'
];

const SYNCED_STATUS = {
	service: 'systemd-timesyncd',
	available: true,
	active: true,
	synchronized: true,
	server: 'ntp.aliyun.com',
	server_address: '203.0.113.10',
	offset_ms: 52.094,
	last_sync: '2026-12-20T01:02:03Z',
	managed: true,
	message: null
};

const DEGRADED_STATUS = {
	service: null,
	available: false,
	active: false,
	synchronized: null,
	server: null,
	server_address: null,
	offset_ms: null,
	last_sync: null,
	managed: false,
	message: 'no supported NTP service found'
};

type JsonRecord = Record<string, unknown>;

async function fulfillJson(
	route: Route,
	body: unknown,
	status = 200,
	headers: Record<string, string> = {}
): Promise<void> {
	await route.fulfill({
		status,
		contentType: 'application/json',
		headers,
		body: JSON.stringify(body)
	});
}

function errorBody(code: string, message: string): JsonRecord {
	return { error: { code, message, field: null } };
}

async function baseSettings(page: Page, base: string): Promise<JsonRecord> {
	const current = await fetchJson(page, `${base}/api/v1/settings`);
	return {
		...current,
		ntp_enabled: true,
		ntp_servers: [...DEFAULT_SERVERS],
		draft_pending: false
	} as JsonRecord;
}

test('NTP tab: defaults, list editing, validation and PATCH draft payload', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	let mockSettings = await baseSettings(page, base);
	const patchBodies: JsonRecord[] = [];
	const systemRequests: string[] = [];

	await page.route('**/api/v1/settings', async (route) => {
		const request = route.request();
		if (new URL(request.url()).pathname !== '/api/v1/settings') {
			await route.continue();
			return;
		}
		if (request.method() === 'GET') {
			await fulfillJson(route, mockSettings);
			return;
		}
		if (request.method() === 'PATCH') {
			const body = request.postDataJSON() as JsonRecord;
			patchBodies.push(body);
			mockSettings = {
				...mockSettings,
				...(typeof body.ntp_enabled === 'boolean' ? { ntp_enabled: body.ntp_enabled } : {}),
				...(Array.isArray(body.ntp_servers) ? { ntp_servers: body.ntp_servers } : {}),
				draft_pending: true
			};
			await fulfillJson(route, mockSettings);
			return;
		}
		await route.abort();
	});
	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		systemRequests.push(`${request.method()} ${pathname}`);
		if (request.method() === 'GET' && pathname === '/api/v1/system/ntp/status') {
			await fulfillJson(route, SYNCED_STATUS);
			return;
		}
		await route.abort();
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true }).first()).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const panel = page.getByTestId('ntp-panel');
	await expect(panel).toBeVisible();
	await expect(page.getByTestId('ntp-status-card')).toBeVisible();

	const toggle = page.getByTestId('ntp-enabled-toggle');
	await expect(toggle).toBeChecked();
	for (let index = 0; index < DEFAULT_SERVERS.length; index += 1) {
		await expect(page.getByTestId(`ntp-server-input-${index}`)).toHaveValue(
			DEFAULT_SERVERS[index]
		);
	}
	await expect(page.getByTestId('ntp-move-up-0')).toBeDisabled();
	await expect(page.getByTestId('ntp-move-down-3')).toBeDisabled();
	await expect(page.getByTestId('ntp-server-input-1')).toHaveAttribute(
		'aria-describedby',
		'ntp-server-1-help'
	);

	// Add appends an empty input and focuses it; delete removes it again.
	await page.getByTestId('ntp-add-server-button').click();
	const addedInput = page.getByTestId('ntp-server-input-4');
	await expect(addedInput).toBeVisible();
	await expect(addedInput).toHaveValue('');
	await expect(addedInput).toBeFocused();
	await page.getByTestId('ntp-remove-server-4').click();
	await expect(page.getByTestId('ntp-server-input-4')).toHaveCount(0);

	// Move down with the keyboard then move back up with the button.
	const moveDown = page.getByTestId('ntp-move-down-0');
	await moveDown.focus();
	await expect(moveDown).toBeFocused();
	await page.keyboard.press('Enter');
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue('ntp.tencent.com');
	await expect(page.getByTestId('ntp-server-input-1')).toHaveValue('ntp.aliyun.com');
	await page.getByTestId('ntp-move-up-1').click();
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue('ntp.aliyun.com');
	await expect(page.getByTestId('ntp-server-input-1')).toHaveValue('ntp.tencent.com');

	// Invalid hostname: local validation shows the Chinese error and sends no PATCH.
	const firstInput = page.getByTestId('ntp-server-input-0');
	await firstInput.fill('bad_host');
	await page.getByTestId('ntp-save-button').click();
	await expect(page.getByTestId('ntp-server-row-0').getByRole('alert')).toContainText(
		'只能包含字母、数字、点、冒号和连字符。'
	);
	await expect(firstInput).toHaveAttribute('aria-invalid', 'true');
	const errorId = await firstInput.getAttribute('aria-describedby');
	expect(errorId).toBe('ntp-server-0-error');
	await expect(page.locator(`#${errorId}`)).toContainText(
		'只能包含字母、数字、点、冒号和连字符。'
	);
	await expect(page.getByTestId('ntp-form-error')).toBeVisible();
	expect(patchBodies, 'invalid input must not send PATCH').toHaveLength(0);

	// Editing clears that row's error.
	await page.getByTestId('ntp-server-input-0').fill('ntp.aliyun.com');
	await expect(page.getByTestId('ntp-server-row-0').getByRole('alert')).toHaveCount(0);

	// Add a valid fifth server and save the draft.
	await page.getByTestId('ntp-add-server-button').click();
	await page.getByTestId('ntp-server-input-4').fill('ntp.example.com');
	const [patchResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings' &&
				res.request().method() === 'PATCH'
		),
		page.getByTestId('ntp-save-button').click()
	]);
	expect(patchResponse.status()).toBe(200);
	expect(patchBodies).toEqual([{ ntp_servers: [...DEFAULT_SERVERS, 'ntp.example.com'] }]);
	await expect(page.getByTestId('ntp-save-notice')).toContainText('NTP 配置已保存到草稿');
	await expect(page.getByTestId('ntp-save-notice')).toContainText('请到「应用」页应用配置');

	// After saving, draft_pending disables host push with a Chinese hint.
	await expect(page.getByTestId('ntp-push-button')).toBeDisabled();
	await expect(page.getByTestId('ntp-push-hint')).toContainText('请先保存并应用配置草稿');
	expect(systemRequests.filter((entry) => !entry.startsWith('GET /api/v1/system/ntp/status'))).toEqual(
		[]
	);
});

test('NTP status card, degraded message, push errors and resync', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const mockSettings = await baseSettings(page, base);
	let statusPayload: JsonRecord = SYNCED_STATUS;
	let applyMode: 'no_service' | 'rate_limited' | 'ok' = 'no_service';
	let statusRequests = 0;
	let applyRequests = 0;
	let resyncRequests = 0;
	const systemRequests: string[] = [];

	await page.route('**/api/v1/settings', async (route) => {
		const request = route.request();
		if (
			new URL(request.url()).pathname === '/api/v1/settings' &&
			request.method() === 'GET'
		) {
			await fulfillJson(route, mockSettings);
			return;
		}
		await route.abort();
	});
	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		systemRequests.push(`${request.method()} ${pathname}`);
		if (request.method() === 'GET' && pathname === '/api/v1/system/ntp/status') {
			statusRequests += 1;
			await fulfillJson(route, statusPayload);
			return;
		}
		if (request.method() === 'POST' && pathname === '/api/v1/system/ntp/apply') {
			applyRequests += 1;
			if (applyMode === 'no_service') {
				await fulfillJson(
					route,
					errorBody(
						'host_control_failed',
						'ntp_no_service: no supported NTP service found'
					),
					503
				);
				return;
			}
			if (applyMode === 'rate_limited') {
				await fulfillJson(
					route,
					errorBody('rate_limited', 'NTP control was requested recently; retry in 7s'),
					429,
					{ 'retry-after': '7' }
				);
				return;
			}
			await fulfillJson(route, {
				applied: true,
				enabled: true,
				servers: [...DEFAULT_SERVERS]
			});
			return;
		}
		if (request.method() === 'POST' && pathname === '/api/v1/system/ntp/resync') {
			resyncRequests += 1;
			await fulfillJson(route, { resynced: true });
			return;
		}
		await route.abort();
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByText('已应用版本', { exact: true }).first()).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const card = page.getByTestId('ntp-status-card');
	await expect(card).toBeVisible();

	await expect(card.getByTestId('ntp-status-badge')).toContainText('已同步');
	await expect(card.getByTestId('ntp-status-service')).toContainText('主机时间同步服务');
	await expect(card.getByTestId('ntp-status-server')).toContainText('ntp.aliyun.com');
	await expect(card.getByTestId('ntp-status-server')).toContainText('203.0.113.10');
	await expect(card.getByTestId('ntp-status-offset')).toHaveText('+52.094 ms');
	await expect(card.getByTestId('ntp-status-last-sync')).toHaveText('2026-12-20 09:02:03');
	await expect(card.getByText('最后同步时间（北京时间）')).toBeVisible();
	await expect(card.getByTestId('ntp-status-managed')).toContainText('由 Sentinel 管理');
	await expect(page.getByTestId('ntp-push-button')).toBeEnabled();

	// Degraded status after an explicit refresh.
	statusPayload = DEGRADED_STATUS;
	const requestsBeforeRefresh = statusRequests;
	await page.getByTestId('ntp-refresh-button').click();
	await expect(card.getByTestId('ntp-status-badge')).toContainText('服务不可用');
	await expect(card.getByTestId('ntp-status-message')).toContainText(
		'主机上没有可管理的时间同步服务'
	);
	expect(statusRequests).toBeGreaterThan(requestsBeforeRefresh);

	// Dialog focus moves to the first action; Escape cancels and returns focus.
	await page.getByTestId('ntp-push-button').click();
	let dialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await expect(dialog).toBeVisible();
	await expect(dialog.getByTestId('ntp-dialog-cancel')).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(dialog).toHaveCount(0);
	await expect(page.getByTestId('ntp-push-button')).toBeFocused();

	// Push 503 host_control_failed -> Chinese helper error inside the dialog.
	await page.getByTestId('ntp-push-button').click();
	dialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await expect(dialog).toBeVisible();
	await dialog.getByTestId('ntp-dialog-confirm').click();
	await expect(dialog.getByTestId('ntp-dialog-error')).toContainText(
		'主机上没有可管理的时间同步服务'
	);
	expect(applyRequests).toBe(1);
	await dialog.getByTestId('ntp-dialog-cancel').click();
	await expect(dialog).toHaveCount(0);

	// Push 429 rate_limited -> cooldown message with Retry-After seconds.
	applyMode = 'rate_limited';
	await page.getByTestId('ntp-push-button').click();
	dialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await dialog.getByTestId('ntp-dialog-confirm').click();
	await expect(dialog.getByTestId('ntp-dialog-error')).toContainText('7 秒后再试');
	expect(applyRequests).toBe(2);
	await dialog.getByTestId('ntp-dialog-cancel').click();
	await expect(dialog).toHaveCount(0);

	// Push succeeds, refreshes status and shows the success notice.
	applyMode = 'ok';
	statusPayload = SYNCED_STATUS;
	await page.getByTestId('ntp-push-button').click();
	dialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await dialog.getByTestId('ntp-dialog-confirm').click();
	await expect(page.getByTestId('ntp-control-notice')).toContainText('NTP 配置已下发到主机');
	await expect(card.getByTestId('ntp-status-badge')).toContainText('已同步');
	expect(applyRequests).toBe(3);

	// Resync is mocked and never reaches the real control helper.
	await page.getByTestId('ntp-resync-button').click();
	const resyncDialog = page.getByRole('alertdialog', { name: '确认重新同步主机时间' });
	await expect(resyncDialog).toBeVisible();
	const [resyncResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/system/ntp/resync' &&
				res.request().method() === 'POST'
		),
		resyncDialog.getByTestId('ntp-dialog-confirm').click()
	]);
	expect(resyncResponse.status()).toBe(200);
	await expect(page.getByTestId('ntp-control-notice')).toContainText('已请求主机重新同步时间');
	expect(resyncRequests).toBe(1);

	for (const entry of systemRequests) {
		expect(
			[
				'GET /api/v1/system/ntp/status',
				'POST /api/v1/system/ntp/apply',
				'POST /api/v1/system/ntp/resync'
			],
			`unexpected system call ${entry}`
		).toContain(entry);
	}
});

test('NTP draft marks stale on external refresh and reset loads the latest config', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	let serverSettings = await baseSettings(page, base);
	let settingsGets = 0;
	await page.route('**/api/v1/settings', async (route) => {
		const request = route.request();
		if (
			new URL(request.url()).pathname === '/api/v1/settings' &&
			request.method() === 'GET'
		) {
			settingsGets += 1;
			await fulfillJson(route, serverSettings);
			return;
		}
		await route.abort();
	});
	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() === 'GET' && pathname === '/api/v1/system/ntp/status') {
			await fulfillJson(route, SYNCED_STATUS);
			return;
		}
		await route.abort();
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const firstInput = page.getByTestId('ntp-server-input-0');
	await expect(firstInput).toHaveValue('ntp.aliyun.com');
	await expect(page.getByTestId('ntp-stale-banner')).toHaveCount(0);

	// Make a local dirty edit.
	await firstInput.fill('ntp.local.example');
	await expect(page.getByTestId('ntp-save-button')).toBeEnabled();

	// Simulate an external settings refresh through the page header refresh.
	serverSettings = {
		...serverSettings,
		ntp_enabled: true,
		ntp_servers: ['ntp.external.example', 'time.cloudflare.com']
	};
	const getsBeforeRefresh = settingsGets;
	const [settingsResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings' &&
				res.request().method() === 'GET'
		),
		page.getByRole('button', { name: '刷新', exact: true }).click()
	]);
	expect(settingsResponse.status()).toBe(200);
	expect(settingsGets).toBeGreaterThan(getsBeforeRefresh);

	// Dirty draft is preserved and the stale banner explains how to recover.
	await expect(firstInput).toHaveValue('ntp.local.example');
	await expect(page.getByTestId('ntp-stale-banner')).toBeVisible();
	await expect(page.getByTestId('ntp-stale-banner')).toContainText('配置已在其他位置更新');
	await expect(page.getByTestId('ntp-reset-button')).toHaveText('放弃草稿并加载最新配置');

	// Reset adopts the latest server snapshot instead of the old baseline.
	await page.getByTestId('ntp-reset-button').click();
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue('ntp.external.example');
	await expect(page.getByTestId('ntp-server-input-1')).toHaveValue('time.cloudflare.com');
	await expect(page.getByTestId('ntp-server-input-2')).toHaveCount(0);
	await expect(page.getByTestId('ntp-stale-banner')).toHaveCount(0);
	await expect(page.getByTestId('ntp-reset-button')).toHaveText('重置更改');
	await expect(page.getByTestId('ntp-save-button')).toBeDisabled();

	// A clean refresh after reset syncs directly without becoming stale.
	serverSettings = {
		...serverSettings,
		ntp_servers: [...DEFAULT_SERVERS]
	};
	await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings' &&
				res.request().method() === 'GET'
		),
		page.getByRole('button', { name: '刷新', exact: true }).click()
	]);
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue('ntp.aliyun.com');
	await expect(page.getByTestId('ntp-stale-banner')).toHaveCount(0);
});

test('NTP panel has no horizontal overflow at target viewports', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const mockSettings = await baseSettings(page, base);
	let statusRequests = 0;
	await page.route('**/api/v1/settings', async (route) => {
		const request = route.request();
		if (
			new URL(request.url()).pathname === '/api/v1/settings' &&
			request.method() === 'GET'
		) {
			await fulfillJson(route, mockSettings);
			return;
		}
		await route.abort();
	});
	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() === 'GET' && pathname === '/api/v1/system/ntp/status') {
			statusRequests += 1;
			await fulfillJson(route, SYNCED_STATUS);
			return;
		}
		await route.abort();
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	await expect(page.getByTestId('ntp-panel')).toBeVisible();
	await expect(page.getByTestId('ntp-status-badge')).toContainText('已同步');

	const viewports = [
		{ width: 720, height: 900 },
		{ width: 1024, height: 768 },
		{ width: 1440, height: 900 },
		{ width: 1920, height: 1080 }
	];
	for (const viewport of viewports) {
		await page.setViewportSize(viewport);
		await page.evaluate(
			() =>
				new Promise<void>((resolve) => {
					requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
				})
		);
		const metrics = await page.evaluate(() => ({
			scrollWidth: document.documentElement.scrollWidth,
			bodyScrollWidth: document.body.scrollWidth,
			innerWidth: window.innerWidth
		}));
		expect(
			metrics.scrollWidth,
			`NTP panel @ ${viewport.width}x${viewport.height}: horizontal overflow`
		).toBeLessThanOrEqual(metrics.innerWidth + 1);
		expect(
			metrics.bodyScrollWidth,
			`NTP panel body @ ${viewport.width}x${viewport.height}: horizontal overflow`
		).toBeLessThanOrEqual(metrics.innerWidth + 1);

		const input = page.getByTestId('ntp-server-input-0');
		await expect(input).toBeVisible();
		await expect(input).toBeEnabled();
		const edited = `host-${viewport.width}.example.com`;
		await input.fill(edited);
		await expect(input).toHaveValue(edited);
		await expect(page.getByTestId('ntp-save-button')).toBeEnabled();
		await page.getByTestId('ntp-reset-button').click();
		await expect(input).toHaveValue('ntp.aliyun.com');

		const addButton = page.getByTestId('ntp-add-server-button');
		await expect(addButton).toBeVisible();
		await expect(addButton).toBeEnabled();
		if (viewport.width === 720) {
			await addButton.click();
			await expect(page.getByTestId('ntp-server-input-4')).toBeVisible();
			await page.getByTestId('ntp-remove-server-4').click();
			await expect(page.getByTestId('ntp-server-input-4')).toHaveCount(0);
		}

		const refreshButton = page.getByTestId('ntp-refresh-button');
		await expect(refreshButton).toBeVisible();
		await expect(refreshButton).toBeEnabled();
		const before = statusRequests;
		await refreshButton.click();
		await expect(page.getByTestId('ntp-status-badge')).toContainText('已同步');
		await expect.poll(() => statusRequests).toBeGreaterThan(before);
	}
});

test('viewer cannot see NTP configuration', async ({ page }) => {
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.viewer.username, state.viewer.password);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '仅管理员可访问配置管理' })).toBeVisible();
	await expect(page.getByTestId('ntp-panel')).toHaveCount(0);
	await expect(page.getByRole('tab', { name: '时间同步' })).toHaveCount(0);
});
