import { expect, test, type Page } from '@playwright/test';

import {
	fetchJson,
	loginAs,
	saveAll,
	selectSettingsGroup,
	selectSettingsTab,
	topbarSaveButton
} from '../flows';
import { errorBody, fulfillJson, type JsonRecord } from '../mocks';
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

async function baseSettings(page: Page, base: string): Promise<JsonRecord> {
	const current = await fetchJson(page, `${base}/api/v1/settings`);
	return {
		...current,
		ntp_enabled: true,
		ntp_servers: [...DEFAULT_SERVERS]
	} as JsonRecord;
}

interface SettingsMocks {
	settings: JsonRecord;
	patchBodies: JsonRecord[];
	applyBodies: JsonRecord[];
	writes: string[];
}

/** Mock GET/PATCH /api/v1/settings and POST /api/v1/settings/apply in memory. */
async function installSettingsMocks(
	page: Page,
	initial: JsonRecord
): Promise<SettingsMocks> {
	const state: SettingsMocks = {
		settings: { ...initial },
		patchBodies: [],
		applyBodies: [],
		writes: []
	};
	await page.route('**/api/v1/settings', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (pathname !== '/api/v1/settings') {
			await route.continue();
			return;
		}
		if (request.method() === 'GET') {
			await fulfillJson(route, state.settings);
			return;
		}
		if (request.method() === 'PATCH') {
			const body = request.postDataJSON() as JsonRecord;
			state.patchBodies.push(body);
			state.writes.push('PATCH /api/v1/settings');
			state.settings = {
				...state.settings,
				...body
			};
			await fulfillJson(route, state.settings);
			return;
		}
		await route.abort();
	});
	await page.route('**/api/v1/settings/apply', async (route) => {
		const request = route.request();
		if (request.method() !== 'POST') {
			await route.continue();
			return;
		}
		state.applyBodies.push((request.postDataJSON() ?? {}) as JsonRecord);
		state.writes.push('POST /api/v1/settings/apply');
		const previousApplied =
			typeof state.settings.applied_version === 'number'
				? state.settings.applied_version
				: 0;
		const previousLatest =
			state.settings.last_apply &&
			typeof (state.settings.last_apply as { version?: unknown }).version === 'number'
				? ((state.settings.last_apply as { version: number }).version)
				: previousApplied;
		const version = previousLatest + 1;
		const at = new Date().toISOString();
		state.settings = {
			...state.settings,
			applied_version: version,
			last_apply: {
				version,
				status: 'applied',
				message: 'configuration applied',
				files: [],
				at
			}
		};
		await fulfillJson(route, {
			applied_runtime: [],
			needs_restart: [],
			files: [],
			drift: false,
			drift_files: [],
			message: 'configuration applied'
		});
	});
	return state;
}

test('NTP tab: defaults, list editing, validation blocking save and merged PATCH payload', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const initialSettings = await baseSettings(page, base);
	const settingsMocks = await installSettingsMocks(page, initialSettings);
	const systemRequests: string[] = [];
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
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const panel = page.getByTestId('ntp-panel');
	await expect(panel).toBeVisible();
	await expect(page.getByTestId('ntp-status-card')).toBeVisible();
	const saveButton = topbarSaveButton(page);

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
	await expect(page.getByTestId('ntp-push-button')).toBeEnabled();
	await expect(page.getByTestId('ntp-push-hint')).toHaveText(
		'显式下发使用当前已应用的 NTP 配置；表单中的更改请点击顶栏保存统一应用。'
	);
	await expect(page.getByTestId('ntp-save-button')).toHaveCount(0);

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

	// Invalid hostname: local validation shows the Chinese error in real time and
	// the save is blocked in the validate stage without sending PATCH/apply.
	const firstInput = page.getByTestId('ntp-server-input-0');
	await firstInput.fill('bad_host');
	await expect(page.getByTestId('ntp-server-row-0').getByRole('alert')).toContainText(
		'只能包含字母、数字、点、冒号和连字符。'
	);
	await expect(firstInput).toHaveAttribute('aria-invalid', 'true');
	const errorId = await firstInput.getAttribute('aria-describedby');
	expect(errorId).toBe('ntp-server-0-error');
	await expect(page.locator(`#${errorId}`)).toContainText(
		'只能包含字母、数字、点、冒号和连字符。'
	);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	expect(settingsMocks.patchBodies).toHaveLength(0);
	expect(settingsMocks.applyBodies).toHaveLength(0);

	await saveAll(page, { expectState: 'error', timeout: 15_000 });
	expect(settingsMocks.patchBodies, 'invalid input must not send PATCH').toHaveLength(0);
	expect(settingsMocks.applyBodies, 'invalid input must not send apply').toHaveLength(0);
	expect(settingsMocks.writes).toEqual([]);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');
	const savePanel = page.getByTestId('save-panel');
	await expect(savePanel).toBeVisible();
	await expect(savePanel.getByTestId('save-global-notice')).toContainText('校验');
	const failedItem = savePanel.getByTestId('save-item').first();
	await expect(failedItem).toHaveAttribute('data-item-status', 'failed');
	await expect(failedItem).toContainText('只能包含字母、数字、点、冒号和连字符');

	// Locating the failed item switches to the NTP tab and focuses the bad row.
	await failedItem.getByTestId('save-item-locate').click();
	await expect(savePanel).toHaveCount(0);
	await expect(firstInput).toBeFocused();

	// Editing clears that row's error; reverting to the original value removes
	// the contribution from the queue.
	await firstInput.fill('ntp.aliyun.com');
	await expect(page.getByTestId('ntp-server-row-0').getByRole('alert')).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');

	// Add a valid fifth server and stage it again.
	await page.getByTestId('ntp-add-server-button').click();
	await page.getByTestId('ntp-server-input-4').fill('ntp.example.com');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	// Combine with a config field edit: both groups merge into one
	// settings:config item and one PATCH payload.
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'syslog 外发');
	const syslogInput = page.getByTestId('setting-syslog-host').locator('input').first();
	await syslogInput.fill('siem-ntp-merge.e2e.test');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');

	const [patchResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings' &&
				res.request().method() === 'PATCH'
		),
		saveAll(page)
	]);
	expect(patchResponse.status()).toBe(200);
	expect(settingsMocks.patchBodies).toEqual([
		{
			ntp_servers: [...DEFAULT_SERVERS, 'ntp.example.com'],
			syslog_host: 'siem-ntp-merge.e2e.test'
		}
	]);
	expect(settingsMocks.applyBodies).toHaveLength(1);
	expect(settingsMocks.writes).toEqual([
		'PATCH /api/v1/settings',
		'POST /api/v1/settings/apply'
	]);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');

	// After applying, the remounted forms show the saved values and push stays
	// enabled regardless of any earlier draft state.
	await selectSettingsGroup(page, 'syslog 外发');
	await expect(
		page.getByTestId('setting-syslog-host').locator('input').first()
	).toHaveValue('siem-ntp-merge.e2e.test');
	await selectSettingsTab(page, '时间同步');
	await expect(page.getByTestId('ntp-server-input-4')).toHaveValue('ntp.example.com');
	await expect(page.getByTestId('ntp-push-button')).toBeEnabled();
	await expect(page.getByTestId('ntp-push-hint')).toContainText('表单中的更改请点击顶栏保存统一应用');
	expect(systemRequests.filter((entry) => !entry.startsWith('GET /api/v1/system/ntp/status'))).toEqual(
		[]
	);
});

test('NTP status card, degraded message, push/resync queueing and save-panel errors', async ({
	page
}) => {
	test.setTimeout(120_000);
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
					errorBody('rate_limited', 'NTP control was requested recently; retry in 60s'),
					429,
					{ 'retry-after': '60' }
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
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const card = page.getByTestId('ntp-status-card');
	await expect(card).toBeVisible();
	const saveButton = topbarSaveButton(page);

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
	await expect(dialog).toContainText('确认后将加入待保存队列');
	await expect(dialog.getByTestId('ntp-dialog-cancel')).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(dialog).toHaveCount(0);
	await expect(page.getByTestId('ntp-push-button')).toBeFocused();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');

	// Confirming push only enqueues the action: no network call until topbar save.
	await page.getByTestId('ntp-push-button').click();
	dialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await expect(dialog).toBeVisible();
	await dialog.getByTestId('ntp-dialog-confirm').click();
	await expect(dialog).toHaveCount(0);
	await expect(page.getByTestId('ntp-control-notice')).toContainText(
		'已加入待保存队列，点击顶栏保存后执行'
	);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	expect(applyRequests, 'confirming push must not call the host').toBe(0);
	await expect(page.getByTestId('ntp-push-button')).toBeEnabled();
	await expect(page.getByTestId('ntp-push-hint')).toContainText('表单中的更改请点击顶栏保存统一应用');

	// Saving runs the action; 503 host_control_failed fails after retries and
	// shows the Chinese error in the save panel (no dialog-local error).
	await saveAll(page, { expectState: 'error', timeout: 20_000 });
	expect(applyRequests).toBe(3);
	const savePanel = page.getByTestId('save-panel');
	await expect(savePanel).toBeVisible();
	const failedItem = savePanel.getByTestId('save-item').first();
	await expect(failedItem).toHaveAttribute('data-item-status', 'failed');
	await expect(failedItem).toContainText('主机上没有可管理的时间同步服务');
	await expect(savePanel.getByTestId('save-summary')).toContainText('失败 1');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');
	await expect(page.getByTestId('ntp-dialog-error')).toHaveCount(0);

	// Retry with 429 (Retry-After above the auto-wait threshold) surfaces the
	// Chinese cooldown message in the panel.
	applyMode = 'rate_limited';
	const retryFailed = savePanel.getByTestId('save-retry-failed');
	await expect(retryFailed).toBeVisible();
	const [rateLimitedResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/system/ntp/apply' &&
				res.request().method() === 'POST'
		),
		retryFailed.click()
	]);
	expect(rateLimitedResponse.status()).toBe(429);
	expect(applyRequests).toBe(4);
	await expect(saveButton).toHaveAttribute('data-save-state', 'error');
	await expect(savePanel.getByTestId('save-item').first()).toContainText('60 秒后再试');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');

	// Retry again with a successful mock; the item clears and status refreshes.
	applyMode = 'ok';
	statusPayload = SYNCED_STATUS;
	const statusBeforeSuccess = statusRequests;
	const [successResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/system/ntp/apply' &&
				res.request().method() === 'POST'
		),
		savePanel.getByTestId('save-retry-failed').click()
	]);
	expect(successResponse.status()).toBe(200);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');
	await expect(savePanel.getByTestId('save-summary')).toContainText('成功 1');
	await expect(savePanel.getByTestId('save-summary')).toContainText('失败 0');
	await expect(savePanel.getByTestId('save-summary')).toContainText('时间同步配置已下发到主机');
	await expect.poll(() => statusRequests).toBeGreaterThan(statusBeforeSuccess);
	await expect(card.getByTestId('ntp-status-badge')).toContainText('已同步');
	await expect(page.getByTestId('ntp-control-notice')).toHaveCount(0);
	await savePanel.getByTestId('save-panel-close').click();
	await expect(savePanel).toHaveCount(0);

	// Resync: cancel does nothing; confirm enqueues and save executes it once.
	await page.getByTestId('ntp-resync-button').click();
	const resyncDialog = page.getByRole('alertdialog', { name: '确认重新同步主机时间' });
	await expect(resyncDialog).toBeVisible();
	await expect(resyncDialog).toContainText('确认后将加入待保存队列');
	await resyncDialog.getByTestId('ntp-dialog-cancel').click();
	await expect(resyncDialog).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	expect(resyncRequests).toBe(0);

	await page.getByTestId('ntp-resync-button').click();
	const resyncConfirm = page.getByRole('alertdialog', { name: '确认重新同步主机时间' });
	await resyncConfirm.getByTestId('ntp-dialog-confirm').click();
	await expect(resyncConfirm).toHaveCount(0);
	await expect(page.getByTestId('ntp-control-notice')).toBeVisible();
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	expect(resyncRequests, 'confirming resync must not call the host').toBe(0);

	const [resyncResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/system/ntp/resync' &&
				res.request().method() === 'POST'
		),
		saveAll(page)
	]);
	expect(resyncResponse.status()).toBe(200);
	expect(resyncRequests).toBe(1);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');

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

test('NTP edit marks stale on external refresh, reset clears its queue contribution', async ({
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
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	const firstInput = page.getByTestId('ntp-server-input-0');
	const saveButton = topbarSaveButton(page);
	await expect(firstInput).toHaveValue('ntp.aliyun.com');
	await expect(page.getByTestId('ntp-stale-banner')).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');

	// Make a local dirty edit; it is staged in the queue.
	await firstInput.fill('ntp.local.example');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');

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
	await expect(page.getByTestId('ntp-reset-button')).toHaveText('放弃更改并加载最新配置');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');

	// Reset adopts the latest server snapshot and clears the queue contribution.
	await page.getByTestId('ntp-reset-button').click();
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue('ntp.external.example');
	await expect(page.getByTestId('ntp-server-input-1')).toHaveValue('time.cloudflare.com');
	await expect(page.getByTestId('ntp-server-input-2')).toHaveCount(0);
	await expect(page.getByTestId('ntp-stale-banner')).toHaveCount(0);
	await expect(page.getByTestId('ntp-reset-button')).toHaveText('重置更改');
	await expect(page.getByTestId('ntp-reset-button')).toBeDisabled();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');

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
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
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
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await selectSettingsTab(page, '时间同步');
	await expect(page.getByTestId('ntp-panel')).toBeVisible();
	await expect(page.getByTestId('ntp-status-badge')).toContainText('已同步');
	const saveButton = topbarSaveButton(page);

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
		await expect(saveButton).toHaveAttribute('data-pending-count', '1');
		await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
		await page.getByTestId('ntp-reset-button').click();
		await expect(input).toHaveValue('ntp.aliyun.com');
		await expect(saveButton).toHaveAttribute('data-pending-count', '0');
		await expect(saveButton).toHaveAttribute('data-save-state', 'idle');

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
