import { expect, test, type Page } from '@playwright/test';

import {
	clickNav,
	closeSavePanel,
	fetchJson,
	loginAs,
	openSavePanel,
	saveAll,
	selectSettingsGroup,
	selectSettingsTab,
	syslogHostInput,
	topbarSaveButton
} from '../flows';
import { errorBody, fulfillJson, installRestartMocks, type JsonRecord } from '../mocks';
import { readState } from '../state';

const NTP_STATUS = {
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

const NTP_SERVERS = ['ntp.aliyun.com', 'ntp.tencent.com'];

/** Record every non-GET API write issued by the page after this call. */
function trackWrites(page: Page): string[] {
	const writes: string[] = [];
	page.on('request', (request) => {
		const method = request.method();
		if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return;
		const url = new URL(request.url());
		if (url.pathname.startsWith('/api/v1/')) {
			writes.push(`${method} ${url.pathname}`);
		}
	});
	return writes;
}

test('staging config and NTP edits sends no write request; panel lists danger/restart hints and undo/discard clear the queue', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const current = await fetchJson(page, `${base}/api/v1/settings`);
	const mockSettings: JsonRecord = {
		...current,
		ntp_enabled: true,
		ntp_servers: [...NTP_SERVERS]
	};

	const writes = trackWrites(page);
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
			await fulfillJson(route, NTP_STATUS);
			return;
		}
		await route.abort();
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);

	// Edit a config field: staged immediately, no PATCH/apply.
	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill('siem-staged.e2e.test');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	await expect(saveButton).toHaveAttribute('aria-label', '保存更改（待保存 1 项）');
	expect(writes, 'config edit must not send writes').toEqual([]);

	// Edit an NTP field: merges into the same settings:config item.
	await selectSettingsTab(page, '时间同步');
	await page.getByTestId('ntp-server-input-0').fill('ntp.staged.example');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	let panel = await openSavePanel(page);
	await expect(panel.getByTestId('save-item')).toHaveCount(1);
	await expect(panel.getByTestId('save-item').first()).toContainText('保存设置更改（2 项）');
	await expect(panel.getByTestId('save-restart-hint')).toContainText('最长约 90 秒');
	await expect(panel.getByTestId('save-danger-summary')).toHaveCount(0);
	await panel.getByTestId('save-panel-close').click();

	// NTP reset clears only the NTP contribution.
	await page.getByTestId('ntp-reset-button').click();
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue('ntp.aliyun.com');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	panel = await openSavePanel(page);
	await expect(panel.getByTestId('save-item').first()).toContainText('保存设置更改（1 项）');
	await panel.getByTestId('save-panel-close').click();

	// Re-edit NTP and enqueue a dangerous NTP push via its confirmation dialog.
	await page.getByTestId('ntp-server-input-0').fill('ntp.staged.example');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await page.getByTestId('ntp-push-button').click();
	const pushDialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await expect(pushDialog).toContainText('确认后将加入待保存队列');
	await pushDialog.getByTestId('ntp-dialog-confirm').click();
	await expect(pushDialog).toHaveCount(0);
	await expect(page.getByTestId('ntp-control-notice')).toContainText(
		'已加入待保存队列，点击顶栏保存后执行'
	);
	await expect(saveButton).toHaveAttribute('data-pending-count', '2');
	expect(writes, 'confirming NTP push must not send writes').toEqual([]);

	panel = await openSavePanel(page);
	await expect(panel.getByTestId('save-item')).toHaveCount(2);
	const dangerItems = panel.locator('[data-testid="save-item"][data-item-danger="true"]');
	await expect(dangerItems).toHaveCount(1);
	await expect(dangerItems.first()).toHaveAttribute('data-domain', 'ntp');
	await expect(dangerItems.first()).toContainText('下发生效时间同步配置到主机');
	await expect(panel.getByTestId('save-danger-summary')).toContainText('1 项危险操作');
	await expect(panel.getByTestId('save-restart-hint')).toBeVisible();

	// Single undo removes the NTP action and its notice.
	await dangerItems.first().getByTestId('save-item-undo').click();
	await expect(panel.getByTestId('save-item')).toHaveCount(1);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(page.getByTestId('ntp-control-notice')).toHaveCount(0);
	await expect(panel.getByTestId('save-danger-summary')).toHaveCount(0);

	// Discard-all requires confirmation; cancel keeps the queue, confirm clears it.
	await panel.getByTestId('save-discard-all').click();
	const discardDialog = page.getByRole('alertdialog', { name: '确认撤销全部待保存更改' });
	await expect(discardDialog).toBeVisible();
	await expect(discardDialog).toContainText('1 项待保存更改');
	await discardDialog.getByTestId('save-cancel').click();
	await expect(discardDialog).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(panel.getByTestId('save-item')).toHaveCount(1);

	await panel.getByTestId('save-discard-all').click();
	await page.getByTestId('save-discard-all-confirm').click();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');
	await expect(panel.getByTestId('save-item')).toHaveCount(0);
	await expect(panel.getByTestId('save-empty')).toBeVisible();
	await expect(saveButton).toHaveAttribute('aria-label', '保存更改');

	expect(writes, 'staging, enqueueing and discarding must never send writes').toEqual([]);
});

test('saving a hot setting runs PATCH then apply without restart and clears the queue', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const before = await fetchJson(page, `${base}/api/v1/settings`);
	const nextHost =
		before.syslog_host === 'siem-save-hot.e2e.test'
			? 'siem-save-hot-2.e2e.test'
			: 'siem-save-hot.e2e.test';
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);
	const writes = trackWrites(page);

	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(nextHost);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	expect(writes, 'editing must not send requests').toEqual([]);

	const applyResponsePromise = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/settings/apply' &&
			res.request().method() === 'POST'
	);
	await saveAll(page, { closePanel: false, timeout: 30_000 });
	const applyResponse = await applyResponsePromise;
	expect(applyResponse.status()).toBe(200);
	const applyBody = (await applyResponse.json()) as JsonRecord;
	expect(applyBody.message).toBe('configuration applied');
	expect(applyBody.needs_restart ?? []).toEqual([]);
	for (const removed of ['version', 'status', 'diff', 'draft_pending', 'source_version']) {
		expect(applyBody, `apply response must not include ${removed}`).not.toHaveProperty(removed);
	}

	expect(writes, 'hot save must PATCH then apply with no restart').toEqual([
		'PATCH /api/v1/settings',
		'POST /api/v1/settings/apply'
	]);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');
	await expect(saveButton).toHaveAttribute('aria-label', '保存更改（已保存）');
	await expect(saveButton).toHaveAttribute('aria-busy', 'false');

	const panel = page.getByTestId('save-panel');
	await expect(panel).toBeVisible();
	await expect(panel.getByTestId('save-overview')).toContainText('待保存 0');
	await expect(panel.getByTestId('save-overview')).toContainText('失败 0');
	await expect(panel.getByTestId('save-summary')).toContainText('成功 1');
	await expect(panel.getByTestId('save-summary')).toContainText('失败 0');
	await expect(panel.getByTestId('save-summary')).toContainText('配置已应用');
	await expect(panel.getByTestId('save-item')).toHaveCount(0);
	await closeSavePanel(page);

	const after = await fetchJson(page, `${base}/api/v1/settings`);
	expect(after.syslog_host).toBe(nextHost);

	// The remounted form shows the applied value.
	await selectSettingsGroup(page, 'syslog 外发');
	await expect(syslogHostInput(page)).toHaveValue(nextHost);
});

test('undoing a queued edit resets local drafts so old fields do not reappear in later saves', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const before = await fetchJson(page, `${base}/api/v1/settings`);
	const baselineHost = String(before.syslog_host ?? '');
	const baselinePort =
		typeof before.syslog_port === 'number'
			? before.syslog_port
			: Number(before.syslog_port);
	const baselineNtp = Array.isArray(before.ntp_servers)
		? (before.ntp_servers as unknown[]).map((server) => String(server))
		: [];
	const editedHost = 'siem-undo-a.e2e.test';
	expect(baselineHost, 'fixture baseline host differs from edit').not.toBe(editedHost);
	const nextPort = baselinePort === 1514 ? 1515 : 1514;

	const writes = trackWrites(page);
	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const pathname = new URL(request.url()).pathname;
		if (request.method() === 'GET' && pathname === '/api/v1/system/ntp/status') {
			await fulfillJson(route, NTP_STATUS);
			return;
		}
		await route.abort();
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);

	// Edit a config field (A) and an NTP field; both merge into one queued item.
	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(editedHost);
	await selectSettingsTab(page, '时间同步');
	const ntpInput = page.getByTestId('ntp-server-input-0');
	await expect(ntpInput).toHaveValue(baselineNtp[0] ?? 'ntp.aliyun.com');
	await ntpInput.fill('ntp.undo.example');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');

	// Undo from the save panel while the config form is mounted: the local draft
	// resets immediately instead of keeping the stale value.
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'syslog 外发');
	await expect(syslogHostInput(page)).toHaveValue(editedHost);
	const panel = await openSavePanel(page);
	await expect(panel.getByTestId('save-item')).toHaveCount(1);
	await expect(panel.getByTestId('save-item').first()).toContainText('保存设置更改（2 项）');
	await panel.getByTestId('save-item-undo').first().click();
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');
	await expect(panel.getByTestId('save-empty')).toBeVisible();
	await expect(syslogHostInput(page)).toHaveValue(baselineHost);
	await expect(syslogHostInput(page)).not.toHaveValue(editedHost);
	await panel.getByTestId('save-panel-close').click();
	await expect(panel).toHaveCount(0);

	await selectSettingsTab(page, '时间同步');
	await expect(page.getByTestId('ntp-server-input-0')).toHaveValue(
		baselineNtp[0] ?? 'ntp.aliyun.com'
	);
	await expect(page.getByTestId('ntp-server-input-0')).not.toHaveValue('ntp.undo.example');

	// Edit only field B and save: the PATCH must not resurrect field A or NTP keys.
	await selectSettingsTab(page, '配置编辑');
	await selectSettingsGroup(page, 'syslog 外发');
	const portInput = page.getByTestId('setting-syslog-port').locator('input').first();
	await portInput.fill(String(nextPort));
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(syslogHostInput(page)).toHaveValue(baselineHost);
	expect(writes, 'editing and undoing must not send writes').toEqual([]);

	const [patchResponse, applyResponse] = await Promise.all([
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings' &&
				res.request().method() === 'PATCH'
		),
		page.waitForResponse(
			(res) =>
				new URL(res.url()).pathname === '/api/v1/settings/apply' &&
				res.request().method() === 'POST'
		),
		saveAll(page)
	]);
	expect(patchResponse.status()).toBe(200);
	expect(applyResponse.status()).toBe(200);
	const patchBody = patchResponse.request().postDataJSON() as JsonRecord;
	expect(patchBody).toEqual({ syslog_port: nextPort });
	expect(patchBody).not.toHaveProperty('syslog_host');
	expect(Object.keys(patchBody).some((key) => key.startsWith('ntp_'))).toBe(false);
	expect(writes, 'save after undo sends only the remaining field').toEqual([
		'PATCH /api/v1/settings',
		'POST /api/v1/settings/apply'
	]);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');

	const after = await fetchJson(page, `${base}/api/v1/settings`);
	expect(after.syslog_port).toBe(nextPort);
	expect(after.syslog_host).toBe(baselineHost);
});

test('failed save keeps the draft and item in the panel, then retry clears it', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const nextHost = 'siem-retry.e2e.test';

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);

	let failPatch = true;
	let patchAttempts = 0;
	await page.route('**/api/v1/settings', async (route) => {
		const request = route.request();
		if (
			new URL(request.url()).pathname === '/api/v1/settings' &&
			request.method() === 'PATCH'
		) {
			if (failPatch) {
				patchAttempts += 1;
				await fulfillJson(
					route,
					errorBody('unavailable', '服务暂时不可用', 'syslog_host'),
					500
				);
				return;
			}
		}
		await route.continue();
	});

	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill(nextHost);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');

	await saveAll(page, { expectState: 'error', timeout: 25_000 });
	expect(patchAttempts, '5xx PATCH is attempted 3 times before failing').toBe(3);
	await expect(saveButton).toHaveAttribute('data-save-state', 'error');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');
	await expect(saveButton).toHaveAttribute(
		'aria-label',
		'保存更改（1 项待处理，其中 1 项失败）'
	);

	const panel = page.getByTestId('save-panel');
	await expect(panel).toBeVisible();
	const failedItem = panel.getByTestId('save-item').first();
	await expect(failedItem).toHaveAttribute('data-item-status', 'failed');
	await expect(failedItem).toContainText('服务暂不可用');
	const itemText = (await failedItem.innerText()) ?? '';
	expect(itemText, 'failure message must stay localized').not.toMatch(/\/api\/|HTTP \d|Internal Server Error/i);
	await expect(panel.getByTestId('save-global-notice')).toHaveCount(0);
	await expect(panel.getByTestId('save-retry-failed')).toBeVisible();
	await expect(panel.getByTestId('save-summary')).toContainText('失败 1');

	// Locate returns to the draft field, which still holds the edited value.
	await failedItem.getByTestId('save-item-locate').click();
	await expect(panel).toHaveCount(0);
	await expect(syslogHostInput(page)).toBeFocused();
	await expect(syslogHostInput(page)).toHaveValue(nextHost);

	// The failed item stays queued after locating; reopening shows it and retry succeeds.
	const reopened = await openSavePanel(page);
	await expect(reopened.getByTestId('save-item')).toHaveCount(1);
	await expect(reopened.getByTestId('save-item').first()).toHaveAttribute(
		'data-item-status',
		'failed'
	);
	failPatch = false;
	await reopened.getByTestId('save-retry-failed').click();
	await expect(saveButton).toHaveAttribute('data-save-state', 'success', { timeout: 30_000 });
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');
	await expect(reopened.getByTestId('save-item')).toHaveCount(0);
	await expect(reopened.getByTestId('save-summary')).toContainText('成功 1');
	await expect(reopened.getByTestId('save-summary')).toContainText('失败 0');

	const after = await fetchJson(page, `${base}/api/v1/settings`);
	expect(after.syslog_host).toBe(nextHost);
	await closeSavePanel(page);
});

test('locating a validation failure from another route returns to settings and focuses the field', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const writes = trackWrites(page);
	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);

	await selectSettingsGroup(page, 'syslog 外发');
	const portInput = page.getByTestId('setting-syslog-port').locator('input').first();
	await portInput.fill('70000');
	await expect(portInput).toHaveAttribute('aria-invalid', 'true');
	await expect(page.getByTestId('setting-syslog-port').getByRole('alert')).toContainText(
		'不能超过 65535'
	);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');

	// Validation blocks the save with no request and leaves a locatable failed item.
	await saveAll(page, { expectState: 'error', timeout: 15_000 });
	expect(writes, 'validation failure must not send writes').toEqual([]);
	const panel = page.getByTestId('save-panel');
	await expect(panel).toBeVisible();
	const failedItem = panel.getByTestId('save-item').first();
	await expect(failedItem).toHaveAttribute('data-item-status', 'failed');
	await expect(failedItem.getByTestId('save-item-locate')).toBeVisible();

	// Navigate away client-side; the queue survives the route change.
	await clickNav(page, '总览');
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');

	const reopened = await openSavePanel(page);
	await expect(reopened.getByTestId('save-item')).toHaveCount(1);
	await expect(reopened.getByTestId('save-item').first()).toHaveAttribute(
		'data-item-status',
		'failed'
	);
	await reopened.getByTestId('save-item-locate').first().click();
	await expect(reopened).toHaveCount(0);

	// Cross-route locate returns to /settings, selects the right group and focuses the field.
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(
		page.getByRole('tab', { name: /syslog 外发/ }).first()
	).toHaveAttribute('aria-selected', 'true');
	const targetInput = page.getByTestId('setting-syslog-port').locator('input').first();
	await expect(targetInput).toBeVisible();
	await expect(targetInput).toBeFocused();
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-failed-count', '1');
});

test('saving a setting that needs restart runs PATCH, apply, one restart and refreshes the session', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	let authMeRequests = 0;
	page.on('request', (request) => {
		if (new URL(request.url()).pathname === '/api/v1/auth/me') authMeRequests += 1;
	});
	const restartMocks = await installRestartMocks(page, {
		previousUptimeSeconds: 120,
		freshUptimeSeconds: 4
	});

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await selectSettingsGroup(page, '认证与安全');
	const ttlInput = page
		.getByTestId('setting-auth-session-ttl-minutes')
		.locator('input')
		.first();
	await expect(ttlInput).toBeVisible();
	const currentTtl = Number(await ttlInput.inputValue());
	expect(Number.isFinite(currentTtl), 'auth session ttl should be readable').toBe(true);
	const nextTtl = currentTtl === 525_600 ? currentTtl - 30 : currentTtl + 30;
	await ttlInput.fill(String(nextTtl));
	await expect(ttlInput).toHaveValue(String(nextTtl));
	const saveButton = topbarSaveButton(page);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');

	const requests: string[] = [];
	let recording = false;
	page.on('request', (request) => {
		if (!recording) return;
		const url = new URL(request.url());
		if (!url.pathname.startsWith('/api/v1/')) return;
		requests.push(`${request.method()} ${url.pathname}`);
	});

	const applyResponsePromise = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/settings/apply' &&
			res.request().method() === 'POST'
	);
	const authMeBefore = authMeRequests;
	recording = true;
	await saveButton.click();

	const panel = page.getByTestId('save-panel');
	await expect(panel).toBeVisible();
	await expect(saveButton).toHaveAttribute('data-save-state', 'restarting', {
		timeout: 20_000
	});
	await expect(saveButton).toHaveAttribute('aria-busy', 'true');
	await expect(saveButton).toHaveAttribute('aria-label', '正在重启服务');
	await expect(panel.getByTestId('save-busy-note')).toContainText('请勿关闭页面');
	await expect(panel.getByTestId('save-stage-progress')).toHaveAttribute(
		'data-current-stage',
		'restart'
	);
	await expect(panel.getByTestId('save-stage-progress')).toHaveAttribute(
		'data-save-state',
		'restarting'
	);
	await expect(panel.getByTestId('save-restart-note')).toContainText('最长约 90 秒');
	await expect(panel.getByTestId('save-restart-note')).toContainText('请勿关闭页面');
	await expect(panel.getByTestId('save-operation')).toContainText('服务重启后台任务进行中');

	const applyResponse = await applyResponsePromise;
	expect(applyResponse.status()).toBe(200);
	const applyBody = (await applyResponse.json()) as JsonRecord;
	expect(applyBody.message).toBe('configuration applied');
	expect(applyBody.needs_restart ?? []).toContain('auth.session_ttl_minutes');
	expect(applyBody).not.toHaveProperty('version');
	expect(applyBody).not.toHaveProperty('status');

	await expect(saveButton).toHaveAttribute('data-save-state', 'success', { timeout: 30_000 });
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');
	await expect(saveButton).toHaveAttribute('aria-busy', 'false');
	await expect(panel.getByTestId('save-stage-progress')).toHaveCount(0);
	await expect(panel.getByTestId('save-summary')).toContainText('成功 2');
	await expect(panel.getByTestId('save-summary')).toContainText('失败 0');
	await expect(panel.getByTestId('save-summary')).toContainText('服务已重启');
	// Recovered watches are hidden: no outage note and no wait/retry controls.
	await expect(panel.getByTestId('save-restart-watch')).toHaveCount(0);
	await expect(panel.getByTestId('save-restart-note')).toHaveCount(0);
	await expect(panel.getByTestId('save-continue-wait')).toHaveCount(0);
	await expect(panel.getByTestId('save-retry-check')).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-blocked-count', '0');

	const patchIndex = requests.indexOf('PATCH /api/v1/settings');
	const applyIndex = requests.indexOf('POST /api/v1/settings/apply');
	const restartIndex = requests.indexOf('POST /api/v1/system/restart');
	expect(patchIndex, 'PATCH /api/v1/settings requested').toBeGreaterThanOrEqual(0);
	expect(applyIndex, 'POST /api/v1/settings/apply requested').toBeGreaterThan(patchIndex);
	expect(restartIndex, 'restart requested after PATCH+apply').toBeGreaterThan(applyIndex);
	expect(
		requests.filter((entry) => entry === 'POST /api/v1/system/restart'),
		'restart must be sent once'
	).toHaveLength(1);
	expect(restartMocks.restartPosts).toBe(1);
	expect(restartMocks.healthRequests).toBeGreaterThan(0);
	expect(restartMocks.operationRequests).toBeGreaterThan(0);
	const restartResponseIndex = requests.findIndex(
		(entry) => entry === 'POST /api/v1/system/restart'
	);
	const firstHealthAfterRestart = requests.findIndex(
		(entry, index) => index > restartResponseIndex && entry === 'GET /api/v1/health'
	);
	expect(firstHealthAfterRestart, 'health is polled after the restart POST').toBeGreaterThan(
		restartIndex
	);
	expect(authMeRequests, '/auth/me refreshed after recovery').toBeGreaterThan(authMeBefore);

	// The remounted form shows the applied value.
	await selectSettingsGroup(page, '认证与安全');
	await expect(
		page.getByTestId('setting-auth-session-ttl-minutes').locator('input').first()
	).toHaveValue(String(nextTtl));
	await closeSavePanel(page);
});

test('logout with pending changes asks to discard, keeps the queue on cancel and clears it on confirm', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);
	await selectSettingsGroup(page, 'syslog 外发');
	await syslogHostInput(page).fill('siem-logout-discard.e2e.test');
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');

	let logoutRequests = 0;
	page.on('request', (request) => {
		if (
			new URL(request.url()).pathname === '/api/v1/auth/logout' &&
			request.method() === 'POST'
		) {
			logoutRequests += 1;
		}
	});
	// Delay the real logout response so the cleared queue can be observed.
	await page.route('**/api/v1/auth/logout', async (route) => {
		await new Promise((resolve) => setTimeout(resolve, 3_000));
		await route.continue();
	});

	const logoutButton = page.getByRole('button', { name: '退出登录', exact: true });
	await logoutButton.click();
	const dialog = page.getByTestId('logout-discard-dialog');
	await expect(dialog).toBeVisible();
	await expect(dialog).toContainText('有 1 项未保存更改，退出登录后将丢弃这些更改');
	await expect(dialog.getByTestId('logout-confirm')).toContainText('确认退出并丢弃');
	expect(logoutRequests, 'opening the dialog must not log out yet').toBe(0);

	await dialog.getByTestId('logout-cancel').click();
	await expect(dialog).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	await expect(saveButton).toHaveAttribute('data-save-state', 'staged');
	await expect(page.getByText(state.admin.username, { exact: true })).toBeVisible();
	expect(logoutRequests).toBe(0);

	const logoutResponsePromise = page.waitForResponse(
		(res) =>
			new URL(res.url()).pathname === '/api/v1/auth/logout' &&
			res.request().method() === 'POST'
	);
	await logoutButton.click();
	await expect(dialog).toBeVisible();
	await dialog.getByTestId('logout-confirm').click();
	await expect(dialog).toHaveCount(0);
	// clearAll runs before the delayed logout response arrives.
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');
	const logoutResponse = await logoutResponsePromise;
	expect(logoutResponse.status()).toBe(204);
	expect(logoutRequests).toBe(1);
	await expect(page).toHaveURL(/\/login\?redirectTo=/);
	await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
});

test('dangerous service/rule/NTP confirmations only queue and run once after topbar save', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	const systemRequests: string[] = [];
	let reloadPosts = 0;
	let operationGets = 0;
	let ntpApplyPosts = 0;
	let resyncPosts = 0;
	await page.route('**/api/v1/system/**', async (route) => {
		const request = route.request();
		const method = request.method();
		const pathname = new URL(request.url()).pathname;
		systemRequests.push(`${method} ${pathname}`);
		if (method === 'GET' && pathname === '/api/v1/system/ntp/status') {
			await fulfillJson(route, NTP_STATUS);
			return;
		}
		if (method === 'POST' && pathname === '/api/v1/system/suricata/reload') {
			reloadPosts += 1;
			await fulfillJson(
				route,
				{
					id: 'e2e-reload-1',
					action: 'reload_suricata',
					status: 'running',
					message: null,
					started_at: new Date().toISOString(),
					finished_at: null
				},
				202,
				{
					location: '/api/v1/system/operations/e2e-reload-1',
					'retry-after': '2'
				}
			);
			return;
		}
		if (method === 'GET' && pathname === '/api/v1/system/operations/e2e-reload-1') {
			operationGets += 1;
			const now = new Date().toISOString();
			await fulfillJson(route, {
				id: 'e2e-reload-1',
				action: 'reload_suricata',
				status: 'succeeded',
				message: null,
				started_at: now,
				finished_at: now
			});
			return;
		}
		if (method === 'POST' && pathname === '/api/v1/system/ntp/apply') {
			ntpApplyPosts += 1;
			await fulfillJson(route, { applied: true, enabled: true, servers: [...NTP_SERVERS] });
			return;
		}
		if (method === 'POST' && pathname === '/api/v1/system/ntp/resync') {
			resyncPosts += 1;
			await fulfillJson(route, { resynced: true });
			return;
		}
		await route.abort();
	});

	const postRequests = () => systemRequests.filter((entry) => entry.startsWith('POST '));

	await page.goto(`${base}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	const saveButton = topbarSaveButton(page);

	// Reload confirmation only queues.
	await page.getByTestId('reload-rules-button').click();
	const reloadDialog = page.getByRole('alertdialog', { name: '确认重载检测规则' });
	await expect(reloadDialog).toContainText('确认后将加入待保存队列');
	await reloadDialog.getByRole('button', { name: '确认重载', exact: true }).click();
	await expect(reloadDialog).toHaveCount(0);
	await expect(page.getByTestId('service-control-notice')).toBeVisible();
	await expect(saveButton).toHaveAttribute('data-pending-count', '1');
	expect(reloadPosts).toBe(0);
	expect(postRequests()).toEqual([]);

	// NTP push and resync confirmations only queue.
	await selectSettingsTab(page, '时间同步');
	await page.getByTestId('ntp-push-button').click();
	const pushDialog = page.getByRole('alertdialog', { name: '确认下发 NTP 配置到主机' });
	await expect(pushDialog).toContainText('确认后将加入待保存队列');
	await pushDialog.getByTestId('ntp-dialog-confirm').click();
	await expect(pushDialog).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '2');
	await expect(page.getByTestId('ntp-control-notice')).toBeVisible();
	expect(ntpApplyPosts).toBe(0);

	await page.getByTestId('ntp-resync-button').click();
	const resyncDialog = page.getByRole('alertdialog', { name: '确认重新同步主机时间' });
	await expect(resyncDialog).toContainText('确认后将加入待保存队列');
	await resyncDialog.getByTestId('ntp-dialog-confirm').click();
	await expect(resyncDialog).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-pending-count', '3');
	expect(resyncPosts).toBe(0);
	expect(postRequests(), 'confirmations must not send any POST').toEqual([]);

	const panel = await openSavePanel(page);
	await expect(panel.getByTestId('save-item')).toHaveCount(3);
	await expect(panel.getByTestId('save-danger-summary')).toContainText('3 项危险操作');
	await expect(panel.getByTestId('save-danger-summary')).toContainText('重载检测规则');
	await expect(panel.getByTestId('save-danger-summary')).toContainText(
		'下发生效时间同步配置到主机'
	);
	await expect(panel.getByTestId('save-danger-summary')).toContainText('重新同步主机时间');

	// Clicking the topbar save runs the requests directly with no second confirm dialog.
	await saveButton.click();
	await expect(page.getByRole('alertdialog')).toHaveCount(0);
	await expect(saveButton).toHaveAttribute('data-save-state', 'success', { timeout: 30_000 });
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	await expect(saveButton).toHaveAttribute('data-failed-count', '0');
	expect(reloadPosts).toBe(1);
	expect(operationGets).toBeGreaterThanOrEqual(1);
	expect(ntpApplyPosts).toBe(1);
	expect(resyncPosts).toBe(1);
	expect(systemRequests.some((entry) => entry.includes('/system/restart'))).toBe(false);
	const postOrder = postRequests();
	expect(postOrder).toEqual([
		'POST /api/v1/system/suricata/reload',
		'POST /api/v1/system/ntp/apply',
		'POST /api/v1/system/ntp/resync'
	]);
	await expect(panel.getByTestId('save-summary')).toContainText('成功 3');
	await expect(panel.getByTestId('save-summary')).toContainText('失败 0');
	await expect(panel.getByTestId('save-summary')).toContainText('检测规则已重载');
	await expect(page.getByTestId('ntp-control-notice')).toHaveCount(0);
	await expect(page.getByTestId('service-control-notice')).toHaveCount(0);
	await closeSavePanel(page);
});
