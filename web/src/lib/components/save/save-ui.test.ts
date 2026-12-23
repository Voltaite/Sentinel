import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readWebFile(relativePath: string): string {
	const candidates = [
		resolve(process.cwd(), relativePath),
		resolve(process.cwd(), 'web', relativePath)
	];
	for (const candidate of candidates) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

const saveButton = readWebFile('src/lib/components/save/SaveButton.svelte');
const savePanel = readWebFile('src/lib/components/save/SavePanel.svelte');
const saveDisplay = readWebFile('src/lib/components/save/save-display.ts');
const appShell = readWebFile('src/lib/components/AppShell.svelte');

const forbiddenTerms =
	/Suricata|ClickHouse|EVE|ET Open|Emerging Threats|abuse\.ch|SSLBL|ThreatFox|URLhaus|Feodo|IPsum|MaxMind|GeoLite|DB-IP|auth[-_]key|storage_clickhouse|ingest_eve|\/api\//;
const persistence = /localStorage|sessionStorage|indexedDB/;

describe('SaveButton contract', () => {
	it('exposes the save trigger data and aria contract', () => {
		for (const snippet of [
			'data-testid="topbar-save"',
			'data-save-state={pendingState.saveState}',
			'data-pending-count={pendingCount()}',
			'data-failed-count={failedCount()}',
			'data-blocked-count={blockedCount()}',
			'aria-busy={busy || checking}',
			'aria-expanded={pendingState.panelOpen}',
			'aria-controls="save-panel"',
			'aria-label={actionLabel}',
			'title={actionLabel}',
			'data-testid="topbar-save-queue"',
			'aria-label="查看保存队列"',
			'title="查看保存队列"'
		]) {
			expect(saveButton, `SaveButton should contain ${snippet}`).toContain(snippet);
		}
	});

	it('derives Chinese labels for every save state and exposes compact labels', () => {
		for (const label of [
			'保存更改',
			'正在保存更改',
			'正在应用配置',
			'正在重启服务',
			'保存更改（已保存）',
			'待保存',
			'项待处理，其中',
			'项失败',
			'项阻塞',
			'保存'
		]) {
			expect(saveButton, `SaveButton should label state with ${label}`).toContain(label);
		}
		expect(saveButton).toContain('blockedCount()');
		expect(saveButton).toContain('let checking = $derived(pendingState.restartCheckInFlight);');
		expect(saveButton).toContain('正在检查服务恢复');
		expect(saveButton).toContain('if (busy || checking) {');
		expect(saveButton).toContain('aria-busy={busy || checking}');
		expect(saveButton).toContain("parts.join('、')");
		expect(saveButton).toContain('if (failed > 0) parts.push');
		expect(saveButton).toContain('if (blocked > 0) parts.push');
		expect(saveButton).toContain('hidden text-[12px] leading-none sm:inline');
		expect(saveButton).toMatch(/class="btn btn-sm shrink-0 gap-1\.5 border px-2/);
		expect(saveButton).toContain('bg-topbar-field');
		expect(saveButton).toContain('border-topbar-field-line');
		expect(saveButton).toContain('text-topbar-ink');
		expect(saveButton).toContain('hover:border-topbar-accent');
		expect(saveButton).toContain('focus-visible:outline-topbar-accent');
		expect(saveButton).toMatch(/<svg\b/);
		expect(saveButton).toContain('aria-hidden="true"');
		expect(saveButton).toContain('focusable="false"');
		expect(saveButton).toContain('inline-flex h-7 w-7 shrink-0');
		expect(saveButton).not.toContain('hidden h-7 w-7');
	});

	it('opens the panel and starts a save without retriggering while busy', () => {
		expect(saveButton).toContain("from '$lib/pending/save.svelte'");
		expect(saveButton).toContain('startSave()');
		expect(saveButton).toContain('setPanelOpen(true)');
		expect(saveButton).toContain('togglePanel()');
		expect(saveButton).toContain('if (busy || checking) {');
		expect(saveButton).toContain('if (pendingCount() > 0) {');
		const clickStart = saveButton.indexOf('function handleSaveClick()');
		const clickBody = saveButton.slice(clickStart, saveButton.indexOf('\n\t}', clickStart));
		expect(clickBody.indexOf('if (busy || checking)')).toBeGreaterThan(-1);
		expect(clickBody.indexOf('if (busy || checking)')).toBeLessThan(
			clickBody.indexOf('if (pendingCount() > 0)')
		);
		expect(clickBody.indexOf('setPanelOpen(true)')).toBeLessThan(clickBody.indexOf('void startSave()'));
	});
});

describe('SavePanel contract', () => {
	it('is a non-modal dialog overlay anchored under the header', () => {
		for (const snippet of [
			'id="save-panel"',
			'role="dialog"',
			'aria-label="保存队列"',
			'aria-modal="false"',
			'data-testid="save-panel"',
			'absolute inset-x-2 top-full z-40 mt-1',
			'max-h-[min(70vh,34rem)]',
			'overflow-auto',
			'border-line-strong',
			'bg-surface',
			'shadow-dialog',
			'sm:inset-x-auto sm:right-4 sm:w-[28rem]'
		]) {
			expect(savePanel, `SavePanel should contain ${snippet}`).toContain(snippet);
		}
	});

	it('renders the fixed stage order with all required test ids', () => {
		expect(savePanel).toContain('STAGE_LABELS');
		for (const stage of [
			'validate',
			'business',
			'config',
			'restart',
			'post-config',
			'rule-tasks',
			'credentials',
			'done'
		]) {
			expect(savePanel, `SavePanel should list stage ${stage}`).toContain(`'${stage}'`);
		}
		const firstStage = savePanel.indexOf("'validate'");
		let previous = firstStage;
		for (const stage of [
			'business',
			'config',
			'restart',
			'post-config',
			'rule-tasks',
			'credentials',
			'done'
		]) {
			const next = savePanel.indexOf(`'${stage}'`, previous + 1);
			expect(next, `stage ${stage} should follow the fixed order`).toBeGreaterThan(previous);
			previous = next;
		}
		for (const testId of [
			'save-panel-close',
			'save-overview',
			'save-global-notice',
			'save-busy-note',
			'save-checking-note',
			'save-stage-progress',
			'save-operation',
			'save-danger-summary',
			'save-restart-hint',
			'save-queue',
			'save-item',
			'save-item-locate',
			'save-item-undo',
			'save-summary',
			'save-restart-watch',
			'save-continue-wait',
			'save-retry-check',
			'save-restart-diagnostics',
			'save-retry-failed',
			'save-discard-failed',
			'save-refresh-baseline',
			'save-discard-all',
			'save-discard-all-dialog',
			'save-discard-all-confirm',
			'save-cancel',
			'save-empty',
			'save-restart-note'
		]) {
			expect(savePanel, `SavePanel should contain data-testid="${testId}"`).toContain(
				`data-testid="${testId}"`
			);
		}
		for (const attr of [
			'data-current-stage={pendingState.stage}',
			'data-save-state={pendingState.saveState}',
			'data-item-id={item.id}',
			'data-item-status={item.status}',
			'data-domain={item.domain}',
			'data-item-danger={item.danger}',
			'data-notice-kind={notice.kind}',
			'data-failed-count={failed}',
			'data-blocked-count={blocked}'
		]) {
			expect(savePanel, `SavePanel should expose ${attr}`).toContain(attr);
		}
	});

	it('wires every queue and recovery controller action', () => {
		for (const call of [
			'retryFailedItems()',
			'discardFailedItems()',
			'refreshBaseline()',
			'continueRestartWait()',
			'retryRestartCheck()',
			'requestLocate(target)',
			'removeItem(item.id)',
			'clearAll()',
			'setPanelOpen(false)'
		]) {
			expect(savePanel, `SavePanel should call ${call}`).toContain(call);
		}
		expect(savePanel).toContain('use:dialogFocus={{ onCancel: () => (discardConfirmOpen = false) }}');
		expect(savePanel).toContain('let checking = $derived(pendingState.restartCheckInFlight);');
		expect(savePanel).toContain('disabled={busy || checking}');
		expect(savePanel).toContain('disabled={busy || checking || item.status === \'running\'}');
		expect(savePanel).toContain('正在检查服务恢复，请稍候…');
		expect(savePanel).toContain('data-testid="save-checking-note"');
		expect(savePanel).toMatch(/data-testid="save-checking-note"[\s\S]*?role="status"/);
		expect(savePanel).toContain('failed + blocked > 0');
		expect(savePanel).toContain('blockedCount()');
	});

	it('disables mutating actions while a restart check is in flight but keeps locate and close usable', () => {
		expect(savePanel).toContain('let checking = $derived(pendingState.restartCheckInFlight);');
		for (const marker of [
			'save-discard-all',
			'save-continue-wait',
			'save-retry-check',
			'save-retry-failed',
			'save-discard-failed',
			'save-refresh-baseline'
		]) {
			const index = savePanel.indexOf(`data-testid="${marker}"`);
			expect(index, `missing ${marker}`).toBeGreaterThan(-1);
			const buttonStart = savePanel.lastIndexOf('<button', index);
			const buttonEnd = savePanel.indexOf('</button>', index);
			const slice = savePanel.slice(buttonStart, buttonEnd);
			expect(slice, `${marker} should be disabled while checking`).toContain(
				'disabled={busy || checking}'
			);
		}
		const locateIndex = savePanel.indexOf('data-testid="save-item-locate"');
		const locateSlice = savePanel.slice(
			savePanel.lastIndexOf('<button', locateIndex),
			savePanel.indexOf('</button>', locateIndex)
		);
		expect(locateSlice).not.toContain('disabled');
		const closeIndex = savePanel.indexOf('data-testid="save-panel-close"');
		const closeSlice = savePanel.slice(
			savePanel.lastIndexOf('<button', closeIndex),
			savePanel.indexOf('</button>', closeIndex)
		);
		expect(closeSlice).not.toContain('disabled');
		const noteIndex = savePanel.indexOf('data-testid="save-checking-note"');
		const noteSlice = savePanel.slice(
			savePanel.lastIndexOf('<div', noteIndex),
			savePanel.indexOf('</div>', noteIndex)
		);
		expect(noteSlice).toContain('role="status"');
		expect(noteSlice).toContain('正在检查服务恢复，请稍候…');
	});

	it('shows Chinese copy for states, warnings, summary and empty queue', () => {
		for (const copy of [
			'待保存更改',
			'待保存',
			'失败',
			'阻塞',
			'成功',
			'撤销全部',
			'保存进行中，请勿关闭页面。',
			'请勿关闭页面',
			'最长约 90 秒',
			'服务重启期间',
			'危险操作',
			'请确认后再保存',
			'保存后配置将自动应用；若涉及需要重启的更改，将自动重启服务一次并在恢复后继续',
			'技术详情',
			'定位',
			'撤销',
			'重试失败项',
			'丢弃失败项',
			'刷新基线',
			'继续等待',
			'重试检查',
			'上次保存结果',
			'暂无待保存更改。修改设置后点击顶栏「保存」统一应用。',
			'服务重启后台任务进行中',
			'规则重载后台任务进行中',
			'当前项目',
			'诊断'
		]) {
			expect(savePanel, `SavePanel should include copy: ${copy}`).toContain(copy);
		}
		expect(savePanel).toContain('restartStatusLabel(currentWatch.status)');
		expect(savePanel).toContain("role={notice.kind === 'info' ? 'status' : 'alert'}");
		expect(savePanel).toMatch(/role="status"/);
		expect(savePanel).toMatch(/role="alert"/);
		expect(savePanel).toContain('aria-label={`定位：${item.summary}`}');
		expect(savePanel).toContain('aria-label={`撤销：${item.summary}`}');
	});

	it('navigates to settings before requesting a cross-route locate', () => {
		expect(savePanel).toContain("import { goto } from '$app/navigation'");
		expect(savePanel).toContain("import { resolve } from '$app/paths'");
		expect(savePanel).toContain("import { page } from '$app/state'");
		expect(savePanel).toContain("page.url.pathname !== resolve('/settings')");
		expect(savePanel).toContain("await goto(resolve('/settings'))");
		expect(savePanel).toContain('requestLocate(target)');
		const locateStart = savePanel.indexOf('async function handleLocate(');
		const locateBody = savePanel.slice(locateStart, savePanel.indexOf('\n\t}', locateStart));
		expect(locateBody.indexOf('closePanel(false)')).toBeGreaterThan(-1);
		expect(locateBody.indexOf('goto(resolve(\'/settings\'))')).toBeGreaterThan(-1);
		expect(locateBody.indexOf('requestLocate(target)')).toBeGreaterThan(
			locateBody.indexOf('goto(resolve(\'/settings\'))')
		);
	});

	it('only shows restart hints and recovery actions for active pause/wait states', () => {
		expect(savePanel).toContain("watch.status === 'waiting'");
		expect(savePanel).toContain("watch.status === 'timed_out'");
		expect(savePanel).toContain("watch.status === 'paused'");
		expect(savePanel).not.toContain("watch.status === 'recovered'");
		expect(savePanel).toContain(
			"pendingState.saveState === 'restarting' || activeWatch !== null"
		);
		expect(savePanel).toContain('{#if activeWatch && activeWatch.accepted}');
		expect(savePanel).toContain('data-testid="save-restart-watch"');
		expect(savePanel).toContain('data-testid="save-restart-note"');
		expect(savePanel).toContain('data-testid="save-continue-wait"');
		expect(savePanel).toContain('data-testid="save-retry-check"');
		expect(savePanel).toContain('disabled={busy || checking}');
		expect(savePanel).toContain('continueRestartWait()');
		expect(savePanel).toContain('retryRestartCheck()');
		// A lingering recovered watch must not keep the empty state hidden.
		expect(savePanel).toContain('!activeWatch &&');
	});

	it('keeps domain grouping and display mappings in Chinese', () => {
		for (const label of [
			'settings',
			'service',
			'ntp',
			'rules',
			'syslog',
			'配置',
			'服务控制',
			'时间同步',
			'检测规则',
			'系统日志',
			'其他',
			'待保存',
			'执行中',
			'失败',
			'依赖失败未执行',
			'等待服务恢复',
			'等待超时',
			'服务已恢复',
			'已暂停，等待恢复',
			'重启检查失败'
		]) {
			expect(saveDisplay, `save-display should include ${label}`).toContain(label);
		}
		expect(savePanel).toContain('DOMAIN_ORDER');
		expect(savePanel).toContain('domainLabel(');
	});

	it('never renders payload data or persists the queue', () => {
		for (const [label, source] of [
			['SaveButton.svelte', saveButton],
			['SavePanel.svelte', savePanel],
			['save-display.ts', saveDisplay]
		] as const) {
			expect(source, `${label} should not touch payload`).not.toMatch(/payload/i);
			expect(source, `${label} should not read contributions`).not.toContain('contributions');
			expect(source, `${label} should not persist the queue`).not.toMatch(persistence);
		}
	});

	it('uses no upstream names, API paths or raw field identifiers', () => {
		for (const [label, source] of [
			['SaveButton.svelte', saveButton],
			['SavePanel.svelte', savePanel],
			['save-display.ts', saveDisplay]
		] as const) {
			expect(source, `${label} should pass the #26 de-trace scan`).not.toMatch(forbiddenTerms);
		}
	});
});

describe('AppShell logout and runtime integration', () => {
	it('wires the pending runtime lifecycle and session owner sync', () => {
		expect(appShell).toContain('startPendingRuntime()');
		expect(appShell).toContain('onMount(() => {');
		expect(appShell).toContain('onDestroy(() => {');
		expect(appShell).toContain('stopPendingRuntime?.();');
		expect(appShell).toContain('setOwner(owner)');
		expect(appShell).toContain('untrack(() => {');
		expect(appShell).toContain('if (!user || !user.username) return;');
		expect(appShell).not.toContain('setOwner(null)');
		expect(appShell).not.toMatch(persistence);
	});

	it('blocks logout while saving and resets session state only when logging out', () => {
		for (const snippet of [
			'data-testid="logout-busy-dialog"',
			'data-testid="logout-busy-close"',
			'role="alertdialog"',
			'aria-modal="true"',
			'aria-label="保存进行中"',
			'use:dialogFocus={{ onCancel: closeLogoutBusy }}',
			'保存进行中，请等待保存完成后再退出登录。关闭页面可能中断保存。',
			'正在检查服务恢复，请稍候。',
			'知道了',
			'logoutBusyOpen = true',
			'pendingState.restartCheckInFlight',
			'function closeLogoutBusy()',
			'data-testid="logout-discard-dialog"',
			'aria-label="确认退出登录"',
			'use:dialogFocus={{ onCancel: cancelLogoutDiscard }}',
			'data-testid="logout-cancel"',
			'data-testid="logout-confirm"',
			'退出登录后将丢弃这些更改',
			'resetForLogout()',
			'function requestLogout()',
			'if (saveBusy() || pendingState.restartCheckInFlight)',
			'pendingCount() > 0'
		]) {
			expect(appShell, `AppShell should contain ${snippet}`).toContain(snippet);
		}
		expect(appShell).not.toContain('clearAll');
		expect(appShell).not.toContain('退出登录会中断保存');
		const requestStart = appShell.indexOf('function requestLogout()');
		const requestBody = appShell.slice(requestStart, appShell.indexOf('\n\t}', requestStart));
		expect(requestBody).toContain('if (saveBusy() || pendingState.restartCheckInFlight)');
		const busyBranch = requestBody.slice(
			requestBody.indexOf('if (saveBusy()'),
			requestBody.indexOf('if (pendingCount() > 0)')
		);
		expect(busyBranch).not.toContain('handleLogout');
		expect(busyBranch).not.toContain('resetForLogout');
		expect(busyBranch).toContain('logoutBusyOpen = true');
		expect(appShell).toContain('{#if pendingState.restartCheckInFlight}');
		const confirmStart = appShell.indexOf('function confirmLogoutDiscard()');
		const confirmBody = appShell.slice(confirmStart, appShell.indexOf('\n\t}', confirmStart));
		expect(confirmBody).toContain('resetForLogout()');
		expect(confirmBody.indexOf('resetForLogout()')).toBeLessThan(confirmBody.indexOf('handleLogout()'));
		expect(confirmBody).not.toContain('clearAll');
		const userFacingAppShell = appShell
			.split('\n')
			.filter((line) => !line.trim().startsWith('import '))
			.join('\n');
		expect(userFacingAppShell).not.toMatch(forbiddenTerms);
	});
});
