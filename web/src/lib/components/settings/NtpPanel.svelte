<script lang="ts">
	import { onDestroy, onMount, tick, untrack } from 'svelte';

	import {
		api,
		getNtpStatus,
		type NtpStatusResponse,
		type SettingsSummary
	} from '$lib/api/client';
	import { sessionStore } from '$lib/auth/session';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import {
		MAX_NTP_SERVERS,
		addNtpServer,
		buildNtpPatch,
		describeNtpError,
		describeNtpStatus,
		isNtpDirty,
		moveNtpServer,
		ntpValuesEqual,
		removeNtpServer,
		resetNtpDraftToLatest,
		resolveNtpDraftSync,
		validateNtpForm,
		type NtpDraftState,
		type NtpSettingsValues,
		type NtpTone
	} from '$lib/ntp/ntp';
	import {
		clearConfigFieldGroup,
		clearLocate,
		enqueueAction,
		hasStagedConfigReplace,
		pendingState,
		removeConfigReplace,
		stageConfigFields
	} from '$lib/pending/queue.svelte';
	import type {
		LocateTarget,
		StageConfigFieldsInput,
		ValidationIssue
	} from '$lib/pending/types';
	import { canAccessSettings } from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';

	const NTP_CONFIG_HELP =
		'更改会加入待保存队列，点击顶栏保存后应用到主机；NTP 无认证，可被欺骗，建议使用可信服务器。';
	const NTP_SERVER_HELP = '主机名、IPv4 或 IPv6 地址（不允许方括号、端口或区域标识）。';

	interface Props {
		settings: SettingsSummary;
		disabled?: boolean;
		statusRefreshKey?: number;
	}

	let { settings, disabled = false, statusRefreshKey = 0 }: Props = $props();

	type DialogKind = 'resync' | 'push';

	const TONE_LED: Record<NtpTone, string> = {
		ok: 'bg-st-fp',
		warn: 'bg-st-open',
		danger: 'bg-danger',
		muted: 'bg-st-closed'
	};
	const TONE_BADGE: Record<NtpTone, string> = {
		ok: 'border-ok-line bg-ok-bg text-ok',
		warn: 'border-warn-line bg-warn-bg text-warn',
		danger: 'border-danger-line bg-danger-bg text-danger',
		muted: 'border-line bg-sunken text-ink-3'
	};

	let canManage = $derived(canAccessSettings($sessionStore.user));
	let saveBusy = $derived(
		disabled ||
			['saving', 'applying', 'restarting'].includes(pendingState.saveState) ||
			pendingState.restartCheckInFlight
	);
	let controlsDisabled = $derived(!canManage || saveBusy);
	let panelEl: HTMLDivElement | undefined = $state();

	function settingsValues(source: SettingsSummary): NtpSettingsValues {
		return { enabled: source.ntp_enabled, servers: [...source.ntp_servers] };
	}

	function hydrateDraftFromQueue(baseValues: NtpSettingsValues): {
		draft: NtpSettingsValues;
		hadContribution: boolean;
	} {
		const item = pendingState.items.find(
			(entry) => entry.key === 'settings:config' && entry.op === 'settings.patch'
		);
		const contribution = item?.contributions?.ntp;
		if (!contribution) return { draft: baseValues, hadContribution: false };
		const patch = contribution.patch as Record<string, unknown>;
		return {
			draft: {
				enabled:
					typeof patch.ntp_enabled === 'boolean' ? patch.ntp_enabled : baseValues.enabled,
				servers: Array.isArray(patch.ntp_servers)
					? (patch.ntp_servers as unknown[]).map((server) => String(server ?? ''))
					: [...baseValues.servers]
			},
			hadContribution: true
		};
	}

	// Configuration draft. `base` is the baseline dirty checks compare against,
	// `draft` is the editable form, `latest` is the newest server snapshot, and
	// `stale` marks a dirty draft that was not rebased onto a newer `latest`.
	let base = $state<NtpSettingsValues>(untrack(() => settingsValues(settings)));
	const hydrated = untrack(() => hydrateDraftFromQueue(settingsValues(settings)));
	let draft = $state<NtpSettingsValues>(hydrated.draft);
	let latest = $state<NtpSettingsValues>(untrack(() => settingsValues(settings)));
	let stale = $state(false);
	let replaceConflictOpen = $state(false);
	let lastConfigResetNonce = untrack(() => pendingState.configResetNonce);

	// Snapshot of the last NTP fields seen on props so the effect only reacts
	// to real settings refreshes (not to local dirty transitions or stale
	// props arriving before/after our own writes).
	let lastPropValues = untrack(() => settingsValues(settings));

	let dirtyPatch = $derived(buildNtpPatch(base, draft));
	let dirty = $derived(isNtpDirty(base, draft));
	let validation = $derived(
		validateNtpForm({ enabled: draft.enabled, servers: draft.servers })
	);
	let fieldErrors = $derived(validation.errors.servers);
	let formError = $derived(validation.errors.form);
	let staleDirty = $derived(stale && dirty);

	$effect(() => {
		const incoming = settingsValues(settings);
		if (ntpValuesEqual(incoming, lastPropValues)) return;
		lastPropValues = incoming;
		const current: NtpDraftState = untrack(() => ({ base, draft, latest, stale }));
		const next = resolveNtpDraftSync(current, incoming);
		base = next.base;
		draft = next.draft;
		latest = next.latest;
		stale = next.stale;
	});

	let skipFirstSync = hydrated.hadContribution;

	$effect(() => {
		const nonce = pendingState.configResetNonce;
		if (nonce === lastConfigResetNonce) return;
		lastConfigResetNonce = nonce;
		resetDraftFromQueue();
	});

	function resetDraftFromQueue(): void {
		const current: NtpDraftState = untrack(() => ({ base, draft, latest, stale }));
		const reset = resetNtpDraftToLatest(current);
		base = reset.base;
		draft = reset.draft;
		latest = reset.latest;
		stale = reset.stale;
		replaceConflictOpen = false;
		skipFirstSync = false;
	}

	$effect(() => {
		void dirtyPatch;
		void dirty;
		untrack(() => {
			if (skipFirstSync) {
				skipFirstSync = false;
				return;
			}
			syncNtpToQueue();
		});
	});

	function ntpContributionExists(): boolean {
		return pendingState.items.some(
			(item) =>
				item.key === 'settings:config' &&
				item.op === 'settings.patch' &&
				Boolean(item.contributions?.ntp)
		);
	}

	function buildContribution(): StageConfigFieldsInput {
		const patch = dirtyPatch;
		const dirtyFields = Object.keys(patch);
		const baseValues: Record<string, unknown> = {};
		if ('ntp_enabled' in patch) baseValues.ntp_enabled = base.enabled;
		if ('ntp_servers' in patch) baseValues.ntp_servers = [...base.servers];
		const issues: ValidationIssue[] = [];
		validation.errors.servers.forEach((message) => {
			if (!message) return;
			issues.push({
				message,
				field: 'ntp_servers',
				target: { tab: 'ntp', field: 'ntp_servers' }
			});
		});
		if (validation.errors.form) {
			issues.push({
				message: validation.errors.form,
				field: 'ntp_servers',
				target: { tab: 'ntp', field: 'ntp_servers' }
			});
		}
		return {
			patch,
			dirtyFields,
			base: baseValues,
			validation: issues,
			target: { tab: 'ntp' }
		};
	}

	function syncNtpToQueue(): void {
		if (saveBusy || replaceConflictOpen) return;
		if (!dirty) {
			if (!hasStagedConfigReplace() && ntpContributionExists()) {
				try {
					clearConfigFieldGroup('ntp');
				} catch {
					// A concurrent save may have made the queue busy.
				}
			}
			return;
		}
		if (hasStagedConfigReplace()) {
			replaceConflictOpen = true;
			return;
		}
		try {
			stageConfigFields('ntp', buildContribution());
		} catch {
			// The store rejects staging while saving; inputs are disabled then.
		}
	}

	// Host status state.
	let status = $state<NtpStatusResponse | null>(null);
	let statusLoading = $state(true);
	let statusError = $state<string | null>(null);
	let statusRequestId = 0;
	let statusController: AbortController | null = null;
	let statusView = $derived(status ? describeNtpStatus(status) : null);

	let dialog = $state<DialogKind | null>(null);
	let queuedAction = $derived(
		pendingState.items.some((item) => item.key === 'ntp:push' || item.key === 'ntp:resync')
	);
	let controlNotice = $derived(
		queuedAction ? '已加入待保存队列，点击顶栏保存后执行。' : null
	);

	let alive = true;
	const controllers: AbortController[] = [];

	function trackController(controller: AbortController): void {
		controllers.push(controller);
	}

	function releaseController(controller: AbortController): void {
		const index = controllers.indexOf(controller);
		if (index !== -1) controllers.splice(index, 1);
	}

	let lastRefreshKey = untrack(() => statusRefreshKey);
	$effect(() => {
		const key = statusRefreshKey ?? 0;
		if (key === lastRefreshKey) return;
		lastRefreshKey = key;
		void refreshStatus();
	});

	onMount(() => {
		void refreshStatus();
	});

	onDestroy(() => {
		alive = false;
		statusRequestId += 1;
		if (statusController) {
			statusController.abort();
			statusController = null;
		}
		for (const controller of controllers) controller.abort();
		controllers.length = 0;
	});

	function ledClass(tone: NtpTone | undefined): string {
		return tone ? TONE_LED[tone] : TONE_LED.muted;
	}

	function badgeClass(tone: NtpTone | undefined): string {
		return tone ? TONE_BADGE[tone] : TONE_BADGE.muted;
	}

	async function refreshStatus(): Promise<void> {
		if (!alive) return;
		const ticket = ++statusRequestId;
		statusController?.abort();
		const controller = new AbortController();
		statusController = controller;
		trackController(controller);
		statusLoading = true;
		statusError = null;
		try {
			const data = await getNtpStatus(api, { signal: controller.signal });
			if (!alive || ticket !== statusRequestId) return;
			status = data;
		} catch (error) {
			if (!alive || ticket !== statusRequestId) return;
			statusError = `读取主机 NTP 状态失败：${describeNtpError(error)}`;
		} finally {
			releaseController(controller);
			if (statusController === controller) statusController = null;
			if (alive && ticket === statusRequestId) statusLoading = false;
		}
	}

	function updateServer(index: number, value: string): void {
		if (controlsDisabled) return;
		draft = {
			enabled: draft.enabled,
			servers: draft.servers.map((server, current) => (current === index ? value : server))
		};
	}

	function toggleEnabled(checked: boolean): void {
		if (controlsDisabled) return;
		draft = { enabled: checked, servers: [...draft.servers] };
	}

	async function addServer(): Promise<void> {
		if (controlsDisabled || draft.servers.length >= MAX_NTP_SERVERS) return;
		draft = { enabled: draft.enabled, servers: addNtpServer(draft.servers) };
		const index = draft.servers.length - 1;
		await tick();
		const element = document.getElementById(`ntp-server-${index}`);
		if (element instanceof HTMLInputElement) {
			element.focus();
			element.scrollIntoView({ block: 'nearest' });
		}
	}

	function removeServer(index: number): void {
		if (controlsDisabled) return;
		draft = { enabled: draft.enabled, servers: removeNtpServer(draft.servers, index) };
	}

	function moveServer(index: number, delta: number): void {
		if (controlsDisabled) return;
		draft = { enabled: draft.enabled, servers: moveNtpServer(draft.servers, index, delta) };
	}

	function resetChanges(): void {
		if (controlsDisabled) return;
		if (!hasStagedConfigReplace() && ntpContributionExists()) {
			try {
				clearConfigFieldGroup('ntp');
			} catch {
				// Ignore a queue that became busy.
			}
		}
		const current: NtpDraftState = untrack(() => ({ base, draft, latest, stale }));
		const reset = resetNtpDraftToLatest(current);
		base = reset.base;
		draft = reset.draft;
		latest = reset.latest;
		stale = reset.stale;
		replaceConflictOpen = false;
		skipFirstSync = false;
	}

	function cancelReplaceConflict(): void {
		replaceConflictOpen = false;
		draft = { enabled: base.enabled, servers: [...base.servers] };
	}

	function confirmReplaceConflict(): void {
		if (saveBusy) return;
		replaceConflictOpen = false;
		try {
			removeConfigReplace();
		} catch {
			return;
		}
		// Removing the replace item bumps configResetNonce; this edit intentionally
		// replaces it, so keep the local draft instead of resetting to baseline.
		lastConfigResetNonce = pendingState.configResetNonce;
		if (!dirty) return;
		try {
			stageConfigFields('ntp', buildContribution());
		} catch {
			// Ignore a queue that became busy.
		}
	}

	function openDialog(kind: DialogKind): void {
		if (controlsDisabled) return;
		dialog = kind;
	}

	function closeDialog(): void {
		dialog = null;
	}

	function confirmPush(): void {
		if (controlsDisabled) return;
		try {
			enqueueAction('ntp.push', undefined, { target: { tab: 'ntp' } });
		} catch {
			return;
		}
		dialog = null;
	}

	function confirmResync(): void {
		if (controlsDisabled) return;
		try {
			enqueueAction('ntp.resync', undefined, { target: { tab: 'ntp' } });
		} catch {
			return;
		}
		dialog = null;
	}

	function focusNtpElement(element: Element | null): boolean {
		if (!(element instanceof HTMLElement)) return false;
		element.scrollIntoView({ block: 'center' });
		element.focus();
		return true;
	}

	let handledLocateNonce = 0;
	$effect(() => {
		const request = pendingState.locateRequest;
		if (!request || request.target.tab !== 'ntp') return;
		if (request.target.anchor && !request.target.field && request.target.anchor !== 'ntp-panel') {
			return;
		}
		if (request.nonce === handledLocateNonce) return;
		handledLocateNonce = request.nonce;
		void locateInPanel(request.target);
	});

	async function locateInPanel(target: LocateTarget): Promise<void> {
		await tick();
		const root = panelEl ?? document.querySelector<HTMLElement>('[data-testid="ntp-panel"]');
		let focused = false;
		if (target.field === 'ntp_enabled') {
			focused = focusNtpElement(
				root?.querySelector('[data-testid="ntp-enabled-toggle"]') ?? null
			);
		} else if (target.field === 'ntp_servers' || target.field?.startsWith('ntp_server')) {
			const invalidIndex = fieldErrors.findIndex((error) => Boolean(error));
			const index = invalidIndex >= 0 ? invalidIndex : 0;
			const input =
				root?.querySelector(`[data-testid="ntp-server-input-${index}"]`) ??
				root?.querySelector(`[data-testid="ntp-server-row-${index}"] input`);
			focused = focusNtpElement(input ?? null);
			if (!focused) {
				focused = focusNtpElement(
					root?.querySelector('[data-testid="ntp-add-server-button"]') ?? null
				);
			}
		} else if (target.anchor) {
			const anchor = target.anchor.replace(/[^a-zA-Z0-9_-]/g, '');
			const element = anchor ? document.querySelector(`[data-anchor="${anchor}"]`) : null;
			if (element instanceof HTMLElement) {
				element.scrollIntoView({ block: 'center' });
				focused = true;
			}
		}
		if (!focused) {
			const invalidIndex = fieldErrors.findIndex((error) => Boolean(error));
			if (invalidIndex >= 0) {
				focused = focusNtpElement(
					root?.querySelector(`[data-testid="ntp-server-input-${invalidIndex}"]`) ?? null
				);
			} else if (formError) {
				const errorElement = root?.querySelector<HTMLElement>('[data-testid="ntp-form-error"]');
				if (errorElement) {
					errorElement.scrollIntoView({ block: 'center' });
					focused = true;
				}
			}
		}
		if (!focused) {
			root?.scrollIntoView({ block: 'start' });
		}
		clearLocate();
	}
</script>

{#if canManage}
	<div class="min-w-0 space-y-4" data-testid="ntp-panel" bind:this={panelEl}>
		<section
			class="panel min-w-0 p-3"
			data-testid="ntp-status-card"
			aria-labelledby="ntp-status-title"
			aria-busy={statusLoading}
		>
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h2 id="ntp-status-title" class="text-[13px] leading-[18px] font-semibold text-ink">
						主机时间同步状态
					</h2>
					<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
						读取主机时间同步服务与已应用的 NTP 配置（仅管理员可操作）
					</p>
				</div>
				<div class="flex min-w-0 flex-wrap items-center gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						data-testid="ntp-refresh-button"
						onclick={() => void refreshStatus()}
						disabled={controlsDisabled || statusLoading}
					>
						{statusLoading ? '刷新中…' : '刷新状态'}
					</button>
					<button
						type="button"
						class="btn btn-md btn-secondary"
						data-testid="ntp-resync-button"
						onclick={() => openDialog('resync')}
						disabled={controlsDisabled}
						title="让主机时间同步服务重新同步时钟"
					>
						重新同步
					</button>
					<button
						type="button"
						class="btn btn-md btn-primary"
						data-testid="ntp-push-button"
						onclick={() => openDialog('push')}
						disabled={controlsDisabled}
						aria-describedby="ntp-push-hint"
						title="将当前已应用的 NTP 配置写入主机并重载时间同步服务"
					>
						下发配置到主机
					</button>
				</div>
			</header>

			<p
				id="ntp-push-hint"
				class="panel-sunken mt-2 px-3 py-2 text-[12px] leading-snug break-words text-ink-3 [overflow-wrap:anywhere]"
				data-testid="ntp-push-hint"
			>
				显式下发使用当前已应用的 NTP 配置；表单中的更改请点击顶栏保存统一应用。
			</p>

			{#if statusError}
				<div
					class="mt-2 flex flex-wrap items-start justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
					role="alert"
				>
					<span class="min-w-0 break-words [overflow-wrap:anywhere]">{statusError}</span>
					<button
						type="button"
						class="btn btn-sm btn-danger shrink-0"
						onclick={() => void refreshStatus()}
						disabled={controlsDisabled || statusLoading}
					>
						重试
					</button>
				</div>
			{/if}

			{#if controlNotice}
				<p
					class="mt-2 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] leading-snug break-words text-ok [overflow-wrap:anywhere]"
					role="status"
					data-testid="ntp-control-notice"
				>
					{controlNotice}
				</p>
			{/if}

			{#if !status && statusLoading}
				<p
					class="mt-2 border border-line border-l-[3px] border-l-primary bg-sunken px-3 py-2 text-[12px] text-ink-2"
					role="status"
				>
					正在读取主机时间同步状态…
				</p>
			{:else if status && statusView}
				{@const view = statusView}
				<div class="mt-2 flex flex-wrap items-center gap-2">
					<span
						class="badge {badgeClass(view.tone)}"
						data-testid="ntp-status-badge"
					>
						<span
							class="mr-1.5 inline-block h-1.5 w-1.5 shrink-0 rounded-full {ledClass(view.tone)}"
							aria-hidden="true"
						></span>
						{view.statusLabel}
					</span>
					<span class="text-[11px] text-ink-3">
						服务活动状态：{status.active ? '运行中' : '未运行'}
					</span>
					<span class="text-[11px] text-ink-3">服务：{view.serviceLabel}</span>
				</div>

				{#if view.diagnostic}
					<p
						class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[12px] leading-snug break-words text-warn [overflow-wrap:anywhere]"
						role={view.tone === 'danger' ? 'alert' : 'status'}
						data-testid="ntp-status-message"
					>
						主机诊断：{view.diagnostic}
					</p>
				{/if}

				<dl class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
					<div class="panel-sunken min-w-0 p-2">
						<dt class="text-[11px] text-ink-3">服务类型</dt>
						<dd class="mt-1 break-words text-[12px] text-ink" data-testid="ntp-status-service">
							{view.serviceLabel}
						</dd>
					</div>
					<div class="panel-sunken min-w-0 p-2">
						<dt class="text-[11px] text-ink-3">当前服务器</dt>
						<dd
							class="num mt-1 break-all text-[12px] text-ink [overflow-wrap:anywhere]"
							data-testid="ntp-status-server"
						>
							{view.serverLabel}
						</dd>
					</div>
					<div class="panel-sunken min-w-0 p-2">
						<dt class="text-[11px] text-ink-3">时钟偏移</dt>
						<dd class="num mt-1 text-[12px] text-ink" data-testid="ntp-status-offset">
							{view.offsetLabel}
						</dd>
					</div>
					<div class="panel-sunken min-w-0 p-2">
						<dt class="text-[11px] text-ink-3">最后同步时间（北京时间）</dt>
						<dd
							class="num mt-1 break-words text-[12px] text-ink"
							data-testid="ntp-status-last-sync"
						>
							{view.lastSyncLabel}
						</dd>
					</div>
					<div class="panel-sunken min-w-0 p-2">
						<dt class="text-[11px] text-ink-3">配置管理方式</dt>
						<dd class="mt-1 break-words text-[12px] text-ink" data-testid="ntp-status-managed">
							{view.managedLabel}
						</dd>
					</div>
				</dl>
			{:else if !statusLoading}
				<p class="mt-2 text-[12px] text-ink-3">暂无主机时间同步状态。</p>
			{/if}
		</section>

		<section class="panel min-w-0 p-3" aria-labelledby="ntp-config-title">
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<div class="flex min-w-0 flex-wrap items-center gap-1">
						<h2
							id="ntp-config-title"
							class="min-w-0 text-[13px] leading-[18px] font-semibold text-ink"
						>
							NTP 服务器配置
						</h2>
						<InfoHint text={NTP_CONFIG_HELP} label="NTP 服务器配置" />
					</div>
				</div>
				<div class="flex flex-wrap items-center gap-2 text-[11px]">
					<span
						class="badge {dirty
							? 'border-warn-line bg-warn-bg text-warn'
							: 'border-line bg-sunken text-ink-3'}"
					>
						{dirty ? '有待保存更改' : '没有待保存更改'}
					</span>
					<span class="num text-ink-3">{draft.servers.length}/{MAX_NTP_SERVERS}</span>
				</div>
			</header>

			{#if staleDirty}
				<div
					class="mt-2 flex flex-wrap items-center justify-between gap-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[12px] leading-snug text-warn"
					role="status"
					data-testid="ntp-stale-banner"
				>
					<span class="min-w-0 break-words [overflow-wrap:anywhere]">
						配置已在其他位置更新；继续暂存将只提交你修改的字段，重置更改可加载最新配置。
					</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary shrink-0"
						data-testid="ntp-stale-reset-button"
						onclick={resetChanges}
						disabled={controlsDisabled}
					>
						放弃草稿并加载最新配置
					</button>
				</div>
			{/if}

			<form class="mt-3 min-w-0 space-y-3" onsubmit={(event) => event.preventDefault()} novalidate>
				<label
					class="flex min-w-0 items-start gap-2 border border-line bg-surface p-2.5 text-[12px]"
				>
					<input
						type="checkbox"
						class="checkbox mt-0.5"
						data-testid="ntp-enabled-toggle"
						checked={draft.enabled}
						onchange={(event) => toggleEnabled(event.currentTarget.checked)}
						disabled={controlsDisabled}
					/>
					<span class="min-w-0">
						<span class="field-label" data-testid="ntp-enabled-label">启用系统时间同步</span>
						<span class="mt-0.5 block break-words text-[11px] leading-snug text-ink-3">
							关闭后不会启用 Sentinel 管理的 NTP 配置；禁用时允许服务器列表为空。下发禁用配置到主机会移除
							Sentinel 管理的 NTP 配置文件并停用对应服务。
						</span>
					</span>
				</label>

				<div class="min-w-0">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="min-w-0">
							<p class="field-label">NTP 服务器列表（最多 {MAX_NTP_SERVERS} 个，按顺序尝试）</p>
							<p class="mt-0.5 break-words text-[11px] leading-snug text-ink-3">
								支持主机名、IPv4 和 IPv6 地址；不能包含协议前缀、端口、路径或首尾空白。
							</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary shrink-0"
							data-testid="ntp-add-server-button"
							onclick={() => void addServer()}
							disabled={controlsDisabled || draft.servers.length >= MAX_NTP_SERVERS}
							title={draft.servers.length >= MAX_NTP_SERVERS ? `最多配置 ${MAX_NTP_SERVERS} 个 NTP 服务器` : '添加服务器'}
						>
							添加服务器
						</button>
					</div>

					{#if formError}
						<p
							class="mt-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] leading-snug break-words text-danger [overflow-wrap:anywhere]"
							role="alert"
							data-testid="ntp-form-error"
						>
							{formError}
						</p>
					{/if}

					{#if draft.servers.length === 0}
						<p class="panel-sunken mt-2 px-3 py-2 text-[12px] leading-snug text-ink-3">
							当前没有配置 NTP 服务器。{draft.enabled
								? '启用时间同步时至少需要 1 个服务器。'
								: '禁用时间同步时允许为空列表。'}
						</p>
					{/if}

					<ul class="mt-2 space-y-2" role="list" aria-label="NTP 服务器列表">
						{#each draft.servers as server, index (index)}
							{@const error = fieldErrors[index]}
							{@const inputId = `ntp-server-${index}`}
							{@const helpId = `${inputId}-help`}
							{@const errorId = `${inputId}-error`}
							<li
								class="min-w-0 border p-2 {error
									? 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg'
									: 'border-line bg-surface'}"
								data-testid={`ntp-server-row-${index}`}
							>
								<div class="flex min-w-0 flex-wrap items-start gap-2">
									<span
										class="num inline-flex h-7 min-w-7 shrink-0 items-center justify-center border border-line bg-sunken px-1.5 text-[12px] text-ink-2"
										aria-hidden="true"
									>
										{index + 1}
									</span>
									<div class="min-w-0 flex-1 basis-[16rem]">
										<div class="flex min-w-0 flex-wrap items-center gap-1">
											<input
												id={inputId}
												type="text"
												class="input num min-w-0 flex-1"
												data-testid={`ntp-server-input-${index}`}
												value={server}
												oninput={(event) => updateServer(index, event.currentTarget.value)}
												placeholder="例如 ntp.aliyun.com 或 2001:db8::1"
												autocomplete="off"
												autocapitalize="off"
												spellcheck="false"
												inputmode="url"
												aria-label={`NTP 服务器 ${index + 1}`}
												aria-invalid={error ? 'true' : undefined}
												aria-describedby={error ? errorId : helpId}
												disabled={controlsDisabled}
											/>
											<InfoHint text={NTP_SERVER_HELP} label={`NTP 服务器 ${index + 1}`} />
										</div>
										<span id={helpId} class="sr-only">{NTP_SERVER_HELP}</span>
										{#if error}
											<p
												id={errorId}
												class="mt-1 break-words text-[11px] leading-snug text-danger [overflow-wrap:anywhere]"
												role="alert"
											>
												{error}
											</p>
										{/if}
									</div>
									<div class="flex shrink-0 flex-wrap items-center gap-1">
										<button
											type="button"
											class="btn btn-sm btn-secondary"
											data-testid={`ntp-move-up-${index}`}
											aria-label={`上移 NTP 服务器 ${index + 1}`}
											title="上移"
											onclick={() => moveServer(index, -1)}
											disabled={controlsDisabled || index === 0}
										>
											上移
										</button>
										<button
											type="button"
											class="btn btn-sm btn-secondary"
											data-testid={`ntp-move-down-${index}`}
											aria-label={`下移 NTP 服务器 ${index + 1}`}
											title="下移"
											onclick={() => moveServer(index, 1)}
											disabled={controlsDisabled || index === draft.servers.length - 1}
										>
											下移
										</button>
										<button
											type="button"
											class="btn btn-sm btn-danger"
											data-testid={`ntp-remove-server-${index}`}
											aria-label={`删除 NTP 服务器 ${index + 1}`}
											title="删除"
											onclick={() => removeServer(index)}
											disabled={controlsDisabled}
										>
											删除
										</button>
									</div>
								</div>
							</li>
						{/each}
					</ul>
				</div>

				<div class="flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						data-testid="ntp-reset-button"
						onclick={resetChanges}
						disabled={controlsDisabled || !dirty}
					>
						{staleDirty ? '放弃草稿并加载最新配置' : '重置更改'}
					</button>
				</div>
			</form>
		</section>
	</div>
{/if}

{#if canManage && replaceConflictOpen}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认替换整份替换项"
		data-testid="replace-conflict-dialog"
		use:dialogFocus={{ onCancel: cancelReplaceConflict }}
	>
		<div class="dialog-panel w-full max-w-[440px] p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认替换整份替换项</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				已暂存整份替换（导入/回滚/重新生成），继续修改字段将替换该整份替换项，是否继续？
			</p>
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={cancelReplaceConflict}
					disabled={saveBusy}
				>
					取消
				</button>
				<button
					type="button"
					class="btn btn-md btn-danger-solid"
					onclick={confirmReplaceConflict}
					disabled={saveBusy}
				>
					确认替换
				</button>
			</div>
		</div>
	</div>
{/if}

{#if canManage && dialog === 'resync'}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认重新同步主机时间"
		data-testid="ntp-resync-dialog"
		use:dialogFocus={{ onCancel: closeDialog }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重新同步主机时间</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				确认后将加入待保存队列，点击顶栏保存后执行：将通过主机时间同步服务重新同步时钟，期间时间同步可能短暂中断。
			</p>
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button
					type="button"
					class="btn btn-md btn-secondary"
					data-testid="ntp-dialog-cancel"
					onclick={closeDialog}
				>
					取消
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					data-testid="ntp-dialog-confirm"
					onclick={confirmResync}
					disabled={controlsDisabled}
				>
					确认重新同步
				</button>
			</div>
		</div>
	</div>
{/if}

{#if canManage && dialog === 'push'}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认下发 NTP 配置到主机"
		data-testid="ntp-push-dialog"
		use:dialogFocus={{ onCancel: closeDialog }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认下发 NTP 配置到主机</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				确认后将加入待保存队列，点击顶栏保存后执行。保存后会把当前已应用的 NTP 配置写入主机并重载主机时间同步服务。若主机上没有可用的时间同步服务，或配置目录不可写，操作会失败并保留原配置。
			</p>
			<p class="mt-2 break-all text-[12px] leading-relaxed text-ink-3 [overflow-wrap:anywhere]">
				当前已应用配置：{settings.ntp_enabled ? '已启用' : '已禁用'}，
				{settings.ntp_servers.length} 个服务器（{settings.ntp_servers.join('、') || '无'}）。
			</p>
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button
					type="button"
					class="btn btn-md btn-secondary"
					data-testid="ntp-dialog-cancel"
					onclick={closeDialog}
				>
					取消
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					data-testid="ntp-dialog-confirm"
					onclick={confirmPush}
					disabled={controlsDisabled}
				>
					确认下发
				</button>
			</div>
		</div>
	</div>
{/if}
