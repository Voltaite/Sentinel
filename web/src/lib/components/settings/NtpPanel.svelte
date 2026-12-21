<script lang="ts">
	import { onDestroy, onMount, tick, untrack } from 'svelte';

	import {
		ApiError,
		api,
		applyNtpToHost,
		getNtpStatus,
		patchSettings,
		resyncNtp,
		type NtpStatusResponse,
		type SettingsSummary
	} from '$lib/api/client';
	import { sessionStore } from '$lib/auth/session';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import {
		MAX_NTP_SERVERS,
		addNtpServer,
		applyNtpSavedValues,
		buildNtpPatch,
		describeNtpError,
		describeNtpStatus,
		mapNtpServerDetailToRows,
		moveNtpServer,
		ntpValuesEqual,
		removeNtpServer,
		resetNtpDraftToLatest,
		resolveNtpDraftSync,
		translateNtpValidationDetail,
		validateNtpForm,
		type NtpDraftState,
		type NtpSettingsValues,
		type NtpTone
	} from '$lib/ntp/ntp';
	import { canAccessSettings } from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';

	const NTP_CONFIG_HELP =
		'更改先保存为草稿（PATCH /api/v1/settings），再到“应用与版本”页应用到主机；NTP 无认证，可被欺骗，建议使用可信服务器。';
	const NTP_SERVER_HELP = '主机名、IPv4 或 IPv6 地址（不允许方括号、端口或 %zone）。';

	interface Props {
		settings: SettingsSummary;
		disabled?: boolean;
		statusRefreshKey?: number;
		onBusyChange?: (busy: boolean) => void;
		onSaved?: (settings: SettingsSummary) => unknown;
		onRefresh?: () => unknown;
	}

	let {
		settings,
		disabled = false,
		statusRefreshKey = 0,
		onBusyChange,
		onSaved,
		onRefresh
	}: Props = $props();

	type DialogKind = 'resync' | 'push';
	type PendingAction = 'save' | 'push' | 'resync';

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

	function settingsValues(source: SettingsSummary): NtpSettingsValues {
		return { enabled: source.ntp_enabled, servers: [...source.ntp_servers] };
	}

	// Configuration draft. `base` is the baseline dirty checks compare against,
	// `draft` is the editable form, `latest` is the newest server snapshot, and
	// `stale` marks a dirty draft that was not rebased onto a newer `latest`.
	let base = $state<NtpSettingsValues>(untrack(() => settingsValues(settings)));
	let draft = $state<NtpSettingsValues>(untrack(() => settingsValues(settings)));
	let latest = $state<NtpSettingsValues>(untrack(() => settingsValues(settings)));
	let stale = $state(false);
	let fieldErrors = $state<(string | null)[]>([]);
	let formError = $state<string | null>(null);
	let saveError = $state<string | null>(null);
	let saveNotice = $state<string | null>(null);

	// Snapshot of the last NTP fields seen on props so the effect only reacts
	// to real settings refreshes (not to local dirty transitions or stale
	// props arriving before/after our own PATCH response).
	let lastPropValues = untrack(() => settingsValues(settings));

	let dirtyPatch = $derived(buildNtpPatch(base, draft));
	let dirty = $derived(Object.keys(dirtyPatch).length > 0);
	let staleDirty = $derived(stale && dirty);
	let draftPending = $derived(Boolean(settings.draft_pending));
	let pushBlockedReason = $derived(
		draftPending
			? '请先保存并应用配置草稿：当前 settings 草稿尚未应用。'
			: dirty
				? '请先保存并应用配置草稿：当前有未保存更改。'
				: null
	);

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
		if (!next.stale) {
			fieldErrors = [];
			formError = null;
		}
	});

	// Host status state.
	let status = $state<NtpStatusResponse | null>(null);
	let statusLoading = $state(true);
	let statusError = $state<string | null>(null);
	let statusRequestId = 0;
	let statusController: AbortController | null = null;
	let statusView = $derived(status ? describeNtpStatus(status) : null);

	// Action state shared across save/push/resync so the settings page can
	// disable tab switching while a write is in flight.
	let pending = $state<PendingAction | null>(null);
	let actionBusy = $derived(pending !== null);
	let dialog = $state<DialogKind | null>(null);
	let dialogError = $state<string | null>(null);
	let controlNotice = $state<string | null>(null);
	let activeController: AbortController | null = null;
	let cancelled = false;
	let runToken = 0;

	let controlsDisabled = $derived(!canManage || disabled || actionBusy);
	let pushDisabled = $derived(controlsDisabled || pushBlockedReason !== null);

	let alive = true;
	const controllers: AbortController[] = [];

	function trackController(controller: AbortController): void {
		controllers.push(controller);
	}

	function releaseController(controller: AbortController): void {
		const index = controllers.indexOf(controller);
		if (index !== -1) controllers.splice(index, 1);
	}

	$effect(() => {
		onBusyChange?.(actionBusy);
	});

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
		runToken += 1;
		statusRequestId += 1;
		if (activeController) {
			activeController.abort();
			activeController = null;
		}
		for (const controller of controllers) controller.abort();
		controllers.length = 0;
		onBusyChange?.(false);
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
		draft = {
			enabled: draft.enabled,
			servers: draft.servers.map((server, current) => (current === index ? value : server))
		};
		fieldErrors = fieldErrors.map((error, current) => (current === index ? null : error));
		formError = null;
		saveError = null;
		saveNotice = null;
	}

	function toggleEnabled(checked: boolean): void {
		draft = { enabled: checked, servers: [...draft.servers] };
		formError = null;
		saveError = null;
		saveNotice = null;
	}

	async function addServer(): Promise<void> {
		if (controlsDisabled || draft.servers.length >= MAX_NTP_SERVERS) return;
		draft = { enabled: draft.enabled, servers: addNtpServer(draft.servers) };
		fieldErrors = [];
		formError = null;
		saveError = null;
		saveNotice = null;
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
		fieldErrors = [];
		formError = null;
		saveError = null;
		saveNotice = null;
	}

	function moveServer(index: number, delta: number): void {
		if (controlsDisabled) return;
		draft = { enabled: draft.enabled, servers: moveNtpServer(draft.servers, index, delta) };
		fieldErrors = [];
		formError = null;
		saveError = null;
		saveNotice = null;
	}

	function resetChanges(): void {
		if (controlsDisabled) return;
		const current: NtpDraftState = untrack(() => ({ base, draft, latest, stale }));
		const reset = resetNtpDraftToLatest(current);
		base = reset.base;
		draft = reset.draft;
		latest = reset.latest;
		stale = reset.stale;
		fieldErrors = [];
		formError = null;
		saveError = null;
		saveNotice = null;
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (controlsDisabled || !dirty) return;
		const validation = validateNtpForm({ enabled: draft.enabled, servers: draft.servers });
		if (!validation.valid) {
			fieldErrors = validation.errors.servers;
			formError = validation.errors.form ?? '请修正 NTP 服务器配置中的错误。';
			saveError = null;
			saveNotice = null;
			return;
		}
		const patch = buildNtpPatch(base, draft);
		if (Object.keys(patch).length === 0) return;
		const token = ++runToken;
		const controller = new AbortController();
		trackController(controller);
		pending = 'save';
		fieldErrors = [];
		formError = null;
		saveError = null;
		saveNotice = null;
		try {
			const next = await patchSettings(patch);
			if (!alive || token !== runToken) return;
			const rebased = applyNtpSavedValues(settingsValues(next));
			base = rebased.base;
			draft = rebased.draft;
			latest = rebased.latest;
			stale = rebased.stale;
			fieldErrors = [];
			formError = null;
			saveNotice = next.draft_pending
				? 'NTP 配置已保存到草稿，请到「应用」页应用配置。'
				: 'NTP 配置已保存（当前没有待应用变更）。';
			await Promise.resolve(onSaved?.(next));
		} catch (error) {
			if (!alive || token !== runToken) return;
			if (error instanceof ApiError && error.status === 400) {
				const detail = error.detail || error.message || '';
				fieldErrors = mapNtpServerDetailToRows(detail, draft.servers);
				formError = translateNtpValidationDetail(detail);
				saveError = null;
			} else {
				saveError = `保存草稿失败：${describeNtpError(error)}`;
			}
		} finally {
			releaseController(controller);
			if (alive && token === runToken) pending = null;
		}
	}

	function openDialog(kind: DialogKind): void {
		if (controlsDisabled) return;
		if (kind === 'push' && pushBlockedReason) return;
		dialogError = null;
		dialog = kind;
	}

	function closeDialog(): void {
		if (dialog !== null && pending !== null) {
			cancelled = true;
			activeController?.abort();
			return;
		}
		dialog = null;
		dialogError = null;
	}

	async function confirmPush(): Promise<void> {
		if (pending !== null || pushBlockedReason) return;
		if (!canManage || disabled) return;
		cancelled = false;
		dialogError = null;
		controlNotice = null;
		const token = ++runToken;
		const controller = new AbortController();
		activeController = controller;
		trackController(controller);
		pending = 'push';
		try {
			const result = await applyNtpToHost(api, { signal: controller.signal });
			if (!alive || token !== runToken) return;
			if (cancelled) {
				dialog = null;
				dialogError = null;
				controlNotice = '已取消下发操作（主机可能未完成该操作），请稍后刷新状态确认。';
				return;
			}
			dialog = null;
			dialogError = null;
			controlNotice = result.enabled
				? `NTP 配置已下发到主机（已启用，共 ${result.servers.length} 个服务器）。`
				: 'NTP 配置已下发到主机（已关闭 Sentinel 管理的系统时间同步）。';
			await refreshStatus();
			try {
				await Promise.resolve(onRefresh?.());
			} catch {
				// The push itself succeeded; a page refresh failure is reported by the page.
			}
		} catch (error) {
			if (!alive || token !== runToken) return;
			if (cancelled) {
				dialog = null;
				dialogError = null;
				controlNotice = '已取消下发操作（主机可能未完成该操作），请稍后刷新状态确认。';
				return;
			}
			const message = `下发配置失败：${describeNtpError(error)}`;
			if (dialog) dialogError = message;
			else controlNotice = message;
		} finally {
			releaseController(controller);
			if (activeController === controller) activeController = null;
			if (alive && token === runToken) pending = null;
		}
	}

	async function confirmResync(): Promise<void> {
		if (pending !== null) return;
		if (!canManage || disabled) return;
		cancelled = false;
		dialogError = null;
		controlNotice = null;
		const token = ++runToken;
		const controller = new AbortController();
		activeController = controller;
		trackController(controller);
		pending = 'resync';
		try {
			const result = await resyncNtp(api, { signal: controller.signal });
			if (!alive || token !== runToken) return;
			if (cancelled) {
				dialog = null;
				dialogError = null;
				controlNotice = '已取消重新同步请求（主机可能未完成该操作），请稍后刷新状态确认。';
				return;
			}
			dialog = null;
			dialogError = null;
			controlNotice = result.resynced
				? '已请求主机重新同步时间，正在刷新状态…'
				: '重新同步请求已提交。';
			await refreshStatus();
		} catch (error) {
			if (!alive || token !== runToken) return;
			if (cancelled) {
				dialog = null;
				dialogError = null;
				controlNotice = '已取消重新同步请求（主机可能未完成该操作），请稍后刷新状态确认。';
				return;
			}
			const message = `重新同步失败：${describeNtpError(error)}`;
			if (dialog) dialogError = message;
			else controlNotice = message;
		} finally {
			releaseController(controller);
			if (activeController === controller) activeController = null;
			if (alive && token === runToken) pending = null;
		}
	}
</script>

{#if canManage}
	<div class="min-w-0 space-y-4" data-testid="ntp-panel">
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
						GET /api/v1/system/ntp/status · 读取主机 NTP 服务与已应用配置（仅管理员可操作）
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
						title="POST /api/v1/system/ntp/resync"
					>
						重新同步
					</button>
					<button
						type="button"
						class="btn btn-md btn-primary"
						data-testid="ntp-push-button"
						onclick={() => openDialog('push')}
						disabled={pushDisabled}
						aria-describedby={pushBlockedReason ? 'ntp-push-hint' : undefined}
						title={pushBlockedReason ?? 'POST /api/v1/system/ntp/apply'}
					>
						下发配置到主机
					</button>
				</div>
			</header>

			{#if pushBlockedReason}
				<p
					id="ntp-push-hint"
					class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[12px] leading-snug break-words text-warn [overflow-wrap:anywhere]"
					role="status"
					data-testid="ntp-push-hint"
				>
					{pushBlockedReason}
				</p>
			{/if}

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
						{dirty ? '有未保存更改' : '没有未保存更改'}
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
						配置已在其他位置更新；保存将只提交你修改的字段，重置更改可加载最新配置。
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

			<form class="mt-3 min-w-0 space-y-3" onsubmit={(event) => void handleSubmit(event)} novalidate>
				<label
					class="flex min-w-0 items-start gap-2 border border-line bg-surface p-2.5 text-[12px]"
				>
					<input
						type="checkbox"
						class="mt-0.5 h-3.5 w-3.5 shrink-0 accent-primary"
						data-testid="ntp-enabled-toggle"
						checked={draft.enabled}
						onchange={(event) => toggleEnabled(event.currentTarget.checked)}
						disabled={controlsDisabled}
					/>
					<span class="min-w-0">
						<span class="block font-medium text-ink">启用系统时间同步</span>
						<span class="num block break-all text-[11px] text-ink-3">ntp.enabled</span>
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

				{#if saveError}
					<p
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] leading-snug break-words text-danger [overflow-wrap:anywhere]"
						role="alert"
						data-testid="ntp-save-error"
					>
						{saveError}
					</p>
				{/if}

				{#if saveNotice}
					<p
						class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] leading-snug break-words text-ok [overflow-wrap:anywhere]"
						role="status"
						data-testid="ntp-save-notice"
					>
						{saveNotice}
					</p>
				{/if}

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
					<button
						type="submit"
						class="btn btn-md btn-primary"
						data-testid="ntp-save-button"
						disabled={controlsDisabled || !dirty}
					>
						{pending === 'save' ? '保存中…' : '保存草稿（PATCH）'}
					</button>
				</div>
			</form>
		</section>
	</div>
{/if}

{#if canManage && dialog === 'resync'}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认重新同步主机时间"
		data-testid="ntp-resync-dialog"
		use:dialogFocus={{ onCancel: () => closeDialog() }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重新同步主机时间</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				将通过服务控制 helper 重启主机 NTP 服务以强制重新同步时钟（POST
				/api/v1/system/ntp/resync），期间时间同步可能短暂中断。
			</p>
			{#if dialogError}
				<p
					class="mt-3 break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-2 text-[12px] text-danger [overflow-wrap:anywhere]"
					role="alert"
					data-testid="ntp-dialog-error"
				>
					{dialogError}
				</p>
			{/if}
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button
					type="button"
					class="btn btn-md btn-secondary"
					data-testid="ntp-dialog-cancel"
					onclick={closeDialog}
				>
					{pending === 'resync' ? '取消等待' : '取消'}
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					data-testid="ntp-dialog-confirm"
					onclick={() => void confirmResync()}
					disabled={pending !== null}
				>
					{pending === 'resync' ? '提交中…' : '确认重新同步'}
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
		use:dialogFocus={{ onCancel: () => closeDialog() }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认下发 NTP 配置到主机</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				将把当前已应用的 NTP 配置写入主机并重载 NTP 服务（POST
				/api/v1/system/ntp/apply）。若主机上没有 systemd-timesyncd 或 chrony，或配置目录不可写，操作会失败并保留原配置。
			</p>
			<p class="mt-2 break-all text-[12px] leading-relaxed text-ink-3 [overflow-wrap:anywhere]">
				当前已应用配置：{settings.ntp_enabled ? '已启用' : '已禁用'}，
				{settings.ntp_servers.length} 个服务器（{settings.ntp_servers.join('、') || '无'}）。
			</p>
			{#if dialogError}
				<p
					class="mt-3 break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-2 text-[12px] text-danger [overflow-wrap:anywhere]"
					role="alert"
					data-testid="ntp-dialog-error"
				>
					{dialogError}
				</p>
			{/if}
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button
					type="button"
					class="btn btn-md btn-secondary"
					data-testid="ntp-dialog-cancel"
					onclick={closeDialog}
				>
					{pending === 'push' ? '取消等待' : '取消'}
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					data-testid="ntp-dialog-confirm"
					onclick={() => void confirmPush()}
					disabled={pending !== null}
				>
					{pending === 'push' ? '提交中…' : '确认下发'}
				</button>
			</div>
		</div>
	</div>
{/if}
