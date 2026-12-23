<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount, tick, untrack } from 'svelte';

	import {
		getSettings,
		listSettingsVersions,
		type SettingsApplyResult,
		type SettingsSummary,
		type SettingsVersionItem
	} from '$lib/api/client';
	import { sessionStore } from '$lib/auth/session';
	import NtpPanel from '$lib/components/settings/NtpPanel.svelte';
	import ServiceControlPanel from '$lib/components/settings/ServiceControlPanel.svelte';
	import SettingsApplyResultPanel from '$lib/components/settings/SettingsApplyResultPanel.svelte';
	import SettingsAuditPanel from '$lib/components/settings/SettingsAuditPanel.svelte';
	import SettingsDiff from '$lib/components/settings/SettingsDiff.svelte';
	import SettingsForm from '$lib/components/settings/SettingsForm.svelte';
	import SettingsSyslogTestPanel from '$lib/components/settings/SettingsSyslogTestPanel.svelte';
	import SettingsTokensPanel from '$lib/components/settings/SettingsTokensPanel.svelte';
	import SettingsTransferPanel from '$lib/components/settings/SettingsTransferPanel.svelte';
	import SettingsUsersPanel from '$lib/components/settings/SettingsUsersPanel.svelte';
	import SettingsVersionsPanel from '$lib/components/settings/SettingsVersionsPanel.svelte';
	import {
		clearConfigFieldGroup,
		clearLocate,
		hasStagedConfigFields,
		hasStagedConfigReplace,
		pendingState,
		stageConfigReplace
	} from '$lib/pending/queue.svelte';
	import type { LocateTarget } from '$lib/pending/types';
	import { generatedFileNameLabel } from '$lib/settings/format';
	import { settingKeyLabel } from '$lib/settings/labels';
	import { canAccessSettings, settingsAccessMessage, settingsErrorMessage } from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';
	import { formatTimestamp } from '$lib/utils/format';

	type TabId = 'config' | 'ntp' | 'apply' | 'transfer' | 'users' | 'audit' | 'tokens';
	type RegenerateSource = 'drift' | 'apply';

	const TABS: { id: TabId; label: string }[] = [
		{ id: 'config', label: '配置编辑' },
		{ id: 'ntp', label: '时间同步' },
		{ id: 'apply', label: '应用与版本' },
		{ id: 'transfer', label: '导入导出' },
		{ id: 'users', label: '用户' },
		{ id: 'audit', label: '审计日志' },
		{ id: 'tokens', label: 'API 令牌' }
	];

	let settings = $state<SettingsSummary | null>(null);
	let versions = $state<SettingsVersionItem[]>([]);
	let versionsLoading = $state(false);
	let versionsError = $state<string | null>(null);
	let versionsLimit = $state(50);

	let loading = $state(true);
	let refreshing = $state(false);
	let loadError = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let applyResult = $state<SettingsApplyResult | null>(null);
	let rollbackNotice = $state<string | null>(null);

	let formKey = $state(0);
	let formStale = $state(false);
	let tokenBusy = $state(false);
	let userBusy = $state(false);
	let ntpStatusRefreshKey = $state(0);
	let regenerateDialog = $state<RegenerateSource | null>(null);
	let activeTab = $state<TabId>('config');

	let alive = true;
	let loadStarted = false;
	let requestId = 0;
	let versionsRequestId = 0;

	let canAccess = $derived(canAccessSettings($sessionStore.user));
	let accessMessage = $derived(settingsAccessMessage($sessionStore.user));
	let saving = $derived(
		['saving', 'applying', 'restarting'].includes(pendingState.saveState) ||
			pendingState.restartCheckInFlight
	);
	let busy = $derived(saving || tokenBusy || userBusy);
	let driftFiles = $derived(settings?.drift_files.filter((file) => file.drift) ?? []);
	let stagedFieldChanges = $derived(
		pendingState.items.some(
			(item) => item.key === 'settings:config' && item.op === 'settings.patch'
		) ||
			hasStagedConfigFields()
	);
	let stagedReplace = $derived(
		pendingState.items.find(
			(item) => item.key === 'settings:config' && item.op === 'settings.replace'
		) ?? null
	);
	let hasStagedReplace = $derived(Boolean(stagedReplace) || hasStagedConfigReplace());
	let regenerateReplacesStaged = $derived(stagedFieldChanges || hasStagedReplace);

	onMount(() => {
		return () => {
			alive = false;
			requestId += 1;
			versionsRequestId += 1;
		};
	});

	$effect(() => {
		if (canAccess && !loadStarted) {
			loadStarted = true;
			void loadAll(true);
		}
	});

	let lastSettingsRevision = untrack(() => pendingState.dataRevision.settings ?? 0);
	let lastNtpRevision = untrack(() => pendingState.dataRevision.ntp ?? 0);

	$effect(() => {
		const revision = pendingState.dataRevision.settings ?? 0;
		if (revision === lastSettingsRevision) return;
		lastSettingsRevision = revision;
		void syncAfterSettingsRevision();
	});

	$effect(() => {
		const revision = pendingState.dataRevision.ntp ?? 0;
		if (revision === lastNtpRevision) return;
		lastNtpRevision = revision;
		bumpNtpStatusRefresh();
	});

	$effect(() => {
		const result = pendingState.summary?.applyResult ?? null;
		if (!result) return;
		applyResult = result;
		rollbackNotice =
			result.source_version != null
				? `已回滚到版本 v${result.source_version} 并生成新版本 v${result.version}；回滚只恢复非敏感配置，已保存的密钥值保留当前，不随版本恢复。`
				: null;
	});

	async function loadVersions(limit = versionsLimit): Promise<void> {
		const ticket = ++versionsRequestId;
		versionsLoading = true;
		try {
			const result = await listSettingsVersions({ limit });
			if (!alive || ticket !== versionsRequestId) return;
			versions = result.items;
			versionsError = null;
		} catch (error) {
			if (!alive || ticket !== versionsRequestId) return;
			versionsError = settingsErrorMessage(error, 'versions');
		} finally {
			if (alive && ticket === versionsRequestId) versionsLoading = false;
		}
	}

	async function loadAll(initial = false): Promise<boolean> {
		if (!canAccess) return false;
		const current = ++requestId;
		const versionsTicket = ++versionsRequestId;
		const limitSnapshot = versionsLimit;
		if (initial) {
			loading = true;
			loadError = null;
		} else {
			refreshing = true;
		}
		versionsLoading = true;

		const [settingsOutcome, versionsOutcome] = await Promise.allSettled([
			getSettings(),
			listSettingsVersions({ limit: limitSnapshot })
		]);
		if (!alive) return false;

		const settingsCurrent = current === requestId;
		const versionsCurrent = versionsTicket === versionsRequestId;
		let settingsOk = false;

		if (settingsCurrent) {
			if (settingsOutcome.status === 'fulfilled') {
				settings = settingsOutcome.value;
				loadError = null;
				actionError = null;
				settingsOk = true;
			} else {
				const message = settingsErrorMessage(settingsOutcome.reason, 'load');
				if (!settings || initial) {
					settings = null;
					loadError = message;
				} else {
					actionError = `刷新配置失败：${message}`;
				}
			}
			loading = false;
			refreshing = false;
		}

		if (versionsCurrent) {
			if (versionsOutcome.status === 'fulfilled') {
				versions = versionsOutcome.value.items;
				versionsError = null;
			} else {
				versionsError = settingsErrorMessage(versionsOutcome.reason, 'versions');
			}
			versionsLoading = false;
		}

		return settingsOk;
	}

	async function manualRefresh(): Promise<void> {
		if (!canAccess || loading || refreshing || busy) return;
		actionError = null;
		actionNotice = null;
		const hasStagedFields = hasStagedConfigFields();
		const ok = await loadAll(false);
		if (!alive || !ok) return;
		if (!hasStagedFields) {
			formStale = false;
			formKey += 1;
		} else {
			formStale = true;
			actionNotice =
				'已刷新服务器配置，但表单保留了待保存更改（基于刷新前的快照）；点击顶栏保存、重置更改或“放弃草稿并加载最新配置”后表单会同步最新配置。';
		}
	}

	function configContributionExists(): boolean {
		return pendingState.items.some(
			(item) =>
				item.key === 'settings:config' &&
				item.op === 'settings.patch' &&
				Boolean(item.contributions?.config)
		);
	}

	function reloadLatestForm(): void {
		if (!hasStagedConfigReplace() && configContributionExists()) {
			try {
				clearConfigFieldGroup('config');
			} catch {
				// Ignore a queue that became busy.
			}
		}
		formKey += 1;
		formStale = false;
		actionNotice = null;
	}

	function refreshVersions(): void {
		void loadVersions();
	}

	function handleVersionsLimitChange(limit: number): void {
		if (numberInvalid(limit)) return;
		versionsLimit = limit;
		void loadVersions(limit);
	}

	function numberInvalid(value: number): boolean {
		return !Number.isFinite(value) || value < 1 || value > 500;
	}

	function setTokenBusy(value: boolean): void {
		tokenBusy = value;
	}

	function setUserBusy(value: boolean): void {
		userBusy = value;
	}

	function bumpNtpStatusRefresh(): void {
		ntpStatusRefreshKey += 1;
	}

	async function syncAfterSettingsRevision(): Promise<void> {
		if (!alive || !canAccess) return;
		const configItemAtStart = pendingState.items.some(
			(item) => item.key === 'settings:config'
		);
		if (configItemAtStart) {
			// A staged or failed config item still owns the draft; refresh read-only
			// data first and only mark the snapshot stale after the load succeeds.
			const ok = await loadAll(false);
			if (!alive || !ok) return;
			actionNotice = null;
			if (pendingState.items.some((item) => item.key === 'settings:config')) {
				formStale = true;
				actionNotice =
					'已刷新服务器配置，但表单保留了待保存更改（基于刷新前的快照）；点击顶栏保存、重置更改或“放弃草稿并加载最新配置”后表单会同步最新配置。';
			} else {
				formStale = false;
				formKey += 1;
			}
			return;
		}
		// The saved config item has already been cleared when this revision is
		// observed. Remount the draft form before the new settings prop arrives
		// so the old draft cannot re-stage the just-saved value; it is remounted
		// again below with the refreshed settings snapshot.
		formStale = false;
		formKey += 1;
		const ok = await loadAll(false);
		if (!alive || !ok) return;
		actionNotice = null;
		const configItemPending = pendingState.items.some(
			(item) => item.key === 'settings:config'
		);
		if (configItemPending) {
			formStale = true;
		} else {
			formStale = false;
			formKey += 1;
		}
	}

	function requestRegenerate(source: RegenerateSource): void {
		if (!canAccess || saving) return;
		regenerateDialog = source;
	}

	function cancelRegenerate(): void {
		if (saving) return;
		regenerateDialog = null;
	}

	function confirmRegenerate(): void {
		const source = regenerateDialog;
		if (!source || saving) return;
		try {
			stageConfigReplace({
				kind: 'regenerate',
				target:
					source === 'drift'
						? { tab: 'apply', anchor: 'settings-drift' }
						: { tab: 'apply' }
			});
		} catch {
			return;
		}
		regenerateDialog = null;
	}

	let handledLocateNonce = 0;
	$effect(() => {
		const loaded = settings !== null;
		const request = pendingState.locateRequest;
		// Keep a cross-route locate request until settings are loaded (or a retry
		// succeeds); clearing it while still loading would drop the target tab.
		if (!loaded || !request) return;
		if (request.nonce === handledLocateNonce) return;
		handledLocateNonce = request.nonce;
		void handleLocateRequest(request.target);
	});

	async function waitForDomTurn(): Promise<void> {
		await tick();
		if (typeof requestAnimationFrame === 'function') {
			await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
		}
	}

	async function resolveAnchorElement(anchor: string): Promise<HTMLElement | null> {
		const normalized = anchor.replace(/[^a-zA-Z0-9_-]/g, '');
		if (!normalized) return null;
		const selector = `[data-anchor="${normalized}"]`;
		let element = document.querySelector<HTMLElement>(selector);
		if (element) return element;
		await tick();
		element = document.querySelector<HTMLElement>(selector);
		if (element) return element;
		await waitForDomTurn();
		return document.querySelector<HTMLElement>(selector);
	}

	function scrollPanelTop(tab: TabId): void {
		const panel = document.getElementById(`settings-panel-${tab}`);
		(panel ?? document.querySelector<HTMLElement>('main'))?.scrollIntoView({ block: 'start' });
	}

	async function handleLocateRequest(target: LocateTarget): Promise<void> {
		const requested = target.tab;
		const knownTab = TABS.some((entry) => entry.id === requested);
		const tab: TabId = knownTab ? (requested as TabId) : 'config';
		const hasField = Boolean(target.field);
		const hasAnchor = Boolean(target.anchor);
		if (!knownTab) {
			if (activeTab !== 'config') activeTab = 'config';
			await tick();
			scrollPanelTop('config');
			clearLocate();
			return;
		}
		if (hasField && (tab === 'config' || tab === 'ntp')) {
			if (activeTab !== tab) activeTab = tab;
			await tick();
			return;
		}
		if (!hasAnchor && !hasField && (tab === 'config' || tab === 'ntp')) {
			if (activeTab !== tab) activeTab = tab;
			await tick();
			return;
		}
		if (activeTab !== tab) activeTab = tab;
		await tick();
		if (hasAnchor) {
			const element = await resolveAnchorElement(target.anchor ?? '');
			if (element) {
				element.scrollIntoView({ block: 'center' });
			} else {
				await waitForDomTurn();
				scrollPanelTop(tab);
			}
			clearLocate();
			return;
		}
		let panel = document.getElementById(`settings-panel-${tab}`);
		if (!panel) {
			await waitForDomTurn();
			panel = document.getElementById(`settings-panel-${tab}`);
		}
		(panel ?? document.querySelector<HTMLElement>('main'))?.scrollIntoView({ block: 'start' });
		clearLocate();
	}
</script>

<svelte:head>
	<title>系统设置 · Sentinel</title>
</svelte:head>

<div class="space-y-4">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl leading-7 font-semibold text-ink">系统设置</h1>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				配置编辑、NTP 时间同步、应用与回滚、导入导出、syslog 测试、用户管理、审计日志与 API 令牌（仅管理员可操作）
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span
				class="badge border-line bg-sunken text-ink-3"
				title="系统配置与版本记录"
			>
				配置数据
			</span>
			{#if canAccess}
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={() => void manualRefresh()}
					disabled={loading || refreshing || busy}
				>
					{refreshing ? '刷新中…' : '刷新'}
				</button>
			{/if}
		</div>
	</header>

	{#if !canAccess}
		<section class="panel min-w-0 p-6 text-center">
			<h2 class="text-[15px] leading-6 font-semibold text-ink">仅管理员可访问配置管理</h2>
			<p class="mt-2 break-words text-[12px] text-ink-2">{accessMessage}</p>
			<p class="mt-1 text-[11px] text-ink-3">当前页面未发送任何配置写请求。</p>
			<a
				href={resolve('/alerts')}
				class="btn btn-md btn-primary mt-4"
			>
				返回告警页
			</a>
		</section>
	{:else}
		<p class="panel-sunken px-3 py-2 text-[12px] leading-snug text-ink-2">
			用户管理可在“用户”标签页完成（仅管理员）；API 令牌管理见“API 令牌”标签页。
		</p>

		{#if actionError || actionNotice}
			<div
				class="flex flex-wrap items-start justify-between gap-2 border border-l-[3px] px-3 py-2 text-[12px] {actionError
					? 'border-danger-line border-l-danger bg-danger-bg text-danger'
					: 'border-ok-line border-l-ok bg-ok-bg text-ok'}"
				role={actionError ? 'alert' : 'status'}
			>
				<span class="min-w-0 break-words">{actionError ?? actionNotice}</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary shrink-0"
					onclick={() => {
						actionError = null;
						actionNotice = null;
					}}
				>
					关闭
				</button>
			</div>
		{/if}

		{#if loading && !settings}
			<div class="space-y-3" aria-busy="true">
				<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					{#each [0, 1, 2, 3] as slot (slot)}
						<div class="h-20 animate-pulse border border-line bg-sunken"></div>
					{/each}
				</div>
				<div class="h-32 animate-pulse border border-line bg-sunken"></div>
				<p class="text-[12px] text-ink-3">正在加载系统配置…</p>
			</div>
		{:else if loadError && !settings}
			<div
				class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
				role="alert"
			>
				<p class="font-medium">系统配置加载失败</p>
				<p class="break-words text-[12px]">{loadError}</p>
				<button
					type="button"
					class="btn btn-sm btn-danger"
					onclick={() => void loadAll(true)}
				>
					重试
				</button>
			</div>
		{:else if settings}
			<!-- Summary -->
			<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<div class="panel min-w-0 p-3">
					<p class="text-[12px] leading-[17px] text-ink-3">已应用版本</p>
					<p class="num mt-1 text-[20px] leading-7 font-semibold text-ink">
						{settings.applied_version != null ? `v${settings.applied_version}` : '尚未应用'}
					</p>
					<p class="mt-1 break-words text-[11px] text-ink-3">
						最近应用：{#if settings.last_applied_at}<span class="num">{formatTimestamp(settings.last_applied_at)}</span>{:else}—{/if}
					</p>
				</div>
				<div
					class="panel min-w-0 p-3 {settings.draft_pending ? 'border-warn-line' : ''}"
				>
					<p class="text-[12px] leading-[17px] text-ink-3">草稿状态</p>
					<p class="num mt-1 text-[20px] leading-7 font-semibold text-ink">
						{settings.draft_pending ? '草稿待应用' : '与已应用版本一致'}
					</p>
					<p class="mt-1 text-[11px] text-ink-3">
						{settings.draft_pending ? '请通过顶栏保存统一应用' : '与已应用版本一致'}
					</p>
				</div>
				<div
					class="panel min-w-0 p-3 {settings.drift ? 'border-danger-line' : ''}"
				>
					<p class="text-[12px] leading-[17px] text-ink-3">生成文件状态</p>
					<p class="num mt-1 text-[20px] leading-7 font-semibold text-ink">
						{settings.drift ? `检测到 ${driftFiles.length} 个生成文件不一致` : '生成文件一致'}
					</p>
					<p class="mt-1 text-[11px] text-ink-3">
						已跟踪 {settings.drift_files.length} 个生成文件
					</p>
				</div>
				<div
					class="panel min-w-0 p-3 {settings.needs_restart.length > 0 ? 'border-warn-line' : ''}"
				>
					<p class="text-[12px] leading-[17px] text-ink-3">需要重启才能生效</p>
					<p class="num mt-1 text-[20px] leading-7 font-semibold text-ink">
						{settings.needs_restart.length > 0
							? `${settings.needs_restart.length} 项待重启`
							: '无待重启项'}
					</p>
					<p class="mt-1 break-words text-[11px] text-ink-3">
						{settings.needs_restart.length > 0
							? settings.needs_restart.map(settingKeyLabel).join('、')
							: '无需重启'}
					</p>
				</div>
			</div>

			<ServiceControlPanel disabled={busy} />

			<p class="panel-sunken px-3 py-2 text-[12px] leading-snug text-ink-2">
				说明：修改设置后请点击顶栏保存统一应用；部分设置需要重启 Sentinel 服务才能生效。
			</p>

			{#if settings.drift}
				<section
					class="min-w-0 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-3 text-[13px] text-danger"
					data-anchor="settings-drift"
				>
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<h2 class="text-[13px] leading-[18px] font-semibold">生成文件不一致：磁盘文件与已应用版本的记录不符</h2>
							<p class="mt-1 text-[12px] leading-snug">
								可能是生成文件被手工修改或丢失。可一键重新生成：将加入待保存队列，点击顶栏保存后按当前配置重写全部生成文件并记录新版本。
							</p>
						</div>
						<button
							type="button"
							class="btn btn-md btn-danger-solid shrink-0"
							onclick={() => requestRegenerate('drift')}
							disabled={saving}
						>
							重新生成并修复
						</button>
					</div>
					<ul class="mt-2 space-y-1.5">
						{#each settings.drift_files as file (file.path)}
							<li
								class="min-w-0 border bg-surface px-2.5 py-1.5 text-[12px] text-ink-2 {file.drift
									? 'border-danger-line'
									: 'border-line'}"
							>
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="badge {file.drift
										? 'border-danger-line bg-danger-bg text-danger'
										: 'border-ok-line bg-ok-bg text-ok'}">
										{file.drift ? (file.exists ? '已修改' : '文件缺失') : '一致'}
									</span>
									<span class="num min-w-0 break-all text-[12px] text-ink">{generatedFileNameLabel(file.path)}</span>
								</div>

							</li>
						{/each}
					</ul>
				</section>
			{/if}

			{#if settings.draft_pending}
				<section class="min-w-0 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg p-3 text-[13px] text-warn">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<h2 class="text-[13px] leading-[18px] font-semibold">草稿与已应用版本不同，尚未生效</h2>
							<p class="mt-1 text-[12px] leading-snug">
								存在尚未应用的配置草稿；请通过顶栏保存统一应用（若待保存队列为空，说明是此前保存的历史草稿）。
							</p>
						</div>
					</div>
				</section>
			{/if}

			<SettingsDiff
				diff={settings.diff}
				title="草稿与已应用版本差异（保存、导入或回滚后会刷新）"
				emptyText="暂无配置差异。"
			/>

			{#if applyResult}
				<SettingsApplyResultPanel
					result={applyResult}
					title="最近一次应用/回滚结果"
					{rollbackNotice}
				/>
			{/if}

			<div
				class="flex flex-wrap items-center gap-1 border-b border-line"
				role="tablist"
				aria-label="系统设置分区"
			>
				{#each TABS as tab (tab.id)}
					<button
						type="button"
						role="tab"
						id={`settings-tab-${tab.id}`}
						aria-selected={activeTab === tab.id}
						aria-controls={`settings-panel-${tab.id}`}
						class="tab disabled:cursor-not-allowed disabled:opacity-50 {activeTab === tab.id
							? 'tab-active'
							: ''}"
						onclick={() => {
							if (!busy) activeTab = tab.id;
						}}
						disabled={busy}
						title={busy ? '当前有保存或其他写操作正在进行，完成前不能切换标签页' : undefined}
					>
						{tab.label}
					</button>
				{/each}
			</div>

			{#if activeTab === 'config'}
				<div
					id="settings-panel-config"
					role="tabpanel"
					aria-labelledby="settings-tab-config"
					class="min-w-0 space-y-4"
				>
					{#if formStale}
						<div
							class="flex flex-wrap items-center justify-between gap-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[12px] text-warn"
							role="status"
						>
							<span class="min-w-0 break-words">
								当前表单仍基于刷新前的旧快照（已保留你的待保存更改）；点击顶栏保存、重置更改或“放弃草稿并加载最新配置”后会同步最新配置。
							</span>
							<button
								type="button"
								class="btn btn-sm btn-secondary shrink-0"
								onclick={reloadLatestForm}
								disabled={busy}
							>
								放弃草稿并加载最新配置
							</button>
						</div>
					{/if}
					{#key formKey}
						<SettingsForm
							{settings}
							disabled={busy}
							saving={saving}
							stale={formStale}
							onResetToLatest={reloadLatestForm}
						/>
					{/key}
					<SettingsSyslogTestPanel disabled={busy} />
				</div>
			{:else if activeTab === 'ntp'}
				<div
					id="settings-panel-ntp"
					role="tabpanel"
					aria-labelledby="settings-tab-ntp"
					class="min-w-0 space-y-4"
				>
					<NtpPanel
						{settings}
						disabled={busy}
						statusRefreshKey={ntpStatusRefreshKey}
					/>
				</div>
			{:else if activeTab === 'apply'}
				<div
					id="settings-panel-apply"
					role="tabpanel"
					aria-labelledby="settings-tab-apply"
					class="min-w-0 space-y-4"
				>
					<section class="panel min-w-0 p-3">
						<header class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<h2 class="text-[13px] leading-[18px] font-semibold text-ink">应用与重新生成</h2>
								<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
									通过顶栏保存会统一校验并应用暂存更改、生成文件、记录新版本并激活热更新项；失败时保留上一版本并记录被拒绝的版本。
								</p>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<button
									type="button"
									class="btn btn-md btn-secondary"
									onclick={() => requestRegenerate('apply')}
									disabled={saving}
									title="即使无草稿变更也重新生成生成文件，用于修复生成文件不一致"
								>
									重新生成文件
								</button>
							</div>
						</header>
						<p class="mt-2 text-[12px] leading-snug text-ink-3">
							重新生成会按当前配置重写全部生成文件，并记录一个新版本；用于修复磁盘生成文件被手工修改或丢失的情况。点击后会加入待保存队列，由顶栏保存统一执行。
						</p>
						{#if settings.needs_restart.length > 0}
							<p class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] text-warn">
								当前仍需重启 Sentinel 服务才能生效的配置项：{settings.needs_restart.map(settingKeyLabel).join('、')}
							</p>
						{/if}
					</section>

					<SettingsVersionsPanel
						{versions}
						loading={versionsLoading}
						error={versionsError}
						canManage={canAccess}
						limit={versionsLimit}
						{busy}
						onRefresh={refreshVersions}
						onLimitChange={handleVersionsLimitChange}
					/>
				</div>
			{:else if activeTab === 'transfer'}
				<div
					id="settings-panel-transfer"
					role="tabpanel"
					aria-labelledby="settings-tab-transfer"
					class="min-w-0"
				>
					<SettingsTransferPanel disabled={busy} />
				</div>
			{:else if activeTab === 'users'}
				<div
					id="settings-panel-users"
					role="tabpanel"
					aria-labelledby="settings-tab-users"
					class="min-w-0"
				>
					<SettingsUsersPanel
						user={$sessionStore.user}
						disabled={busy}
						onBusyChange={setUserBusy}
					/>
				</div>
			{:else if activeTab === 'audit'}
				<div
					id="settings-panel-audit"
					role="tabpanel"
					aria-labelledby="settings-tab-audit"
					class="min-w-0"
				>
					<SettingsAuditPanel />
				</div>
			{:else if activeTab === 'tokens'}
				<div
					id="settings-panel-tokens"
					role="tabpanel"
					aria-labelledby="settings-tab-tokens"
					class="min-w-0"
				>
					<SettingsTokensPanel
						user={$sessionStore.user}
						disabled={busy}
						onBusyChange={setTokenBusy}
					/>
				</div>
			{/if}
		{:else}
			<div class="panel p-8 text-center text-[12px] text-ink-3">
				暂无配置数据，请点击刷新重试。
			</div>
		{/if}
	{/if}

	{#if canAccess && regenerateDialog}
		<div
			class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
			role="alertdialog"
			aria-modal="true"
			aria-label="确认重新生成配置文件"
			data-testid="regenerate-dialog"
			use:dialogFocus={{ onCancel: cancelRegenerate }}
		>
			<div class="dialog-panel w-full max-w-[440px] p-4">
				<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重新生成配置文件</h3>
				<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
					确认后将加入待保存队列，点击顶栏保存后按当前配置重新生成全部生成文件并修复漂移并生成新版本；将整份替换当前配置。
				</p>
				{#if regenerateReplacesStaged}
					<p
						class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] leading-snug text-warn"
						role="alert"
					>
						当前存在暂存的字段更改或整份替换项，本次重新生成会整份替换它们。
						{#if stagedReplace}
							当前已有暂存的整份替换项（{stagedReplace.summary}），本次重新生成将替换该整份替换项。
						{:else if hasStagedReplace}
							当前已有暂存的整份替换项，本次重新生成将替换该整份替换项。
						{/if}
					</p>
				{/if}
				<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						onclick={cancelRegenerate}
						disabled={saving}
					>
						取消
					</button>
					<button
						type="button"
						class="btn btn-md btn-danger-solid"
						onclick={confirmRegenerate}
						disabled={saving}
					>
						确认重新生成
					</button>
				</div>
			</div>
		</div>
	{/if}
</div>
