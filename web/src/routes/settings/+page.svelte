<script lang="ts">
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';

	import {
		applySettings,
		getSettings,
		listSettingsVersions,
		patchSettings,
		rollbackSettings,
		type SettingsApplyResult,
		type SettingsPatch,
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
		canAccessSettings,
		errorFieldErrors,
		settingsAccessMessage,
		settingsErrorMessage
	} from '$lib/settings/model';
	import { formatTimestamp } from '$lib/utils/format';

	type TabId = 'config' | 'ntp' | 'apply' | 'transfer' | 'users' | 'audit' | 'tokens';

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

	let saving = $state(false);
	let patchFieldErrors = $state<Record<string, string>>({});
	let formKey = $state(0);
	let formDirty = $state(false);
	let formStale = $state(false);
	let transferBusy = $state(false);
	let tokenBusy = $state(false);
	let userBusy = $state(false);
	let syslogBusy = $state(false);
	let serviceBusy = $state(false);
	let ntpBusy = $state(false);
	let ntpStatusRefreshKey = $state(0);

	let applying = $state<'apply' | 'regenerate' | null>(null);
	let rollingBack = $state(false);
	let activeTab = $state<TabId>('config');

	let alive = true;
	let loadStarted = false;
	let requestId = 0;
	let versionsRequestId = 0;
	let resetFormAfterLoad = false;

	let canAccess = $derived(canAccessSettings($sessionStore.user));
	let accessMessage = $derived(settingsAccessMessage($sessionStore.user));
	let busy = $derived(
		applying !== null ||
			rollingBack ||
			saving ||
			transferBusy ||
			tokenBusy ||
			userBusy ||
			syslogBusy ||
			serviceBusy ||
			ntpBusy
	);
	let driftFiles = $derived(settings?.drift_files.filter((file) => file.drift) ?? []);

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
				settingsOk = true;
				if (resetFormAfterLoad) {
					resetFormAfterLoad = false;
					formStale = false;
					formKey += 1;
				}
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
		patchFieldErrors = {};
		const ok = await loadAll(false);
		if (!alive || !ok) return;
		if (!formDirty) {
			formStale = false;
			formKey += 1;
		} else {
			formStale = true;
			actionNotice =
				'已刷新服务器配置，但表单保留了未保存草稿（基于刷新前的快照）；保存草稿或点击“重置更改”（放弃草稿并加载最新配置）后表单会同步最新配置。';
		}
	}

	function reloadLatestForm(): void {
		patchFieldErrors = {};
		formKey += 1;
		formDirty = false;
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

	const RELATED_FIELD_ERRORS: Record<string, string[]> = {
		syslog_tls_key: ['syslog_tls_key', 'syslog_tls_cert'],
		syslog_tls_cert: ['syslog_tls_cert', 'syslog_tls_key']
	};

	function clearPatchFieldError(key: string): void {
		const keys = RELATED_FIELD_ERRORS[key] ?? [key];
		const next = { ...patchFieldErrors };
		let changed = false;
		for (const target of keys) {
			if (target in next) {
				delete next[target];
				changed = true;
			}
		}
		if (changed) patchFieldErrors = next;
	}

	function setFormDirty(value: boolean): void {
		formDirty = value;
	}

	function setTransferBusy(value: boolean): void {
		transferBusy = value;
	}

	function setTokenBusy(value: boolean): void {
		tokenBusy = value;
	}

	function setUserBusy(value: boolean): void {
		userBusy = value;
	}

	function setSyslogBusy(value: boolean): void {
		syslogBusy = value;
	}

	function setServiceBusy(value: boolean): void {
		serviceBusy = value;
	}

	function setNtpBusy(value: boolean): void {
		ntpBusy = value;
	}

	function bumpNtpStatusRefresh(): void {
		ntpStatusRefreshKey += 1;
	}

	async function handleNtpSaved(next: SettingsSummary): Promise<void> {
		if (!alive) return;
		settings = next;
		await loadAll(false);
	}

	async function handleSave(patch: SettingsPatch): Promise<boolean> {
		if (!canAccess) return false;
		if (saving || applying !== null || rollingBack || transferBusy || tokenBusy || userBusy) return false;
		saving = true;
		actionError = null;
		actionNotice = null;
		patchFieldErrors = {};
		try {
			const next = await patchSettings(patch);
			if (!alive) return false;
			settings = next;
			patchFieldErrors = {};
			formStale = false;
			formKey += 1;
			actionNotice = next.draft_pending
				? '草稿已保存（draft_pending=true），需要点击“应用配置”后才会生效；下方已显示与已应用版本的 diff。'
				: '草稿已保存，当前没有待应用变更。';
			return true;
		} catch (error) {
			if (!alive) return false;
			const message = settingsErrorMessage(error, 'patch');
			const fieldErrors = errorFieldErrors(error);
			patchFieldErrors = fieldErrors;
			actionError =
				Object.keys(fieldErrors).length > 0
					? `保存草稿失败，请修正标出的字段：${message}`
					: `保存草稿失败：${message}`;
			return false;
		} finally {
			if (alive) saving = false;
		}
	}

	async function runApply(regenerate: boolean): Promise<void> {
		if (
			!canAccess ||
			applying !== null ||
			rollingBack ||
			saving ||
			transferBusy ||
			tokenBusy ||
			userBusy
		) {
			return;
		}
		applying = regenerate ? 'regenerate' : 'apply';
		actionError = null;
		actionNotice = null;
		rollbackNotice = null;
		try {
			const result = await applySettings({ regenerate });
			if (!alive) return;
			applyResult = result;
			actionNotice = regenerate
				? `已重新生成运行时文件并应用：版本 v${result.version}。`
				: `配置已应用：版本 v${result.version}。`;
			if (result.needs_restart.length > 0) {
				actionNotice += ` 有 ${result.needs_restart.length} 项需重启 serve 才会生效。`;
			}
			await loadAll(false);
			bumpNtpStatusRefresh();
		} catch (error) {
			if (!alive) return;
			applyResult = null;
			actionError = `${regenerate ? '重新生成并应用失败' : '应用配置失败'}：${settingsErrorMessage(
				error,
				'apply'
			)}`;
			resetFormAfterLoad = true;
			await loadAll(false);
			bumpNtpStatusRefresh();
		} finally {
			if (alive) applying = null;
		}
	}

	async function handleRollback(version: number): Promise<{ ok: boolean; error?: string }> {
		if (!canAccess) return { ok: false, error: '仅管理员可回滚配置。' };
		if (rollingBack || applying !== null || saving || transferBusy || tokenBusy || userBusy) {
			return { ok: false, error: '当前有其它写操作正在进行，请稍后再试。' };
		}
		rollingBack = true;
		actionError = null;
		actionNotice = null;
		try {
			const result = await rollbackSettings(version);
			if (!alive) return { ok: false, error: '页面已离开。' };
			applyResult = result;
			rollbackNotice = `已回滚到版本 v${version} 并生成新版本 v${result.version}；回滚只恢复非敏感配置，已保存的 secret 值保留当前，不随版本恢复。`;
			actionNotice = `配置已回滚：新版本 v${result.version}（来源 v${version}），secret 值保持当前。`;
			resetFormAfterLoad = true;
			await loadAll(false);
			bumpNtpStatusRefresh();
			return { ok: true };
		} catch (error) {
			if (!alive) return { ok: false, error: '页面已离开。' };
			const message = settingsErrorMessage(error, 'rollback');
			actionError = `回滚到版本 v${version} 失败：${message}`;
			resetFormAfterLoad = true;
			await loadAll(false);
			bumpNtpStatusRefresh();
			return { ok: false, error: message };
		} finally {
			if (alive) rollingBack = false;
		}
	}

	async function handleImported(result: SettingsApplyResult): Promise<void> {
		applyResult = result;
		rollbackNotice = null;
		actionError = null;
		actionNotice = `导入并应用成功：版本 v${result.version}。`;
		resetFormAfterLoad = true;
		await loadAll(false);
		bumpNtpStatusRefresh();
	}

	function handleTransferRefresh(): void {
		void loadAll(false);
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
				配置查看/草稿编辑、NTP 时间同步、应用与回滚、导入导出、syslog 测试、用户管理、审计日志与 API 令牌（仅管理员可操作）
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span
				class="badge border-line bg-sunken text-ink-3"
				title="GET /api/v1/settings 与 /api/v1/settings/versions"
			>
				数据源 /api/v1/settings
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
			用户管理可在“用户”标签页通过 <code class="num">/api/v1/users</code> 完成（仅管理员）；本机 CLI
			<code class="num">sentinel user add/reset/passwd/disable</code> 仍可用于初始化与应急。API 令牌管理见“API 令牌”标签页。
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
					<p class="text-[12px] leading-[17px] text-ink-3">草稿状态（desired）</p>
					<p class="num mt-1 text-[20px] leading-7 font-semibold text-ink">
						{settings.draft_pending ? '草稿待应用' : '与已应用版本一致'}
					</p>
					<p class="mt-1 text-[11px] text-ink-3">
						{settings.draft_pending ? '需在“应用与版本”执行应用' : 'draft_pending=false'}
					</p>
				</div>
				<div
					class="panel min-w-0 p-3 {settings.drift ? 'border-danger-line' : ''}"
				>
					<p class="text-[12px] leading-[17px] text-ink-3">生成文件状态</p>
					<p class="num mt-1 text-[20px] leading-7 font-semibold text-ink">
						{settings.drift ? `检测到 ${driftFiles.length} 个文件漂移` : '生成文件一致'}
					</p>
					<p class="mt-1 text-[11px] text-ink-3">
						已跟踪 {settings.drift_files.length} 个运行时生成文件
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
							? settings.needs_restart.join(', ')
							: 'needs_restart 为空'}
					</p>
				</div>
			</div>

			<ServiceControlPanel
				disabled={busy}
				onBusyChange={setServiceBusy}
				onRefresh={() => loadAll(false)}
			/>

			<p class="panel-sunken px-3 py-2 text-[12px] leading-snug text-ink-2">
				后端说明：{settings.note}
			</p>

			{#if settings.drift}
				<section class="min-w-0 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-3 text-[13px] text-danger">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<h2 class="text-[13px] leading-[18px] font-semibold">生成文件漂移（drift）：磁盘文件与已应用版本记录的 SHA-256 不一致</h2>
							<p class="mt-1 text-[12px] leading-snug">
								可能是生成文件被手工修改或丢失。可一键重新生成：以当前 desired 状态重写全部运行时文件并记录新版本（POST
								/api/v1/settings/apply?regenerate=true）。
							</p>
						</div>
						<button
							type="button"
							class="btn btn-md btn-danger-solid shrink-0"
							onclick={() => void runApply(true)}
							disabled={busy || saving}
						>
							{applying === 'regenerate' ? '正在重新生成…' : '重新生成并修复（regenerate=true）'}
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
									<span class="num min-w-0 break-all text-[12px] text-ink">{file.path}</span>
								</div>
								{#if file.drift}
									<p class="num mt-1 break-all text-[11px] text-ink-3">
										期望 {file.expected_sha256} · 实际 {file.actual_sha256 ?? '文件不存在'}
									</p>
								{/if}
							</li>
						{/each}
					</ul>
				</section>
			{/if}

			{#if settings.draft_pending}
				<section class="min-w-0 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg p-3 text-[13px] text-warn">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<h2 class="text-[13px] leading-[18px] font-semibold">draft_pending：desired 草稿与已应用版本不同，尚未生效</h2>
							<p class="mt-1 text-[12px] leading-snug">
								草稿已保存到 settings_desired；点击“应用配置”后才会校验并生成文件、记录新版本。
							</p>
						</div>
						<button
							type="button"
							class="btn btn-md btn-primary shrink-0"
							onclick={() => void runApply(false)}
							disabled={busy || saving}
						>
							{applying === 'apply' ? '正在应用…' : '应用配置（POST /settings/apply）'}
						</button>
					</div>
				</section>
			{/if}

			<SettingsDiff
				diff={settings.diff}
				title="草稿 vs 已应用版本差异（desired ↔ applied；保存 PATCH / 导入 / 回滚后会刷新）"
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
						title={busy ? '当前有写操作正在进行，完成前不能切换标签页' : undefined}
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
								当前表单仍基于刷新前的旧快照（已保留你的未保存草稿）；保存草稿或点击“重置更改”（放弃草稿并加载最新配置）后会同步最新配置。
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
							{saving}
							serverFieldErrors={patchFieldErrors}
							onSave={handleSave}
							onClearFieldError={clearPatchFieldError}
							onDirtyChange={setFormDirty}
							stale={formStale}
							onResetToLatest={reloadLatestForm}
						/>
					{/key}
					<SettingsSyslogTestPanel disabled={busy} onBusyChange={setSyslogBusy} />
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
						onBusyChange={setNtpBusy}
						onSaved={handleNtpSaved}
						onRefresh={() => loadAll(false)}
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
									POST /api/v1/settings/apply?regenerate=true|false ·
									应用会校验 desired、生成运行时文件、记录 config_versions 版本并激活热更新项；失败时保留上一版本并记录 rejected 版本。
								</p>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<button
									type="button"
									class="btn btn-md btn-primary"
									onclick={() => void runApply(false)}
									disabled={busy || saving}
								>
									{applying === 'apply' ? '正在应用…' : '应用配置'}
								</button>
								<button
									type="button"
									class="btn btn-md btn-secondary"
									onclick={() => void runApply(true)}
									disabled={busy || saving}
									title="POST /api/v1/settings/apply?regenerate=true：即使无草稿变更也重新生成运行时文件，用于修复 drift"
								>
									{applying === 'regenerate' ? '正在重新生成…' : '重新生成文件（regenerate=true）'}
								</button>
							</div>
						</header>
						<p class="mt-2 text-[12px] leading-snug text-ink-3">
							重新生成会以当前 desired 状态重写 suricata.yaml、rules-include.yaml、retention-policy.json、syslog.json 与
							sentinel.toml，并记录一个新版本；用于修复磁盘生成文件被手工修改或丢失的 drift。
						</p>
						{#if settings.needs_restart.length > 0}
							<p class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] text-warn">
								当前仍需重启 serve 才能生效的配置项：{settings.needs_restart.join(', ')}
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
						onRollback={handleRollback}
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
					<SettingsTransferPanel
						disabled={busy}
						onImported={handleImported}
						onRefresh={handleTransferRefresh}
						onBusyChange={setTransferBusy}
					/>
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
</div>
