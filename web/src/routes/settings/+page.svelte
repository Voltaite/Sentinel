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

	type TabId = 'config' | 'apply' | 'transfer' | 'users' | 'audit' | 'tokens';

	const TABS: { id: TabId; label: string }[] = [
		{ id: 'config', label: '配置编辑' },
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
			syslogBusy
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
		} catch (error) {
			if (!alive) return;
			applyResult = null;
			actionError = `${regenerate ? '重新生成并应用失败' : '应用配置失败'}：${settingsErrorMessage(
				error,
				'apply'
			)}`;
			resetFormAfterLoad = true;
			await loadAll(false);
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
			return { ok: true };
		} catch (error) {
			if (!alive) return { ok: false, error: '页面已离开。' };
			const message = settingsErrorMessage(error, 'rollback');
			actionError = `回滚到版本 v${version} 失败：${message}`;
			resetFormAfterLoad = true;
			await loadAll(false);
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
	}

	function handleTransferRefresh(): void {
		void loadAll(false);
	}
</script>

<svelte:head>
	<title>系统设置 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">系统设置</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				配置查看/草稿编辑、应用与回滚、导入导出、syslog 测试、用户管理、审计日志与 API 令牌（仅管理员可操作）
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span
				class="rounded-full bg-white px-2 py-0.5 text-[11px] text-slate-500 ring-1 ring-slate-200"
				title="GET /api/v1/settings 与 /api/v1/settings/versions"
			>
				数据源 /api/v1/settings
			</span>
			{#if canAccess}
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
					onclick={() => void manualRefresh()}
					disabled={loading || refreshing || busy}
				>
					{refreshing ? '刷新中…' : '刷新'}
				</button>
			{/if}
		</div>
	</header>

	{#if !canAccess}
		<section class="rounded-lg border border-slate-200 bg-white p-6 text-center shadow-sm">
			<h2 class="text-base font-semibold text-slate-900">仅管理员可访问配置管理</h2>
			<p class="mt-2 text-xs text-slate-600">{accessMessage}</p>
			<p class="mt-1 text-[11px] text-slate-400">当前页面未发送任何配置写请求。</p>
			<a
				href={resolve('/alerts')}
				class="mt-4 inline-flex rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700"
			>
				返回告警页
			</a>
		</section>
	{:else}
		<p class="rounded-md border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-600">
			用户管理可在“用户”标签页通过 <code class="font-mono">/api/v1/users</code> 完成（仅管理员）；本机 CLI
			<code class="font-mono">sentinel user add/reset/passwd/disable</code> 仍可用于初始化与应急。API 令牌管理见“API 令牌”标签页。
		</p>

		{#if actionError || actionNotice}
			<div
				class="flex flex-wrap items-start justify-between gap-2 rounded-md border px-3 py-2 text-xs {actionError
					? 'border-red-200 bg-red-50 text-red-700'
					: 'border-emerald-200 bg-emerald-50 text-emerald-700'}"
				role={actionError ? 'alert' : 'status'}
			>
				<span class="min-w-0 break-words">{actionError ?? actionNotice}</span>
				<button
					type="button"
					class="shrink-0 rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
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
						<div class="h-20 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
					{/each}
				</div>
				<div class="h-32 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				<p class="text-xs text-slate-500">正在加载系统配置…</p>
			</div>
		{:else if loadError && !settings}
			<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
				<p class="font-medium">系统配置加载失败</p>
				<p class="mt-1 break-words text-xs text-red-700">{loadError}</p>
				<button
					type="button"
					class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
					onclick={() => void loadAll(true)}
				>
					重试
				</button>
			</div>
		{:else if settings}
			<!-- Summary -->
			<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<div class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
					<p class="text-[11px] font-medium text-slate-500">已应用版本</p>
					<p class="mt-1 font-mono text-lg font-semibold text-slate-900">
						{settings.applied_version != null ? `v${settings.applied_version}` : '尚未应用'}
					</p>
					<p class="mt-0.5 break-words text-[11px] text-slate-400">
						最近应用：{settings.last_applied_at
							? formatTimestamp(settings.last_applied_at)
							: '—'}
					</p>
				</div>
				<div
					class="min-w-0 rounded-lg border bg-white p-3 shadow-sm {settings.draft_pending
						? 'border-amber-300'
						: 'border-slate-200'}"
				>
					<p class="text-[11px] font-medium text-slate-500">草稿状态（desired）</p>
					<p class="mt-1 text-sm font-semibold {settings.draft_pending ? 'text-amber-700' : 'text-slate-900'}">
						{settings.draft_pending ? '草稿待应用' : '与已应用版本一致'}
					</p>
					<p class="mt-0.5 text-[11px] text-slate-400">
						{settings.draft_pending ? '需在“应用与版本”执行应用' : 'draft_pending=false'}
					</p>
				</div>
				<div
					class="min-w-0 rounded-lg border bg-white p-3 shadow-sm {settings.drift
						? 'border-red-300'
						: 'border-slate-200'}"
				>
					<p class="text-[11px] font-medium text-slate-500">生成文件状态</p>
					<p class="mt-1 text-sm font-semibold {settings.drift ? 'text-red-700' : 'text-slate-900'}">
						{settings.drift ? `检测到 ${driftFiles.length} 个文件漂移` : '生成文件一致'}
					</p>
					<p class="mt-0.5 text-[11px] text-slate-400">
						已跟踪 {settings.drift_files.length} 个运行时生成文件
					</p>
				</div>
				<div class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
					<p class="text-[11px] font-medium text-slate-500">需要重启才能生效</p>
					<p class="mt-1 text-sm font-semibold {settings.needs_restart.length > 0 ? 'text-amber-700' : 'text-slate-900'}">
						{settings.needs_restart.length > 0
							? `${settings.needs_restart.length} 项待重启`
							: '无待重启项'}
					</p>
					<p class="mt-0.5 break-words text-[11px] text-slate-400">
						{settings.needs_restart.length > 0
							? settings.needs_restart.join(', ')
							: 'needs_restart 为空'}
					</p>
				</div>
			</div>

			<p class="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-600">
				后端说明：{settings.note}
			</p>

			{#if settings.drift}
				<section class="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-900">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<h2 class="text-sm font-semibold">生成文件漂移（drift）：磁盘文件与已应用版本记录的 SHA-256 不一致</h2>
							<p class="mt-0.5 text-[11px]">
								可能是生成文件被手工修改或丢失。可一键重新生成：以当前 desired 状态重写全部运行时文件并记录新版本（POST
								/api/v1/settings/apply?regenerate=true）。
							</p>
						</div>
						<button
							type="button"
							class="shrink-0 rounded-md bg-red-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-50"
							onclick={() => void runApply(true)}
							disabled={busy || saving}
						>
							{applying === 'regenerate' ? '正在重新生成…' : '重新生成并修复（regenerate=true）'}
						</button>
					</div>
					<ul class="mt-2 space-y-1.5">
						{#each settings.drift_files as file (file.path)}
							<li
								class="min-w-0 rounded-md border bg-white px-2.5 py-1.5 {file.drift
									? 'border-red-200'
									: 'border-slate-200'}"
							>
								<div class="flex flex-wrap items-center gap-1.5">
									<span
										class="rounded-full px-1.5 py-0.5 text-[10px] font-medium ring-1 {file.drift
											? 'bg-red-50 text-red-700 ring-red-200'
											: 'bg-emerald-50 text-emerald-700 ring-emerald-200'}"
									>
										{file.drift ? (file.exists ? '已修改' : '文件缺失') : '一致'}
									</span>
									<span class="min-w-0 break-all font-mono text-[11px] text-slate-800">{file.path}</span>
								</div>
								{#if file.drift}
									<p class="mt-0.5 break-all font-mono text-[10px] text-slate-500">
										期望 {file.expected_sha256} · 实际 {file.actual_sha256 ?? '文件不存在'}
									</p>
								{/if}
							</li>
						{/each}
					</ul>
				</section>
			{/if}

			{#if settings.draft_pending}
				<section class="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<h2 class="text-sm font-semibold">draft_pending：desired 草稿与已应用版本不同，尚未生效</h2>
							<p class="mt-0.5 text-[11px]">
								草稿已保存到 settings_desired；点击“应用配置”后才会校验并生成文件、记录新版本。
							</p>
						</div>
						<button
							type="button"
							class="shrink-0 rounded-md bg-amber-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-amber-700 disabled:cursor-not-allowed disabled:opacity-50"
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
				class="flex flex-wrap gap-1.5 rounded-lg border border-slate-200 bg-slate-50 p-1.5"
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
						class="rounded-md px-2.5 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 {activeTab ===
						tab.id
							? 'bg-white text-sky-700 shadow-sm ring-1 ring-slate-200'
							: 'text-slate-600 hover:bg-white/70'}"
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
					class="min-w-0 space-y-3"
				>
					{#if formStale}
						<div
							class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900"
							role="status"
						>
							<span class="min-w-0 break-words">
								当前表单仍基于刷新前的旧快照（已保留你的未保存草稿）；保存草稿或点击“重置更改”（放弃草稿并加载最新配置）后会同步最新配置。
							</span>
							<button
								type="button"
								class="shrink-0 rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-50"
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
			{:else if activeTab === 'apply'}
				<div
					id="settings-panel-apply"
					role="tabpanel"
					aria-labelledby="settings-tab-apply"
					class="min-w-0 space-y-3"
				>
					<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
						<header class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<h2 class="text-sm font-semibold text-slate-900">应用与重新生成</h2>
								<p class="mt-0.5 text-[11px] text-slate-500">
									POST /api/v1/settings/apply?regenerate=true|false ·
									应用会校验 desired、生成运行时文件、记录 config_versions 版本并激活热更新项；失败时保留上一版本并记录 rejected 版本。
								</p>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<button
									type="button"
									class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
									onclick={() => void runApply(false)}
									disabled={busy || saving}
								>
									{applying === 'apply' ? '正在应用…' : '应用配置'}
								</button>
								<button
									type="button"
									class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
									onclick={() => void runApply(true)}
									disabled={busy || saving}
									title="POST /api/v1/settings/apply?regenerate=true：即使无草稿变更也重新生成运行时文件，用于修复 drift"
								>
									{applying === 'regenerate' ? '正在重新生成…' : '重新生成文件（regenerate=true）'}
								</button>
							</div>
						</header>
						<p class="mt-2 text-[11px] text-slate-500">
							重新生成会以当前 desired 状态重写 suricata.yaml、rules-include.yaml、retention-policy.json、syslog.json 与
							sentinel.toml，并记录一个新版本；用于修复磁盘生成文件被手工修改或丢失的 drift。
						</p>
						{#if settings.needs_restart.length > 0}
							<p class="mt-2 rounded-md border border-amber-200 bg-amber-50 px-2.5 py-2 text-[11px] text-amber-800">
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
			<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
				暂无配置数据，请点击刷新重试。
			</div>
		{/if}
	{/if}
</div>
