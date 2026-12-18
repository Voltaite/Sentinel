<script lang="ts">
	import { onMount } from 'svelte';

	import {
		describeApiError,
		getRuleSources,
		getRulesStatus,
		rollbackRules,
		triggerRuleUpdate,
		type RuleSource,
		type RulesStatus
	} from '$lib/api/client';
	import { sessionStore } from '$lib/auth/session';
	import RuleEffectivenessPanel from '$lib/components/rules/RuleEffectivenessPanel.svelte';
	import RuleSourcesPanel from '$lib/components/rules/RuleSourcesPanel.svelte';
	import RuleVersionsPanel from '$lib/components/rules/RuleVersionsPanel.svelte';
	import {
		canManageRules,
		ruleActionErrorMessage,
		rulesReadOnlyReason,
		shouldPollRules,
		taskKindLabel,
		taskStateMeta,
		updateStatusMeta
	} from '$lib/rules/format';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const POLL_MS = 1500;
	const TABS = [
		{ id: 'overview', label: '概览与更新' },
		{ id: 'effectiveness', label: '有效性' },
		{ id: 'versions', label: '版本历史' }
	] as const;
	type RuleTab = (typeof TABS)[number]['id'];

	let activeTab = $state<RuleTab>('overview');
	let status = $state<RulesStatus | null>(null);
	let sources = $state<RuleSource[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);
	let loadError = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let actionBusy = $state(false);
	let actionKind = $state<'update' | 'check' | 'rollback' | null>(null);
	let checkOnly = $state(false);
	let force = $state(false);
	let confirmRollback = $state(false);

	let pollTimer: ReturnType<typeof setTimeout> | null = null;
	let requestId = 0;
	let alive = false;

	let canManage = $derived(canManageRules($sessionStore.user));
	let readOnlyMessage = $derived(rulesReadOnlyReason($sessionStore.user));
	let taskRunning = $derived(status?.task?.state === 'running');

	function clearPoll(): void {
		if (pollTimer !== null) {
			clearTimeout(pollTimer);
			pollTimer = null;
		}
	}

	function schedulePoll(): void {
		clearPoll();
		if (!alive || !shouldPollRules(status)) return;
		pollTimer = setTimeout(() => {
			pollTimer = null;
			void load(false);
		}, POLL_MS);
	}

	async function load(initial = false): Promise<void> {
		const current = ++requestId;
		if (initial) {
			loading = true;
			loadError = null;
		} else {
			refreshing = true;
		}
		try {
			const [nextStatus, nextSources] = await Promise.all([
				getRulesStatus(),
				getRuleSources()
			]);
			if (!alive || current !== requestId) return;
			status = nextStatus;
			sources = nextSources.items;
			loadError = null;
			if (actionError?.startsWith('刷新规则状态失败：')) actionError = null;
		} catch (error) {
			if (!alive || current !== requestId) return;
			const message = describeApiError(error);
			if (!status || initial) {
				status = null;
				sources = [];
				loadError = message;
			} else {
				actionError = `刷新规则状态失败：${message}`;
			}
		} finally {
			if (current === requestId) {
				loading = false;
				refreshing = false;
			}
		}
		schedulePoll();
	}

	function manualRefresh(): void {
		actionError = null;
		void load(false);
	}

	async function runUpdate(): Promise<void> {
		if (!canManage) {
			actionError = readOnlyMessage;
			return;
		}
		if (actionBusy) return;
		const check = checkOnly;
		const useForce = !check && force;
		actionBusy = true;
		actionKind = check ? 'check' : 'update';
		actionError = null;
		actionNotice = null;
		confirmRollback = false;
		try {
			await triggerRuleUpdate({ check, force: useForce });
			actionNotice = check
				? '已提交规则检查任务（check=true，只读计算差异）'
				: useForce
					? '已提交强制更新任务（force=true，跳过最小规则比例检查）'
					: '已提交规则更新任务，正在后台执行…';
			await load(false);
		} catch (error) {
			actionError = ruleActionErrorMessage(error);
		} finally {
			actionBusy = false;
			actionKind = null;
		}
	}

	async function runRollback(): Promise<void> {
		if (!canManage) {
			actionError = readOnlyMessage;
			return;
		}
		if (actionBusy) return;
		actionBusy = true;
		actionKind = 'rollback';
		actionError = null;
		actionNotice = null;
		confirmRollback = false;
		try {
			await rollbackRules();
			actionNotice = '已提交回滚任务，正在后台切换到上一个已接受版本…';
			await load(false);
		} catch (error) {
			actionError = ruleActionErrorMessage(error);
		} finally {
			actionBusy = false;
			actionKind = null;
		}
	}

	onMount(() => {
		alive = true;
		void load(true);
		return () => {
			alive = false;
			clearPoll();
			requestId += 1;
		};
	});
</script>

<svelte:head>
	<title>规则 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">规则管理</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				规则源与当前版本状态 · 更新/检查/回滚为后台任务（进程内状态，重启后任务记录清空）· 新增规则有效性与版本历史只读页签
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span
				class="rounded-full bg-white px-2 py-0.5 text-[11px] text-slate-500 ring-1 ring-slate-200"
				title="GET /api/v1/rules 与 GET /api/v1/rules/sources"
			>
				数据源 /api/v1/rules
			</span>
			{#if activeTab === 'overview'}
				<button
					id="rules-top-refresh"
					type="button"
					class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
					onclick={manualRefresh}
					disabled={loading || refreshing}
				>
					{refreshing ? '刷新中…' : '刷新'}
				</button>
			{/if}
		</div>
	</header>

	{#if !canManage}
		<p class="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
			{readOnlyMessage}
		</p>
	{/if}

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

	<div
		class="flex flex-wrap gap-1.5 rounded-lg border border-slate-200 bg-slate-50 p-1.5"
		role="tablist"
		aria-label="规则管理分区"
	>
		{#each TABS as tab (tab.id)}
			<button
				type="button"
				role="tab"
				id={`rules-tab-${tab.id}`}
				aria-selected={activeTab === tab.id}
				aria-controls={`rules-panel-${tab.id}`}
				class="rounded-md px-2.5 py-1 text-xs font-medium transition-colors {activeTab === tab.id
					? 'bg-white text-sky-700 shadow-sm ring-1 ring-slate-200'
					: 'text-slate-600 hover:bg-white/70'}"
				onclick={() => (activeTab = tab.id)}
			>
				{tab.label}
			</button>
		{/each}
	</div>

	{#if activeTab === 'overview'}
	<div id="rules-panel-overview" role="tabpanel" aria-labelledby="rules-tab-overview" class="min-w-0 space-y-3">
	{#if loading}
		<div class="space-y-3" aria-busy="true">
			<div class="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-4">
				{#each [0, 1, 2, 3] as slot (slot)}
					<div class="h-20 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				{/each}
			</div>
			<div class="h-32 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<div class="h-56 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<p class="text-xs text-slate-500">正在加载规则状态…</p>
		</div>
	{:else if loadError && !status}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">规则状态加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{loadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={() => void load(true)}
			>
				重试
			</button>
		</div>
	{:else if status}
		<!-- Overview cards -->
		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
			<div class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<p class="text-[11px] font-medium text-slate-500">当前版本</p>
				<p class="mt-1 break-all font-mono text-sm font-semibold text-slate-900">
					{status.current_version ?? '暂无版本'}
				</p>
				<p class="mt-0.5 text-[11px] text-slate-400">current 指向的版本目录名</p>
			</div>
			<div class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<p class="text-[11px] font-medium text-slate-500">当前规则数</p>
				<p class="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
					{formatNumber(status.rules)}
				</p>
				<p class="mt-0.5 text-[11px] text-slate-400">来自当前版本 manifest</p>
			</div>
			<div class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<p class="text-[11px] font-medium text-slate-500">每日调度</p>
				<p class="mt-1 text-sm font-semibold text-slate-900">
					{status.enabled ? '已启用' : '未启用'}
				</p>
				<p class="mt-0.5 break-words text-[11px] text-slate-400">
					{status.enabled
						? `下次调度：${status.next_scheduled ? formatTimestamp(status.next_scheduled) : '—'}`
						: 'rules.enabled=false，仅手动更新可用'}
				</p>
			</div>
			<div
				class="min-w-0 rounded-lg border bg-white p-3 shadow-sm {status.consecutive_failures > 0
					? 'border-red-200'
					: 'border-slate-200'}"
			>
				<p class="text-[11px] font-medium text-slate-500">连续失败</p>
				<p
					class="mt-1 text-2xl font-semibold tabular-nums {status.consecutive_failures > 0
						? 'text-red-600'
						: 'text-slate-900'}"
				>
					{formatNumber(status.consecutive_failures)}
				</p>
				<p class="mt-0.5 break-words text-[11px] text-slate-400">
					{#if status.next_retry}
						下次重试：{formatTimestamp(status.next_retry)}
					{:else}
						无待重试
					{/if}
				</p>
			</div>
		</div>

		{#if status.last_error}
			<div class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800" role="alert">
				<span class="font-medium">最近错误：</span>
				<span class="break-words">{status.last_error}</span>
			</div>
		{/if}

		<!-- Task and last update -->
		<div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
			<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<header class="flex flex-wrap items-center justify-between gap-2">
					<h2 class="text-sm font-semibold text-slate-900">后台任务</h2>
					{#if taskRunning}
						<span class="text-[11px] text-sky-600">每 {POLL_MS / 1000} 秒自动刷新进度</span>
					{/if}
				</header>
				{#if status.task}
					{@const taskBadge = taskStateMeta(status.task.state)}
					<dl class="mt-2 grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">类型</dt>
							<dd class="text-slate-800">
								{taskKindLabel(status.task.kind)}
								{#if status.task.check}
									<span class="text-[10px] text-slate-400">（check 只读）</span>
								{/if}
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">状态</dt>
							<dd>
								<span
									class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {taskBadge.className}"
								>
									{taskBadge.label}
								</span>
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">开始时间</dt>
							<dd class="font-mono break-words text-slate-700">
								{formatTimestamp(status.task.started_at)}
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">结束时间</dt>
							<dd class="font-mono break-words text-slate-700">
								{status.task.finished_at ? formatTimestamp(status.task.finished_at) : '进行中'}
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">任务 ID</dt>
							<dd class="break-all font-mono text-[11px] text-slate-600">{status.task.id}</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">目标版本</dt>
							<dd class="break-all font-mono text-[11px] text-slate-700">
								{status.task.version ?? '—'}
							</dd>
						</div>
						<div class="min-w-0 sm:col-span-2">
							<dt class="text-[10px] text-slate-400">消息 / 失败原因</dt>
							<dd
								class="break-words text-[11px] {status.task.state === 'failed'
									? 'text-red-700'
									: 'text-slate-700'}"
							>
								{status.task.message ?? '—'}
							</dd>
						</div>
					</dl>
				{:else}
					<p class="mt-2 text-xs text-slate-500">当前进程还没有更新/检查/回滚任务记录。</p>
				{/if}
			</section>

			<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<h2 class="text-sm font-semibold text-slate-900">最近一次更新结果</h2>
				{#if status.last_update}
					{@const updateBadge = updateStatusMeta(status.last_update.status)}
					<dl class="mt-2 grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">结果</dt>
							<dd>
								<span
									class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {updateBadge.className}"
									title={status.last_update.status}
								>
									{updateBadge.label}
								</span>
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">完成时间</dt>
							<dd class="font-mono break-words text-slate-700">
								{formatTimestamp(status.last_update.at)}
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">版本</dt>
							<dd class="break-all font-mono text-[11px] text-slate-700">
								{status.last_update.version ?? '—'}
							</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">规则 / 新增 / 删除 / 变更</dt>
							<dd class="font-mono tabular-nums text-slate-700">
								{formatNumber(status.last_update.rules)} / +{formatNumber(
									status.last_update.added
								)} / -{formatNumber(status.last_update.removed)} / ~{formatNumber(
									status.last_update.changed
								)}
							</dd>
						</div>
						<div class="min-w-0 sm:col-span-2">
							<dt class="text-[10px] text-slate-400">摘要</dt>
							<dd class="break-words text-[11px] text-slate-700">
								{status.last_update.message || '—'}
							</dd>
						</div>
					</dl>
				{:else}
					<p class="mt-2 text-xs text-slate-500">暂无更新记录（status.json 中还没有 last_update）。</p>
				{/if}
			</section>
		</div>

		<!-- Actions -->
		<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h2 class="text-sm font-semibold text-slate-900">操作</h2>
					<p class="mt-0.5 text-[11px] text-slate-500">
						仅管理员可执行 · POST /api/v1/rules/update（202 后台任务）与 POST /api/v1/rules/rollback
					</p>
				</div>
				{#if taskRunning}
					<span class="rounded-full bg-sky-50 px-2 py-0.5 text-[11px] text-sky-700 ring-1 ring-sky-200">
						任务进行中，按钮已禁用
					</span>
				{/if}
			</header>

			<div class="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-600">
				<label class="inline-flex items-center gap-1.5">
					<input
						type="checkbox"
						class="h-3.5 w-3.5 rounded border-slate-300 text-sky-600"
						bind:checked={checkOnly}
						disabled={!canManage || actionBusy || taskRunning}
					/>
					<span>仅检查（check=true，只读计算差异）</span>
				</label>
				<label class="inline-flex items-center gap-1.5 {checkOnly ? 'opacity-50' : ''}">
					<input
						type="checkbox"
						class="h-3.5 w-3.5 rounded border-slate-300 text-sky-600"
						bind:checked={force}
						disabled={!canManage || actionBusy || taskRunning || checkOnly}
					/>
					<span>强制更新（force=true，跳过最小规则比例检查）</span>
				</label>
			</div>

			<div class="mt-3 flex flex-wrap items-center gap-2">
				<button
					type="button"
					class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
					onclick={() => void runUpdate()}
					disabled={!canManage || actionBusy || taskRunning}
				>
					{actionBusy && actionKind !== 'rollback'
						? '提交中…'
						: checkOnly
							? '仅检查规则'
							: force
								? '强制更新规则'
								: '更新规则'}
				</button>
				<button
					type="button"
					class="rounded-md border border-amber-300 bg-white px-3 py-1.5 text-xs font-medium text-amber-700 transition-colors hover:bg-amber-50 disabled:cursor-not-allowed disabled:opacity-50"
					onclick={() => {
						confirmRollback = true;
						actionError = null;
					}}
					disabled={!canManage || actionBusy || taskRunning}
				>
					{actionBusy && actionKind === 'rollback' ? '提交中…' : '回滚到上一版本…'}
				</button>
			</div>

			{#if confirmRollback}
				<div
					class="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800"
					role="alertdialog"
					aria-label="确认回滚规则"
				>
					<span class="min-w-0 break-words">
						确认回滚到上一个已接受的规则版本？操作将在后台切换 current 并 reload Suricata。
					</span>
					<span class="flex shrink-0 gap-2">
						<button
							type="button"
							class="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700 disabled:opacity-50"
							onclick={() => void runRollback()}
							disabled={actionBusy || taskRunning}
						>
							确认回滚
						</button>
						<button
							type="button"
							class="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-100"
							onclick={() => (confirmRollback = false)}
							disabled={actionBusy}
						>
							取消
						</button>
					</span>
				</div>
			{/if}

			{#if !canManage}
				<p class="mt-2 text-[11px] text-slate-500">{readOnlyMessage}</p>
			{/if}
		</section>

		<RuleSourcesPanel {sources} />

		<!-- Remaining contract gaps on the overview tab -->
		<section class="min-w-0 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
			<h2 class="text-sm font-semibold text-slate-900">仍存在的契约缺口</h2>
			<p class="mt-1 text-[11px] text-slate-500">
				版本历史与逐条 diff 已由“版本历史”页签只读展示；概览页仍只管理上游规则源的更新、检查与回滚。
			</p>
			<ul class="mt-2 space-y-1">
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">本地覆盖 / 自定义规则：</strong>后端暂未提供本地覆盖规则的读取或写入接口，
						当前规则页面只能管理上游规则源的更新、检查与回滚。
					</span>
				</li>
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">可回滚版本预检：</strong>版本列表已展示每个版本的 accepted/current 标记，
						但回滚按钮仍直接调用 POST /api/v1/rules/rollback，由后台任务返回结果或失败原因。
					</span>
				</li>
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">规则源类型：</strong>RuleSourceView 没有独立的类型字段，
						仅展示实际返回的 name / url / enabled / status / rules / last_success / message / consecutive_failures / next_retry。
					</span>
				</li>
			</ul>
		</section>
	{:else}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			暂无规则状态，请点击刷新重试
		</div>
	{/if}
	</div>
	{:else if activeTab === 'effectiveness'}
		<div id="rules-panel-effectiveness" role="tabpanel" aria-labelledby="rules-tab-effectiveness" class="min-w-0">
			<RuleEffectivenessPanel />
		</div>
	{:else}
		<div id="rules-panel-versions" role="tabpanel" aria-labelledby="rules-tab-versions" class="min-w-0">
			<RuleVersionsPanel />
		</div>
	{/if}
</div>
