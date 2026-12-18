<script lang="ts">
	import { onMount } from 'svelte';

	import { listAudit, type AuditItem } from '$lib/api/client';
	import {
		auditActionText,
		auditActorLabel,
		auditDetailsText,
		auditObjectLabel,
		auditResultMeta,
		auditSourceLabel
	} from '$lib/settings/format';
	import { settingsErrorMessage } from '$lib/settings/model';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const ACTION_SUGGESTIONS = [
		'auth.login',
		'auth.logout',
		'token.create',
		'token.delete',
		'user.create',
		'user.update',
		'user.reset_password',
		'user.password',
		'user.disable',
		'user.reset',
		'alert.state',
		'suppression.create',
		'suppression.delete',
		'pcap.download',
		'rules.update',
		'rules.check',
		'rules.rollback',
		'settings.update',
		'settings.apply',
		'settings.rollback',
		'settings.export',
		'settings.import',
		'settings.syslog_test',
		'asset.create',
		'asset.update',
		'asset.delete',
		'asset.network.add',
		'asset.network.remove'
	];

	let actionFilter = $state('');
	let actorFilter = $state('');
	let limit = $state(50);
	/** Filters/limit of the last submitted query; load-more always reuses this snapshot. */
	let appliedFilters = $state({ limit: 50, action: '', actor_id: '' });
	let filtersDirty = $derived(
		actionFilter.trim() !== appliedFilters.action ||
			actorFilter.trim() !== appliedFilters.actor_id ||
			Number(limit) !== appliedFilters.limit
	);

	let items = $state<AuditItem[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state<string | null>(null);
	let moreError = $state<string | null>(null);
	let alive = false;
	let requestId = 0;

	async function loadAudit(reset: boolean): Promise<void> {
		if (!reset && (loadingMore || !nextCursor || filtersDirty)) return;
		const current = ++requestId;
		const cursor = reset ? undefined : (nextCursor ?? undefined);
		if (reset) {
			loading = true;
			error = null;
			moreError = null;
			items = [];
			nextCursor = null;
		} else {
			loadingMore = true;
			moreError = null;
		}
		try {
			const result = await listAudit({
				limit: appliedFilters.limit,
				action: appliedFilters.action || undefined,
				actor_id: appliedFilters.actor_id || undefined,
				...(cursor ? { cursor } : {})
			});
			if (!alive || current !== requestId) return;
			if (reset) {
				items = result.items;
			} else {
				items = [...items, ...result.items];
			}
			nextCursor = result.next_cursor ?? null;
			if (!reset && result.items.length === 0) nextCursor = null;
			error = null;
			moreError = null;
		} catch (err) {
			if (!alive || current !== requestId) return;
			const message = settingsErrorMessage(err, 'audit');
			if (reset) {
				error = message;
			} else {
				moreError = `加载更多失败：${message}`;
			}
		} finally {
			if (current === requestId) {
				loading = false;
				loadingMore = false;
			}
		}
	}

	function applyFilters(): void {
		appliedFilters = {
			limit: Number(limit),
			action: actionFilter.trim(),
			actor_id: actorFilter.trim()
		};
		void loadAudit(true);
	}

	function resetFilters(): void {
		actionFilter = '';
		actorFilter = '';
		limit = 50;
		appliedFilters = { limit: 50, action: '', actor_id: '' };
		void loadAudit(true);
	}

	onMount(() => {
		alive = true;
		void loadAudit(true);
		return () => {
			alive = false;
			requestId += 1;
		};
	});
</script>

<section class="min-w-0 space-y-3 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">审计日志</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				GET /api/v1/audit（仅管理员）· 最新在前，keyset 游标分页 · 每页返回 {formatNumber(items.length)}
				条；details 仅记录非敏感上下文（不含口令、令牌或 hash），以纯文本转义展示。
			</p>
		</div>
		<button
			type="button"
			class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
			onclick={() => void loadAudit(true)}
			disabled={loading}
		>
			{loading ? '刷新中…' : '刷新'}
		</button>
	</header>

	<form
		class="flex flex-wrap items-end gap-2 rounded-md border border-slate-200 bg-slate-50 p-2.5 text-xs"
		onsubmit={(event) => {
			event.preventDefault();
			applyFilters();
		}}
	>
		<label class="block min-w-0 flex-1 basis-40">
			<span class="text-[11px] text-slate-500">动作（精确匹配，action）</span>
			<input
				type="text"
				list="audit-action-options"
				class="mt-0.5 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="例如 settings.apply"
				bind:value={actionFilter}
				disabled={loading}
			/>
		</label>
		<datalist id="audit-action-options">
			{#each ACTION_SUGGESTIONS as action (action)}
				<option value={action}></option>
			{/each}
		</datalist>
		<label class="block min-w-0 flex-1 basis-40">
			<span class="text-[11px] text-slate-500">操作者用户 ID（actor_id）</span>
			<input
				type="text"
				class="mt-0.5 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="留空表示全部"
				bind:value={actorFilter}
				disabled={loading}
			/>
		</label>
		<label class="block text-[11px]">
			<span class="text-slate-500">每页条数</span>
			<select
				class="mt-0.5 block rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				bind:value={limit}
				disabled={loading}
			>
				<option value={20}>20</option>
				<option value={50}>50</option>
				<option value={100}>100</option>
				<option value={200}>200</option>
			</select>
		</label>
		<button
			type="submit"
			class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-700 disabled:opacity-50"
			disabled={loading}
		>
			查询
		</button>
		<button
			type="button"
			class="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-50"
			onclick={resetFilters}
			disabled={loading}
		>
			重置
		</button>
	</form>

	{#if loading && items.length === 0}
		<div class="space-y-2" aria-busy="true">
			{#each [0, 1, 2, 3] as slot (slot)}
				<div class="h-12 animate-pulse rounded-md border border-slate-200 bg-slate-50"></div>
			{/each}
			<p class="text-xs text-slate-500">正在加载审计日志…</p>
		</div>
	{:else if error && items.length === 0}
		<div class="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800" role="alert">
			<p class="break-words">审计日志加载失败：{error}</p>
			<button
				type="button"
				class="mt-2 rounded-md border border-red-300 bg-white px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-100"
				onclick={() => void loadAudit(true)}
			>
				重试
			</button>
		</div>
	{:else if items.length === 0}
		<p class="rounded-md border border-slate-200 bg-slate-50 px-3 py-5 text-center text-xs text-slate-500">
			{#if actionFilter.trim() || actorFilter.trim()}
				当前筛选条件下没有审计记录。
			{:else}
				暂无审计记录。
			{/if}
		</p>
	{:else}
		{#if error}
			<p class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
				{error}
			</p>
		{/if}
		<div class="overflow-hidden rounded-md border border-slate-200">
			<div
				class="hidden border-b border-slate-100 bg-slate-50 px-2.5 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 lg:grid lg:grid-cols-[140px_minmax(0,0.9fr)_minmax(0,1.2fr)_minmax(0,1.1fr)_86px_minmax(0,0.8fr)_minmax(0,0.9fr)] lg:items-center lg:gap-2"
				aria-hidden="true"
			>
				<span>时间</span>
				<span>操作者 (actor)</span>
				<span>动作</span>
				<span>对象</span>
				<span>结果</span>
				<span>来源 IP</span>
				<span>细节（行 ID）</span>
			</div>
			<ul class="divide-y divide-slate-100">
				{#each items as item (item.id)}
					{@const resultMeta = auditResultMeta(item.result)}
					<li
						class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-2.5 py-2 text-xs lg:grid-cols-[140px_minmax(0,0.9fr)_minmax(0,1.2fr)_minmax(0,1.1fr)_86px_minmax(0,0.8fr)_minmax(0,0.9fr)] lg:items-start lg:gap-2"
					>
						<div class="col-span-2 min-w-0 lg:col-span-1">
							<span class="block text-[10px] text-slate-400 lg:hidden">时间</span>
							<span class="font-mono text-[11px] text-slate-700">
								{formatTimestamp(item.created_at)}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">操作者 (actor)</span>
							<span class="break-all text-slate-700">{auditActorLabel(item)}</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">动作</span>
							<span class="break-words text-slate-800">{auditActionText(item.action)}</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">对象</span>
							<span class="break-all text-slate-700">{auditObjectLabel(item)}</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">结果</span>
							<span
								class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {resultMeta.className}"
								title={item.result ?? ''}
							>
								{resultMeta.label}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">来源 IP</span>
							<span class="break-all font-mono text-[11px] text-slate-600">
								{auditSourceLabel(item)}
							</span>
						</div>
						<div class="col-span-2 min-w-0 lg:col-span-1">
							<span class="block text-[10px] text-slate-400 lg:hidden">细节（行 ID）</span>
							<span class="break-all font-mono text-[10px] text-slate-400" title={item.id}>
								{item.id}
							</span>
						</div>
						<div class="col-span-2 min-w-0 lg:col-span-7">
							<span class="block text-[10px] text-slate-400 lg:hidden">详情（details）</span>
							<span class="hidden text-[10px] text-slate-400 lg:inline">详情（details）：</span>
							<code class="block whitespace-pre-wrap break-all font-mono text-[10px] text-slate-600">
								{auditDetailsText(item.details)}
							</code>
						</div>
					</li>
				{/each}
			</ul>
		</div>

		<div class="flex flex-wrap items-center justify-between gap-2">
			<span class="text-[11px] text-slate-500">已加载 {formatNumber(items.length)} 条</span>
			<div class="flex flex-wrap items-center gap-2">
				{#if filtersDirty && nextCursor}
					<span class="text-[11px] text-amber-700">
						筛选条件已修改，请先点击“查询”；加载更多仍使用上次查询条件（limit={appliedFilters.limit}）。
					</span>
				{/if}
				{#if nextCursor}
					<button
						type="button"
						class="rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
						onclick={() => void loadAudit(false)}
						disabled={loadingMore || loading || filtersDirty}
					>
						{loadingMore ? '加载中…' : '加载更多'}
					</button>
				{:else}
					<span class="text-[11px] text-slate-400">已到达末页</span>
				{/if}
			</div>
		</div>
		{#if moreError}
			<div class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
				<span class="min-w-0 break-words">{moreError}</span>
				<button
					type="button"
					class="shrink-0 rounded border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100"
					onclick={() => void loadAudit(false)}
					disabled={loadingMore || loading || filtersDirty}
					title={filtersDirty ? '筛选条件已修改，请先点击“查询”' : undefined}
				>
					重试加载更多
				</button>
			</div>
		{/if}
	{/if}
</section>
