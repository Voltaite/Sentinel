<script lang="ts">
	import { onMount } from 'svelte';

	import {
		describeApiError,
		getRuleEffectiveness,
		type RuleEffectiveness,
		type RuleEffectivenessItem
	} from '$lib/api/client';
	import {
		EFFECTIVENESS_RANGES,
		buildEffectivenessQuery,
		dailyBarHeights,
		dailyTrendTitle,
		defaultEffectivenessFilters,
		effectivenessWindowLabel,
		verdictMeta,
		type EffectivenessFilterState
	} from '$lib/rules/effectiveness';
	import { describeRefreshFailure } from '$lib/rules/format';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	let filters = $state<EffectivenessFilterState>(defaultEffectivenessFilters(7));
	let qDraft = $state('');
	let sourceDraft = $state('');
	let meta = $state<RuleEffectiveness | null>(null);
	let items = $state<RuleEffectivenessItem[]>([]);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let requestId = 0;
	let alive = false;

	let remaining = $derived(meta ? Math.max(0, meta.total - items.length) : 0);
	let hasMore = $derived(Boolean(meta?.has_more));

	async function loadFirstPage(): Promise<void> {
		const current = ++requestId;
		const hadData = meta !== null;
		loading = true;
		loadingMore = false;
		error = null;
		loadMoreError = null;
		try {
			const response = await getRuleEffectiveness(buildEffectivenessQuery(filters, 0));
			if (!alive || current !== requestId) return;
			meta = response;
			items = response.items;
			error = null;
		} catch (err) {
			if (!alive || current !== requestId) return;
			const failure = describeRefreshFailure(hadData, describeApiError(err));
			if (failure.keepData) {
				error = failure.inlineError;
			} else {
				meta = null;
				items = [];
				error = failure.fullError;
			}
		} finally {
			if (current === requestId) loading = false;
		}
	}

	async function loadMore(): Promise<void> {
		if (!alive || loading || loadingMore || !hasMore) return;
		const current = requestId;
		loadingMore = true;
		loadMoreError = null;
		try {
			const response = await getRuleEffectiveness(
				buildEffectivenessQuery(filters, items.length)
			);
			if (!alive || current !== requestId) return;
			meta = { ...response, items: [...items, ...response.items] };
			items = meta.items;
		} catch (err) {
			if (!alive || current !== requestId) return;
			loadMoreError = describeApiError(err);
		} finally {
			if (current === requestId) loadingMore = false;
		}
	}

	function applyTextFilters(): void {
		filters = { ...filters, q: qDraft, source: sourceDraft };
		void loadFirstPage();
	}

	function resetFilters(): void {
		filters = defaultEffectivenessFilters(7);
		qDraft = '';
		sourceDraft = '';
		void loadFirstPage();
	}

	function setDays(days: number): void {
		if (filters.days === days) return;
		filters = { ...filters, days };
		void loadFirstPage();
	}

	onMount(() => {
		alive = true;
		void loadFirstPage();
		return () => {
			alive = false;
			requestId += 1;
		};
	});
</script>

<section class="min-w-0 space-y-3">
	<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">规则有效性</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					数据源 GET /api/v1/rules/effectiveness · ClickHouse 告警按 signature_id 聚合，合并当前规则目录
					（rule_sids，缺失或版本切换时回退当前版本 rules.jsonl）· 每日趋势按 UTC 自然日分桶；最近检出时间沿用页面统一时间格式化（rebase 后为北京时间）
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-1">
				{#each EFFECTIVENESS_RANGES as range (range.days)}
					<button
						type="button"
						class="rounded-md border px-2 py-1 text-[11px] font-medium transition-colors {filters.days ===
						range.days
							? 'border-sky-300 bg-sky-50 text-sky-700'
							: 'border-slate-300 bg-white text-slate-600 hover:bg-slate-50'}"
						aria-pressed={filters.days === range.days}
						onclick={() => setDays(range.days)}
					>
						{range.label}
					</button>
				{/each}
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
					onclick={() => void loadFirstPage()}
					disabled={loading}
				>
					{loading ? '加载中…' : '刷新'}
				</button>
			</div>
		</header>

		<form
			class="mt-3 grid grid-cols-1 gap-2 border-t border-slate-100 pt-3 text-xs sm:grid-cols-2 xl:grid-cols-4"
			onsubmit={(event) => {
				event.preventDefault();
				applyTextFilters();
			}}
		>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">搜索（SID / 描述 / 分类 / 来源 / 方向）</span>
				<input
					type="search"
					class="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 placeholder:text-slate-400"
					placeholder="例如 2030000 / trojan / to_server"
					maxlength="256"
					bind:value={qDraft}
				/>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">来源（精确匹配）</span>
				<input
					type="text"
					class="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 placeholder:text-slate-400"
					placeholder="例如 et/open"
					maxlength="128"
					bind:value={sourceDraft}
				/>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">有效性</span>
				<select
					class="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
					bind:value={filters.status}
					onchange={() => void loadFirstPage()}
				>
					<option value="">全部</option>
					<option value="active">有效（≥ 有效阈值）</option>
					<option value="stale">低频（有检出但低于阈值）</option>
					<option value="no_hits">零检出（0 次）</option>
				</select>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">当前目录状态</span>
				<select
					class="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
					bind:value={filters.enabled}
					onchange={() => void loadFirstPage()}
				>
					<option value="">全部</option>
					<option value="true">当前启用（在规则目录中）</option>
					<option value="false">已下线/不在目录（仅历史告警）</option>
				</select>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">排序</span>
				<select
					class="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
					bind:value={filters.sort}
					onchange={() => void loadFirstPage()}
				>
					<option value="signature_id">按 SID</option>
					<option value="hits">按窗口命中数</option>
					<option value="last_hit">按最近检出时间</option>
				</select>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="text-[11px] text-slate-500">顺序</span>
				<select
					class="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
					bind:value={filters.order}
					onchange={() => void loadFirstPage()}
				>
					<option value="asc">升序</option>
					<option value="desc">降序</option>
				</select>
			</label>
			<div class="flex min-w-0 items-end gap-2 sm:col-span-2">
				<button
					type="submit"
					class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:opacity-50"
					disabled={loading}
				>
					查询
				</button>
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-50"
					onclick={resetFilters}
					disabled={loading}
				>
					重置筛选
				</button>
				<span class="text-[11px] text-slate-400">
					分页每页 50 条且仅限制当前页行数，汇总覆盖完整窗口；告警持续写入时 offset 翻页可能重复或漏行
				</span>
			</div>
		</form>
	</section>

	{#if loading && !meta}
		<div class="space-y-2" aria-busy="true">
			<div class="grid grid-cols-2 gap-2 md:grid-cols-4">
				{#each [0, 1, 2, 3] as slot (slot)}
					<div class="h-16 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				{/each}
			</div>
			<div class="h-48 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<p class="text-xs text-slate-500">正在加载规则有效性…</p>
		</div>
	{:else if error && !meta}
		<div
			class="flex flex-col items-start gap-2 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800"
			role="alert"
		>
			<p class="font-medium">规则有效性加载失败</p>
			<p class="break-words text-xs text-red-700">{error}</p>
			<button
				type="button"
				class="rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 hover:bg-red-100"
				onclick={() => void loadFirstPage()}
			>
				重试
			</button>
		</div>
	{:else if meta}
		{#if error}
			<div class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
				刷新失败，当前展示上次结果：{error}
			</div>
		{/if}
		<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<div class="flex flex-wrap items-baseline justify-between gap-2">
				<p class="text-[11px] text-slate-500">{effectivenessWindowLabel(meta.window)}</p>
				<p class="font-mono text-[11px] text-slate-400">
					{meta.window.from} ~ {meta.window.to}
				</p>
			</div>
			<div class="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-7">
				<div class="rounded-md border border-slate-200 bg-slate-50 p-2">
					<p class="text-[10px] text-slate-500">规则总数（目录∪窗口）</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-slate-900">
						{formatNumber(meta.summary.total_rules)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-slate-50 p-2">
					<p class="text-[10px] text-slate-500">当前目录规则数</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-slate-900">
						{formatNumber(meta.summary.catalog_rules)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-slate-50 p-2">
					<p class="text-[10px] text-slate-500">窗口内有检出</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-sky-700">
						{formatNumber(meta.summary.observed_rules)}
					</p>
				</div>
				<div class="rounded-md border border-emerald-200 bg-emerald-50 p-2">
					<p class="text-[10px] text-emerald-700">有效（≥ {meta.window.active_min_hits} 次）</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-emerald-700">
						{formatNumber(meta.summary.active_rules)}
					</p>
				</div>
				<div class="rounded-md border border-amber-200 bg-amber-50 p-2">
					<p class="text-[10px] text-amber-700">低频（1–{meta.window.active_min_hits - 1} 次）</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-amber-700">
						{formatNumber(meta.summary.stale_rules)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-slate-50 p-2">
					<p class="text-[10px] text-slate-500">零检出（0 次）</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-slate-700">
						{formatNumber(meta.summary.no_hits_rules)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-slate-50 p-2">
					<p class="text-[10px] text-slate-500">窗口告警总数</p>
					<p class="mt-0.5 text-lg font-semibold tabular-nums text-slate-900">
						{formatNumber(meta.summary.total_hits)}
					</p>
				</div>
			</div>
			<p class="mt-2 text-[11px] text-slate-500">
				判定定义：窗口内命中 ≥ {meta.window.active_min_hits} 次为有效（active）；1–{meta.window.active_min_hits -
					1} 次为低频（stale）；0 次为零检出（no_hits）。“是否启用”表示 SID 是否在当前规则目录（rule_sids）中，
				历史告警中的已下线规则显示为未启用。汇总不受下方表格筛选影响。
			</p>
		</section>

		<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
			<header class="flex flex-wrap items-center justify-between gap-2 px-3 pb-2 pt-3">
				<div class="min-w-0">
					<h2 class="text-sm font-semibold text-slate-900">规则命中与趋势</h2>
					<p class="mt-0.5 text-[11px] text-slate-500">
						筛选匹配 {formatNumber(meta.total)} 条，已加载 {formatNumber(items.length)} 条（每页 {meta.limit}）
					</p>
				</div>
				<span class="text-[11px] text-slate-400">排序：{filters.sort} {filters.order}</span>
			</header>
			{#if items.length === 0}
				<div class="border-t border-slate-100 px-3 py-8 text-center text-xs text-slate-500">
					没有匹配的规则。可调整时间范围、搜索词或筛选条件。
				</div>
			{:else}
				<div class="overflow-hidden border-t border-slate-200">
					<div
						class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 lg:grid lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_78px_76px_136px_168px] lg:items-center lg:gap-2"
						aria-hidden="true"
					>
						<span>SID / 描述</span>
						<span>分类 / 来源</span>
						<span>有效性</span>
						<span class="text-right">窗口次数</span>
						<span>最近检出</span>
						<span>每日趋势（UTC 日桶）</span>
					</div>
					<ul class="divide-y divide-slate-100">
						{#each items as item (item.signature_id)}
							{@const badge = verdictMeta(item.verdict)}
							{@const heights = dailyBarHeights(item.daily)}
							<li
								class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-xs lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_78px_76px_136px_168px] lg:items-start lg:gap-2"
							>
								<div class="col-span-2 min-w-0 lg:col-span-1">
									<span class="block text-[10px] text-slate-400 lg:hidden">SID / 描述</span>
									<span class="font-mono font-semibold text-slate-800">{item.signature_id}</span>
									<span
										class="ml-1 inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium ring-1 {item.enabled
											? 'bg-emerald-50 text-emerald-700 ring-emerald-200'
											: 'bg-slate-100 text-slate-600 ring-slate-200'}"
										title={item.enabled ? '在当前规则目录中' : '不在当前规则目录（历史告警）'}
									>
										{item.enabled ? '启用' : '未启用'}
									</span>
									<span class="mt-0.5 block break-words text-slate-700">
										{item.description || '（无描述）'}
									</span>
									{#if item.rev !== null && item.rev !== undefined}
										<span class="mt-0.5 block font-mono text-[10px] text-slate-400">
											rev {item.rev}{item.direction ? ` · ${item.direction}` : ''}
										</span>
									{:else if item.direction}
										<span class="mt-0.5 block font-mono text-[10px] text-slate-400">
											{item.direction}
										</span>
									{/if}
								</div>
								<div class="min-w-0">
									<span class="block text-[10px] text-slate-400 lg:hidden">分类 / 来源</span>
									<span class="block break-words text-slate-700">{item.category || '—'}</span>
									<span class="mt-0.5 block break-words text-[11px] text-slate-500">
										{item.source || '—'}
									</span>
								</div>
								<div class="min-w-0">
									<span class="block text-[10px] text-slate-400 lg:hidden">有效性</span>
									<span
										class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {badge.className}"
										title={item.verdict}
									>
										{badge.label}
									</span>
								</div>
								<div class="min-w-0 lg:text-right">
									<span class="block text-[10px] text-slate-400 lg:hidden">窗口次数</span>
									<span class="font-mono tabular-nums text-slate-800">
										{formatNumber(item.window_hits)}
									</span>
								</div>
								<div class="min-w-0 lg:text-[11px] lg:text-slate-600">
									<span class="block text-[10px] text-slate-400 lg:hidden">最近检出</span>
									<span class="font-mono break-words">
										{item.last_hit ? formatTimestamp(item.last_hit) : '—'}
									</span>
								</div>
								<div class="col-span-2 min-w-0 lg:col-span-1">
									<span class="block text-[10px] text-slate-400 lg:hidden">每日趋势（UTC 日桶）</span>
									<div
										class="flex h-7 items-end gap-0.5"
										title={dailyTrendTitle(item.daily)}
										aria-label={`${item.signature_id} 每日趋势：${dailyTrendTitle(item.daily)}`}
									>
										{#each item.daily as point, index (point.date)}
											<span
												class="w-2.5 rounded-sm {point.count > 0 ? 'bg-sky-500' : 'bg-slate-200'}"
												style={`height: ${Math.max(heights[index] ?? 0, 8)}%`}
												title={`${point.date}: ${point.count} 次`}
											></span>
										{/each}
									</div>
								</div>
							</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if loadMoreError}
				<div class="border-t border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
					加载更多失败：{loadMoreError}
					<button
						type="button"
						class="ml-2 rounded border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100"
						onclick={() => void loadMore()}
					>
						重试加载更多
					</button>
				</div>
			{/if}
			{#if hasMore}
				<div class="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 px-3 py-2">
					<span class="text-[11px] text-slate-500">
						还有 {formatNumber(remaining)} 条未加载
					</span>
					<button
						type="button"
						class="rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60"
						onclick={() => void loadMore()}
						disabled={loadingMore}
					>
						{loadingMore ? '加载中…' : '加载更多'}
					</button>
				</div>
			{/if}
		</section>
	{/if}
</section>
