<script lang="ts">
	import { onMount } from 'svelte';

	import {
		getRuleEffectiveness,
		type RuleEffectiveness,
		type RuleEffectivenessItem
	} from '$lib/api/client';
	import {
		ruleDirectionLabel,
		signatureLabel,
		signatureOriginal,
		signatureTitle
	} from '$lib/alerts/format';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import {
		EFFECTIVENESS_RANGES,
		buildEffectivenessQuery,
		dailyBarHeights,
		dailyTrendTitle,
		defaultEffectivenessFilters,
		effectivenessOrderLabel,
		effectivenessSortLabel,
		effectivenessWindowLabel,
		verdictMeta,
		type EffectivenessFilterState
	} from '$lib/rules/effectiveness';
	import { describeRefreshFailure, displayRuleApiError, sourceDisplayName } from '$lib/rules/format';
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
			const failure = describeRefreshFailure(
				hadData,
				displayRuleApiError(err, '规则有效性加载失败，请检查服务状态或联系管理员')
			);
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
			loadMoreError = displayRuleApiError(
				err,
				'规则有效性加载失败，请检查服务状态或联系管理员'
			);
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

<section class="min-w-0 space-y-4">
	<section class="panel min-w-0 p-3">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<div class="flex items-center gap-1">
					<h2 class="text-[13px] leading-[18px] font-semibold text-ink">规则有效性</h2>
					<InfoHint
						text="按所选时间范围统计规则命中：窗口内命中达到有效阈值为有效，有检出但低于阈值为低频，零次为零检出；是否启用表示规则编号是否仍在当前规则集中，历史告警中的已下线规则显示为未启用。汇总不受下方表格筛选影响；每页 50 条，列表持续更新时翻页可能重复或漏行。"
						label="规则有效性"
					/>
				</div>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
					按时间范围统计规则命中、频率分布与每日趋势；每日趋势按自然日统计，最近检出时间按页面统一时间显示。
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-1">
				{#each EFFECTIVENESS_RANGES as range (range.days)}
					<button
						type="button"
						class="btn btn-sm border {filters.days === range.days
							? 'border-primary-line bg-primary-tint text-primary'
							: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
						aria-pressed={filters.days === range.days}
						onclick={() => setDays(range.days)}
					>
						{range.label}
					</button>
				{/each}
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => void loadFirstPage()}
					disabled={loading}
				>
					{loading ? '加载中…' : '刷新'}
				</button>
			</div>
		</header>

		<form
			class="mt-3 grid grid-cols-1 gap-2 border border-line bg-sunken p-3 sm:grid-cols-2 xl:grid-cols-4"
			onsubmit={(event) => {
				event.preventDefault();
				applyTextFilters();
			}}
		>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="field-label">搜索（规则编号 / 描述 / 中文标签 / 分类 / 来源 / 方向）</span>
				<input
					type="search"
					class="input min-w-0"
					placeholder="规则编号、描述、中文标签或来源"
					maxlength="256"
					bind:value={qDraft}
				/>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="field-label">来源（显示名或标识，精确匹配）</span>
				<input
					type="text"
					class="input min-w-0"
					placeholder="输入来源名称或标识"
					maxlength="128"
					bind:value={sourceDraft}
				/>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="field-label">有效性</span>
				<select class="input min-w-0" bind:value={filters.status} onchange={() => void loadFirstPage()}>
					<option value="">全部</option>
					<option value="active">有效（≥ 有效阈值）</option>
					<option value="stale">低频（有检出但低于阈值）</option>
					<option value="no_hits">零检出（0 次）</option>
				</select>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="field-label">当前规则集状态</span>
				<select class="input min-w-0" bind:value={filters.enabled} onchange={() => void loadFirstPage()}>
					<option value="">全部</option>
					<option value="true">当前启用（在规则集中）</option>
					<option value="false">已下线/不在规则集（仅历史告警）</option>
				</select>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="field-label">排序</span>
				<select class="input min-w-0" bind:value={filters.sort} onchange={() => void loadFirstPage()}>
					<option value="signature_id">按规则编号</option>
					<option value="hits">按窗口命中数</option>
					<option value="last_hit">按最近检出时间</option>
				</select>
			</label>
			<label class="flex min-w-0 flex-col gap-1">
				<span class="field-label">顺序</span>
				<select class="input min-w-0" bind:value={filters.order} onchange={() => void loadFirstPage()}>
					<option value="asc">升序</option>
					<option value="desc">降序</option>
				</select>
			</label>
			<div class="flex min-w-0 flex-wrap items-center gap-2 sm:col-span-2">
				<button type="submit" class="btn btn-md btn-primary" disabled={loading}>查询</button>
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={resetFilters}
					disabled={loading}
				>
					重置筛选
				</button>
				<span class="text-[11px] leading-snug text-ink-3">
					每页 50 条；列表持续更新时翻页可能重复或漏行
				</span>
			</div>
		</form>
	</section>

	{#if loading && !meta}
		<div class="space-y-2" aria-busy="true">
			<div class="grid grid-cols-2 gap-2 md:grid-cols-4">
				{#each [0, 1, 2, 3] as slot (slot)}
					<div class="h-16 animate-pulse border border-line bg-sunken"></div>
				{/each}
			</div>
			<div class="h-48 animate-pulse border border-line bg-sunken"></div>
			<p class="text-[12px] text-ink-3">正在加载规则有效性…</p>
		</div>
	{:else if error && !meta}
		<div
			class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">规则有效性加载失败</p>
			<p class="break-words text-[12px]">{error}</p>
			<button type="button" class="btn btn-sm btn-danger" onclick={() => void loadFirstPage()}>
				重试
			</button>
		</div>
	{:else if meta}
		{#if error}
			<div
				class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
				role="alert"
			>
				刷新失败，当前展示上次结果：{error}
			</div>
		{/if}
		<section class="panel min-w-0 p-3">
			<div class="flex flex-wrap items-baseline justify-between gap-2">
				<p class="text-[12px] leading-snug text-ink-3">{effectivenessWindowLabel(meta.window)}</p>
				<p class="num text-[11px] text-ink-3">
					{formatTimestamp(meta.window.from)} ~ {formatTimestamp(meta.window.to)}
				</p>
			</div>
			<div class="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-7">
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">规则总数（当前规则集与窗口）</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ink">
						{formatNumber(meta.summary.total_rules)}
					</p>
				</div>
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">当前规则集规则数</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ink">
						{formatNumber(meta.summary.catalog_rules)}
					</p>
				</div>
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">窗口内有检出</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-primary">
						{formatNumber(meta.summary.observed_rules)}
					</p>
				</div>
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">有效（≥ {meta.window.active_min_hits} 次）</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ok">
						{formatNumber(meta.summary.active_rules)}
					</p>
				</div>
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">低频（1–{meta.window.active_min_hits - 1} 次）</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-warn">
						{formatNumber(meta.summary.stale_rules)}
					</p>
				</div>
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">零检出（0 次）</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ink-2">
						{formatNumber(meta.summary.no_hits_rules)}
					</p>
				</div>
				<div class="panel-sunken p-2">
					<p class="text-[11px] leading-snug text-ink-3">窗口告警总数</p>
					<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ink">
						{formatNumber(meta.summary.total_hits)}
					</p>
				</div>
			</div>
		</section>

		<section class="panel min-w-0 overflow-hidden">
			<header class="flex flex-wrap items-center justify-between gap-2 px-3 pb-2 pt-3">
				<div class="min-w-0">
					<h2 class="text-[13px] leading-[18px] font-semibold text-ink">规则命中与趋势</h2>
					<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
						筛选匹配 {formatNumber(meta.total)} 条，已加载 {formatNumber(items.length)} 条（每页 {meta.limit}）
					</p>
				</div>
				<span class="num text-[11px] text-ink-3">
					排序：{effectivenessSortLabel(filters.sort)} · {effectivenessOrderLabel(filters.order)}
				</span>
			</header>
			{#if items.length === 0}
				<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
					没有匹配的规则。可调整时间范围、搜索词或筛选条件。
				</div>
			{:else}
				<div class="overflow-hidden border-t border-line">
					<div
						class="hidden h-8 border-b border-line bg-sunken px-3 text-[12px] font-medium text-ink-3 lg:grid lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_78px_76px_136px_168px] lg:items-center lg:gap-2"
						aria-hidden="true"
					>
						<span>规则编号 / 描述</span>
						<span>分类 / 来源</span>
						<span>有效性</span>
						<span class="text-right">窗口次数</span>
						<span>最近检出</span>
						<span>每日趋势</span>
					</div>
					<ul class="divide-y divide-line">
						{#each items as item (item.signature_id)}
							{@const badge = verdictMeta(item.verdict)}
							{@const heights = dailyBarHeights(item.daily)}
							<li
								class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-[12px] transition-colors duration-150 hover:bg-row-hover lg:min-h-10 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_78px_76px_136px_168px] lg:items-start lg:gap-2"
							>
								<div class="col-span-2 min-w-0 lg:col-span-1">
									<span class="block text-[11px] text-ink-3 lg:hidden">规则编号 / 描述</span>
									<span class="num font-semibold text-ink">{item.signature_id}</span>
									<span
										class="badge ml-1 {item.enabled
											? 'border-ok-line bg-ok-bg text-ok'
											: 'border-line bg-sunken text-ink-3'}"
										title={item.enabled ? '在当前规则集中' : '不在当前规则集（历史告警）'}
									>
										{item.enabled ? '启用' : '未启用'}
									</span>
									<span
										class="mt-0.5 block break-words text-ink-2"
										title={signatureTitle(item.description, item.signature_zh)}
									>
										{signatureLabel(item.description, item.signature_zh) || '（无描述）'}
									</span>
									{#if signatureOriginal(item.description, item.signature_zh)}
										<span
											class="mt-0.5 block break-words text-[11px] text-ink-3"
											data-testid="rule-description-original"
										>
											原文：{signatureOriginal(item.description, item.signature_zh)}
										</span>
									{/if}
									{#if item.rev !== null && item.rev !== undefined}
										<span class="num mt-0.5 block text-[11px] text-ink-3">
											修订 {item.rev}{item.direction ? ` · ${ruleDirectionLabel(item.direction)}` : ''}
										</span>
									{:else if item.direction}
										<span class="num mt-0.5 block text-[11px] text-ink-3">
											{ruleDirectionLabel(item.direction)}
										</span>
									{/if}
								</div>
								<div class="min-w-0">
									<span class="block text-[11px] text-ink-3 lg:hidden">分类 / 来源</span>
									<span class="block break-words text-ink-2">{item.category || '—'}</span>
									<span class="mt-0.5 block break-words text-[11px] text-ink-3">
										{item.source ? sourceDisplayName(item.source) : '—'}
									</span>
								</div>
								<div class="min-w-0">
									<span class="block text-[11px] text-ink-3 lg:hidden">有效性</span>
									<span class="badge {badge.className}">
										{badge.label}
									</span>
								</div>
								<div class="min-w-0 lg:text-right">
									<span class="block text-[11px] text-ink-3 lg:hidden">窗口次数</span>
									<span class="num text-ink">{formatNumber(item.window_hits)}</span>
								</div>
								<div class="min-w-0">
									<span class="block text-[11px] text-ink-3 lg:hidden">最近检出</span>
									<span class="num break-words text-[11px] text-ink-2">
										{item.last_hit ? formatTimestamp(item.last_hit) : '—'}
									</span>
								</div>
								<div class="col-span-2 min-w-0 lg:col-span-1">
									<span class="block text-[11px] text-ink-3 lg:hidden">每日趋势</span>
									<div
										class="flex h-7 items-end gap-0.5"
										title={dailyTrendTitle(item.daily)}
										aria-label={`${item.signature_id} 每日趋势：${dailyTrendTitle(item.daily)}`}
									>
										{#each item.daily as point, index (point.date)}
											<span
												class="w-2.5 {point.count > 0 ? 'bg-chart-trend' : 'bg-line'}"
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
				<div
					class="flex flex-wrap items-center gap-2 border-t border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
					role="alert"
				>
					加载更多失败：{loadMoreError}
					<button
						type="button"
						class="btn btn-sm btn-danger"
						onclick={() => void loadMore()}
					>
						重试加载更多
					</button>
				</div>
			{/if}
			{#if hasMore}
				<div class="flex flex-wrap items-center justify-between gap-2 border-t border-line px-3 py-2">
					<span class="text-[12px] text-ink-3">
						还有 <span class="num text-ink-2">{formatNumber(remaining)}</span> 条未加载
					</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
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
