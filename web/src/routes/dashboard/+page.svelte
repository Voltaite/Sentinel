<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		describeApiError,
		listDashboard,
		type Dashboard as DashboardData,
		type SourceRankItem,
		type TargetRankItem
	} from '$lib/api/client';
	import { isLatestRequest, nextRequestTicket, shouldClearLoading } from '$lib/alerts/listRequest';
	import DashboardEventDistribution from '$lib/components/dashboard/DashboardEventDistribution.svelte';
	import DashboardEventTypeTable from '$lib/components/dashboard/DashboardEventTypeTable.svelte';
	import DashboardFilterBar from '$lib/components/dashboard/DashboardFilterBar.svelte';
	import DashboardRankings from '$lib/components/dashboard/DashboardRankings.svelte';
	import DashboardRecentEvents from '$lib/components/dashboard/DashboardRecentEvents.svelte';
	import DashboardSankey from '$lib/components/dashboard/DashboardSankey.svelte';
	import DashboardTrend from '$lib/components/dashboard/DashboardTrend.svelte';
	import DashboardWorkbench from '$lib/components/dashboard/DashboardWorkbench.svelte';
	import {
		bucketLabel,
		formatDashboardTime
	} from '$lib/dashboard/format';
	import {
		dashboardAlertsSearch,
		withEventTypeFilter,
		withSankeyNodeFilter,
		withSourceFilter,
		withTargetFilter
	} from '$lib/dashboard/links';
	import {
		buildDashboardQuery,
		cloneAlertFilters,
		decideDashboardUrlSync,
		emptyAlertFilters,
		filtersEqual,
		normalizeAlertFilters,
		serializeDashboardFilters,
		validateAlertFilters,
		type AlertFilters
	} from '$lib/dashboard/params';

	const alertsBase = resolve('/alerts');

	let filters = $state<AlertFilters>(emptyAlertFilters());
	let draft = $state<AlertFilters>(emptyAlertFilters());
	let filterError = $state<string | null>(null);
	let dashboard = $state<DashboardData | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let loadedAt = $state<string | null>(null);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;
	let requestId = 0;
	let urlInitialized = false;
	let lastSeenSearch: string | null = null;

	let windowAlertsHref = $derived(
		dashboard ? `${alertsBase}?${dashboardAlertsSearch(filters, dashboard.window)}` : alertsBase
	);

	function clearDebounce(): void {
		if (debounceTimer !== null) {
			clearTimeout(debounceTimer);
			debounceTimer = null;
		}
	}

	function writeFiltersToUrl(next: AlertFilters): void {
		const search = serializeDashboardFilters(next).toString();
		const target = `${resolve('/dashboard')}${search ? `?${search}` : ''}${page.url.hash}`;
		// `$app/navigation`'s replaceState does not update `page.url` and writes
		// the previous URL into history.state, breaking back/forward. A
		// client-side `goto` with replaceState keeps page.url and history in
		// sync; the url-sync effect sees equal filters and stays a noop.
		// The query string is dynamic; the route path itself is resolved above.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current filters intact.
		});
	}

	function syncFromUrl(search: string): void {
		const decision = decideDashboardUrlSync({
			search,
			currentFilters: untrack(() => filters),
			urlInitialized
		});
		if (decision.action === 'noop') return;
		urlInitialized = true;
		filters = cloneAlertFilters(decision.filters);
		draft = cloneAlertFilters(decision.filters);
		if (decision.action === 'invalid') {
			// Invalidate an in-flight response so it cannot overwrite the error state.
			requestId = nextRequestTicket(requestId);
			filterError = decision.validationError;
			error = null;
			loading = false;
			dashboard = null;
			loadedAt = null;
			return;
		}
		filterError = null;
		void loadDashboard(decision.filters);
	}

	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		lastSeenSearch = search;
		syncFromUrl(search);
	});

	function applyNow(): void {
		clearDebounce();
		const next = normalizeAlertFilters(cloneAlertFilters(draft));
		const invalid = validateAlertFilters(next);
		if (invalid) {
			filterError = invalid;
			return;
		}
		filterError = null;
		filters = next;
		draft = cloneAlertFilters(next);
		writeFiltersToUrl(next);
		void loadDashboard(next);
	}

	function scheduleApply(): void {
		clearDebounce();
		debounceTimer = setTimeout(() => {
			debounceTimer = null;
			applyNow();
		}, 300);
	}

	function resetFilters(): void {
		clearDebounce();
		draft = emptyAlertFilters();
		applyNow();
	}

	function applyClickFilters(next: AlertFilters): void {
		clearDebounce();
		const normalized = normalizeAlertFilters(cloneAlertFilters(next));
		const invalid = validateAlertFilters(normalized);
		if (invalid) {
			filterError = invalid;
			return;
		}
		filterError = null;
		if (filtersEqual(normalized, filters)) {
			draft = cloneAlertFilters(normalized);
			return;
		}
		filters = normalized;
		draft = cloneAlertFilters(normalized);
		writeFiltersToUrl(normalized);
		void loadDashboard(normalized);
	}

	function applyEventType(eventType: string): void {
		applyClickFilters(withEventTypeFilter(filters, eventType));
	}

	function applySourceClick(item: SourceRankItem): void {
		applyClickFilters(withSourceFilter(filters, item.src_ip));
	}

	function applyTargetClick(item: TargetRankItem): void {
		applyClickFilters(withTargetFilter(filters, item.dst_ip, item.dst_port));
	}

	function applySankeyNode(node: { kind: string; id: string }): void {
		const next = withSankeyNodeFilter(filters, node);
		if (next) applyClickFilters(next);
	}

	async function loadDashboard(active: AlertFilters): Promise<void> {
		const current = nextRequestTicket(requestId);
		requestId = current;
		loading = true;
		error = null;
		filterError = null;
		dashboard = null;
		loadedAt = null;
		try {
			const result = await listDashboard(buildDashboardQuery(active));
			if (!isLatestRequest(current, requestId)) return;
			dashboard = result;
			loadedAt = new Date().toISOString();
		} catch (caught) {
			if (!isLatestRequest(current, requestId)) return;
			dashboard = null;
			loadedAt = null;
			error = describeApiError(caught);
		} finally {
			if (shouldClearLoading(current, requestId)) loading = false;
		}
	}

	function refresh(): void {
		if (filterError) return;
		clearDebounce();
		void loadDashboard(filters);
	}

	function navigateTo(target: string): void {
		// The route path is resolved via resolve('/alerts'); only the query is dynamic.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target);
	}

	function openRecentAlert(alertId: string): void {
		navigateTo(recentEventHref(alertId));
	}

	function recentEventHref(alertId: string): string {
		if (!dashboard) return alertsBase;
		const search = dashboardAlertsSearch(filters, dashboard.window, { alertId });
		return `${alertsBase}${search ? `?${search}` : ''}`;
	}

	onMount(() => () => clearDebounce());
</script>

<svelte:head>
	<title>统计 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">统计驾驶舱</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				次要统计视图 · 首屏 triage 在
				<a href={alertsBase} class="text-sky-600 hover:underline">告警 Triage</a>
				· 所有模块共用同一有效窗口与筛选条件
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-sky-700 transition-colors hover:bg-slate-50"
				onclick={() => navigateTo(windowAlertsHref)}
			>
				在告警页查看当前筛选
			</button>
			<span
				class="rounded-full bg-white px-2 py-0.5 text-[11px] text-slate-500 ring-1 ring-slate-200"
				title="GET /api/v1/dashboard"
			>
				数据源 GET /api/v1/dashboard
			</span>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={refresh}
				disabled={loading || filterError !== null}
			>
				{loading ? '刷新中…' : '刷新'}
			</button>
		</div>
	</header>

	<DashboardFilterBar
		bind:draft
		{filterError}
		onApply={applyNow}
		onScheduleApply={scheduleApply}
		onReset={resetFilters}
	/>

	{#if filterError}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">筛选条件无效</p>
			<p class="mt-1 break-words text-xs text-red-700">{filterError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={resetFilters}
			>
				清除筛选并重试
			</button>
		</div>
	{:else if loading}
		<div class="space-y-3" aria-busy="true">
			<div class="grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4">
				{#each [0, 1, 2, 3] as slot (slot)}
					<div data-slot={slot} class="h-24 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				{/each}
			</div>
			<div class="h-80 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
				<div class="h-64 animate-pulse rounded-lg border border-slate-200 bg-white lg:col-span-7"></div>
				<div class="h-64 animate-pulse rounded-lg border border-slate-200 bg-white lg:col-span-5"></div>
			</div>
			<div class="h-56 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
				<div class="h-56 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				<div class="h-56 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			</div>
			<p class="text-xs text-slate-500">正在加载统计…</p>
		</div>
	{:else if error}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">统计加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{error}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={refresh}
			>
				重试
			</button>
		</div>
	{:else if dashboard}
		<div
			class="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-500 shadow-sm"
		>
			<span>
				有效窗口（北京时间）：
				<span class="font-mono text-slate-700">
					{formatDashboardTime(dashboard.window.from)} – {formatDashboardTime(dashboard.window.to)}
				</span>
			</span>
			<span>
				趋势粒度：
				<span class="font-medium text-slate-700">{bucketLabel(dashboard.window.bucket_seconds)}</span>
				<span class="font-mono text-slate-400">({dashboard.window.bucket_seconds}s)</span>
			</span>
			<span>
				环比对照：
				<span class="font-mono text-slate-700">
					{formatDashboardTime(dashboard.window.previous_from)} – {formatDashboardTime(
						dashboard.window.previous_to
					)}
				</span>
			</span>
			{#if loadedAt}
				<span>
					查询于 <span class="font-mono text-slate-700">{formatDashboardTime(loadedAt)}</span>
				</span>
			{/if}
			<span class="text-slate-400">时间均为北京时间（UTC+8）</span>
		</div>

		<DashboardWorkbench workbench={dashboard.workbench} />

		<DashboardSankey
			data={dashboard.sankey}
			onEventTypeClick={applyEventType}
			onNodeClick={applySankeyNode}
		/>

		<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
			<div class="min-w-0 lg:col-span-7">
				<DashboardTrend
					trend={dashboard.trend}
					bucketSeconds={dashboard.window.bucket_seconds}
				/>
			</div>
			<div class="min-w-0 lg:col-span-5">
				<DashboardEventDistribution
					eventTypes={dashboard.event_types}
					total={dashboard.event_type_total}
					activeEventType={filters.event_type}
					onSelectEventType={applyEventType}
				/>
			</div>
		</div>

		<DashboardEventTypeTable
			eventTypes={dashboard.event_types}
			total={dashboard.event_type_total}
			activeEventType={filters.event_type}
			onSelectEventType={applyEventType}
		/>

		<DashboardRankings
			sources={dashboard.top_sources}
			targets={dashboard.top_targets}
			onSourceClick={applySourceClick}
			onTargetClick={applyTargetClick}
		/>

		<DashboardRecentEvents
			events={dashboard.recent_events}
			onOpenAlert={openRecentAlert}
		/>
	{:else}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			暂无可展示的统计数据
		</div>
	{/if}
</div>
