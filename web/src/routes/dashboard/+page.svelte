<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		describeApiError,
		getRulesStatus,
		getSensor,
		listDashboard,
		listOverview,
		type Dashboard as DashboardData,
		type Overview as OverviewData,
		type RulesStatus,
		type Sensor,
		type SourceRankItem,
		type TargetRankItem
	} from '$lib/api/client';
	import {
		isLatestRequest,
		nextRequestTicket,
		shouldClearLoading
	} from '$lib/alerts/listRequest';
	import DashboardEventDistribution from '$lib/components/dashboard/DashboardEventDistribution.svelte';
	import DashboardEventTypeTable from '$lib/components/dashboard/DashboardEventTypeTable.svelte';
	import DashboardRankings from '$lib/components/dashboard/DashboardRankings.svelte';
	import DashboardRecentEvents from '$lib/components/dashboard/DashboardRecentEvents.svelte';
	import DashboardSankey from '$lib/components/dashboard/DashboardSankey.svelte';
	import DashboardTrend from '$lib/components/dashboard/DashboardTrend.svelte';
	import DashboardWorkbench from '$lib/components/dashboard/DashboardWorkbench.svelte';
	import OverviewAppEvents from '$lib/components/overview/OverviewAppEvents.svelte';
	import OverviewEventTypes from '$lib/components/overview/OverviewEventTypes.svelte';
	import OverviewFilterBar from '$lib/components/overview/OverviewFilterBar.svelte';
	import OverviewHeader from '$lib/components/overview/OverviewHeader.svelte';
	import OverviewKpi from '$lib/components/overview/OverviewKpi.svelte';
	import OverviewPorts from '$lib/components/overview/OverviewPorts.svelte';
	import OverviewRecentHigh from '$lib/components/overview/OverviewRecentHigh.svelte';
	import OverviewRules from '$lib/components/overview/OverviewRules.svelte';
	import OverviewSensorHealth from '$lib/components/overview/OverviewSensorHealth.svelte';
	import OverviewSeverity from '$lib/components/overview/OverviewSeverity.svelte';
	import OverviewSignatures from '$lib/components/overview/OverviewSignatures.svelte';
	import OverviewSources from '$lib/components/overview/OverviewSources.svelte';
	import OverviewTargets from '$lib/components/overview/OverviewTargets.svelte';
	import OverviewTraffic from '$lib/components/overview/OverviewTraffic.svelte';
	import OverviewTrend from '$lib/components/overview/OverviewTrend.svelte';
	import {
		bucketLabel,
		formatDashboardTime
	} from '$lib/dashboard/format';
	import {
		dashboardAlertsSearch,
		withDestPortFilter,
		withEventTypeFilter,
		withSankeyNodeFilter,
		withSignatureFilter,
		withSourceFilter,
		withTargetFilter
	} from '$lib/dashboard/links';
	import {
		buildDashboardWindowQuery,
		cloneAlertFilters,
		dashboardFilterKey,
		emptyAlertFilters,
		hasExplicitDashboardRange,
		normalizeAlertFilters,
		parseDashboardSearch,
		parseOverviewWindow,
		serializeDashboardFilters,
		serializeDashboardSearch,
		validateAlertFilters,
		type AlertFilters,
		type DashboardViewMode
	} from '$lib/dashboard/params';
	import { removeAlertFilterChip, type AlertFilterChipKey } from '$lib/overview/filters';
	import { displayRuleApiError } from '$lib/rules/format';
	import {
		OVERVIEW_AUTO_REFRESH_MS,
		autoRefreshResetKey,
		shouldAutoRefreshTick
	} from '$lib/overview/requests';
	import type { OverviewTimelineData } from '$lib/overview/timeline';
	import type { OverviewWindowPreset } from '$lib/overview/window';

	const alertsBase = resolve('/alerts');

	// --- URL-driven view state -------------------------------------------------
	let preset = $state<OverviewWindowPreset>('24h');
	let viewMode = $state<DashboardViewMode>('overview');
	let filters = $state<AlertFilters>(emptyAlertFilters());
	let filterError = $state<string | null>(null);
	let lastLoadedMode: DashboardViewMode | null = null;
	let lastLoadedFilterKey: string | null = null;
	let lastLoadedPreset: OverviewWindowPreset | null = null;
	let lastSearch: string | null = null;

	// --- Overview data ---------------------------------------------------------
	let overview = $state<OverviewData | null>(null);
	let overviewLoading = $state(true);
	let overviewRefreshing = $state(false);
	let overviewError = $state<string | null>(null);
	let overviewLoadedAt = $state<string | null>(null);
	let overviewLoadedPreset = $state<OverviewWindowPreset | null>(null);
	let overviewRequestId = 0;

	// --- Filtered view data ----------------------------------------------------
	let dashboard = $state<DashboardData | null>(null);
	let filteredLoading = $state(true);
	let filteredRefreshing = $state(false);
	let filteredError = $state<string | null>(null);
	let filteredLoadedAt = $state<string | null>(null);
	let filterRequestId = 0;

	// --- Independent side modules ---------------------------------------------
	let rules = $state<RulesStatus | null>(null);
	let rulesLoading = $state(true);
	let rulesError = $state<string | null>(null);
	let rulesRequestId = 0;

	let sensor = $state<Sensor | null>(null);
	let sensorLoading = $state(true);
	let sensorError = $state<string | null>(null);
	let sensorRequestId = 0;

	let autoRefresh = $state(true);
	let refreshNonce = $state(0);

	let activeWindow = $derived(
		viewMode === 'overview'
			? (overview?.window ?? null)
			: (dashboard?.window ?? null)
	);
	let customRange = $derived(
		viewMode === 'filtered' && hasExplicitDashboardRange(filters)
	);
	let autoRefreshKey = $derived(
		autoRefreshResetKey({
			viewMode,
			preset,
			filterKey: viewMode === 'filtered' ? serializeDashboardFilters(filters).toString() : '',
			manualNonce: refreshNonce
		})
	);
	let timelineData = $derived<OverviewTimelineData | null>(
		viewMode === 'overview' && overview
			? {
					alertsTrend: overview.alerts.trend,
					trafficTrend: overview.traffic.trend,
					from: overview.window.from,
					to: overview.window.to,
					bucketSeconds: overview.window.bucket_seconds
				}
			: null
	);
	let activeLoading = $derived(viewMode === 'overview' ? overviewLoading : filteredLoading);
	let activeRefreshing = $derived(viewMode === 'overview' ? overviewRefreshing : filteredRefreshing);
	let windowAlertsHref = $derived.by(() => {
		if (viewMode === 'filtered' && dashboard) {
			const search = dashboardAlertsSearch(filters, dashboard.window);
			return `${alertsBase}${search ? `?${search}` : ''}`;
		}
		return alertsBase;
	});
	let compromisedOverviewHref = $derived.by(() => {
		if (!overview) return alertsBase;
		const search = dashboardAlertsSearch(
			{ ...emptyAlertFilters(), host_compromised: true },
			overview.window
		);
		return `${alertsBase}${search ? `?${search}` : ''}`;
	});
	let compromisedWorkbenchHref = $derived.by(() => {
		if (!dashboard) return alertsBase;
		const search = dashboardAlertsSearch(
			{ ...cloneAlertFilters(filters), host_compromised: true },
			dashboard.window
		);
		return `${alertsBase}${search ? `?${search}` : ''}`;
	});

	function loadRules(): void {
		const current = nextRequestTicket(rulesRequestId);
		rulesRequestId = current;
		if (!rules) rulesLoading = true;
		rulesError = null;
		void getRulesStatus()
			.then((result) => {
				if (!isLatestRequest(current, rulesRequestId)) return;
				rules = result;
			})
			.catch((caught: unknown) => {
				if (!isLatestRequest(current, rulesRequestId)) return;
				rulesError = displayRuleApiError(
					caught,
					'规则状态加载失败，请检查服务状态或联系管理员'
				);
			})
			.finally(() => {
				if (shouldClearLoading(current, rulesRequestId)) rulesLoading = false;
			});
	}

	function loadSensor(): void {
		const current = nextRequestTicket(sensorRequestId);
		sensorRequestId = current;
		if (!sensor) sensorLoading = true;
		sensorError = null;
		void getSensor()
			.then((result) => {
				if (!isLatestRequest(current, sensorRequestId)) return;
				sensor = result;
			})
			.catch((caught: unknown) => {
				if (!isLatestRequest(current, sensorRequestId)) return;
				sensorError = displayRuleApiError(
					caught,
					'传感器状态加载失败，请检查服务状态或联系管理员'
				);
			})
			.finally(() => {
				if (shouldClearLoading(current, sensorRequestId)) sensorLoading = false;
			});
	}

	async function loadOverview(
		targetPreset: OverviewWindowPreset,
		options: { resetData?: boolean } = {}
	): Promise<void> {
		const current = nextRequestTicket(overviewRequestId);
		overviewRequestId = current;
		const reset = options.resetData ?? false;
		if (reset) {
			overview = null;
			overviewLoadedAt = null;
			overviewLoadedPreset = null;
			overviewLoading = true;
			overviewRefreshing = false;
		} else if (overview) {
			overviewRefreshing = true;
		} else {
			overviewLoading = true;
		}
		overviewError = null;
		try {
			const result = await listOverview({ window: targetPreset });
			if (!isLatestRequest(current, overviewRequestId)) return;
			overview = result;
			overviewLoadedPreset = parseOverviewWindow(result.window.preset);
			overviewLoadedAt = new Date().toISOString();
		} catch (caught) {
			if (!isLatestRequest(current, overviewRequestId)) return;
			overviewError = describeApiError(caught);
		} finally {
			if (shouldClearLoading(current, overviewRequestId)) {
				overviewLoading = false;
				overviewRefreshing = false;
			}
		}
	}

	async function loadFiltered(
		active: AlertFilters,
		targetPreset: OverviewWindowPreset,
		options: { resetData?: boolean } = {}
	): Promise<void> {
		const current = nextRequestTicket(filterRequestId);
		filterRequestId = current;
		const reset = options.resetData ?? false;
		if (reset) {
			dashboard = null;
			filteredLoadedAt = null;
			filteredLoading = true;
			filteredRefreshing = false;
		} else if (dashboard) {
			filteredRefreshing = true;
		} else {
			filteredLoading = true;
		}
		filteredError = null;
		try {
			const result = await listDashboard(buildDashboardWindowQuery(active, targetPreset));
			if (!isLatestRequest(current, filterRequestId)) return;
			dashboard = result;
			filteredLoadedAt = new Date().toISOString();
		} catch (caught) {
			if (!isLatestRequest(current, filterRequestId)) return;
			filteredError = describeApiError(caught);
		} finally {
			if (shouldClearLoading(current, filterRequestId)) {
				filteredLoading = false;
				filteredRefreshing = false;
			}
		}
	}

	function syncFromUrl(search: string): void {
		const parsed = parseDashboardSearch(search);
		preset = parsed.window;
		viewMode = parsed.mode;
		filters = cloneAlertFilters(parsed.filters);
		filterError = parsed.validationError;

		if (parsed.mode === 'filtered') {
			if (parsed.validationError) {
				// Invalidate in-flight responses so they cannot overwrite the error state.
				filterRequestId = nextRequestTicket(filterRequestId);
				dashboard = null;
				filteredLoading = false;
				filteredRefreshing = false;
				filteredError = null;
				filteredLoadedAt = null;
				lastLoadedMode = 'filtered';
				lastLoadedFilterKey = null;
				lastLoadedPreset = null;
				return;
			}
			const key = dashboardFilterKey(parsed.filters, parsed.window);
			if (lastLoadedMode === 'filtered' && lastLoadedFilterKey === key) return;
			lastLoadedMode = 'filtered';
			lastLoadedFilterKey = key;
			lastLoadedPreset = null;
			void loadFiltered(parsed.filters, parsed.window, { resetData: true });
			return;
		}

		if (lastLoadedMode === 'overview' && lastLoadedPreset === parsed.window) return;
		const resetOverview = overview !== null && overviewLoadedPreset !== parsed.window;
		lastLoadedMode = 'overview';
		lastLoadedPreset = parsed.window;
		lastLoadedFilterKey = null;
		void loadOverview(parsed.window, { resetData: resetOverview });
	}

	$effect(() => {
		const search = page.url.search;
		if (search === lastSearch) return;
		lastSearch = search;
		syncFromUrl(search);
	});

	function writeUrl(nextFilters: AlertFilters, nextPreset: OverviewWindowPreset): void {
		const search = serializeDashboardSearch(nextFilters, nextPreset).toString();
		const currentSearch = page.url.search.startsWith('?')
			? page.url.search.slice(1)
			: page.url.search;
		if (search === currentSearch) return;
		const target = `${resolve('/dashboard')}${search ? `?${search}` : ''}${page.url.hash}`;
		// `$app/navigation`'s replaceState does not update `page.url` and writes
		// the previous URL into history.state, breaking back/forward. A
		// client-side `goto` with replaceState keeps page.url and history in
		// sync; the URL-sync effect observes the new search and loads once.
		// The query string is dynamic; the route path itself is resolved above.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current filters intact.
		});
	}

	function applyClickFilters(next: AlertFilters): void {
		const normalized = normalizeAlertFilters(cloneAlertFilters(next));
		const invalid = validateAlertFilters(normalized);
		if (invalid) {
			filterError = invalid;
			return;
		}
		writeUrl(normalized, preset);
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

	function applySignatureClick(signatureId: number): void {
		applyClickFilters(withSignatureFilter(filters, signatureId));
	}

	function applyPortClick(port: number): void {
		applyClickFilters(withDestPortFilter(filters, port));
	}

	function applySankeyNode(node: { kind: string; id: string }): void {
		const next = withSankeyNodeFilter(filters, node);
		if (next) applyClickFilters(next);
	}

	function removeChip(key: AlertFilterChipKey): void {
		applyClickFilters(removeAlertFilterChip(filters, key));
	}

	function resetFilters(): void {
		filterError = null;
		writeUrl(emptyAlertFilters(), preset);
	}

	function setPreset(next: OverviewWindowPreset): void {
		if (next === preset) return;
		writeUrl(filters, next);
	}

	function refreshActive(): void {
		if (filterError) return;
		if (viewMode === 'overview') void loadOverview(preset);
		else void loadFiltered(filters, preset);
		loadRules();
		loadSensor();
	}

	function manualRefresh(): void {
		if (filterError) return;
		refreshNonce = nextRequestTicket(refreshNonce);
		refreshActive();
	}

	function navigateTo(target: string): void {
		// The route path is resolved via resolve('/alerts'); only the query is dynamic.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target);
	}

	function openOverviewAlert(alertId: string): void {
		if (!overview) {
			navigateTo(alertsBase);
			return;
		}
		const search = dashboardAlertsSearch(emptyAlertFilters(), overview.window, { alertId });
		navigateTo(`${alertsBase}${search ? `?${search}` : ''}`);
	}

	function openFilteredAlert(alertId: string): void {
		if (!dashboard) {
			navigateTo(alertsBase);
			return;
		}
		const search = dashboardAlertsSearch(filters, dashboard.window, { alertId });
		navigateTo(`${alertsBase}${search ? `?${search}` : ''}`);
	}

	$effect(() => {
		if (!autoRefresh) return;
		// Restart the 60s countdown when the view, window, filters or a manual refresh change.
		void autoRefreshKey;
		const timer = setInterval(() => {
			if (typeof document === 'undefined') return;
			const inFlight = activeLoading || activeRefreshing;
			if (
				!shouldAutoRefreshTick({
					autoRefresh,
					visibilityState: document.visibilityState,
					inFlight
				})
			) {
				return;
			}
			refreshActive();
		}, OVERVIEW_AUTO_REFRESH_MS);
		return () => clearInterval(timer);
	});

	onMount(() => {
		loadRules();
		loadSensor();
		return () => {
			overviewRequestId = nextRequestTicket(overviewRequestId);
			filterRequestId = nextRequestTicket(filterRequestId);
			rulesRequestId = nextRequestTicket(rulesRequestId);
			sensorRequestId = nextRequestTicket(sensorRequestId);
		};
	});
</script>

<svelte:head>
	<title>总览 · Sentinel</title>
</svelte:head>

<div class="min-w-0 space-y-3">
	<OverviewHeader
		{preset}
		windowRange={activeWindow}
		loading={activeLoading}
		refreshing={activeRefreshing}
		refreshDisabled={filterError !== null}
		{customRange}
		{autoRefresh}
		{sensor}
		{sensorLoading}
		{sensorError}
		onPresetChange={setPreset}
		onRefresh={manualRefresh}
		onToggleAuto={() => (autoRefresh = !autoRefresh)}
		timeline={timelineData}
	/>

	{#if viewMode === 'filtered'}
		<OverviewFilterBar
			{filters}
			{preset}
			onRemove={removeChip}
			onReset={resetFilters}
			onViewAlerts={() => navigateTo(windowAlertsHref)}
		/>

		{#if filterError}
			<div
				class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
				role="alert"
			>
				<p class="font-medium">筛选条件无效</p>
				<p class="mt-1 break-words text-[12px]">{filterError}</p>
				<button type="button" class="btn btn-md btn-secondary mt-3" onclick={resetFilters}>
					清除筛选并重试
				</button>
			</div>
		{:else if filteredLoading && !dashboard}
			<div class="space-y-3" aria-busy="true">
				<div class="grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-5">
					{#each [0, 1, 2, 3, 4] as slot (slot)}
						<div
							data-slot={slot}
							class="h-24 animate-pulse border border-line bg-sunken"
						></div>
					{/each}
				</div>
				<div class="h-72 animate-pulse border border-line bg-sunken"></div>
				<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
					<div class="h-56 animate-pulse border border-line bg-sunken lg:col-span-7"></div>
					<div class="h-56 animate-pulse border border-line bg-sunken lg:col-span-5"></div>
				</div>
				<p class="text-[12px] text-ink-3">正在加载筛选视图…</p>
			</div>
		{:else if filteredError && !dashboard}
			<div
				class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
				role="alert"
			>
				<p class="font-medium">筛选数据加载失败</p>
				<p class="mt-1 break-words text-[12px]">{filteredError}</p>
				<button type="button" class="btn btn-md btn-secondary mt-3" onclick={manualRefresh}>
					重试
				</button>
			</div>
		{:else if dashboard}
			{#if filteredError}
				<div
					class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
					role="alert"
				>
					<span class="font-medium">刷新失败（保留上次数据）：</span>{filteredError}
					<button type="button" class="btn btn-sm btn-secondary ml-2" onclick={manualRefresh}>
						重试
					</button>
				</div>
			{/if}

			<div
				class="panel flex flex-wrap items-center gap-y-1 px-3 py-2 text-[12px] leading-snug text-ink-3"
			>
				<span class="border-l border-line px-2.5 first:border-l-0 first:pl-0">
					有效窗口（北京时间）：
					<span class="num text-ink-2">
						{formatDashboardTime(dashboard.window.from)} – {formatDashboardTime(
							dashboard.window.to
						)}
					</span>
				</span>
				<span class="border-l border-line px-2.5">
					趋势粒度：
					<span class="font-medium text-ink-2">
						{bucketLabel(dashboard.window.bucket_seconds)}
					</span>
					<span class="num text-ink-3">（{dashboard.window.bucket_seconds} 秒）</span>
				</span>
				<span class="border-l border-line px-2.5">
					环比对照：
					<span class="num text-ink-2">
						{formatDashboardTime(dashboard.window.previous_from)} – {formatDashboardTime(
							dashboard.window.previous_to
						)}
					</span>
				</span>
				{#if filteredLoadedAt}
					<span class="border-l border-line px-2.5">
						查询于 <span class="num text-ink-2">{formatDashboardTime(filteredLoadedAt)}</span>
					</span>
				{/if}
				<span class="border-l border-line px-2.5 last:pr-0">时间均为北京时间（UTC+8）</span>
			</div>

			<DashboardWorkbench workbench={dashboard.workbench} compromisedHref={compromisedWorkbenchHref} />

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
				onOpenAlert={openFilteredAlert}
			/>

			<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
				<div class="min-w-0 lg:col-span-4">
					<OverviewRules
						status={rules}
						loading={rulesLoading}
						error={rulesError}
						onRetry={loadRules}
					/>
				</div>
				<div class="min-w-0 lg:col-span-8">
					<OverviewSensorHealth
						{sensor}
						loading={sensorLoading}
						error={sensorError}
						onRetry={loadSensor}
					/>
				</div>
			</div>
		{:else}
			<div class="panel p-8 text-center text-[12px] text-ink-3">
				暂无可展示的统计数据
			</div>
		{/if}
	{:else if overviewError && !overview}
		<div
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">总览数据加载失败</p>
			<p class="mt-1 break-words text-[12px]">{overviewError}</p>
			<button type="button" class="btn btn-md btn-secondary mt-3" onclick={manualRefresh}>
				重试
			</button>
		</div>
	{:else if overview}
		{#if overviewError}
			<div
				class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
				role="alert"
			>
				<span class="font-medium">刷新失败（保留上次数据）：</span>{overviewError}
				<button type="button" class="btn btn-sm btn-secondary ml-2" onclick={manualRefresh}>
					重试
				</button>
			</div>
		{/if}

		<OverviewKpi alerts={overview.alerts} compromisedHref={compromisedOverviewHref} />

		<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
			<div class="min-w-0 lg:col-span-8">
				<OverviewTrend
					trend={overview.alerts.trend}
					bucketSeconds={overview.window.bucket_seconds}
				/>
			</div>
			<div class="min-w-0 lg:col-span-4">
				<OverviewSeverity alerts={overview.alerts} />
			</div>
		</div>

		<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
			<div class="min-w-0 lg:col-span-7">
				<DashboardSankey
					title="攻击关系"
					data={overview.alerts.sankey}
					onEventTypeClick={applyEventType}
					onNodeClick={applySankeyNode}
				/>
			</div>
			<div class="min-w-0 lg:col-span-5">
				<OverviewEventTypes
					items={overview.alerts.top_event_types}
					total={overview.alerts.total}
					activeEventType={filters.event_type}
					onSelect={applyEventType}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-12">
			<div class="min-w-0 lg:col-span-4">
				<OverviewSignatures
					items={overview.alerts.top_signatures}
					onSelect={applySignatureClick}
				/>
			</div>
			<div class="min-w-0 lg:col-span-4">
				<OverviewSources
					sources={overview.alerts.top_sources}
					onSourceClick={applySourceClick}
				/>
			</div>
			<div class="min-w-0 md:col-span-2 lg:col-span-4">
				<OverviewTargets
					targets={overview.alerts.top_targets}
					onTargetClick={applyTargetClick}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-12">
			<div class="min-w-0 lg:col-span-5">
				<OverviewTraffic traffic={overview.traffic} />
			</div>
			<div class="min-w-0 lg:col-span-4">
				<OverviewAppEvents events={overview.events} />
			</div>
			<div class="min-w-0 md:col-span-2 lg:col-span-3">
				<OverviewPorts
					ports={overview.alerts.top_ports}
					total={overview.alerts.total}
					onPortClick={applyPortClick}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
			<div class="min-w-0 lg:col-span-8">
				<OverviewRecentHigh
					events={overview.alerts.recent_high}
					onOpenAlert={openOverviewAlert}
				/>
			</div>
			<div class="min-w-0 lg:col-span-4">
				<OverviewRules
					status={rules}
					loading={rulesLoading}
					error={rulesError}
					onRetry={loadRules}
				/>
			</div>
		</div>

		<OverviewSensorHealth
			{sensor}
			loading={sensorLoading}
			error={sensorError}
			onRetry={loadSensor}
		/>

		{#if overviewLoadedAt}
			<p class="text-[11px] leading-snug text-ink-4">
				窗口数据查询于 <span class="num">{formatDashboardTime(overviewLoadedAt)}</span> · 自动刷新 {autoRefresh ? '开启（60s）' : '关闭'}
			</p>
		{/if}
	{:else if overviewLoading}
		<div class="space-y-3" aria-busy="true">
			<div class="grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-5">
				{#each [0, 1, 2, 3, 4] as slot (slot)}
					<div
						data-slot={slot}
						class="h-24 animate-pulse border border-line bg-sunken"
					></div>
				{/each}
			</div>
			<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
				<div class="h-64 animate-pulse border border-line bg-sunken lg:col-span-8"></div>
				<div class="h-64 animate-pulse border border-line bg-sunken lg:col-span-4"></div>
			</div>
			<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
				<div class="h-64 animate-pulse border border-line bg-sunken lg:col-span-7"></div>
				<div class="h-64 animate-pulse border border-line bg-sunken lg:col-span-5"></div>
			</div>
			<p class="text-[12px] text-ink-3">正在加载总览…</p>
		</div>
	{:else}
		<div class="panel p-8 text-center text-[12px] text-ink-3">暂无可展示的总览数据</div>
	{/if}
</div>
