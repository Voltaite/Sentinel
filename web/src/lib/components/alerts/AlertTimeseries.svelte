<script lang="ts">
	import { untrack } from 'svelte';
	import { browser } from '$app/environment';

	import { describeApiError, getAlertTimeseries, type AlertTimeseriesPoint } from '$lib/api/client';
	import {
		ALERT_TIMESERIES_BUCKET_SECONDS,
		ALERT_TIMESERIES_RANGES,
		buildAlertTimeseriesOption,
		hasTimeseriesData,
		timeseriesRangeWindow
	} from '$lib/alerts/chart';
	import { buildAlertListQuery, type AlertFilters } from '$lib/alerts/filters';
	import EChart from '$lib/components/dashboard/EChart.svelte';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		filters: AlertFilters;
	}

	let { filters }: Props = $props();

	let days = $state<number>(7);
	let points = $state<AlertTimeseriesPoint[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let requestId = 0;

	// Time bounds come from the 7/15/30-day selector; every other active list
	// filter (including status) narrows the series.
	let queryKey = $derived.by(() => {
		const query = buildAlertListQuery(filters);
		delete query.from;
		delete query.to;
		return JSON.stringify(query);
	});
	let option = $derived(buildAlertTimeseriesOption(points, ALERT_TIMESERIES_BUCKET_SECONDS));
	let hasData = $derived(hasTimeseriesData(points));
	let total = $derived(points.reduce((sum, point) => sum + point.count, 0));

	async function load(): Promise<void> {
		const current = ++requestId;
		loading = true;
		error = null;
		const query = buildAlertListQuery(filters);
		delete query.from;
		delete query.to;
		try {
			const data = await getAlertTimeseries({
				...query,
				...timeseriesRangeWindow(days),
				bucket_seconds: ALERT_TIMESERIES_BUCKET_SECONDS
			});
			if (current !== requestId) return;
			points = data.items;
		} catch (err) {
			if (current !== requestId) return;
			points = [];
			error = describeApiError(err);
		} finally {
			if (current === requestId) loading = false;
		}
	}

	$effect(() => {
		if (!browser) return;
		// Track only the serialized non-time filters and the range selector.
		void queryKey;
		void days;
		untrack(() => {
			void load();
		});
	});
</script>

<section class="rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">告警时序</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				固定 5 分钟粒度，联动当前筛选；时间窗口由下方范围切换决定
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-1">
			{#each ALERT_TIMESERIES_RANGES as range (range.days)}
				<button
					type="button"
					class="rounded-md border px-2 py-1 text-[11px] font-medium transition-colors {days ===
					range.days
						? 'border-sky-300 bg-sky-50 text-sky-700'
						: 'border-slate-300 bg-white text-slate-600 hover:bg-slate-50'}"
					aria-pressed={days === range.days}
					onclick={() => {
						days = range.days;
					}}
				>
					{range.label}
				</button>
			{/each}
		</div>
	</header>

	{#if loading}
		<div
			class="mt-3 flex h-[220px] items-center justify-center rounded-md border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500"
		>
			正在加载告警趋势…
		</div>
	{:else if error}
		<div
			class="mt-3 flex h-[220px] flex-col items-center justify-center gap-2 rounded-md border border-red-200 bg-red-50 text-xs text-red-700"
			role="alert"
		>
			<span class="break-words px-4 text-center">告警趋势加载失败：{error}</span>
			<button
				type="button"
				class="rounded-md border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-100"
				onclick={() => void load()}
			>
				重试
			</button>
		</div>
	{:else if !hasData}
		<div
			class="mt-3 flex h-[220px] items-center justify-center rounded-md border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500"
		>
			当前时间范围暂无告警
		</div>
	{:else}
		<div class="mt-2 min-w-0">
			<EChart {option} heightClass="h-[220px]" ariaLabel="告警时序图" />
		</div>
		<p class="mt-1 text-[11px] text-slate-400">
			最近 {days} 天共 {formatNumber(total)} 条告警；图中包含告警总数与严重（severity = 1）数量
		</p>
	{/if}
</section>
