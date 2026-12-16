<script lang="ts">
	import type { TrendPoint } from '$lib/api/client';
	import { buildTrendOption } from '$lib/dashboard/charts';
	import { bucketLabel } from '$lib/dashboard/format';
	import EChart from './EChart.svelte';

	interface Props {
		trend: TrendPoint[];
		bucketSeconds: number;
	}

	let { trend, bucketSeconds }: Props = $props();

	let option = $derived(buildTrendOption(trend, bucketSeconds));
	let hasData = $derived(
		trend.length > 0 && trend.some((point) => point.alert_count > 0 || point.high_count > 0)
	);
</script>

<section class="h-full rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">事件时间趋势</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				每个时间桶的告警总数与高危数（severity = 1）
			</p>
		</div>
		<span class="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] text-slate-500">
			粒度：{bucketLabel(bucketSeconds)}（{bucketSeconds}s）
		</span>
	</header>

	{#if hasData}
		<div class="mt-2 min-w-0">
			<EChart {option} heightClass="h-[240px]" ariaLabel="事件时间趋势图" />
		</div>
	{:else}
		<div class="mt-3 flex h-[240px] items-center justify-center rounded-md border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500">
			当前窗口暂无告警趋势数据
		</div>
	{/if}
</section>
