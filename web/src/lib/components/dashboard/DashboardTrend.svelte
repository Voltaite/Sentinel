<script lang="ts">
	import type { TrendPoint } from '$lib/api/client';
	import { buildTrendOption } from '$lib/dashboard/charts';
	import { bucketLabel } from '$lib/dashboard/format';
	import { chartThemeStore } from '$lib/theme/theme';
	import EChart from './EChart.svelte';

	interface Props {
		trend: TrendPoint[];
		bucketSeconds: number;
	}

	let { trend, bucketSeconds }: Props = $props();

	let option = $derived(buildTrendOption(trend, bucketSeconds, $chartThemeStore));
	let hasData = $derived(
		trend.length > 0 && trend.some((point) => point.alert_count > 0 || point.high_count > 0)
	);
</script>

<section class="panel h-full p-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">事件时间趋势</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				每个时间桶的告警总数与高危数（severity = 1）
			</p>
		</div>
		<span class="num shrink-0 text-[12px] leading-snug text-ink-3">
			粒度：{bucketLabel(bucketSeconds)}（{bucketSeconds}s）
		</span>
	</header>

	{#if hasData}
		<div class="mt-2 min-w-0">
			<EChart {option} heightClass="h-[240px]" ariaLabel="事件时间趋势图" />
		</div>
	{:else}
		<div
			class="mt-3 flex h-[240px] items-center justify-center border border-dashed border-line bg-sunken text-[12px] text-ink-3"
		>
			当前窗口暂无告警趋势数据
		</div>
	{/if}
</section>
