<script lang="ts">
	import type { OverviewTrendPoint } from '$lib/api/client';
	import EChart from '$lib/components/dashboard/EChart.svelte';
	import { bucketLabel } from '$lib/dashboard/format';
	import { buildOverviewTrendOption, OVERVIEW_SEVERITY_SERIES } from '$lib/overview/charts';
	import { summarizeOverviewTrend, trendHasUnknownSeverity } from '$lib/overview/format';
	import { chartThemeStore } from '$lib/theme/theme';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		trend: OverviewTrendPoint[];
		bucketSeconds: number;
	}

	let { trend, bucketSeconds }: Props = $props();

	let option = $derived(buildOverviewTrendOption(trend, bucketSeconds, $chartThemeStore));
	let summary = $derived(summarizeOverviewTrend(trend));
	let hasUnknownSeverity = $derived(trendHasUnknownSeverity(trend));
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="告警趋势">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">告警趋势</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				按时间桶堆叠 sev1–sev4 · 北京时间（UTC+8）
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] leading-snug text-ink-3">
			<span class="num">
				合计 {formatNumber(summary.total)} · 峰值 {formatNumber(summary.peak)}
			</span>
			<span class="num">{bucketLabel(bucketSeconds)} / 桶</span>
		</div>
	</header>

	{#if summary.hasAlerts}
		<div class="mt-2 min-w-0">
			<EChart {option} heightClass="h-[240px]" ariaLabel="告警趋势堆叠柱状图" />
		</div>
	{:else}
		<div
			class="mt-2 flex h-[240px] items-center justify-center border border-dashed border-line bg-sunken text-[12px] text-ink-3"
		>
			窗口内没有告警，监听运行中
		</div>
	{/if}

	{#if hasUnknownSeverity}
		<p class="mt-1 text-[11px] leading-snug text-ink-4">
			部分告警级别不在 sev1–sev4 内，仅计入总数，未显示在堆叠柱中。
		</p>
	{/if}

	<ul
		class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] leading-snug text-ink-3"
		aria-label="趋势图例"
	>
		{#each OVERVIEW_SEVERITY_SERIES as series (series.severity)}
			<li class="inline-flex items-center gap-1">
				<span
					class="h-2 w-2 shrink-0"
					style="background-color: var(--color-sev{series.severity}-signal)"
				></span>
				{series.name}
			</li>
		{/each}
	</ul>
</section>
