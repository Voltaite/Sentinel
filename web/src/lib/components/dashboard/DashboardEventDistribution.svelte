<script lang="ts">
	import type { EventTypeStats } from '$lib/api/client';
	import { eventTypeLabel } from '$lib/alerts/format';
	import {
		buildDistributionOption,
		eventTypeColor,
		type ChartClickParams
	} from '$lib/dashboard/charts';
	import { formatPercent } from '$lib/dashboard/format';
	import { isEventTypeActive } from '$lib/dashboard/links';
	import { formatNumber } from '$lib/utils/format';
	import EChart from './EChart.svelte';

	interface Props {
		eventTypes: EventTypeStats[];
		total: number;
		activeEventType: string;
		onSelectEventType: (eventType: string) => void;
	}

	let { eventTypes, total, activeEventType, onSelectEventType }: Props = $props();

	let option = $derived(buildDistributionOption(eventTypes, total));
	let hasData = $derived(total > 0 && eventTypes.length > 0);

	function isActive(eventType: string): boolean {
		return isEventTypeActive(activeEventType, eventType);
	}

	function handleChartClick(params: ChartClickParams): void {
		const data = params.data as { eventType?: string } | undefined;
		if (data?.eventType) onSelectEventType(data.eventType);
	}
</script>

<section class="h-full rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header>
		<h2 class="text-sm font-semibold text-slate-900">事件类型分布</h2>
		<p class="mt-0.5 text-[11px] text-slate-500">
			点击环图扇区或图例切换事件类型筛选；多选时点击已选类型会将其移除
		</p>
	</header>

	{#if hasData}
		<div class="mt-2 grid min-w-0 grid-cols-1 items-center gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
			<div class="relative min-w-0">
				<EChart
					{option}
					heightClass="h-[220px]"
					ariaLabel="事件类型分布环图"
					onClick={handleChartClick}
				/>
				<div class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
					<span class="text-[10px] text-slate-500">告警总数</span>
					<span class="text-lg font-semibold tabular-nums text-slate-900">
						{formatNumber(total)}
					</span>
				</div>
			</div>
			<ul class="min-w-0 space-y-0.5">
				{#each eventTypes as item (item.event_type)}
					<li>
						<button
							type="button"
							class="flex w-full min-w-0 items-center gap-1.5 rounded px-1.5 py-1 text-left text-xs transition-colors {isActive(
								item.event_type
							)
								? 'bg-sky-50 text-sky-800 ring-1 ring-sky-200'
								: 'text-slate-700 hover:bg-slate-50'}"
							title={isActive(item.event_type) ? '从 event_type 筛选移除该类型' : '将该类型加入 event_type 筛选'}
							aria-pressed={isActive(item.event_type)}
							onclick={() => onSelectEventType(item.event_type)}
						>
							<span
								class="h-2 w-2 shrink-0 rounded-sm"
								style="background-color: {eventTypeColor(item.event_type)}"
							></span>
							<span class="min-w-0 flex-1 truncate">{eventTypeLabel(item.event_type)}</span>
							<span class="shrink-0 font-mono text-[11px] tabular-nums text-slate-600">
								{formatNumber(item.alert_count)}
							</span>
							<span class="w-11 shrink-0 text-right font-mono text-[10px] tabular-nums text-slate-400">
								{formatPercent(item.share)}
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<div class="mt-3 flex h-[220px] items-center justify-center rounded-md border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500">
			当前窗口暂无事件类型分布
		</div>
	{/if}
</section>
