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
	import { chartThemeStore } from '$lib/theme/theme';
	import { formatNumber } from '$lib/utils/format';
	import EChart from './EChart.svelte';

	interface Props {
		eventTypes: EventTypeStats[];
		total: number;
		activeEventType: string;
		onSelectEventType: (eventType: string) => void;
	}

	let { eventTypes, total, activeEventType, onSelectEventType }: Props = $props();

	let option = $derived(buildDistributionOption(eventTypes, total, $chartThemeStore));
	let hasData = $derived(total > 0 && eventTypes.length > 0);

	function isActive(eventType: string): boolean {
		return isEventTypeActive(activeEventType, eventType);
	}

	function handleChartClick(params: ChartClickParams): void {
		const data = params.data as { eventType?: string } | undefined;
		if (data?.eventType) onSelectEventType(data.eventType);
	}
</script>

<section class="panel h-full p-3">
	<header>
		<h2 class="text-[13px] leading-[18px] font-semibold text-ink">事件类型分布</h2>
		<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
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
				<div class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-0.5">
					<span class="text-[13px] leading-snug text-ink-3">告警总数</span>
					<span class="font-mono text-[20px] leading-[26px] font-semibold tabular-nums text-ink">
						{formatNumber(total)}
					</span>
				</div>
			</div>
			<ul class="min-w-0">
				{#each eventTypes as item (item.event_type)}
					<li>
						<button
							type="button"
							class="flex h-7 w-full min-w-0 items-center gap-1.5 px-1.5 text-left text-[12px] transition-colors duration-150 {isActive(
								item.event_type
							)
								? 'bg-primary-tint text-primary ring-1 ring-primary-line ring-inset'
								: 'text-ink-2 hover:bg-sunken'}"
							title={isActive(item.event_type) ? '从 event_type 筛选移除该类型' : '将该类型加入 event_type 筛选'}
							aria-pressed={isActive(item.event_type)}
							onclick={() => onSelectEventType(item.event_type)}
						>
							<span
								class="h-2 w-2 shrink-0"
								style="background-color: {eventTypeColor(item.event_type, $chartThemeStore)}"
							></span>
							<span class="min-w-0 flex-1 truncate">{eventTypeLabel(item.event_type)}</span>
							<span class="shrink-0 font-mono text-[12px] tabular-nums text-ink-2">
								{formatNumber(item.alert_count)}
							</span>
							<span class="w-11 shrink-0 text-right font-mono text-[11px] tabular-nums text-ink-3">
								{formatPercent(item.share)}
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<div
			class="mt-3 flex h-[220px] items-center justify-center border border-dashed border-line bg-sunken text-[12px] text-ink-3"
		>
			当前窗口暂无事件类型分布
		</div>
	{/if}
</section>
