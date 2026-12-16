<script lang="ts">
	import type { EventTypeStats } from '$lib/api/client';
	import { eventTypeLabel } from '$lib/alerts/format';
	import { eventTypeColor } from '$lib/dashboard/charts';
	import {
		changeRateClass,
		formatChangeRate,
		formatPercent
	} from '$lib/dashboard/format';
	import { isEventTypeActive } from '$lib/dashboard/links';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		eventTypes: EventTypeStats[];
		total: number;
		activeEventType: string;
		onSelectEventType: (eventType: string) => void;
	}

	let { eventTypes, total, activeEventType, onSelectEventType }: Props = $props();

	function isActive(eventType: string): boolean {
		return isEventTypeActive(activeEventType, eventType);
	}
</script>

<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">事件类型统计</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				点击行切换事件类型筛选；多选时点击已选类型会将其移除 · 环比对照上一等长窗口（change_rate 为 null 显示“—”）
			</p>
		</div>
		<span class="text-[11px] text-slate-400">总计 {formatNumber(total)}</span>
	</header>

	{#if eventTypes.length > 0 && total > 0}
		<div class="overflow-hidden border-t border-slate-200">
			<div
				class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 sm:grid sm:grid-cols-[minmax(0,1.6fr)_70px_58px_64px_64px_70px] sm:items-center sm:gap-2"
				aria-hidden="true"
			>
				<span>类型</span>
				<span class="text-right">数量</span>
				<span class="text-right">占比</span>
				<span class="text-right">高危数</span>
				<span class="text-right">处置率</span>
				<span class="text-right">环比</span>
			</div>
			<ul class="divide-y divide-slate-100">
				{#each eventTypes as item (item.event_type)}
					<li>
						<button
							type="button"
							class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-left text-xs transition-colors sm:grid-cols-[minmax(0,1.6fr)_70px_58px_64px_64px_70px] sm:items-center sm:gap-2 {isActive(
								item.event_type
							)
								? 'bg-sky-50/80 ring-1 ring-inset ring-sky-100'
								: 'hover:bg-slate-50'}"
							aria-pressed={isActive(item.event_type)}
							title="{isActive(item.event_type) ? '从 event_type 筛选移除' : '加入 event_type 筛选'}：{eventTypeLabel(
								item.event_type
							)}"
							onclick={() => onSelectEventType(item.event_type)}
						>
							<span class="min-w-0 sm:col-auto">
								<span class="block text-[10px] text-slate-400 sm:hidden">类型</span>
								<span class="flex min-w-0 items-center gap-1.5">
									<span
										class="h-2 w-2 shrink-0 rounded-sm"
										style="background-color: {eventTypeColor(item.event_type)}"
									></span>
									<span class="truncate font-medium text-slate-800 sm:font-normal">
										{eventTypeLabel(item.event_type)}
									</span>
								</span>
							</span>
							<span class="text-right tabular-nums text-slate-800">
								<span class="block text-[10px] text-slate-400 sm:hidden">数量</span>
								<span class="font-mono">{formatNumber(item.alert_count)}</span>
							</span>
							<span class="text-[11px] text-slate-600 sm:text-right">
								<span class="block text-[10px] text-slate-400 sm:hidden">占比</span>
								<span class="font-mono tabular-nums">{formatPercent(item.share)}</span>
							</span>
							<span class="text-[11px] text-slate-600 sm:text-right">
								<span class="block text-[10px] text-slate-400 sm:hidden">高危数</span>
								<span class="font-mono tabular-nums">{formatNumber(item.high_count)}</span>
							</span>
							<span
								class="text-[11px] text-slate-600 sm:text-right"
								title="已处置 {formatNumber(item.handled_count)} / {formatNumber(
									item.alert_count
								)}"
							>
								<span class="block text-[10px] text-slate-400 sm:hidden">处置率</span>
								<span class="font-mono tabular-nums">{formatPercent(item.handled_rate)}</span>
							</span>
							<span
								class="text-[11px] sm:text-right"
								title="上一周期 {formatNumber(item.previous_count)} 条"
							>
								<span class="block text-[10px] text-slate-400 sm:hidden">环比</span>
								<span class="font-mono tabular-nums {changeRateClass(item.change_rate)}">
									{formatChangeRate(item.change_rate)}
								</span>
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<div class="border-t border-slate-100 px-3 py-8 text-center text-xs text-slate-500">
			当前窗口暂无事件类型统计
		</div>
	{/if}
</section>
