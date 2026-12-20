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
	import { chartThemeStore } from '$lib/theme/theme';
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

<section class="panel min-w-0 overflow-hidden">
	<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">事件类型统计</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				点击行切换事件类型筛选；多选时点击已选类型会将其移除 · 环比对照上一等长窗口（change_rate 为 null 显示“—”）
			</p>
		</div>
		<span class="shrink-0 text-[12px] leading-snug text-ink-3">
			总计 <span class="num text-ink-2">{formatNumber(total)}</span>
		</span>
	</header>

	{#if eventTypes.length > 0 && total > 0}
		<div class="overflow-hidden border-t border-line">
			<div
				class="hidden h-8 border-b border-line bg-sunken px-3 text-[12px] font-medium text-ink-3 sm:grid sm:grid-cols-[minmax(0,1.6fr)_70px_58px_64px_64px_70px] sm:items-center sm:gap-2"
				aria-hidden="true"
			>
				<span>类型</span>
				<span class="text-right">数量</span>
				<span class="text-right">占比</span>
				<span class="text-right">高危数</span>
				<span class="text-right">处置率</span>
				<span class="text-right">环比</span>
			</div>
			<ul class="divide-y divide-line">
				{#each eventTypes as item (item.event_type)}
					<li>
						<button
							type="button"
							class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1 px-3 py-1.5 text-left text-[12px] transition-colors duration-150 sm:h-[34px] sm:grid-cols-[minmax(0,1.6fr)_70px_58px_64px_64px_70px] sm:items-center sm:gap-2 sm:py-0 {isActive(
								item.event_type
							)
								? 'bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]'
								: 'hover:bg-row-hover'}"
							aria-pressed={isActive(item.event_type)}
							title="{isActive(item.event_type) ? '从 event_type 筛选移除' : '加入 event_type 筛选'}：{eventTypeLabel(
								item.event_type
							)}"
							onclick={() => onSelectEventType(item.event_type)}
						>
							<span class="min-w-0 sm:col-auto">
								<span class="block text-[11px] text-ink-3 sm:hidden">类型</span>
								<span class="flex min-w-0 items-center gap-1.5">
									<span
										class="h-2 w-2 shrink-0"
										style="background-color: {eventTypeColor(item.event_type, $chartThemeStore)}"
									></span>
									<span class="truncate font-medium text-ink sm:font-normal">
										{eventTypeLabel(item.event_type)}
									</span>
								</span>
							</span>
							<span class="text-right text-ink">
								<span class="block text-[11px] text-ink-3 sm:hidden">数量</span>
								<span class="num">{formatNumber(item.alert_count)}</span>
							</span>
							<span class="text-right text-ink-2">
								<span class="block text-[11px] text-ink-3 sm:hidden">占比</span>
								<span class="num">{formatPercent(item.share)}</span>
							</span>
							<span class="text-right text-ink-2">
								<span class="block text-[11px] text-ink-3 sm:hidden">高危数</span>
								<span class="num">{formatNumber(item.high_count)}</span>
							</span>
							<span
								class="text-right text-ink-2"
								title="已处置 {formatNumber(item.handled_count)} / {formatNumber(
									item.alert_count
								)}"
							>
								<span class="block text-[11px] text-ink-3 sm:hidden">处置率</span>
								<span class="num">{formatPercent(item.handled_rate)}</span>
							</span>
							<span
								class="text-right"
								title="上一周期 {formatNumber(item.previous_count)} 条"
							>
								<span class="block text-[11px] text-ink-3 sm:hidden">环比</span>
								<span class="num {changeRateClass(item.change_rate)}">
									{formatChangeRate(item.change_rate)}
								</span>
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			当前窗口暂无事件类型统计
		</div>
	{/if}
</section>
