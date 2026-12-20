<script lang="ts">
	import type { OverviewEventType } from '$lib/api/client';
	import { eventTypeLabel } from '$lib/alerts/format';
	import { eventTypeColor } from '$lib/dashboard/charts';
	import { formatPercent } from '$lib/dashboard/format';
	import { isEventTypeActive } from '$lib/dashboard/links';
	import { chartThemeStore } from '$lib/theme/theme';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		items: OverviewEventType[];
		total: number;
		activeEventType?: string;
		onSelect: (eventType: string) => void;
	}

	let { items, total, activeEventType = '', onSelect }: Props = $props();

	let rows = $derived(
		items.map((item) => {
			const share = Number.isFinite(item.share)
				? Math.min(1, Math.max(0, item.share))
				: total > 0
					? item.count / total
					: 0;
			return {
				...item,
				share,
				color: eventTypeColor(item.event_type, $chartThemeStore)
			};
		})
	);
	let empty = $derived(rows.length === 0 || total <= 0);

	function isActive(eventType: string): boolean {
		return isEventTypeActive(activeEventType, eventType);
	}
</script>

<section class="ov-panel h-full min-w-0 overflow-hidden" aria-label="事件类型分布">
	<header class="flex flex-wrap items-start justify-between gap-2 p-3 pb-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">事件类型分布</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				按告警数排序 · 点击行追加 event_type 筛选
			</p>
		</div>
		<span class="shrink-0 text-[12px] leading-snug text-ink-3">
			合计 <span class="num text-ink-2">{formatNumber(total)}</span>
		</span>
	</header>

	{#if empty}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			暂无事件
		</div>
	{:else}
		<ul class="divide-y divide-line border-t border-line">
			{#each rows as item (item.event_type)}
				<li>
					<button
						type="button"
						class="block w-full min-w-0 px-3 py-2 text-left text-[12px] transition-colors duration-150 {isActive(
							item.event_type
						)
							? 'bg-primary-tint'
							: 'hover:bg-row-hover'}"
						aria-pressed={isActive(item.event_type)}
						title="{isActive(item.event_type) ? '从 event_type 筛选移除' : '加入 event_type 筛选'}：{eventTypeLabel(
							item.event_type
						)}"
						onclick={() => onSelect(item.event_type)}
					>
						<div class="flex min-w-0 items-center gap-2">
							<span
								class="h-2 w-2 shrink-0"
								style="background-color: {item.color}"
								aria-hidden="true"
							></span>
							<span class="min-w-0 flex-1 truncate font-medium text-ink">
								{eventTypeLabel(item.event_type)}
							</span>
							<span class="num shrink-0 text-ink">{formatNumber(item.count)}</span>
							<span class="num w-12 shrink-0 text-right text-[11px] text-ink-3">
								{formatPercent(item.share)}
							</span>
						</div>
						<div class="mt-1 flex min-w-0 items-center gap-2">
							<div class="h-1 min-w-0 flex-1 bg-line" aria-hidden="true">
								<div
									class="h-full"
									style="width: {item.share * 100}%; background-color: {item.color}"
								></div>
							</div>
							<span class="shrink-0 text-[11px] text-ink-3">
								高危 <span
									class="num {item.high_count > 0 ? 'text-danger' : 'text-ink-4'}"
								>
									{formatNumber(item.high_count)}
								</span>
							</span>
						</div>
					</button>
				</li>
			{/each}
		</ul>
	{/if}
</section>
