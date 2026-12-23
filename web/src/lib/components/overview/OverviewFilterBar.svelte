<script lang="ts">
	import type { AlertFilters } from '$lib/alerts/filters';
	import {
		describeAlertFilterChips,
		type AlertFilterChipKey
	} from '$lib/overview/filters';
	import type { OverviewWindowPreset } from '$lib/overview/window';

	interface Props {
		filters: AlertFilters;
		preset: OverviewWindowPreset;
		onRemove: (key: AlertFilterChipKey) => void;
		onReset: () => void;
		onViewAlerts: () => void;
	}

	let { filters, preset, onRemove, onReset, onViewAlerts }: Props = $props();

	let chips = $derived(describeAlertFilterChips(filters));
</script>

<section
	class="border border-line border-l-[3px] border-l-primary bg-surface px-3 py-2"
	aria-label="筛选视图"
	data-preset={preset}
>
	<div class="flex flex-wrap items-center gap-2">
		<span class="text-[12px] leading-snug font-semibold text-ink">筛选视图</span>
		{#if chips.length > 0}
			<ul class="flex min-w-0 flex-wrap items-center gap-1.5" aria-label="已应用筛选条件">
				{#each chips as chip (chip.key)}
					<li
						class="inline-flex h-6 max-w-full items-center gap-1 border border-primary-line bg-primary-tint px-1.5 text-[12px] leading-none text-primary"
					>
						<span class="min-w-0 truncate" title="{chip.label}：{chip.value}">
							{chip.label}：{chip.value}
						</span>
						<button
							type="button"
							class="inline-flex h-4 w-4 shrink-0 items-center justify-center text-[13px] leading-none text-primary hover:bg-primary hover:text-on-primary focus-visible:outline-primary"
							aria-label="移除筛选：{chip.label}"
							title="移除筛选：{chip.label}"
							onclick={() => onRemove(chip.key)}
						>
							×
						</button>
					</li>
				{/each}
			</ul>
		{:else}
			<span class="text-[12px] leading-snug text-ink-3">未解析到可显示的筛选条件</span>
		{/if}
		<div class="ml-auto flex flex-wrap items-center gap-2">
			<button type="button" class="btn btn-sm btn-secondary" onclick={onReset}>
				重置筛选
			</button>
			<button type="button" class="btn btn-sm btn-secondary" onclick={onViewAlerts}>
				在告警页查看当前筛选
			</button>
		</div>
	</div>
	<p class="mt-1.5 text-[12px] leading-snug text-ink-3">
		筛选视图仅展示可筛选的告警模块；全局流量、应用层信号、Top 目的端口与最近告警模块在总览中查看，清除筛选后回到总览。
	</p>
</section>
