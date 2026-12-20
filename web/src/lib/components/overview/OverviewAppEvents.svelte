<script lang="ts">
	import type { OverviewEvents } from '$lib/api/client';
	import { appEventColumns } from '$lib/overview/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		events: OverviewEvents;
	}

	let { events }: Props = $props();

	let columns = $derived(appEventColumns(events));
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="应用层信号">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">应用层信号</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">DNS / TLS / HTTP 事件与 Top 3</p>
		</div>
	</header>

	<div class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
		{#each columns as column (column.key)}
			<div class="panel-sunken min-w-0 p-2">
				<div class="flex items-baseline justify-between gap-2">
					<span class="text-[12px] font-semibold text-ink">{column.title}</span>
					<span class="num text-[15px] leading-5 font-semibold text-ink">
						{formatNumber(column.data.count)}
					</span>
				</div>
				<p class="mt-0.5 text-[11px] leading-4 text-ink-3">{column.subtitle}</p>
				{#if column.data.count === 0}
					<p class="mt-2 text-[11px] leading-snug text-ink-4">未采集到记录</p>
				{:else if column.data.top.length === 0}
					<p class="mt-2 text-[11px] leading-snug text-ink-4">{column.emptyTop}</p>
				{:else}
					<ul class="mt-1.5 space-y-1">
						{#each column.data.top.slice(0, 3) as item (item.value)}
							<li class="flex min-w-0 items-center gap-2 text-[11px] leading-snug">
								<span class="num min-w-0 flex-1 truncate text-ink-2" title={item.value}>
									{item.value}
								</span>
								<span class="num shrink-0 text-ink-3">
									{formatNumber(item.count)}
								</span>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/each}
	</div>
</section>
