<script lang="ts">
	import type { OverviewPort } from '$lib/api/client';
	import { formatPercent } from '$lib/dashboard/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		ports: OverviewPort[];
		total: number;
		onPortClick: (port: number) => void;
	}

	let { ports, total, onPortClick }: Props = $props();

	let rows = $derived(
		ports.map((item) => ({
			...item,
			share:
				total > 0
					? Math.min(1, Math.max(0, item.count / total))
					: ports.reduce((sum, port) => sum + port.count, 0) > 0
						? item.count / ports.reduce((sum, port) => sum + port.count, 0)
						: 0
		}))
	);
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="Top 目的端口">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">Top 目的端口</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">按告警数 · 点击写入 dst_port 筛选</p>
		</div>
	</header>

	{#if rows.length === 0}
		<div class="mt-3 border-t border-line px-1 py-6 text-center text-[12px] text-ink-3">
			暂无端口数据
		</div>
	{:else}
		<ul class="mt-2 space-y-2">
			{#each rows as item (item.dest_port)}
				<li>
					<button
						type="button"
						class="block w-full min-w-0 text-left transition-colors duration-150 hover:bg-row-hover"
						title="按目的端口 {item.dest_port} 筛选（写入 dst_port，所有模块同步刷新）"
						onclick={() => onPortClick(item.dest_port)}
					>
						<div class="flex items-center gap-2 text-[12px] leading-snug">
							<span class="num font-medium text-ink">{item.dest_port}</span>
							<span class="num ml-auto text-ink">{formatNumber(item.count)}</span>
							<span class="num w-12 text-right text-[11px] text-ink-3">
								{formatPercent(item.share)}
							</span>
						</div>
						<div class="mt-1 h-1 w-full bg-line" aria-hidden="true">
							<div
								class="h-full bg-signal-amber"
								style="width: {item.share * 100}%"
							></div>
						</div>
					</button>
				</li>
			{/each}
		</ul>
	{/if}
</section>
