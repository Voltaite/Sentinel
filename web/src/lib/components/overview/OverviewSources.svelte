<script lang="ts">
	import type { SourceRankItem } from '$lib/api/client';
	import { formatDashboardTime } from '$lib/dashboard/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		sources: SourceRankItem[];
		onSourceClick: (item: SourceRankItem) => void;
	}

	let { sources, onSourceClick }: Props = $props();
</script>

<section class="ov-panel h-full min-w-0 overflow-hidden" aria-label="Top 威胁来源">
	<header class="flex flex-wrap items-start justify-between gap-2 p-3 pb-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">Top 威胁来源</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				按告警数排序 · 点击行写入 src_ip 筛选
			</p>
		</div>
	</header>

	{#if sources.length === 0}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			暂无来源
		</div>
	{:else}
		<ul class="divide-y divide-line border-t border-line">
			{#each sources as item (item.src_ip)}
				<li>
					<button
						type="button"
						class="grid w-full min-w-0 grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-x-3 gap-y-0.5 px-3 py-2 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover"
						title="按来源 IP {item.src_ip} 筛选（写入 src_ip，所有模块同步刷新）"
						onclick={() => onSourceClick(item)}
					>
						<span class="num min-w-0 truncate text-ink">{item.src_ip}</span>
						<span class="num text-right text-ink">{formatNumber(item.alert_count)}</span>
						<span class="num text-right text-[11px] text-danger">
						高 {formatNumber(item.high_count)}
						</span>
						<span class="col-span-3 num text-[11px] leading-snug text-ink-3">
							最后出现 {formatDashboardTime(item.last_seen)}
						</span>
					</button>
				</li>
			{/each}
		</ul>
	{/if}
</section>
