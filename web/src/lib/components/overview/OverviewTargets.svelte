<script lang="ts">
	import type { TargetRankItem } from '$lib/api/client';
	import { formatAssetGroup, formatHostPort } from '$lib/dashboard/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		targets: TargetRankItem[];
		onTargetClick: (item: TargetRankItem) => void;
	}

	let { targets, onTargetClick }: Props = $props();
</script>

<section class="ov-panel h-full min-w-0 overflow-hidden" aria-label="Top 受害目标">
	<header class="flex flex-wrap items-start justify-between gap-2 p-3 pb-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">Top 受害目标</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				目标 IP:端口与资产组 · 点击行写入 dst_ip + dst_port 筛选
			</p>
		</div>
	</header>

	{#if targets.length === 0}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			暂无目标
		</div>
	{:else}
		<ul class="divide-y divide-line border-t border-line">
			{#each targets as item (`${item.dst_ip}:${item.dst_port}`)}
				<li>
					<button
						type="button"
						class="grid w-full min-w-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-0.5 px-3 py-2 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover"
						title="按目标 {formatHostPort(item.dst_ip, item.dst_port)} 筛选（写入 dst_ip 与 dst_port，所有模块同步刷新）"
						onclick={() => onTargetClick(item)}
					>
						<span class="num min-w-0 truncate text-ink">
							{formatHostPort(item.dst_ip, item.dst_port)}
						</span>
						<span class="num text-right text-ink">
							{formatNumber(item.alert_count)}
						</span>
						<span class="col-span-2 min-w-0 truncate text-[11px] leading-snug text-ink-3">
							资产组 {formatAssetGroup(item.asset_group)}
						</span>
					</button>
				</li>
			{/each}
		</ul>
	{/if}
</section>
