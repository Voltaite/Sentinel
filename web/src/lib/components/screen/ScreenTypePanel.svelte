<script lang="ts">
	import type { TypeDistributionItem } from '$lib/screen/aggregate';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		items: TypeDistributionItem[];
		total: number;
	}

	let { items, total }: Props = $props();

	let maxCount = $derived(Math.max(1, ...items.map((item) => item.count)));

	function barWidth(count: number): string {
		if (count <= 0) return '0%';
		return `${Math.max(4, (count / maxCount) * 100)}%`;
	}

	function percent(count: number): string {
		if (total <= 0) return '0%';
		return `${Math.round((count / total) * 100)}%`;
	}
</script>

<section class="sc-panel sc-type-panel" aria-label="攻击类型分布">
	<div class="sc-panel-head">
		<h2 class="sc-panel-title">攻击类型分布</h2>
		<span class="sc-panel-meta">前 {items.length} 项</span>
	</div>
	{#if items.length === 0}
		<p class="sc-empty">暂无类型数据</p>
	{:else}
		<div class="sc-type-list">
			{#each items as item (item.label)}
				<div class="sc-type-row">
					<div class="sc-type-line">
						<span class="sc-type-label" title={item.label}>{item.label}</span>
						<span class="sc-type-count">
							{formatNumber(item.count)} · {percent(item.count)}
						</span>
					</div>
					<div class="sc-type-track">
						<div class="sc-type-fill" style={`width: ${barWidth(item.count)}`}></div>
					</div>
				</div>
			{/each}
		</div>
	{/if}
</section>
