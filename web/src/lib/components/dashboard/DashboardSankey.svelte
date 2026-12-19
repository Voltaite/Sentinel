<script lang="ts">
	import type { SankeyData } from '$lib/api/client';
	import {
		buildSankeyOption,
		SANKEY_KIND_LEGEND,
		type ChartClickParams
	} from '$lib/dashboard/charts';
	import EChart from './EChart.svelte';

	interface Props {
		data: SankeyData;
		onEventTypeClick: (eventType: string) => void;
		onNodeClick: (node: { kind: string; id: string }) => void;
	}

	let { data, onEventTypeClick, onNodeClick }: Props = $props();

	let option = $derived(buildSankeyOption(data));
	let hasData = $derived(
		data.nodes.length > 0 && data.links.some((link) => link.value > 0)
	);

	function handleChartClick(params: ChartClickParams): void {
		if (params.dataType !== 'node') return;
		const data = params.data as
			| { kind?: string; eventType?: string; nodeId?: string; name?: string }
			| undefined;
		if (!data?.kind) return;
		if (data.kind === 'event_type' && data.eventType) {
			onEventTypeClick(data.eventType);
			return;
		}
		const id = data.nodeId ?? data.name;
		if (id) onNodeClick({ kind: data.kind, id });
	}
</script>

<section class="panel p-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">攻击关系 Sankey</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				威胁来源 → 事件类型 → 受害目标 → 资产组 · 点击节点写入筛选并联动所有模块
			</p>
			<p class="text-[12px] leading-snug text-ink-3">
				点击映射：来源→src_ip、目标→dst_ip（+dst_port）、资产组→asset_group、事件类型→切换/移除
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] leading-snug text-ink-3">
			{#each SANKEY_KIND_LEGEND as entry (entry.kind)}
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 shrink-0 rounded-sm" style="background-color: {entry.color}"></span>
					{entry.label}
				</span>
			{/each}
		</div>
	</header>

	{#if data.truncated}
		<p
			class="mt-2 rounded-sm border border-warn-line bg-warn-bg px-2.5 py-1.5 text-[12px] leading-snug text-warn"
			role="status"
		>
			关系超过 100 条，仅展示 Top 关系（sankey.truncated=true），其余关系未绘入。
		</p>
	{/if}

	{#if hasData}
		<div class="mt-2 min-w-0">
			<EChart
				{option}
				heightClass="h-[300px] sm:h-[380px]"
				ariaLabel="威胁来源到资产组的攻击关系桑基图"
				onClick={handleChartClick}
			/>
		</div>
		<p class="mt-1 text-[12px] leading-snug text-ink-3">
			节点超过 48 个时自动隐藏文字标签，悬停节点或连线查看详情。“未分组”节点没有对应筛选值，不可点击筛选。
		</p>
	{:else}
		<div
			class="mt-3 flex h-40 items-center justify-center rounded-sm border border-dashed border-line bg-sunken text-[12px] text-ink-3"
		>
			当前窗口没有可展示的攻击关系
		</div>
	{/if}
</section>
