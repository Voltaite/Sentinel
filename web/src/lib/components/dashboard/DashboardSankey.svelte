<script lang="ts">
	import type { SankeyData } from '$lib/api/client';
	import {
		buildSankeyOption,
		sankeyKindLegend,
		type ChartClickParams
	} from '$lib/dashboard/charts';
	import { sankeyNodeDisplayLabel } from '$lib/dashboard/format';
	import {
		isOtherSankeyNode,
		isUngroupedSankeyNode,
		SANKEY_OTHER_LABEL
	} from '$lib/dashboard/links';
	import { chartThemeStore } from '$lib/theme/theme';
	import EChart from './EChart.svelte';

	interface Props {
		data: SankeyData;
		onEventTypeClick: (eventType: string) => void;
		onNodeClick: (node: { kind: string; id: string }) => void;
		title?: string;
	}

	let { data, onEventTypeClick, onNodeClick, title = '攻击关系' }: Props = $props();

	let option = $derived(buildSankeyOption(data, $chartThemeStore));
	let legend = $derived(sankeyKindLegend($chartThemeStore));
	let hasData = $derived(
		data.nodes.length > 0 && data.links.some((link) => link.value > 0)
	);
	let assetGroups = $derived(
		data.nodes
			.filter(
				(node) =>
					node.kind === 'asset_group' &&
					!isUngroupedSankeyNode(node) &&
					!isOtherSankeyNode(node)
			)
			.map((node) => ({ node, label: sankeyNodeDisplayLabel(node) }))
	);
	let hasOther = $derived(
		data.nodes.some((node) => isOtherSankeyNode(node))
	);

	function handleChartClick(params: ChartClickParams): void {
		if (params.dataType !== 'node') return;
		const data = params.data as
			| { kind?: string; eventType?: string; nodeId?: string; name?: string }
			| undefined;
		if (!data?.kind) return;
		const id = data.nodeId ?? data.name;
		if (id && isOtherSankeyNode({ kind: data.kind, id })) return;
		if (data.kind === 'event_type' && data.eventType) {
			onEventTypeClick(data.eventType);
			return;
		}
		if (id) onNodeClick({ kind: data.kind, id });
	}
</script>

<section class="panel h-full p-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">{title}</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				威胁来源 → 事件类型 → 受害目标 → 资产组 · 点击节点写入筛选并联动所有模块
			</p>
			<p class="text-[12px] leading-snug text-ink-3">
				点击映射：来源 → 来源 IP、目标 → 目标 IP 与目的端口、资产组 → 资产组、事件类型 → 切换/移除
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] leading-snug text-ink-3">
			{#each legend as entry (entry.kind)}
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 shrink-0" style="background-color: {entry.color}"></span>
					{entry.label}
				</span>
			{/each}
		</div>
	</header>

	{#if data.truncated}
		<p
			class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-1.5 text-[12px] leading-snug text-warn"
			role="status"
		>
			关系超过 500 条，仅展示前 500 条关系，其余关系未绘入。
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
			节点超过 48 个时自动隐藏文字标签，悬停节点或连线查看详情。“未分组”节点没有对应筛选值，不可点击筛选。{#if hasOther}每列仅展示流量前 8 个节点，其余合并为“{SANKEY_OTHER_LABEL}”，不可点击筛选。{/if}
		</p>
		{#if assetGroups.length > 0}
			<div class="mt-2 flex flex-wrap items-center gap-1.5" role="group" aria-label="按资产组下钻">
				<span class="text-[11px] leading-snug text-ink-3">按资产组下钻：</span>
				{#each assetGroups as group (group.node.id)}
					<button
						type="button"
						class="btn btn-sm border border-line-strong bg-surface px-2 text-[11px] text-ink-2 hover:bg-sunken"
						title="按资产组 {group.label} 筛选"
						onclick={() => onNodeClick({ kind: group.node.kind, id: group.node.id })}
					>
						{group.label}
					</button>
				{/each}
			</div>
		{/if}
	{:else}
		<div
			class="mt-3 flex h-40 items-center justify-center border border-dashed border-line bg-sunken text-[12px] text-ink-3"
		>
			当前窗口没有可展示的攻击关系
		</div>
	{/if}
</section>
