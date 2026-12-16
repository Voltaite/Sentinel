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

<section class="rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">攻击关系 Sankey</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				威胁来源 → 事件类型 → 受害目标 → 资产组 · 点击来源/目标/资产组节点写入 src_ip / dst_ip(+dst_port) / asset_group 筛选；点击事件类型节点切换 event_type（已选则移除）
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-600">
			{#each SANKEY_KIND_LEGEND as entry (entry.kind)}
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 rounded-sm" style="background-color: {entry.color}"></span>
					{entry.label}
				</span>
			{/each}
		</div>
	</header>

	{#if data.truncated}
		<p
			class="mt-2 rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs text-amber-800"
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
		<p class="mt-1 text-[10px] text-slate-400">
			节点超过 48 个时自动隐藏文字标签，悬停节点或连线查看详情。点击来源/目标/资产组节点写入对应筛选并联动所有模块；“未分组”节点没有对应筛选值，不可点击筛选。
		</p>
	{:else}
		<div class="mt-3 flex h-40 items-center justify-center rounded-md border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500">
			当前窗口没有可展示的攻击关系
		</div>
	{/if}
</section>
