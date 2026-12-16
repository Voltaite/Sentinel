<script lang="ts">
	import type { SourceRankItem, TargetRankItem } from '$lib/api/client';
	import {
		formatAssetGroup,
		formatDashboardTime,
		formatHostPort
	} from '$lib/dashboard/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		sources: SourceRankItem[];
		targets: TargetRankItem[];
		onSourceClick: (item: SourceRankItem) => void;
		onTargetClick: (item: TargetRankItem) => void;
	}

	let { sources, targets, onSourceClick, onTargetClick }: Props = $props();
</script>

<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
	<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">Top 10 威胁来源</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					按告警数排序 · 点击行写入 src_ip 筛选并联动所有模块
				</p>
			</div>
		</header>

		{#if sources.length > 0}
			<div class="overflow-hidden border-t border-slate-200">
				<div
					class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 sm:grid sm:grid-cols-[minmax(0,1fr)_64px_58px_128px] sm:items-center sm:gap-2"
					aria-hidden="true"
				>
					<span>源 IP</span>
					<span class="text-right">告警数</span>
					<span class="text-right">高危数</span>
					<span class="text-right">最后出现</span>
				</div>
				<ul class="divide-y divide-slate-100">
					{#each sources as item (item.src_ip)}
						<li>
							<button
								type="button"
								class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1 px-3 py-2 text-left text-xs transition-colors hover:bg-slate-50 sm:grid-cols-[minmax(0,1fr)_64px_58px_128px] sm:items-center sm:gap-2"
								title="按来源 IP {item.src_ip} 筛选（写入 src_ip，所有模块同步刷新）"
								onclick={() => onSourceClick(item)}
							>
								<span class="min-w-0">
									<span class="block text-[10px] text-slate-400 sm:hidden">源 IP</span>
									<span class="break-all font-mono text-[11px] text-slate-800">
										{item.src_ip}
									</span>
								</span>
								<span class="text-right sm:text-right">
									<span class="block text-[10px] text-slate-400 sm:hidden">告警数</span>
									<span class="font-mono tabular-nums text-slate-800">
										{formatNumber(item.alert_count)}
									</span>
								</span>
								<span class="text-[11px] sm:text-right">
									<span class="block text-[10px] text-slate-400 sm:hidden">高危数</span>
									<span class="font-mono tabular-nums text-red-600">
										{formatNumber(item.high_count)}
									</span>
								</span>
								<span class="font-mono text-[10px] text-slate-500 sm:text-right">
									<span class="block text-slate-400 sm:hidden">最后出现</span>
									{formatDashboardTime(item.last_seen)}
								</span>
							</button>
						</li>
					{/each}
				</ul>
			</div>
		{:else}
			<div class="border-t border-slate-100 px-3 py-8 text-center text-xs text-slate-500">
				当前窗口暂无来源排行
			</div>
		{/if}
	</section>

	<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">Top 10 受害目标</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					目标 IP:端口与资产组 · 点击行写入 dst_ip + dst_port 筛选并联动所有模块
				</p>
			</div>
		</header>

		{#if targets.length > 0}
			<div class="overflow-hidden border-t border-slate-200">
				<div
					class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 sm:grid sm:grid-cols-[minmax(0,1fr)_minmax(0,120px)_64px] sm:items-center sm:gap-2"
					aria-hidden="true"
				>
					<span>目标 IP:端口</span>
					<span>资产组</span>
					<span class="text-right">告警数</span>
				</div>
				<ul class="divide-y divide-slate-100">
					{#each targets as item (`${item.dst_ip}:${item.dst_port}`)}
						<li>
							<button
								type="button"
								class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1 px-3 py-2 text-left text-xs transition-colors hover:bg-slate-50 sm:grid-cols-[minmax(0,1fr)_minmax(0,120px)_64px] sm:items-center sm:gap-2"
								title="按目标 {formatHostPort(item.dst_ip, item.dst_port)} 筛选（写入 dst_ip 与 dst_port，所有模块同步刷新）"
								onclick={() => onTargetClick(item)}
							>
								<span class="min-w-0">
									<span class="block text-[10px] text-slate-400 sm:hidden">目标 IP:端口</span>
									<span class="break-all font-mono text-[11px] text-slate-800">
										{formatHostPort(item.dst_ip, item.dst_port)}
									</span>
								</span>
								<span class="text-[11px] text-slate-600">
									<span class="block text-[10px] text-slate-400 sm:hidden">资产组</span>
									<span class="break-words">{formatAssetGroup(item.asset_group)}</span>
								</span>
								<span class="text-right">
									<span class="block text-[10px] text-slate-400 sm:hidden">告警数</span>
									<span class="font-mono tabular-nums text-slate-800">
										{formatNumber(item.alert_count)}
									</span>
								</span>
							</button>
						</li>
					{/each}
				</ul>
			</div>
		{:else}
			<div class="border-t border-slate-100 px-3 py-8 text-center text-xs text-slate-500">
				当前窗口暂无受害目标排行
			</div>
		{/if}
	</section>
</div>
