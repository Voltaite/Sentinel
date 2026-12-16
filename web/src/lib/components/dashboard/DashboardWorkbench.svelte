<script lang="ts">
	import type { DashboardWorkbench as Workbench } from '$lib/api/client';
	import { formatPercent, workbenchSummary } from '$lib/dashboard/format';
	import { formatNumber } from '$lib/utils/format';

	let { workbench }: { workbench: Workbench } = $props();

	let summary = $derived(workbenchSummary(workbench));
	let pendingShare = $derived(
		workbench.total_alerts > 0 ? workbench.pending_alerts / workbench.total_alerts : 0
	);
	let highShare = $derived(
		workbench.total_alerts > 0 ? workbench.high_alerts / workbench.total_alerts : 0
	);
</script>

<div class="space-y-2">
	<div class="grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4">
		<div class="rounded-lg border border-amber-200 bg-white p-3 shadow-sm">
			<p class="text-[11px] font-medium text-slate-500">待处理告警</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-amber-700">
				{formatNumber(workbench.pending_alerts)}
			</p>
			<p class="mt-0.5 text-[11px] text-slate-400">
				open 状态 · 占当前窗口 {formatPercent(pendingShare)}
			</p>
		</div>

		<div class="rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<p class="text-[11px] font-medium text-slate-500">总告警</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
				{formatNumber(workbench.total_alerts)}
			</p>
			<p class="mt-0.5 text-[11px] text-slate-400">当前筛选与有效窗口内匹配</p>
		</div>

		<div class="rounded-lg border border-red-200 bg-white p-3 shadow-sm">
			<p class="text-[11px] font-medium text-slate-500">高危告警</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-red-600">
				{formatNumber(workbench.high_alerts)}
			</p>
			<p class="mt-0.5 text-[11px] text-slate-400">
				severity = 1 · 占当前窗口 {formatPercent(highShare)}
			</p>
		</div>

		<div class="rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<div class="flex items-baseline justify-between gap-2">
				<p class="text-[11px] font-medium text-slate-500">处置进度</p>
				<p class="text-lg font-semibold tabular-nums text-emerald-700">
					{formatPercent(summary.handledRate)}
				</p>
			</div>
			<div
				class="mt-2 flex h-2 w-full overflow-hidden rounded-full bg-slate-100"
				role="img"
				aria-label="按状态分布的处置进度"
			>
				{#each summary.segments as segment (segment.status)}
					{#if segment.count > 0}
						<span
							class="h-full shrink-0"
							style="width: {segment.ratio * 100}%; background-color: {segment.color}"
							title="{segment.label}：{formatNumber(segment.count)}"
						></span>
					{/if}
				{/each}
			</div>
			<p class="mt-1 text-[10px] text-slate-400">
				已处置 {formatNumber(summary.handled)} / {formatNumber(workbench.total_alerts)}
			</p>
			<ul class="mt-1.5 grid grid-cols-2 gap-x-2 gap-y-0.5 text-[10px] text-slate-500">
				{#each summary.segments as segment (segment.status)}
					<li class="flex min-w-0 items-center gap-1">
						<span
							class="h-1.5 w-1.5 shrink-0 rounded-full"
							style="background-color: {segment.color}"
						></span>
						<span class="truncate">{segment.label}</span>
						<span class="ml-auto font-mono tabular-nums text-slate-700">
							{formatNumber(segment.count)}
						</span>
					</li>
				{/each}
			</ul>
		</div>
	</div>

	{#if workbench.triage_truncated}
		<p
			class="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800"
			role="status"
		>
			处置状态已截断（triage_truncated）：仅合并了最近 5000 条非 open 状态记录，较早的已处置告警在此按待处理（open）统计。
		</p>
	{/if}
</div>
