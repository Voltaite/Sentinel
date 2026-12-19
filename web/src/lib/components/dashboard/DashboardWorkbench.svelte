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
		<div class="relative overflow-hidden rounded-md border border-line bg-surface p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-st-open" aria-hidden="true"></span>
			<p class="text-[12px] leading-snug font-medium text-ink-3">待处理告警</p>
			<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
				{formatNumber(workbench.pending_alerts)}
			</p>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				open 状态 · 占当前窗口 {formatPercent(pendingShare)}
			</p>
		</div>

		<div class="relative overflow-hidden rounded-md border border-line bg-surface p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-primary" aria-hidden="true"></span>
			<p class="text-[12px] leading-snug font-medium text-ink-3">总告警</p>
			<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
				{formatNumber(workbench.total_alerts)}
			</p>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">当前筛选与有效窗口内匹配</p>
		</div>

		<div class="relative overflow-hidden rounded-md border border-line bg-surface p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-danger" aria-hidden="true"></span>
			<p class="text-[12px] leading-snug font-medium text-ink-3">高危告警</p>
			<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
				{formatNumber(workbench.high_alerts)}
			</p>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				severity = 1 · 占当前窗口 {formatPercent(highShare)}
			</p>
		</div>

		<div class="relative overflow-hidden rounded-md border border-line bg-surface p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-line-strong" aria-hidden="true"></span>
			<div class="flex items-baseline justify-between gap-2">
				<p class="text-[12px] leading-snug font-medium text-ink-3">处置进度</p>
				<p class="font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
					{formatPercent(summary.handledRate)}
				</p>
			</div>
			<div
				class="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-line"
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
			<p class="mt-1 text-[12px] leading-snug text-ink-3">
				已处置 {formatNumber(summary.handled)} / {formatNumber(workbench.total_alerts)}
			</p>
			<ul class="mt-1.5 grid grid-cols-2 gap-x-2 gap-y-0.5 text-[12px] leading-snug text-ink-3">
				{#each summary.segments as segment (segment.status)}
					<li class="flex min-w-0 items-center gap-1.5">
						<span
							class="h-2 w-2 shrink-0 rounded-full"
							style="background-color: {segment.color}"
						></span>
						<span class="truncate">{segment.label}</span>
						<span class="ml-auto font-mono tabular-nums text-ink-2">
							{formatNumber(segment.count)}
						</span>
					</li>
				{/each}
			</ul>
		</div>
	</div>

	{#if workbench.triage_truncated}
		<p
			class="rounded-sm border border-warn-line bg-warn-bg px-3 py-2 text-[12px] leading-snug text-warn"
			role="status"
		>
			处置状态已截断（triage_truncated）：仅合并了最近 5000 条非 open 状态记录，较早的已处置告警在此按待处理（open）统计。
		</p>
	{/if}
</div>
