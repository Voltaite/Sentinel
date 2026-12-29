<script lang="ts">
	import type { OverviewAlerts } from '$lib/api/client';
	import { formatPercent, workbenchSummary } from '$lib/dashboard/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		alerts: Pick<
			OverviewAlerts,
			'total' | 'high' | 'compromised_hosts' | 'pending' | 'status_counts' | 'triage_truncated'
		>;
		compromisedHref: string;
	}

	let { alerts, compromisedHref }: Props = $props();

	let summary = $derived(
		workbenchSummary({
			total_alerts: alerts.total,
			high_alerts: alerts.high,
			compromised_hosts: alerts.compromised_hosts,
			pending_alerts: alerts.pending,
			status_counts: alerts.status_counts,
			triage_truncated: alerts.triage_truncated
		})
	);
	let pendingShare = $derived(alerts.total > 0 ? alerts.pending / alerts.total : 0);
	let highShare = $derived(alerts.total > 0 ? alerts.high / alerts.total : 0);
	let empty = $derived(alerts.total === 0);
</script>

<section class="space-y-2" aria-label="关键指标">
	<h2 class="sr-only">关键指标</h2>
	<div class="grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-5">
		<div class="ov-panel relative p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-st-open" aria-hidden="true"></span>
			<p class="text-[12px] leading-snug font-medium text-ink-3">待处理告警</p>
			<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
				{formatNumber(alerts.pending)}
			</p>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				{#if empty}
					窗口内无告警
				{:else}
					待处理状态 · 占当前窗口 {formatPercent(pendingShare)}
				{/if}
			</p>
		</div>

		<div class="ov-panel relative p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-primary" aria-hidden="true"></span>
			<p class="text-[12px] leading-snug font-medium text-ink-3">总告警</p>
			<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
				{formatNumber(alerts.total)}
			</p>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				{empty ? '窗口内无告警' : '当前窗口内匹配告警'}
			</p>
		</div>

		<div class="ov-panel relative p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-danger" aria-hidden="true"></span>
			<p class="text-[12px] leading-snug font-medium text-ink-3">高危告警</p>
			<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
				{formatNumber(alerts.high)}
			</p>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				{#if empty}
					窗口内无告警
				{:else}
					严重级别 · 占当前窗口 {formatPercent(highShare)}
				{/if}
			</p>
		</div>

		<div class="ov-panel relative p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-danger" aria-hidden="true"></span>
			<!-- Dynamic query only; base path is resolved by the dashboard route. -->
			<!-- eslint-disable svelte/no-navigation-without-resolve -->
			<a
				href={compromisedHref}
				class="group -m-3 block p-3 transition-colors hover:bg-sunken focus-visible:bg-sunken focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
				data-testid="overview-compromised-link"
				title="查看失陷主机相关告警"
			>
				<p class="text-[12px] leading-snug font-medium text-ink-3 group-hover:text-primary group-hover:underline group-hover:underline-offset-2">
					已失陷主机
				</p>
				<p class="mt-1 font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
					{formatNumber(alerts.compromised_hosts)}
				</p>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
					{#if empty}
						窗口内无告警
					{:else}
						响应命中高危内容 · 资产去重
					{/if}
				</p>
			</a>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
		</div>

		<div class="ov-panel relative p-3">
			<span class="absolute inset-x-0 top-0 h-[3px] bg-line-strong" aria-hidden="true"></span>
			<div class="flex items-baseline justify-between gap-2">
				<p class="text-[12px] leading-snug font-medium text-ink-3">处置进度</p>
				<p class="font-mono text-[28px] leading-8 font-semibold tabular-nums text-ink">
					{formatPercent(summary.handledRate)}
				</p>
			</div>
			<div
				class="mt-2 flex h-1.5 w-full overflow-hidden bg-line"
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
				{#if empty}
					窗口内无告警
				{:else}
					已处置 {formatNumber(summary.handled)} / {formatNumber(alerts.total)}
				{/if}
			</p>
			<ul class="mt-1.5 grid grid-cols-2 gap-x-2 gap-y-0.5 text-[12px] leading-snug text-ink-3">
				{#each summary.segments as segment (segment.status)}
					<li class="flex min-w-0 items-center gap-1.5">
						<span
							class="h-2 w-2 shrink-0"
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

	{#if alerts.triage_truncated}
		<p
			class="border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[12px] leading-snug text-warn"
			role="status"
		>
			处置状态已按最近 5000 条记录汇总；更早的已处置告警暂按待处理统计。
		</p>
	{/if}
</section>
