<script lang="ts">
	import type { OverviewAlerts } from '$lib/api/client';
	import { formatPercent, workbenchSummary } from '$lib/dashboard/format';
	import { severityDistributionRows } from '$lib/overview/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		alerts: Pick<
			OverviewAlerts,
			'total' | 'severity_distribution' | 'status_counts' | 'triage_truncated'
		>;
	}

	let { alerts }: Props = $props();

	const SEVERITY_DOT: Record<number, string> = {
		1: 'bg-sev1-signal',
		2: 'bg-sev2-signal',
		3: 'bg-sev3-signal',
		4: 'bg-sev4-signal'
	};
	const SEVERITY_BAR: Record<number, string> = {
		1: 'bg-sev1-signal',
		2: 'bg-sev2-signal',
		3: 'bg-sev3-signal',
		4: 'bg-sev4-signal'
	};

	let rows = $derived(
		severityDistributionRows(alerts.severity_distribution, alerts.total).map((row) => ({
			...row,
			dotClass: row.severity === null ? 'bg-ink-4' : (SEVERITY_DOT[row.severity] ?? 'bg-ink-4'),
			barClass: row.severity === null ? 'bg-ink-4' : (SEVERITY_BAR[row.severity] ?? 'bg-ink-4')
		}))
	);
	let summary = $derived(
		workbenchSummary({
			total_alerts: alerts.total,
			high_alerts: 0,
			compromised_hosts: 0,
			pending_alerts: 0,
			status_counts: alerts.status_counts,
			triage_truncated: alerts.triage_truncated
		})
	);
	let empty = $derived(alerts.total === 0);
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="告警级别分布">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">告警级别分布</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">窗口内按级别与处置状态</p>
		</div>
		<span class="num shrink-0 text-[12px] leading-snug text-ink-3">级别占比</span>
	</header>

	<ul class="mt-3 space-y-2.5" aria-label="告警级别分布明细">
		{#each rows as row (row.key)}
			<li>
				<div class="flex items-center gap-2 text-[12px] leading-snug">
					<span
						class="h-1.5 w-1.5 shrink-0 rounded-full {row.dotClass}"
						aria-hidden="true"
					></span>
					<span class="text-ink-2 {row.count === 0 ? 'text-ink-4' : ''}">{row.label}</span>
					<span class="ml-auto font-mono tabular-nums {row.count === 0 ? 'text-ink-4' : 'text-ink'}">
						{formatNumber(row.count)}
					</span>
					<span class="w-12 text-right font-mono text-[11px] tabular-nums text-ink-3">
						{formatPercent(row.share)}
					</span>
				</div>
				<div class="mt-1 h-1 w-full bg-line" aria-hidden="true">
					{#if row.count > 0}
						<div
							class="h-full {row.barClass}"
							style="width: {row.share * 100}%"
						></div>
					{/if}
				</div>
			</li>
		{/each}
	</ul>

	<div class="mt-4 border-t border-line pt-3">
		<div class="flex items-center justify-between gap-2 text-[12px] leading-snug text-ink-3">
			<span>处置状态</span>
			<span class="num">合计 {formatNumber(alerts.total)}</span>
		</div>
		<div
			class="mt-2 flex h-1.5 w-full overflow-hidden bg-line"
			role="img"
			aria-label="按处置状态分布"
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
		<ul class="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[12px] leading-snug text-ink-3">
			{#each summary.segments as segment (segment.status)}
				<li class="flex min-w-0 items-center gap-1.5">
					<span
						class="h-1.5 w-1.5 shrink-0 rounded-full"
						style="background-color: {segment.color}"
						aria-hidden="true"
					></span>
					<span class="truncate {segment.count === 0 ? 'text-ink-4' : ''}">
						{segment.label}
					</span>
					<span class="ml-auto font-mono tabular-nums text-ink-2">
						{formatNumber(segment.count)}
					</span>
				</li>
			{/each}
		</ul>
		{#if empty}
			<p class="mt-2 text-[11px] leading-snug text-ink-4">
				窗口内无告警记录，级别与处置状态保持为空。
			</p>
		{/if}
	</div>
</section>
