<script lang="ts">
	import type { OverviewTraffic } from '$lib/api/client';
	import { formatBytes } from '$lib/alerts/format';
	import { formatPercent } from '$lib/dashboard/format';
	import { overviewProtocolRows } from '$lib/overview/format';
	import { chartPalette } from '$lib/theme/palette';
	import { chartThemeStore } from '$lib/theme/theme';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		traffic: OverviewTraffic;
	}

	let { traffic }: Props = $props();

	let palette = $derived(chartPalette($chartThemeStore));
	let rows = $derived(
		overviewProtocolRows(traffic).map((row, index) => ({
			...row,
			color: palette.eventType[index % palette.eventType.length]
		}))
	);
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="流量与协议">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">流量与协议</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">窗口内 flows 聚合</p>
		</div>
		<span class="num shrink-0 text-[12px] leading-snug text-ink-3">
			{traffic.flows > 0 && rows.length > 0 ? `Top ${rows.length} 协议` : ''}
		</span>
	</header>

	{#if traffic.flows === 0}
		<div
			class="mt-3 flex h-48 items-center justify-center border border-dashed border-line bg-sunken text-[12px] text-ink-3"
		>
			未采集到流量记录
		</div>
	{:else}
		<div class="mt-3 grid grid-cols-3 gap-2">
			<div class="panel-sunken min-w-0 px-2 py-2">
				<p class="text-[11px] leading-4 text-ink-3">会话 flows</p>
				<p class="num mt-1 break-words text-[15px] leading-5 font-semibold text-ink">
					{formatNumber(traffic.flows)}
				</p>
			</div>
			<div class="panel-sunken min-w-0 px-2 py-2">
				<p class="text-[11px] leading-4 text-ink-3">字节 bytes</p>
				<p class="num mt-1 break-words text-[15px] leading-5 font-semibold text-ink">
					{formatBytes(traffic.bytes)}
				</p>
			</div>
			<div class="panel-sunken min-w-0 px-2 py-2">
				<p class="text-[11px] leading-4 text-ink-3">包 packets</p>
				<p class="num mt-1 break-words text-[15px] leading-5 font-semibold text-ink">
					{formatNumber(traffic.packets)}
				</p>
			</div>
		</div>

		{#if rows.length > 0}
			<div class="mt-3 flex h-1.5 w-full overflow-hidden bg-line" role="img" aria-label="流量协议分布">
				{#each rows as row (row.key)}
					{#if row.share > 0}
						<span
							class="h-full shrink-0"
							style="width: {row.share * 100}%; background-color: {row.color}"
							title="{row.label}：{formatNumber(row.flows)}"
						></span>
					{/if}
				{/each}
			</div>
			<ul class="mt-2 divide-y divide-line text-[12px] leading-snug">
				{#each rows as row (row.key)}
					<li class="flex min-w-0 items-center gap-2 py-1.5">
						<span
							class="h-2 w-2 shrink-0"
							style="background-color: {row.color}"
							aria-hidden="true"
						></span>
						<span class="min-w-0 flex-1 truncate text-ink-2" title={row.label}>{row.label}</span>
						<span class="num shrink-0 text-right text-ink">{formatNumber(row.flows)}</span>
						<span class="num w-12 shrink-0 text-right text-[11px] text-ink-3">
							{formatPercent(row.share)}
						</span>
					</li>
				{/each}
			</ul>
		{:else}
			<p class="mt-3 text-[12px] text-ink-3">暂无协议明细</p>
		{/if}
	{/if}

	<p class="mt-2 text-[11px] leading-snug text-ink-4">flows 原始表，保留 14 天</p>
</section>
