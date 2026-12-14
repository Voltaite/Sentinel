<script lang="ts">
	import { onMount } from 'svelte';

	import { listAlerts, type AlertItem } from '$lib/api/client';
	import { alerts as mockAlerts, type Severity } from '$lib/mock/alerts';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	/** One row as the table renders it, whichever source it came from. */
	interface AlertView {
		id: string;
		timestamp: string;
		severity: Severity;
		signature: string;
		srcIp: string;
		srcPort: number;
		dstIp: string;
		dstPort: number;
		proto: string;
	}

	const severityClass: Record<Severity, string> = {
		unknown: 'bg-neutral-500/15 text-neutral-300 ring-1 ring-neutral-500/30',
		critical: 'bg-red-500/15 text-red-300 ring-1 ring-red-500/30',
		high: 'bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/30',
		medium: 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30',
		low: 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30'
	};

	/** Suricata severities are 1 (high) to 4 (low); 0 means the rule had none. */
	function severityFromCode(code: number): Severity {
		if (code === 0) return 'unknown';
		if (code === 1) return 'critical';
		if (code === 2) return 'high';
		if (code === 3) return 'medium';
		return 'low';
	}

	function fromApi(item: AlertItem): AlertView {
		return {
			id: `alert-${item.alert_id}`,
			timestamp: item.ts,
			severity: severityFromCode(item.severity),
			signature: item.signature,
			srcIp: item.src_ip,
			srcPort: item.src_port,
			dstIp: item.dest_ip,
			dstPort: item.dest_port,
			proto: item.proto
		};
	}

	function fromMock(alert: (typeof mockAlerts)[number]): AlertView {
		return {
			id: `mock-${alert.id}`,
			timestamp: alert.timestamp,
			severity: alert.severity,
			signature: alert.signature,
			srcIp: alert.srcIp,
			srcPort: alert.srcPort,
			dstIp: alert.dstIp,
			dstPort: alert.dstPort,
			proto: alert.proto
		};
	}

	let rows = $state<AlertView[]>(mockAlerts.map(fromMock));
	let source = $state<'mock' | 'live'>('mock');

	onMount(() => {
		listAlerts({ limit: 50 })
			.then((page) => {
				rows = page.items.map(fromApi);
				source = 'live';
			})
			.catch(() => {
				// Keep the bundled mock so the page still renders offline.
			});
	});
</script>

<svelte:head>
	<title>Alerts · Sentinel</title>
</svelte:head>

<div class="space-y-6">
	<section class="flex flex-wrap items-end justify-between gap-4">
		<div>
			<h1 class="text-2xl font-semibold">告警</h1>
			<p class="mt-1 text-sm text-neutral-400">
				{#if source === 'live'}
					来自 ClickHouse（<code class="font-mono text-neutral-300">/api/v1/alerts</code>）。
				{:else}
					静态 mock 数据；API 不可达时保留离线视图。
				{/if}
			</p>
		</div>
		<p class="text-sm text-neutral-500">共 {formatNumber(rows.length)} 条</p>
	</section>

	<div class="overflow-x-auto rounded-xl border border-neutral-800">
		<table class="min-w-full divide-y divide-neutral-800 text-left text-sm">
			<thead class="bg-neutral-900/70 text-xs uppercase tracking-wide text-neutral-400">
				<tr>
					<th class="px-4 py-3 font-medium">时间</th>
					<th class="px-4 py-3 font-medium">级别</th>
					<th class="px-4 py-3 font-medium">签名</th>
					<th class="px-4 py-3 font-medium">源</th>
					<th class="px-4 py-3 font-medium">目的</th>
					<th class="px-4 py-3 font-medium">协议</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-neutral-800/70 bg-neutral-900/30">
				{#each rows as alert (alert.id)}
					<tr class="transition-colors hover:bg-neutral-800/40">
						<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-neutral-400">
							{formatTimestamp(alert.timestamp)}
						</td>
						<td class="px-4 py-3">
							<span class="rounded-full px-2 py-0.5 text-xs font-medium {severityClass[alert.severity]}">
								{alert.severity}
							</span>
						</td>
						<td class="px-4 py-3 text-neutral-200">{alert.signature}</td>
						<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-neutral-400">
							{alert.srcIp}:{alert.srcPort}
						</td>
						<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-neutral-400">
							{alert.dstIp}:{alert.dstPort}
						</td>
						<td class="px-4 py-3 text-neutral-400">{alert.proto}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>
