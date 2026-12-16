<script lang="ts">
	import { onMount } from 'svelte';

	import { describeApiError, listAlerts, type AlertItem } from '$lib/api/client';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	interface SeverityBadge {
		label: string;
		className: string;
	}

	/** Suricata severities are 1 (high) to 4 (low); 0 means the rule had none. */
	function severityBadge(code: number): SeverityBadge {
		if (code === 1) {
			return { label: '严重', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		}
		if (code === 2) {
			return { label: '高', className: 'bg-orange-50 text-orange-700 ring-1 ring-orange-200' };
		}
		if (code === 3) {
			return { label: '中', className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200' };
		}
		if (code === 4) {
			return { label: '低', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
		}
		return { label: '未知', className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200' };
	}

	function alertKey(alert: AlertItem): string {
		return `${alert.sensor_id}:${alert.alert_id}:${alert.ts}`;
	}

	function protocolLabel(alert: AlertItem): string {
		if (alert.app_proto && alert.app_proto !== alert.proto) {
			return `${alert.proto}/${alert.app_proto}`;
		}
		return alert.proto;
	}

	let alerts = $state<AlertItem[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let firstLoadError = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let requestId = 0;

	async function loadFirstPage(): Promise<void> {
		const current = ++requestId;
		loading = true;
		loadingMore = false;
		firstLoadError = null;
		loadMoreError = null;
		try {
			const page = await listAlerts({ limit: 50 });
			if (current !== requestId) return;
			alerts = page.items;
			nextCursor = page.next_cursor ?? null;
		} catch (err) {
			if (current !== requestId) return;
			firstLoadError = describeApiError(err);
		} finally {
			if (current === requestId) loading = false;
		}
	}

	async function loadMore(): Promise<void> {
		if (!nextCursor || loadingMore) return;
		const current = ++requestId;
		loadingMore = true;
		loadMoreError = null;
		const cursor = nextCursor;
		try {
			const page = await listAlerts({ limit: 50, cursor });
			if (current !== requestId) return;
			const seen = new Set(alerts.map(alertKey));
			const fresh = page.items.filter((item) => !seen.has(alertKey(item)));
			alerts = [...alerts, ...fresh];
			nextCursor = page.next_cursor ?? null;
		} catch (err) {
			if (current !== requestId) return;
			// Keep the loaded rows and nextCursor so the retry resumes at the
			// same cursor instead of replacing the list with an error page.
			loadMoreError = describeApiError(err);
		} finally {
			if (current === requestId) loadingMore = false;
		}
	}

	onMount(() => {
		void loadFirstPage();
	});
</script>

<svelte:head>
	<title>告警 · Sentinel</title>
</svelte:head>

<div class="space-y-4">
	<header class="flex flex-wrap items-end justify-between gap-2">
		<div>
			<h1 class="text-xl font-semibold text-slate-900">告警 Triage</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				按时间倒序 · 来自 <code class="font-mono text-slate-600">/api/v1/alerts</code>
			</p>
		</div>
		<div class="flex items-center gap-2">
			<span class="text-xs text-slate-500">已加载 {formatNumber(alerts.length)} 条</span>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={() => void loadFirstPage()}
				disabled={loading}
			>
				刷新
			</button>
		</div>
	</header>

	{#if loading}
		<div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
			<div class="space-y-2" aria-hidden="true">
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
				<div class="h-5 animate-pulse rounded bg-slate-100"></div>
			</div>
			<p class="mt-3 text-xs text-slate-500">正在加载告警…</p>
		</div>
	{:else if firstLoadError}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">告警加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{firstLoadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={() => void loadFirstPage()}
			>
				重试
			</button>
		</div>
	{:else if alerts.length === 0}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center shadow-sm">
			<p class="text-sm font-medium text-slate-700">暂无告警</p>
			<p class="mt-1 text-xs text-slate-500">当前时间窗口内没有匹配的告警记录。</p>
		</div>
	{:else}
		<div class="overflow-hidden rounded-lg border border-slate-200 bg-white shadow-sm">
			<div
				class="hidden border-b border-slate-200 bg-slate-50 px-3 py-1.5 text-[11px] font-medium uppercase tracking-wide text-slate-500 md:grid md:grid-cols-[150px_64px_minmax(0,1fr)_minmax(0,260px)] md:gap-3 xl:grid-cols-[168px_64px_minmax(0,1fr)_minmax(0,300px)_64px]"
			>
				<span>时间</span>
				<span>级别</span>
				<span>签名</span>
				<span>源 → 目的</span>
				<span class="hidden xl:block">协议</span>
			</div>

			<ul class="divide-y divide-slate-100">
				{#each alerts as alert, index (`${alertKey(alert)}:${index}`)}
					<li
						class="grid min-w-0 gap-1 px-3 py-2 text-sm hover:bg-slate-50 md:grid-cols-[150px_64px_minmax(0,1fr)_minmax(0,260px)] md:items-center md:gap-3 xl:grid-cols-[168px_64px_minmax(0,1fr)_minmax(0,300px)_64px]"
					>
						<span class="hidden font-mono text-xs text-slate-500 md:block">
							{formatTimestamp(alert.ts)}
						</span>

						<span class="w-fit">
							<span
								class="rounded-full px-2 py-0.5 text-[11px] font-medium {severityBadge(
									alert.severity
								).className}"
							>
								{severityBadge(alert.severity).label}
							</span>
						</span>

						<div class="min-w-0">
							<p class="break-words text-slate-900">{alert.signature}</p>
							<p class="mt-0.5 flex flex-wrap gap-x-2 gap-y-0.5 text-[11px] text-slate-500 md:hidden">
								<span class="font-mono">{formatTimestamp(alert.ts)}</span>
								<span class="break-all font-mono">
									{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
								</span>
								<span>{protocolLabel(alert)}</span>
							</p>
						</div>

						<div class="hidden min-w-0 md:block">
							<p class="truncate font-mono text-xs text-slate-600">
								{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
							</p>
							<p class="truncate text-[11px] text-slate-400">
								{#if alert.event_type}{alert.event_type}{/if}{#if alert.sensor_id}
									· sensor {alert.sensor_id}{/if}
							</p>
						</div>

						<span class="hidden truncate text-xs text-slate-500 xl:block">
							{protocolLabel(alert)}
						</span>
					</li>
				{/each}
			</ul>
		</div>

		{#if loadMoreError}
			<div
				class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
				role="alert"
			>
				<p class="break-words">加载更多失败：{loadMoreError}</p>
				<button
					type="button"
					class="rounded-md border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100 disabled:opacity-60"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '重试中…' : '重试加载更多'}
				</button>
			</div>
		{:else if nextCursor}
			<div class="flex justify-center">
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '加载中…' : '加载更多'}
				</button>
			</div>
		{/if}
	{/if}
</div>
