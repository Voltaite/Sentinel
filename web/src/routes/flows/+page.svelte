<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import { describeApiError, listFlows, type FlowItem } from '$lib/api/client';
	import {
		localInputToRfc3339,
		presetFrom,
		rfc3339ToLocalInput
	} from '$lib/alerts/filters';
	import { isLatestRequest, nextRequestTicket, shouldClearLoading } from '$lib/alerts/listRequest';
	import {
		buildAlertLinkQuery,
		buildFlowQuery,
		cloneFlowFilters,
		decideFlowUrlSync,
		emptyFlowFilters,
		normalizeFlowFilters,
		serializeFlowFilters,
		validateFlowFilters,
		type FlowFilters
	} from '$lib/traffic/filters';
	import {
		flowKey,
		flowStateLabel,
		formatFlowId,
		formatTrafficBytes,
		trafficProtocolLabel
	} from '$lib/traffic/format';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const PAGE_SIZE = 50;
	const alertsBase = resolve('/alerts');
	const timePresets = [
		{ label: '最近 1 小时', hours: 1 },
		{ label: '最近 24 小时', hours: 24 },
		{ label: '最近 7 天', hours: 24 * 7 },
		{ label: '最近 30 天', hours: 24 * 30 }
	];

	type FlowTextField =
		| 'sensor_id'
		| 'flow_id'
		| 'ip'
		| 'src_ip'
		| 'dst_ip'
		| 'src_port'
		| 'dst_port'
		| 'port'
		| 'proto'
		| 'app_proto';

	let flows = $state<FlowItem[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let firstLoadError = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let requestId = 0;

	let filters = $state<FlowFilters>(emptyFlowFilters());
	let draft = $state<FlowFilters>(emptyFlowFilters());
	let filterError = $state<string | null>(null);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;

	let urlInitialized = false;
	let lastSeenSearch: string | null = null;

	let activeCount = $derived([...serializeFlowFilters(filters).keys()].length);

	function alertHref(flow: FlowItem): string {
		const query = buildAlertLinkQuery(flow);
		return `${alertsBase}${query ? `?${query}` : ''}`;
	}

	function clearDebounce(): void {
		if (debounceTimer !== null) {
			clearTimeout(debounceTimer);
			debounceTimer = null;
		}
	}

	function writeFiltersToUrl(next: FlowFilters): void {
		const search = serializeFlowFilters(next).toString();
		const target = `${resolve('/flows')}${search ? `?${search}` : ''}${page.url.hash}`;
		// `$app/navigation`'s replaceState does not update `page.url`; a
		// client-side `goto` with replaceState keeps page.url and history in
		// sync with the filter query. The effect sees equal filters and noops.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current filters intact.
		});
	}

	function syncFromUrl(search: string): void {
		const decision = decideFlowUrlSync({
			search,
			currentFilters: untrack(() => filters),
			urlInitialized
		});
		if (decision.action === 'noop') return;
		urlInitialized = true;
		filters = cloneFlowFilters(decision.filters);
		draft = cloneFlowFilters(decision.filters);
		if (decision.action === 'invalid') {
			requestId = nextRequestTicket(requestId);
			filterError = decision.validationError;
			firstLoadError = null;
			loadMoreError = null;
			loading = false;
			loadingMore = false;
			flows = [];
			nextCursor = null;
			return;
		}
		filterError = null;
		void loadFirstPage(decision.filters);
	}

	// Follow SvelteKit's reactive URL: back/forward, nav clicks and external
	// query edits all reload the list. untrack keeps our own URL writes from
	// retriggering this effect.
	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		lastSeenSearch = search;
		syncFromUrl(search);
	});

	async function loadFirstPage(active: FlowFilters): Promise<void> {
		const current = nextRequestTicket(requestId);
		requestId = current;
		loading = true;
		loadingMore = false;
		firstLoadError = null;
		loadMoreError = null;
		try {
			const result = await listFlows({ limit: PAGE_SIZE, ...buildFlowQuery(active) });
			if (!isLatestRequest(current, requestId)) return;
			flows = result.items;
			nextCursor = result.next_cursor ?? null;
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return;
			flows = [];
			nextCursor = null;
			firstLoadError = describeApiError(error);
		} finally {
			if (shouldClearLoading(current, requestId)) loading = false;
		}
	}

	async function loadMore(): Promise<void> {
		if (!nextCursor || loadingMore) return;
		const current = nextRequestTicket(requestId);
		requestId = current;
		loadingMore = true;
		loadMoreError = null;
		const cursor = nextCursor;
		try {
			const result = await listFlows({
				limit: PAGE_SIZE,
				cursor,
				...buildFlowQuery(filters)
			});
			if (!isLatestRequest(current, requestId)) return;
			const seen = new Set(flows.map(flowKey));
			const fresh = result.items.filter((item) => !seen.has(flowKey(item)));
			flows = [...flows, ...fresh];
			nextCursor = result.next_cursor ?? null;
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return;
			// Keep loaded rows and nextCursor so retry resumes at the same cursor.
			loadMoreError = describeApiError(error);
		} finally {
			if (isLatestRequest(current, requestId)) loadingMore = false;
		}
	}

	function applyNow(): void {
		clearDebounce();
		const next = normalizeFlowFilters(cloneFlowFilters(draft));
		const invalid = validateFlowFilters(next);
		if (invalid) {
			filterError = invalid;
			return;
		}
		filterError = null;
		filters = next;
		draft = cloneFlowFilters(next);
		writeFiltersToUrl(next);
		void loadFirstPage(next);
	}

	function scheduleApply(): void {
		clearDebounce();
		debounceTimer = setTimeout(() => {
			debounceTimer = null;
			applyNow();
		}, 300);
	}

	function onTextFilterInput(field: FlowTextField, event: Event): void {
		draft[field] = (event.currentTarget as HTMLInputElement).value;
		scheduleApply();
	}

	function handleFilterKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Enter') return;
		event.preventDefault();
		applyNow();
	}

	function onDateFilterChange(field: 'from' | 'to', event: Event): void {
		draft[field] = localInputToRfc3339((event.currentTarget as HTMLInputElement).value);
		applyNow();
	}

	function setTimePreset(hours: number): void {
		draft.from = presetFrom(hours);
		draft.to = '';
		applyNow();
	}

	function clearTimeRange(): void {
		draft.from = '';
		draft.to = '';
		applyNow();
	}

	function resetFilters(): void {
		clearDebounce();
		draft = emptyFlowFilters();
		applyNow();
	}

	function refresh(): void {
		if (filterError) return;
		clearDebounce();
		void loadFirstPage(filters);
	}

	onMount(() => () => clearDebounce());
</script>

<svelte:head>
	<title>流量 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">流量</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				流记录检索与 keyset 翻页 · 数据源 GET /api/v1/flows · 支持顶层统一检索或下方精确筛选
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span class="rounded-full bg-white px-2 py-0.5 text-[11px] text-slate-500 ring-1 ring-slate-200">
				已加载 {formatNumber(flows.length)} 条
			</span>
			{#if activeCount > 0}
				<span class="rounded-full bg-sky-50 px-2 py-0.5 text-[11px] font-medium text-sky-700 ring-1 ring-sky-200">
					已启用 {activeCount} 项筛选
				</span>
			{/if}
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={refresh}
				disabled={loading || filterError !== null}
			>
				{loading ? '刷新中…' : '刷新'}
			</button>
		</div>
	</header>

	<section class="space-y-2 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<div class="flex flex-wrap items-center gap-1.5 text-[11px]">
			<span class="text-slate-500">时间：</span>
			{#each timePresets as preset (preset.hours)}
				<button
					type="button"
					class="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-slate-600 transition-colors hover:bg-slate-100"
					onclick={() => setTimePreset(preset.hours)}
				>
					{preset.label}
				</button>
			{/each}
			<button
				type="button"
				class="rounded-md border border-slate-200 bg-white px-2 py-1 text-slate-500 transition-colors hover:bg-slate-50"
				onclick={clearTimeRange}
			>
				清除时间
			</button>
			<span class="ml-1 text-slate-400">时间按 RFC 3339 严格校验（本地输入自动转 UTC）</span>
		</div>
		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">开始时间（from）</span>
				<input
					type="datetime-local"
					step="1"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					value={rfc3339ToLocalInput(draft.from)}
					onchange={(event) => onDateFilterChange('from', event)}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">结束时间（to，不含）</span>
				<input
					type="datetime-local"
					step="1"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					value={rfc3339ToLocalInput(draft.to)}
					onchange={(event) => onDateFilterChange('to', event)}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">传感器（sensor_id）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="sensor_id"
					value={draft.sensor_id}
					oninput={(event) => onTextFilterInput('sensor_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">流 ID（flow_id）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="十进制 u64 字符串"
					value={draft.flow_id}
					oninput={(event) => onTextFilterInput('flow_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">任意 IP（ip，源或目标）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="如 10.0.0.5 或 2001:db8::1"
					value={draft.ip}
					oninput={(event) => onTextFilterInput('ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">源 IP（src_ip）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="如 10.0.0.5"
					value={draft.src_ip}
					oninput={(event) => onTextFilterInput('src_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">目标 IP（dst_ip）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="如 10.0.0.10"
					value={draft.dst_ip}
					oninput={(event) => onTextFilterInput('dst_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">任意端口（port，0-65535）</span>
				<input
					type="text"
					inputmode="numeric"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="源或目标端口"
					value={draft.port}
					oninput={(event) => onTextFilterInput('port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">源端口（src_port）</span>
				<input
					type="text"
					inputmode="numeric"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="0-65535"
					value={draft.src_port}
					oninput={(event) => onTextFilterInput('src_port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">目标端口（dst_port）</span>
				<input
					type="text"
					inputmode="numeric"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="0-65535"
					value={draft.dst_port}
					oninput={(event) => onTextFilterInput('dst_port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">传输协议（proto，区分大小写）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="区分大小写，如 TCP / UDP"
					value={draft.proto}
					oninput={(event) => onTextFilterInput('proto', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">应用协议（app_proto，区分大小写）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="区分大小写，如 tls / http / dns"
					value={draft.app_proto}
					oninput={(event) => onTextFilterInput('app_proto', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-sky-700"
				onclick={applyNow}
			>
				应用筛选
			</button>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50"
				onclick={resetFilters}
			>
				重置筛选
			</button>
			<span class="text-[11px] text-slate-400">筛选条件同步到 URL，可刷新、收藏与分享</span>
		</div>
	</section>

	{#if filterError}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">筛选条件无效</p>
			<p class="mt-1 break-words text-xs text-red-700">{filterError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={resetFilters}
			>
				清除筛选并重试
			</button>
		</div>
	{:else if loading}
		<div class="space-y-2" aria-busy="true">
			{#each [0, 1, 2, 3, 4] as slot (slot)}
				<div class="h-16 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			{/each}
			<p class="text-xs text-slate-500">正在加载流量…</p>
		</div>
	{:else if firstLoadError}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">流量加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{firstLoadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={refresh}
			>
				重试
			</button>
		</div>
	{:else if flows.length === 0}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			<p>没有匹配的流量记录</p>
			{#if activeCount > 0}
				<button
					type="button"
					class="mt-3 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50"
					onclick={resetFilters}
				>
					清除筛选
				</button>
			{/if}
		</div>
	{:else}
		<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
			<div
				class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 xl:grid xl:grid-cols-[150px_90px_minmax(0,1.7fr)_100px_90px_120px_minmax(0,170px)_80px] xl:items-center xl:gap-2"
				aria-hidden="true"
			>
				<span>时间</span>
				<span>传感器 / flow_id</span>
				<span>源 → 目标</span>
				<span>协议</span>
				<span>状态</span>
				<span>字节 / 包</span>
				<span>开始 / 结束</span>
				<span>操作</span>
			</div>
			<ul class="divide-y divide-slate-100">
				{#each flows as flow (flowKey(flow))}
					<li
						class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-xs xl:grid-cols-[150px_90px_minmax(0,1.7fr)_100px_90px_120px_minmax(0,170px)_80px] xl:items-start xl:gap-2"
					>
						<div class="min-w-0 xl:text-[11px]">
							<span class="block text-[10px] text-slate-400 xl:hidden">时间</span>
							<span class="font-mono break-words text-slate-700">{formatTimestamp(flow.ts)}</span>
						</div>
						<div class="min-w-0 xl:text-[11px]">
							<span class="block text-[10px] text-slate-400 xl:hidden">传感器 / flow_id</span>
							<span class="block truncate text-slate-700" title={flow.sensor_id}>{flow.sensor_id}</span>
							<span class="block break-all font-mono text-[10px] text-slate-400" title={flow.flow_id}>
								{formatFlowId(flow.flow_id)}
							</span>
						</div>
						<div class="col-span-2 min-w-0 xl:col-span-1">
							<span class="block text-[10px] text-slate-400 xl:hidden">源 → 目标</span>
							<span class="block break-all font-mono text-[11px] text-slate-800">
								{flow.src_ip}:{flow.src_port} → {flow.dest_ip}:{flow.dest_port}
							</span>
							{#if flow.pcap_ref}
								<span class="mt-0.5 block break-all text-[10px] text-slate-400">
									PCAP：{flow.pcap_ref}
								</span>
							{/if}
						</div>
						<div class="min-w-0 xl:text-[11px]">
							<span class="block text-[10px] text-slate-400 xl:hidden">协议</span>
							<span class="text-slate-700">{trafficProtocolLabel(flow)}</span>
						</div>
						<div class="min-w-0 xl:text-[11px]">
							<span class="block text-[10px] text-slate-400 xl:hidden">状态</span>
							<span class="text-slate-700">{flowStateLabel(flow.flow_state)}</span>
						</div>
						<div class="min-w-0 xl:text-[11px]">
							<span class="block text-[10px] text-slate-400 xl:hidden">字节 / 包</span>
							<span class="block font-mono tabular-nums text-slate-700">
								{formatTrafficBytes(flow.bytes_toserver)} / {formatTrafficBytes(flow.bytes_toclient)}
							</span>
							<span class="block font-mono tabular-nums text-[10px] text-slate-400">
								{formatNumber(flow.packets_toserver)} / {formatNumber(flow.packets_toclient)} 包
							</span>
						</div>
						<div class="min-w-0 xl:text-[10px] xl:text-slate-500">
							<span class="block text-[10px] text-slate-400 xl:hidden">开始 / 结束</span>
							<span class="block font-mono break-words">{formatTimestamp(flow.flow_start)}</span>
							<span class="block font-mono break-words text-slate-400">
								{formatTimestamp(flow.flow_end)}
							</span>
						</div>
						<div class="min-w-0">
							<!-- eslint-disable svelte/no-navigation-without-resolve -->
							<a
								href={alertHref(flow)}
								class="inline-flex rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-sky-700 transition-colors hover:bg-sky-50"
								title="按源/目标 IP、目标端口与传感器筛选告警"
							>
								查看告警
							</a>
							<!-- eslint-enable svelte/no-navigation-without-resolve -->
						</div>
					</li>
				{/each}
			</ul>
		</section>

		{#if loadMoreError}
			<div
				class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
				role="alert"
			>
				<span class="min-w-0 break-words">加载更多失败：{loadMoreError}</span>
				<button
					type="button"
					class="shrink-0 rounded border border-current px-2 py-0.5 text-[11px] font-medium"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					重试加载更多
				</button>
			</div>
		{/if}

		{#if nextCursor}
			<div class="flex justify-center">
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '加载中…' : '加载更多（keyset 游标）'}
				</button>
			</div>
		{/if}
	{/if}
</div>
