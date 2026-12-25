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
	import { derivePresetHours } from '$lib/alerts/triage';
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
	let activePresetHours = $derived(derivePresetHours(draft.from, draft.to));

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

	function clearCidrFilter(): void {
		clearDebounce();
		draft.cidr = '';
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

<div class="space-y-4">
	<header class="flex flex-wrap items-start justify-between gap-3">
		<div class="min-w-0">
			<h1 class="text-[20px] leading-7 font-semibold tracking-[-0.01em] text-ink">流量</h1>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				流记录检索与分页加载 · 支持统一检索或下方精确筛选
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span class="badge border-line bg-surface text-ink-3">
				已加载 <span class="num ml-1 text-ink-2">{formatNumber(flows.length)}</span> 条
			</span>
			{#if activeCount > 0}
				<span class="badge border-primary-line bg-primary-tint text-primary">
					已启用 {activeCount} 项筛选
				</span>
			{/if}
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={refresh}
				disabled={loading || filterError !== null}
			>
				{loading ? '刷新中…' : '刷新'}
			</button>
		</div>
	</header>

	<section class="panel-sunken space-y-3 p-3">
		<div class="flex flex-wrap items-center gap-1.5 text-[12px]">
			<span class="text-ink-3">时间：</span>
			{#each timePresets as preset (preset.hours)}
				<button
					type="button"
					class="btn btn-sm border {activePresetHours === preset.hours
						? 'border-primary-line bg-primary-tint text-primary'
						: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
					aria-pressed={activePresetHours === preset.hours}
					onclick={() => setTimePreset(preset.hours)}
				>
					{preset.label}
				</button>
			{/each}
			<button
				type="button"
				class="btn btn-sm border border-line-strong bg-surface text-ink-2 hover:bg-sunken"
				onclick={clearTimeRange}
			>
				清除时间
			</button>
			<span class="ml-1 text-[11px] leading-snug text-ink-3">
				时间按本地时区输入并自动转换
			</span>
		</div>
		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
			<label class="block min-w-0">
				<span class="field-label">开始时间</span>
				<input
					type="datetime-local"
					step="1"
					class="input num mt-1 min-w-0"
					value={rfc3339ToLocalInput(draft.from)}
					onchange={(event) => onDateFilterChange('from', event)}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">结束时间（不含）</span>
				<input
					type="datetime-local"
					step="1"
					class="input num mt-1 min-w-0"
					value={rfc3339ToLocalInput(draft.to)}
					onchange={(event) => onDateFilterChange('to', event)}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">传感器</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="输入传感器编号"
					value={draft.sensor_id}
					oninput={(event) => onTextFilterInput('sensor_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">流编号</span>
				<input
					type="text"
					class="input num mt-1 min-w-0"
					placeholder="输入流编号"
					value={draft.flow_id}
					oninput={(event) => onTextFilterInput('flow_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">任意 IP（来源或目标）</span>
				<input
					type="text"
					class="input num mt-1 min-w-0"
					placeholder="如 10.0.0.5 或 2001:db8::1"
					value={draft.ip}
					oninput={(event) => onTextFilterInput('ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">来源 IP</span>
				<input
					type="text"
					class="input num mt-1 min-w-0"
					placeholder="如 10.0.0.5"
					value={draft.src_ip}
					oninput={(event) => onTextFilterInput('src_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">目标 IP</span>
				<input
					type="text"
					class="input num mt-1 min-w-0"
					placeholder="如 10.0.0.10"
					value={draft.dst_ip}
					oninput={(event) => onTextFilterInput('dst_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">任意端口（0-65535）</span>
				<input
					type="text"
					inputmode="numeric"
					class="input num mt-1 min-w-0"
					placeholder="来源或目的端口"
					value={draft.port}
					oninput={(event) => onTextFilterInput('port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">来源端口</span>
				<input
					type="text"
					inputmode="numeric"
					class="input num mt-1 min-w-0"
					placeholder="0-65535"
					value={draft.src_port}
					oninput={(event) => onTextFilterInput('src_port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">目的端口</span>
				<input
					type="text"
					inputmode="numeric"
					class="input num mt-1 min-w-0"
					placeholder="0-65535"
					value={draft.dst_port}
					oninput={(event) => onTextFilterInput('dst_port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">传输协议（区分大小写）</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="区分大小写，如 TCP / UDP"
					value={draft.proto}
					oninput={(event) => onTextFilterInput('proto', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
			<label class="block min-w-0">
				<span class="field-label">应用协议（区分大小写）</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="区分大小写，如 tls / http / dns"
					value={draft.app_proto}
					oninput={(event) => onTextFilterInput('app_proto', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button type="button" class="btn btn-md btn-primary" onclick={applyNow}>应用筛选</button>
			<button type="button" class="btn btn-md btn-secondary" onclick={resetFilters}>重置筛选</button>
			<span class="text-[11px] leading-snug text-ink-3">筛选条件同步到 URL，可刷新、收藏与分享</span>
		</div>
		{#if filters.cidr}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border border-primary-line border-l-[3px] border-l-primary bg-primary-tint px-2.5 py-1.5 text-[12px] text-primary"
				data-testid="flow-cidr-filter"
			>
				<span class="min-w-0 break-words">
					已应用 CIDR 筛选：<span class="num">{filters.cidr}</span>（匹配来源或目标 IP）
				</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary shrink-0"
					onclick={clearCidrFilter}
				>
					清除 CIDR
				</button>
			</div>
		{/if}
	</section>

	{#if filterError}
		<div
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">筛选条件无效</p>
			<p class="mt-1 break-words text-[12px]">{filterError}</p>
			<button type="button" class="btn btn-sm btn-danger mt-3" onclick={resetFilters}>
				清除筛选并重试
			</button>
		</div>
	{:else if loading}
		<div class="space-y-2" aria-busy="true">
			{#each [0, 1, 2, 3, 4] as slot (slot)}
				<div class="h-14 animate-pulse border border-line bg-sunken"></div>
			{/each}
			<p class="text-[12px] text-ink-3">正在加载流量…</p>
		</div>
	{:else if firstLoadError}
		<div
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">流量加载失败</p>
			<p class="mt-1 break-words text-[12px]">{firstLoadError}</p>
			<button type="button" class="btn btn-sm btn-danger mt-3" onclick={refresh}>重试</button>
		</div>
	{:else if flows.length === 0}
		<div class="panel p-8 text-center text-[12px] text-ink-3">
			<p>没有匹配的流量记录</p>
			{#if activeCount > 0}
				<button type="button" class="btn btn-md btn-secondary mt-3" onclick={resetFilters}>
					清除筛选
				</button>
			{/if}
		</div>
	{:else}
		<section class="panel min-w-0 overflow-hidden">
			<div
				class="hidden h-8 border-b border-line bg-sunken px-3 text-[12px] font-medium text-ink-3 xl:grid xl:grid-cols-[150px_90px_minmax(0,1.7fr)_100px_90px_120px_minmax(0,170px)_80px] xl:items-center xl:gap-2"
				aria-hidden="true"
			>
				<span>时间</span>
				<span>传感器 / 流编号</span>
				<span>源 → 目标</span>
				<span>协议</span>
				<span>状态</span>
				<span>字节 / 包</span>
				<span>开始 / 结束</span>
				<span>操作</span>
			</div>
			<ul class="divide-y divide-line">
				{#each flows as flow (flowKey(flow))}
					<li
						class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-[12px] transition-colors duration-150 hover:bg-row-hover xl:min-h-10 xl:grid-cols-[150px_90px_minmax(0,1.7fr)_100px_90px_120px_minmax(0,170px)_80px] xl:items-start xl:gap-2"
					>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 xl:hidden">时间</span>
							<span class="num break-words text-ink-2">{formatTimestamp(flow.ts)}</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 xl:hidden">传感器 / 流编号</span>
							<span class="block truncate text-ink" title={flow.sensor_id}>{flow.sensor_id}</span>
							<span class="block break-all font-mono text-[11px] text-ink-3" title={flow.flow_id}>
								{formatFlowId(flow.flow_id)}
							</span>
						</div>
						<div class="col-span-2 min-w-0 xl:col-span-1">
							<span class="block text-[11px] text-ink-3 xl:hidden">源 → 目标</span>
							<span class="num block break-all text-[12px] text-ink">
								{flow.src_ip}:{flow.src_port} → {flow.dest_ip}:{flow.dest_port}
							</span>
							{#if flow.pcap_ref}
								<span class="mt-0.5 block text-[11px] text-ink-3">抓包文件已生成</span>
							{/if}
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 xl:hidden">协议</span>
							<span
								class="inline-flex items-center border border-line bg-sunken px-1 font-mono text-[11px] leading-4 text-ink-2"
							>
								{trafficProtocolLabel(flow)}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 xl:hidden">状态</span>
							<span class="text-ink-2">{flowStateLabel(flow.flow_state)}</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 xl:hidden">字节 / 包</span>
							<span class="num block text-ink-2">
								{formatTrafficBytes(flow.bytes_toserver)} / {formatTrafficBytes(flow.bytes_toclient)}
							</span>
							<span class="num block text-[11px] text-ink-3">
								{formatNumber(flow.packets_toserver)} / {formatNumber(flow.packets_toclient)} 包
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 xl:hidden">开始 / 结束</span>
							<span class="num block break-words text-[11px] text-ink-2">
								{formatTimestamp(flow.flow_start)}
							</span>
							<span class="num block break-words text-[11px] text-ink-3">
								{formatTimestamp(flow.flow_end)}
							</span>
						</div>
						<div class="min-w-0">
							<!-- eslint-disable svelte/no-navigation-without-resolve -->
							<a
								href={alertHref(flow)}
								class="btn btn-sm btn-secondary text-link"
								title="按来源/目标 IP、目的端口与传感器筛选告警"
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
				class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
				role="alert"
			>
				<span class="min-w-0 break-words">加载更多失败：{loadMoreError}</span>
				<button
					type="button"
					class="btn btn-sm btn-danger shrink-0"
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
					class="btn btn-md btn-secondary"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '加载中…' : '加载更多'}
				</button>
			</div>
		{/if}
	{/if}
</div>
