<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import { describeApiError, listEvents, type EventItem } from '$lib/api/client';
	import {
		localInputToRfc3339,
		presetFrom,
		rfc3339ToLocalInput
	} from '$lib/alerts/filters';
	import { isLatestRequest, nextRequestTicket, shouldClearLoading } from '$lib/alerts/listRequest';
	import {
		buildAlertLinkQuery,
		buildEventQuery,
		cloneEventFilters,
		decideEventUrlSync,
		EVENT_KINDS,
		emptyEventFilters,
		normalizeEventFilters,
		serializeEventFilters,
		validateEventFilters,
		type EventFilters,
		type EventKind
	} from '$lib/traffic/filters';
	import {
		EVENT_KIND_LABELS,
		eventKey,
		eventKindLabel,
		eventNameValue,
		formatFlowId,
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

	type EventTextField =
		| 'sensor_id'
		| 'flow_id'
		| 'ip'
		| 'src_ip'
		| 'dst_ip'
		| 'src_port'
		| 'dst_port'
		| 'port'
		| 'domain';

	let kind = $state<EventKind>('dns');
	let events = $state<EventItem[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let firstLoadError = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let requestId = 0;

	let filters = $state<EventFilters>(emptyEventFilters());
	let draft = $state<EventFilters>(emptyEventFilters());
	let filterError = $state<string | null>(null);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;

	let urlInitialized = false;
	let lastSeenSearch: string | null = null;

	let activeCount = $derived([...serializeEventFilters(kind, filters).keys()].filter((k) => k !== 'type').length);
	let nameLabel = $derived(
		kind === 'dns' ? '查询域名 / 应答' : kind === 'tls' ? 'SNI / 指纹' : 'Host / URL'
	);

	function alertHref(event: EventItem): string {
		const query = buildAlertLinkQuery(event);
		return `${alertsBase}${query ? `?${query}` : ''}`;
	}

	function clearDebounce(): void {
		if (debounceTimer !== null) {
			clearTimeout(debounceTimer);
			debounceTimer = null;
		}
	}

	function writeFiltersToUrl(nextKind: EventKind, next: EventFilters): void {
		const search = serializeEventFilters(nextKind, next).toString();
		const target = `${resolve('/events')}${search ? `?${search}` : ''}${page.url.hash}`;
		// `$app/navigation`'s replaceState does not update `page.url`; a
		// client-side `goto` with replaceState keeps page.url and history in
		// sync with type and filters.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current filters intact.
		});
	}

	function syncFromUrl(search: string): void {
		const decision = decideEventUrlSync({
			search,
			currentKind: untrack(() => kind),
			currentFilters: untrack(() => filters),
			urlInitialized
		});
		if (decision.action === 'noop') return;
		urlInitialized = true;
		kind = decision.kind;
		filters = cloneEventFilters(decision.filters);
		draft = cloneEventFilters(decision.filters);
		if (decision.action === 'invalid') {
			requestId = nextRequestTicket(requestId);
			filterError = decision.validationError;
			firstLoadError = null;
			loadMoreError = null;
			loading = false;
			loadingMore = false;
			events = [];
			nextCursor = null;
			return;
		}
		filterError = null;
		void loadFirstPage(decision.kind, decision.filters);
	}

	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		lastSeenSearch = search;
		syncFromUrl(search);
	});

	async function loadFirstPage(activeKind: EventKind, active: EventFilters): Promise<void> {
		const current = nextRequestTicket(requestId);
		requestId = current;
		loading = true;
		loadingMore = false;
		firstLoadError = null;
		loadMoreError = null;
		try {
			const result = await listEvents(activeKind, {
				limit: PAGE_SIZE,
				...buildEventQuery(active)
			});
			if (!isLatestRequest(current, requestId)) return;
			events = result.items;
			nextCursor = result.next_cursor ?? null;
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return;
			events = [];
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
		const activeKind = kind;
		const activeFilters = cloneEventFilters(filters);
		try {
			const result = await listEvents(activeKind, {
				limit: PAGE_SIZE,
				cursor,
				...buildEventQuery(activeFilters)
			});
			if (!isLatestRequest(current, requestId)) return;
			const seen = new Set(events.map((item) => eventKey(activeKind, item)));
			const fresh = result.items.filter((item) => !seen.has(eventKey(activeKind, item)));
			events = [...events, ...fresh];
			nextCursor = result.next_cursor ?? null;
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return;
			loadMoreError = describeApiError(error);
		} finally {
			if (isLatestRequest(current, requestId)) loadingMore = false;
		}
	}

	function applyNow(): void {
		clearDebounce();
		const next = normalizeEventFilters(cloneEventFilters(draft));
		const invalid = validateEventFilters(next);
		if (invalid) {
			filterError = invalid;
			return;
		}
		filterError = null;
		filters = next;
		draft = cloneEventFilters(next);
		writeFiltersToUrl(kind, next);
		void loadFirstPage(kind, next);
	}

	function scheduleApply(): void {
		clearDebounce();
		debounceTimer = setTimeout(() => {
			debounceTimer = null;
			applyNow();
		}, 300);
	}

	function selectKind(nextKind: EventKind): void {
		if (nextKind === kind && filterError === null) return;
		clearDebounce();
		const next = normalizeEventFilters(cloneEventFilters(filters));
		const invalid = validateEventFilters(next);
		if (invalid) {
			filterError = invalid;
			return;
		}
		kind = nextKind;
		filters = next;
		draft = cloneEventFilters(next);
		filterError = null;
		writeFiltersToUrl(nextKind, next);
		void loadFirstPage(nextKind, next);
	}

	function onTextFilterInput(field: EventTextField, event: Event): void {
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
		draft = emptyEventFilters();
		applyNow();
	}

	function refresh(): void {
		if (filterError) return;
		clearDebounce();
		void loadFirstPage(kind, filters);
	}

	onMount(() => () => clearDebounce());
</script>

<svelte:head>
	<title>事件 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">事件</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				DNS / TLS / HTTP 应用层事件 · 数据源 GET /api/v1/events/&#123;event_type&#125; · 支持顶层统一检索或下方精确筛选
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span class="rounded-full bg-white px-2 py-0.5 text-[11px] text-slate-500 ring-1 ring-slate-200">
				已加载 {formatNumber(events.length)} 条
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

	<div class="flex flex-wrap items-center gap-1" role="tablist" aria-label="事件类型">
		{#each EVENT_KINDS as option (option)}
			<button
				type="button"
				role="tab"
				aria-selected={kind === option}
				class="rounded-md px-3 py-1.5 text-xs font-medium transition-colors {kind === option
					? 'bg-sky-600 text-white'
					: 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50'}"
				onclick={() => selectKind(option)}
			>
				{EVENT_KIND_LABELS[option]}
			</button>
		{/each}
		<span class="ml-1 text-[11px] text-slate-400">
			当前：{eventKindLabel(kind)} · 切换类型保留筛选条件并写入 URL 的 type 参数
		</span>
	</div>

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
				<span class="text-slate-500">域名（domain：query / SNI / Host）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="如 example.com（大小写不敏感）"
					value={draft.domain}
					oninput={(event) => onTextFilterInput('domain', event)}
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
			<p class="text-xs text-slate-500">正在加载事件…</p>
		</div>
	{:else if firstLoadError}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">事件加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{firstLoadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={refresh}
			>
				重试
			</button>
		</div>
	{:else if events.length === 0}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			<p>没有匹配的 {eventKindLabel(kind)} 事件</p>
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
				class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 lg:grid lg:grid-cols-[150px_90px_minmax(0,1.5fr)_96px_minmax(0,1.6fr)_80px] lg:items-center lg:gap-2"
				aria-hidden="true"
			>
				<span>时间</span>
				<span>传感器 / flow_id</span>
				<span>源 → 目标</span>
				<span>协议</span>
				<span>{nameLabel}</span>
				<span>操作</span>
			</div>
			<ul class="divide-y divide-slate-100">
				{#each events as event (eventKey(kind, event))}
					{@const name = eventNameValue(kind, event)}
					<li
						class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-xs lg:grid-cols-[150px_90px_minmax(0,1.5fr)_96px_minmax(0,1.6fr)_80px] lg:items-start lg:gap-2"
					>
						<div class="min-w-0 lg:text-[11px]">
							<span class="block text-[10px] text-slate-400 lg:hidden">时间</span>
							<span class="font-mono break-words text-slate-700">{formatTimestamp(event.ts)}</span>
						</div>
						<div class="min-w-0 lg:text-[11px]">
							<span class="block text-[10px] text-slate-400 lg:hidden">传感器 / flow_id</span>
							<span class="block truncate text-slate-700" title={event.sensor_id}>{event.sensor_id}</span>
							<span class="block break-all font-mono text-[10px] text-slate-400" title={event.flow_id}>
								{formatFlowId(event.flow_id)}
							</span>
						</div>
						<div class="col-span-2 min-w-0 lg:col-span-1">
							<span class="block text-[10px] text-slate-400 lg:hidden">源 → 目标</span>
							<span class="block break-all font-mono text-[11px] text-slate-800">
								{event.src_ip}:{event.src_port} → {event.dest_ip}:{event.dest_port}
							</span>
						</div>
						<div class="min-w-0 lg:text-[11px]">
							<span class="block text-[10px] text-slate-400 lg:hidden">协议</span>
							<span class="text-slate-700">{trafficProtocolLabel(event)}</span>
						</div>
						<div class="col-span-2 min-w-0 lg:col-span-1">
							<span class="block text-[10px] text-slate-400 lg:hidden">{name.label}</span>
							<span class="block break-all text-[11px] font-medium text-slate-800">{name.value}</span>
							<span class="block break-all text-[10px] text-slate-500">{name.detail}</span>
							{#if kind === 'dns' && event.answers && event.answers.length > 0}
								<span class="mt-0.5 block break-all font-mono text-[10px] text-slate-400">
									应答：{event.answers.join(', ')}
								</span>
							{/if}
							{#if kind === 'tls' && (event.subject || event.issuer)}
								<span class="mt-0.5 block break-all text-[10px] text-slate-400">
									{event.subject || '—'} / {event.issuer || '—'}
								</span>
							{/if}
							{#if kind === 'http' && event.user_agent}
								<span class="mt-0.5 block break-all text-[10px] text-slate-400">
									UA：{event.user_agent}
								</span>
							{/if}
						</div>
						<div class="min-w-0">
							<!-- eslint-disable svelte/no-navigation-without-resolve -->
							<a
								href={alertHref(event)}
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
