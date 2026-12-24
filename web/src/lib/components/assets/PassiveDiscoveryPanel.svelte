<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		describeApiError,
		listPassiveCertificates,
		listPassiveDomains,
		listPassiveHosts,
		listPassiveServices,
		listPassiveUrls,
		type AssetProfileWindow,
		type PassiveCertificateItem,
		type PassiveDomainItem,
		type PassiveHost,
		type PassiveServiceItem,
		type PassiveUrlItem,
		type ProfileRetention
	} from '$lib/api/client';
	import {
		PASSIVE_DEFAULT_DAYS,
		PASSIVE_DEFAULT_LIMIT,
		PASSIVE_LIMIT_OPTIONS,
		PASSIVE_LIST_DAY_OPTIONS,
		PASSIVE_TYPES,
		PASSIVE_WINDOW_LIMIT_NOTE,
		defaultPassiveQuery,
		manualAssetLabel,
		parsePassiveSearch,
		passiveListDays,
		passiveListQueryEqual,
		passiveProfileDays,
		passiveRetentionLabel,
		serializePassiveQuery,
		truncatedLabel,
		validatePassiveQuery,
		type PassiveQuery,
		type PassiveType
	} from '$lib/assets/passive';
	import { assetTypeLabel } from '$lib/assets/model';
	import { formatBytes } from '$lib/alerts/format';
	import HostProfileDrawer from './HostProfileDrawer.svelte';
	import { nextTabIndex } from '$lib/ui/tabs';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const assetsPath = resolve('/assets');
	const PASSIVE_TYPE_IDS = PASSIVE_TYPES.map((entry) => entry.id);

	type PassiveListResult =
		| {
				type: 'hosts';
				items: PassiveHost[];
				nextCursor: string | null;
				truncated: boolean;
				window: AssetProfileWindow;
				retention: ProfileRetention;
		  }
		| {
				type: 'domains';
				items: PassiveDomainItem[];
				nextCursor: string | null;
				truncated: boolean;
				window: AssetProfileWindow;
				retention: ProfileRetention;
		  }
		| {
				type: 'urls';
				items: PassiveUrlItem[];
				nextCursor: string | null;
				truncated: boolean;
				window: AssetProfileWindow;
				retention: ProfileRetention;
		  }
		| {
				type: 'certificates';
				items: PassiveCertificateItem[];
				nextCursor: string | null;
				truncated: boolean;
				window: AssetProfileWindow;
				retention: ProfileRetention;
		  }
		| {
				type: 'services';
				items: PassiveServiceItem[];
				nextCursor: string | null;
				truncated: boolean;
				window: AssetProfileWindow;
				retention: ProfileRetention;
		  };

	let query = $state<PassiveQuery>(defaultPassiveQuery());
	let searchInput = $state('');

	let hosts = $state<PassiveHost[]>([]);
	let domains = $state<PassiveDomainItem[]>([]);
	let urls = $state<PassiveUrlItem[]>([]);
	let certificates = $state<PassiveCertificateItem[]>([]);
	let services = $state<PassiveServiceItem[]>([]);
	let resultWindow = $state<AssetProfileWindow | null>(null);
	let retention = $state<ProfileRetention | null>(null);
	let nextCursor = $state<string | null>(null);
	let servicesTruncated = $state(false);

	let loading = $state(true);
	let refreshing = $state(false);
	let loadingMore = $state(false);
	let paramError = $state<string | null>(null);
	let loadError = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let failedAction = $state<'refresh' | 'loadMore' | null>(null);

	let requestId = 0;
	let alive = true;
	let lastSeenSearch: string | null = null;
	let urlInitialized = false;

	let limitOptions = $derived(
		[...new Set([...PASSIVE_LIMIT_OPTIONS, query.limit])].sort((left, right) => left - right)
	);
	let searchFieldLabel = $derived(
		query.type === 'hosts'
			? '搜索主机 IP'
			: query.type === 'domains'
				? '搜索域名'
				: query.type === 'urls'
					? '搜索 URL 主机或路径'
					: query.type === 'certificates'
						? '搜索证书指纹/主题/颁发者/SNI'
						: '搜索协议或应用协议'
	);

	onMount(() => {
		alive = true;
		return () => {
			alive = false;
			requestId += 1;
		};
	});

	function writeUrl(next: PassiveQuery): void {
		const search = serializePassiveQuery(next).toString();
		const target = `${assetsPath}?${search}${page.url.hash}`;
		// Keep page.url/history in sync with the passive query (same reason as
		// the manual asset list: replaceState does not update page.url).
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current query intact.
		});
	}

	function clearItems(): void {
		hosts = [];
		domains = [];
		urls = [];
		certificates = [];
		services = [];
		resultWindow = null;
		retention = null;
		nextCursor = null;
		servicesTruncated = false;
	}

	function itemCount(type: PassiveType = query.type): number {
		switch (type) {
			case 'hosts':
				return hosts.length;
			case 'domains':
				return domains.length;
			case 'urls':
				return urls.length;
			case 'certificates':
				return certificates.length;
			case 'services':
				return services.length;
		}
	}

	async function fetchList(
		active: PassiveQuery,
		cursor: string | undefined
	): Promise<PassiveListResult> {
		const days = passiveListDays(active.days);
		const q = active.q || undefined;
		const limit = active.limit;
		switch (active.type) {
			case 'hosts': {
				const result = await listPassiveHosts({ days, q, limit, cursor });
				return {
					type: 'hosts',
					items: result.items,
					nextCursor: result.next_cursor ?? null,
					truncated: false,
					window: result.window,
					retention: result.retention
				};
			}
			case 'domains': {
				const result = await listPassiveDomains({ days, q, limit, cursor });
				return {
					type: 'domains',
					items: result.items,
					nextCursor: result.next_cursor ?? null,
					truncated: false,
					window: result.window,
					retention: result.retention
				};
			}
			case 'urls': {
				const result = await listPassiveUrls({ days, q, limit, cursor });
				return {
					type: 'urls',
					items: result.items,
					nextCursor: result.next_cursor ?? null,
					truncated: false,
					window: result.window,
					retention: result.retention
				};
			}
			case 'certificates': {
				const result = await listPassiveCertificates({ days, q, limit, cursor });
				return {
					type: 'certificates',
					items: result.items,
					nextCursor: result.next_cursor ?? null,
					truncated: false,
					window: result.window,
					retention: result.retention
				};
			}
			case 'services': {
				const result = await listPassiveServices({ days, q, limit });
				return {
					type: 'services',
					items: result.items,
					nextCursor: null,
					truncated: result.truncated,
					window: result.window,
					retention: result.retention
				};
			}
		}
	}

	function applyResult(result: PassiveListResult, append: boolean): void {
		switch (result.type) {
			case 'hosts':
				hosts = append ? [...hosts, ...result.items] : result.items;
				break;
			case 'domains':
				domains = append ? [...domains, ...result.items] : result.items;
				break;
			case 'urls':
				urls = append ? [...urls, ...result.items] : result.items;
				break;
			case 'certificates':
				certificates = append ? [...certificates, ...result.items] : result.items;
				break;
			case 'services':
				services = append ? [...services, ...result.items] : result.items;
				break;
		}
		resultWindow = result.window;
		retention = result.retention;
		nextCursor = result.nextCursor;
		servicesTruncated = result.truncated;
	}

	async function loadFirst(active: PassiveQuery, reset: boolean): Promise<void> {
		const current = ++requestId;
		// A newer list request supersedes any pending load-more request; its
		// stale ticket will no longer clear loadingMore in its finally block.
		loadingMore = false;
		if (reset) {
			loading = true;
			refreshing = false;
			clearItems();
		} else {
			refreshing = true;
			loading = false;
		}
		loadError = null;
		actionError = null;
		failedAction = null;
		try {
			const result = await fetchList(active, active.cursor || undefined);
			if (!alive || current !== requestId) return;
			applyResult(result, false);
			loadError = null;
		} catch (error) {
			if (!alive || current !== requestId) return;
			const message = describeApiError(error);
			if (reset || itemCount(active.type) === 0) {
				loadError = message;
			} else {
				actionError = `刷新被动发现列表失败：${message}`;
				failedAction = 'refresh';
			}
		} finally {
			if (alive && current === requestId) {
				loading = false;
				refreshing = false;
			}
		}
	}

	async function loadMore(): Promise<void> {
		if (!nextCursor || loading || refreshing || loadingMore || paramError) return;
		const active = query;
		const cursor = nextCursor;
		const current = ++requestId;
		loadingMore = true;
		actionError = null;
		failedAction = null;
		try {
			const result = await fetchList(active, cursor);
			if (!alive || current !== requestId) return;
			applyResult(result, true);
			loadError = null;
		} catch (error) {
			if (!alive || current !== requestId) return;
			actionError = `加载更多失败：${describeApiError(error)}`;
			failedAction = 'loadMore';
			loadingMore = false;
		} finally {
			if (alive && current === requestId) loadingMore = false;
		}
	}

	function retryFailed(): void {
		if (failedAction === 'loadMore') {
			void loadMore();
		} else {
			manualRefresh();
		}
	}

	function syncFromUrl(search: string): void {
		const parsed = parsePassiveSearch(search);
		if (parsed.error) {
			requestId += 1;
			urlInitialized = true;
			paramError = parsed.error;
			loadError = null;
			actionError = null;
			failedAction = null;
			loading = false;
			refreshing = false;
			loadingMore = false;
			clearItems();
			query = defaultPassiveQuery();
			searchInput = '';
			return;
		}
		const hadError = paramError !== null;
		paramError = null;
		const next = parsed.query;
		const listChanged = !urlInitialized || hadError || !passiveListQueryEqual(next, query);
		const hostChanged = next.host !== query.host;
		if (urlInitialized && !hadError && !listChanged && !hostChanged) return;
		urlInitialized = true;
		query = next;
		searchInput = next.q;
		if (listChanged) {
			void loadFirst(next, true);
		}
	}

	// Follow externally changed query strings (initial load, deep links,
	// manual URL edits). Everything except page.url.search runs inside untrack
	// so updating query during page navigation cannot retrigger this effect.
	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		untrack(() => {
			lastSeenSearch = search;
			syncFromUrl(search);
		});
	});

	function applyQuery(next: PassiveQuery): void {
		paramError = null;
		loadError = null;
		actionError = null;
		failedAction = null;
		query = next;
		writeUrl(next);
		void loadFirst(next, true);
	}

	function submitSearch(event?: SubmitEvent): void {
		event?.preventDefault();
		const next = { ...query, q: searchInput.trim(), cursor: '' };
		const error = validatePassiveQuery(next);
		if (error) {
			actionError = error;
			failedAction = null;
			return;
		}
		applyQuery(next);
	}

	function clearSearch(): void {
		searchInput = '';
		submitSearch();
	}

	function resetParamError(): void {
		searchInput = '';
		applyQuery(defaultPassiveQuery());
	}

	function clearFiltersAndRetry(): void {
		searchInput = '';
		applyQuery({
			...query,
			q: '',
			days: PASSIVE_DEFAULT_DAYS,
			limit: PASSIVE_DEFAULT_LIMIT,
			cursor: ''
		});
	}

	function manualRefresh(): void {
		if (paramError) return;
		const reset = itemCount() === 0;
		void loadFirst(query, reset);
	}

	function handleTypeTabKeydown(event: KeyboardEvent): void {
		if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
		const current = PASSIVE_TYPE_IDS.indexOf(query.type);
		const next = nextTabIndex(current, PASSIVE_TYPE_IDS.length, event.key);
		if (next === null) return;
		event.preventDefault();
		const nextType = PASSIVE_TYPE_IDS[next];
		changeType(nextType);
		document.getElementById(`passive-type-tab-${nextType}`)?.focus();
	}

	function changeType(type: PassiveType): void {
		if (type === query.type) return;
		const next = { ...query, type, cursor: '' };
		applyQuery(next);
	}

	function changeListDays(raw: string): void {
		const value = Number(raw);
		const allowed = PASSIVE_LIST_DAY_OPTIONS.some((option) => option.days === value);
		const days = allowed ? value : passiveListDays(query.days);
		if (days === query.days) return;
		const next = { ...query, days, cursor: '' };
		applyQuery(next);
	}

	function changeLimit(raw: string): void {
		const value = Number(raw);
		if (!Number.isInteger(value) || value < 1 || value > 200 || value === query.limit) return;
		const next = { ...query, limit: value, cursor: '' };
		applyQuery(next);
	}

	function openProfile(ip: string): void {
		if (!ip || ip === query.host) return;
		const next = { ...query, host: ip };
		query = next;
		writeUrl(next);
	}

	function closeProfile(): void {
		if (!query.host) return;
		const next = { ...query, host: '' };
		query = next;
		writeUrl(next);
	}

	function changeProfileDays(days: number): void {
		if (days === query.days) return;
		const previousEffective = passiveListDays(query.days);
		const next = { ...query, days };
		query = next;
		writeUrl(next);
		if (passiveListDays(next.days) !== previousEffective) {
			void loadFirst(next, false);
		}
	}

	function hostKey(host: PassiveHost): string {
		return host.ip;
	}

	function domainKey(domain: PassiveDomainItem): string {
		return domain.name;
	}

	function urlKey(url: PassiveUrlItem): string {
		return `${url.host}\u0000${url.uri}`;
	}

	function certificateKey(certificate: PassiveCertificateItem): string {
		return certificate.fingerprint;
	}

	function serviceKey(service: PassiveServiceItem): string {
		return `${service.port}:${service.proto}:${service.app_proto}`;
	}
</script>

<div class="min-w-0 space-y-3" data-testid="passive-discovery-panel">
	<div
		class="flex flex-wrap items-center gap-1 border-b border-line"
		role="tablist"
		aria-label="被动发现类型"
		tabindex="-1"
		onkeydown={handleTypeTabKeydown}
	>
		{#each PASSIVE_TYPES as type (type.id)}
			<button
				type="button"
				role="tab"
				id={`passive-type-tab-${type.id}`}
				aria-selected={query.type === type.id}
				aria-controls="passive-type-panel"
				tabindex={query.type === type.id ? 0 : -1}
				class="tab {query.type === type.id ? 'tab-active' : ''}"
				onclick={() => changeType(type.id)}
				data-testid={`passive-type-${type.id}`}
			>
				{type.label}
			</button>
		{/each}
	</div>

	<form
		class="panel flex flex-wrap items-end gap-2 px-3 py-2.5"
		onsubmit={(event) => submitSearch(event)}
	>
		<label class="block min-w-[160px] flex-1 basis-[200px]">
			<span class="field-label">{searchFieldLabel}</span>
			<input
				type="search"
				class="input mt-1 min-w-0"
				placeholder="输入关键词后回车或点搜索"
				bind:value={searchInput}
				data-testid="passive-search-input"
			/>
		</label>
		<label class="block">
			<span class="field-label">时间窗口</span>
			<select
				class="input mt-1 w-auto"
				value={passiveListDays(query.days)}
				onchange={(event) => changeListDays(event.currentTarget.value)}
				data-testid="passive-days-select"
			>
				{#each PASSIVE_LIST_DAY_OPTIONS as option (option.days)}
					<option value={option.days}>{option.label}</option>
				{/each}
			</select>
		</label>
		<label class="block">
			<span class="field-label">每页数量</span>
			<select
				class="input num mt-1 w-auto"
				value={query.limit}
				onchange={(event) => changeLimit(event.currentTarget.value)}
				data-testid="passive-limit-select"
			>
				{#each limitOptions as option (option)}
					<option value={option}>{option} 条/页</option>
				{/each}
			</select>
		</label>
		<button type="submit" class="btn btn-md btn-primary">
			搜索
		</button>
		{#if query.q || searchInput.trim()}
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={clearSearch}
			>
				清空搜索
			</button>
		{/if}
		<button
			type="button"
			class="btn btn-md btn-secondary"
			onclick={manualRefresh}
			disabled={loading || refreshing || loadingMore || paramError !== null}
			data-testid="passive-refresh"
		>
			{refreshing ? '刷新中…' : '刷新'}
		</button>
	</form>

	{#if actionError}
		<div
			class="flex flex-wrap items-start justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
			data-testid="passive-action-error"
		>
			<span class="min-w-0 break-words">{actionError}</span>
			<span class="flex shrink-0 items-center gap-1">
				{#if failedAction}
					<button
						type="button"
						class="btn btn-sm btn-danger"
						onclick={retryFailed}
						disabled={loading || refreshing || loadingMore}
					>
						重试
					</button>
				{/if}
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => {
						actionError = null;
						failedAction = null;
					}}
				>
					关闭
				</button>
			</span>
		</div>
	{/if}

	<div id="passive-type-panel" role="tabpanel" aria-labelledby={`passive-type-tab-${query.type}`}>
		{#if paramError}
			<div
				class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
				role="alert"
				data-testid="passive-param-error"
			>
				<p class="font-medium">被动发现参数无效</p>
				<p class="break-words text-[12px]">{paramError}</p>
				<button type="button" class="btn btn-sm btn-danger" onclick={resetParamError}>
					重置筛选
				</button>
			</div>
		{:else if loading}
			<div class="space-y-3" aria-busy="true">
				<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
					{#each [0, 1] as slot (slot)}
						<div class="h-28 animate-pulse border border-line bg-sunken"></div>
					{/each}
				</div>
				<p class="text-[12px] text-ink-3">正在加载被动发现数据…</p>
			</div>
		{:else if loadError}
			<div
				class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
				role="alert"
				data-testid="passive-load-error"
			>
				<p class="font-medium">被动发现数据加载失败</p>
				<p class="break-words text-[12px]">{loadError}</p>
				<span class="flex flex-wrap items-center gap-2">
					<button type="button" class="btn btn-sm btn-danger" onclick={() => void loadFirst(query, true)}>
						重试
					</button>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={clearFiltersAndRetry}
						data-testid="passive-clear-filters"
					>
						清除筛选并重试
					</button>
				</span>
			</div>
		{:else if resultWindow && retention}
			<div
				class="panel flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-[12px] text-ink-2"
				data-testid="passive-list-summary"
			>
				<span class="min-w-0 break-words">
					时间窗口：<span class="num">{formatTimestamp(resultWindow.from)}</span> ~
					<span class="num">{formatTimestamp(resultWindow.to)}</span>
					· 已加载 <span class="num">{formatNumber(itemCount())}</span> 条
					{#if query.q}· 搜索：{query.q}{/if}
				</span>
				<span class="min-w-0 break-words text-[11px] text-ink-3">{passiveRetentionLabel(retention)}</span>
			</div>
			<p class="mt-1 break-words text-[11px] text-ink-3">{PASSIVE_WINDOW_LIMIT_NOTE}</p>

			{#if itemCount() === 0}
				<div class="panel p-8 text-center text-[12px] text-ink-3" data-testid="passive-empty">
					{#if query.q}
						<p>
							没有匹配「{query.q}」的{query.type === 'hosts'
								? '主机'
								: (PASSIVE_TYPES.find((entry) => entry.id === query.type)?.label ?? '')}记录。
						</p>
						<button type="button" class="btn btn-sm btn-secondary mt-2" onclick={clearSearch}>
							清空搜索
						</button>
					{:else}
						<p>
							当前时间窗口内未发现{query.type === 'hosts'
								? '内网主机'
								: (PASSIVE_TYPES.find((entry) => entry.id === query.type)?.label ?? '')}记录。
						</p>
						<p class="mt-1">可尝试延长时间窗口或调整搜索条件。</p>
					{/if}
				</div>
			{:else}
				<div class="mt-2 min-w-0 space-y-2" data-testid="passive-list">
					{#if query.type === 'hosts'}
						<ul class="space-y-2">
							{#each hosts as host (hostKey(host))}
								<li class="panel-sunken min-w-0 p-3" data-testid="passive-host-item">
									<div class="flex flex-wrap items-start justify-between gap-2">
										<div class="min-w-0">
											<div class="flex flex-wrap items-center gap-1.5">
												<button
													type="button"
													class="num min-w-0 break-all text-left text-[14px] leading-5 font-semibold text-link hover:text-link-hover hover:underline"
													onclick={() => openProfile(host.ip)}
													title={`查看 ${host.ip} 主机画像`}
												>
													{host.ip}
												</button>
												<span class="badge border-primary-line bg-primary-tint text-primary">内网</span>
												{#if host.manual_asset}
													<span
														class="badge border-ok-line bg-ok-bg text-ok"
														title={`手工录入资产：${host.manual_asset.name}（${assetTypeLabel(host.manual_asset.asset_type)}）`}
														data-testid="passive-host-manual-asset"
													>
														{manualAssetLabel(host.manual_asset)}
													</span>
												{/if}
											</div>
											<p class="mt-1 break-words text-[11px] text-ink-3">
												首次发现 <span class="num">{formatTimestamp(host.first_seen)}</span> ·
												最近发现 <span class="num">{formatTimestamp(host.last_seen)}</span>
											</p>
										</div>
										<button
											type="button"
											class="btn btn-sm btn-secondary shrink-0"
											data-testid="passive-host-open-profile"
											onclick={() => openProfile(host.ip)}
										>
											查看画像
										</button>
									</div>
									<dl class="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[12px] sm:grid-cols-4">
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">会话</dt>
											<dd class="num text-ink-2">{formatNumber(host.flows)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">字节</dt>
											<dd class="num break-words text-ink-2">{formatBytes(host.bytes)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">数据包</dt>
											<dd class="num text-ink-2">{formatNumber(host.packets)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">来源/目标会话</dt>
											<dd class="num text-ink-2">
												{formatNumber(host.as_source_flows)} / {formatNumber(host.as_destination_flows)}
											</dd>
										</div>
									</dl>
								</li>
							{/each}
						</ul>
					{:else if query.type === 'domains'}
						<ul class="space-y-2">
							{#each domains as domain (domainKey(domain))}
								<li class="panel-sunken min-w-0 p-3" data-testid="passive-domain-item">
									<h3 class="break-all text-[14px] leading-5 font-semibold text-ink">
										{domain.name}
									</h3>
									<p class="mt-1 break-words text-[11px] text-ink-3">
										首次发现 <span class="num">{formatTimestamp(domain.first_seen)}</span> ·
										最近发现 <span class="num">{formatTimestamp(domain.last_seen)}</span>
									</p>
									<dl class="mt-2 grid grid-cols-3 gap-x-3 gap-y-1 text-[12px]">
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">DNS 查询</dt>
											<dd class="num text-ink-2">{formatNumber(domain.dns_queries)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">HTTP 请求</dt>
											<dd class="num text-ink-2">{formatNumber(domain.http_requests)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">TLS 连接</dt>
											<dd class="num text-ink-2">{formatNumber(domain.tls_connections)}</dd>
										</div>
									</dl>
								</li>
							{/each}
						</ul>
					{:else if query.type === 'urls'}
						<ul class="space-y-2">
							{#each urls as url (urlKey(url))}
								<li class="panel-sunken min-w-0 p-3" data-testid="passive-url-item">
									<div class="flex flex-wrap items-center gap-1.5">
										<span class="badge border-line bg-sunken text-ink-2">{url.method || '—'}</span>
										<span class="num badge border-line bg-sunken text-ink-2">{url.status}</span>
										<span class="text-[11px] text-ink-3">
											请求 <span class="num">{formatNumber(url.requests)}</span> 次
										</span>
									</div>
									<h3 class="mt-1 break-all font-mono text-[13px] leading-5 font-semibold text-ink">
										{url.host}{url.uri}
									</h3>
									<p class="mt-1 break-words text-[11px] text-ink-3">
										首次发现 <span class="num">{formatTimestamp(url.first_seen)}</span> ·
										最近发现 <span class="num">{formatTimestamp(url.last_seen)}</span>
									</p>
								</li>
							{/each}
						</ul>
					{:else if query.type === 'certificates'}
						<ul class="space-y-2">
							{#each certificates as certificate (certificateKey(certificate))}
								<li class="panel-sunken min-w-0 p-3" data-testid="passive-certificate-item">
									<h3 class="break-all text-[14px] leading-5 font-semibold text-ink">
										{certificate.sni || '（无 SNI）'}
									</h3>
									<dl class="mt-1.5 grid grid-cols-1 gap-x-3 gap-y-1 text-[12px] sm:grid-cols-2">
										<div class="min-w-0 sm:col-span-2">
											<dt class="text-[11px] text-ink-3">证书指纹</dt>
											<dd class="num break-all text-ink-2">{certificate.fingerprint || '—'}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">主题</dt>
											<dd class="break-all text-ink-2">{certificate.subject || '—'}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">颁发者</dt>
											<dd class="break-all text-ink-2">{certificate.issuer || '—'}</dd>
										</div>
										<div class="min-w-0 sm:col-span-2">
											<dt class="text-[11px] text-ink-3">有效期</dt>
											<dd class="num break-all text-ink-2">
												{formatTimestamp(certificate.not_before)} ~ {formatTimestamp(certificate.not_after)}
											</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">连接数</dt>
											<dd class="num text-ink-2">{formatNumber(certificate.connections)}</dd>
										</div>
										<div class="min-w-0 sm:col-span-2">
											<dt class="text-[11px] text-ink-3">首末见</dt>
											<dd class="num break-all text-[11px] text-ink-3">
												{formatTimestamp(certificate.first_seen)} ~ {formatTimestamp(certificate.last_seen)}
											</dd>
										</div>
									</dl>
								</li>
							{/each}
						</ul>
					{:else if query.type === 'services'}
						<ul class="space-y-2">
							{#each services as service (serviceKey(service))}
								<li class="panel-sunken min-w-0 p-3" data-testid="passive-service-item">
									<div class="flex flex-wrap items-center justify-between gap-2">
										<h3 class="num min-w-0 break-all text-[14px] leading-5 font-semibold text-ink">
											{service.port}/{service.proto || '—'}
											{#if service.app_proto}
												<span class="ml-1 text-[12px] font-normal text-ink-3">{service.app_proto}</span>
											{/if}
										</h3>
										<span class="text-[11px] text-ink-3">
											会话 <span class="num">{formatNumber(service.flows)}</span>
										</span>
									</div>
									<dl class="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[12px] sm:grid-cols-4">
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">字节</dt>
											<dd class="num break-words text-ink-2">{formatBytes(service.bytes)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">目标地址数</dt>
											<dd class="num text-ink-2">{formatNumber(service.destinations)}</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">首次发现</dt>
											<dd class="num break-all text-[11px] text-ink-2">
												{formatTimestamp(service.first_seen)}
											</dd>
										</div>
										<div class="min-w-0">
											<dt class="text-[11px] text-ink-3">最近发现</dt>
											<dd class="num break-all text-[11px] text-ink-2">
												{formatTimestamp(service.last_seen)}
											</dd>
										</div>
									</dl>
								</li>
							{/each}
						</ul>
					{/if}
				</div>

				{#if query.type !== 'services' && nextCursor}
					<div
						class="mt-2 flex flex-wrap items-center justify-between gap-2"
						data-testid="passive-truncation"
					>
						<p class="text-[11px] text-ink-3">还有更多记录未加载。</p>
						<button
							type="button"
							class="btn btn-md btn-secondary"
							data-testid="passive-load-more"
							onclick={() => void loadMore()}
							disabled={loadingMore || loading || refreshing}
						>
							{loadingMore ? '加载中…' : '加载更多'}
						</button>
					</div>
				{/if}
				{#if query.type === 'services' && servicesTruncated}
					<p class="mt-2 text-[11px] text-ink-3" data-testid="passive-truncation">
						{truncatedLabel('services-list', query.limit)}
					</p>
				{/if}
			{/if}
		{/if}
	</div>

	{#if query.host}
		{#key query.host}
			<HostProfileDrawer
				host={query.host}
				days={passiveProfileDays(query.days)}
				onClose={closeProfile}
				onDaysChange={changeProfileDays}
			/>
		{/key}
	{/if}
</div>
