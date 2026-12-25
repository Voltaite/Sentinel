<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		ApiError,
		createWatchTarget,
		deleteWatchTarget,
		describeApiError,
		listWatchGroups,
		listWatchTargets,
		updateWatchTarget,
		type WatchGroup,
		type WatchTarget,
		type WatchTargetInput,
		type WatchTargetUpdateInput
	} from '$lib/api/client';
	import {
		isLatestRequest,
		nextRequestTicket,
		shouldClearLoading
	} from '$lib/alerts/listRequest';
	import { sessionStore } from '$lib/auth/session';
	import GroupManagerDialog from '$lib/components/watchlist/GroupManagerDialog.svelte';
	import ImportExportDialog from '$lib/components/watchlist/ImportExportDialog.svelte';
	import TargetFormDialog from '$lib/components/watchlist/TargetFormDialog.svelte';
	import WatchTargetDrawer from '$lib/components/watchlist/WatchTargetDrawer.svelte';
	import { dialogFocus } from '$lib/ui/dialog';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';
	import {
		activeWatchlistFilterCount,
		cloneWatchlistQuery,
		defaultWatchlistQuery,
		hasActiveWatchlistFilters,
		normalizeWatchlistQuery,
		parseWatchlistSearch,
		serializeWatchlistQuery,
		toApiParams,
		validateWatchlistQuery,
		watchlistFiltersEqual,
		withWatchlistTarget,
		WATCHLIST_DAY_OPTIONS,
		type WatchlistQuery
	} from '$lib/watchlist/filters';
	import {
		WATCH_TARGET_TYPE_OPTIONS,
		WATCH_PRIORITY_OPTIONS,
		WATCH_MATCH_OPTIONS,
		WATCHLIST_MATCH_HINT,
		alertsCellCount,
		alertsCellTime,
		describeWatchTargetError,
		formatStatTime,
		hitStateClass,
		hitStateLabel,
		matchLabel,
		priorityLabel,
		priorityMeta,
		statsStatusLabel,
		targetTypeLabel,
		trafficCellCount,
		trafficCellTime,
		trafficCellTitle,
		type TargetFormTarget,
		type WatchlistFieldErrors
	} from '$lib/watchlist/model';
	import { canWriteWatchlist, watchlistReadOnlyReason } from '$lib/watchlist/permissions';

	const PAGE_SIZE = 50;
	const trackingPath = resolve('/tracking');

	let items = $state<WatchTarget[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let refreshing = $state(false);
	let firstLoadError = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let statsAt = $state('');
	let statsStatus = $state('ok');
	let windowDays = $state(7);
	let requestId = 0;
	let alive = true;

	let query = $state<WatchlistQuery>(defaultWatchlistQuery());
	let searchInput = $state('');
	let paramError = $state<string | null>(null);
	let filterError = $state<string | null>(null);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;
	let urlInitialized = false;
	let lastSeenSearch: string | null = null;

	let groups = $state<WatchGroup[]>([]);
	let groupsError = $state<string | null>(null);
	let groupsLoading = $state(false);

	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	let editor = $state<{
		mode: 'create' | 'edit';
		target: TargetFormTarget | null;
		key: number;
	} | null>(null);
	let editorKey = 0;
	let saving = $state(false);
	let toggleBusyId = $state<string | null>(null);
	let pendingDelete = $state<TargetFormTarget | null>(null);
	let deleting = $state(false);

	let groupManagerOpen = $state(false);
	let importExportOpen = $state(false);
	let drawerDays = $state<number>(7);
	let drawerVersion = $state(0);

	let canWrite = $derived(canWriteWatchlist($sessionStore.user?.effective_role));
	let readOnlyReason = $derived(watchlistReadOnlyReason($sessionStore.user?.effective_role));
	let activeCount = $derived(activeWatchlistFilterCount(query));
	let anyFilters = $derived(hasActiveWatchlistFilters(query));
	let groupNameById = $derived.by(() => {
		const names: Record<string, string> = {};
		for (const group of groups) names[group.id] = group.name;
		return names;
	});
	let activeSummary = $derived.by(() => {
		const labels: string[] = [];
		if (query.q.trim()) labels.push(`搜索：${query.q.trim()}`);
		if (query.type) labels.push(`类型：${targetTypeLabel(query.type)}`);
		if (query.group) {
			const name =
				query.group === 'ungrouped'
					? '未分组'
					: (groupNameById[query.group] ?? '未知分组');
			labels.push(`分组：${name}`);
		}
		if (query.priority) labels.push(`关注级别：${priorityLabel(query.priority)}`);
		if (query.enabled) labels.push(`状态：${query.enabled === 'true' ? '启用' : '停用'}`);
		if (query.match !== 'any') labels.push(`命中：${matchLabel(query.match)}`);
		if (query.days !== WATCHLIST_DAY_OPTIONS[0]) {
			labels.push(`统计窗口：最近 ${query.days} 天`);
		}
		return labels;
	});

	function clearDebounce(): void {
		if (debounceTimer !== null) {
			clearTimeout(debounceTimer);
			debounceTimer = null;
		}
	}

	function writeUrl(next: WatchlistQuery, includeTarget = true): void {
		const search = serializeWatchlistQuery(next, { includeTarget }).toString();
		const target = `${trackingPath}${search ? `?${search}` : ''}${page.url.hash}`;
		// `$app/navigation`'s replaceState does not update `page.url`; a
		// client-side `goto` with replaceState keeps page.url and history in
		// sync with the filter query. The route path is resolved above.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current filters intact.
		});
	}

	function watchlistErrorMessage(error: unknown, active: WatchlistQuery): string {
		if (error instanceof ApiError && error.status === 503 && active.match !== 'any') {
			return '命中统计暂不可用，无法按命中条件筛选，请稍后重试。';
		}
		return describeApiError(error);
	}

	async function loadFirstPage(
		active: WatchlistQuery,
		options: { keepItems?: boolean } = {}
	): Promise<void> {
		const current = nextRequestTicket(requestId);
		requestId = current;
		const keep = options.keepItems === true && items.length > 0;
		loading = !keep;
		refreshing = keep;
		loadingMore = false;
		firstLoadError = null;
		loadMoreError = null;
		try {
			const result = await listWatchTargets({
				limit: PAGE_SIZE,
				...toApiParams(active)
			});
			if (!alive || !isLatestRequest(current, requestId)) return;
			items = result.items;
			nextCursor = result.next_cursor ?? null;
			statsAt = result.stats_at;
			statsStatus = result.stats_status;
			windowDays = result.window_days;
			firstLoadError = null;
			loadMoreError = null;
		} catch (error) {
			if (!alive || !isLatestRequest(current, requestId)) return;
			const message = watchlistErrorMessage(error, active);
			if (keep && items.length > 0) {
				actionError = `刷新追踪清单失败：${message}`;
			} else {
				items = [];
				nextCursor = null;
				statsAt = '';
				statsStatus = 'ok';
				windowDays = active.days;
				firstLoadError = message;
			}
		} finally {
			if (alive && shouldClearLoading(current, requestId)) {
				loading = false;
				refreshing = false;
			}
		}
	}

	async function loadMore(): Promise<void> {
		if (!nextCursor || loadingMore || loading) return;
		const current = nextRequestTicket(requestId);
		requestId = current;
		loadingMore = true;
		loadMoreError = null;
		const cursor = nextCursor;
		try {
			const result = await listWatchTargets({
				limit: PAGE_SIZE,
				cursor,
				...toApiParams(query)
			});
			if (!alive || !isLatestRequest(current, requestId)) return;
			const seen = new Set(items.map((item) => item.id));
			const fresh = result.items.filter((item) => !seen.has(item.id));
			items = [...items, ...fresh];
			nextCursor = result.next_cursor ?? null;
		} catch (error) {
			if (!alive || !isLatestRequest(current, requestId)) return;
			// Keep loaded rows and the cursor so retry resumes at the same page.
			loadMoreError = describeApiError(error);
		} finally {
			if (alive && isLatestRequest(current, requestId)) loadingMore = false;
		}
	}

	function syncFromUrl(search: string): void {
		const parsed = parseWatchlistSearch(search);
		if (parsed.error) {
			requestId = nextRequestTicket(requestId);
			urlInitialized = true;
			paramError = parsed.error;
			filterError = null;
			firstLoadError = null;
			loadMoreError = null;
			loading = false;
			loadingMore = false;
			refreshing = false;
			items = [];
			nextCursor = null;
			statsAt = '';
			statsStatus = 'ok';
			windowDays = 7;
			query = defaultWatchlistQuery();
			searchInput = '';
			return;
		}
		const hadError = paramError !== null;
		paramError = null;
		const next = parsed.query;
		const previous = untrack(() => query);
		const filtersChanged =
			!urlInitialized || hadError || !watchlistFiltersEqual(next, previous);
		const targetChanged = next.target.trim() !== previous.target.trim();
		if (!filtersChanged && !targetChanged) return;
		urlInitialized = true;
		query = next;
		searchInput = next.q;
		if (targetChanged) {
			drawerDays = next.days;
		}
		if (filtersChanged) {
			filterError = null;
			void loadFirstPage(next);
		}
	}

	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		untrack(() => {
			lastSeenSearch = search;
			syncFromUrl(search);
		});
	});

	async function reloadGroups(): Promise<WatchGroup[]> {
		groupsLoading = true;
		try {
			const result = await listWatchGroups();
			groups = result.items;
			groupsError = null;
			return result.items;
		} catch (error) {
			groupsError = describeApiError(error);
			return groups;
		} finally {
			groupsLoading = false;
		}
	}

	function applyFilters(next: WatchlistQuery): void {
		clearDebounce();
		actionError = null;
		const normalized = normalizeWatchlistQuery(next);
		const invalid = validateWatchlistQuery(normalized);
		if (invalid) {
			filterError = invalid;
			return;
		}
		filterError = null;
		paramError = null;
		query = cloneWatchlistQuery(normalized);
		searchInput = normalized.q;
		writeUrl(query);
		void loadFirstPage(query);
	}

	function onSearchInput(value: string): void {
		searchInput = value;
		clearDebounce();
		debounceTimer = setTimeout(() => {
			debounceTimer = null;
			applyFilters({ ...cloneWatchlistQuery(query), q: searchInput });
		}, 300);
	}

	function handleSearchKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Enter') return;
		event.preventDefault();
		applyFilters({ ...cloneWatchlistQuery(query), q: searchInput });
	}

	function resetFilters(): void {
		clearDebounce();
		actionError = null;
		searchInput = '';
		applyFilters(defaultWatchlistQuery());
	}

	function manualRefresh(): void {
		if (paramError || filterError) return;
		clearDebounce();
		void loadFirstPage(query, { keepItems: items.length > 0 });
	}

	function openTarget(id: string): void {
		if (!id || id === query.target) return;
		const next = withWatchlistTarget(query, id);
		query = next;
		drawerDays = next.days;
		writeUrl(next);
	}

	function closeTarget(): void {
		if (!query.target) return;
		const next = withWatchlistTarget(query, '');
		query = next;
		writeUrl(next);
	}

	function changeDrawerDays(nextDays: number): void {
		drawerDays = nextDays;
	}

	function handleDrawerChanged(): void {
		drawerVersion += 1;
		void loadFirstPage(query, { keepItems: items.length > 0 });
	}

	function openCreate(): void {
		if (!canWrite) {
			actionError = readOnlyReason;
			return;
		}
		if (saving || deleting) {
			actionError = '当前有操作正在进行，请稍候再试。';
			return;
		}
		actionError = null;
		actionNotice = null;
		pendingDelete = null;
		editorKey += 1;
		editor = { mode: 'create', target: null, key: editorKey };
	}

	function openEdit(target: TargetFormTarget): void {
		if (!canWrite) {
			actionError = readOnlyReason;
			return;
		}
		if (saving || deleting) {
			actionError = '当前有操作正在进行，请稍候再试。';
			return;
		}
		actionError = null;
		actionNotice = null;
		pendingDelete = null;
		editorKey += 1;
		editor = { mode: 'edit', target, key: editorKey };
	}

	function closeEditor(): void {
		if (saving) return;
		editor = null;
	}

	async function saveTarget(
		mode: 'create' | 'edit',
		body: WatchTargetInput | WatchTargetUpdateInput
	): Promise<{ ok: boolean; fieldErrors?: WatchlistFieldErrors; message?: string }> {
		if (!canWrite) {
			return { ok: false, message: readOnlyReason };
		}
		if (saving || deleting) {
			return { ok: false, message: '当前有操作正在进行，请稍候再试。' };
		}
		const active = editor;
		if (!active) return { ok: false };
		const requestKey = active.key;
		saving = true;
		try {
			const saved =
				mode === 'create'
					? await createWatchTarget(body as WatchTargetInput)
					: await updateWatchTarget(active.target?.id ?? '', body as WatchTargetUpdateInput);
			actionNotice =
				mode === 'create' ? `已创建目标「${saved.name}」` : `已更新目标「${saved.name}」`;
			if (editor?.key === requestKey) editor = null;
			if (mode === 'edit' && query.target === saved.id) drawerVersion += 1;
			await reloadGroups();
			await loadFirstPage(query, { keepItems: items.length > 0 });
			return { ok: true };
		} catch (error) {
			const view = describeWatchTargetError(error);
			return { ok: false, fieldErrors: view.fieldErrors, message: view.message };
		} finally {
			saving = false;
		}
	}

	async function toggleTarget(target: TargetFormTarget): Promise<void> {
		if (!canWrite || toggleBusyId || saving || deleting) return;
		toggleBusyId = target.id;
		actionError = null;
		actionNotice = null;
		try {
			await updateWatchTarget(target.id, {
				name: target.name,
				note: target.note,
				group_id: target.group_id ?? null,
				tags: [...target.tags],
				priority: target.priority,
				enabled: !target.enabled
			});
			actionNotice = `已${target.enabled ? '停用' : '启用'}目标「${target.name}」`;
			if (query.target === target.id) drawerVersion += 1;
			await loadFirstPage(query, { keepItems: items.length > 0 });
		} catch (error) {
			actionError = describeWatchTargetError(error).message;
		} finally {
			toggleBusyId = null;
		}
	}

	function requestDelete(target: TargetFormTarget): void {
		if (!canWrite) {
			actionError = readOnlyReason;
			return;
		}
		if (deleting) return;
		actionError = null;
		actionNotice = null;
		pendingDelete = target;
	}

	function cancelDelete(): void {
		if (deleting) return;
		pendingDelete = null;
	}

	async function confirmDelete(): Promise<void> {
		if (!canWrite || !pendingDelete || deleting) return;
		const target = pendingDelete;
		deleting = true;
		try {
			await deleteWatchTarget(target.id);
			pendingDelete = null;
			actionNotice = `已删除目标「${target.name}」`;
			if (editor?.target?.id === target.id) editor = null;
			if (query.target === target.id) {
				query = withWatchlistTarget(query, '');
				writeUrl(query);
			}
			await reloadGroups();
			await loadFirstPage(query, { keepItems: items.length > 0 });
		} catch (error) {
			actionError = describeWatchTargetError(error).message;
		} finally {
			deleting = false;
		}
	}

	function openGroups(): void {
		if (!canWrite) {
			actionError = readOnlyReason;
			return;
		}
		actionError = null;
		groupManagerOpen = true;
	}

	function openImportExport(): void {
		actionError = null;
		importExportOpen = true;
	}

	function refreshAfterGroupChange(): void {
		void loadFirstPage(query, { keepItems: items.length > 0 });
	}

	function refreshAfterImport(): Promise<void> {
		return loadFirstPage(query, { keepItems: items.length > 0 });
	}

	onMount(() => {
		alive = true;
		void reloadGroups();
		return () => {
			alive = false;
			requestId = nextRequestTicket(requestId);
			clearDebounce();
		};
	});
</script>

<svelte:head>
	<title>追踪清单 · Sentinel</title>
</svelte:head>

<div class="min-w-0 space-y-4" data-testid="tracking-page">
	<header class="flex flex-wrap items-start justify-between gap-3">
		<div class="min-w-0">
			<h1 class="text-[20px] leading-7 font-semibold tracking-[-0.01em] text-ink">追踪清单</h1>
			<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
				关注目标与命中统计 · 支持 IP、网段、端口与域名 · 筛选条件同步到 URL
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={manualRefresh}
				disabled={loading || refreshing || paramError !== null || filterError !== null}
			>
				{refreshing ? '刷新中…' : '刷新'}
			</button>
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={openGroups}
				disabled={!canWrite}
				title={canWrite ? '管理追踪分组' : '仅管理员或分析员可管理分组'}
			>
				分组管理
			</button>
			<button type="button" class="btn btn-md btn-secondary" onclick={openImportExport}>
				导入 / 导出
			</button>
			<button
				type="button"
				class="btn btn-md btn-primary"
				onclick={openCreate}
				disabled={!canWrite || saving || deleting}
				title={canWrite ? '新建追踪目标' : '仅管理员或分析员可新建目标'}
			>
				新建目标
			</button>
		</div>
	</header>

	{#if !canWrite}
		<p class="border border-line bg-sunken px-3 py-2 text-[12px] text-ink-2" data-testid="watchlist-readonly">
			{readOnlyReason}
		</p>
	{/if}

	{#if groupsError}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-1.5 text-[12px] text-warn"
			role="alert"
		>
			<span class="min-w-0 break-words">分组列表加载失败：{groupsError}</span>
			<button
				type="button"
				class="btn btn-sm btn-secondary shrink-0"
				onclick={() => void reloadGroups()}
				disabled={groupsLoading}
			>
				{groupsLoading ? '重试中…' : '重试'}
			</button>
		</div>
	{/if}

	{#if actionError || actionNotice}
		<div
			class="flex flex-wrap items-start justify-between gap-2 border border-l-[3px] px-3 py-2 text-[12px] {actionError
				? 'border-danger-line border-l-danger bg-danger-bg text-danger'
				: 'border-ok-line border-l-ok bg-ok-bg text-ok'}"
			role={actionError ? 'alert' : 'status'}
		>
			<span class="min-w-0 break-words">{actionError ?? actionNotice}</span>
			<button
				type="button"
				class="btn btn-sm btn-secondary shrink-0"
				onclick={() => {
					actionError = null;
					actionNotice = null;
				}}
			>
				关闭
			</button>
		</div>
	{/if}

	<section class="panel-sunken space-y-3 p-3" aria-label="筛选追踪目标">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">筛选</h2>
			<div class="flex items-center gap-2">
				<span class="text-[12px] text-ink-3">已启用 {activeCount} 项筛选</span>
				<button
					type="button"
					class="btn btn-sm btn-ghost"
					disabled={!anyFilters && !searchInput.trim()}
					onclick={resetFilters}
				>
					重置筛选
				</button>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
			<label class="block min-w-0 sm:col-span-2">
				<span class="field-label">搜索（名称 / 值 / 备注 / 分组 / 标签）</span>
				<input
					type="search"
					class="input mt-1 min-w-0"
					placeholder="输入关键词（300ms 自动应用，回车立即应用）"
					value={searchInput}
					oninput={(event) => onSearchInput(event.currentTarget.value)}
					onkeydown={handleSearchKeydown}
				/>
				<span class="mt-0.5 block break-words text-[11px] leading-snug text-ink-3">
					关键词最多 128 个字符；同步到 URL，可刷新、收藏与分享。
				</span>
			</label>

			<label class="block min-w-0">
				<span class="field-label">目标类型</span>
				<select
					class="input mt-1 min-w-0"
					value={query.type}
					onchange={(event) =>
						applyFilters({
							...cloneWatchlistQuery(query),
							type: event.currentTarget.value as WatchlistQuery['type']
						})}
				>
					<option value="">全部</option>
					{#each WATCH_TARGET_TYPE_OPTIONS as option (option.value)}
						<option value={option.value}>{option.label}</option>
					{/each}
				</select>
			</label>

			<label class="block min-w-0">
				<span class="field-label">分组</span>
				<select
					class="input mt-1 min-w-0"
					value={query.group}
					onchange={(event) =>
						applyFilters({ ...cloneWatchlistQuery(query), group: event.currentTarget.value })}
				>
					<option value="">全部</option>
					<option value="ungrouped">未分组</option>
					{#if query.group && query.group !== 'ungrouped' && !groupNameById[query.group]}
						<option value={query.group}>未知分组</option>
					{/if}
					{#each groups as group (group.id)}
						<option value={group.id}>{group.name}（{group.target_count}）</option>
					{/each}
				</select>
			</label>

			<label class="block min-w-0">
				<span class="field-label">关注级别</span>
				<select
					class="input mt-1 min-w-0"
					value={query.priority}
					onchange={(event) =>
						applyFilters({
							...cloneWatchlistQuery(query),
							priority: event.currentTarget.value as WatchlistQuery['priority']
						})}
				>
					<option value="">全部</option>
					{#each WATCH_PRIORITY_OPTIONS as option (option.value)}
						<option value={option.value}>{option.label}</option>
					{/each}
				</select>
			</label>

			<label class="block min-w-0">
				<span class="field-label">启用状态</span>
				<select
					class="input mt-1 min-w-0"
					value={query.enabled}
					onchange={(event) =>
						applyFilters({
							...cloneWatchlistQuery(query),
							enabled: event.currentTarget.value as WatchlistQuery['enabled']
						})}
				>
					<option value="">全部</option>
					<option value="true">启用</option>
					<option value="false">停用</option>
				</select>
			</label>

			<label class="block min-w-0">
				<span class="field-label">命中筛选</span>
				<select
					class="input mt-1 min-w-0"
					value={query.match}
					onchange={(event) =>
						applyFilters({
							...cloneWatchlistQuery(query),
							match: event.currentTarget.value as WatchlistQuery['match']
						})}
				>
					{#each WATCH_MATCH_OPTIONS as option (option.value)}
						<option value={option.value}>{option.label}</option>
					{/each}
				</select>
			</label>

			<label class="block min-w-0">
				<span class="field-label">统计窗口</span>
				<select
					class="input mt-1 min-w-0"
					value={query.days}
					onchange={(event) =>
						applyFilters({
							...cloneWatchlistQuery(query),
							days: Number(event.currentTarget.value) as WatchlistQuery['days']
						})}
				>
					{#each WATCHLIST_DAY_OPTIONS as option (option)}
						<option value={option}>最近 {option} 天</option>
					{/each}
				</select>
			</label>
		</div>

		<p class="break-words border-t border-line pt-2 text-[11px] leading-snug text-ink-3">
			{WATCHLIST_MATCH_HINT}
		</p>

		{#if activeSummary.length > 0}
			<div
				class="flex flex-wrap items-center gap-1.5"
				aria-label="已应用筛选摘要"
				data-testid="watchlist-filter-summary"
			>
				<span class="text-[11px] text-ink-3">已应用：</span>
				{#each activeSummary as label, index (`${index}:${label}`)}
					<span class="badge border-primary-line bg-primary-tint text-primary">{label}</span>
				{/each}
			</div>
		{/if}

		{#if filterError}
			<p
				class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
				role="alert"
			>
				{filterError}
			</p>
		{/if}
	</section>

	{#if paramError}
		<div
			class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
			data-testid="watchlist-param-error"
		>
			<p class="font-medium">筛选条件无效</p>
			<p class="break-words text-[12px]">{paramError}</p>
			<button type="button" class="btn btn-sm btn-danger" onclick={resetFilters}>
				重置筛选
			</button>
		</div>
	{:else if loading}
		<div class="panel space-y-2 p-4" aria-busy="true" data-testid="watchlist-loading">
			{#each [0, 1, 2, 3] as slot (slot)}
				<div class="h-14 animate-pulse border border-line bg-sunken"></div>
			{/each}
			<p class="text-[12px] text-ink-3">正在加载追踪目标…</p>
		</div>
	{:else if firstLoadError}
		<div
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
			data-testid="watchlist-error"
		>
			<p class="font-medium">追踪清单加载失败</p>
			<p class="mt-1 break-words text-[12px]">{firstLoadError}</p>
			<button type="button" class="btn btn-sm btn-danger mt-3" onclick={manualRefresh}>
				重试
			</button>
		</div>
	{:else}
		<div
			class="panel flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-[12px] text-ink-2"
			data-testid="watchlist-stats-line"
		>
			<span class="min-w-0 break-words">
				统计窗口：最近 <span class="num">{formatNumber(windowDays)}</span> 天 ·
				统计时间：<span class="num">{formatStatTime(statsAt)}</span> · 状态：<span
					class={statsStatus === 'ok' ? 'text-ok' : 'text-warn'}>{statsStatusLabel(statsStatus)}</span
				>
				· 已加载 <span class="num">{formatNumber(items.length)}</span> 个目标
			</span>
			<span class="text-[11px] text-ink-3">按更新时间倒序</span>
		</div>

		{#if items.length === 0}
			<div class="panel p-8 text-center" data-testid="watchlist-empty">
				{#if anyFilters}
					<p class="text-[13px] font-medium text-ink">没有符合筛选条件的追踪目标</p>
					<p class="mt-1 text-[12px] text-ink-3">调整筛选条件或重置后重试。</p>
					<button type="button" class="btn btn-md btn-secondary mt-3" onclick={resetFilters}>
						清除筛选
					</button>
				{:else}
					<p class="text-[13px] font-medium text-ink">暂无追踪目标</p>
					<p class="mt-1 text-[12px] text-ink-3">
						可新建目标，或通过导入 CSV / JSON 添加关注目标。
					</p>
					{#if canWrite}
						<button type="button" class="btn btn-md btn-primary mt-3" onclick={openCreate}>
							新建目标
						</button>
					{/if}
				{/if}
			</div>
		{:else}
			<section class="panel hidden min-w-0 overflow-hidden lg:block" data-testid="watchlist-table">
				<div class="min-w-0 overflow-x-auto">
					<table class="w-full min-w-[1080px] border-collapse text-left text-[12px]">
						<thead>
							<tr class="border-b border-line bg-sunken text-[11px] text-ink-3">
								<th class="px-3 py-2 font-medium">目标</th>
								<th class="px-3 py-2 font-medium">分组</th>
								<th class="px-3 py-2 font-medium">关注级别</th>
								<th class="px-3 py-2 font-medium">状态</th>
								<th class="px-3 py-2 font-medium">告警</th>
								<th class="px-3 py-2 font-medium">流量</th>
								<th class="px-3 py-2 font-medium">命中</th>
								<th class="px-3 py-2 font-medium">更新时间</th>
								<th class="px-3 py-2 font-medium">操作</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-line">
							{#each items as target (target.id)}
								{@const stats = target.stats ?? null}
								{@const pmeta = priorityMeta(target.priority)}
								<tr class="align-top transition-colors duration-150 hover:bg-row-hover">
									<td class="max-w-[260px] px-3 py-2 align-top">
										<div class="flex flex-wrap items-center gap-1.5">
											<button
												type="button"
												class="min-w-0 break-words text-left text-[13px] font-medium text-link hover:text-link-hover hover:underline"
												onclick={() => openTarget(target.id)}
												title="查看目标详情与命中"
											>
												{target.name}
											</button>
											<span class="badge border-line bg-sunken text-ink-2">
												{targetTypeLabel(target.target_type)}
											</span>
										</div>
										<p class="num mt-0.5 break-all text-[11px] text-ink-3">{target.value}</p>
										{#if target.tags.length > 0}
											<div class="mt-1 flex flex-wrap gap-1">
												{#each target.tags as tag (tag)}
													<span class="badge border-line bg-sunken text-ink-3">{tag}</span>
												{/each}
											</div>
										{/if}
									</td>
									<td class="px-3 py-2 align-top">
										<span class="break-words text-ink-2">{target.group_name || '未分组'}</span>
									</td>
									<td class="px-3 py-2 align-top">
										<span class="badge {pmeta.className}">{pmeta.label}</span>
									</td>
									<td class="px-3 py-2 align-top">
										<span
											class="badge {target.enabled
												? 'border-ok-line bg-ok-bg text-ok'
												: 'border-line bg-sunken text-ink-3'}"
										>
											{target.enabled ? '启用' : '停用'}
										</span>
									</td>
									<td class="px-3 py-2 align-top">
										<p class="num text-ink-2">{alertsCellCount(stats)}</p>
										{#if alertsCellTime(stats)}
											<p class="num mt-0.5 break-words text-[11px] text-ink-3">
												{alertsCellTime(stats)}
											</p>
										{/if}
									</td>
									<td class="px-3 py-2 align-top" title={trafficCellTitle(stats) ?? undefined}>
										<p class="num text-ink-2">{trafficCellCount(stats)}</p>
										{#if trafficCellTime(stats)}
											<p class="num mt-0.5 break-words text-[11px] text-ink-3">
												{trafficCellTime(stats)}
											</p>
										{/if}
									</td>
									<td class="px-3 py-2 align-top">
										<span class="badge {hitStateClass(stats)}">{hitStateLabel(stats)}</span>
									</td>
									<td class="px-3 py-2 align-top">
										<span class="num break-words text-[11px] text-ink-2">
											{formatTimestamp(target.updated_at)}
										</span>
									</td>
									<td class="px-3 py-2 align-top">
										<div class="flex flex-wrap items-center gap-1">
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												onclick={() => openTarget(target.id)}
											>
												查看
											</button>
											{#if canWrite}
												<button
													type="button"
													class="btn btn-sm btn-secondary"
													onclick={() => openEdit(target)}
													disabled={saving || deleting}
												>
													编辑
												</button>
												<button
													type="button"
													class="btn btn-sm btn-secondary"
													onclick={() => void toggleTarget(target)}
													disabled={toggleBusyId === target.id || saving || deleting}
												>
													{toggleBusyId === target.id
														? '处理中…'
														: target.enabled
															? '停用'
															: '启用'}
												</button>
												<button
													type="button"
													class="btn btn-sm btn-danger"
													onclick={() => requestDelete(target)}
													disabled={deleting}
												>
													删除
												</button>
											{/if}
										</div>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</section>

			<ul class="space-y-2 lg:hidden" data-testid="watchlist-cards">
				{#each items as target (target.id)}
					{@const stats = target.stats ?? null}
					{@const pmeta = priorityMeta(target.priority)}
					<li class="panel min-w-0 p-3" data-testid="watchlist-card">
						<div class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0 flex-1">
								<button
									type="button"
									class="block max-w-full break-words text-left text-[14px] leading-5 font-semibold text-link hover:text-link-hover hover:underline"
									onclick={() => openTarget(target.id)}
									title="查看目标详情与命中"
								>
									{target.name}
								</button>
								<p class="num mt-0.5 break-all text-[12px] text-ink-2">{target.value}</p>
								<div class="mt-1 flex flex-wrap items-center gap-1">
									<span class="badge border-line bg-sunken text-ink-2">
										{targetTypeLabel(target.target_type)}
									</span>
									<span class="badge {pmeta.className}">{pmeta.label}</span>
									<span
										class="badge {target.enabled
											? 'border-ok-line bg-ok-bg text-ok'
											: 'border-line bg-sunken text-ink-3'}"
									>
										{target.enabled ? '启用' : '停用'}
									</span>
									<span class="badge border-line bg-sunken text-ink-3">
										{target.group_name || '未分组'}
									</span>
								</div>
								{#if target.tags.length > 0}
									<div class="mt-1 flex flex-wrap gap-1">
										{#each target.tags as tag (tag)}
											<span class="badge border-line bg-sunken text-ink-3">{tag}</span>
										{/each}
									</div>
								{/if}
							</div>
							<button
								type="button"
								class="btn btn-sm btn-secondary shrink-0"
								onclick={() => openTarget(target.id)}
							>
								查看
							</button>
						</div>
						<dl class="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[12px]">
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">告警</dt>
								<dd class="num break-words text-ink-2">
									{alertsCellCount(stats)}
									{#if alertsCellTime(stats)}
										<span class="block text-[11px] text-ink-3">{alertsCellTime(stats)}</span>
									{/if}
								</dd>
							</div>
							<div class="min-w-0" title={trafficCellTitle(stats) ?? undefined}>
								<dt class="text-[11px] text-ink-3">流量</dt>
								<dd class="num break-words text-ink-2">
									{trafficCellCount(stats)}
									{#if trafficCellTime(stats)}
										<span class="block text-[11px] text-ink-3">{trafficCellTime(stats)}</span>
									{/if}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">命中</dt>
								<dd>
									<span class="badge {hitStateClass(stats)}">{hitStateLabel(stats)}</span>
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">更新时间</dt>
								<dd class="num break-words text-[11px] text-ink-2">
									{formatTimestamp(target.updated_at)}
								</dd>
							</div>
						</dl>
						{#if canWrite}
							<div class="mt-2 flex flex-wrap items-center gap-1.5">
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => openEdit(target)}
									disabled={saving || deleting}
								>
									编辑
								</button>
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => void toggleTarget(target)}
									disabled={toggleBusyId === target.id || saving || deleting}
								>
									{toggleBusyId === target.id
										? '处理中…'
										: target.enabled
											? '停用'
											: '启用'}
								</button>
								<button
									type="button"
									class="btn btn-sm btn-danger"
									onclick={() => requestDelete(target)}
									disabled={deleting}
								>
									删除
								</button>
							</div>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}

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
					data-testid="watchlist-load-more"
				>
					{loadingMore ? '加载中…' : '加载更多'}
				</button>
			</div>
		{/if}
	{/if}
</div>

{#if editor}
	{#key editor.key}
		<TargetFormDialog
			mode={editor.mode}
			target={editor.target}
			{groups}
			disabled={saving || deleting}
			onSubmit={saveTarget}
			onCancel={closeEditor}
		/>
	{/key}
{/if}

{#if pendingDelete}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认删除追踪目标"
		data-testid="watch-target-delete-dialog"
		use:dialogFocus={{ onCancel: cancelDelete }}
	>
		<div class="dialog-panel w-full max-w-[440px] min-w-0 p-4">
			<h2 class="text-[15px] leading-snug font-semibold text-ink">删除追踪目标</h2>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				确定删除目标「{pendingDelete.name}」（{targetTypeLabel(pendingDelete.target_type)}
				<span class="num">{pendingDelete.value}</span>）吗？删除后不可恢复。
			</p>
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={cancelDelete}
					disabled={deleting}
				>
					取消
				</button>
				<button
					type="button"
					class="btn btn-md btn-danger-solid"
					onclick={() => void confirmDelete()}
					disabled={deleting}
				>
					{deleting ? '删除中…' : '确认删除'}
				</button>
			</div>
		</div>
	</div>
{/if}

{#if groupManagerOpen}
	<GroupManagerDialog
		{groups}
		{canWrite}
		{readOnlyReason}
		reloadGroups={reloadGroups}
		onChanged={refreshAfterGroupChange}
		onClose={() => (groupManagerOpen = false)}
	/>
{/if}

{#if importExportOpen}
	<ImportExportDialog
		{canWrite}
		{readOnlyReason}
		{query}
		reloadGroups={reloadGroups}
		onReload={refreshAfterImport}
		onClose={() => (importExportOpen = false)}
	/>
{/if}

{#if query.target && !editor && !pendingDelete && !groupManagerOpen && !importExportOpen}
	{#key query.target}
		<WatchTargetDrawer
			targetId={query.target}
			days={drawerDays}
			refreshKey={drawerVersion}
			{canWrite}
			{readOnlyReason}
			onClose={closeTarget}
			onDaysChange={changeDrawerDays}
			onEdit={openEdit}
			onDelete={requestDelete}
			onChanged={handleDrawerChanged}
		/>
	{/key}
{/if}
