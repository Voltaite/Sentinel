<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		createAsset,
		deleteAsset,
		describeApiError,
		listAssets,
		updateAsset,
		type Asset,
		type AssetInput
	} from '$lib/api/client';
	import {
		ASSET_LIMIT_OPTIONS,
		assetListQueryEqual,
		defaultAssetListQuery,
		parseAssetListSearch,
		serializeAssetListQuery,
		validateAssetListQuery,
		type AssetListQuery
	} from '$lib/assets/listParams';
	import {
		assetActionsDisabled,
		assetMutationBusy,
		assetReadOnlyReason,
		assetTypeLabel,
		canWriteAssets,
		criticalityMeta,
		describeAssetError,
		type AssetFieldErrors
	} from '$lib/assets/model';
	import { sessionStore } from '$lib/auth/session';
	import AssetForm from '$lib/components/assets/AssetForm.svelte';
	import AssetNetworks from '$lib/components/assets/AssetNetworks.svelte';
	import AssetProfilePanel from '$lib/components/assets/AssetProfilePanel.svelte';
	import PassiveDiscoveryPanel from '$lib/components/assets/PassiveDiscoveryPanel.svelte';
	import { defaultPassiveQuery, serializePassiveQuery } from '$lib/assets/passive';
	import { dialogFocus } from '$lib/ui/dialog';
	import { nextTabIndex } from '$lib/ui/tabs';
	import { formatNumber } from '$lib/utils/format';

	interface EditorState {
		mode: 'create' | 'edit';
		asset: Asset | null;
		key: number;
	}

	const assetsPath = resolve('/assets');

	let assets = $state<Asset[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);
	let loadError = $state<string | null>(null);
	let paramError = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let editor = $state<EditorState | null>(null);
	let editorKey = 0;
	let pendingDeleteId = $state<string | null>(null);
	let deletingId = $state<string | null>(null);
	let saving = $state(false);
	let networkBusyById = $state<Record<string, boolean>>({});
	let requestId = 0;
	let alive = true;

	let activeTab = $state<'manual' | 'passive'>('manual');
	let query = $state<AssetListQuery>(defaultAssetListQuery());
	let searchInput = $state('');
	let cursorStack = $state<string[]>(['']);
	let profileAssetId = $state<string | null>(null);
	let lastSeenSearch: string | null = null;
	let urlInitialized = false;
	let manualLoaded = false;
	let manualNeedsReload = false;
	let lastPassiveSearch = '';

	const ASSET_TAB_IDS = ['manual', 'passive'] as const;

	let canWrite = $derived(canWriteAssets($sessionStore.user));
	let readOnlyMessage = $derived(assetReadOnlyReason($sessionStore.user));
	let networkBusy = $derived(Object.values(networkBusyById).some(Boolean));
	let mutationBusy = $derived(assetMutationBusy({ saving, deletingId, networkBusy }));
	let writeDisabled = $derived(assetActionsDisabled($sessionStore.user, mutationBusy));
	let pageNumber = $derived(cursorStack.length);
	let hasPrev = $derived(cursorStack.length > 1);
	let hasNext = $derived(nextCursor !== null);
	let limitOptions = $derived(
		[...new Set([...ASSET_LIMIT_OPTIONS, query.limit])].sort((left, right) => left - right)
	);

	function writeQueryToUrl(next: AssetListQuery): void {
		const search = serializeAssetListQuery(next).toString();
		const target = `${assetsPath}${search ? `?${search}` : ''}${page.url.hash}`;
		// Keep page.url/history in sync with the list query (same reason as
		// /alerts: $app/navigation's replaceState does not update page.url).
		// lastSeenSearch is only advanced by the URL effect, never prewritten
		// here: an async goto must not hide a later external URL change.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current query intact.
		});
	}

	function selectTab(tab: 'manual' | 'passive'): void {
		if (tab === activeTab) return;
		let target: string;
		const hash = page.url.hash;
		if (tab === 'manual') {
			const currentSearch = page.url.search;
			if (new URLSearchParams(currentSearch).get('view') === 'passive') {
				lastPassiveSearch = currentSearch;
			}
			const search = serializeAssetListQuery(query).toString();
			target = `${assetsPath}${search ? `?${search}` : ''}${hash}`;
		} else {
			const passiveSearch =
				lastPassiveSearch || `?${serializePassiveQuery(defaultPassiveQuery()).toString()}`;
			target = `${assetsPath}${passiveSearch}${hash}`;
		}
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current tab intact.
		});
	}

	function handleAssetTabKeydown(event: KeyboardEvent): void {
		if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
		const current = ASSET_TAB_IDS.indexOf(activeTab);
		const next = nextTabIndex(current, ASSET_TAB_IDS.length, event.key);
		if (next === null) return;
		event.preventDefault();
		const nextTab = ASSET_TAB_IDS[next];
		selectTab(nextTab);
		document.getElementById(`assets-tab-${nextTab}`)?.focus();
	}

	function syncFromUrl(search: string): void {
		if (new URLSearchParams(search).get('view') === 'passive') {
			if (loading || refreshing) manualNeedsReload = true;
			requestId += 1;
			activeTab = 'passive';
			loading = false;
			refreshing = false;
			return;
		}
		activeTab = 'manual';
		const parsed = parseAssetListSearch(search);
		if (parsed.error) {
			requestId += 1;
			urlInitialized = true;
			paramError = parsed.error;
			loadError = null;
			actionError = null;
			assets = [];
			nextCursor = null;
			loading = false;
			refreshing = false;
			manualLoaded = false;
			return;
		}
		const hadError = paramError !== null;
		paramError = null;
		const next = parsed.query;
		const unchanged = urlInitialized && !hadError && assetListQueryEqual(next, query);
		if (unchanged && (manualLoaded || loading || refreshing) && !manualNeedsReload) return;
		manualNeedsReload = false;
		urlInitialized = true;
		query = next;
		searchInput = next.q;
		cursorStack = next.cursor ? ['', next.cursor] : [''];
		void load(true, next);
	}

	// Follow externally changed query strings (initial load, AppShell links,
	// manual URL edits). Everything except page.url.search runs inside untrack
	// so updating query during page navigation cannot retrigger this effect
	// with a stale URL.
	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		untrack(() => {
			lastSeenSearch = search;
			syncFromUrl(search);
		});
	});

	async function load(
		initial = false,
		active: AssetListQuery = query
	): Promise<void> {
		const current = ++requestId;
		if (initial) {
			loading = true;
			loadError = null;
			paramError = null;
			assets = [];
			nextCursor = null;
			manualLoaded = false;
		} else {
			refreshing = true;
		}
		try {
			const list = await listAssets({
				limit: active.limit,
				cursor: active.cursor || undefined,
				q: active.q || undefined
			});
			if (!alive || current !== requestId) return;
			assets = list.items;
			nextCursor = list.next_cursor ?? null;
			loadError = null;
			manualLoaded = true;
			if (actionError?.startsWith('刷新资产列表失败：')) actionError = null;
		} catch (error) {
			if (!alive || current !== requestId) return;
			const message = describeApiError(error);
			if (initial || assets.length === 0) {
				loadError = message;
				manualLoaded = false;
			} else {
				actionError = `刷新资产列表失败：${message}`;
			}
		} finally {
			if (current === requestId) {
				loading = false;
				refreshing = false;
			}
		}
	}

	function applyQuery(next: AssetListQuery, resetStack: boolean): void {
		paramError = null;
		actionError = null;
		loadError = null;
		if (resetStack) cursorStack = [''];
		query = next;
		writeQueryToUrl(next);
		void load(true, next);
	}

	function submitSearch(event?: SubmitEvent): void {
		event?.preventDefault();
		const next = { ...query, q: searchInput.trim(), cursor: '' };
		const error = validateAssetListQuery(next);
		if (error) {
			actionError = error;
			return;
		}
		applyQuery(next, true);
	}

	function clearSearch(): void {
		searchInput = '';
		submitSearch();
	}

	function changeLimit(raw: string): void {
		const nextLimit = Number(raw);
		const limit =
			Number.isInteger(nextLimit) && nextLimit >= 1 && nextLimit <= 500 ? nextLimit : 50;
		applyQuery({ ...query, limit, cursor: '' }, true);
	}

	function goNext(): void {
		if (!nextCursor) return;
		const cursor = nextCursor;
		cursorStack = [...cursorStack, cursor];
		applyQuery({ ...query, cursor }, false);
	}

	function goPrev(): void {
		if (cursorStack.length <= 1) return;
		const stack = cursorStack.slice(0, -1);
		const cursor = stack[stack.length - 1] ?? '';
		cursorStack = stack;
		applyQuery({ ...query, cursor }, false);
	}

	function resetToDefault(): void {
		searchInput = '';
		applyQuery(defaultAssetListQuery(), true);
	}

	function manualRefresh(): void {
		if (paramError) return;
		actionError = null;
		void load(assets.length === 0 && !editor);
	}

	function setNetworkBusy(assetId: string, busy: boolean): void {
		if (busy) {
			networkBusyById = { ...networkBusyById, [assetId]: true };
			return;
		}
		if (!(assetId in networkBusyById)) return;
		const next = { ...networkBusyById };
		delete next[assetId];
		networkBusyById = next;
	}

	function openCreate(): void {
		if (!canWrite) {
			actionError = readOnlyMessage;
			return;
		}
		if (mutationBusy) {
			actionError = '当前有资产操作正在进行，请稍候再试。';
			return;
		}
		actionError = null;
		actionNotice = null;
		editorKey += 1;
		editor = { mode: 'create', asset: null, key: editorKey };
	}

	function openEdit(asset: Asset): void {
		if (!canWrite) {
			actionError = readOnlyMessage;
			return;
		}
		if (mutationBusy) {
			actionError = '当前有资产操作正在进行，请稍候再试。';
			return;
		}
		actionError = null;
		actionNotice = null;
		pendingDeleteId = null;
		editorKey += 1;
		editor = { mode: 'edit', asset, key: editorKey };
	}

	function closeEditor(): void {
		editor = null;
	}

	function toggleProfile(assetId: string): void {
		profileAssetId = profileAssetId === assetId ? null : assetId;
	}

	async function saveAsset(input: AssetInput): Promise<{
		ok: boolean;
		fieldErrors?: AssetFieldErrors;
	}> {
		if (!canWrite) {
			actionError = readOnlyMessage;
			return { ok: false };
		}
		if (saving || deletingId !== null || networkBusy) {
			actionError = '当前有资产操作正在进行，请稍候再试。';
			return { ok: false };
		}
		const active = editor;
		if (!active) return { ok: false };
		const requestKey = active.key;
		saving = true;
		actionError = null;
		actionNotice = null;
		try {
			const saved =
				active.mode === 'create'
					? await createAsset(input)
					: await updateAsset(active.asset?.id ?? '', input);
			actionNotice =
				active.mode === 'create' ? `已创建资产「${saved.name}」` : `已更新资产「${saved.name}」`;
			// Only close the form that sent this request; a newer editor stays open.
			if (editor?.key === requestKey) editor = null;
			await load(false);
			return { ok: true };
		} catch (error) {
			const view = describeAssetError(error);
			actionError = view.message;
			return { ok: false, fieldErrors: view.fieldErrors };
		} finally {
			saving = false;
		}
	}

	async function confirmDelete(asset: Asset): Promise<void> {
		if (!canWrite) {
			actionError = readOnlyMessage;
			return;
		}
		if (deletingId || saving || networkBusy) return;
		deletingId = asset.id;
		actionError = null;
		actionNotice = null;
		try {
			await deleteAsset(asset.id);
			if (editor?.asset?.id === asset.id) editor = null;
			if (profileAssetId === asset.id) profileAssetId = null;
			pendingDeleteId = null;
			actionNotice = `已删除资产「${asset.name}」及其网段`;
			await load(false);
		} catch (error) {
			actionError = describeAssetError(error).message;
		} finally {
			deletingId = null;
		}
	}

	async function refreshAfterNetworkChange(): Promise<void> {
		await load(false);
	}

	onMount(() => {
		alive = true;
		return () => {
			alive = false;
			requestId += 1;
		};
	});
</script>

<svelte:head>
	<title>资产 · Sentinel</title>
</svelte:head>

<div class="space-y-4">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl leading-7 font-semibold text-ink">资产管理</h1>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				资产清单与网段 · 按名称排列 · 支持搜索与分页加载
			</p>
		</div>
		{#if activeTab === 'manual'}
			<div class="flex flex-wrap items-center gap-2">
				<span class="text-[12px] text-ink-3">
					本页 <span class="num">{formatNumber(assets.length)}</span> 个资产{hasNext ? ' · 还有下一页' : ''}
				</span>
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={manualRefresh}
					disabled={loading || refreshing || paramError !== null}
				>
					{refreshing ? '刷新中…' : '刷新'}
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					onclick={openCreate}
					disabled={writeDisabled}
					title={!canWrite
						? '仅管理员可新增资产'
						: mutationBusy
							? '资产操作进行中，请稍候'
							: '新增资产'}
				>
					新增资产
				</button>
			</div>
		{/if}
	</header>

	<div
		class="flex flex-wrap items-center gap-1 border-b border-line"
		role="tablist"
		aria-label="资产管理标签页"
		tabindex="-1"
		onkeydown={handleAssetTabKeydown}
	>
		<button
			type="button"
			role="tab"
			id="assets-tab-manual"
			aria-selected={activeTab === 'manual'}
			aria-controls="assets-panel-manual"
			tabindex={activeTab === 'manual' ? 0 : -1}
			class="tab {activeTab === 'manual' ? 'tab-active' : ''}"
			onclick={() => selectTab('manual')}
		>
			手工资产
		</button>
		<button
			type="button"
			role="tab"
			id="assets-tab-passive"
			aria-selected={activeTab === 'passive'}
			aria-controls="assets-panel-passive"
			tabindex={activeTab === 'passive' ? 0 : -1}
			class="tab {activeTab === 'passive' ? 'tab-active' : ''}"
			onclick={() => selectTab('passive')}
		>
			被动发现
		</button>
	</div>

	{#if activeTab === 'manual'}
		<div
			id="assets-panel-manual"
			role="tabpanel"
			aria-labelledby="assets-tab-manual"
			class="min-w-0 space-y-4"
		>
			<form
				class="panel flex flex-wrap items-end gap-2 px-3 py-2.5"
				onsubmit={(event) => submitSearch(event)}
			>
		<label class="block min-w-[220px] flex-1">
			<span class="field-label">
				搜索资产（名称 / 分组 / 负责人 / 标签 / 描述 / 网段，不区分大小写）
			</span>
			<input
				type="search"
				class="input mt-1 min-w-0"
				placeholder="输入关键词后回车或点搜索"
				bind:value={searchInput}
				disabled={loading || refreshing}
			/>
		</label>
		<label class="block">
			<span class="field-label">每页数量</span>
			<select
				class="input num mt-1 w-auto"
				value={query.limit}
				onchange={(event) => changeLimit(event.currentTarget.value)}
				disabled={loading || refreshing}
			>
				{#each limitOptions as option (option)}
					<option value={option}>{option} 条/页</option>
				{/each}
			</select>
		</label>
		<button
			type="submit"
			class="btn btn-md btn-primary"
			disabled={loading || refreshing}
		>
			搜索
		</button>
		{#if query.q || searchInput.trim()}
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={clearSearch}
				disabled={loading || refreshing}
			>
				清空搜索
			</button>
		{/if}
	</form>

	{#if !canWrite}
		<p class="panel-sunken px-3 py-2 text-[12px] text-ink-2">
			{readOnlyMessage}
		</p>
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

	{#if editor}
		{#key editor.key}
			<AssetForm
				mode={editor.mode}
				asset={editor.asset}
				disabled={mutationBusy}
				onSubmit={saveAsset}
				onCancel={closeEditor}
			/>
		{/key}
	{/if}

	{#if !loading && !paramError && !(loadError && assets.length === 0)}
		<div
			class="panel flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-[12px] text-ink-2"
		>
			<span class="num">
				第 {formatNumber(pageNumber)} 页 · 本页 {formatNumber(assets.length)} 个资产
				{#if query.q}· 搜索：{query.q}{/if}
			</span>
			<span class="flex items-center gap-1.5">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={goPrev}
					disabled={!hasPrev || loading || refreshing}
				>
					上一页
				</button>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={goNext}
					disabled={!hasNext || loading || refreshing}
				>
					下一页
				</button>
			</span>
		</div>
	{/if}

	{#if paramError}
		<div
			class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">列表参数无效</p>
			<p class="break-words text-[12px]">{paramError}</p>
			<button
				type="button"
				class="btn btn-sm btn-danger"
				onclick={resetToDefault}
			>
				重置筛选
			</button>
		</div>
	{:else if loading}
		<div class="space-y-3" aria-busy="true">
			<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
				{#each [0, 1] as slot (slot)}
					<div class="h-48 animate-pulse border border-line bg-sunken"></div>
				{/each}
			</div>
			<p class="text-[12px] text-ink-3">正在加载资产…</p>
		</div>
	{:else if loadError && assets.length === 0}
		<div
			class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">资产列表加载失败</p>
			<p class="break-words text-[12px]">{loadError}</p>
			<button
				type="button"
				class="btn btn-sm btn-danger"
				onclick={() => void load(true)}
			>
				重试
			</button>
		</div>
	{:else if assets.length === 0}
		<div class="panel p-8 text-center text-[12px] text-ink-3">
			{#if query.q}
				<p>没有匹配「{query.q}」的资产。</p>
				<button
					type="button"
					class="btn btn-sm btn-secondary mt-2"
					onclick={clearSearch}
				>
					清空搜索
				</button>
			{:else if pageNumber > 1}
				<p>当前页暂无资产，请返回上一页。</p>
			{:else}
				<p>暂无资产。</p>
				<p class="mt-1">
					{canWrite
						? '点击右上角「新增资产」创建第一个资产，然后在资产卡片中添加网段。'
						: '管理员创建资产后会显示在这里。'}
				</p>
			{/if}
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
			{#each assets as asset (asset.id)}
				{@const typeCriticality = criticalityMeta(asset.criticality)}
				{@const profileOpen = profileAssetId === asset.id}
				<article
					class="panel min-w-0 p-4 transition-colors duration-150 {profileOpen
						? 'xl:col-span-2'
						: ''}"
				>
					<header class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<div class="flex flex-wrap items-center gap-1.5">
								<h2 class="min-w-0 break-all text-[14px] leading-5 font-semibold text-ink">
									{asset.name}
								</h2>
								<span class="badge border-primary-line bg-primary-tint text-primary">
									{assetTypeLabel(asset.asset_type)}
									<span class="num ml-1 text-[11px] opacity-70">{asset.asset_type}</span>
								</span>
								<span class="badge {typeCriticality.className}">
									关键级别：{typeCriticality.label}
									<span class="num ml-1 text-[11px] opacity-70">{asset.criticality}</span>
								</span>
							</div>
							<p class="num mt-1 break-all text-[11px] text-ink-3">id: {asset.id}</p>
						</div>
						<div class="flex shrink-0 flex-wrap items-center gap-1">
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => toggleProfile(asset.id)}
								title="查看资产画像"
							>
								{profileOpen ? '收起画像' : '画像'}
							</button>
							<button
								type="button"
								class="btn btn-sm btn-ghost"
								onclick={() => openEdit(asset)}
								disabled={writeDisabled}
								title={!canWrite
									? '仅管理员可编辑资产'
									: mutationBusy
										? '资产操作进行中，请稍候'
										: '编辑资产'}
							>
								编辑
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger"
								onclick={() => {
									if (writeDisabled) return;
									pendingDeleteId = asset.id;
									actionError = null;
									actionNotice = null;
								}}
								disabled={writeDisabled}
								title={!canWrite
									? '仅管理员可删除资产'
									: mutationBusy
										? '资产操作进行中，请稍候'
										: '删除资产'}
							>
								删除
							</button>
						</div>
					</header>

					<dl class="mt-3 grid grid-cols-1 gap-x-4 gap-y-2 text-[12px] sm:grid-cols-2">
						<div class="min-w-0">
							<dt class="text-[11px] text-ink-3">分组</dt>
							<dd class="break-words text-ink-2">{asset.group || '—'}</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[11px] text-ink-3">负责人</dt>
							<dd class="break-words text-ink-2">{asset.owner || '—'}</dd>
						</div>
						<div class="min-w-0 sm:col-span-2">
							<dt class="text-[11px] text-ink-3">标签</dt>
							<dd class="mt-0.5 flex flex-wrap gap-1">
								{#if asset.tags.length > 0}
									{#each asset.tags as tag (tag)}
										<span
											class="inline-flex items-center border border-line bg-sunken px-1.5 py-0.5 text-[11px] text-ink-2"
										>
											{tag}
										</span>
									{/each}
								{:else}
									<span class="text-ink-3">—</span>
								{/if}
							</dd>
						</div>
						<div class="min-w-0 sm:col-span-2">
							<dt class="text-[11px] text-ink-3">描述</dt>
							<dd class="break-words text-ink-2">{asset.description || '—'}</dd>
						</div>
					</dl>

					{#if profileOpen}
						{#key `${asset.id}:${asset.name}:${asset.networks.map((network) => network.cidr).join('|')}`}
							<AssetProfilePanel {asset} onClose={() => (profileAssetId = null)} />
						{/key}
					{/if}

					<AssetNetworks
						{asset}
						{canWrite}
						disabled={mutationBusy}
						onBusyChange={(busy) => setNetworkBusy(asset.id, busy)}
						onChanged={refreshAfterNetworkChange}
					/>

					{#if pendingDeleteId === asset.id}
						<div
							class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
							role="alertdialog"
							aria-modal="true"
							aria-label="确认删除资产"
							use:dialogFocus={{
								onCancel: () => {
									if (deletingId === null) pendingDeleteId = null;
								}
							}}
						>
							<div class="dialog-panel w-full max-w-[440px] p-4">
								<h3 class="text-[15px] leading-snug font-semibold text-ink">确认删除资产</h3>
								<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
									确认删除资产「{asset.name}」及其 {asset.networks.length} 个网段？此操作不可撤销。
								</p>
								<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
									<button
										type="button"
										class="btn btn-md btn-secondary"
										onclick={() => (pendingDeleteId = null)}
										disabled={deletingId !== null}
									>
										取消
									</button>
									<button
										type="button"
										class="btn btn-md btn-danger-solid"
										onclick={() => void confirmDelete(asset)}
										disabled={mutationBusy}
									>
										{deletingId === asset.id ? '删除中…' : '确认删除'}
									</button>
								</div>
							</div>
						</div>
					{/if}
				</article>
			{/each}
		</div>
	{/if}
		</div>
	{:else}
		<div
			id="assets-panel-passive"
			role="tabpanel"
			aria-labelledby="assets-tab-passive"
			class="min-w-0"
		>
			<PassiveDiscoveryPanel />
		</div>
	{/if}
</div>
