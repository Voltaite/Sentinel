<script lang="ts">
	import { onMount } from 'svelte';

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
	import { formatNumber } from '$lib/utils/format';

	interface EditorState {
		mode: 'create' | 'edit';
		asset: Asset | null;
		key: number;
	}

	let assets = $state<Asset[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);
	let loadError = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let editor = $state<EditorState | null>(null);
	let editorKey = 0;
	let pendingDeleteId = $state<string | null>(null);
	let deletingId = $state<string | null>(null);
	let saving = $state(false);
	let networkBusyById = $state<Record<string, boolean>>({});
	let requestId = 0;
	let alive = false;

	let canWrite = $derived(canWriteAssets($sessionStore.user));
	let readOnlyMessage = $derived(assetReadOnlyReason($sessionStore.user));
	let networkBusy = $derived(Object.values(networkBusyById).some(Boolean));
	let mutationBusy = $derived(assetMutationBusy({ saving, deletingId, networkBusy }));
	let writeDisabled = $derived(assetActionsDisabled($sessionStore.user, mutationBusy));

	async function load(initial = false): Promise<void> {
		const current = ++requestId;
		if (initial) {
			loading = true;
			loadError = null;
		} else {
			refreshing = true;
		}
		try {
			const list = await listAssets();
			if (!alive || current !== requestId) return;
			assets = list.items;
			loadError = null;
			if (actionError?.startsWith('刷新资产列表失败：')) actionError = null;
		} catch (error) {
			if (!alive || current !== requestId) return;
			const message = describeApiError(error);
			if (initial || assets.length === 0) {
				loadError = message;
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

	function manualRefresh(): void {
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
		void load(true);
		return () => {
			alive = false;
			requestId += 1;
		};
	});
</script>

<svelte:head>
	<title>资产 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">资产管理</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				资产清单与网段 · 按名称排序 · GET /api/v1/assets（后端无分页参数，一次返回全部资产）
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-xs text-slate-500">
				共 {formatNumber(assets.length)} 个资产
			</span>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={manualRefresh}
				disabled={loading || refreshing}
			>
				{refreshing ? '刷新中…' : '刷新'}
			</button>
			<button
				type="button"
				class="rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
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
	</header>

	{#if !canWrite}
		<p class="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
			{readOnlyMessage}
		</p>
	{/if}

	{#if actionError || actionNotice}
		<div
			class="flex flex-wrap items-start justify-between gap-2 rounded-md border px-3 py-2 text-xs {actionError
				? 'border-red-200 bg-red-50 text-red-700'
				: 'border-emerald-200 bg-emerald-50 text-emerald-700'}"
			role={actionError ? 'alert' : 'status'}
		>
			<span class="min-w-0 break-words">{actionError ?? actionNotice}</span>
			<button
				type="button"
				class="shrink-0 rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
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

	{#if loading}
		<div class="space-y-3" aria-busy="true">
			<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
				{#each [0, 1] as slot (slot)}
					<div class="h-48 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				{/each}
			</div>
			<p class="text-xs text-slate-500">正在加载资产…</p>
		</div>
	{:else if loadError && assets.length === 0}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">资产列表加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{loadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={() => void load(true)}
			>
				重试
			</button>
		</div>
	{:else if assets.length === 0}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			<p>暂无资产。</p>
			<p class="mt-1">
				{canWrite
					? '点击右上角「新增资产」创建第一个资产，然后在资产卡片中添加网段。'
					: '管理员创建资产后会显示在这里。'}
			</p>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
			{#each assets as asset (asset.id)}
				{@const typeCriticality = criticalityMeta(asset.criticality)}
				<article class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
					<header class="flex flex-wrap items-start justify-between gap-2 px-3 py-2">
						<div class="min-w-0">
							<div class="flex flex-wrap items-center gap-1.5">
								<h2 class="min-w-0 break-all text-sm font-semibold text-slate-900">
									{asset.name}
								</h2>
								<span
									class="inline-flex rounded-full bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 ring-1 ring-sky-200"
								>
									{assetTypeLabel(asset.asset_type)}
									<span class="ml-1 font-mono text-[9px] text-sky-500">{asset.asset_type}</span>
								</span>
								<span
									class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {typeCriticality.className}"
								>
									关键级别：{typeCriticality.label}
									<span class="ml-1 font-mono text-[9px] opacity-70">{asset.criticality}</span>
								</span>
							</div>
							<p class="mt-0.5 break-all font-mono text-[10px] text-slate-400">id: {asset.id}</p>
						</div>
						<div class="flex shrink-0 flex-wrap items-center gap-1">
							<button
								type="button"
								class="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-600 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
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
								class="rounded border border-red-200 bg-white px-2 py-0.5 text-[11px] font-medium text-red-600 hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-50"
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

					{#if pendingDeleteId === asset.id}
						<div
							class="mx-3 mb-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-2 py-1.5 text-[11px] text-red-700"
							role="alertdialog"
							aria-label="确认删除资产"
						>
							<span class="min-w-0 break-words">
								确认删除资产「{asset.name}」及其 {asset.networks.length} 个网段？此操作不可撤销。
							</span>
							<span class="flex shrink-0 gap-1">
								<button
									type="button"
									class="rounded bg-red-600 px-2 py-0.5 text-[10px] font-medium text-white hover:bg-red-700 disabled:opacity-50"
									onclick={() => void confirmDelete(asset)}
									disabled={mutationBusy}
								>
									{deletingId === asset.id ? '删除中…' : '确认删除'}
								</button>
								<button
									type="button"
									class="rounded border border-red-300 bg-white px-2 py-0.5 text-[10px] font-medium text-red-700 hover:bg-red-100"
									onclick={() => (pendingDeleteId = null)}
									disabled={deletingId !== null}
								>
									取消
								</button>
							</span>
						</div>
					{/if}

					<dl class="grid grid-cols-1 gap-x-3 gap-y-1.5 px-3 pb-2 text-[11px] sm:grid-cols-2">
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">分组（group）</dt>
							<dd class="break-words text-slate-700">{asset.group || '—'}</dd>
						</div>
						<div class="min-w-0">
							<dt class="text-[10px] text-slate-400">负责人（owner）</dt>
							<dd class="break-words text-slate-700">{asset.owner || '—'}</dd>
						</div>
						<div class="min-w-0 sm:col-span-2">
							<dt class="text-[10px] text-slate-400">标签（tags）</dt>
							<dd class="mt-0.5 flex flex-wrap gap-1">
								{#if asset.tags.length > 0}
									{#each asset.tags as tag (tag)}
										<span
											class="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600 ring-1 ring-slate-200"
										>
											{tag}
										</span>
									{/each}
								{:else}
									<span class="text-slate-400">—</span>
								{/if}
							</dd>
						</div>
						<div class="min-w-0 sm:col-span-2">
							<dt class="text-[10px] text-slate-400">描述（description）</dt>
							<dd class="break-words text-slate-700">{asset.description || '—'}</dd>
						</div>
					</dl>

					<AssetNetworks
						{asset}
						{canWrite}
						disabled={mutationBusy}
						onBusyChange={(busy) => setNetworkBusy(asset.id, busy)}
						onChanged={refreshAfterNetworkChange}
					/>
				</article>
			{/each}
		</div>
	{/if}
</div>
