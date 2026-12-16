<script lang="ts">
	import {
		addAssetNetwork,
		removeAssetNetwork,
		type Asset,
		type AssetNetwork
	} from '$lib/api/client';
	import {
		describeAssetError,
		validateAssetNetworkForm,
		type AssetFieldErrors
	} from '$lib/assets/model';

	interface Props {
		asset: Asset;
		canWrite: boolean;
		disabled?: boolean;
		onBusyChange: (busy: boolean) => void;
		onChanged: () => Promise<void>;
	}

	let { asset, canWrite, disabled = false, onBusyChange, onChanged }: Props = $props();

	let cidr = $state('');
	let note = $state('');
	let errors = $state<AssetFieldErrors>({});
	let adding = $state(false);
	let removingId = $state<string | null>(null);
	let confirmRemoveId = $state<string | null>(null);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);

	async function addNetwork(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canWrite || disabled || adding || removingId !== null) return;
		const validation = validateAssetNetworkForm(cidr, note);
		if (!validation.input) {
			errors = validation.errors;
			return;
		}
		errors = {};
		error = null;
		notice = null;
		adding = true;
		onBusyChange(true);
		try {
			const created = await addAssetNetwork(asset.id, validation.input);
			cidr = '';
			note = '';
			notice = `已添加网段 ${created.cidr}`;
			await onChanged();
		} catch (caught) {
			const view = describeAssetError(caught);
			if (Object.keys(view.fieldErrors).length > 0) {
				errors = view.fieldErrors;
				error = null;
			} else {
				error = view.message;
			}
		} finally {
			adding = false;
			onBusyChange(false);
		}
	}

	async function removeNetwork(network: AssetNetwork): Promise<void> {
		if (!canWrite || disabled || removingId !== null || adding) return;
		removingId = network.id;
		error = null;
		notice = null;
		confirmRemoveId = null;
		onBusyChange(true);
		try {
			await removeAssetNetwork(asset.id, network.id);
			notice = `已移除网段 ${network.cidr}`;
			await onChanged();
		} catch (caught) {
			error = describeAssetError(caught).message;
		} finally {
			removingId = null;
			onBusyChange(false);
		}
	}
</script>

<div class="border-t border-slate-100 px-3 py-2">
	<div class="flex flex-wrap items-center justify-between gap-1">
		<h3 class="text-[11px] font-medium text-slate-600">
			网段（{asset.networks.length}）
		</h3>
		{#if !canWrite}
			<span class="text-[10px] text-slate-400">只读账号不可新增或移除网段</span>
		{/if}
	</div>

	{#if asset.networks.length > 0}
		<ul class="mt-1.5 space-y-1">
			{#each asset.networks as network (network.id)}
				<li class="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md bg-slate-50 px-2 py-1 text-[11px]">
					<span class="break-all font-mono text-slate-800">{network.cidr}</span>
					{#if network.note}
						<span class="min-w-0 break-words text-slate-500">· {network.note}</span>
					{/if}
					<span class="ml-auto flex shrink-0 items-center gap-1">
						{#if confirmRemoveId === network.id}
							<span class="text-[10px] text-red-600">确认移除？</span>
							<button
								type="button"
								class="rounded border border-red-300 bg-white px-1.5 py-0.5 text-[10px] text-red-700 hover:bg-red-50 disabled:opacity-50"
								onclick={() => void removeNetwork(network)}
								disabled={disabled || adding || removingId !== null}
							>
								{removingId === network.id ? '移除中…' : '确认'}
							</button>
							<button
								type="button"
								class="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[10px] text-slate-600 hover:bg-slate-50"
								onclick={() => (confirmRemoveId = null)}
								disabled={disabled || adding || removingId !== null}
							>
								取消
							</button>
						{:else}
							<button
								type="button"
								class="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[10px] text-slate-600 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
								onclick={() => {
									confirmRemoveId = network.id;
									error = null;
									notice = null;
								}}
								disabled={!canWrite || disabled || adding || removingId !== null}
								title={canWrite ? '移除该网段' : '仅管理员可移除网段'}
							>
								移除
							</button>
						{/if}
					</span>
				</li>
			{/each}
		</ul>
	{:else}
		<p class="mt-1 text-[11px] text-slate-400">暂无网段</p>
	{/if}

	{#if canWrite}
		<form class="mt-2 grid grid-cols-1 gap-1.5 sm:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_auto] sm:items-start" onsubmit={(event) => void addNetwork(event)}>
			<label class="block min-w-0 text-[11px]">
				<span class="sr-only">CIDR</span>
				<input
					type="text"
					class="w-full min-w-0 rounded-md border bg-white px-2 py-1 font-mono text-[11px] text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {errors.cidr
						? 'border-red-300'
						: 'border-slate-300'}"
					placeholder="CIDR，例如 10.1.0.0/16 或 2001:db8::/32"
					bind:value={cidr}
					disabled={disabled || adding || removingId !== null}
					oninput={() => {
						if (errors.cidr) {
							const next = { ...errors };
							delete next.cidr;
							errors = next;
						}
					}}
				/>
				{#if errors.cidr}
					<span class="mt-0.5 block text-[10px] text-red-600">{errors.cidr}</span>
				{/if}
			</label>
			<label class="block min-w-0 text-[11px]">
				<span class="sr-only">备注</span>
				<input
					type="text"
					class="w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="备注（可选）"
					bind:value={note}
					disabled={disabled || adding || removingId !== null}
				/>
				{#if errors.note}
					<span class="mt-0.5 block text-[10px] text-red-600">{errors.note}</span>
				{/if}
			</label>
			<button
				type="submit"
				class="rounded-md border border-sky-300 bg-white px-2.5 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-50 disabled:cursor-not-allowed disabled:opacity-50"
				disabled={disabled || adding || removingId !== null}
			>
				{adding ? '添加中…' : '添加网段'}
			</button>
		</form>
	{/if}

	{#if error}
		<p class="mt-1.5 break-words text-[11px] text-red-600" role="alert">{error}</p>
	{/if}
	{#if notice}
		<p class="mt-1.5 break-words text-[11px] text-emerald-700" role="status">{notice}</p>
	{/if}
</div>
