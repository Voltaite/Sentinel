<script lang="ts">
	import { untrack } from 'svelte';

	import type { Asset, AssetInput } from '$lib/api/client';
	import {
		ASSET_TYPES,
		CRITICALITIES,
		assetToForm,
		assetTypeLabel,
		criticalityMeta,
		emptyAssetForm,
		validateAssetForm,
		type AssetFieldErrors,
		type AssetFormValues
	} from '$lib/assets/model';

	interface Props {
		mode: 'create' | 'edit';
		asset: Asset | null;
		disabled?: boolean;
		onSubmit: (input: AssetInput) => Promise<{ ok: boolean; fieldErrors?: AssetFieldErrors }>;
		onCancel: () => void;
	}

	let { mode, asset, disabled = false, onSubmit, onCancel }: Props = $props();

	const initialTagsText = untrack(() => (asset ? asset.tags.join(', ') : ''));

	let values = $state<AssetFormValues>(
		untrack(() => (asset ? assetToForm(asset) : emptyAssetForm()))
	);
	let errors = $state<AssetFieldErrors>({});
	let busy = $state(false);

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (busy || disabled) return;
		const result = validateAssetForm(values);
		if (!result.input) {
			errors = result.errors;
			return;
		}
		errors = {};
		busy = true;
		try {
			const outcome = await onSubmit(result.input);
			if (!outcome.ok) {
				errors = outcome.fieldErrors ?? {};
			}
		} finally {
			busy = false;
		}
	}

	function clearError(field: keyof AssetFieldErrors): void {
		if (!errors[field]) return;
		const next = { ...errors };
		delete next[field];
		errors = next;
	}
</script>

<section class="min-w-0 rounded-lg border border-sky-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-center justify-between gap-2">
		<div>
			<h2 class="text-sm font-semibold text-slate-900">
				{mode === 'create' ? '新增资产' : `编辑资产：${asset?.name ?? ''}`}
			</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				{mode === 'create'
					? 'POST /api/v1/assets · 仅管理员可写 · 创建后可在资产卡片中添加网段'
					: 'PUT /api/v1/assets/{id} · 整份替换：清空的选填字段会置为 null'}
			</p>
		</div>
	</header>

	<form class="mt-3 space-y-3" onsubmit={(event) => void handleSubmit(event)}>
		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
			<label class="block min-w-0 text-xs sm:col-span-2">
				<span class="text-slate-500">名称 <span class="text-red-500">*</span></span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {errors.name
						? 'border-red-300'
						: 'border-slate-300'}"
					placeholder="例如 db-1（唯一，告警的 src_asset/dst_asset 使用此名）"
					bind:value={values.name}
					oninput={() => clearError('name')}
					disabled={disabled || busy}
					required
				/>
				{#if errors.name}
					<span class="mt-0.5 block text-[11px] text-red-600">{errors.name}</span>
				{/if}
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">类型 <span class="text-red-500">*</span></span>
				<select
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {errors.asset_type
						? 'border-red-300'
						: 'border-slate-300'}"
					bind:value={values.asset_type}
					onchange={() => clearError('asset_type')}
					disabled={disabled || busy}
				>
					{#each ASSET_TYPES as type (type)}
						<option value={type}>{assetTypeLabel(type)}（{type}）</option>
					{/each}
				</select>
				{#if errors.asset_type}
					<span class="mt-0.5 block text-[11px] text-red-600">{errors.asset_type}</span>
				{/if}
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">关键级别 <span class="text-red-500">*</span></span>
				<select
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {errors.criticality
						? 'border-red-300'
						: 'border-slate-300'}"
					bind:value={values.criticality}
					onchange={() => clearError('criticality')}
					disabled={disabled || busy}
				>
					{#each CRITICALITIES as level (level)}
						{@const meta = criticalityMeta(level)}
						<option value={level}>{meta.label}（{level}）</option>
					{/each}
				</select>
				{#if errors.criticality}
					<span class="mt-0.5 block text-[11px] text-red-600">{errors.criticality}</span>
				{/if}
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">分组（group）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="例如 核心业务"
					bind:value={values.group}
					disabled={disabled || busy}
				/>
			</label>

			<label class="block min-w-0 text-xs">
				<span class="text-slate-500">负责人（owner）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="负责人或团队"
					bind:value={values.owner}
					disabled={disabled || busy}
				/>
			</label>

			<label class="block min-w-0 text-xs sm:col-span-2 xl:col-span-3">
				<span class="text-slate-500">标签（tags，逗号或换行分隔）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="例如 pci, 生产, 对外"
					value={values.tags}
					disabled={disabled || busy}
					oninput={(event) => {
						const next = event.currentTarget.value;
						values.tags = next;
						values.tagsEdited = next !== initialTagsText;
					}}
				/>
				<span class="mt-0.5 block text-[10px] text-slate-400">
					{mode === 'edit'
						? '未改动标签输入时将保留原始标签数组（含逗号/换行的标签不会被拆开）；修改后按逗号、中文逗号或换行拆分。'
						: '按逗号、中文逗号或换行拆分为多个标签。'}
				</span>
			</label>

			<label class="block min-w-0 text-xs sm:col-span-2 xl:col-span-4">
				<span class="text-slate-500">描述（description）</span>
				<textarea
					rows="2"
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					placeholder="用途、备注等"
					bind:value={values.description}
					disabled={disabled || busy}
				></textarea>
			</label>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<button
				type="submit"
				class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
				disabled={disabled || busy}
			>
				{busy ? '保存中…' : mode === 'create' ? '创建资产' : '保存修改'}
			</button>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={onCancel}
				disabled={disabled || busy}
			>
				取消
			</button>
			{#if Object.keys(errors).length > 0}
				<span class="text-[11px] text-red-600" role="alert">请修正表单标出的字段</span>
			{/if}
		</div>
	</form>
</section>
