<script lang="ts">
	import { untrack } from 'svelte';

	import type {
		WatchGroup,
		WatchTargetInput,
		WatchTargetUpdateInput
	} from '$lib/api/client';
	import { modalFocus } from '$lib/ui/dialog';
	import {
		WATCH_PRIORITY_OPTIONS,
		WATCH_TARGET_TYPE_OPTIONS,
		emptyTargetForm,
		targetToForm,
		targetTypeOption,
		validateTargetForm,
		type TargetFormTarget,
		type WatchTargetFormValues,
		type WatchlistFieldErrors
	} from '$lib/watchlist/model';

	interface Props {
		mode: 'create' | 'edit';
		target: TargetFormTarget | null;
		groups: WatchGroup[];
		disabled?: boolean;
		onSubmit: (
			mode: 'create' | 'edit',
			body: WatchTargetInput | WatchTargetUpdateInput
		) => Promise<{ ok: boolean; fieldErrors?: WatchlistFieldErrors; message?: string }>;
		onCancel: () => void;
	}

	let { mode, target, groups, disabled = false, onSubmit, onCancel }: Props = $props();

	let values = $state<WatchTargetFormValues>(
		untrack(() => (target ? targetToForm(target) : emptyTargetForm()))
	);
	let errors = $state<WatchlistFieldErrors>({});
	let formMessage = $state<string | null>(null);
	let busy = $state(false);

	let typeMeta = $derived(targetTypeOption(values.target_type));
	let locked = $derived(mode === 'edit' || disabled || busy);

	function clearError(field: keyof WatchlistFieldErrors): void {
		if (!errors[field]) return;
		const next = { ...errors };
		delete next[field];
		errors = next;
	}

	function handleCancel(): void {
		if (busy || disabled) return;
		onCancel();
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (busy || disabled) return;
		const result = validateTargetForm(values, mode);
		if (Object.keys(result.errors).length > 0) {
			errors = result.errors;
			formMessage = '请修正表单标出的字段';
			return;
		}
		errors = {};
		formMessage = null;
		busy = true;
		try {
			const body = mode === 'create' ? result.createInput : result.updateInput;
			if (!body) return;
			const outcome = await onSubmit(mode, body);
			if (!outcome.ok) {
				errors = outcome.fieldErrors ?? {};
				formMessage = outcome.message ?? '保存失败，请检查表单内容后重试。';
			}
		} finally {
			busy = false;
		}
	}
</script>

<div
	class="dialog-backdrop flex items-start justify-center overflow-y-auto p-4 sm:items-center"
	role="dialog"
	aria-modal="true"
	aria-label={mode === 'create' ? '新建追踪目标' : '编辑追踪目标'}
	data-testid="watch-target-form-dialog"
	use:modalFocus={{ onCancel: handleCancel, initialFocus: '[data-target-form-title]' }}
>
	<div class="dialog-panel w-full max-w-[680px] min-w-0 p-4">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2
					data-target-form-title="true"
					tabindex="-1"
					class="break-words text-[15px] leading-6 font-semibold text-ink"
				>
					{mode === 'create' ? '新建追踪目标' : `编辑追踪目标：${target?.name ?? ''}`}
				</h2>
				<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
					{mode === 'create'
						? '目标类型与值创建后不可修改；名称留空时默认使用规范化后的目标值。'
						: '编辑会完整保存可变字段（名称、备注、分组、标签、关注级别、启用状态）；类型与值不可修改。'}
				</p>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-ghost shrink-0"
				onclick={handleCancel}
				disabled={disabled || busy}
			>
				关闭
			</button>
		</header>

		{#if formMessage}
			<div
				class="mt-3 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
				role="alert"
			>
				<span class="break-words">{formMessage}</span>
			</div>
		{/if}

		<form class="mt-3 space-y-3" onsubmit={(event) => void handleSubmit(event)}>
			<div class="panel-sunken grid grid-cols-1 gap-3 p-3 sm:grid-cols-2">
				<label class="block min-w-0">
					<span class="field-label">目标类型 <span class="text-danger">*</span></span>
					{#if mode === 'edit'}
						<input
							type="text"
							class="input mt-1 min-w-0"
							value={typeMeta.label}
							disabled
							readonly
						/>
					{:else}
						<select
							class="input mt-1 min-w-0 {errors.target_type ? 'border-danger' : ''}"
							bind:value={values.target_type}
							onchange={() => {
								clearError('target_type');
								clearError('value');
							}}
							disabled={disabled || busy}
						>
							{#each WATCH_TARGET_TYPE_OPTIONS as option (option.value)}
								<option value={option.value}>{option.label}</option>
							{/each}
						</select>
					{/if}
					{#if errors.target_type}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.target_type}
						</span>
					{/if}
				</label>

				<label class="block min-w-0">
					<span class="field-label">值 <span class="text-danger">*</span></span>
					<input
						type="text"
						class="input num mt-1 min-w-0 {errors.value ? 'border-danger' : ''}"
						placeholder={typeMeta.placeholder}
						bind:value={values.value}
						oninput={() => clearError('value')}
						disabled={locked}
						readonly={mode === 'edit'}
						aria-invalid={errors.value ? 'true' : undefined}
					/>
					<span class="mt-1 block break-words text-[11px] leading-snug text-ink-3">
						{typeMeta.hint}
					</span>
					{#if errors.value}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.value}
						</span>
					{/if}
				</label>

				<label class="block min-w-0">
					<span class="field-label">
						名称 {#if mode === 'edit'}<span class="text-danger">*</span>{/if}
					</span>
					<input
						type="text"
						class="input mt-1 min-w-0 {errors.name ? 'border-danger' : ''}"
						placeholder={mode === 'create' ? '留空默认使用规范化后的值' : '输入目标名称'}
						bind:value={values.name}
						oninput={() => clearError('name')}
						disabled={disabled || busy}
					/>
					{#if errors.name}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.name}
						</span>
					{/if}
				</label>

				<label class="block min-w-0">
					<span class="field-label">关注级别</span>
					<select
						class="input mt-1 min-w-0 {errors.priority ? 'border-danger' : ''}"
						bind:value={values.priority}
						onchange={() => clearError('priority')}
						disabled={disabled || busy}
					>
						{#each WATCH_PRIORITY_OPTIONS as option (option.value)}
							<option value={option.value}>{option.label}</option>
						{/each}
					</select>
					{#if errors.priority}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.priority}
						</span>
					{/if}
				</label>

				<label class="block min-w-0">
					<span class="field-label">分组</span>
					<select
						class="input mt-1 min-w-0 {errors.group_id ? 'border-danger' : ''}"
						bind:value={values.group_id}
						onchange={() => clearError('group_id')}
						disabled={disabled || busy}
					>
						<option value="">未分组</option>
						{#each groups as group (group.id)}
							<option value={group.id}>{group.name}</option>
						{/each}
					</select>
					{#if errors.group_id}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.group_id}
						</span>
					{/if}
				</label>

				<div class="block min-w-0">
					<span class="field-label">启用状态</span>
					<label class="check-row check-row-field mt-1">
						<input
							type="checkbox"
							class="checkbox"
							bind:checked={values.enabled}
							disabled={disabled || busy}
						/>
						<span class="min-w-0">启用该目标（停用后不参与命中筛选统计高亮）</span>
					</label>
				</div>

				<label class="block min-w-0 sm:col-span-2">
					<span class="field-label">标签</span>
					<input
						type="text"
						class="input mt-1 min-w-0 {errors.tags ? 'border-danger' : ''}"
						placeholder="逗号、中文逗号或空格分隔，最多 10 个（不含分号或控制字符）"
						bind:value={values.tags}
						oninput={() => clearError('tags')}
						disabled={disabled || busy}
					/>
					<span class="mt-1 block text-[11px] leading-snug text-ink-3">
						按逗号、中文逗号或空格拆分并去重；每个标签最多 32 个字符，不能包含分号或控制字符。
					</span>
					{#if errors.tags}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.tags}
						</span>
					{/if}
				</label>

				<label class="block min-w-0 sm:col-span-2">
					<span class="field-label">备注</span>
					<textarea
						rows="3"
						class="input-area mt-1 min-w-0 {errors.note ? 'border-danger' : ''}"
						placeholder="用途、关注原因等（最多 500 个字符）"
						bind:value={values.note}
						oninput={() => clearError('note')}
						disabled={disabled || busy}
					></textarea>
					{#if errors.note}
						<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
							{errors.note}
						</span>
					{/if}
				</label>
			</div>

			<div class="flex flex-wrap items-center gap-2">
				<button
					type="submit"
					class="btn btn-md btn-primary"
					disabled={disabled || busy}
				>
					{busy ? '保存中…' : mode === 'create' ? '创建目标' : '保存修改'}
				</button>
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={handleCancel}
					disabled={disabled || busy}
				>
					取消
				</button>
				{#if Object.keys(errors).length > 0}
					<span
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
						role="alert"
					>
						请修正表单标出的字段
					</span>
				{/if}
			</div>
		</form>
	</div>
</div>
