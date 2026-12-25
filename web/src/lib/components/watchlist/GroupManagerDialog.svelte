<script lang="ts">
	import { untrack } from 'svelte';

	import {
		createWatchGroup,
		deleteWatchGroup,
		updateWatchGroup,
		type WatchGroup
	} from '$lib/api/client';
	import { modalFocus } from '$lib/ui/dialog';
	import { describeWatchGroupError, validateGroupForm } from '$lib/watchlist/model';

	interface Props {
		groups: WatchGroup[];
		canWrite: boolean;
		readOnlyReason: string;
		reloadGroups: () => Promise<WatchGroup[]>;
		onChanged?: () => void | Promise<void>;
		onClose: () => void;
	}

	let { groups, canWrite, readOnlyReason, reloadGroups, onChanged, onClose }: Props = $props();

	let localGroups = $state<WatchGroup[]>(untrack(() => [...groups]));
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	let newName = $state('');
	let newDescription = $state('');
	let newErrors = $state<{ name?: string; description?: string }>({});
	let creating = $state(false);

	let editingId = $state<string | null>(null);
	let editName = $state('');
	let editDescription = $state('');
	let editErrors = $state<{ name?: string; description?: string }>({});
	let savingEdit = $state(false);

	let confirmDeleteId = $state<string | null>(null);
	let deletingId = $state<string | null>(null);

	let busy = $derived(creating || savingEdit || deletingId !== null);

	function handleClose(): void {
		if (busy) return;
		onClose();
	}

	function clearMessages(): void {
		actionError = null;
		actionNotice = null;
	}

	async function refreshList(): Promise<void> {
		localGroups = await reloadGroups();
		await onChanged?.();
	}

	async function submitCreate(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canWrite || busy) return;
		clearMessages();
		const checked = validateGroupForm(newName, newDescription);
		newErrors = checked.errors;
		if (Object.keys(checked.errors).length > 0) return;
		creating = true;
		try {
			const created = await createWatchGroup({
				name: checked.name,
				description: checked.description ? checked.description : null
			});
			newName = '';
			newDescription = '';
			newErrors = {};
			await refreshList();
			actionNotice = `已创建分组「${created.name}」`;
		} catch (error) {
			const view = describeWatchGroupError(error);
			newErrors = view.fieldErrors;
			actionError = view.message;
		} finally {
			creating = false;
		}
	}

	function startEdit(group: WatchGroup): void {
		if (!canWrite || busy) return;
		clearMessages();
		confirmDeleteId = null;
		editingId = group.id;
		editName = group.name;
		editDescription = group.description;
		editErrors = {};
	}

	function cancelEdit(): void {
		editingId = null;
		editErrors = {};
	}

	async function submitEdit(group: WatchGroup): Promise<void> {
		if (!canWrite || busy || editingId !== group.id) return;
		clearMessages();
		const checked = validateGroupForm(editName, editDescription);
		editErrors = checked.errors;
		if (Object.keys(checked.errors).length > 0) return;
		savingEdit = true;
		try {
			const updated = await updateWatchGroup(group.id, {
				name: checked.name,
				// The update endpoint keeps omitted/null fields, so clear with ""
				description: checked.description
			});
			editingId = null;
			editErrors = {};
			await refreshList();
			actionNotice = `已更新分组「${updated.name}」`;
		} catch (error) {
			const view = describeWatchGroupError(error);
			editErrors = view.fieldErrors;
			actionError = view.message;
		} finally {
			savingEdit = false;
		}
	}

	async function confirmDelete(group: WatchGroup): Promise<void> {
		if (!canWrite || busy) return;
		clearMessages();
		deletingId = group.id;
		try {
			await deleteWatchGroup(group.id);
			confirmDeleteId = null;
			if (editingId === group.id) editingId = null;
			await refreshList();
			actionNotice = `已删除分组「${group.name}」，原属于该分组的目标已归为未分组`;
		} catch (error) {
			actionError = describeWatchGroupError(error).message;
		} finally {
			deletingId = null;
		}
	}
</script>

<div
	class="dialog-backdrop flex items-start justify-center overflow-y-auto p-4 sm:items-center"
	role="dialog"
	aria-modal="true"
	aria-label="分组管理"
	data-testid="watch-group-manager"
	use:modalFocus={{ onCancel: handleClose, initialFocus: '[data-group-manager-title]' }}
>
	<div class="dialog-panel w-full max-w-[680px] min-w-0 p-4">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2
					data-group-manager-title="true"
					tabindex="-1"
					class="text-[15px] leading-6 font-semibold text-ink"
				>
					分组管理
				</h2>
				<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
					分组用于归类追踪目标；删除分组后目标保留并归为未分组。最多 100 个分组。
				</p>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-ghost shrink-0"
				onclick={handleClose}
				disabled={busy}
			>
				关闭
			</button>
		</header>

		{#if !canWrite}
			<p class="mt-3 border border-line bg-sunken px-3 py-2 text-[12px] text-ink-2">
				{readOnlyReason}
			</p>
		{/if}

		{#if actionError || actionNotice}
			<div
				class="mt-3 flex flex-wrap items-start justify-between gap-2 border border-l-[3px] px-3 py-2 text-[12px] {actionError
					? 'border-danger-line border-l-danger bg-danger-bg text-danger'
					: 'border-ok-line border-l-ok bg-ok-bg text-ok'}"
				role={actionError ? 'alert' : 'status'}
			>
				<span class="min-w-0 break-words">{actionError ?? actionNotice}</span>
				<button type="button" class="btn btn-sm btn-secondary shrink-0" onclick={clearMessages}>
					关闭
				</button>
			</div>
		{/if}

		{#if canWrite}
			<form class="panel-sunken mt-3 space-y-2 p-3" onsubmit={(event) => void submitCreate(event)}>
				<h3 class="text-[12px] leading-[18px] font-semibold text-ink">新建分组</h3>
				<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
					<label class="block min-w-0">
						<span class="field-label">分组名称 <span class="text-danger">*</span></span>
						<input
							type="text"
							class="input mt-1 min-w-0 {newErrors.name ? 'border-danger' : ''}"
							placeholder="例如 核心业务（1-64 个字符）"
							bind:value={newName}
							oninput={() => {
								if (newErrors.name) newErrors = { ...newErrors, name: undefined };
							}}
							disabled={busy}
						/>
						{#if newErrors.name}
							<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
								{newErrors.name}
							</span>
						{/if}
					</label>
					<label class="block min-w-0">
						<span class="field-label">描述</span>
						<input
							type="text"
							class="input mt-1 min-w-0 {newErrors.description ? 'border-danger' : ''}"
							placeholder="可选，最多 200 个字符"
							bind:value={newDescription}
							oninput={() => {
								if (newErrors.description) newErrors = { ...newErrors, description: undefined };
							}}
							disabled={busy}
						/>
						{#if newErrors.description}
							<span class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger">
								{newErrors.description}
							</span>
						{/if}
					</label>
				</div>
				<button type="submit" class="btn btn-md btn-primary" disabled={busy}>
					{creating ? '创建中…' : '新建分组'}
				</button>
			</form>
		{/if}

		<section class="mt-3" aria-label="分组列表">
			{#if localGroups.length === 0}
				<p class="panel-sunken px-3 py-4 text-center text-[12px] text-ink-3">
					暂无分组，可在上方新建分组。
				</p>
			{:else}
				<ul class="divide-y divide-line border border-line">
					{#each localGroups as group (group.id)}
						<li class="min-w-0 space-y-2 px-3 py-2.5" data-testid="watch-group-row">
							{#if editingId === group.id}
								<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
									<label class="block min-w-0">
										<span class="field-label">分组名称 <span class="text-danger">*</span></span>
										<input
											type="text"
											class="input mt-1 min-w-0 {editErrors.name ? 'border-danger' : ''}"
											bind:value={editName}
											oninput={() => {
												if (editErrors.name) editErrors = { ...editErrors, name: undefined };
											}}
											disabled={busy}
										/>
										{#if editErrors.name}
											<span
												class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
											>
												{editErrors.name}
											</span>
										{/if}
									</label>
									<label class="block min-w-0">
										<span class="field-label">描述</span>
										<input
											type="text"
											class="input mt-1 min-w-0 {editErrors.description ? 'border-danger' : ''}"
											bind:value={editDescription}
											oninput={() => {
												if (editErrors.description)
													editErrors = { ...editErrors, description: undefined };
											}}
											disabled={busy}
										/>
										{#if editErrors.description}
											<span
												class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
											>
												{editErrors.description}
											</span>
										{/if}
									</label>
								</div>
								<div class="flex flex-wrap items-center gap-2">
									<button
										type="button"
										class="btn btn-sm btn-primary"
										onclick={() => void submitEdit(group)}
										disabled={busy}
									>
										{savingEdit ? '保存中…' : '保存修改'}
									</button>
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										onclick={cancelEdit}
										disabled={busy}
									>
										取消
									</button>
								</div>
							{:else}
								<div class="flex flex-wrap items-start justify-between gap-2">
									<div class="min-w-0">
										<p class="break-words text-[13px] leading-5 font-medium text-ink">
											{group.name}
										</p>
										<p class="mt-0.5 break-words text-[11px] leading-snug text-ink-3">
											{group.description || '无描述'}
										</p>
										<p class="mt-0.5 text-[11px] text-ink-3">
											目标数：<span class="num text-ink-2">{group.target_count}</span>
										</p>
									</div>
									{#if canWrite}
										<div class="flex shrink-0 flex-wrap items-center gap-1.5">
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												onclick={() => startEdit(group)}
												disabled={busy}
											>
												编辑
											</button>
											<button
												type="button"
												class="btn btn-sm btn-danger"
												onclick={() => {
													clearMessages();
													confirmDeleteId = group.id;
												}}
												disabled={busy}
											>
												删除
											</button>
										</div>
									{/if}
								</div>
								{#if confirmDeleteId === group.id}
									<div
										class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
										role="alertdialog"
										aria-label={`确认删除分组 ${group.name}`}
									>
										<span class="min-w-0 break-words">
											删除分组后，该分组下的 {group.target_count} 个目标将归为未分组，且不可恢复。确认删除？
										</span>
										<span class="flex shrink-0 flex-wrap items-center gap-1.5">
											<button
												type="button"
												class="btn btn-sm btn-danger-solid"
												onclick={() => void confirmDelete(group)}
												disabled={busy}
											>
												{deletingId === group.id ? '删除中…' : '确认删除'}
											</button>
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												onclick={() => (confirmDeleteId = null)}
												disabled={busy}
											>
												取消
											</button>
										</span>
									</div>
								{/if}
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	</div>
</div>
