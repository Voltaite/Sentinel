<script lang="ts">
	import {
		blockedCount,
		failedCount,
		pendingCount,
		pendingState,
		setPanelOpen,
		togglePanel
	} from '$lib/pending/queue.svelte';
	import { startSave } from '$lib/pending/save.svelte';

	let saveState = $derived(pendingState.saveState);
	let busy = $derived(
		saveState === 'saving' || saveState === 'applying' || saveState === 'restarting'
	);
	let checking = $derived(pendingState.restartCheckInFlight);
	let count = $derived(pendingCount());
	let failed = $derived(failedCount());
	let blocked = $derived(blockedCount());
	let problemCount = $derived(failed + blocked);
	let panelOpen = $derived(pendingState.panelOpen);
	let badgeCount = $derived(problemCount > 0 ? problemCount : count);
	let badgeTone = $derived(
		failed > 0
			? 'border-danger bg-danger-bg text-danger'
			: blocked > 0
				? 'border-warn bg-warn-bg text-warn'
				: 'border-topbar-accent bg-topbar-line/40 text-topbar-ink'
	);
	let dotTone = $derived(
		failed > 0 ? 'bg-danger' : blocked > 0 ? 'bg-warn' : 'bg-topbar-accent'
	);

	let actionLabel = $derived.by(() => {
		if (checking) return '正在检查服务恢复';
		if (saveState === 'saving') return '正在保存更改';
		if (saveState === 'applying') return '正在应用配置';
		if (saveState === 'restarting') return '正在重启服务';
		if (failed > 0 || blocked > 0) {
			const parts: string[] = [];
			if (failed > 0) parts.push(`${failed} 项失败`);
			if (blocked > 0) parts.push(`${blocked} 项阻塞`);
			return `保存更改（${count} 项待处理，其中 ${parts.join('、')}）`;
		}
		if (saveState === 'success') return '保存更改（已保存）';
		if (count > 0) return `保存更改（待保存 ${count} 项）`;
		return '保存更改';
	});

	let saveClass = $derived.by(() => {
		if (saveState === 'partial-failure' || saveState === 'error') {
			return 'border-danger bg-danger-bg text-danger hover:border-danger-hover hover:bg-danger-hover-bg hover:text-danger-hover focus-visible:outline-topbar-accent';
		}
		if (busy || checking) {
			return 'border-topbar-accent bg-topbar-line/40 text-topbar-ink focus-visible:outline-topbar-accent';
		}
		if (count > 0 || saveState === 'staged') {
			return 'border-topbar-accent bg-topbar-line/40 text-topbar-ink hover:border-topbar-accent hover:bg-topbar-line/40 focus-visible:outline-topbar-accent';
		}
		return 'border-topbar-field-line bg-topbar-field text-topbar-ink hover:border-topbar-accent hover:bg-topbar-line/40 focus-visible:outline-topbar-accent';
	});

	let queueClass = $derived(
		panelOpen
			? 'border-topbar-accent bg-topbar-line/40 text-topbar-ink'
			: 'border-topbar-field-line bg-topbar-field text-topbar-ink hover:border-topbar-accent hover:bg-topbar-line/40'
	);

	function handleSaveClick(): void {
		if (busy || checking) {
			setPanelOpen(true);
			return;
		}
		if (pendingCount() > 0) {
			setPanelOpen(true);
			void startSave();
			return;
		}
		togglePanel();
	}
</script>

<div class="inline-flex shrink-0 items-center gap-1">
	<button
		type="button"
		data-testid="topbar-save"
		data-save-state={pendingState.saveState}
		data-pending-count={pendingCount()}
		data-failed-count={failedCount()}
		data-blocked-count={blockedCount()}
		class="btn btn-sm shrink-0 gap-1.5 border px-2 {saveClass}"
		aria-label={actionLabel}
		title={actionLabel}
		aria-busy={busy || checking}
		aria-expanded={pendingState.panelOpen}
		aria-controls="save-panel"
		onclick={handleSaveClick}
	>
		<svg
			viewBox="0 0 16 16"
			width="14"
			height="14"
			fill="none"
			stroke="currentColor"
			stroke-width="1.5"
			stroke-linecap="square"
			stroke-linejoin="miter"
			aria-hidden="true"
			focusable="false"
			class="h-3.5 w-3.5 shrink-0"
		>
			{#if saveState === 'success'}
				<path d="m3.5 8.5 3 3 6-6.5" />
			{:else}
				<path d="M2.5 2.5h8.5l2.5 2.5v8.5h-11z" />
				<path d="M5 2.5v3.5h5V2.5" />
				<path d="M5 13.5V9.5h6v4" />
			{/if}
		</svg>
		<span class="hidden text-[12px] leading-none sm:inline">保存</span>
		{#if problemCount > 0 || count > 0}
			<span class="h-1.5 w-1.5 shrink-0 sm:hidden {dotTone}" aria-hidden="true"></span>
			<span
				class="num hidden h-4 min-w-4 items-center justify-center border px-1 text-[10px] leading-none sm:inline-flex {badgeTone}"
				aria-hidden="true"
			>
				{badgeCount}
			</span>
		{/if}
	</button>
	<button
		type="button"
		data-testid="topbar-save-queue"
		class="relative inline-flex h-7 w-7 shrink-0 items-center justify-center border focus-visible:outline-topbar-accent {queueClass}"
		aria-label="查看保存队列"
		title="查看保存队列"
		aria-expanded={pendingState.panelOpen}
		aria-controls="save-panel"
		onclick={() => togglePanel()}
	>
		<svg
			viewBox="0 0 16 16"
			width="14"
			height="14"
			fill="none"
			stroke="currentColor"
			stroke-width="1.5"
			stroke-linecap="square"
			stroke-linejoin="miter"
			aria-hidden="true"
			focusable="false"
			class="h-3.5 w-3.5 shrink-0"
		>
			<path d="M3 4h10M3 8h10M3 12h10" />
		</svg>
		{#if count > 0 || problemCount > 0}
			<span class="absolute top-0.5 right-0.5 h-1.5 w-1.5 {dotTone}" aria-hidden="true"></span>
		{/if}
	</button>
</div>
