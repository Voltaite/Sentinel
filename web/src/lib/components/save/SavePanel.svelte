<script lang="ts">
	import { tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { STAGE_LABELS } from '$lib/pending/executor';
	import {
		blockedCount,
		clearAll,
		dangerCount,
		failedCount,
		pendingCount,
		pendingState,
		removeItem,
		requestLocate,
		setPanelOpen
	} from '$lib/pending/queue.svelte';
	import {
		continueRestartWait,
		discardFailedItems,
		refreshBaseline,
		retryFailedItems,
		retryRestartCheck
	} from '$lib/pending/save.svelte';
	import type { GlobalNotice, PendingItem, SaveStage } from '$lib/pending/types';
	import { dialogFocus } from '$lib/ui/dialog';
	import {
		DOMAIN_ORDER,
		domainLabel,
		formatElapsed,
		itemStatusClass,
		itemStatusLabel,
		noticeHint,
		operationStatusLabel,
		outcomeStatusClass,
		outcomeStatusLabel,
		restartStatusLabel
	} from './save-display';

	interface StageStep {
		id: SaveStage;
		label: string;
	}

	const STAGE_STEPS: readonly StageStep[] = [
		{ id: 'validate', label: STAGE_LABELS.validate },
		{ id: 'business', label: STAGE_LABELS.business },
		{ id: 'config', label: STAGE_LABELS.config },
		{ id: 'restart', label: STAGE_LABELS.restart },
		{ id: 'post-config', label: STAGE_LABELS['post-config'] },
		{ id: 'rule-tasks', label: STAGE_LABELS['rule-tasks'] },
		{ id: 'credentials', label: STAGE_LABELS.credentials },
		{ id: 'done', label: STAGE_LABELS.done }
	];

	const RESTART_FALLBACK_NOTE =
		'服务重启期间，本页面与接口可能短暂不可用（最长约 90 秒），请勿关闭页面。';

	const RESTART_HINT_TEXT =
		'保存后配置将自动应用；若涉及需要重启的更改，将自动重启服务一次并在恢复后继续，期间页面与接口可能短暂不可用（最长约 90 秒）。';

	let panelEl: HTMLDivElement | undefined = $state();
	let discardConfirmOpen = $state(false);
	let focusBeforeOpen: HTMLElement | null = null;

	let busy = $derived(
		pendingState.saveState === 'saving' ||
			pendingState.saveState === 'applying' ||
			pendingState.saveState === 'restarting'
	);
	let checking = $derived(pendingState.restartCheckInFlight);
	let count = $derived(pendingCount());
	let failed = $derived(failedCount());
	let blocked = $derived(blockedCount());
	let dangerItems = $derived(pendingState.items.filter((item) => item.danger));
	let dangerTotal = $derived(dangerCount());
	let summary = $derived(pendingState.summary);
	let notice = $derived(pendingState.globalNotice);
	let watch = $derived(pendingState.restartWatch);
	let activeWatch = $derived(
		watch && (watch.status === 'waiting' || watch.status === 'timed_out' || watch.status === 'paused')
			? watch
			: null
	);
	let operation = $derived(pendingState.operation);

	let isEmpty = $derived(
		pendingState.items.length === 0 &&
			!summary &&
			!notice &&
			!activeWatch &&
			!busy &&
			!checking
	);

	let hasRestartHint = $derived(
		pendingState.items.some(
			(item) =>
				item.key === 'settings:config' ||
				item.key === 'service:restart' ||
				item.op === 'service.restart'
		)
	);

	let groups = $derived.by(() => {
		const known: readonly string[] = DOMAIN_ORDER;
		const seenDomains: string[] = [];
		for (const item of pendingState.items) {
			if (!seenDomains.includes(item.domain)) seenDomains.push(item.domain);
		}
		const orderedDomains = [
			...known.filter((domain) => seenDomains.includes(domain)),
			...seenDomains.filter((domain) => !known.includes(domain))
		];
		const ordered: Array<{ domain: string; label: string; items: PendingItem[] }> = [];
		for (const domain of orderedDomains) {
			const items = pendingState.items.filter((item) => item.domain === domain);
			if (items.length > 0) ordered.push({ domain, label: domainLabel(domain), items });
		}
		return ordered;
	});

	let currentStageIndex = $derived(
		Math.max(
			0,
			STAGE_STEPS.findIndex((step) => step.id === pendingState.stage)
		)
	);

	let restartDisplayNote = $derived.by(() => {
		const base =
			pendingState.restartOutageNote ??
			pendingState.restartWatch?.expectation ??
			RESTART_FALLBACK_NOTE;
		const extras: string[] = [];
		if (!base.includes('90 秒')) extras.push('最长约 90 秒');
		if (!base.includes('请勿关闭页面')) extras.push('请勿关闭页面');
		return extras.length > 0 ? `${base}（${extras.join('，')}）。` : base;
	});

	function stageState(index: number, current: number): 'done' | 'current' | 'pending' {
		if (index < current) return 'done';
		if (index === current) return 'current';
		return 'pending';
	}

	function stageClass(state: 'done' | 'current' | 'pending'): string {
		if (state === 'done') return 'border-ok-line bg-ok-bg text-ok';
		if (state === 'current') return 'border-topbar-accent bg-primary-tint font-medium text-primary';
		return 'border-line bg-sunken text-ink-3';
	}

	function noticeClass(kind: GlobalNotice['kind']): string {
		return kind === 'info'
			? 'border-warn-line border-l-[3px] border-l-warn bg-warn-bg text-warn'
			: 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg text-danger';
	}

	function closePanel(returnFocus: boolean): void {
		setPanelOpen(false);
		discardConfirmOpen = false;
		if (returnFocus) {
			const target = focusBeforeOpen;
			if (target?.isConnected) target.focus({ preventScroll: true });
		}
	}

	async function handleLocate(item: PendingItem): Promise<void> {
		if (!item.target) return;
		const target = item.target;
		closePanel(false);
		if (page.url.pathname !== resolve('/settings')) {
			try {
				await goto(resolve('/settings'));
			} catch {
				// 导航失败时忽略，不阻塞后续定位请求。
			}
		}
		requestLocate(target);
	}

	function confirmDiscardAll(): void {
		clearAll();
		discardConfirmOpen = false;
	}

	function handlePointerDown(event: PointerEvent): void {
		const target = event.target;
		if (!(target instanceof Element)) return;
		if (panelEl?.contains(target)) return;
		if (
			target.closest(
				'[data-testid="topbar-save"],[data-testid="topbar-save-queue"],[data-testid="save-discard-all-dialog"]'
			)
		) {
			return;
		}
		closePanel(false);
	}

	function handleKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Escape' || !pendingState.panelOpen) return;
		if (event.isComposing || event.defaultPrevented) return;
		if (discardConfirmOpen) return;
		const active = document.activeElement;
		const insidePanel = active instanceof Node && (panelEl?.contains(active) ?? false);
		const onTrigger =
			active instanceof Element &&
			active.closest('[data-testid="topbar-save"],[data-testid="topbar-save-queue"]') !== null;
		if (insidePanel || onTrigger) {
			event.preventDefault();
			event.stopPropagation();
			closePanel(true);
			return;
		}
		closePanel(false);
	}

	$effect(() => {
		if (!pendingState.panelOpen) return;
		focusBeforeOpen =
			typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
				? document.activeElement
				: null;
		document.addEventListener('pointerdown', handlePointerDown, true);
		window.addEventListener('keydown', handleKeydown, true);
		void tick().then(() => {
			if (pendingState.panelOpen) panelEl?.focus({ preventScroll: true });
		});
		return () => {
			document.removeEventListener('pointerdown', handlePointerDown, true);
			window.removeEventListener('keydown', handleKeydown, true);
			discardConfirmOpen = false;
		};
	});
</script>

{#if pendingState.panelOpen}
	<div
		id="save-panel"
		role="dialog"
		aria-label="保存队列"
		aria-modal="false"
		data-testid="save-panel"
		tabindex="-1"
		bind:this={panelEl}
		class="absolute inset-x-2 top-full z-40 mt-1 max-h-[min(70vh,34rem)] overflow-auto border border-line-strong bg-surface text-ink shadow-dialog focus:outline-none sm:inset-x-auto sm:right-4 sm:w-[28rem]"
	>
		<div class="flex items-start justify-between gap-2 border-b border-hairline px-3 py-2.5">
			<div class="min-w-0">
				<h2 class="text-[14px] font-semibold text-ink">待保存更改</h2>
				<p
					class="mt-0.5 text-[12px] text-ink-3"
					role="status"
					aria-live="polite"
					data-testid="save-overview"
					data-failed-count={failed}
					data-blocked-count={blocked}
				>
					待保存 <span class="num">{count}</span> / 失败 <span class="num">{failed}</span> / 阻塞
					<span class="num">{blocked}</span>
				</p>
			</div>
			<div class="flex shrink-0 items-center gap-1">
				{#if count > 0 && !busy}
					<button
						type="button"
						class="btn btn-sm btn-danger"
						data-testid="save-discard-all"
						disabled={busy || checking}
						onclick={() => (discardConfirmOpen = true)}
					>
						撤销全部
					</button>
				{/if}
				<button
					type="button"
					class="inline-flex h-7 w-7 shrink-0 items-center justify-center border border-line-strong bg-surface text-ink-2 hover:bg-sunken hover:text-ink focus-visible:outline-primary"
					data-testid="save-panel-close"
					aria-label="关闭保存队列"
					title="关闭保存队列"
					onclick={() => closePanel(true)}
				>
					<svg
						viewBox="0 0 16 16"
						width="14"
						height="14"
						fill="none"
						stroke="currentColor"
						stroke-width="1.5"
						stroke-linecap="square"
						aria-hidden="true"
						focusable="false"
						class="h-3.5 w-3.5 shrink-0"
					>
						<path d="m3.5 3.5 9 9M12.5 3.5l-9 9" />
					</svg>
				</button>
			</div>
		</div>

		{#if notice}
			<div
				class="border-b px-3 py-2 text-[12px] {noticeClass(notice.kind)}"
				data-testid="save-global-notice"
				data-notice-kind={notice.kind}
				role={notice.kind === 'info' ? 'status' : 'alert'}
			>
				<p class="break-words font-medium">{notice.message}</p>
				{#if noticeHint(notice.kind, notice.message)}
					<p class="mt-0.5 break-words">{noticeHint(notice.kind, notice.message)}</p>
				{/if}
				{#if notice.detail}
					<details class="mt-1 text-[11px] opacity-90">
						<summary class="cursor-pointer select-none">技术详情</summary>
						<div class="mt-1 break-words whitespace-pre-wrap [overflow-wrap:anywhere]">
							{notice.detail}
						</div>
					</details>
				{/if}
			</div>
		{/if}

		{#if busy}
			<div class="space-y-2 border-b border-hairline px-3 py-2.5">
				<p class="text-[12px] font-medium text-ink" data-testid="save-busy-note">
					保存进行中，请勿关闭页面。
				</p>
				{#if pendingState.stageLabel}
					<p class="text-[12px] text-ink-2">当前阶段：{pendingState.stageLabel}</p>
				{/if}
				<ol
					class="grid grid-cols-2 gap-1"
					data-testid="save-stage-progress"
					data-current-stage={pendingState.stage}
					data-save-state={pendingState.saveState}
				>
					{#each STAGE_STEPS as step, index (step.id)}
						{@const stepState = stageState(index, currentStageIndex)}
						<li
							class="flex items-center gap-1.5 border px-1.5 py-1 text-[11px] leading-tight {stageClass(
								stepState
							)}"
							data-stage={step.id}
							data-stage-state={stepState}
						>
							<span class="num shrink-0">{index + 1}</span>
							<span class="min-w-0 break-words">{step.label}</span>
							<span class="ml-auto shrink-0">
								{#if stepState === 'done'}
									已完成
								{:else if stepState === 'current'}
									进行中
								{:else}
									待执行
								{/if}
							</span>
						</li>
					{/each}
				</ol>
				{#if pendingState.currentLabel}
					<p class="break-words text-[12px] text-ink-2">
						当前项目：{pendingState.currentLabel}
					</p>
				{/if}
				{#if operation}
					<div
						class="border border-line bg-sunken px-2.5 py-1.5 text-[12px] text-ink-2"
						data-testid="save-operation"
						data-operation-kind={operation.kind}
						data-operation-status={operation.status}
					>
						<p class="break-words font-medium text-ink">
							{operation.kind === 'restart'
								? '服务重启后台任务进行中'
								: '规则重载后台任务进行中'}
						</p>
						<p class="mt-0.5 break-words">
							{operation.text} · {operationStatusLabel(operation.status)}
						</p>
					</div>
				{/if}
			</div>
		{/if}

		{#if checking}
			<div
				class="border-b border-hairline px-3 py-2"
				data-testid="save-checking-note"
				role="status"
				aria-live="polite"
			>
				<p
					class="break-words border border-link-line border-l-[3px] border-l-link bg-link-tint px-2.5 py-2 text-[12px] text-link"
				>
					正在检查服务恢复，请稍候…
				</p>
			</div>
		{/if}

		{#if pendingState.saveState === 'restarting' || activeWatch !== null}
			<div class="border-b border-hairline px-3 py-2">
				<p
					class="break-words border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] text-warn"
					data-testid="save-restart-note"
				>
					{restartDisplayNote}
				</p>
			</div>
		{/if}

		{#if dangerItems.length > 0}
			<div
				class="mx-3 mt-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-2 text-[12px] text-danger"
				data-testid="save-danger-summary"
				role="alert"
			>
				<p class="font-medium">包含 {dangerTotal} 项危险操作，请确认后再保存：</p>
				<ul class="mt-1 list-disc space-y-0.5 pl-4">
					{#each dangerItems as item (item.id)}
						<li class="break-words">
							{item.summary}{#if item.dangerLabel}（{item.dangerLabel}）{/if}
						</li>
					{/each}
				</ul>
			</div>
		{/if}

		{#if hasRestartHint && !busy}
			<p
				class="mx-3 mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] text-warn [overflow-wrap:anywhere]"
				data-testid="save-restart-hint"
			>
				{RESTART_HINT_TEXT}
			</p>
		{/if}

		{#if pendingState.items.length > 0}
			<div class="py-2" data-testid="save-queue">
				{#each groups as group (group.domain)}
					<section class="mb-1 last:mb-0">
						<h3
							class="flex items-center gap-1.5 px-3 py-1 text-[12px] font-semibold text-ink-2"
							data-domain={group.domain}
						>
							<span>{group.label}</span>
							<span class="num text-[11px] font-normal text-ink-3">{group.items.length}</span>
						</h3>
						<ul class="space-y-1 px-3">
							{#each group.items as item (item.id)}
								<li
									class="border border-line bg-surface-2 px-2.5 py-2"
									data-testid="save-item"
									data-item-id={item.id}
									data-item-status={item.status}
									data-domain={item.domain}
									data-item-danger={item.danger}
								>
									<div class="flex flex-wrap items-center gap-1.5">
										<span class="min-w-0 break-words text-[13px] font-medium text-ink">
											{item.summary}
										</span>
										{#if item.danger}
											<span class="badge border-danger bg-danger-bg text-danger">危险操作</span>
										{/if}
										<span class="badge {itemStatusClass(item.status)}">
											{itemStatusLabel(item.status)}
										</span>
									</div>
									{#if item.detail}
										<p class="mt-0.5 break-words text-[12px] text-ink-3">{item.detail}</p>
									{/if}
									{#if item.operation}
										<p class="mt-0.5 break-words text-[11px] text-ink-3">
											{item.operation.text}（{operationStatusLabel(item.operation.status)}）
										</p>
									{/if}
									{#if item.error}
										<p class="mt-1 break-words text-[12px] text-danger">{item.error.message}</p>
										{#if item.error.detail}
											<details class="mt-1 text-[11px] text-ink-3">
												<summary class="cursor-pointer select-none">技术详情</summary>
												<div class="mt-1 break-words whitespace-pre-wrap [overflow-wrap:anywhere]">
													{item.error.detail}
												</div>
											</details>
										{/if}
									{/if}
									{#if item.validation && item.validation.length > 0}
										<ul class="mt-1 list-disc space-y-0.5 pl-4 text-[12px] text-danger">
											{#each item.validation as issue, issueIndex (`${item.id}-issue-${issueIndex}`)}
												<li class="break-words">{issue.message}</li>
											{/each}
										</ul>
									{/if}
									<div class="mt-1.5 flex flex-wrap items-center gap-1.5">
										{#if item.target}
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												data-testid="save-item-locate"
												aria-label={`定位：${item.summary}`}
												onclick={() => void handleLocate(item)}
											>
												定位
											</button>
										{/if}
										{#if item.status !== 'succeeded'}
											<button
												type="button"
												class="btn btn-sm btn-ghost"
												data-testid="save-item-undo"
												aria-label={`撤销：${item.summary}`}
												disabled={busy || checking || item.status === 'running'}
												onclick={() => removeItem(item.id)}
											>
												撤销
											</button>
										{/if}
									</div>
								</li>
							{/each}
						</ul>
					</section>
				{/each}
			</div>
		{/if}

		{#if isEmpty}
			<p class="px-3 py-4 text-[12px] leading-relaxed text-ink-3" data-testid="save-empty">
				暂无待保存更改。修改设置后点击顶栏「保存」统一应用。
			</p>
		{/if}

		{#if summary}
			<section
				class="border-t border-hairline px-3 py-2.5"
				data-testid="save-summary"
				role="status"
				aria-live="polite"
			>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-[13px] font-semibold text-ink">上次保存结果</h3>
					<span class="num text-[12px] text-ink-2">
						成功 {summary.succeeded} / 失败 {summary.failed} / 阻塞 {summary.blocked}
					</span>
				</div>
				{#if summary.outcomes.length > 0}
					<ul class="mt-1.5 space-y-1">
						{#each summary.outcomes as outcome, index (`${outcome.key}-${index}`)}
							<li class="border border-line bg-surface-2 px-2 py-1.5 text-[12px]">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="min-w-0 break-words font-medium text-ink">{outcome.summary}</span>
									<span class="badge {outcomeStatusClass(outcome.status)}">
										{outcomeStatusLabel(outcome.status)}
									</span>
								</div>
								{#if outcome.message}
									<p class="mt-0.5 break-words text-ink-2">{outcome.message}</p>
								{/if}
								{#if outcome.detail}
									<details class="mt-1 text-[11px] text-ink-3">
										<summary class="cursor-pointer select-none">技术详情</summary>
										<div class="mt-1 break-words whitespace-pre-wrap [overflow-wrap:anywhere]">
											{outcome.detail}
										</div>
									</details>
								{/if}
							</li>
						{/each}
					</ul>
				{/if}
			</section>
		{/if}

		{#if activeWatch && activeWatch.accepted}
			{@const currentWatch = activeWatch}
			<section
				class="border-t border-hairline px-3 py-2.5"
				data-testid="save-restart-watch"
				data-restart-status={currentWatch.status}
				data-restart-accepted={currentWatch.accepted}
			>
				<p class="text-[12px] font-medium text-ink">
					服务重启跟踪：{restartStatusLabel(currentWatch.status)}
				</p>
				{#if currentWatch.healthText}
					<p class="mt-0.5 break-words text-[12px] text-ink-2">{currentWatch.healthText}</p>
				{/if}
				<div class="mt-1.5 flex flex-wrap items-center gap-1.5">
					<button
						type="button"
						class="btn btn-sm btn-primary"
						data-testid="save-continue-wait"
						disabled={busy || checking}
						onclick={() => void continueRestartWait()}
					>
						继续等待
					</button>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						data-testid="save-retry-check"
						disabled={busy || checking}
						onclick={() => void retryRestartCheck()}
					>
						重试检查
					</button>
				</div>
				<details
					class="mt-1.5 border border-hairline bg-sunken px-2 py-1.5 text-[12px] text-ink-2"
					data-testid="save-restart-diagnostics"
				>
					<summary class="cursor-pointer select-none font-medium">诊断</summary>
					<dl class="mt-1.5 grid grid-cols-[auto_1fr] gap-x-2 gap-y-1 text-[11px]">
						<dt class="text-ink-3">状态</dt>
						<dd class="break-words">{restartStatusLabel(currentWatch.status)}</dd>
						<dt class="text-ink-3">任务编号</dt>
						<dd class="num break-all">{currentWatch.operationId ?? '—'}</dd>
						<dt class="text-ink-3">已等待</dt>
						<dd class="num">{formatElapsed(currentWatch.elapsedMs)}</dd>
						<dt class="text-ink-3">健康检查</dt>
						<dd class="break-words">{currentWatch.healthText || '—'}</dd>
						<dt class="text-ink-3">任务说明</dt>
						<dd class="break-words">{currentWatch.operationText || '—'}</dd>
						<dt class="text-ink-3">预期</dt>
						<dd class="break-words">{currentWatch.expectation || '—'}</dd>
					</dl>
				</details>
			</section>
		{/if}

		{#if !busy}
			<div class="flex flex-wrap items-center gap-1.5 border-t border-hairline px-3 py-2.5">
				{#if failed + blocked > 0}
					<button
						type="button"
						class="btn btn-sm btn-primary"
						data-testid="save-retry-failed"
						disabled={busy || checking}
						onclick={() => void retryFailedItems()}
					>
						重试失败项
					</button>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						data-testid="save-discard-failed"
						disabled={busy || checking}
						onclick={() => discardFailedItems()}
					>
						丢弃失败项
					</button>
				{/if}
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					data-testid="save-refresh-baseline"
					disabled={busy || checking}
					onclick={() => void refreshBaseline()}
				>
					刷新基线
				</button>
			</div>
		{/if}
	</div>

	{#if discardConfirmOpen}
		<div
			class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
			role="alertdialog"
			aria-modal="true"
			aria-label="确认撤销全部待保存更改"
			data-testid="save-discard-all-dialog"
			use:dialogFocus={{ onCancel: () => (discardConfirmOpen = false) }}
		>
			<div class="dialog-panel w-full max-w-[440px] min-w-0 p-4">
				<h3 class="text-[15px] leading-snug font-semibold text-ink">确认撤销全部待保存更改</h3>
				<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
					将移除队列中的 {count} 项待保存更改，已填写但未保存的内容会丢失，此操作不可撤销。
				</p>
				<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						data-testid="save-cancel"
						onclick={() => (discardConfirmOpen = false)}
					>
						取消
					</button>
					<button
						type="button"
						class="btn btn-md btn-danger-solid"
						data-testid="save-discard-all-confirm"
						onclick={confirmDiscardAll}
					>
						确认撤销全部
					</button>
				</div>
			</div>
		</div>
	{/if}
{/if}
