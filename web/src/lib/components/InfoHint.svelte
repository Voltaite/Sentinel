<script lang="ts">
	import type { Snippet } from 'svelte';

	import {
		computeInfoHintPosition,
		type InfoHintPlacement,
		type InfoHintPosition,
		type InfoHintRect
	} from './infohint-position';

	// Keep the trigger next to a field label rather than inside a label element;
	// activating the button must not toggle the input it explains.
	interface Props {
		text: string | Snippet;
		label?: string;
		placement?: InfoHintPlacement;
		variant?: 'default' | 'topbar';
		id?: string;
		class?: string;
		title?: string;
	}

	let {
		text,
		label,
		placement = 'bottom',
		variant = 'default',
		id,
		class: className = '',
		title
	}: Props = $props();

	const INFO_HINT_OPEN_EVENT = 'sentinel:infohint-open';
	// Ignore scroll events right after opening so a focus/click that brings an
	// off-screen trigger into view does not dismiss the tooltip it just opened.
	const SCROLL_DISMISS_GUARD_MS = 100;
	// A closing modal can move the trigger back under a stationary pointer and
	// fire pointerenter right after Escape; keep the dismissed hint closed.
	const HOVER_REOPEN_GUARD_MS = 250;

	const TRIGGER_BASE_CLASS =
		'inline-flex h-6 w-6 shrink-0 items-center justify-center border-0 bg-transparent p-0 transition-colors motion-reduce:transition-none focus-visible:outline-2 focus-visible:outline-offset-2';
	const TOOLTIP_BASE_CLASS =
		'pointer-events-none fixed z-[60] w-[min(18rem,calc(100vw-16px))] border px-2.5 py-1.5 text-[12px] leading-snug break-words print:hidden';

	const generatedId = $props.id();

	let open = $state(false);
	let pinned = $state(false);
	let triggerEl = $state<HTMLButtonElement | null>(null);
	let rootEl = $state<HTMLSpanElement | null>(null);
	let tooltipEl = $state<HTMLDivElement | null>(null);
	let position = $state<InfoHintPosition | null>(null);
	let restoringFocus = false;
	let openedAt = 0;
	let hoverReopenBlockedUntil = 0;

	let hasContent = $derived(
		typeof text === 'string' ? text.trim().length > 0 : text != null
	);
	let resolvedId = $derived(id?.trim() ? id : `info-hint-${generatedId}`);
	let ariaLabel = $derived(
		label?.trim() ? `查看「${label.trim()}」说明` : '查看说明'
	);
	// String content keeps a permanent sr-only description; snippets can only
	// point at the rendered tooltip while it exists.
	let describedBy = $derived(
		typeof text === 'string'
			? `${resolvedId}-desc`
			: open
				? resolvedId
				: undefined
	);
	let triggerClass = $derived(
		variant === 'topbar'
			? `${TRIGGER_BASE_CLASS} text-topbar-muted hover:text-topbar-ink focus-visible:text-topbar-ink focus-visible:outline-topbar-accent`
			: `${TRIGGER_BASE_CLASS} text-ink-3 hover:text-ink focus-visible:text-ink focus-visible:outline-primary`
	);
	let tooltipClass = $derived(
		variant === 'topbar'
			? `${TOOLTIP_BASE_CLASS} border-topbar-field-line bg-topbar-field text-topbar-ink`
			: `${TOOLTIP_BASE_CLASS} border-line-strong bg-surface text-ink`
	);

	// Portalled to <body>: z-[60] is no longer trapped in a parent stacking
	// context (e.g. the sticky topbar header) and parent transforms/overflow do
	// not create a containing block for the fixed tooltip.
	function portal(node: HTMLElement) {
		document.body.appendChild(node);
		return {
			destroy() {
				node.remove();
			}
		};
	}

	function showHint(): void {
		if (open) return;
		open = true;
		openedAt = performance.now();
		window.dispatchEvent(
			new CustomEvent<{ id: string }>(INFO_HINT_OPEN_EVENT, {
				detail: { id: resolvedId }
			})
		);
	}

	function closeHint(returnFocus: boolean): void {
		open = false;
		pinned = false;
		if (returnFocus && triggerEl) {
			restoringFocus = true;
			triggerEl.focus({ preventScroll: true });
			restoringFocus = false;
		}
	}

	function handlePointerEnter(): void {
		if (performance.now() < hoverReopenBlockedUntil) return;
		if (!pinned) showHint();
	}

	function handlePointerLeave(): void {
		if (!pinned) closeHint(false);
	}

	function handleFocus(): void {
		if (restoringFocus) return;
		showHint();
	}

	function handleBlur(event: FocusEvent): void {
		// Keyboard focus leaving the component always collapses the hint, even
		// when pinned, so it never lingers over a dialog/drawer or keeps a
		// capture-phase listener active.
		const next = event.relatedTarget;
		if (next instanceof Node && rootEl?.contains(next)) return;
		closeHint(false);
	}

	function handleClick(): void {
		if (pinned) {
			closeHint(false);
			return;
		}
		pinned = true;
		showHint();
	}

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (!open || event.isComposing || event.key !== 'Escape') return;
		if (event.defaultPrevented) {
			// Another surface (for example a confirmation dialog) already claimed this
			// Escape; collapse the tooltip without preventing or stopping the event.
			hoverReopenBlockedUntil = performance.now() + HOVER_REOPEN_GUARD_MS;
			closeHint(false);
			return;
		}
		const active = document.activeElement;
		const focusOnTrigger = triggerEl !== null && (active === triggerEl || triggerEl.contains(active));
		const focusInRoot =
			active instanceof Node && (rootEl?.contains(active) ?? false);
		if (focusOnTrigger || focusInRoot) {
			event.preventDefault();
			event.stopPropagation();
			event.stopImmediatePropagation();
			closeHint(true);
			return;
		}
		// Focus is elsewhere (dialog, drawer, search overlay): collapse without
		// claiming Escape, so the outer surface still handles it.
		hoverReopenBlockedUntil = performance.now() + HOVER_REOPEN_GUARD_MS;
		closeHint(false);
	}

	function handleOtherOpen(event: Event): void {
		const detail = (event as CustomEvent<{ id?: string }>).detail;
		if (!detail?.id || detail.id === resolvedId) return;
		open = false;
		pinned = false;
	}

	function handleDocumentPointerDown(event: PointerEvent): void {
		const target = event.target;
		if (!(target instanceof Node)) return;
		if (triggerEl?.contains(target)) return;
		if (rootEl?.contains(target)) return;
		if (tooltipEl?.contains(target)) return;
		closeHint(false);
	}

	function handleDismiss(event?: Event): void {
		if (
			event?.type === 'scroll' &&
			performance.now() - openedAt < SCROLL_DISMISS_GUARD_MS
		) {
			return;
		}
		if (open) closeHint(false);
	}

	function measureAndPlace(
		trigger: HTMLButtonElement,
		tooltip: HTMLDivElement,
		content: string | Snippet
	): void {
		if (content == null) return;
		const triggerRect = trigger.getBoundingClientRect();
		const tooltipRect = tooltip.getBoundingClientRect();
		const triggerBox: InfoHintRect = {
			top: triggerRect.top,
			left: triggerRect.left,
			right: triggerRect.right,
			bottom: triggerRect.bottom,
			width: triggerRect.width,
			height: triggerRect.height
		};
		const root = document.documentElement;
		position = computeInfoHintPosition(
			triggerBox,
			{ width: tooltipRect.width, height: tooltipRect.height },
			{ width: root.clientWidth, height: root.clientHeight },
			placement
		);
	}

	// Only one InfoHint may stay open at a time.
	$effect(() => {
		window.addEventListener(INFO_HINT_OPEN_EVENT, handleOtherOpen);
		return () => {
			window.removeEventListener(INFO_HINT_OPEN_EVENT, handleOtherOpen);
		};
	});

	// Empty/dynamic-to-empty content closes the hint and drops its listeners.
	$effect(() => {
		if (!hasContent && open) closeHint(false);
	});

	$effect(() => {
		if (!open) return;
		document.addEventListener('pointerdown', handleDocumentPointerDown, true);
		window.addEventListener('keydown', handleWindowKeydown, true);
		window.addEventListener('scroll', handleDismiss, { capture: true, passive: true });
		window.addEventListener('resize', handleDismiss);
		return () => {
			document.removeEventListener('pointerdown', handleDocumentPointerDown, true);
			window.removeEventListener('keydown', handleWindowKeydown, true);
			window.removeEventListener('scroll', handleDismiss, true);
			window.removeEventListener('resize', handleDismiss);
		};
	});

	$effect(() => {
		if (!open) {
			position = null;
			return;
		}
		// Read the content prop so a new string or snippet identity re-measures
		// the tooltip after the DOM updates.
		const content = text;
		const trigger = triggerEl;
		const tooltip = tooltipEl;
		if (!hasContent || !trigger || !tooltip) return;
		measureAndPlace(trigger, tooltip, content);
	});
</script>

{#if hasContent}
	<span
		bind:this={rootEl}
		class="relative inline-flex items-center align-middle {className}"
		data-info-hint-root
	>
		<button
			bind:this={triggerEl}
			type="button"
			class={triggerClass}
			aria-label={ariaLabel}
			aria-expanded={open}
			aria-controls={open ? resolvedId : undefined}
			aria-describedby={describedBy}
			title={title}
			data-info-hint-trigger
			onpointerenter={handlePointerEnter}
			onpointerleave={handlePointerLeave}
			onfocus={handleFocus}
			onblur={handleBlur}
			onclick={handleClick}
		>
			<svg
				viewBox="0 0 16 16"
				width="14"
				height="14"
				fill="none"
				stroke="currentColor"
				stroke-width="1.5"
				stroke-linecap="round"
				aria-hidden="true"
				focusable="false"
				class="h-3.5 w-3.5 shrink-0"
			>
				<circle cx="8" cy="8" r="6.25" />
				<path d="M8 4.75v3.75" />
				<path d="M8 10.9v0.6" />
			</svg>
		</button>

		{#if typeof text === 'string'}
			<span id={`${resolvedId}-desc`} class="sr-only">{text}</span>
		{/if}
	</span>

	{#if open}
		<div
			use:portal
			bind:this={tooltipEl}
			id={resolvedId}
			role="tooltip"
			class={tooltipClass}
			data-info-hint-tooltip
			data-placement={position?.placement ?? placement}
			style="top: {position?.top ?? 0}px; left: {position?.left ?? 0}px"
		>
			{#if typeof text === 'string'}
				{text}
			{:else}
				{@render text()}
			{/if}
		</div>
	{/if}
{/if}
