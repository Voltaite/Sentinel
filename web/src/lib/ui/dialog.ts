export interface DialogFocusOptions {
	/** Invoked when Escape is pressed while the dialog is mounted. */
	onCancel?: () => void;
}

const FOCUSABLE_SELECTOR = [
	'button:not([disabled])',
	'[href]',
	'input:not([disabled])',
	'select:not([disabled])',
	'textarea:not([disabled])',
	'[tabindex]:not([tabindex="-1"])'
].join(', ');

/** Modal focus trap matcher; native `<summary>` is focusable in drawers too. */
const MODAL_FOCUSABLE_SELECTOR = [
	'button:not([disabled])',
	'[href]',
	'input:not([disabled])',
	'select:not([disabled])',
	'textarea:not([disabled])',
	'summary',
	'[tabindex]:not([tabindex="-1"])'
].join(', ');

export interface ModalFocusOptions extends DialogFocusOptions {
	/** Element to focus on open (inside the panel/root); defaults to the panel. */
	initialFocus?: string;
	/** Selector for the modal panel that traps Tab; defaults to the action node. */
	panel?: string;
}

function isHiddenInsideClosedDetails(element: HTMLElement): boolean {
	// A summary is visible when its own details is closed, but it still hides
	// with any enclosing closed details; keep walking above every direct summary.
	let current: HTMLElement | null = element;
	while (current) {
		const closed: HTMLElement | null = current.closest('details:not([open])');
		if (!closed) return false;
		if (!(current.tagName === 'SUMMARY' && current.parentElement === closed)) return true;
		current = closed.parentElement;
	}
	return false;
}

function modalFocusableElements(panel: HTMLElement): HTMLElement[] {
	return Array.from(panel.querySelectorAll<HTMLElement>(MODAL_FOCUSABLE_SELECTOR)).filter(
		(element) =>
			!element.hasAttribute('disabled') &&
			!element.hasAttribute('hidden') &&
			element.getAttribute('aria-hidden') !== 'true' &&
			!isHiddenInsideClosedDetails(element) &&
			element.getClientRects().length > 0
	);
}

function openInfoHintContains(target: EventTarget | null): boolean {
	const element =
		target instanceof Element ? target : target instanceof Node ? target.parentElement : null;
	if (!element) return false;
	const root = element.closest<HTMLElement>('[data-info-hint-root]');
	if (!root) return false;
	// InfoHint marks an open hint with aria-expanded="true" on its trigger.
	return root.querySelector('[data-info-hint-trigger][aria-expanded="true"]') !== null;
}

/**
 * Full modal focus handling for drawers: focuses the requested element on
 * open, traps Tab/Shift+Tab inside the panel, handles Escape once (calls
 * `onCancel` and stops propagation so page-level Escape handlers do not run a
 * second time), and returns focus to the element that was focused on open.
 * When a nested InfoHint is open and focus/target is inside it, Escape is left
 * alone so the hint closes its own popover and returns focus to its trigger
 * instead of closing the whole drawer.
 */
export function modalFocus(node: HTMLElement, options: ModalFocusOptions = {}) {
	let current = options;
	const trigger =
		typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
			? document.activeElement
			: null;

	const panel = (current.panel ? node.querySelector<HTMLElement>(current.panel) : null) ?? node;
	const initial =
		(current.initialFocus ? panel.querySelector<HTMLElement>(current.initialFocus) : null) ??
		panel;
	if (initial === panel && !panel.hasAttribute('tabindex')) {
		panel.setAttribute('tabindex', '-1');
	}

	const focusInitial = (): void => {
		if (initial.isConnected) initial.focus({ preventScroll: true });
	};
	focusInitial();
	queueMicrotask(focusInitial);

	function handleKeydown(event: KeyboardEvent): void {
		if (event.isComposing || event.defaultPrevented) return;
		if (event.key === 'Escape') {
			if (openInfoHintContains(event.target) || openInfoHintContains(document.activeElement)) {
				return;
			}
			if (!current.onCancel) return;
			event.preventDefault();
			event.stopPropagation();
			current.onCancel();
			return;
		}
		if (event.key !== 'Tab') return;
		const focusables = modalFocusableElements(panel);
		if (focusables.length === 0) {
			event.preventDefault();
			if (!panel.hasAttribute('tabindex')) panel.setAttribute('tabindex', '-1');
			panel.focus({ preventScroll: true });
			return;
		}
		const first = focusables[0];
		const last = focusables[focusables.length - 1];
		const active = document.activeElement;
		const index =
			active instanceof HTMLElement ? focusables.indexOf(active) : -1;
		if (index === -1) {
			event.preventDefault();
			(event.shiftKey ? last : first).focus({ preventScroll: true });
			return;
		}
		if (!event.shiftKey && index === focusables.length - 1) {
			event.preventDefault();
			first.focus({ preventScroll: true });
		} else if (event.shiftKey && index === 0) {
			event.preventDefault();
			last.focus({ preventScroll: true });
		}
	}

	window.addEventListener('keydown', handleKeydown, true);

	return {
		update(next: ModalFocusOptions = {}) {
			current = next;
		},
		destroy() {
			window.removeEventListener('keydown', handleKeydown, true);
			if (
				trigger &&
				trigger.isConnected &&
				trigger !== document.body &&
				!node.contains(trigger)
			) {
				trigger.focus({ preventScroll: true });
			}
		}
	};
}

/**
 * Minimal modal focus handling for confirmation dialogs:
 * focus moves into the panel on open, Escape calls `onCancel`, and focus
 * returns to the trigger element when the dialog is removed.
 */
export function dialogFocus(node: HTMLElement, options: DialogFocusOptions = {}) {
	let current = options;
	const trigger =
		typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
			? document.activeElement
			: null;

	const panel = node.querySelector<HTMLElement>('.dialog-panel') ?? node;
	const firstButton = panel.querySelector<HTMLElement>('button:not([disabled])');
	const fallback = panel.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
	const target = firstButton ?? fallback ?? panel;
	if (!firstButton && !fallback && !panel.hasAttribute('tabindex')) {
		panel.setAttribute('tabindex', '-1');
	}
	const focusTarget = (): void => {
		if (target.isConnected) target.focus({ preventScroll: true });
	};
	focusTarget();
	queueMicrotask(focusTarget);

	function handleKeydown(event: KeyboardEvent): void {
		if (event.isComposing || event.defaultPrevented) return;
		if (event.key !== 'Escape' || !current.onCancel) return;
		event.preventDefault();
		event.stopPropagation();
		current.onCancel();
	}

	window.addEventListener('keydown', handleKeydown, true);

	return {
		update(next: DialogFocusOptions = {}) {
			current = next;
		},
		destroy() {
			window.removeEventListener('keydown', handleKeydown, true);
			if (trigger?.isConnected) trigger.focus();
		}
	};
}
