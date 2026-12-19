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
