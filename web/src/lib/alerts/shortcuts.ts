export interface ShortcutContext {
	key: string;
	ctrlKey?: boolean;
	metaKey?: boolean;
	altKey?: boolean;
	editable: boolean;
	interactive: boolean;
	hasSelection: boolean;
	selectedIndex: number;
	count: number;
	drawerOpen: boolean;
	canWrite: boolean;
}

export type ShortcutAction =
	| { type: 'none' }
	| { type: 'focusSearch' }
	| { type: 'select'; index: number }
	| { type: 'openDetail' }
	| { type: 'triage'; status: 'acknowledged' | 'closed' }
	| { type: 'closeDrawer' };

const NONE: ShortcutAction = { type: 'none' };

/**
 * Resolve one keyboard shortcut (PLAN §6.9):
 * `/` focuses search, `j`/`k` moves selection, `Enter` opens details,
 * `a` acknowledges, `c` closes and `Esc` closes the drawer.
 * Shortcuts never fire while an editable control has focus, and while the
 * modal alert drawer is open only `Esc` is dispatched (it closes the drawer
 * once); every other page-level shortcut is suppressed so focus cannot leave
 * the dialog and list actions cannot run behind it.
 */
export function resolveShortcut(ctx: ShortcutContext): ShortcutAction {
	if (ctx.ctrlKey || ctx.metaKey || ctx.altKey) return NONE;

	// The drawer owns its own controls while open. Esc still closes it even
	// when focus is in a note textarea/input; all other page-level shortcuts
	// are disabled so they never move focus out of the dialog or triage the
	// list selection underneath it.
	if (ctx.drawerOpen) {
		return ctx.key === 'Escape' ? { type: 'closeDrawer' } : NONE;
	}
	if (ctx.editable) return NONE;

	switch (ctx.key) {
		case '/':
			return { type: 'focusSearch' };
		case 'j':
			if (ctx.count <= 0) return NONE;
			return {
				type: 'select',
				index: ctx.selectedIndex < 0 ? 0 : Math.min(ctx.count - 1, ctx.selectedIndex + 1)
			};
		case 'k':
			if (ctx.count <= 0) return NONE;
			return {
				type: 'select',
				index: ctx.selectedIndex < 0 ? ctx.count - 1 : Math.max(0, ctx.selectedIndex - 1)
			};
		case 'Enter':
			if (ctx.interactive) return NONE;
			if (!ctx.hasSelection) return NONE;
			return { type: 'openDetail' };
		case 'a':
			if (!ctx.hasSelection || !ctx.canWrite) return NONE;
			return { type: 'triage', status: 'acknowledged' };
		case 'c':
			if (!ctx.hasSelection || !ctx.canWrite) return NONE;
			return { type: 'triage', status: 'closed' };
		case 'Escape':
			return NONE;
		default:
			return NONE;
	}
}

interface TargetLike {
	tagName?: string;
	isContentEditable?: boolean;
}

export function isEditableTarget(target: unknown): boolean {
	if (!target || typeof target !== 'object') return false;
	const element = target as TargetLike;
	const tag = (element.tagName ?? '').toUpperCase();
	return (
		tag === 'INPUT' ||
		tag === 'TEXTAREA' ||
		tag === 'SELECT' ||
		element.isContentEditable === true
	);
}

export function isInteractiveTarget(target: unknown): boolean {
	if (!target || typeof target !== 'object') return false;
	const element = target as TargetLike;
	const tag = (element.tagName ?? '').toUpperCase();
	return (
		tag === 'BUTTON' ||
		tag === 'A' ||
		tag === 'SUMMARY' ||
		isEditableTarget(element)
	);
}
