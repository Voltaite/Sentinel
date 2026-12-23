import { describe, expect, it } from 'vitest';

import {
	isEditableTarget,
	isInteractiveTarget,
	resolveShortcut,
	type ShortcutContext
} from './shortcuts';

function ctx(overrides: Partial<ShortcutContext> = {}): ShortcutContext {
	return {
		key: '',
		editable: false,
		interactive: false,
		hasSelection: true,
		selectedIndex: 0,
		count: 3,
		drawerOpen: false,
		canWrite: true,
		...overrides
	};
}

describe('resolveShortcut', () => {
	it('focuses search on /', () => {
		expect(resolveShortcut(ctx({ key: '/' }))).toEqual({ type: 'focusSearch' });
	});

	it('moves selection with j/k and clamps at the ends', () => {
		expect(resolveShortcut(ctx({ key: 'j', selectedIndex: 0 }))).toEqual({
			type: 'select',
			index: 1
		});
		expect(resolveShortcut(ctx({ key: 'j', selectedIndex: 2 }))).toEqual({
			type: 'select',
			index: 2
		});
		expect(resolveShortcut(ctx({ key: 'k', selectedIndex: 2 }))).toEqual({
			type: 'select',
			index: 1
		});
		expect(resolveShortcut(ctx({ key: 'k', selectedIndex: 0 }))).toEqual({
			type: 'select',
			index: 0
		});
	});

	it('selects first or last when nothing is selected yet', () => {
		expect(resolveShortcut(ctx({ key: 'j', selectedIndex: -1, hasSelection: false }))).toEqual({
			type: 'select',
			index: 0
		});
		expect(resolveShortcut(ctx({ key: 'k', selectedIndex: -1, hasSelection: false }))).toEqual({
			type: 'select',
			index: 2
		});
		expect(resolveShortcut(ctx({ key: 'j', count: 0, selectedIndex: -1 }))).toEqual({
			type: 'none'
		});
	});

	it('opens details on Enter only outside interactive controls and with a selection', () => {
		expect(resolveShortcut(ctx({ key: 'Enter' }))).toEqual({ type: 'openDetail' });
		expect(resolveShortcut(ctx({ key: 'Enter', interactive: true }))).toEqual({ type: 'none' });
		expect(resolveShortcut(ctx({ key: 'Enter', hasSelection: false }))).toEqual({
			type: 'none'
		});
		expect(resolveShortcut(ctx({ key: 'Enter', drawerOpen: true }))).toEqual({ type: 'none' });
	});

	it('acknowledges on a and closes on c only when writable', () => {
		expect(resolveShortcut(ctx({ key: 'a' }))).toEqual({
			type: 'triage',
			status: 'acknowledged'
		});
		expect(resolveShortcut(ctx({ key: 'c' }))).toEqual({ type: 'triage', status: 'closed' });
		expect(resolveShortcut(ctx({ key: 'a', canWrite: false }))).toEqual({ type: 'none' });
		expect(resolveShortcut(ctx({ key: 'c', canWrite: false, drawerOpen: true }))).toEqual({
			type: 'none'
		});
		expect(resolveShortcut(ctx({ key: 'a', hasSelection: false }))).toEqual({ type: 'none' });
	});

	it('closes the drawer on Esc only when it is open', () => {
		expect(resolveShortcut(ctx({ key: 'Escape', drawerOpen: true }))).toEqual({
			type: 'closeDrawer'
		});
		expect(resolveShortcut(ctx({ key: 'Escape', drawerOpen: false }))).toEqual({ type: 'none' });
	});

	it('closes an open drawer on Esc even when a textarea inside it has focus', () => {
		expect(
			resolveShortcut(
				ctx({ key: 'Escape', drawerOpen: true, editable: true, interactive: true })
			)
		).toEqual({ type: 'closeDrawer' });
		// With the drawer closed, Esc in an editable control is still ignored.
		expect(
			resolveShortcut(ctx({ key: 'Escape', drawerOpen: false, editable: true }))
		).toEqual({ type: 'none' });
	});

	it('blocks every page-level shortcut while the drawer is open', () => {
		const blocked = [
			'/',
			'j',
			'k',
			'Enter',
			'a',
			'c',
			'x'
		];
		for (const key of blocked) {
			for (const editable of [false, true]) {
				for (const interactive of [false, true]) {
					expect(
						resolveShortcut(
							ctx({
								key,
								drawerOpen: true,
								editable,
								interactive,
								hasSelection: true,
								canWrite: true
							})
						),
						`${key} editable=${editable} interactive=${interactive}`
					).toEqual({ type: 'none' });
				}
			}
		}
		// Only Escape stays active while the drawer is open.
		expect(
			resolveShortcut(ctx({ key: 'Escape', drawerOpen: true, editable: true }))
		).toEqual({ type: 'closeDrawer' });
	});

	it('never fires other shortcuts while editing or with modifiers held', () => {
		for (const key of ['/', 'j', 'k', 'Enter', 'a', 'c']) {
			expect(resolveShortcut(ctx({ key, editable: true, drawerOpen: true }))).toEqual({
				type: 'none'
			});
		}
		expect(
			resolveShortcut(ctx({ key: 'Escape', drawerOpen: true, editable: true, ctrlKey: true }))
		).toEqual({ type: 'none' });
		expect(resolveShortcut(ctx({ key: 'a', ctrlKey: true }))).toEqual({ type: 'none' });
		expect(resolveShortcut(ctx({ key: 'j', metaKey: true }))).toEqual({ type: 'none' });
		expect(resolveShortcut(ctx({ key: 'c', altKey: true }))).toEqual({ type: 'none' });
	});

	it('ignores unrelated keys', () => {
		expect(resolveShortcut(ctx({ key: 'x' }))).toEqual({ type: 'none' });
	});
});

describe('target helpers', () => {
	it('detects editable controls', () => {
		expect(isEditableTarget({ tagName: 'INPUT' })).toBe(true);
		expect(isEditableTarget({ tagName: 'textarea' })).toBe(true);
		expect(isEditableTarget({ tagName: 'SELECT' })).toBe(true);
		expect(isEditableTarget({ tagName: 'DIV', isContentEditable: true })).toBe(true);
		expect(isEditableTarget({ tagName: 'DIV' })).toBe(false);
		expect(isEditableTarget(null)).toBe(false);
	});

	it('detects interactive controls for Enter handling', () => {
		expect(isInteractiveTarget({ tagName: 'BUTTON' })).toBe(true);
		expect(isInteractiveTarget({ tagName: 'A' })).toBe(true);
		expect(isInteractiveTarget({ tagName: 'INPUT' })).toBe(true);
		expect(isInteractiveTarget({ tagName: 'DIV' })).toBe(false);
	});
});
