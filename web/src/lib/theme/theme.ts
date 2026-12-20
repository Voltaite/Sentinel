import { derived, get, writable } from 'svelte/store';

/** The two shipped themes. First visit defaults to the dark deck. */
export type Theme = 'dark' | 'light';

export const DEFAULT_THEME: Theme = 'dark';
export const THEME_STORAGE_KEY = 'sentinel.theme.v1';

/** Browser chrome color for `<meta name="theme-color">`, matched by the inline app.html script. */
export const THEME_COLORS: Record<Theme, string> = {
	dark: '#071019',
	light: '#F8FAFC'
};

export interface ThemeStorage {
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
}

export interface ThemeDocumentLike {
	documentElement: { setAttribute(name: string, value: string): void };
	querySelector?(selector: string): { setAttribute(name: string, value: string): void } | null;
}

export interface ThemeOptions {
	storage?: ThemeStorage | null;
	doc?: ThemeDocumentLike | null;
	/** Set to false to sync the DOM/store without writing localStorage. */
	persist?: boolean;
}

/** Only `'dark'` and `'light'` are valid; anything else falls back to the default. */
export function normalizeTheme(value: unknown): Theme {
	return value === 'light' ? 'light' : DEFAULT_THEME;
}

/**
 * Stored values are plain strings (`'light'` / `'dark'`). This matches the
 * pre-paint script in `app.html`, which only treats `'light'` as light.
 */
export function parseStoredTheme(raw: string | null | undefined): Theme {
	return raw === 'light' ? 'light' : DEFAULT_THEME;
}

export function nextTheme(theme: Theme): Theme {
	return theme === 'dark' ? 'light' : 'dark';
}

export function themeColor(theme: Theme): string {
	return THEME_COLORS[normalizeTheme(theme)];
}

function resolveStorage(storage: ThemeStorage | null | undefined): ThemeStorage | null {
	if (storage !== undefined) return storage;
	try {
		return typeof localStorage !== 'undefined' ? localStorage : null;
	} catch {
		return null;
	}
}

function resolveDocument(doc: ThemeDocumentLike | null | undefined): ThemeDocumentLike | null {
	if (doc !== undefined) return doc;
	return typeof document !== 'undefined' ? (document as unknown as ThemeDocumentLike) : null;
}

export function readStoredTheme(storage?: ThemeStorage | null): Theme {
	const resolved = resolveStorage(storage);
	if (!resolved) return DEFAULT_THEME;
	try {
		return parseStoredTheme(resolved.getItem(THEME_STORAGE_KEY));
	} catch {
		return DEFAULT_THEME;
	}
}

export function writeStoredTheme(storage: ThemeStorage | null | undefined, theme: Theme): void {
	const resolved = resolveStorage(storage);
	if (!resolved) return;
	try {
		resolved.setItem(THEME_STORAGE_KEY, normalizeTheme(theme));
	} catch {
		// Storage may be unavailable (private mode/quota); the in-memory store still works.
	}
}

/**
 * Reflect a theme onto the document element and the theme-color meta tag.
 * Safe in SSR/tests: without a document this only normalizes the return value.
 */
export function applyTheme(theme: Theme, doc?: ThemeDocumentLike | null): Theme {
	const next = normalizeTheme(theme);
	const resolved = resolveDocument(doc);
	if (resolved) {
		resolved.documentElement.setAttribute('data-theme', next);
		resolved
			.querySelector?.('meta[name="theme-color"]')
			?.setAttribute('content', THEME_COLORS[next]);
	}
	return next;
}

/** Current theme shared across the app; the store starts on the dark default. */
export const themeStore = writable<Theme>(DEFAULT_THEME);

/**
 * Print media state. `@media screen` in app.css falls back to the light CSS
 * tokens on paper; ECharts and DOM palettes need the same fallback explicitly.
 */
export const printingStore = writable(false);

/** Resolve the concrete chart theme: dark never reaches the paper, so print always uses light. */
export function resolveChartTheme(theme: Theme, printing: boolean): Theme {
	return printing ? 'light' : normalizeTheme(theme);
}

/** Theme used for ECharts options and palette-driven inline colors (dark falls back to light in print). */
export const chartThemeStore = derived([themeStore, printingStore], ([theme, printing]) =>
	resolveChartTheme(theme, printing)
);

export interface PrintMediaQueryList {
	matches: boolean;
	addEventListener?: (type: 'change', listener: (event: { matches: boolean }) => void) => void;
	removeEventListener?: (type: 'change', listener: (event: { matches: boolean }) => void) => void;
}

export interface PrintWindowLike {
	matchMedia?: (query: string) => PrintMediaQueryList;
	addEventListener?: (type: 'beforeprint' | 'afterprint', listener: () => void) => void;
	removeEventListener?: (type: 'beforeprint' | 'afterprint', listener: () => void) => void;
}

let printCleanup: (() => void) | null = null;

/**
 * Follow print media changes (matchMedia('print') plus beforeprint/afterprint)
 * and keep `printingStore` in sync. Idempotent and safe without a DOM; returns
 * a cleanup function that removes every listener (the root layout calls it on
 * unmount).
 */
export function initPrintTheme(win?: PrintWindowLike | null): () => void {
	if (printCleanup) return printCleanup;
	const target =
		win === undefined
			? typeof window !== 'undefined'
				? (window as unknown as PrintWindowLike)
				: null
			: win;
	if (!target) return () => {};
	const media = target.matchMedia?.('print');
	const update = (printing: boolean): void => {
		printingStore.set(printing);
	};
	update(Boolean(media?.matches));
	const onMediaChange = (event: { matches: boolean }): void => {
		update(event.matches);
	};
	const onBeforePrint = (): void => {
		update(true);
	};
	const onAfterPrint = (): void => {
		update(Boolean(media?.matches ?? false));
	};
	media?.addEventListener?.('change', onMediaChange);
	target.addEventListener?.('beforeprint', onBeforePrint);
	target.addEventListener?.('afterprint', onAfterPrint);
	const cleanup = (): void => {
		media?.removeEventListener?.('change', onMediaChange);
		target.removeEventListener?.('beforeprint', onBeforePrint);
		target.removeEventListener?.('afterprint', onAfterPrint);
		printingStore.set(false);
		printCleanup = null;
	};
	printCleanup = cleanup;
	return cleanup;
}

/** Hydrate the store from localStorage and sync the DOM (called from root layout onMount). */
export function initTheme(options: ThemeOptions = {}): Theme {
	const stored = readStoredTheme(
		options.storage === undefined ? undefined : resolveStorage(options.storage)
	);
	const theme = applyTheme(stored, options.doc);
	themeStore.set(theme);
	return theme;
}

export function setTheme(theme: Theme, options: ThemeOptions = {}): Theme {
	const next = applyTheme(theme, options.doc);
	themeStore.set(next);
	if (options.persist !== false) writeStoredTheme(options.storage, next);
	return next;
}

/** Flip the current theme and persist it (used by the toggle button). */
export function toggleTheme(options: ThemeOptions = {}): Theme {
	return setTheme(nextTheme(get(themeStore)), options);
}

/** Sync another tab's storage event without writing storage back. */
export function syncThemeFromStorage(raw: string | null | undefined, options: ThemeOptions = {}): Theme {
	return setTheme(parseStoredTheme(raw), { ...options, persist: false });
}
