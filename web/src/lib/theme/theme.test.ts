import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
	DEFAULT_THEME,
	THEME_COLORS,
	THEME_STORAGE_KEY,
	applyTheme,
	chartThemeStore,
	initPrintTheme,
	initTheme,
	nextTheme,
	normalizeTheme,
	parseStoredTheme,
	printingStore,
	readStoredTheme,
	resolveChartTheme,
	setTheme,
	syncThemeFromStorage,
	themeColor,
	themeStore,
	toggleTheme,
	writeStoredTheme,
	type PrintMediaQueryList,
	type PrintWindowLike,
	type ThemeDocumentLike,
	type ThemeStorage
} from './theme';

interface MemoryStorage extends ThemeStorage {
	data: Map<string, string>;
}

function memoryStorage(initial: Record<string, string> = {}): MemoryStorage {
	const data = new Map(Object.entries(initial));
	return {
		data,
		getItem: (key) => data.get(key) ?? null,
		setItem: (key, value) => {
			data.set(key, value);
		}
	};
}

function fakeDocument(): {
	doc: ThemeDocumentLike;
	root: Map<string, string>;
	meta: Map<string, string>;
} {
	const root = new Map<string, string>();
	const meta = new Map<string, string>();
	const doc: ThemeDocumentLike = {
		documentElement: {
			setAttribute: (name, value) => {
				root.set(name, value);
			}
		},
		querySelector: (selector) =>
			selector === 'meta[name="theme-color"]'
				? {
						setAttribute: (name, value) => {
							meta.set(name, value);
						}
					}
				: null
	};
	return { doc, root, meta };
}

describe('theme constants and pure helpers', () => {
	it('defaults to dark and uses the project storage key', () => {
		expect(DEFAULT_THEME).toBe('dark');
		expect(THEME_STORAGE_KEY).toBe('sentinel.theme.v1');
		expect(THEME_COLORS).toEqual({ dark: '#071019', light: '#F8FAFC' });
		expect(themeColor('dark')).toBe('#071019');
		expect(themeColor('light')).toBe('#F8FAFC');
	});

	it('normalizes valid and invalid values to the dark default', () => {
		expect(normalizeTheme('light')).toBe('light');
		expect(normalizeTheme('dark')).toBe('dark');
		for (const value of ['', 'bright', null, undefined, 1, true, {}]) {
			expect(normalizeTheme(value)).toBe('dark');
		}
	});

	it('parses stored strings exactly like the app.html pre-paint script', () => {
		expect(parseStoredTheme('light')).toBe('light');
		expect(parseStoredTheme('dark')).toBe('dark');
		expect(parseStoredTheme(null)).toBe('dark');
		expect(parseStoredTheme(undefined)).toBe('dark');
		expect(parseStoredTheme('')).toBe('dark');
		expect(parseStoredTheme('"light"')).toBe('dark');
		expect(parseStoredTheme('LIGHT')).toBe('dark');
	});

	it('toggles between the two themes', () => {
		expect(nextTheme('dark')).toBe('light');
		expect(nextTheme('light')).toBe('dark');
	});
});

describe('localStorage access', () => {
	it('reads valid stored themes and falls back on invalid or missing values', () => {
		expect(readStoredTheme(memoryStorage({ [THEME_STORAGE_KEY]: 'light' }))).toBe('light');
		expect(readStoredTheme(memoryStorage({ [THEME_STORAGE_KEY]: 'dark' }))).toBe('dark');
		expect(readStoredTheme(memoryStorage({ [THEME_STORAGE_KEY]: 'bogus' }))).toBe('dark');
		expect(readStoredTheme(memoryStorage())).toBe('dark');
		expect(readStoredTheme(null)).toBe('dark');
		expect(readStoredTheme(undefined)).toBe('dark');
	});

	it('treats throwing storage as unavailable', () => {
		const broken: ThemeStorage = {
			getItem: () => {
				throw new Error('blocked');
			},
			setItem: () => {
				throw new Error('blocked');
			}
		};
		expect(readStoredTheme(broken)).toBe('dark');
		expect(() => writeStoredTheme(broken, 'light')).not.toThrow();
		expect(() => writeStoredTheme(null, 'light')).not.toThrow();
	});

	it('writes normalized theme strings under the key', () => {
		const storage = memoryStorage();
		writeStoredTheme(storage, 'light');
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('light');
		writeStoredTheme(storage, 'dark');
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('dark');
		writeStoredTheme(storage, 'invalid' as never);
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('dark');
	});
});

describe('applyTheme', () => {
	it('sets data-theme and the theme-color meta tag on a fake document', () => {
		const { doc, root, meta } = fakeDocument();
		expect(applyTheme('light', doc)).toBe('light');
		expect(root.get('data-theme')).toBe('light');
		expect(meta.get('content')).toBe('#F8FAFC');

		expect(applyTheme('dark', doc)).toBe('dark');
		expect(root.get('data-theme')).toBe('dark');
		expect(meta.get('content')).toBe('#071019');
	});

	it('normalizes invalid input and tolerates missing documents or meta tags', () => {
		expect(applyTheme('nope' as never, null)).toBe('dark');
		const { doc, root, meta } = fakeDocument();
		expect(
			applyTheme('light', {
				documentElement: doc.documentElement
			})
		).toBe('light');
		expect(root.get('data-theme')).toBe('light');
		expect(meta.size).toBe(0);
	});
});

describe('theme store actions', () => {
	beforeEach(() => {
		themeStore.set(DEFAULT_THEME);
	});

	it('hydrates from storage and syncs DOM in initTheme without writing storage', () => {
		const storage = memoryStorage({ [THEME_STORAGE_KEY]: 'light' });
		const { doc, root, meta } = fakeDocument();
		expect(initTheme({ storage, doc })).toBe('light');
		expect(get(themeStore)).toBe('light');
		expect(root.get('data-theme')).toBe('light');
		expect(meta.get('content')).toBe('#F8FAFC');
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('light');

		const empty = memoryStorage();
		expect(initTheme({ storage: empty, doc })).toBe('dark');
		expect(get(themeStore)).toBe('dark');
		expect(root.get('data-theme')).toBe('dark');
		expect(meta.get('content')).toBe('#071019');
		expect(empty.data.size).toBe(0);
	});

	it('sets and persists a theme selected by the toggle button', () => {
		const storage = memoryStorage();
		const { doc, root, meta } = fakeDocument();
		expect(setTheme('light', { storage, doc })).toBe('light');
		expect(get(themeStore)).toBe('light');
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('light');
		expect(root.get('data-theme')).toBe('light');
		expect(meta.get('content')).toBe('#F8FAFC');

		expect(toggleTheme({ storage, doc })).toBe('dark');
		expect(get(themeStore)).toBe('dark');
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('dark');
		expect(root.get('data-theme')).toBe('dark');
		expect(meta.get('content')).toBe('#071019');

		expect(toggleTheme({ storage, doc })).toBe('light');
		expect(storage.data.get(THEME_STORAGE_KEY)).toBe('light');
	});

	it('can update the DOM/store without touching storage', () => {
		const storage = memoryStorage();
		const { doc } = fakeDocument();
		expect(setTheme('light', { storage, doc, persist: false })).toBe('light');
		expect(get(themeStore)).toBe('light');
		expect(storage.data.size).toBe(0);
	});

	it('syncs another tab storage event without writing storage back', () => {
		const storage = memoryStorage();
		const { doc, root, meta } = fakeDocument();
		expect(syncThemeFromStorage('light', { storage, doc })).toBe('light');
		expect(get(themeStore)).toBe('light');
		expect(root.get('data-theme')).toBe('light');
		expect(meta.get('content')).toBe('#F8FAFC');
		expect(storage.data.size).toBe(0);

		expect(syncThemeFromStorage(null, { storage, doc })).toBe('dark');
		expect(get(themeStore)).toBe('dark');
		expect(root.get('data-theme')).toBe('dark');
	});
});

describe('print-aware chart theme', () => {
	beforeEach(() => {
		themeStore.set(DEFAULT_THEME);
		printingStore.set(false);
	});

	afterEach(() => {
		themeStore.set(DEFAULT_THEME);
		printingStore.set(false);
	});

	it('maps print media to the light chart theme regardless of the UI theme', () => {
		expect(resolveChartTheme('dark', false)).toBe('dark');
		expect(resolveChartTheme('light', false)).toBe('light');
		expect(resolveChartTheme('dark', true)).toBe('light');
		expect(resolveChartTheme('light', true)).toBe('light');
		expect(resolveChartTheme('bogus' as never, false)).toBe('dark');
		expect(resolveChartTheme('bogus' as never, true)).toBe('light');
	});

	it('derives chartThemeStore from themeStore and printingStore', () => {
		themeStore.set('dark');
		printingStore.set(false);
		expect(get(chartThemeStore)).toBe('dark');
		printingStore.set(true);
		expect(get(chartThemeStore)).toBe('light');
		themeStore.set('light');
		printingStore.set(false);
		expect(get(chartThemeStore)).toBe('light');
		themeStore.set('dark');
		expect(get(chartThemeStore)).toBe('dark');
	});

	it('follows matchMedia print changes and beforeprint/afterprint with idempotent init', () => {
		const mediaListeners = new Set<(event: { matches: boolean }) => void>();
		const windowListeners: Record<'beforeprint' | 'afterprint', Set<() => void>> = {
			beforeprint: new Set(),
			afterprint: new Set()
		};
		const queries: string[] = [];
		const media: PrintMediaQueryList = {
			matches: false,
			addEventListener: (_type, listener) => {
				mediaListeners.add(listener);
			},
			removeEventListener: (_type, listener) => {
				mediaListeners.delete(listener);
			}
		};
		const win: PrintWindowLike = {
			matchMedia: (query) => {
				queries.push(query);
				return media;
			},
			addEventListener: (type, listener) => {
				windowListeners[type].add(listener);
			},
			removeEventListener: (type, listener) => {
				windowListeners[type].delete(listener);
			}
		};
		const fireMedia = (matches: boolean): void => {
			media.matches = matches;
			for (const listener of mediaListeners) listener({ matches });
		};
		const fireWindow = (type: 'beforeprint' | 'afterprint'): void => {
			for (const listener of windowListeners[type]) listener();
		};

		const cleanup = initPrintTheme(win);
		expect(queries).toEqual(['print']);
		expect(get(printingStore)).toBe(false);
		// Second initialisation is a no-op and does not duplicate listeners.
		expect(initPrintTheme(win)).toBe(cleanup);
		expect(queries).toHaveLength(1);
		expect(mediaListeners.size).toBe(1);
		expect(windowListeners.beforeprint.size).toBe(1);
		expect(windowListeners.afterprint.size).toBe(1);

		themeStore.set('dark');
		fireMedia(true);
		expect(get(printingStore)).toBe(true);
		expect(get(chartThemeStore)).toBe('light');
		fireMedia(false);
		expect(get(printingStore)).toBe(false);
		expect(get(chartThemeStore)).toBe('dark');

		fireWindow('beforeprint');
		expect(get(printingStore)).toBe(true);
		fireWindow('afterprint');
		expect(get(printingStore)).toBe(false);

		media.matches = true;
		fireWindow('afterprint');
		expect(get(printingStore)).toBe(true);

		cleanup();
		expect(get(printingStore)).toBe(false);
		expect(mediaListeners.size).toBe(0);
		expect(windowListeners.beforeprint.size).toBe(0);
		expect(windowListeners.afterprint.size).toBe(0);
	});

	it('is a safe no-op without a browser window', () => {
		const cleanup = initPrintTheme(null);
		expect(typeof cleanup).toBe('function');
		expect(() => cleanup()).not.toThrow();
		expect(() => initPrintTheme()).not.toThrow();
		expect(get(printingStore)).toBe(false);
	});
});
