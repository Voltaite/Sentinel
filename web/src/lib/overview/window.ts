import type { OverviewWindowPreset } from '../api/client';

export type { OverviewWindowPreset };

export const OVERVIEW_WINDOWS: readonly OverviewWindowPreset[] = ['1h', '24h', '7d'];
export const DEFAULT_OVERVIEW_WINDOW: OverviewWindowPreset = '24h';
export const OVERVIEW_WINDOW_PARAM = 'window';

export interface OverviewWindowOption {
	value: OverviewWindowPreset;
	label: string;
}

export const OVERVIEW_WINDOW_OPTIONS: readonly OverviewWindowOption[] = [
	{ value: '1h', label: '1 小时' },
	{ value: '24h', label: '24 小时' },
	{ value: '7d', label: '7 天' }
];

export function isOverviewWindow(value: unknown): value is OverviewWindowPreset {
	return value === '1h' || value === '24h' || value === '7d';
}

/** Parse the URL `window` parameter; missing or invalid values fall back to 24h. */
export function parseOverviewWindow(raw: string | null | undefined): OverviewWindowPreset {
	const value = (raw ?? '').trim().toLowerCase();
	return isOverviewWindow(value) ? value : DEFAULT_OVERVIEW_WINDOW;
}

/** Serialize the URL `window` parameter; the default 24h is omitted. */
export function serializeOverviewWindow(
	preset: OverviewWindowPreset | string | null | undefined
): string | null {
	const normalized = parseOverviewWindow(preset);
	return normalized === DEFAULT_OVERVIEW_WINDOW ? null : normalized;
}
