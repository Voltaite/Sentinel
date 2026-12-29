import type { AlertFilterQuery } from '../api/client';
import {
	buildAlertListQuery,
	parseAlertFilters,
	serializeAlertFilters,
	shouldApplyUrlFilters,
	validateAlertQueryString,
	type AlertFilters
} from '../alerts/filters';
import { dashboardViewMode } from '../overview/mode';
import { parseOverviewWindow, serializeOverviewWindow } from '../overview/window';
import type { OverviewWindowPreset } from '../overview/window';

export {
	cloneAlertFilters,
	emptyAlertFilters,
	filtersEqual,
	normalizeAlertFilters,
	presetFrom,
	shouldApplyUrlFilters,
	validateAlertFilters
} from '../alerts/filters';
export type { AlertFilters } from '../alerts/filters';

export {
	DEFAULT_OVERVIEW_WINDOW,
	OVERVIEW_WINDOW_PARAM,
	OVERVIEW_WINDOWS,
	isOverviewWindow
} from '../overview/window';
export { parseOverviewWindow, serializeOverviewWindow };
export type { OverviewWindowPreset };
export { hasAlertFilterParams } from '../overview/mode';
export { dashboardViewMode };
export type { DashboardViewMode } from '../overview/mode';

export interface DashboardTimePreset {
	label: string;
	hours: number;
}

export const DASHBOARD_TIME_PRESETS: DashboardTimePreset[] = [
	{ label: '最近 1 小时', hours: 1 },
	{ label: '最近 24 小时', hours: 24 },
	{ label: '最近 7 天', hours: 24 * 7 },
	{ label: '最近 30 天', hours: 24 * 30 }
];

/**
 * The dashboard shares the `/alerts` filter parsing and validation, but drops
 * `host_compromised`: it is an alerts-only filter (card links into `/alerts`),
 * and the dashboard UI has no filter view/chip for it. Dropping it here keeps
 * chart clicks and "view alerts" links from leaking the parameter (raw invalid
 * values are still rejected by `validateDashboardQueryString`).
 */
export function parseDashboardFilters(input: URLSearchParams | string): AlertFilters {
	return { ...parseAlertFilters(input), host_compromised: false };
}

export function serializeDashboardFilters(filters: AlertFilters): URLSearchParams {
	return serializeAlertFilters(filters);
}

/**
 * Visible dashboard filter state → `GET /api/v1/dashboard` query parameters.
 * `status` is an alerts-list-only filter and is explicitly dropped so the
 * dashboard contract stays unchanged even if an old URL carries it.
 */
export function buildDashboardQuery(filters: AlertFilters): AlertFilterQuery {
	const query = buildAlertListQuery(filters);
	delete query.status;
	delete query.host_compromised;
	return query;
}

export function validateDashboardQueryString(input: URLSearchParams | string): string | null {
	return validateAlertQueryString(input);
}

/** Whether the URL filters carry an explicit from/to range (custom window). */
export function hasExplicitDashboardRange(filters: Pick<AlertFilters, 'from' | 'to'>): boolean {
	return filters.from.trim() !== '' || filters.to.trim() !== '';
}

export interface DashboardPresetRange {
	from: string;
	to: string;
}

/**
 * RFC 3339 [from, to] range for an overview window preset. Both bounds come
 * from the same instant so the requested span is exactly 1h / 24h / 7d.
 */
export function windowPresetRange(
	preset: OverviewWindowPreset,
	now: number = Date.now()
): DashboardPresetRange {
	const hours = preset === '1h' ? 1 : preset === '7d' ? 24 * 7 : 24;
	return {
		from: new Date(now - hours * 3_600_000).toISOString(),
		to: new Date(now).toISOString()
	};
}

/**
 * Filter parameters for `GET /api/v1/dashboard` in the filtered view. With no
 * explicit from/to in the URL, the overview `window` preset becomes the
 * request range; explicit from/to always win and are sent as given.
 */
export function buildDashboardWindowQuery(
	filters: AlertFilters,
	preset: OverviewWindowPreset,
	now: number = Date.now()
): AlertFilterQuery {
	const query = buildDashboardQuery(filters);
	if (!hasExplicitDashboardRange(filters)) {
		const range = windowPresetRange(preset, now);
		query.from = range.from;
		query.to = range.to;
	}
	return query;
}

/**
 * Reload/dedup key for the filtered view: includes the window preset, the
 * normalized filters (including explicit from/to) and therefore every input
 * that changes the `/api/v1/dashboard` request.
 */
export function dashboardFilterKey(
	filters: AlertFilters,
	preset: OverviewWindowPreset
): string {
	return `${preset}|${serializeDashboardFilters(filters).toString()}`;
}

export type DashboardUrlSyncAction = 'invalid' | 'reload' | 'noop';

export interface DashboardUrlSyncDecision {
	filters: AlertFilters;
	validationError: string | null;
	filtersChanged: boolean;
	action: DashboardUrlSyncAction;
}

/**
 * Raw query validation runs before the normalized filter comparison, so a
 * malformed URL token still shows the error state even if parsing drops it to
 * the filters already on screen.
 */
export function decideDashboardUrlSync(input: {
	search: string;
	currentFilters: AlertFilters;
	urlInitialized: boolean;
}): DashboardUrlSyncDecision {
	const filters = parseDashboardFilters(input.search);
	const validationError = validateDashboardQueryString(input.search);
	const filtersChanged = shouldApplyUrlFilters(
		filters,
		input.currentFilters,
		input.urlInitialized
	);
	let action: DashboardUrlSyncAction = 'noop';
	if (validationError) action = 'invalid';
	else if (filtersChanged) action = 'reload';
	return { filters, validationError, filtersChanged, action };
}

export interface DashboardSearchState {
	window: OverviewWindowPreset;
	filters: AlertFilters;
	validationError: string | null;
	mode: 'overview' | 'filtered';
}

/**
 * Split a `/dashboard` query string into its `window` preset, alert filters
 * and view mode. Unknown parameters are ignored; an invalid `window` falls
 * back to 24h.
 */
export function parseDashboardSearch(input: URLSearchParams | string): DashboardSearchState {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	return {
		window: parseOverviewWindow(params.get('window')),
		filters: parseDashboardFilters(params),
		validationError: validateDashboardQueryString(params),
		mode: dashboardViewMode(params)
	};
}

/**
 * Serialize filters plus the `window` preset into a URLSearchParams; the
 * default 24h window is omitted while all filter parameters round-trip.
 */
export function serializeDashboardSearch(
	filters: AlertFilters,
	window: OverviewWindowPreset
): URLSearchParams {
	const params = serializeDashboardFilters(filters);
	const windowParam = serializeOverviewWindow(window);
	if (windowParam) params.set('window', windowParam);
	return params;
}
