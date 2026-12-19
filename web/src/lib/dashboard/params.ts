import type { AlertFilterQuery } from '../api/client';
import {
	buildAlertListQuery,
	parseAlertFilters,
	serializeAlertFilters,
	shouldApplyUrlFilters,
	validateAlertQueryString,
	type AlertFilters
} from '../alerts/filters';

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
 * The dashboard accepts exactly the same filter parameters as `/alerts`.
 * These wrappers keep that contract in one place so the two screens cannot
 * drift apart.
 */
export function parseDashboardFilters(input: URLSearchParams | string): AlertFilters {
	return parseAlertFilters(input);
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
	return query;
}

export function validateDashboardQueryString(input: URLSearchParams | string): string | null {
	return validateAlertQueryString(input);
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
