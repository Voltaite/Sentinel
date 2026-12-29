import { validateAlertQueryString } from '../alerts/filters';

/**
 * The 15 shared alert filter parameters that open the `/dashboard` filtered
 * view. `host_compromised` is accepted by the shared query parser for `/alerts`
 * but is dropped for the dashboard (no dashboard filter view/chip), so it is
 * not listed here.
 */
export const ALERT_FILTER_PARAM_KEYS = [
	'q',
	'from',
	'to',
	'sensor_id',
	'signature_id',
	'severity',
	'event_type',
	'asset',
	'asset_name',
	'src_ip',
	'dst_ip',
	'dst_port',
	'proto',
	'asset_group',
	'status'
] as const;

export type AlertFilterParamKey = (typeof ALERT_FILTER_PARAM_KEYS)[number];

export type DashboardViewMode = 'overview' | 'filtered';

function toParams(input: URLSearchParams | string): URLSearchParams {
	return typeof input === 'string' ? new URLSearchParams(input) : input;
}

/** True when any alert filter parameter carries a non-empty value. */
export function hasAlertFilterParams(input: URLSearchParams | string): boolean {
	const params = toParams(input);
	return ALERT_FILTER_PARAM_KEYS.some((key) => {
		const value = params.get(key);
		return value !== null && value.trim() !== '';
	});
}

/**
 * Decide which dashboard view a URL opens. Any alert filter parameter (or a
 * malformed filter parameter that validateAlertQueryString reports) selects
 * the filtered view; a URL carrying only `window` opens the overview.
 */
export function dashboardViewMode(input: URLSearchParams | string): DashboardViewMode {
	const params = toParams(input);
	if (hasAlertFilterParams(params)) return 'filtered';
	if (validateAlertQueryString(params)) return 'filtered';
	return 'overview';
}
