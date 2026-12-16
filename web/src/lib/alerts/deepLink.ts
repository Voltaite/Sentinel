import {
	parseAlertFilters,
	shouldApplyUrlFilters,
	validateAlertQueryString,
	type AlertFilters
} from './filters';

export const MAX_U64_DECIMAL = '18446744073709551615';

export interface ParsedFocusAlertId {
	alertId: string | null;
	error: string | null;
	raw: string | null;
}

/**
 * Validate the `alert_id` URL deep link client-side before it can reach the API:
 * it must be a decimal u64 (alerts render ids as decimal strings).
 */
export function parseFocusAlertId(raw: string | null | undefined): ParsedFocusAlertId {
	const trimmed = (raw ?? '').trim();
	if (!trimmed) return { alertId: null, error: null, raw: null };
	if (!/^\d+$/.test(trimmed)) {
		return {
			alertId: null,
			error: `告警 ID 格式无效：需为 64 位无符号十进制整数（${trimmed}）`,
			raw: trimmed
		};
	}
	const normalized = trimmed.replace(/^0+/, '') || '0';
	if (
		normalized.length > MAX_U64_DECIMAL.length ||
		(normalized.length === MAX_U64_DECIMAL.length && normalized > MAX_U64_DECIMAL)
	) {
		return {
			alertId: null,
			error: `告警 ID 超出 u64 范围（最大 ${MAX_U64_DECIMAL}）`,
			raw: trimmed
		};
	}
	return { alertId: normalized, error: null, raw: trimmed };
}

export type AlertUrlSyncAction =
	| 'invalid'
	| 'reload'
	| 'focus'
	| 'clear-focus'
	| 'focus-error'
	| 'noop';

export interface AlertUrlSyncDecision {
	filters: AlertFilters;
	validationError: string | null;
	focus: ParsedFocusAlertId;
	focusKey: string | null;
	filtersChanged: boolean;
	focusChanged: boolean;
	action: AlertUrlSyncAction;
}

/**
 * Decide what one URL search-string change means for `/alerts`.
 *
 * Raw query validation runs before the normalized filter comparison, so a
 * malformed token still shows the error state when normalization would drop
 * it to the current filters. After that, filter changes reload the list while
 * an `alert_id` add/change/clear is handled on its own even when the filters
 * are unchanged.
 */
export function decideAlertUrlSync(input: {
	search: string;
	currentFilters: AlertFilters;
	urlInitialized: boolean;
	lastFocusKey: string | null;
}): AlertUrlSyncDecision {
	const filters = parseAlertFilters(input.search);
	const params = new URLSearchParams(input.search);
	const rawFocus = params.get('alert_id');
	const focus = parseFocusAlertId(rawFocus);
	const focusKey = rawFocus?.trim() || null;
	const validationError = validateAlertQueryString(input.search);
	const filtersChanged = shouldApplyUrlFilters(
		filters,
		input.currentFilters,
		input.urlInitialized
	);
	const focusChanged = focusKey !== input.lastFocusKey;

	let action: AlertUrlSyncAction = 'noop';
	if (validationError) {
		action = 'invalid';
	} else if (filtersChanged) {
		action = 'reload';
	} else if (focusChanged) {
		if (focus.error) action = 'focus-error';
		else if (focus.alertId) action = 'focus';
		else action = 'clear-focus';
	}
	return { filters, validationError, focus, focusKey, filtersChanged, focusChanged, action };
}

/** True when a deep-link focus attempt still belongs to the latest URL/filter context. */
export function isCurrentFocus(
	attemptToken: number,
	latestToken: number,
	attemptId: string,
	focusId: string | null
): boolean {
	return attemptToken === latestToken && focusId === attemptId;
}
