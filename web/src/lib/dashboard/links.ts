import type { DashboardWindow } from '../api/client';
import { cloneAlertFilters, serializeAlertFilters, type AlertFilters } from '../alerts/filters';

function splitTokens(raw: string): string[] {
	return raw
		.split(',')
		.map((value) => value.trim())
		.filter((value) => value.length > 0);
}

/** Deduplicated non-empty event_type tokens from a filter value. */
export function eventTypeTokens(raw: string): string[] {
	return Array.from(new Set(splitTokens(raw)));
}

/** Whether one event type token is active in a (possibly comma-separated) filter value. */
export function isEventTypeActive(eventTypeFilter: string, eventType: string): boolean {
	const trimmed = eventType.trim();
	return trimmed.length > 0 && eventTypeTokens(eventTypeFilter).includes(trimmed);
}

/**
 * Toggle one `event_type` token from a chart/legend/table click. A selected
 * token is removed (so a multi-select `a,b` clicked on `a` becomes `b`, and a
 * single token becomes empty); an unselected token is appended.
 */
export function withEventTypeFilter(filters: AlertFilters, eventType: string): AlertFilters {
	const trimmed = eventType.trim();
	const next = cloneAlertFilters(filters);
	if (!trimmed) {
		next.event_type = '';
		return next;
	}
	const current = eventTypeTokens(next.event_type);
	if (current.includes(trimmed)) {
		next.event_type = current.filter((token) => token !== trimmed).join(',');
	} else {
		next.event_type = [...current, trimmed].join(',');
	}
	return next;
}

/**
 * Query string for `/alerts` that keeps the dashboard filters, makes the
 * effective window explicit (`from`/`to`), and optionally carries `alert_id`
 * so the alerts screen can open that alert's drawer directly.
 */
export function dashboardAlertsSearch(
	filters: AlertFilters,
	window: Pick<DashboardWindow, 'from' | 'to'>,
	options: { alertId?: string } = {}
): string {
	const params = serializeAlertFilters(filters);
	const from = window.from?.trim();
	const to = window.to?.trim();
	if (from) params.set('from', from);
	if (to) params.set('to', to);
	const alertId = options.alertId?.trim();
	if (alertId) params.set('alert_id', alertId);
	return params.toString();
}
