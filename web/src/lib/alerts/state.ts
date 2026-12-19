import type { AlertItem, AlertState } from '../api/client';

type AlertTriageFields = Pick<
	AlertItem,
	'alert_id' | 'triage_status' | 'assignee_id' | 'triage_updated_at'
>;

/**
 * Rebuild the drawer state cache from the latest list rows. List returned
 * `triage_status` wins over any older cached state; a cached note is kept
 * only while status/assignee/updated_at still match, otherwise it is dropped
 * and the drawer fetches the fresh state on open. Ids no longer in the list
 * are removed.
 */
export function mergeTriageStates(
	items: AlertTriageFields[],
	previous: Record<string, AlertState>,
	preservedIds: string[] = []
): Record<string, AlertState> {
	const next: Record<string, AlertState> = {};
	for (const item of items) {
		const prev = previous[item.alert_id];
		const listStatus = item.triage_status ?? 'open';
		const listUpdated = item.triage_updated_at ?? null;
		const listAssignee = item.assignee_id ?? null;
		const matches =
			prev !== undefined &&
			prev.status === listStatus &&
			(prev.assignee_id ?? null) === listAssignee &&
			(prev.updated_at ?? null) === listUpdated;
		next[item.alert_id] = {
			alert_id: item.alert_id,
			status: listStatus,
			assignee_id: listAssignee,
			note: matches && prev ? (prev.note ?? null) : null,
			updated_at: listUpdated,
			found: listUpdated !== null
		};
	}
	// An open drawer / selected alert may disappear from the filtered list
	// after a triage action; keep its cached state so the drawer does not
	// regress to "untriaged" and note saving stays enabled.
	for (const id of preservedIds) {
		if (!next[id] && previous[id]) {
			next[id] = previous[id];
		}
	}
	return next;
}

/** Apply the fields of a fresh state response to one list row. */
export function applyStateToAlert(
	alert: AlertItem,
	state: Pick<AlertState, 'status' | 'assignee_id' | 'updated_at'>
): AlertItem {
	return {
		...alert,
		triage_status: state.status,
		assignee_id: state.assignee_id ?? null,
		triage_updated_at: state.updated_at ?? null
	};
}

/** Keep only selected batch ids that still exist in the loaded list. */
export function reconcileSelectedAlertIds(
	selected: string[],
	alerts: Array<Pick<AlertItem, 'alert_id'>>
): string[] {
	if (selected.length === 0) return selected;
	const visible = alerts.map((alert) => alert.alert_id);
	return selected.filter((id) => visible.includes(id));
}
