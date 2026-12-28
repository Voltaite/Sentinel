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
/** Set one source-IP filter (replacing any previous source). */
export function withSourceFilter(filters: AlertFilters, srcIp: string): AlertFilters {
	const next = cloneAlertFilters(filters);
	next.src_ip = srcIp.trim();
	return next;
}

/** Set one destination target filter and its optional port. */
export function withTargetFilter(
	filters: AlertFilters,
	dstIp: string,
	dstPort?: number | string | null
): AlertFilters {
	const next = cloneAlertFilters(filters);
	next.dst_ip = dstIp.trim();
	const rawPort = dstPort === undefined || dstPort === null ? '' : String(dstPort).trim();
	const port = Number(rawPort);
	next.dst_port = rawPort && Number.isInteger(port) && port >= 0 && port <= 65535 ? String(port) : '';
	return next;
}

/** Set one destination asset-group filter. */
export function withAssetGroupFilter(filters: AlertFilters, group: string): AlertFilters {
	const next = cloneAlertFilters(filters);
	next.asset_group = group.trim();
	return next;
}

/** Set one signature-id filter (replacing any previous value). */
export function withSignatureFilter(
	filters: AlertFilters,
	signatureId: number | string
): AlertFilters {
	const next = cloneAlertFilters(filters);
	next.signature_id = String(signatureId).trim();
	return next;
}

/** Set one destination-port filter; invalid ports clear the field. */
export function withDestPortFilter(filters: AlertFilters, port: number | string): AlertFilters {
	const next = cloneAlertFilters(filters);
	const raw = String(port).trim();
	const value = Number(raw);
	const valid = raw !== '' && Number.isInteger(value) && value >= 0 && value <= 65535;
	next.dst_port = valid ? String(value) : '';
	return next;
}

/** Filter patch derived from a Sankey node kind/id (`src:`, `target:`, `group:`). */
export interface SankeyNodeFilterPatch {
	src_ip?: string;
	dst_ip?: string;
	dst_port?: string;
	asset_group?: string;
}

/** Label of the synthetic Sankey node merging a column's tail nodes. */
export const SANKEY_OTHER_LABEL = '其他（合并）';

/**
 * Exact ids of the four synthetic Sankey buckets that merge a column's tail.
 * Matching exact ids keeps real ids such as `group:foo:__other__` filterable.
 */
const SANKEY_OTHER_IDS = new Set([
	'src:__other__',
	'type:__other__',
	'target:__other__',
	'group:__other__'
]);

/** Whether a Sankey node is one of the four synthetic merged buckets. */
export function isOtherSankeyNode(node: { kind: string; id: string }): boolean {
	return SANKEY_OTHER_IDS.has(node.id.trim());
}

/**
 * Whether a Sankey node is the synthetic ungrouped bucket. Only the reserved
 * `group:__ungrouped__` id is ungrouped; a real asset group named 「未分组」
 * (id `group:未分组`) remains filterable.
 */
export function isUngroupedSankeyNode(node: { kind: string; id: string }): boolean {
	return node.kind === 'asset_group' && node.id.trim() === 'group:__ungrouped__';
}

/**
 * Parse a Sankey node id into the filter it writes. `target:ip:port` parses
 * from the last colon so IPv6 addresses stay intact; the synthetic
 * `group:__ungrouped__` and `:__other__` nodes have no filter representation
 * and return null.
 */
export function filterFromSankeyNode(node: {
	kind: string;
	id: string;
}): SankeyNodeFilterPatch | null {
	const id = node.id.trim();
	if (isOtherSankeyNode(node)) return null;
	if (node.kind === 'source' && id.startsWith('src:')) {
		const srcIp = id.slice(4).trim();
		return srcIp ? { src_ip: srcIp } : null;
	}
	if (node.kind === 'target' && id.startsWith('target:')) {
		const rest = id.slice(7);
		const split = rest.lastIndexOf(':');
		if (split <= 0) return null;
		const dstIp = rest.slice(0, split).trim();
		const port = rest.slice(split + 1).trim();
		if (!dstIp || !/^\d+$/.test(port)) return null;
		const portNumber = Number(port);
		if (!Number.isInteger(portNumber) || portNumber < 0 || portNumber > 65535) return null;
		return { dst_ip: dstIp, dst_port: String(portNumber) };
	}
	if (node.kind === 'asset_group' && id.startsWith('group:')) {
		if (isUngroupedSankeyNode(node)) return null;
		const group = id.slice(6).trim();
		if (!group) return null;
		return { asset_group: group };
	}
	return null;
}

/** Apply a Sankey node click to a filter set; null when the node is not filterable. */
export function withSankeyNodeFilter(
	filters: AlertFilters,
	node: { kind: string; id: string }
): AlertFilters | null {
	const patch = filterFromSankeyNode(node);
	if (!patch) return null;
	const next = cloneAlertFilters(filters);
	if (patch.src_ip !== undefined) next.src_ip = patch.src_ip;
	if (patch.dst_ip !== undefined) next.dst_ip = patch.dst_ip;
	if (patch.dst_port !== undefined) next.dst_port = patch.dst_port;
	if (patch.asset_group !== undefined) next.asset_group = patch.asset_group;
	return next;
}
