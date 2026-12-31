import {
	ApiError,
	STATUS_FILTER_LIMIT_MESSAGE,
	describeApiError,
	type AlertFilterQuery,
	type AlertGroupEventItem,
	type AlertGroupRule,
	type AlertGroupStateRequest,
	type AlertGroupStateScope,
	type AlertStateStatus,
	type ListAlertGroupEventsOptions
} from '../api/client';
import { sourceDisplayName } from '../rules/format';
import { formatNumber } from '../utils/format';
import { normalizeNote } from './actions';
import {
	buildAlertListQuery,
	parseRfc3339Ms,
	type AlertFilters
} from './filters';
import {
	FALLBACK_SIGNATURE_LABEL,
	signatureLabel,
	signatureTitle,
	triageStatusMeta
} from './format';

/** Default page sizes for the grouped alert API. */
export const GROUP_PAGE_SIZE = 50;
export const GROUP_EVENT_PAGE_SIZE = 20;
export const GROUP_ALERT_PAGE_SIZE = 50;
/** Backend limit on unique groups in one state request. */
export const MAX_GROUP_BATCH = 200;

/** Minimal fields that identify one folded alert group. */
export interface GroupKeyFields {
	sensor_id: string;
	src_ip: string;
	dst_ip: string;
	dst_port: number;
	proto: string;
}

/** Stable string key for selection, expanded state and request deduplication. */
export function groupKey(group: GroupKeyFields): string {
	return JSON.stringify([group.sensor_id, group.src_ip, group.dst_ip, group.dst_port, group.proto]);
}

/** Copy the API group key fields accepted by the state request. */
export function groupKeyOf(group: GroupKeyFields): {
	sensor_id: string;
	src_ip: string;
	dst_ip: string;
	dst_port: number;
	proto: string;
} {
	return {
		sensor_id: group.sensor_id,
		src_ip: group.src_ip,
		dst_ip: group.dst_ip,
		dst_port: group.dst_port,
		proto: group.proto
	};
}

/**
 * Decode a selection key back into the full group selector. Keeping the key
 * self-contained means a selection made on a later page still submits after a
 * silent refresh returns the list to its first page.
 */
export function parseGroupKey(key: string): GroupKeyFields | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(key);
	} catch {
		return null;
	}
	if (!Array.isArray(parsed) || parsed.length !== 5) return null;
	const [sensorId, srcIp, dstIp, dstPort, proto] = parsed;
	if (
		typeof sensorId !== 'string' ||
		!sensorId.trim() ||
		typeof srcIp !== 'string' ||
		!srcIp.trim() ||
		typeof dstIp !== 'string' ||
		!dstIp.trim() ||
		typeof dstPort !== 'number' ||
		!Number.isInteger(dstPort) ||
		dstPort < 0 ||
		dstPort > 65535 ||
		typeof proto !== 'string'
	) {
		return null;
	}
	return {
		sensor_id: sensorId,
		src_ip: srcIp,
		dst_ip: dstIp,
		dst_port: dstPort,
		proto: proto.trim()
	};
}

export interface ResolvedGroupSelection {
	groups: GroupKeyFields[];
	invalidKeys: string[];
}

/** Resolve selected group keys to request selectors without needing loaded rows. */
export function resolveSelectedGroupSelectors(
	selected: readonly string[]
): ResolvedGroupSelection {
	const groups: GroupKeyFields[] = [];
	const invalidKeys: string[] = [];
	const seen = new Set<string>();
	for (const key of selected) {
		const parsed = parseGroupKey(key);
		if (!parsed) {
			invalidKeys.push(key);
			continue;
		}
		const normalized = groupKey(parsed);
		if (seen.has(normalized)) continue;
		seen.add(normalized);
		groups.push(parsed);
	}
	return { groups, invalidKeys };
}

/** Stable key for one expanded event of one group. */
export function groupEventKey(key: string, eventStart: string): string {
	return JSON.stringify([key, eventStart]);
}

function splitFilterList(raw: string): string[] {
	return raw
		.split(',')
		.map((value) => value.trim())
		.filter((value) => value.length > 0);
}

function toNumberList(raw: string | undefined): number[] | undefined {
	if (!raw) return undefined;
	const values: number[] = [];
	for (const token of splitFilterList(raw)) {
		const value = Number(token);
		if (Number.isInteger(value)) values.push(value);
	}
	return values.length > 0 ? values : undefined;
}

/**
 * Convert the active alerts-list filters into the backend's group-state
 * `scope` body, keeping only non-empty fields. `from`/`to` pass through as
 * given; list-only `status` stays in the scope while the target status is a
 * separate field on the request.
 */
export function buildGroupStateScope(filters: AlertFilters): AlertGroupStateScope {
	const query = buildAlertListQuery(filters);
	const scope: AlertGroupStateScope = {};
	if (query.from) scope.from = query.from;
	if (query.to) scope.to = query.to;
	if (query.sensor_id) scope.sensor_id = query.sensor_id;
	const signatureIds = toNumberList(query.signature_id);
	if (signatureIds) scope.signature_id = signatureIds;
	const severities = toNumberList(query.severity);
	if (severities) scope.severity = severities;
	if (query.event_type) scope.event_type = splitFilterList(query.event_type);
	if (query.asset) scope.asset = splitFilterList(query.asset);
	if (query.asset_name) scope.asset_name = query.asset_name;
	if (query.src_ip) scope.src_ip = query.src_ip;
	if (query.dst_ip) scope.dst_ip = query.dst_ip;
	if (query.dst_port) {
		const port = Number(query.dst_port);
		if (Number.isInteger(port)) scope.dst_port = port;
	}
	if (query.proto) scope.proto = query.proto;
	if (query.asset_group) scope.asset_group = query.asset_group;
	if (query.host_compromised === true) scope.host_compromised = true;
	if (query.status) scope.status = query.status;
	if (query.q) scope.q = query.q;
	return scope;
}

export interface GroupEventsQueryOptions {
	limit?: number;
	cursor?: string;
}

/**
 * Query for `GET /api/v1/alerts/groups/events`: the group key plus the
 * non-key scope filters of the active alert list.
 */
export function buildGroupEventsQuery(
	group: GroupKeyFields,
	filters: AlertFilters,
	options: GroupEventsQueryOptions = {}
): ListAlertGroupEventsOptions {
	const query = buildAlertListQuery(filters);
	const result: ListAlertGroupEventsOptions = {
		sensor_id: group.sensor_id,
		src_ip: group.src_ip,
		dst_ip: group.dst_ip,
		dst_port: group.dst_port,
		proto: group.proto
	};
	if (options.limit !== undefined) result.limit = options.limit;
	if (options.cursor !== undefined) result.cursor = options.cursor;
	if (query.from) result.from = query.from;
	if (query.to) result.to = query.to;
	if (query.signature_id) result.signature_id = query.signature_id;
	if (query.severity) result.severity = query.severity;
	if (query.event_type) result.event_type = query.event_type;
	if (query.asset) result.asset = query.asset;
	if (query.asset_name) result.asset_name = query.asset_name;
	if (query.asset_group) result.asset_group = query.asset_group;
	if (query.host_compromised === true) result.host_compromised = true;
	if (query.status) result.status = query.status;
	if (query.q) result.q = query.q;
	return result;
}

export interface EventWindowIntersection {
	from: string;
	to: string;
	empty: boolean;
}

/**
 * Intersect an event's 60-second bucket `[eventStart, eventEnd)` with the
 * active list time window. Equal or out-of-order bounds yield `empty`.
 */
export function intersectEventWindow(
	eventStart: string,
	eventEnd: string,
	filterFrom: string,
	filterTo: string
): EventWindowIntersection {
	const startMs = parseRfc3339Ms(eventStart);
	const endMs = parseRfc3339Ms(eventEnd);
	if (startMs === null || endMs === null) {
		return { from: eventStart, to: eventEnd, empty: true };
	}
	let from = eventStart;
	let fromMs = startMs;
	if (filterFrom) {
		const ms = parseRfc3339Ms(filterFrom);
		if (ms !== null && ms > fromMs) {
			from = filterFrom;
			fromMs = ms;
		}
	}
	let to = eventEnd;
	let toMs = endMs;
	if (filterTo) {
		const ms = parseRfc3339Ms(filterTo);
		if (ms !== null && ms < toMs) {
			to = filterTo;
			toMs = ms;
		}
	}
	return { from, to, empty: fromMs >= toMs };
}

/**
 * Query for expanding one event back to raw alerts via `GET /api/v1/alerts`:
 * event bucket intersected with the current time window, the exact group key
 * fields, and every other active filter. Returns null when the intersection
 * is empty (nothing to request).
 */
export function buildEventAlertsQuery(
	group: GroupKeyFields,
	event: Pick<AlertGroupEventItem, 'event_start' | 'event_end'>,
	filters: AlertFilters
): AlertFilterQuery | null {
	const window = intersectEventWindow(
		event.event_start,
		event.event_end,
		filters.from,
		filters.to
	);
	if (window.empty) return null;
	const base = buildAlertListQuery(filters);
	return {
		...base,
		from: window.from,
		to: window.to,
		sensor_id: group.sensor_id,
		src_ip: group.src_ip,
		dst_ip: group.dst_ip,
		dst_port: String(group.dst_port),
		proto: group.proto
	};
}

/** Neutral fallback label for empty or unknown rule sources in group badges. */
export const OTHER_RULE_SOURCE_LABEL = '其他规则';

const GROUP_RULE_SOURCE_KEYS = new Set([
	'et/open',
	'abuse.ch/sslbl-cert',
	'abuse.ch/threatfox',
	'abuse.ch/urlhaus',
	'pawpatrules',
	'the-hunters-ledger/open',
	'offseq/mirage',
	'ipfire/dbl',
	'julioliraup/antiphishing',
	'ipsum',
	'local',
	'abuse.ch/feodotracker',
	'abuse.ch/sslbl-ja3',
	'behavior',
	'protocol_anomaly'
]);

/**
 * Customer-facing badge label for a grouped rule's normalized source key.
 * Unknown or empty keys map to 「其他规则」 so no raw source key or upstream
 * product name reaches the alerts page.
 */
export function groupRuleSourceLabel(ruleSource: string | null | undefined): string {
	const trimmed = (ruleSource ?? '').trim();
	if (!trimmed || !GROUP_RULE_SOURCE_KEYS.has(trimmed)) return OTHER_RULE_SOURCE_LABEL;
	return sourceDisplayName(trimmed);
}

export interface GroupRuleDisplay {
	key: string;
	signatureId: number;
	label: string;
	title: string;
	sourceLabel: string;
	count: number;
	countLabel: string;
}

/** Display fields for one rule entry of a group or event. */
export function groupRuleDisplay(rule: AlertGroupRule): GroupRuleDisplay {
	const label = signatureLabel(rule.signature, rule.signature_zh) || FALLBACK_SIGNATURE_LABEL;
	const title = signatureTitle(rule.signature, rule.signature_zh) || label;
	return {
		key: `${rule.signature_id}:${rule.rule_source}:${rule.signature}`,
		signatureId: rule.signature_id,
		label,
		title,
		sourceLabel: groupRuleSourceLabel(rule.rule_source),
		count: rule.count,
		countLabel: `×${formatNumber(rule.count)}`
	};
}

export const GROUP_MIXED_LABEL = '混合状态';
const TRIAGE_COUNT_ORDER: readonly AlertStateStatus[] = [
	'open',
	'acknowledged',
	'closed',
	'false_positive'
];

function normalizeTriageKey(value: string): AlertStateStatus {
	switch (value) {
		case 'acknowledged':
		case 'closed':
		case 'false_positive':
		case 'open':
			return value;
		default:
			return 'open';
	}
}

export interface GroupTriageCount {
	status: AlertStateStatus;
	label: string;
	count: number;
}

export interface GroupTriageSummary {
	status: AlertStateStatus;
	mixed: boolean;
	label: string;
	counts: GroupTriageCount[];
	detail: string;
}

/**
 * Summarize a group's triage state. Uniform groups show the single status
 * label; mixed groups show 「混合状态」 plus the non-zero counts of each
 * member status in fixed order.
 */
export function summarizeGroupTriage(
	triageStatus: string,
	triageCounts: Record<string, number> | null | undefined
): GroupTriageSummary {
	const totals: Record<AlertStateStatus, number> = {
		open: 0,
		acknowledged: 0,
		closed: 0,
		false_positive: 0
	};
	if (triageCounts) {
		for (const [rawStatus, rawCount] of Object.entries(triageCounts)) {
			const count = Number(rawCount);
			if (!Number.isFinite(count) || count <= 0) continue;
			totals[normalizeTriageKey(rawStatus)] += count;
		}
	}
	const counts: GroupTriageCount[] = [];
	for (const status of TRIAGE_COUNT_ORDER) {
		if (totals[status] > 0) {
			counts.push({
				status,
				label: triageStatusMeta(status).label,
				count: totals[status]
			});
		}
	}
	const mixed = triageStatus === 'mixed' || counts.length > 1;
	let status: AlertStateStatus;
	if (counts.length === 1) {
		status = counts[0].status;
	} else if (triageStatus !== 'mixed') {
		status = normalizeTriageKey(triageStatus);
	} else {
		status = 'open';
	}
	const label = mixed ? GROUP_MIXED_LABEL : triageStatusMeta(status).label;
	const detail = counts
		.map((entry) => `${entry.label} ${formatNumber(entry.count)}`)
		.join(' · ');
	return { status, mixed, label, counts, detail };
}

/** Keep selected group keys that are still present in the loaded groups. */
export function reconcileSelectedGroupKeys(
	selected: string[],
	groups: readonly GroupKeyFields[]
): string[] {
	if (selected.length === 0) return selected;
	const visible = new Set(groups.map(groupKey));
	return selected.filter((key) => visible.has(key));
}

export function groupPageKeys(groups: readonly GroupKeyFields[]): string[] {
	return groups.map(groupKey);
}

export function allPageGroupsSelected(
	groups: readonly GroupKeyFields[],
	selected: readonly string[]
): boolean {
	if (groups.length === 0) return false;
	const selectedSet = new Set(selected);
	return groups.every((group) => selectedSet.has(groupKey(group)));
}

export function somePageGroupsSelected(
	groups: readonly GroupKeyFields[],
	selected: readonly string[]
): boolean {
	const selectedSet = new Set(selected);
	return groups.some((group) => selectedSet.has(groupKey(group)));
}

/** Add or remove every group on the current page from the batch selection. */
export function togglePageGroupSelection(
	selected: readonly string[],
	groups: readonly GroupKeyFields[],
	checked: boolean
): string[] {
	const pageKeys = groupPageKeys(groups);
	if (checked) {
		const next = [...selected];
		for (const key of pageKeys) {
			if (!next.includes(key)) next.push(key);
		}
		return next;
	}
	const pageSet = new Set(pageKeys);
	return selected.filter((key) => !pageSet.has(key));
}

export function removeSelectedGroupKeys(
	selected: readonly string[],
	keysToRemove: readonly string[]
): string[] {
	const remove = new Set(keysToRemove);
	return selected.filter((key) => !remove.has(key));
}

/** Client-side validation for a group batch selection. */
export function groupBatchValidationError(count: number): string | null {
	if (count <= 0) return '请先选择至少一个告警组';
	if (count > MAX_GROUP_BATCH) return `单次批量处置最多 ${MAX_GROUP_BATCH} 个告警组`;
	return null;
}

/** Clear all or only the listed per-group triage errors. */
export function clearGroupTriageErrors(
	errors: Record<string, string>,
	keys?: readonly string[]
): Record<string, string> {
	if (keys === undefined) return {};
	const remove = new Set(keys);
	const next: Record<string, string> = {};
	for (const [key, message] of Object.entries(errors)) {
		if (!remove.has(key)) next[key] = message;
	}
	return next;
}

/** Whether a captured mutation token/generation still owns the UI side effects. */
export function mutationGuardCurrent(
	capturedToken: number,
	currentToken: number,
	capturedGeneration: number,
	currentGeneration: number
): boolean {
	return capturedToken === currentToken && capturedGeneration === currentGeneration;
}

/** Whether a captured expanded-cache refresh epoch is still current. */
export function refreshEpochCurrent(capturedEpoch: number, currentEpoch: number): boolean {
	return capturedEpoch === currentEpoch;
}

export interface ExpandedCachePlanInput {
	expandedGroups: Record<string, boolean>;
	groupEvents: Record<string, unknown>;
	expandedEvents: Record<string, boolean>;
	eventAlerts: Record<string, unknown>;
	/** When provided, only expanded groups still present in the list survive. */
	visibleGroupKeys?: readonly string[];
}

export interface ExpandedCachePlan {
	/** Expanded group state that stays open; collapsed entries are dropped. */
	expandedGroups: Record<string, boolean>;
	/** All sub-caches are cleared so they reload from their first page. */
	groupEvents: Record<string, never>;
	expandedEvents: Record<string, never>;
	eventAlerts: Record<string, never>;
	/** Expanded groups whose first event page must be requested again. */
	reloadGroupKeys: string[];
}

/**
 * After a triage mutation or manual refresh, drop every loaded group/event
 * child cache while keeping currently expanded groups open so the page can
 * reload their events from page one. Collapsed groups lose their cached
 * events too, so re-expanding them requests fresh data.
 */
export function planExpandedCacheRefresh(input: ExpandedCachePlanInput): ExpandedCachePlan {
	const visible = input.visibleGroupKeys ? new Set(input.visibleGroupKeys) : null;
	const expandedGroups: Record<string, boolean> = {};
	const reloadGroupKeys: string[] = [];
	for (const [key, expanded] of Object.entries(input.expandedGroups)) {
		if (!expanded) continue;
		if (visible && !visible.has(key)) continue;
		expandedGroups[key] = true;
		reloadGroupKeys.push(key);
	}
	return {
		expandedGroups,
		groupEvents: {},
		expandedEvents: {},
		eventAlerts: {},
		reloadGroupKeys
	};
}

/** Whether an expanded group/event needs its first page requested. */
export function expandedCacheNeedsLoad(
	state: { loaded?: boolean; loading?: boolean } | undefined,
	expanded: boolean
): boolean {
	return expanded && (!state || (!state.loaded && !state.loading));
}

/**
 * Body for `POST /api/v1/alerts/groups/state`: deduplicated group keys,
 * the active filter scope, target status, and only non-empty note/assignee.
 */
export function buildGroupStateRequest(
	groups: readonly GroupKeyFields[],
	filters: AlertFilters,
	status: AlertStateStatus | string,
	note?: string | null,
	assigneeId?: string | null
): AlertGroupStateRequest {
	const seen = new Set<string>();
	const unique: ReturnType<typeof groupKeyOf>[] = [];
	for (const group of groups) {
		const key = groupKey(group);
		if (seen.has(key)) continue;
		seen.add(key);
		unique.push(groupKeyOf(group));
	}
	const payload: AlertGroupStateRequest = {
		groups: unique,
		scope: buildGroupStateScope(filters),
		status
	};
	const normalizedNote = normalizeNote(note);
	if (normalizedNote !== null) payload.note = normalizedNote;
	const trimmedAssignee = (assigneeId ?? '').trim();
	// `open` clears assignment; never send an assignee for it.
	if (status !== 'open' && trimmedAssignee) payload.assignee_id = trimmedAssignee;
	return payload;
}

function translateGroupActionDetail(detail: string): string | null {
	const lower = detail.trim().toLowerCase();
	if (!lower) return null;
	if (lower.includes('status filter matches or excludes more than 1000')) {
		return STATUS_FILTER_LIMIT_MESSAGE;
	}
	if (lower.includes('more than 2000 alerts')) {
		return '所选告警组包含的告警超过 2000 条，请缩小时间范围或筛选条件';
	}
	if (lower.includes('no matching alerts')) {
		return '部分告警组在当前筛选范围内没有匹配的告警，请刷新列表后重试';
	}
	if (lower.includes('proto must be at most')) {
		return '协议筛选过长（按 UTF-8 最多 64 字节）';
	}
	if (lower.includes('proto must not be empty')) return '协议筛选不能为空';
	if (lower.includes('dst_port must be an integer between 0 and 65535')) {
		return '目的端口需为 0-65535 的整数';
	}
	if (
		lower.includes('groups must contain') ||
		lower.includes('at most 200') ||
		lower.includes('unique groups') ||
		lower.includes('each group needs') ||
		lower.includes('group key') ||
		lower.includes('invalid proto')
	) {
		return '所选告警组无效或数量超过上限（最多 200 组），请刷新列表后重试';
	}
	if (lower.includes('note must be at most 4096 bytes') || lower.includes('note too long')) {
		return '备注内容过长（上限 4096 字节）';
	}
	if (lower.includes('status must be one of')) return '处置状态无效，请刷新页面后重试';
	if (lower.includes('assignee_id must be omitted when status is open')) {
		return '重新打开告警时不能指定负责人';
	}
	if (lower.includes('assignee_id does not refer to an active user')) {
		return '负责人无效或已停用';
	}
	if (lower.includes('assignee_id must not be empty')) return '负责人不能为空';
	if (lower.includes('from must be before to')) return '开始时间必须早于结束时间';
	if (lower.includes('asset_group must be at most') || lower.includes('asset_group must not be empty')) {
		return '资产组筛选无效，请检查资产组名称';
	}
	if (lower.includes('asset_name must be at most') || lower.includes('asset_name must not be empty')) {
		return '资产名称筛选无效，请检查输入';
	}
	if (lower.includes('src_ip') || lower.includes('dst_ip')) {
		return '来源 IP 或目标 IP 筛选无效，请检查输入';
	}
	if (lower.includes('time range must not exceed')) return '时间范围超出上限，请缩小时间范围';
	if (lower.includes('must not be empty') || lower.includes('invalid filter')) {
		return '筛选条件无效，请检查后重试';
	}
	return null;
}

/** Chinese message for a failed group-level triage action or batch. */
export function groupStateErrorMessage(
	error: unknown,
	options: { batch?: boolean } = {}
): string {
	const prefix = options.batch ? '批量处置参数无效' : '整组处置参数无效';
	if (error instanceof ApiError) {
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'anonymous') return '开放模式下匿名操作不可用，请登录后重试';
			return options.batch
				? '当前账号无权执行批量告警组处置操作（仅分析员或管理员可执行）'
				: '当前账号无权执行告警组处置操作（仅分析员或管理员可执行）';
		}
		if (error.status === 400) {
			if (error.detail.toLowerCase().includes('status filter matches or excludes more than 1000')) {
				return STATUS_FILTER_LIMIT_MESSAGE;
			}
			const translated = translateGroupActionDetail(error.detail);
			return translated
				? `${prefix}：${translated}`
				: `${prefix}，请检查输入后重试`;
		}
		if (error.status === 404) return '告警组不存在或已超出查询窗口';
		if (error.status === 409) {
			return '操作冲突，告警可能已被其他操作更新，请刷新后重试';
		}
		if (error.status === 500) {
			return '告警组处置失败：服务处理失败，所有告警均未修改，请稍后重试';
		}
		return describeApiError(error);
	}
	return describeApiError(error);
}
