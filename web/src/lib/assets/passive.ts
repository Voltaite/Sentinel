import type {
	AlertStateStatus,
	AssetProfileWindow,
	ManualAsset,
	PassiveAlertSummary,
	PassiveHostGeo,
	PassiveSeverityCount,
	PassiveStatusCount,
	ProfileRetention
} from '../api/client';
import { emptyAlertFilters, serializeAlertFilters } from '../alerts/filters';
import {
	formatAsn,
	formatCountryLabel,
	isPrivateOrReservedIp
} from '../alerts/geo';
import { severityBadge, triageStatusMeta } from '../alerts/format';
import { groupRuleSourceLabel } from '../alerts/group';

/** Default and bounds shared with the backend passive endpoints. */
export const PASSIVE_DEFAULT_DAYS = 7;
export const PASSIVE_DEFAULT_LIMIT = 50;
export const PASSIVE_MIN_LIMIT = 1;
export const PASSIVE_MAX_LIMIT = 200;
export const PASSIVE_MAX_LIST_DAYS = 30;
export const PASSIVE_MAX_PROFILE_DAYS = 90;
export const PASSIVE_MAX_Q_CHARS = 128;
export const PASSIVE_MAX_CURSOR_BYTES = 4096;
export const PASSIVE_MAX_HOST_CHARS = 512;
export const PASSIVE_LIMIT_OPTIONS = [20, 50, 100] as const;

export const PASSIVE_LIST_DAY_OPTIONS = [
	{ days: 1, label: '最近 24 小时' },
	{ days: 7, label: '最近 7 天' },
	{ days: 30, label: '最近 30 天' }
] as const;

export const PASSIVE_PROFILE_DAY_OPTIONS = [7, 30, 90] as const;

export const PASSIVE_TYPES = [
	{ id: 'hosts', label: '主机', noun: '主机' },
	{ id: 'domains', label: '域名', noun: '域名' },
	{ id: 'urls', label: 'URL', noun: 'URL' },
	{ id: 'certificates', label: '证书', noun: '证书' },
	{ id: 'services', label: '服务', noun: '服务' }
] as const;

export type PassiveType = (typeof PASSIVE_TYPES)[number]['id'];

export const PASSIVE_TRIAGE_ORDER: readonly AlertStateStatus[] = [
	'open',
	'acknowledged',
	'closed',
	'false_positive'
];

/** Caps applied by the host profile endpoint. */
export const PASSIVE_PROFILE_LIMITS = {
	services: 50,
	domains: 50,
	http: 20,
	tls: 20,
	recent: 20,
	signatures: 10,
	ruleSources: 20
} as const;

/** Explain that passive discovery is a live aggregate, not a stored inventory. */
export const PASSIVE_WINDOW_LIMIT_NOTE =
	'被动发现基于已入库事件实时聚合，不新增持久化记录；列表时间窗口最长 30 天，主机画像最长 90 天；首末见时间仅反映所选窗口内观测到的记录。';

/** State that rule-source buckets only describe which rules matched alerts. */
export const PASSIVE_RULE_SOURCE_NOTE =
	'规则来源仅统计命中该主机告警的检测规则来源，不代表情报结论。';

export function passiveTypeLabel(type: string): string {
	return PASSIVE_TYPES.find((entry) => entry.id === type)?.label ?? '主机';
}

export function passiveListDays(days: number): number {
	if (days === 1 || days === 7 || days === 30) return days;
	if (days === 90) return 30;
	return PASSIVE_DEFAULT_DAYS;
}

export function passiveProfileDays(days: number): number {
	if (days === 7 || days === 30 || days === 90) return days;
	return PASSIVE_DEFAULT_DAYS;
}

export function serviceRoleLabel(role: string): string {
	if (role === 'source') return '外联';
	if (role === 'destination') return '监听';
	return '未知';
}

/** Customer-facing label for a manual asset badge (not a passive asset). */
export function manualAssetLabel(asset: Pick<ManualAsset, 'name'> | null | undefined): string {
	const name = (asset?.name ?? '').trim();
	return name ? `已手工录入：${name}` : '';
}

/**
 * Customer-facing rule-source label using the same allowlist as alert groups:
 * known sources map to their functional Chinese name and unknown/empty keys
 * fall back to 「其他规则」 without exposing raw keys or upstream brand names.
 */
export function passiveRuleSourceLabel(ruleSource: string | null | undefined): string {
	return groupRuleSourceLabel(ruleSource);
}

export function geoSourceLabel(source: string): string {
	if (source === 'geoip') return '地理位置数据';
	if (source === 'alerts') return '告警地理信息';
	if (source === 'none') return '无';
	return '未知来源';
}

export interface PassiveGeoView {
	isInternal: boolean;
	countryLabel: string;
	cityLabel: string;
	asnLabel: string;
	orgLabel: string;
	sourceLabel: string;
	unavailableNotice: string | null;
}

export function buildPassiveGeoView(geo: PassiveHostGeo, ip: string | null | undefined): PassiveGeoView {
	const isInternal = isPrivateOrReservedIp(ip);
	const available = geo.available && geo.source !== 'none';
	const city = (geo.city ?? '').trim();
	const org = (geo.org ?? '').trim();
	let unavailableNotice: string | null = null;
	if (!available) {
		unavailableNotice = isInternal ? '内网地址，无地理位置信息' : '地理位置数据不可用';
	}
	return {
		isInternal,
		countryLabel: formatCountryLabel(geo.country, ip),
		cityLabel: city || '—',
		asnLabel: formatAsn(geo.asn),
		orgLabel: org || '—',
		sourceLabel: geoSourceLabel(geo.source),
		unavailableNotice
	};
}

export interface PassiveTriageRow {
	status: string;
	label: string;
	className: string;
	count: number;
}

/** Fill the four fixed triage buckets in backend order, defaulting missing to 0. */
export function buildPassiveTriageRows(byStatus: PassiveStatusCount[]): PassiveTriageRow[] {
	const counts = new Map<string, number>();
	for (const row of byStatus) {
		counts.set(row.status, row.count);
	}
	return PASSIVE_TRIAGE_ORDER.map((status) => {
		const meta = triageStatusMeta(status);
		return {
			status,
			label: meta.label,
			className: meta.className,
			count: counts.get(status) ?? 0
		};
	});
}

export interface PassiveSeverityRow {
	code: number;
	label: string;
	className: string;
	count: number;
	share: number;
}

export function buildPassiveSeverityRows(
	bySeverity: PassiveSeverityCount[],
	total: number
): PassiveSeverityRow[] {
	return bySeverity.map((row) => {
		const badge = severityBadge(row.severity);
		return {
			code: row.severity,
			label: badge.label,
			className: badge.className,
			count: row.count,
			share: total > 0 ? row.count / total : 0
		};
	});
}

export type PassiveTruncationKind =
	| 'services'
	| 'domains'
	| 'http'
	| 'tls'
	| 'recent'
	| 'triage'
	| 'services-list';

export function truncatedLabel(kind: PassiveTruncationKind, limit?: number): string {
	switch (kind) {
		case 'services':
			return `仅显示前 ${limit ?? PASSIVE_PROFILE_LIMITS.services} 个服务与端口，结果已截断`;
		case 'domains':
			return `仅显示前 ${limit ?? PASSIVE_PROFILE_LIMITS.domains} 个关联域名，结果已截断`;
		case 'http':
			return `仅显示最近 ${limit ?? PASSIVE_PROFILE_LIMITS.http} 条 HTTP 样本，结果已截断`;
		case 'tls':
			return `仅显示前 ${limit ?? PASSIVE_PROFILE_LIMITS.tls} 个 TLS 分组，结果已截断`;
		case 'recent':
			return `仅显示最近 ${limit ?? PASSIVE_PROFILE_LIMITS.recent} 条告警，结果已截断`;
		case 'triage':
			return '处置状态统计基于最近 5000 条告警，更早记录已省略';
		case 'services-list':
			return `服务列表已达到返回上限，仅显示前 ${limit ?? PASSIVE_DEFAULT_LIMIT} 条`;
	}
}

export function passiveRetentionLabel(retention: ProfileRetention): string {
	return (
		`数据保留期：告警 ${retention.alerts_days} 天、流量 ${retention.flows_days} 天、` +
		`DNS ${retention.dns_days} 天、TLS ${retention.tls_days} 天、HTTP ${retention.http_days} 天；` +
		'超出保留期的数据不可查'
	);
}

/** Deep link to the passive tab with the host profile drawer open. */
export function passiveHostProfileHref(
	ip: string,
	days = PASSIVE_DEFAULT_DAYS,
	basePath = '/assets'
): string {
	const host = (ip ?? '').trim();
	const profileDays = passiveProfileDays(days);
	return `${basePath}?view=passive&host=${encodeURIComponent(host)}&days=${profileDays}`;
}

/** Deep link to `/alerts` focusing one recent passive alert by `alert_id`. */
export function passiveHostAlertHref(
	alert: Pick<PassiveAlertSummary, 'alert_id' | 'sensor_id'>,
	window: Pick<AssetProfileWindow, 'from' | 'to'>,
	basePath = '/alerts'
): string {
	const params = serializeAlertFilters({
		...emptyAlertFilters(),
		sensor_id: alert.sensor_id,
		from: window.from,
		to: window.to
	});
	params.set('alert_id', alert.alert_id);
	const search = params.toString();
	return search ? `${basePath}?${search}` : basePath;
}

export interface PassiveQuery {
	type: PassiveType;
	/** Raw URL window days: 1 and 7/30 for lists, 7/30/90 for the profile drawer. */
	days: number;
	q: string;
	limit: number;
	cursor: string;
	/** Host IP for the profile drawer; empty when closed. */
	host: string;
}

export interface ParsedPassiveQuery {
	query: PassiveQuery;
	error: string | null;
}

export function defaultPassiveQuery(): PassiveQuery {
	return {
		type: 'hosts',
		days: PASSIVE_DEFAULT_DAYS,
		q: '',
		limit: PASSIVE_DEFAULT_LIMIT,
		cursor: '',
		host: ''
	};
}

function utf8Bytes(value: string): number {
	return new TextEncoder().encode(value).length;
}

export function validatePassiveQuery(query: PassiveQuery): string | null {
	if (!PASSIVE_TYPES.some((entry) => entry.id === query.type)) {
		return '未知的被动发现类型';
	}
	if (![1, 7, 30, 90].includes(query.days)) {
		return '时间窗口需为 1、7、30 或 90 天';
	}
	if ([...query.q.trim()].length > PASSIVE_MAX_Q_CHARS) {
		return `搜索关键词过长（最多 ${PASSIVE_MAX_Q_CHARS} 个字符）`;
	}
	if (
		!Number.isInteger(query.limit) ||
		query.limit < PASSIVE_MIN_LIMIT ||
		query.limit > PASSIVE_MAX_LIMIT
	) {
		return `每页数量需为 ${PASSIVE_MIN_LIMIT}-${PASSIVE_MAX_LIMIT} 的整数`;
	}
	if (query.cursor) {
		if (utf8Bytes(query.cursor) > PASSIVE_MAX_CURSOR_BYTES) {
			return `分页游标过长（最多 ${PASSIVE_MAX_CURSOR_BYTES} 字节）`;
		}
	}
	const host = query.host.trim();
	if (host.length > PASSIVE_MAX_HOST_CHARS) {
		return `主机地址过长（最多 ${PASSIVE_MAX_HOST_CHARS} 个字符）`;
	}
	return null;
}

/**
 * Parse passive-discovery URL parameters. Invalid parameters produce a
 * recoverable Chinese error instead of sending a request the backend rejects.
 */
export function parsePassiveSearch(input: URLSearchParams | string): ParsedPassiveQuery {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	const fail = (error: string): ParsedPassiveQuery => ({
		query: defaultPassiveQuery(),
		error
	});
	const rawType = (params.get('type') ?? '').trim();
	let type: PassiveType = 'hosts';
	if (rawType) {
		const match = PASSIVE_TYPES.find((entry) => entry.id === rawType);
		if (!match) return fail('未知的被动发现类型');
		type = match.id;
	}

	const rawDays = params.get('days');
	let days = PASSIVE_DEFAULT_DAYS;
	if (rawDays !== null) {
		const trimmed = rawDays.trim();
		if (!/^\d+$/.test(trimmed)) return fail('时间窗口需为 1、7、30 或 90 天');
		const value = Number(trimmed);
		if (![1, 7, 30, 90].includes(value)) {
			return fail('时间窗口需为 1、7、30 或 90 天');
		}
		days = value;
	}

	const q = (params.get('q') ?? '').trim();
	if ([...q].length > PASSIVE_MAX_Q_CHARS) {
		return fail(`搜索关键词过长（最多 ${PASSIVE_MAX_Q_CHARS} 个字符）`);
	}

	const rawLimit = params.get('limit');
	let limit = PASSIVE_DEFAULT_LIMIT;
	if (rawLimit !== null) {
		const trimmed = rawLimit.trim();
		if (!/^\d+$/.test(trimmed)) {
			return fail(`每页数量需为 ${PASSIVE_MIN_LIMIT}-${PASSIVE_MAX_LIMIT} 的整数`);
		}
		const value = Number(trimmed);
		if (
			!Number.isInteger(value) ||
			value < PASSIVE_MIN_LIMIT ||
			value > PASSIVE_MAX_LIMIT
		) {
			return fail(`每页数量需为 ${PASSIVE_MIN_LIMIT}-${PASSIVE_MAX_LIMIT} 的整数`);
		}
		limit = value;
	}

	const rawCursor = params.get('cursor');
	let cursor = '';
	if (rawCursor !== null) {
		const trimmed = rawCursor.trim();
		if (!trimmed) return fail('分页游标无效（cursor 不能为空）');
		if (utf8Bytes(trimmed) > PASSIVE_MAX_CURSOR_BYTES) {
			return fail(`分页游标过长（最多 ${PASSIVE_MAX_CURSOR_BYTES} 字节）`);
		}
		cursor = trimmed;
	}

	const host = (params.get('host') ?? '').trim();
	if (host.length > PASSIVE_MAX_HOST_CHARS) {
		return fail(`主机地址过长（最多 ${PASSIVE_MAX_HOST_CHARS} 个字符）`);
	}

	const query: PassiveQuery = { type, days, q, limit, cursor, host };
	const error = validatePassiveQuery(query);
	if (error) return { query: defaultPassiveQuery(), error };
	return { query, error: null };
}

/** Query state → `/assets` passive URL parameters (`view=passive` always set). */
export function serializePassiveQuery(query: PassiveQuery): URLSearchParams {
	const params = new URLSearchParams();
	params.set('view', 'passive');
	params.set('type', query.type);
	params.set('days', String(query.days));
	const q = query.q.trim();
	if (q) params.set('q', q);
	if (query.limit !== PASSIVE_DEFAULT_LIMIT) params.set('limit', String(query.limit));
	if (query.cursor) params.set('cursor', query.cursor);
	const host = query.host.trim();
	if (host) params.set('host', host);
	return params;
}

/** Compare only the fields that drive the list request (host drawer changes ignored). */
export function passiveListQueryEqual(left: PassiveQuery, right: PassiveQuery): boolean {
	return (
		left.type === right.type &&
		left.days === right.days &&
		left.q.trim() === right.q.trim() &&
		left.limit === right.limit &&
		left.cursor === right.cursor
	);
}
