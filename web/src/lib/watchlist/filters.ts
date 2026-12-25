import type { WatchTargetListOptions } from '../api/client';

export const WATCH_TARGET_TYPES = ['ip', 'cidr', 'port', 'domain'] as const;
export type WatchTargetType = (typeof WATCH_TARGET_TYPES)[number];

export const WATCHLIST_PRIORITIES = ['low', 'normal', 'high', 'critical'] as const;
export type WatchPriority = (typeof WATCHLIST_PRIORITIES)[number];

export const WATCHLIST_MATCH_VALUES = [
	'any',
	'hit',
	'alerts',
	'traffic',
	'no_traffic',
	'no_hit'
] as const;
export type WatchMatch = (typeof WATCHLIST_MATCH_VALUES)[number];

export const WATCHLIST_DAY_OPTIONS = [7, 14, 30] as const;
export type WatchlistDays = (typeof WATCHLIST_DAY_OPTIONS)[number];
export const WATCHLIST_DEFAULT_DAYS: WatchlistDays = 7;
export const WATCHLIST_DEFAULT_MATCH: WatchMatch = 'any';
export const WATCHLIST_MAX_Q_CHARS = 128;
export const WATCHLIST_UNGROUPED = 'ungrouped';

export const UUID_RE =
	/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** URL state for `/tracking`; `target` drives the detail drawer. */
export interface WatchlistQuery {
	q: string;
	type: '' | WatchTargetType;
	group: string;
	priority: '' | WatchPriority;
	enabled: '' | 'true' | 'false';
	match: WatchMatch;
	days: WatchlistDays;
	/** Target id for the detail drawer; empty when closed. */
	target: string;
}

export interface ParsedWatchlistSearch {
	query: WatchlistQuery;
	error: string | null;
}

export function defaultWatchlistQuery(): WatchlistQuery {
	return {
		q: '',
		type: '',
		group: '',
		priority: '',
		enabled: '',
		match: WATCHLIST_DEFAULT_MATCH,
		days: WATCHLIST_DEFAULT_DAYS,
		target: ''
	};
}

export function cloneWatchlistQuery(query: WatchlistQuery): WatchlistQuery {
	return { ...query };
}

function charCount(value: string): number {
	return [...value].length;
}

function isTargetType(value: string): value is WatchTargetType {
	return (WATCH_TARGET_TYPES as readonly string[]).includes(value);
}

function isPriority(value: string): value is WatchPriority {
	return (WATCHLIST_PRIORITIES as readonly string[]).includes(value);
}

function isMatch(value: string): value is WatchMatch {
	return (WATCHLIST_MATCH_VALUES as readonly string[]).includes(value);
}

function isDays(value: number): value is WatchlistDays {
	return (WATCHLIST_DAY_OPTIONS as readonly number[]).includes(value);
}

export function isUuid(value: string): boolean {
	return UUID_RE.test(value);
}

function isGroupValue(value: string): boolean {
	return value === WATCHLIST_UNGROUPED || isUuid(value);
}

/** Client-side mirror of the backend list-query validation (Chinese messages). */
export function validateWatchlistQuery(query: WatchlistQuery): string | null {
	if (charCount(query.q.trim()) > WATCHLIST_MAX_Q_CHARS) {
		return `搜索关键词过长（最多 ${WATCHLIST_MAX_Q_CHARS} 个字符）`;
	}
	if (query.type && !isTargetType(query.type)) {
		return '目标类型筛选无效（仅支持 ip、cidr、port、domain）';
	}
	if (query.group && !isGroupValue(query.group.trim())) {
		return '分组筛选需为分组 UUID 或 ungrouped';
	}
	if (query.priority && !isPriority(query.priority)) {
		return '关注级别筛选无效（仅支持 low、normal、high、critical）';
	}
	if (query.enabled !== '' && query.enabled !== 'true' && query.enabled !== 'false') {
		return '启用状态筛选无效（仅支持 true 或 false）';
	}
	if (!isMatch(query.match)) {
		return '命中筛选无效（仅支持 any、hit、alerts、traffic、no_traffic、no_hit）';
	}
	if (!isDays(query.days)) {
		return '统计窗口需为 7、14 或 30 天';
	}
	if (query.target && !isUuid(query.target.trim())) {
		return '目标 ID 需为有效的 UUID';
	}
	return null;
}

export function normalizeWatchlistQuery(query: WatchlistQuery): WatchlistQuery {
	return {
		q: query.q.trim(),
		type: query.type,
		group: query.group.trim(),
		priority: query.priority,
		enabled: query.enabled,
		match: query.match,
		days: query.days,
		target: query.target.trim()
	};
}

/**
 * Parse `/tracking` URL parameters. Invalid parameters return a recoverable
 * Chinese error and the default state so the page never sends a bad request.
 */
export function parseWatchlistSearch(input: URLSearchParams | string): ParsedWatchlistSearch {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	const fail = (error: string): ParsedWatchlistSearch => ({
		query: defaultWatchlistQuery(),
		error
	});

	const q = (params.get('q') ?? '').trim();
	if (charCount(q) > WATCHLIST_MAX_Q_CHARS) {
		return fail(`搜索关键词过长（最多 ${WATCHLIST_MAX_Q_CHARS} 个字符）`);
	}

	let type: '' | WatchTargetType = '';
	const rawType = params.get('type');
	if (rawType !== null) {
		const trimmed = rawType.trim();
		if (!trimmed || !isTargetType(trimmed)) {
			return fail('目标类型筛选无效（仅支持 ip、cidr、port、domain）');
		}
		type = trimmed;
	}

	let group = '';
	const rawGroup = params.get('group');
	if (rawGroup !== null) {
		const trimmed = rawGroup.trim();
		if (!trimmed || !isGroupValue(trimmed)) {
			return fail('分组筛选需为分组 UUID 或 ungrouped');
		}
		group = trimmed;
	}

	let priority: '' | WatchPriority = '';
	const rawPriority = params.get('priority');
	if (rawPriority !== null) {
		const trimmed = rawPriority.trim();
		if (!trimmed || !isPriority(trimmed)) {
			return fail('关注级别筛选无效（仅支持 low、normal、high、critical）');
		}
		priority = trimmed;
	}

	let enabled: '' | 'true' | 'false' = '';
	const rawEnabled = params.get('enabled');
	if (rawEnabled !== null) {
		const trimmed = rawEnabled.trim();
		if (trimmed !== 'true' && trimmed !== 'false') {
			return fail('启用状态筛选无效（仅支持 true 或 false）');
		}
		enabled = trimmed;
	}

	let match: WatchMatch = WATCHLIST_DEFAULT_MATCH;
	const rawMatch = params.get('match');
	if (rawMatch !== null) {
		const trimmed = rawMatch.trim();
		if (!trimmed || !isMatch(trimmed)) {
			return fail('命中筛选无效（仅支持 any、hit、alerts、traffic、no_traffic、no_hit）');
		}
		match = trimmed;
	}

	let days: WatchlistDays = WATCHLIST_DEFAULT_DAYS;
	const rawDays = params.get('days');
	if (rawDays !== null) {
		const trimmed = rawDays.trim();
		if (!/^\d+$/.test(trimmed)) {
			return fail('统计窗口需为 7、14 或 30 天');
		}
		const value = Number(trimmed);
		if (!Number.isInteger(value) || !isDays(value)) {
			return fail('统计窗口需为 7、14 或 30 天');
		}
		days = value;
	}

	let target = '';
	const rawTarget = params.get('target');
	if (rawTarget !== null) {
		const trimmed = rawTarget.trim();
		if (!trimmed || !isUuid(trimmed)) {
			return fail('目标 ID 需为有效的 UUID');
		}
		target = trimmed;
	}

	const query: WatchlistQuery = { q, type, group, priority, enabled, match, days, target };
	const error = validateWatchlistQuery(query);
	if (error) return { query: defaultWatchlistQuery(), error };
	return { query, error: null };
}

export interface SerializeWatchlistOptions {
	/** Include `target` (the detail drawer id); defaults to true. */
	includeTarget?: boolean;
}

/** Query state → URL parameters; default/empty values are omitted. */
export function serializeWatchlistQuery(
	query: WatchlistQuery,
	options: SerializeWatchlistOptions = {}
): URLSearchParams {
	const params = new URLSearchParams();
	const q = query.q.trim();
	if (q) params.set('q', q);
	if (query.type) params.set('type', query.type);
	const group = query.group.trim();
	if (group) params.set('group', group);
	if (query.priority) params.set('priority', query.priority);
	if (query.enabled) params.set('enabled', query.enabled);
	if (query.match !== WATCHLIST_DEFAULT_MATCH) params.set('match', query.match);
	if (query.days !== WATCHLIST_DEFAULT_DAYS) params.set('days', String(query.days));
	const target = query.target.trim();
	if (options.includeTarget !== false && target) params.set('target', target);
	return params;
}

/** Map URL state to `GET /api/v1/watchlist/targets` query parameters. */
export function toApiParams(query: WatchlistQuery): WatchTargetListOptions {
	const params: WatchTargetListOptions = { days: query.days };
	const q = query.q.trim();
	if (q) params.q = q;
	if (query.type) params.target_type = query.type;
	const group = query.group.trim();
	if (group) params.group_id = group;
	if (query.priority) params.priority = query.priority;
	if (query.enabled) params.enabled = query.enabled === 'true';
	if (query.match !== WATCHLIST_DEFAULT_MATCH) params.match = query.match;
	return params;
}

/** Export filters drop `match` and `days` (the backend ignores both). */
export function toExportFilters(query: WatchlistQuery): {
	q?: string;
	target_type?: string;
	group_id?: string;
	enabled?: boolean;
	priority?: string;
} {
	const params: {
		q?: string;
		target_type?: string;
		group_id?: string;
		enabled?: boolean;
		priority?: string;
	} = {};
	const q = query.q.trim();
	if (q) params.q = q;
	if (query.type) params.target_type = query.type;
	const group = query.group.trim();
	if (group) params.group_id = group;
	if (query.priority) params.priority = query.priority;
	if (query.enabled) params.enabled = query.enabled === 'true';
	return params;
}

export function hasActiveWatchlistFilters(query: WatchlistQuery): boolean {
	return serializeWatchlistQuery(query, { includeTarget: false }).toString().length > 0;
}

export function activeWatchlistFilterCount(query: WatchlistQuery): number {
	return [...serializeWatchlistQuery(query, { includeTarget: false }).keys()].length;
}

export function watchlistFiltersEqual(left: WatchlistQuery, right: WatchlistQuery): boolean {
	return (
		serializeWatchlistQuery(left, { includeTarget: false }).toString() ===
		serializeWatchlistQuery(right, { includeTarget: false }).toString()
	);
}

export function watchlistQueryEqual(left: WatchlistQuery, right: WatchlistQuery): boolean {
	return (
		watchlistFiltersEqual(left, right) &&
		left.target.trim() === right.target.trim()
	);
}

export function withWatchlistTarget(query: WatchlistQuery, target: string): WatchlistQuery {
	return { ...query, target: target.trim() };
}
