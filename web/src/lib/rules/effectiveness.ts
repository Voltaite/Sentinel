import type {
	RuleEffectivenessDay,
	RuleEffectivenessOptions,
	RuleEffectivenessWindow
} from '../api/client';
import { sourceKeyFromDisplayName, type BadgeMeta } from './format';

/** Day selectors for the effectiveness tab; 7 days is the default. */
export const EFFECTIVENESS_RANGES = [
	{ label: '最近 1 天', days: 1 },
	{ label: '最近 7 天', days: 7 },
	{ label: '最近 30 天', days: 30 }
] as const;

export const EFFECTIVENESS_PAGE_SIZE = 50;

export type EffectivenessVerdict = '' | 'active' | 'stale' | 'no_hits';
export type EffectivenessEnabled = '' | 'true' | 'false';
export type EffectivenessSort = 'signature_id' | 'hits' | 'last_hit';
export type EffectivenessOrder = 'asc' | 'desc';

export interface EffectivenessFilterState {
	days: number;
	q: string;
	source: string;
	status: EffectivenessVerdict;
	enabled: EffectivenessEnabled;
	sort: EffectivenessSort;
	order: EffectivenessOrder;
}

export function defaultEffectivenessFilters(
	days: number = 7
): EffectivenessFilterState {
	return {
		days,
		q: '',
		source: '',
		status: '',
		enabled: '',
		sort: 'signature_id',
		order: 'asc'
	};
}

/** Chinese badge label/classes for the backend verdict. */
export function verdictMeta(verdict: string): BadgeMeta {
	switch (verdict) {
		case 'active':
			return {
				label: '有效',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'stale':
			return {
				label: '低频',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'no_hits':
			return {
				label: '零检出',
				className: 'border border-line bg-sunken text-ink-3'
			};
		default:
			return {
				label: '未知',
				className: 'border border-line bg-sunken text-ink-3'
			};
	}
}

/**
 * Resolve a source filter input to the raw backend source key. A Chinese
 * display name maps back to its key; a raw key or unknown custom value is sent
 * through trimmed so the backend keeps exact-match semantics.
 */
export function resolveEffectivenessSourceInput(input: string): string {
	const trimmed = input.trim();
	if (!trimmed) return '';
	return sourceKeyFromDisplayName(trimmed) ?? trimmed;
}

/** Build the query object sent to `GET /api/v1/rules/effectiveness`. */
export function buildEffectivenessQuery(
	filters: EffectivenessFilterState,
	offset = 0,
	limit = EFFECTIVENESS_PAGE_SIZE
): RuleEffectivenessOptions {
	const options: RuleEffectivenessOptions = {
		days: filters.days,
		sort: filters.sort,
		order: filters.order,
		limit,
		offset
	};
	const q = filters.q.trim();
	if (q) options.q = sourceKeyFromDisplayName(q) ?? q;
	const source = resolveEffectivenessSourceInput(filters.source);
	if (source) options.source = source;
	if (filters.status) options.status = filters.status;
	if (filters.enabled === 'true') options.enabled = true;
	if (filters.enabled === 'false') options.enabled = false;
	return options;
}

export function maxDailyCount(daily: RuleEffectivenessDay[]): number {
	return daily.reduce((max, point) => Math.max(max, point.count), 0);
}

/** Bar heights as 0..100 percentages relative to the row's busiest day. */
export function dailyBarHeights(daily: RuleEffectivenessDay[]): number[] {
	const max = maxDailyCount(daily);
	if (max <= 0) return daily.map(() => 0);
	return daily.map((point) => Math.max(4, Math.round((point.count / max) * 100)));
}

/** Hover text for the inline daily trend. */
export function dailyTrendTitle(daily: RuleEffectivenessDay[]): string {
	if (daily.length === 0) return '暂无每日趋势';
	return daily.map((point) => `${point.date}: ${point.count} 次`).join(' · ');
}

export function effectivenessSortLabel(sort: EffectivenessSort): string {
	switch (sort) {
		case 'signature_id':
			return '按规则编号';
		case 'hits':
			return '按窗口命中数';
		case 'last_hit':
			return '按最近检出时间';
		default:
			return '按规则编号';
	}
}

export function effectivenessOrderLabel(order: EffectivenessOrder): string {
	return order === 'desc' ? '降序' : '升序';
}

/** Compact functional window description for the summary header. */
export function effectivenessWindowLabel(window: RuleEffectivenessWindow): string {
	return `最近 ${window.days} 天（含今天）· 有效阈值 ≥ ${window.active_min_hits} 次`;
}
