import type {
	RuleEffectivenessDay,
	RuleEffectivenessOptions,
	RuleEffectivenessWindow
} from '../api/client';
import type { BadgeMeta } from './format';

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
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'stale':
			return {
				label: '低频',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		case 'no_hits':
			return {
				label: '零检出',
				className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
			};
		default:
			return {
				label: verdict || '未知',
				className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
			};
	}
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
	if (q) options.q = q;
	const source = filters.source.trim();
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

/** Compact UTC window description for the summary header. */
export function effectivenessWindowLabel(window: RuleEffectivenessWindow): string {
	return `最近 ${window.days} 个 UTC 自然日（含今天，${window.timezone}）· 有效阈值 ≥ ${window.active_min_hits} 次`;
}
