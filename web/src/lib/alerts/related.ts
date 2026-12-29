import type { AlertItem, AlertRelated } from '$lib/api/client';

import { alertKey, signatureLabel } from './format';

export type RelatedGroupKey = 'same_flow' | 'same_five_tuple' | 'same_src' | 'same_dst';

export interface RelatedGroupDef {
	/** Backend `/related` group key, kept internal to aggregation and requests. */
	key: RelatedGroupKey;
	/** Neutral DOM key for test ids and element ids (never the backend field name). */
	domKey: string;
	/** Full label used in group headers. */
	label: string;
	/** Compact label used in the summary strip. */
	shortLabel: string;
}

/** Fixed order shared by the summary strip and the group list. */
export const RELATED_GROUP_DEFS: readonly RelatedGroupDef[] = [
	{ key: 'same_flow', domKey: 'flow', label: '同流记录', shortLabel: '同流' },
	{ key: 'same_five_tuple', domKey: 'five-tuple', label: '同五元组', shortLabel: '同五元组' },
	{ key: 'same_src', domKey: 'src', label: '同源地址', shortLabel: '同源' },
	{ key: 'same_dst', domKey: 'dst', label: '同目标地址', shortLabel: '同目标' }
];

/** Backend cap per correlation group (`RELATED_GROUP_LIMIT`). */
export const RELATED_GROUP_LIMIT = 200;
/** Representative rows visible before the group is expanded. */
export const RELATED_PREVIEW_COUNT = 3;
/** Additional rows revealed per incremental expansion step. */
export const RELATED_PAGE_SIZE = 20;
/** Timeline entries always visible before expansion (seed flow event stays in view). */
export const TIMELINE_PREVIEW_COUNT = 5;

export interface RelatedSignatureStat {
	label: string;
	count: number;
}

export interface RelatedGroupCount {
	key: RelatedGroupKey;
	domKey: string;
	label: string;
	shortLabel: string;
	count: number;
}

export interface RelatedGroupSummary {
	key: RelatedGroupKey;
	domKey: string;
	label: string;
	shortLabel: string;
	/** Newest first; ties keep the backend order. */
	items: AlertItem[];
	count: number;
	/** Most frequent signature in the group; ties prefer the newest occurrence. */
	primarySignature: RelatedSignatureStat | null;
	/** Top two signatures by count (same tie-break as `primarySignature`). */
	signatureDistribution: RelatedSignatureStat[];
	latestTs: string | null;
}

export interface RelatedSummary {
	windowSeconds: number;
	/** All four groups, fixed order, including empty ones. */
	groups: RelatedGroupSummary[];
	/** Compact counts in the same order as {@link groups}. */
	counts: RelatedGroupCount[];
	/** Sum of the four group sizes (a repeated alert counts once per group). */
	total: number;
	/** Distinct alerts across all groups, keyed like the list (`sensor_id`, `alert_id`, `ts`). */
	unique: number;
	/** `total - unique`: how many extra group entries are repeats across groups. */
	overlap: number;
	truncated: boolean;
}

function timestampValue(ts: string | null | undefined): number {
	if (!ts) return Number.NEGATIVE_INFINITY;
	const value = Date.parse(ts);
	return Number.isFinite(value) ? value : Number.NEGATIVE_INFINITY;
}

/**
 * Sort alerts newest first without mutating the input. Timestamps are parsed
 * explicitly because the backend emits fixed-offset RFC 3339 strings; equal or
 * unparseable timestamps keep the original order so rendering is deterministic.
 */
export function sortAlertsNewestFirst(items: readonly AlertItem[]): AlertItem[] {
	return items
		.map((item, index) => ({ item, index }))
		.sort((left, right) => {
			const leftTs = timestampValue(left.item.ts);
			const rightTs = timestampValue(right.item.ts);
			if (leftTs !== rightTs) return leftTs < rightTs ? 1 : -1;
			return left.index - right.index;
		})
		.map((entry) => entry.item);
}

/**
 * Rank signatures in a group by count (ties prefer the newest occurrence).
 * The input is sorted newest first before counting, so callers do not need to
 * pre-sort and the input array is not mutated.
 */
export function signatureDistribution(
	items: readonly AlertItem[],
	limit = 2
): RelatedSignatureStat[] {
	if (items.length === 0) return [];
	const sorted = sortAlertsNewestFirst(items);
	const counts = new Map<string, { count: number; firstIndex: number }>();
	sorted.forEach((item, index) => {
		const label = signatureLabel(item.signature, item.signature_zh).trim() || '—';
		const existing = counts.get(label);
		if (existing) {
			existing.count += 1;
		} else {
			counts.set(label, { count: 1, firstIndex: index });
		}
	});
	const ranked = [...counts.entries()]
		.map(([label, stat]) => ({ label, count: stat.count, firstIndex: stat.firstIndex }))
		.sort((left, right) => right.count - left.count || left.firstIndex - right.firstIndex);
	const safeLimit = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 2;
	return ranked.slice(0, safeLimit).map(({ label, count }) => ({ label, count }));
}

/**
 * Pick the most frequent signature label for a group. The input is sorted
 * newest first before counting, so ties resolve to the most recent occurrence
 * regardless of the caller's order and the input array is not mutated.
 */
export function primarySignature(items: readonly AlertItem[]): RelatedSignatureStat | null {
	return signatureDistribution(items, 1)[0] ?? null;
}

/** Aggregate the four `/related` groups for the drawer summary and group headers. */
export function buildRelatedSummary(related: AlertRelated): RelatedSummary {
	const groups: RelatedGroupSummary[] = RELATED_GROUP_DEFS.map((def) => {
		const items = sortAlertsNewestFirst(related[def.key]);
		return {
			key: def.key,
			domKey: def.domKey,
			label: def.label,
			shortLabel: def.shortLabel,
			items,
			count: items.length,
			primarySignature: primarySignature(items),
			signatureDistribution: signatureDistribution(items, 2),
			latestTs: items[0]?.ts ?? null
		};
	});
	const counts: RelatedGroupCount[] = groups.map((group) => ({
		key: group.key,
		domKey: group.domKey,
		label: group.label,
		shortLabel: group.shortLabel,
		count: group.count
	}));
	const total = groups.reduce((sum, group) => sum + group.count, 0);
	const uniqueKeys = new Set<string>();
	for (const group of groups) {
		for (const item of group.items) uniqueKeys.add(alertKey(item));
	}
	const unique = uniqueKeys.size;
	return {
		windowSeconds: related.window_seconds,
		groups,
		counts,
		total,
		unique,
		overlap: Math.max(0, total - unique),
		truncated: related.truncated
	};
}

/** Human-readable count line; calls out cross-group overlap so totals are not misread. */
export function relatedSummaryNote(
	summary: Pick<RelatedSummary, 'total' | 'unique' | 'overlap'>
): string {
	// The drawer renders its own single empty-state message when total is 0.
	if (summary.total === 0) return '';
	if (summary.overlap > 0) {
		return `四组合计 ${summary.total} 条 · 去重后 ${summary.unique} 条（同一告警可同时属于多组） · 重叠 ${summary.overlap} 条`;
	}
	return `共 ${summary.total} 条`;
}

/** Rows visible after `steps` incremental expansions of a windowed list. */
export function visibleCountFromSteps(
	steps: number,
	preview: number,
	total: number,
	pageSize = RELATED_PAGE_SIZE
): number {
	const safeSteps = Number.isFinite(steps) ? Math.max(0, Math.floor(steps)) : 0;
	const safePreview = Math.max(0, preview);
	const safePage = Math.max(1, Math.floor(pageSize));
	return Math.min(Math.max(0, total), safePreview + safeSteps * safePage);
}

export function relatedVisibleCount(steps: number, total: number): number {
	return visibleCountFromSteps(steps, RELATED_PREVIEW_COUNT, total, RELATED_PAGE_SIZE);
}

export function timelineVisibleCount(steps: number, total: number): number {
	return visibleCountFromSteps(steps, TIMELINE_PREVIEW_COUNT, total, RELATED_PAGE_SIZE);
}

/** Label for the next expansion step; `null` when everything is already visible. */
export function expandRemainingLabel(
	visible: number,
	total: number,
	pageSize = RELATED_PAGE_SIZE
): string | null {
	const remaining = Math.max(0, total - Math.max(0, visible));
	if (remaining === 0) return null;
	const safePage = Math.max(1, Math.floor(pageSize));
	if (remaining <= safePage) return `展开其余 ${remaining} 条`;
	return `再显示 ${safePage} 条（剩余 ${remaining} 条）`;
}

export function relatedExpandLabel(visible: number, total: number): string | null {
	return expandRemainingLabel(visible, total, RELATED_PAGE_SIZE);
}

export function timelineExpandLabel(visible: number, total: number): string | null {
	return expandRemainingLabel(visible, total, RELATED_PAGE_SIZE);
}
