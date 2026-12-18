import type {
	RuleDiffOptions,
	RuleVersionItem,
	RuleVersionOverrides,
	RuleVersionSourceSummary
} from '../api/client';
import type { BadgeMeta } from './format';

export { describeRefreshFailure } from './format';

export const RULE_VERSION_PAGE_SIZE = 50;
export const RULE_DIFF_PAGE_SIZE = 50;
const RESERVED_BASELINES = new Set(['previous', 'current']);
const VERSION_BASELINE_PREFIX = 'version:';

export const DIFF_CHANGE_FILTERS = [
	{ value: '', label: '全部' },
	{ value: 'added', label: '新增' },
	{ value: 'removed', label: '删除' },
	{ value: 'changed', label: '变更' }
] as const;

export type DiffChangeFilter = '' | 'added' | 'removed' | 'changed';
export type DiffBaseline = 'previous' | 'current' | `version:${string}`;
export type DiffBaselineOption = { value: DiffBaseline; label: string };

/** Encode a listed version name into the option value namespace. */
export function versionBaseline(version: string): DiffBaseline {
	return `version:${version}`;
}

/** Parse a select value back into a tight `DiffBaseline` (unknown -> previous). */
export function parseDiffBaseline(value: string): DiffBaseline {
	if (value === 'current') return 'current';
	if (value.startsWith(VERSION_BASELINE_PREFIX) && value.length > VERSION_BASELINE_PREFIX.length) {
		return value as DiffBaseline;
	}
	return 'previous';
}

/** API query value for a baseline choice. */
export function diffBaselineValue(baseline: DiffBaseline): string {
	if (baseline === 'previous' || baseline === 'current') return baseline;
	return baseline.slice(VERSION_BASELINE_PREFIX.length);
}

/**
 * Baseline options for the select, excluding the selected version and any
 * reserved/colliding names so `{#each ... (option.value)}` keys stay unique.
 */
export function buildBaselineOptions(
	versions: Pick<RuleVersionItem, 'version'>[],
	selectedVersion: string | null
): DiffBaselineOption[] {
	const options: DiffBaselineOption[] = [
		{ value: 'previous', label: '上一版本（默认）' },
		{ value: 'current', label: '当前版本（current）' }
	];
	const seen = new Set<string>(options.map((option) => option.value));
	for (const item of versions) {
		if (item.version === selectedVersion) continue;
		if (RESERVED_BASELINES.has(item.version)) continue;
		const value = versionBaseline(item.version);
		if (seen.has(value)) continue;
		seen.add(value);
		options.push({ value, label: `指定版本：${item.version}` });
	}
	return options;
}



export function acceptedMeta(accepted: boolean): BadgeMeta {
	return accepted
		? {
				label: '已接受',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			}
		: {
				label: '未接受',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
}

export function verifiedMeta(verified: boolean): BadgeMeta {
	return verified
		? {
				label: '已验证',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			}
		: {
				label: '未验证',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
}

export function changeMeta(change: string): BadgeMeta {
	switch (change) {
		case 'added':
			return {
				label: '新增',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'removed':
			return {
				label: '删除',
				className: 'bg-red-50 text-red-700 ring-1 ring-red-200'
			};
		case 'changed':
			return {
				label: '变更',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		default:
			return {
				label: change || '未知',
				className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
			};
	}
}

export function buildDiffQuery(
	against: DiffBaseline,
	change: DiffChangeFilter,
	offset = 0,
	limit = RULE_DIFF_PAGE_SIZE
): RuleDiffOptions {
	const options: RuleDiffOptions = {
		against: diffBaselineValue(against),
		limit,
		offset
	};
	if (change) options.change = change;
	return options;
}

/** Human readable baseline → target label for the diff header. */
export function diffRangeLabel(
	fromVersion: string | null | undefined,
	toVersion: string
): string {
	return fromVersion ? `${fromVersion} → ${toVersion}` : `（无上一版本）→ ${toVersion}`;
}

export function overrideSummary(overrides: RuleVersionOverrides): string {
	return `禁用 ${overrides.disabled} · 恢复 ${overrides.enabled} · 修改 ${overrides.modified} · 本地 ${overrides.local}`;
}

export function sourcesSummary(sources: RuleVersionSourceSummary[]): string {
	if (sources.length === 0) return '无来源记录';
	return sources
		.map((source) => `${source.name}: ${source.rules} 条 (${source.status})`)
		.join('；');
}
