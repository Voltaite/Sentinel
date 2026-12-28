import type { AlertStateStatus, DashboardWorkbench, SankeyNode } from '../api/client';
import { eventTypeLabel, TRIAGE_STATUS_COLORS } from '../alerts/format';
import { formatShanghaiTimeParts, formatTimestamp } from '../utils/format';
import { isOtherSankeyNode, SANKEY_OTHER_LABEL } from './links';

export const STATUS_ORDER = ['open', 'acknowledged', 'closed', 'false_positive'] as const;

const STATUS_META: Record<AlertStateStatus, { label: string; color: string }> = {
	open: { label: '待处理', color: TRIAGE_STATUS_COLORS.open },
	acknowledged: { label: '已确认', color: TRIAGE_STATUS_COLORS.acknowledged },
	closed: { label: '已关闭', color: TRIAGE_STATUS_COLORS.closed },
	false_positive: { label: '误报', color: TRIAGE_STATUS_COLORS.false_positive }
};

export interface StatusSegment {
	status: string;
	label: string;
	color: string;
	count: number;
	ratio: number;
}

export interface WorkbenchSummary {
	handled: number;
	handledRate: number;
	segments: StatusSegment[];
}

/** Ordered triage status breakdown plus handled count/rate (0 on a legal empty window). */
export function workbenchSummary(workbench: DashboardWorkbench): WorkbenchSummary {
	const counts = new Map<string, number>();
	for (const item of workbench.status_counts) {
		counts.set(item.status, item.count);
	}
	const total = Number.isFinite(workbench.total_alerts) ? workbench.total_alerts : 0;
	const segments = STATUS_ORDER.map((status) => {
		const meta = STATUS_META[status];
		const count = counts.get(status) ?? 0;
		const ratio = total > 0 ? Math.min(1, Math.max(0, count / total)) : 0;
		return { status, label: meta.label, color: meta.color, count, ratio };
	});
	const handled = (counts.get('acknowledged') ?? 0) +
		(counts.get('closed') ?? 0) +
		(counts.get('false_positive') ?? 0);
	const handledRate = total > 0 ? Math.min(1, Math.max(0, handled / total)) : 0;
	return { handled, handledRate, segments };
}

/** Timestamp for dashboard tables/info bars in Beijing time; missing or bad values show an em dash. */
export function formatDashboardTime(iso: string | null | undefined): string {
	if (!iso) return '—';
	return formatTimestamp(iso);
}

const BUCKET_LABELS: Record<number, string> = {
	60: '1 分钟',
	300: '5 分钟',
	900: '15 分钟',
	3600: '1 小时',
	21600: '6 小时',
	86400: '1 天',
	604800: '1 周'
};

/** Chinese granularity label for `window.bucket_seconds`. */
export function bucketLabel(seconds: number): string {
	return BUCKET_LABELS[seconds] ?? `${seconds} 秒`;
}

/**
 * Short axis label for a `TrendPoint.bucket`, chosen from the bucket width so
 * 24h views show clock times and multi-day views show calendar dates. All
 * components are computed in Beijing time (Asia/Shanghai, UTC+8).
 */
export function formatBucketAxis(iso: string, bucketSeconds: number): string {
	const parts = formatShanghaiTimeParts(iso);
	if (!parts) return iso || '—';
	const { year, month, day, hour, minute } = parts;
	if (bucketSeconds < 3600) return `${hour}:${minute}`;
	if (bucketSeconds < 86400) return `${month}-${day} ${hour}:${minute}`;
	if (bucketSeconds < 604800) return `${month}-${day}`;
	return `${year}-${month}-${day}`;
}

/** `0.0..=1.0` share/rate as a percentage with one decimal by default. */
export function formatPercent(rate: number | null | undefined, digits = 1): string {
	if (rate === null || rate === undefined || !Number.isFinite(rate)) return '—';
	return `${(rate * 100).toFixed(digits)}%`;
}

/** Period-over-period change; `null` (no previous-window alerts) renders as an em dash. */
export function formatChangeRate(rate: number | null | undefined): string {
	if (rate === null || rate === undefined || !Number.isFinite(rate)) return '—';
	const pct = rate * 100;
	const safe = Math.abs(pct) < 0.05 ? 0 : pct;
	const sign = safe > 0 ? '+' : '';
	return `${sign}${safe.toFixed(1)}%`;
}

export type ChangeTone = 'up' | 'down' | 'flat' | 'unknown';

export function changeRateTone(rate: number | null | undefined): ChangeTone {
	if (rate === null || rate === undefined || !Number.isFinite(rate)) return 'unknown';
	if (rate > 0) return 'up';
	if (rate < 0) return 'down';
	return 'flat';
}

export function changeRateClass(rate: number | null | undefined): string {
	switch (changeRateTone(rate)) {
		case 'up':
			return 'text-danger';
		case 'down':
			return 'text-ok';
		case 'flat':
			return 'text-ink-3';
		default:
			return 'text-ink-4';
	}
}

/** Backend sends the empty string for unmatched destinations; show the agreed label. */
export function formatAssetGroup(group: string | null | undefined): string {
	const trimmed = (group ?? '').trim();
	return trimmed || '未分组';
}

/** `ip:port`, bracketing bare IPv6 addresses so host and port stay unambiguous. */
export function formatHostPort(ip: string, port: number | string): string {
	const host = (ip ?? '').trim();
	const wrapped = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
	return `${wrapped}:${port}`;
}

export function sankeyNodeDisplayLabel(
	node: Pick<SankeyNode, 'kind' | 'label' | 'id'>
): string {
	const label = (node.label ?? '').trim();
	if (isOtherSankeyNode(node)) return label || SANKEY_OTHER_LABEL;
	if (node.kind === 'asset_group' && (!label || label === '__ungrouped__')) {
		return '未分组';
	}
	if (node.kind === 'event_type') {
		return eventTypeLabel(label);
	}
	return label || node.id;
}
