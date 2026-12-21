import type { Overview, OverviewTrendPoint } from '../api/client';
import { formatBytes } from '../alerts/format';
import { formatNumber } from '../utils/format';
import { formatShanghaiShort, SEVERITY_ROW_LABELS } from './format';

export type TimelineTrafficPoint = Overview['traffic']['trend'][number];

/** Data the overview header passes to the timeline strip. */
export interface OverviewTimelineData {
	alertsTrend: readonly OverviewTrendPoint[];
	trafficTrend: readonly TimelineTrafficPoint[];
	bucketSeconds: number;
	from?: string | null;
	to?: string | null;
}

/** SVG layout shared by the component and its tests. */
export const TIMELINE_VIEWBOX_WIDTH = 1000;
export const TIMELINE_VIEWBOX_HEIGHT = 40;
export const TIMELINE_ALERT_BASELINE_Y = 22;
export const TIMELINE_TRAFFIC_BASELINE_Y = 30;
export const TIMELINE_ALERT_MAX_HEIGHT = 22;
export const TIMELINE_ALERT_MIN_HEIGHT = 2;
export const TIMELINE_TRAFFIC_MAX_HEIGHT = 6;
export const TIMELINE_TRAFFIC_MIN_HEIGHT = 1;
export const TIMELINE_MAX_BUCKETS = 60;
export const TIMELINE_MAX_TICKS = 400;

const SEVERITIES = [1, 2, 3, 4] as const;
type Severity = (typeof SEVERITIES)[number];
export type TimelineAlertSeverity = Severity | 'other';

export interface TimelineAlertSegment {
	severity: TimelineAlertSeverity;
	count: number;
	height: number;
	y: number;
}

export interface TimelineBucket {
	index: number;
	gridStartMs: number;
	startMs: number;
	endMs: number;
	leftPct: number;
	widthPct: number;
	alertTotal: number;
	severityCounts: [number, number, number, number];
	unknownCount: number;
	alertHeight: number;
	alertSegments: TimelineAlertSegment[];
	flows: number;
	bytes: number;
	trafficHeight: number;
}

export interface TimelineAxisTick {
	position: number;
	major: boolean;
	epochMs: number;
}

export interface TimelineTooltipSeverityRow {
	severity: TimelineAlertSeverity;
	label: string;
	count: number;
	countLabel: string;
}

export interface TimelineTooltip {
	range: string;
	alertTotal: number;
	alertTotalLabel: string;
	severities: TimelineTooltipSeverityRow[];
	other: TimelineTooltipSeverityRow | null;
	flows: number;
	flowsLabel: string;
	bytes: number;
	bytesLabel: string;
}

const ISO_INSTANT_RE =
	/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})$/;

function parseInstant(value: string | null | undefined): number | null {
	if (typeof value !== 'string') return null;
	const text = value.trim();
	if (!ISO_INSTANT_RE.test(text)) return null;
	// Backend timestamps carry microseconds; JS Date only needs milliseconds.
	const normalized = text.replace(/\.(\d+)/, (_, digits: string) => `.${(digits + '000').slice(0, 3)}`);
	const ms = new Date(normalized).getTime();
	return Number.isFinite(ms) ? ms : null;
}

function safeCount(value: number | undefined | null): number {
	return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
}

function shanghaiShort(ms: number): string {
	return formatShanghaiShort(new Date(ms).toISOString());
}

function normalizeSeverities(values: readonly number[] | undefined | null): [number, number, number, number] {
	return [
		safeCount(values?.[0]),
		safeCount(values?.[1]),
		safeCount(values?.[2]),
		safeCount(values?.[3])
	];
}

function validBucketMs(bucketSeconds: number | null | undefined): number | null {
	if (typeof bucketSeconds !== 'number' || !Number.isFinite(bucketSeconds) || bucketSeconds <= 0) {
		return null;
	}
	return bucketSeconds * 1000;
}

interface BucketAccumulator {
	gridStartMs: number;
	alertTotal: number;
	severityCounts: [number, number, number, number];
	flows: number;
	bytes: number;
}

/**
 * Merge alert and traffic trend points into chronologically ordered buckets.
 *
 * Bucket labels are floored onto the epoch-aligned grid (`bucketMs`) so the
 * first point labelled `window.from` still lands in the right grid cell. Each
 * bucket's visible interval is clipped to `[from, to]` and expressed as
 * percentages of the window; leading/trailing partial buckets therefore keep
 * their real (smaller) width.
 */
export function buildTimelineBuckets(
	alertsTrend: readonly OverviewTrendPoint[] | null | undefined,
	trafficTrend: readonly TimelineTrafficPoint[] | null | undefined,
	from: string | null | undefined,
	to: string | null | undefined,
	bucketSeconds: number | null | undefined
): TimelineBucket[] {
	const bucketMs = validBucketMs(bucketSeconds);
	if (bucketMs === null) return [];

	const accumulated = new Map<number, BucketAccumulator>();
	const ensure = (gridStartMs: number): BucketAccumulator => {
		let entry = accumulated.get(gridStartMs);
		if (!entry) {
			entry = {
				gridStartMs,
				alertTotal: 0,
				severityCounts: [0, 0, 0, 0],
				flows: 0,
				bytes: 0
			};
			accumulated.set(gridStartMs, entry);
		}
		return entry;
	};

	for (const point of alertsTrend ?? []) {
		const parsed = parseInstant(point?.bucket);
		if (parsed === null) continue;
		const gridStartMs = Math.floor(parsed / bucketMs) * bucketMs;
		const entry = ensure(gridStartMs);
		const counts = normalizeSeverities(point.severity_counts);
		const stackedTotal = counts[0] + counts[1] + counts[2] + counts[3];
		const pointTotal = Math.max(safeCount(point.count), stackedTotal);
		entry.alertTotal += pointTotal;
		entry.severityCounts = [
			entry.severityCounts[0] + counts[0],
			entry.severityCounts[1] + counts[1],
			entry.severityCounts[2] + counts[2],
			entry.severityCounts[3] + counts[3]
		];
	}

	for (const point of trafficTrend ?? []) {
		const parsed = parseInstant(point?.bucket);
		if (parsed === null) continue;
		const gridStartMs = Math.floor(parsed / bucketMs) * bucketMs;
		const entry = ensure(gridStartMs);
		entry.flows += safeCount(point.flows);
		entry.bytes += safeCount(point.bytes);
	}

	const gridStarts = [...accumulated.keys()].sort((a, b) => a - b);
	if (gridStarts.length === 0) return [];

	const fromMs = parseInstant(from);
	const toMs = parseInstant(to);
	const hasWindow = fromMs !== null && toMs !== null && toMs > fromMs;

	let rangeStart: number;
	let rangeSpan: number;
	if (hasWindow) {
		rangeStart = fromMs;
		rangeSpan = toMs - fromMs;
	} else {
		rangeStart = gridStarts[0];
		const lastEnd = gridStarts[gridStarts.length - 1] + bucketMs;
		rangeSpan = lastEnd - rangeStart;
	}

	const visible: { entry: BucketAccumulator; startMs: number; endMs: number }[] = [];
	for (const gridStartMs of gridStarts) {
		const entry = accumulated.get(gridStartMs)!;
		const startMs = hasWindow ? Math.max(gridStartMs, fromMs) : gridStartMs;
		const endMs = hasWindow ? Math.min(gridStartMs + bucketMs, toMs) : gridStartMs + bucketMs;
		if (endMs <= startMs) continue;
		visible.push({ entry, startMs, endMs });
		if (visible.length > TIMELINE_MAX_BUCKETS) return [];
	}
	if (visible.length === 0) return [];

	let maxAlerts = 0;
	let maxFlows = 0;
	for (const { entry } of visible) {
		if (entry.alertTotal > maxAlerts) maxAlerts = entry.alertTotal;
		if (entry.flows > maxFlows) maxFlows = entry.flows;
	}

	return visible.map(({ entry, startMs, endMs }, index) => {
		const leftPct = rangeSpan > 0 ? ((startMs - rangeStart) / rangeSpan) * 100 : 0;
		const widthPct = rangeSpan > 0 ? ((endMs - startMs) / rangeSpan) * 100 : 0;
		const clampedLeft = Math.min(100, Math.max(0, leftPct));
		const clampedWidth = Math.min(100 - clampedLeft, Math.max(0, widthPct));

		const stackedTotal =
			entry.severityCounts[0] +
			entry.severityCounts[1] +
			entry.severityCounts[2] +
			entry.severityCounts[3];
		const unknownCount = Math.max(0, entry.alertTotal - stackedTotal);

		let alertHeight = 0;
		const alertSegments: TimelineAlertSegment[] = [];
		if (entry.alertTotal > 0 && maxAlerts > 0) {
			alertHeight = Math.max(
				TIMELINE_ALERT_MIN_HEIGHT,
				(entry.alertTotal / maxAlerts) * TIMELINE_ALERT_MAX_HEIGHT
			);
			const stack: { severity: TimelineAlertSeverity; count: number }[] = [];
			for (const severity of SEVERITIES) {
				const count = entry.severityCounts[severity - 1];
				if (count > 0) stack.push({ severity, count });
			}
			if (unknownCount > 0) stack.push({ severity: 'other', count: unknownCount });

			let cumulative = 0;
			stack.forEach((item, stackIndex) => {
				const remaining = alertHeight - cumulative;
				if (remaining <= 0) return;
				const height =
					stackIndex === stack.length - 1
						? remaining
						: (alertHeight * item.count) / entry.alertTotal;
				if (height <= 0) return;
				const y = TIMELINE_ALERT_BASELINE_Y - cumulative - height;
				alertSegments.push({ severity: item.severity, count: item.count, height, y });
				cumulative += height;
			});
		}

		let trafficHeight = 0;
		if (entry.flows > 0 && maxFlows > 0) {
			trafficHeight = Math.max(
				TIMELINE_TRAFFIC_MIN_HEIGHT,
				(entry.flows / maxFlows) * TIMELINE_TRAFFIC_MAX_HEIGHT
			);
		}

		return {
			index,
			gridStartMs: entry.gridStartMs,
			startMs,
			endMs,
			leftPct: clampedLeft,
			widthPct: clampedWidth,
			alertTotal: entry.alertTotal,
			severityCounts: entry.severityCounts,
			unknownCount,
			alertHeight,
			alertSegments,
			flows: entry.flows,
			bytes: entry.bytes,
			trafficHeight
		};
	});
}

/** True when there are no buckets or every bucket has zero alerts and traffic. */
export function timelineIsEmpty(buckets: readonly TimelineBucket[]): boolean {
	if (buckets.length === 0) return true;
	return buckets.every(
		(bucket) => bucket.alertTotal === 0 && bucket.flows === 0 && bucket.bytes === 0
	);
}

const TICK_STEPS: Record<number, { minorMs: number; majorMs: number }> = {
	300: { minorMs: 60_000, majorMs: 300_000 },
	3600: { minorMs: 1_800_000, majorMs: 3_600_000 },
	86400: { minorMs: 21_600_000, majorMs: 86_400_000 }
};

/**
 * Epoch-aligned ticks for a real window. 1h: 1m minor / 5m major; 24h: 30m /
 * 1h; 7d: 6h / 24h. Both window endpoints are always included and marked
 * major. Returns `[]` when the window is invalid or the step is unknown.
 */
export function buildTimelineTicks(
	from: string | null | undefined,
	to: string | null | undefined,
	bucketSeconds: number | null | undefined
): TimelineAxisTick[] {
	const fromMs = parseInstant(from);
	const toMs = parseInstant(to);
	if (
		fromMs === null ||
		toMs === null ||
		toMs <= fromMs ||
		typeof bucketSeconds !== 'number'
	) {
		return [];
	}
	const steps = TICK_STEPS[bucketSeconds];
	if (!steps) return [];
	const span = toMs - fromMs;
	const byTime = new Map<number, TimelineAxisTick>();
	const add = (epochMs: number, major: boolean): void => {
		const existing = byTime.get(epochMs);
		if (!existing) {
			byTime.set(epochMs, {
				position: ((epochMs - fromMs) / span) * TIMELINE_VIEWBOX_WIDTH,
				major,
				epochMs
			});
		} else if (major) {
			existing.major = true;
		}
	};
	add(fromMs, true);
	add(toMs, true);
	const firstGrid = Math.ceil(fromMs / steps.minorMs) * steps.minorMs;
	const gridCount =
		firstGrid <= toMs ? Math.floor((toMs - firstGrid) / steps.minorMs) + 1 : 0;
	if (gridCount + 2 > TIMELINE_MAX_TICKS) return [];
	for (let tickMs = firstGrid; tickMs <= toMs; tickMs += steps.minorMs) {
		add(tickMs, tickMs % steps.majorMs === 0);
	}
	return [...byTime.values()].sort((a, b) => a.epochMs - b.epochMs);
}

/** `MM-DD HH:mm – MM-DD HH:mm（北京时间）`. */
export function formatTimelineBucketRange(
	startMs: number,
	endMs: number
): string {
	return `${shanghaiShort(startMs)} – ${shanghaiShort(endMs)}（北京时间）`;
}

export function formatTimelineTooltip(bucket: TimelineBucket): TimelineTooltip {
	return {
		range: formatTimelineBucketRange(bucket.startMs, bucket.endMs),
		alertTotal: bucket.alertTotal,
		alertTotalLabel: formatNumber(bucket.alertTotal),
		severities: SEVERITIES.map((severity) => {
			const count = bucket.severityCounts[severity - 1];
			return {
				severity,
				label: SEVERITY_ROW_LABELS[severity],
				count,
				countLabel: formatNumber(count)
			};
		}),
		other:
			bucket.unknownCount > 0
				? {
						severity: 'other',
						label: '其他级别',
						count: bucket.unknownCount,
						countLabel: formatNumber(bucket.unknownCount)
					}
				: null,
		flows: bucket.flows,
		flowsLabel: formatNumber(bucket.flows),
		bytes: bucket.bytes,
		bytesLabel: formatBytes(bucket.bytes)
	};
}

/** Full Chinese description for a bucket button's aria-label. */
export function formatTimelineBucketAria(bucket: TimelineBucket): string {
	const range = formatTimelineBucketRange(bucket.startMs, bucket.endMs);
	const levels = SEVERITIES.map((severity) => {
		const count = bucket.severityCounts[severity - 1];
		return `${SEVERITY_ROW_LABELS[severity]} ${formatNumber(count)}`;
	});
	if (bucket.unknownCount > 0) {
		levels.push(`其他级别 ${formatNumber(bucket.unknownCount)}`);
	}
	return `${range}：告警 ${formatNumber(bucket.alertTotal)} 条（${levels.join('，')}）；流量 ${formatBytes(bucket.bytes)}（${formatNumber(bucket.flows)} 条流记录）`;
}

/**
 * Window-level sr-only summary in Beijing time. Distinguishes "no data" (no
 * buckets at all) from "all zero" (zero-filled buckets with no traffic).
 */
export function formatTimelineSummary(buckets: readonly TimelineBucket[]): string {
	if (buckets.length === 0) return '当前视图暂无时间分布数据';

	let totalAlerts = 0;
	let totalFlows = 0;
	let totalBytes = 0;
	let peakAlertValue = 0;
	let peakAlertBucket: TimelineBucket | null = null;
	let peakFlowValue = 0;
	let peakFlowBucket: TimelineBucket | null = null;
	let firstByteBucket: TimelineBucket | null = null;

	for (const bucket of buckets) {
		totalAlerts += bucket.alertTotal;
		totalFlows += bucket.flows;
		totalBytes += bucket.bytes;
		if (bucket.alertTotal > peakAlertValue) {
			peakAlertValue = bucket.alertTotal;
			peakAlertBucket = bucket;
		}
		if (bucket.flows > peakFlowValue) {
			peakFlowValue = bucket.flows;
			peakFlowBucket = bucket;
		}
		if (!firstByteBucket && bucket.bytes > 0) firstByteBucket = bucket;
	}

	const alertsText =
		totalAlerts > 0 && peakAlertBucket
			? `窗口内告警 ${formatNumber(totalAlerts)} 条，峰值在 ${shanghaiShort(peakAlertBucket.startMs)}（${formatNumber(peakAlertValue)} 条）`
			: '窗口内告警 0 条';

	const hasTraffic = totalFlows > 0 || totalBytes > 0;
	let trafficText = '无流量';
	if (hasTraffic) {
		const peakBucket = peakFlowBucket ?? firstByteBucket ?? buckets[0];
		trafficText = `流量 ${formatBytes(totalBytes)}（${formatNumber(totalFlows)} 条流记录），峰值在 ${shanghaiShort(peakBucket.startMs)}（${formatNumber(peakFlowValue)} 条流记录）`;
	}

	return `时间分布（北京时间）：${alertsText}；${trafficText}。`;
}
