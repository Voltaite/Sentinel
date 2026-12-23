import type { AlertItem } from '../api/client';
import { screenSignatureText, screenTypeLabel } from './format';
import { countryGeo, countryNameZh } from '../geo/country';

export const DEFAULT_MAX_ALERTS = 300;
export const DEFAULT_MAX_ARCS = 12;
export const DEFAULT_MAX_SNAPSHOT_ALERTS = 50;
export const DEFAULT_TREND_WINDOW_MS = 60 * 60 * 1000;
export const DEFAULT_TREND_BUCKETS = 12;

/** Page-friendly alert summary derived from the API alert rows. */
export interface ScreenAlert {
	id: string;
	/** Event time in epoch milliseconds; 0 when the source timestamp is invalid. */
	ts: number;
	severity: number;
	srcIp: string;
	destIp: string;
	/** Uppercased ISO alpha-2 code, or '' when missing/unknown. */
	srcCountry: string;
	/** Uppercased ISO alpha-2 code, or '' when missing/unknown. */
	dstCountry: string;
	signature: string;
	signatureZh: string;
	/** Debranded customer-facing signature text; never blank. */
	signatureText: string;
	categoryZh: string;
	eventType: string;
}

type UnknownRecord = Record<string, unknown>;

function asRecord(value: unknown): UnknownRecord {
	return value && typeof value === 'object' ? (value as UnknownRecord) : {};
}

function readString(value: unknown): string {
	if (typeof value === 'string') return value.trim();
	if (typeof value === 'number' && Number.isFinite(value)) return String(value);
	return '';
}

function readNumber(value: unknown): number | null {
	if (typeof value === 'number') return Number.isFinite(value) ? value : null;
	if (typeof value === 'string' && value.trim()) {
		const parsed = Number(value);
		return Number.isFinite(parsed) ? parsed : null;
	}
	return null;
}

/** Accept ISO strings (microsecond precision allowed), epoch seconds or epoch ms. */
function readTimestamp(value: unknown): number {
	if (typeof value === 'number') return normalizeEpoch(value);
	if (typeof value === 'string') {
		const text = value.trim();
		if (!text) return 0;
		if (/^\d+(?:\.\d+)?$/.test(text)) return normalizeEpoch(Number(text));
		const parsed = Date.parse(text);
		return Number.isFinite(parsed) ? parsed : 0;
	}
	return 0;
}

function normalizeEpoch(value: number): number {
	if (!Number.isFinite(value) || value <= 0) return 0;
	return Math.abs(value) < 1e12 ? Math.round(value * 1000) : Math.round(value);
}

function normalizeCountry(value: unknown): string {
	const code = readString(value).toUpperCase();
	return code && countryGeo(code) ? code : '';
}

/**
 * Convert a raw alert row into a tolerant screen summary. Missing fields,
 * nulls, invalid timestamps and unknown countries never throw.
 */
export function toScreenAlert(alert: AlertItem | Record<string, unknown>): ScreenAlert {
	const raw = asRecord(alert);
	const ts = readTimestamp(raw.ts);
	const srcIp = readString(raw.src_ip ?? raw.srcIp);
	const destIp = readString(raw.dest_ip ?? raw.destIp);
	const srcCountry = normalizeCountry(raw.src_country ?? raw.srcCountry);
	const dstCountry = normalizeCountry(raw.dst_country ?? raw.dstCountry);
	const signature = readString(raw.signature);
	const signatureZh = readString(raw.signature_zh ?? raw.signatureZh);
	const categoryZh = readString(raw.category_zh ?? raw.categoryZh);
	const eventType = readString(raw.event_type ?? raw.eventType);
	const severityRaw = readNumber(raw.severity);
	const severity = severityRaw === null ? 0 : Math.trunc(severityRaw);
	const signatureText = screenSignatureText({ signature, signatureZh });
	const id =
		readString(raw.alert_id ?? raw.id) ||
		`${ts}:${srcIp}>${destIp}:${signatureZh || signatureText}`;
	return {
		id,
		ts,
		severity,
		srcIp,
		destIp,
		srcCountry,
		dstCountry,
		signature,
		signatureZh,
		signatureText,
		categoryZh,
		eventType
	};
}

function compareAlertsNewestFirst(a: ScreenAlert, b: ScreenAlert): number {
	if (b.ts !== a.ts) return b.ts - a.ts;
	if (a.id === b.id) return 0;
	return a.id < b.id ? -1 : 1;
}

/**
 * Merge alerts by id (incoming wins on duplicates), sort newest first and
 * keep at most `max` (default 300).
 */
export function mergeScreenAlerts(
	existing: ScreenAlert[],
	incoming: ScreenAlert[],
	max: number = DEFAULT_MAX_ALERTS
): ScreenAlert[] {
	const limit =
		Number.isFinite(max) && max >= 0 ? Math.floor(max) : DEFAULT_MAX_ALERTS;
	const byId = new Map<string, ScreenAlert>();
	for (const alert of existing) byId.set(alert.id, alert);
	for (const alert of incoming) byId.set(alert.id, alert);
	return [...byId.values()].sort(compareAlertsNewestFirst).slice(0, limit);
}

/** One weighted source→destination country arc; `from`/`to` are [lat, lng]. */
export interface ScreenArc {
	src: string;
	dst: string;
	srcName: string;
	dstName: string;
	from: [number, number];
	to: [number, number];
	weight: number;
	progress?: number;
}

/** Aggregate alerts into country-pair arcs, sorted by weight desc (max 12). */
export function buildArcs(
	alerts: readonly ScreenAlert[],
	max: number = DEFAULT_MAX_ARCS
): ScreenArc[] {
	const limit =
		Number.isFinite(max) && max >= 0 ? Math.floor(max) : DEFAULT_MAX_ARCS;
	if (limit === 0) return [];
	const pairs = new Map<string, ScreenArc>();
	for (const alert of alerts) {
		const srcGeo = countryGeo(alert.srcCountry);
		const dstGeo = countryGeo(alert.dstCountry);
		if (!srcGeo || !dstGeo || srcGeo.code === dstGeo.code) continue;
		const key = `${srcGeo.code}>${dstGeo.code}`;
		const current = pairs.get(key);
		if (current) {
			current.weight += 1;
		} else {
			pairs.set(key, {
				src: srcGeo.code,
				dst: dstGeo.code,
				srcName: srcGeo.nameZh,
				dstName: dstGeo.nameZh,
				from: [srcGeo.lat, srcGeo.lng],
				to: [dstGeo.lat, dstGeo.lng],
				weight: 1
			});
		}
	}
	return [...pairs.values()]
		.sort((a, b) => {
			if (b.weight !== a.weight) return b.weight - a.weight;
			if (a.src !== b.src) return a.src < b.src ? -1 : 1;
			if (a.dst !== b.dst) return a.dst < b.dst ? -1 : 1;
			return 0;
		})
		.slice(0, limit);
}

export interface ScreenMarker {
	code: string;
	nameZh: string;
	location: [number, number];
	role: 'source' | 'target' | 'both';
	/** Number of alerts touching this country as source or destination (once per alert). */
	count: number;
}

/** Countries involved as source or destination, deduplicated with role/count. */
export function buildMarkers(alerts: readonly ScreenAlert[]): ScreenMarker[] {
	const entries = new Map<
		string,
		{ code: string; nameZh: string; location: [number, number]; source: boolean; target: boolean; count: number }
	>();
	for (const alert of alerts) {
		const srcGeo = countryGeo(alert.srcCountry);
		const dstGeo = countryGeo(alert.dstCountry);
		if (srcGeo) {
			const entry = entries.get(srcGeo.code) ?? {
				code: srcGeo.code,
				nameZh: srcGeo.nameZh,
				location: [srcGeo.lat, srcGeo.lng] as [number, number],
				source: false,
				target: false,
				count: 0
			};
			entry.source = true;
			entries.set(srcGeo.code, entry);
		}
		if (dstGeo) {
			const entry = entries.get(dstGeo.code) ?? {
				code: dstGeo.code,
				nameZh: dstGeo.nameZh,
				location: [dstGeo.lat, dstGeo.lng] as [number, number],
				source: false,
				target: false,
				count: 0
			};
			entry.target = true;
			entries.set(dstGeo.code, entry);
		}
		const touched = new Set<string>();
		if (srcGeo) touched.add(srcGeo.code);
		if (dstGeo) touched.add(dstGeo.code);
		for (const code of touched) {
			const entry = entries.get(code);
			if (entry) entry.count += 1;
		}
	}
	return [...entries.values()]
		.map((entry) => ({
			code: entry.code,
			nameZh: entry.nameZh,
			location: entry.location,
			role: entry.source && entry.target ? ('both' as const) : entry.source ? ('source' as const) : ('target' as const),
			count: entry.count
		}))
		.sort((a, b) => {
			if (b.count !== a.count) return b.count - a.count;
			if (a.code === b.code) return 0;
			return a.code < b.code ? -1 : 1;
		});
}

export interface TrendBucket {
	startMs: number;
	endMs: number;
	count: number;
	high: number;
}

export interface TrendOptions {
	windowMs?: number;
	buckets?: number;
}

/**
 * Bucket alerts into the trailing `windowMs` ending at `nowMs` (default: last
 * 60 minutes split into 12 buckets). Timestamps exactly at `nowMs` land in the
 * last bucket; timestamps outside the window are ignored.
 */
export function buildTrend(
	alerts: readonly ScreenAlert[],
	nowMs: number = Date.now(),
	options: TrendOptions = {}
): TrendBucket[] {
	const rawWindow = options.windowMs ?? DEFAULT_TREND_WINDOW_MS;
	const windowMs =
		Number.isFinite(rawWindow) && rawWindow > 0 ? rawWindow : DEFAULT_TREND_WINDOW_MS;
	const rawBuckets = options.buckets ?? DEFAULT_TREND_BUCKETS;
	const bucketCount =
		Number.isFinite(rawBuckets) && rawBuckets >= 1 ? Math.floor(rawBuckets) : DEFAULT_TREND_BUCKETS;
	const end = Number.isFinite(nowMs) ? nowMs : Date.now();
	const start = end - windowMs;
	const bucketMs = windowMs / bucketCount;
	const buckets: TrendBucket[] = Array.from({ length: bucketCount }, (_, index) => ({
		startMs: start + index * bucketMs,
		endMs: index === bucketCount - 1 ? end : start + (index + 1) * bucketMs,
		count: 0,
		high: 0
	}));
	for (const alert of alerts) {
		if (!Number.isFinite(alert.ts)) continue;
		if (alert.ts < start || alert.ts > end) continue;
		const rawIndex = Math.floor((alert.ts - start) / bucketMs);
		const index = Math.min(bucketCount - 1, Math.max(0, rawIndex));
		const bucket = buckets[index];
		bucket.count += 1;
		if (alert.severity === 1) bucket.high += 1;
	}
	return buckets;
}

export interface ScreenStats {
	total: number;
	high: number;
	sourceCountries: number;
	targetCountries: number;
}

export interface TopSource {
	code: string;
	nameZh: string;
	count: number;
	share: number;
}

export interface TypeDistributionItem {
	label: string;
	count: number;
	share: number;
}

export interface ScreenView {
	stats: ScreenStats;
	topSources: TopSource[];
	typeDistribution: TypeDistributionItem[];
	alerts: ScreenAlert[];
	arcs: ScreenArc[];
	markers: ScreenMarker[];
}

export interface ScreenSnapshot extends ScreenView {
	trend: TrendBucket[];
}

function sourceCountryCounts(alerts: readonly ScreenAlert[]): Map<string, number> {
	const counts = new Map<string, number>();
	for (const alert of alerts) {
		const geo = countryGeo(alert.srcCountry);
		if (!geo) continue;
		counts.set(geo.code, (counts.get(geo.code) ?? 0) + 1);
	}
	return counts;
}

/**
 * Build the time-independent screen view from the loaded alerts only: stats,
 * top source countries, type distribution, newest 50 alerts, arcs and markers.
 * Keeping it separate lets the page recompute only when alerts change instead
 * of on every clock tick.
 */
export function buildScreenView(alerts: ScreenAlert[]): ScreenView {
	const total = alerts.length;
	let high = 0;
	const sourceCodes = new Set<string>();
	const targetCodes = new Set<string>();
	for (const alert of alerts) {
		if (alert.severity === 1) high += 1;
		const srcGeo = countryGeo(alert.srcCountry);
		if (srcGeo) sourceCodes.add(srcGeo.code);
		const dstGeo = countryGeo(alert.dstCountry);
		if (dstGeo) targetCodes.add(dstGeo.code);
	}

	const topSources: TopSource[] = [...sourceCountryCounts(alerts).entries()]
		.map(([code, count]) => ({
			code,
			nameZh: countryNameZh(code),
			count,
			share: total > 0 ? count / total : 0
		}))
		.sort((a, b) => {
			if (b.count !== a.count) return b.count - a.count;
			if (a.code === b.code) return 0;
			return a.code < b.code ? -1 : 1;
		})
		.slice(0, 5);

	const typeCounts = new Map<string, number>();
	for (const alert of alerts) {
		const label = screenTypeLabel(alert);
		typeCounts.set(label, (typeCounts.get(label) ?? 0) + 1);
	}
	const typeDistribution: TypeDistributionItem[] = [...typeCounts.entries()]
		.map(([label, count]) => ({
			label,
			count,
			share: total > 0 ? count / total : 0
		}))
		.sort((a, b) => {
			if (b.count !== a.count) return b.count - a.count;
			if (a.label === b.label) return 0;
			return a.label < b.label ? -1 : 1;
		})
		.slice(0, 6);

	return {
		stats: {
			total,
			high,
			sourceCountries: sourceCodes.size,
			targetCountries: targetCodes.size
		},
		topSources,
		typeDistribution,
		alerts: [...alerts].sort(compareAlertsNewestFirst).slice(0, DEFAULT_MAX_SNAPSHOT_ALERTS),
		arcs: buildArcs(alerts),
		markers: buildMarkers(alerts)
	};
}

/**
 * Build the full screen snapshot: the time-independent view plus the trailing
 * 60-minute trend ending at `nowMs`.
 */
export function buildSnapshot(
	alerts: ScreenAlert[],
	nowMs: number = Date.now()
): ScreenSnapshot {
	return {
		...buildScreenView(alerts),
		trend: buildTrend(alerts, nowMs)
	};
}
