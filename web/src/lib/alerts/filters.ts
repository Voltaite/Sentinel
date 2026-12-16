import type { AlertFilterQuery, AlertItem } from '../api/client';
import { alertKey } from './format';

/** Filter model mirrored 1:1 in the URL query string with the backend's names. */
export interface AlertFilters {
	q: string;
	from: string;
	to: string;
	sensor_id: string;
	signature_id: string;
	severity: number[];
	event_type: string;
	asset: string;
}

export function emptyAlertFilters(): AlertFilters {
	return {
		q: '',
		from: '',
		to: '',
		sensor_id: '',
		signature_id: '',
		severity: [],
		event_type: '',
		asset: ''
	};
}

export function cloneAlertFilters(filters: AlertFilters): AlertFilters {
	return {
		...filters,
		severity: [...filters.severity]
	};
}

function cleanText(value: string | null | undefined): string {
	return (value ?? '').trim();
}

function parseSeverityList(raw: string | null | undefined): number[] {
	const values = new Set<number>();
	for (const token of (raw ?? '').split(',')) {
		const trimmed = token.trim();
		if (!trimmed || !/^\d+$/.test(trimmed)) continue;
		const value = Number(trimmed);
		if (Number.isInteger(value) && value >= 0 && value <= 255) values.add(value);
	}
	return [...values].sort((a, b) => a - b);
}

export function normalizeAlertFilters(filters: AlertFilters): AlertFilters {
	return {
		q: cleanText(filters.q),
		from: cleanText(filters.from),
		to: cleanText(filters.to),
		sensor_id: cleanText(filters.sensor_id),
		signature_id: cleanText(filters.signature_id),
		severity: parseSeverityList(filters.severity.join(',')),
		event_type: cleanText(filters.event_type),
		asset: cleanText(filters.asset)
	};
}

export function parseAlertFilters(input: URLSearchParams | string): AlertFilters {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	return normalizeAlertFilters({
		q: params.get('q') ?? '',
		from: params.get('from') ?? '',
		to: params.get('to') ?? '',
		sensor_id: params.get('sensor_id') ?? '',
		signature_id: params.get('signature_id') ?? '',
		severity: parseSeverityList(params.get('severity')),
		event_type: params.get('event_type') ?? '',
		asset: params.get('asset') ?? ''
	});
}

/** Visible filter state → URL query params (only non-empty, backend names). */
export function serializeAlertFilters(filters: AlertFilters): URLSearchParams {
	const params = new URLSearchParams();
	const entries: Array<[string, string]> = [
		['q', cleanText(filters.q)],
		['from', cleanText(filters.from)],
		['to', cleanText(filters.to)],
		['sensor_id', cleanText(filters.sensor_id)],
		['signature_id', cleanText(filters.signature_id)],
		['severity', parseSeverityList(filters.severity.join(',')).join(',')],
		['event_type', cleanText(filters.event_type)],
		['asset', cleanText(filters.asset)]
	];
	for (const [key, value] of entries) {
		if (value) params.set(key, value);
	}
	return params;
}

/** Visible filter state → `GET /api/v1/alerts` query parameters. */
export function buildAlertListQuery(filters: AlertFilters): AlertFilterQuery {
	const params = serializeAlertFilters(filters);
	const query: AlertFilterQuery = {};
	const from = params.get('from');
	const to = params.get('to');
	const sensorId = params.get('sensor_id');
	const signatureId = params.get('signature_id');
	const severity = params.get('severity');
	const eventType = params.get('event_type');
	const asset = params.get('asset');
	const q = params.get('q');
	if (from) query.from = from;
	if (to) query.to = to;
	if (sensorId) query.sensor_id = sensorId;
	if (signatureId) query.signature_id = signatureId;
	if (severity) query.severity = severity;
	if (eventType) query.event_type = eventType;
	if (asset) query.asset = asset;
	if (q) query.q = q;
	return query;
}

export function hasActiveFilters(filters: AlertFilters): boolean {
	return serializeAlertFilters(filters).toString().length > 0;
}

/** Number of active backend filters; `q` is shown separately because the backend ignores it. */
export function activeFilterCount(filters: AlertFilters): number {
	return [...serializeAlertFilters(filters).keys()].filter((key) => key !== 'q').length;
}

/** Canonical comparison of two filter sets (order/spacing/severity order insensitive). */
export function filtersEqual(left: AlertFilters, right: AlertFilters): boolean {
	return serializeAlertFilters(left).toString() === serializeAlertFilters(right).toString();
}

/**
 * Whether a URL query should replace the current filter state. On the initial
 * pass it always applies; afterwards equal filters (for example our own
 * SvelteKit `replaceState` write) are skipped to avoid a reload loop.
 */
export function shouldApplyUrlFilters(
	next: AlertFilters,
	current: AlertFilters,
	initialized: boolean
): boolean {
	return !initialized || !filtersEqual(next, current);
}

/** Drop pending SSE alerts that the refreshed list already contains. */
export function reconcilePendingAlerts(
	pending: AlertItem[],
	visible: AlertItem[]
): AlertItem[] {
	if (pending.length === 0) return pending;
	const visibleKeys = new Set(visible.map(alertKey));
	return pending.filter((item) => !visibleKeys.has(alertKey(item)));
}

const RFC3339_RE =
	/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$/;

/**
 * Strict RFC 3339 parse with a time and timezone, matching the backend's
 * `DateTime::parse_from_rfc3339`. Date.parse alone would accept date-only
 * strings and local times without an offset, which the backend rejects.
 */
export function parseRfc3339Ms(value: string): number | null {
	const trimmed = value.trim();
	if (!RFC3339_RE.test(trimmed)) return null;
	const parts = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})/.exec(trimmed);
	if (!parts) return null;
	const year = Number(parts[1]);
	const month = Number(parts[2]);
	const day = Number(parts[3]);
	const hours = Number(parts[4]);
	const minutes = Number(parts[5]);
	const seconds = Number(parts[6]);
	if (month < 1 || month > 12 || hours > 23 || minutes > 59 || seconds > 59) return null;
	const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
	if (day < 1 || day > daysInMonth) return null;
	const offset = /([+-])(\d{2}):(\d{2})$/.exec(trimmed);
	if (offset) {
		const offsetHours = Number(offset[2]);
		const offsetMinutes = Number(offset[3]);
		if (offsetHours > 23 || offsetMinutes > 59) return null;
	}
	const ms = Date.parse(trimmed);
	return Number.isNaN(ms) ? null : ms;
}

function splitList(raw: string): string[] {
	return raw
		.split(',')
		.map((value) => value.trim())
		.filter((value) => value.length > 0);
}

const MAX_FILTER_VALUES = 100;
const U32_MAX = 4_294_967_295;

/** Client-side mirror of the backend's 400 checks so bad input isn't sent. */
export function validateAlertFilters(filters: AlertFilters): string | null {
	const fromRaw = cleanText(filters.from);
	const toRaw = cleanText(filters.to);
	let fromMs: number | null = null;
	let toMs: number | null = null;
	if (fromRaw) {
		fromMs = parseRfc3339Ms(fromRaw);
		if (fromMs === null) {
			return '开始时间需为 RFC 3339 时间（包含时刻与时区，如 2026-12-16T00:00:00Z）';
		}
	}
	if (toRaw) {
		toMs = parseRfc3339Ms(toRaw);
		if (toMs === null) {
			return '结束时间需为 RFC 3339 时间（包含时刻与时区，如 2026-12-16T00:00:00Z）';
		}
	}
	if (fromMs !== null && toMs !== null && fromMs >= toMs) {
		return '开始时间必须早于结束时间';
	}

	const signatureRaw = cleanText(filters.signature_id);
	if (signatureRaw) {
		const tokens = splitList(signatureRaw);
		if (tokens.length === 0) return '签名 ID 不能为空';
		if (tokens.length > MAX_FILTER_VALUES) return `签名 ID 最多 ${MAX_FILTER_VALUES} 个`;
		for (const token of tokens) {
			if (!/^\d+$/.test(token)) return '签名 ID 需为逗号分隔的整数';
			const value = Number(token);
			if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
				return '签名 ID 超出 32 位无符号整数范围';
			}
		}
	}

	if (filters.severity.length > MAX_FILTER_VALUES) {
		return `严重级别最多 ${MAX_FILTER_VALUES} 个`;
	}
	if (filters.severity.some((value) => !Number.isInteger(value) || value < 0 || value > 255)) {
		return '严重级别需为 0-255 的整数';
	}

	const eventTypeRaw = cleanText(filters.event_type);
	if (eventTypeRaw) {
		const tokens = splitList(eventTypeRaw);
		if (tokens.length === 0) return '事件类型不能为空';
		if (tokens.length > MAX_FILTER_VALUES) return `事件类型最多 ${MAX_FILTER_VALUES} 个`;
	}

	const assetRaw = cleanText(filters.asset);
	if (assetRaw) {
		const tokens = splitList(assetRaw);
		if (tokens.length === 0) return '资产筛选不能为空';
		if (tokens.length > MAX_FILTER_VALUES) return `资产筛选最多 ${MAX_FILTER_VALUES} 个`;
	}

	return null;
}

/**
 * Whether one alert matches the active filters. Used only for the SSE
 * "N 条新告警" counter; the backend remains the source of truth. `q` is
 * ignored exactly like the backend does.
 */
export function matchesAlertFilters(alert: AlertItem, filters: AlertFilters): boolean {
	const sensorId = cleanText(filters.sensor_id);
	if (sensorId && alert.sensor_id !== sensorId) return false;

	if (filters.severity.length > 0 && !filters.severity.includes(alert.severity)) return false;

	const signatureTokens = splitList(filters.signature_id);
	if (signatureTokens.length > 0) {
		const ids = new Set(
			signatureTokens.map((token) => Number(token)).filter((value) => Number.isFinite(value))
		);
		if (!ids.has(alert.signature_id)) return false;
	}

	const eventTokens = splitList(filters.event_type);
	if (eventTokens.length > 0 && !eventTokens.includes(alert.event_type)) return false;

	const assetTokens = splitList(filters.asset);
	if (
		assetTokens.length > 0 &&
		!assetTokens.includes(alert.src_asset) &&
		!assetTokens.includes(alert.dst_asset)
	) {
		return false;
	}

	const alertMs = Date.parse(alert.ts);
	if (!Number.isNaN(alertMs)) {
		const fromRaw = cleanText(filters.from);
		const fromMs = fromRaw ? parseRfc3339Ms(fromRaw) : null;
		if (fromMs !== null && alertMs < fromMs) return false;
		const toRaw = cleanText(filters.to);
		const toMs = toRaw ? parseRfc3339Ms(toRaw) : null;
		if (toMs !== null && alertMs >= toMs) return false;
	}
	return true;
}

/**
 * Validate a raw URL query string before parsing, including malformed tokens
 * that parsing would otherwise drop silently (such as `severity=abc`).
 */
export function validateAlertQueryString(input: URLSearchParams | string): string | null {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	const severityRaw = params.get('severity');
	if (severityRaw !== null) {
		if (!severityRaw.trim()) return '严重级别不能为空';
		for (const token of severityRaw.split(',')) {
			const trimmed = token.trim();
			if (!trimmed || !/^\d+$/.test(trimmed)) {
				return '严重级别需为 0-255 的整数（逗号分隔）';
			}
			const value = Number(trimmed);
			if (!Number.isInteger(value) || value < 0 || value > 255) {
				return '严重级别需为 0-255 的整数（逗号分隔）';
			}
		}
	}
	return validateAlertFilters(parseAlertFilters(params));
}

export function countMatchingAlerts(alerts: AlertItem[], filters: AlertFilters): number {
	let count = 0;
	for (const alert of alerts) {
		if (matchesAlertFilters(alert, filters)) count += 1;
	}
	return count;
}

/** RFC 3339 → value for `<input type="datetime-local" step="1">` (local time). */
export function rfc3339ToLocalInput(value: string): string {
	if (!value) return '';
	const date = new Date(value);
	if (Number.isNaN(date.getTime())) return '';
	const pad = (part: number) => String(part).padStart(2, '0');
	return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
		date.getHours()
	)}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** `<input type="datetime-local">` value (local time) → RFC 3339 UTC. */
export function localInputToRfc3339(value: string): string {
	if (!value) return '';
	const date = new Date(value);
	if (Number.isNaN(date.getTime())) return '';
	return date.toISOString();
}

/** Start bound for a relative preset; the end stays open ("now"). */
export function presetFrom(hours: number, now = Date.now()): string {
	return new Date(now - hours * 3_600_000).toISOString();
}
