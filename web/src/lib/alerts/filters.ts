import type { AlertFilterQuery, AlertItem } from '../api/client';
import {
	formatShanghaiDateTimeLocal,
	parseShanghaiDateTimeLocal
} from '../utils/format';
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
	asset_name: string;
	src_ip: string;
	dst_ip: string;
	cidr: string;
	dst_port: string;
	proto: string;
	asset_group: string;
	host_compromised: boolean;
	status: string;
}

export const TRIAGE_FILTER_VALUES = [
	'open',
	'acknowledged',
	'closed',
	'false_positive',
	'untriaged'
] as const;

export function emptyAlertFilters(): AlertFilters {
	return {
		q: '',
		from: '',
		to: '',
		sensor_id: '',
		signature_id: '',
		severity: [],
		event_type: '',
		asset: '',
		asset_name: '',
		src_ip: '',
		dst_ip: '',
		cidr: '',
		dst_port: '',
		proto: '',
		asset_group: '',
		host_compromised: false,
		status: ''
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

/** Maximum UTF-8 bytes of the `proto` filter value (backend limit). */
export const MAX_PROTO_BYTES = 64;
/** Maximum UTF-8 bytes of the `sensor_id` filter value (backend limit). */
export const MAX_SENSOR_ID_FILTER_BYTES = 256;
/** Maximum UTF-8 bytes of each `event_type` list value (backend limit). */
export const MAX_EVENT_TYPE_VALUE_BYTES = 128;
/** Maximum UTF-8 bytes of each `asset` list value (backend limit). */
export const MAX_ASSET_VALUE_BYTES = 1024;
/** Maximum UTF-8 bytes of the `asset_group` filter value (backend limit). */
export const MAX_ASSET_GROUP_BYTES = 256;
/** Maximum UTF-8 bytes of the single exact `asset_name` filter value. */
export const MAX_ASSET_NAME_FILTER_BYTES = 1024;

function parseIpv4Parts(value: string): number[] | null {
	const parts = value.split('.');
	if (parts.length !== 4) return null;
	const numbers: number[] = [];
	for (const part of parts) {
		if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
		const number = Number(part);
		if (!Number.isInteger(number) || number > 255) return null;
		numbers.push(number);
	}
	return numbers;
}

function parseIpv6Groups(value: string): number[] | null {
	if (!value.includes(':') || value.includes('%')) return null;
	let text = value.toLowerCase();
	if (text.includes('.')) {
		const lastColon = text.lastIndexOf(':');
		if (lastColon < 0) return null;
		const tail = parseIpv4Parts(text.slice(lastColon + 1));
		if (!tail) return null;
		const high = ((tail[0] << 8) | tail[1]).toString(16);
		const low = ((tail[2] << 8) | tail[3]).toString(16);
		text = `${text.slice(0, lastColon + 1)}${high}:${low}`;
	}
	if (text.includes(':::')) return null;
	const doubleColonCount = text.split('::').length - 1;
	if (doubleColonCount > 1) return null;
	const parseGroups = (part: string): number[] | null => {
		if (!part) return [];
		const tokens = part.split(':');
		const groups: number[] = [];
		for (const token of tokens) {
			if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
			groups.push(parseInt(token, 16));
		}
		return groups;
	};
	if (doubleColonCount === 1) {
		const [left, right] = text.split('::');
		if (left.startsWith(':') || left.endsWith(':')) return null;
		if (right.startsWith(':') || right.endsWith(':')) return null;
		const leftGroups = parseGroups(left);
		const rightGroups = parseGroups(right);
		if (!leftGroups || !rightGroups) return null;
		const total = leftGroups.length + rightGroups.length;
		if (total >= 8) return null;
		return [...leftGroups, ...Array<number>(8 - total).fill(0), ...rightGroups];
	}
	const groups = parseGroups(text);
	if (!groups || groups.length !== 8) return null;
	return groups;
}

function formatIpv6(groups: number[]): string {
	const hex = groups.map((group) => group.toString(16));
	let bestStart = -1;
	let bestLen = 0;
	for (let index = 0; index < groups.length; ) {
		if (groups[index] !== 0) {
			index += 1;
			continue;
		}
		let end = index;
		while (end < groups.length && groups[end] === 0) end += 1;
		const length = end - index;
		if (length > bestLen) {
			bestStart = index;
			bestLen = length;
		}
		index = end;
	}
	if (bestLen < 2) return hex.join(':');
	const left = hex.slice(0, bestStart).join(':');
	const right = hex.slice(bestStart + bestLen).join(':');
	return `${left}::${right}`;
}

/**
 * Parse and canonicalize an IPv4/IPv6 address the same way the backend does
 * (`enrich::asset::canonical_ip`): IPv4-mapped IPv6 becomes dotted IPv4, and
 * IPv6 becomes its compressed lower-case form. Returns null for invalid input.
 */
export function normalizeIpAddress(value: string): string | null {
	const trimmed = value.trim();
	if (!trimmed) return null;
	if (!trimmed.includes(':')) {
		const parts = parseIpv4Parts(trimmed);
		return parts ? parts.join('.') : null;
	}
	const groups = parseIpv6Groups(trimmed);
	if (!groups) return null;
	if (
		groups[0] === 0 &&
		groups[1] === 0 &&
		groups[2] === 0 &&
		groups[3] === 0 &&
		groups[4] === 0 &&
		groups[5] === 0xffff
	) {
		return [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join('.');
	}
	return formatIpv6(groups);
}

function formatIpv4(value: number): string {
	const unsigned = value >>> 0;
	return `${(unsigned >>> 24) & 0xff}.${(unsigned >>> 16) & 0xff}.${(unsigned >>> 8) & 0xff}.${unsigned & 0xff}`;
}

function maskIpv4(value: number, prefix: number): number {
	if (prefix === 0) return 0;
	const mask = (0xffffffff << (32 - prefix)) >>> 0;
	return (value & mask) >>> 0;
}

function maskIpv6Groups(groups: number[], prefix: number): number[] {
	return groups.map((group, index) => {
		const start = index * 16;
		if (prefix >= start + 16) return group;
		if (prefix <= start) return 0;
		const bits = prefix - start;
		const mask = (0xffff << (16 - bits)) & 0xffff;
		return group & mask;
	});
}

/**
 * Canonicalize a CIDR or bare address the same way the backend's
 * `enrich::asset::canonical_cidr` does: mask host bits, fold IPv4-mapped
 * IPv6 networks with prefix >= /96 into IPv4, default a bare address to /32
 * or /128, and compress IPv6. Returns null for invalid input.
 */
export function normalizeCidr(value: string): string | null {
	const trimmed = value.trim();
	if (!trimmed) return null;
	const pieces = trimmed.split('/');
	if (pieces.length > 2) return null;
	const addressText = pieces[0]?.trim() ?? '';
	const prefixText = pieces[1]?.trim();
	if (!addressText) return null;
	const parsePrefix = (max: number): number | null => {
		if (prefixText === undefined) return max;
		if (!/^\d{1,3}$/.test(prefixText)) return null;
		const prefix = Number(prefixText);
		return Number.isInteger(prefix) && prefix >= 0 && prefix <= max ? prefix : null;
	};
	if (!addressText.includes(':')) {
		const parts = parseIpv4Parts(addressText);
		if (!parts) return null;
		const prefix = parsePrefix(32);
		if (prefix === null) return null;
		const raw = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
		return `${formatIpv4(maskIpv4(raw, prefix))}/${prefix}`;
	}
	const groups = parseIpv6Groups(addressText);
	if (!groups) return null;
	const prefix = parsePrefix(128);
	if (prefix === null) return null;
	const isMapped =
		groups[0] === 0 &&
		groups[1] === 0 &&
		groups[2] === 0 &&
		groups[3] === 0 &&
		groups[4] === 0 &&
		groups[5] === 0xffff;
	if (isMapped && prefix >= 96) {
		const raw =
			(((groups[6] >> 8) & 0xff) << 24) |
			((groups[6] & 0xff) << 16) |
			(((groups[7] >> 8) & 0xff) << 8) |
			(groups[7] & 0xff);
		const v4Prefix = prefix - 96;
		return `${formatIpv4(maskIpv4(raw >>> 0, v4Prefix))}/${v4Prefix}`;
	}
	return `${formatIpv6(maskIpv6Groups(groups, prefix))}/${prefix}`;
}

function normalizeIpField(value: string): string {
	const trimmed = cleanText(value);
	if (!trimmed) return '';
	return normalizeIpAddress(trimmed) ?? trimmed;
}

function normalizeCidrField(value: string): string {
	const trimmed = cleanText(value);
	if (!trimmed) return '';
	return normalizeCidr(trimmed) ?? trimmed;
}

function normalizePortField(value: string): string {
	const trimmed = cleanText(value);
	if (!trimmed) return '';
	if (/^\d{1,5}$/.test(trimmed)) {
		const number = Number(trimmed);
		if (Number.isInteger(number) && number >= 0 && number <= 65535) return String(number);
	}
	return trimmed;
}

function ipv4ToBigInt(address: string): bigint | null {
	const parts = parseIpv4Parts(address);
	if (!parts) return null;
	return (
		(BigInt(parts[0]) << 24n) |
		(BigInt(parts[1]) << 16n) |
		(BigInt(parts[2]) << 8n) |
		BigInt(parts[3])
	);
}

function ipv6ToBigInt(address: string): bigint | null {
	const groups = parseIpv6Groups(address);
	if (!groups) return null;
	let value = 0n;
	for (const group of groups) {
		value = (value << 16n) | BigInt(group);
	}
	return value;
}

/** True when `ip` falls inside `cidr` (bare IPs count as /32 or /128). */
export function ipInCidr(cidr: string, ip: string): boolean {
	const canonical = normalizeCidr(cidr);
	const canonicalIp = normalizeIpAddress(ip);
	if (!canonical || !canonicalIp) return false;
	const slash = canonical.lastIndexOf('/');
	const network = canonical.slice(0, slash);
	const prefix = Number(canonical.slice(slash + 1));
	if (!Number.isInteger(prefix)) return false;
	const isV6 = network.includes(':');
	if (isV6 !== canonicalIp.includes(':')) return false;
	const bits = isV6 ? 128 : 32;
	if (prefix <= 0 || prefix > bits) return false;
	const networkValue = isV6 ? ipv6ToBigInt(network) : ipv4ToBigInt(network);
	const ipValue = isV6 ? ipv6ToBigInt(canonicalIp) : ipv4ToBigInt(canonicalIp);
	if (networkValue === null || ipValue === null) return false;
	const shift = BigInt(bits - prefix);
	return networkValue >> shift === ipValue >> shift;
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
		asset: cleanText(filters.asset),
		asset_name: cleanText(filters.asset_name),
		src_ip: normalizeIpField(filters.src_ip),
		dst_ip: normalizeIpField(filters.dst_ip),
		cidr: normalizeCidrField(filters.cidr),
		dst_port: normalizePortField(filters.dst_port),
		proto: cleanText(filters.proto),
		asset_group: cleanText(filters.asset_group),
		host_compromised: filters.host_compromised === true,
		status: cleanText(filters.status)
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
		asset: params.get('asset') ?? '',
		asset_name: params.get('asset_name') ?? '',
		src_ip: params.get('src_ip') ?? '',
		dst_ip: params.get('dst_ip') ?? '',
		cidr: params.get('cidr') ?? '',
		dst_port: params.get('dst_port') ?? '',
		proto: params.get('proto') ?? '',
		asset_group: params.get('asset_group') ?? '',
		host_compromised:
			(params.get('host_compromised') ?? '').trim().toLowerCase() === 'true',
		status: params.get('status') ?? ''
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
		['asset', cleanText(filters.asset)],
		['asset_name', cleanText(filters.asset_name)],
		['src_ip', normalizeIpField(filters.src_ip)],
		['dst_ip', normalizeIpField(filters.dst_ip)],
		['cidr', normalizeCidrField(filters.cidr)],
		['dst_port', normalizePortField(filters.dst_port)],
		['proto', cleanText(filters.proto)],
		['asset_group', cleanText(filters.asset_group)],
		['status', cleanText(filters.status)]
	];
	for (const [key, value] of entries) {
		if (value) params.set(key, value);
	}
	if (filters.host_compromised === true) params.set('host_compromised', 'true');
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
	const assetName = params.get('asset_name');
	const srcIp = params.get('src_ip');
	const dstIp = params.get('dst_ip');
	const cidr = params.get('cidr');
	const dstPort = params.get('dst_port');
	const proto = params.get('proto');
	const assetGroup = params.get('asset_group');
	const status = params.get('status');
	const q = params.get('q');
	if (from) query.from = from;
	if (to) query.to = to;
	if (sensorId) query.sensor_id = sensorId;
	if (signatureId) query.signature_id = signatureId;
	if (severity) query.severity = severity;
	if (eventType) query.event_type = eventType;
	if (asset) query.asset = asset;
	if (assetName) query.asset_name = assetName;
	if (srcIp) query.src_ip = srcIp;
	if (dstIp) query.dst_ip = dstIp;
	if (cidr) query.cidr = cidr;
	if (dstPort) query.dst_port = dstPort;
	if (proto) query.proto = proto;
	if (assetGroup) query.asset_group = assetGroup;
	if (filters.host_compromised === true) query.host_compromised = true;
	if (status) query.status = status;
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
 * URL write) are skipped to avoid a reload loop.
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
			return '开始时间需为标准时间格式（包含日期、时刻与时区）';
		}
	}
	if (toRaw) {
		toMs = parseRfc3339Ms(toRaw);
		if (toMs === null) {
			return '结束时间需为标准时间格式（包含日期、时刻与时区）';
		}
	}
	if (fromMs !== null && toMs !== null && fromMs >= toMs) {
		return '开始时间必须早于结束时间';
	}

	const sensorRaw = cleanText(filters.sensor_id);
	if (sensorRaw) {
		const bytes = new TextEncoder().encode(sensorRaw).length;
		if (bytes > MAX_SENSOR_ID_FILTER_BYTES) {
			return `传感器标识过长（按 UTF-8 最多 ${MAX_SENSOR_ID_FILTER_BYTES} 字节）`;
		}
	}

	const signatureRaw = cleanText(filters.signature_id);
	if (signatureRaw) {
		const tokens = splitList(signatureRaw);
		if (tokens.length === 0) return '规则编号不能为空';
		if (tokens.length > MAX_FILTER_VALUES) return `规则编号最多 ${MAX_FILTER_VALUES} 个`;
		for (const token of tokens) {
			if (!/^\d+$/.test(token)) return '规则编号需为逗号分隔的整数';
			const value = Number(token);
			if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
				return '规则编号超出有效范围';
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
		for (const token of tokens) {
			if (new TextEncoder().encode(token).length > MAX_EVENT_TYPE_VALUE_BYTES) {
				return `事件类型每项过长（按 UTF-8 最多 ${MAX_EVENT_TYPE_VALUE_BYTES} 字节）`;
			}
		}
	}

	const assetRaw = cleanText(filters.asset);
	if (assetRaw) {
		const tokens = splitList(assetRaw);
		if (tokens.length === 0) return '资产筛选不能为空';
		if (tokens.length > MAX_FILTER_VALUES) return `资产筛选最多 ${MAX_FILTER_VALUES} 个`;
		for (const token of tokens) {
			if (new TextEncoder().encode(token).length > MAX_ASSET_VALUE_BYTES) {
				return `资产筛选每项过长（按 UTF-8 最多 ${MAX_ASSET_VALUE_BYTES} 字节）`;
			}
		}
	}
	const assetNameRaw = cleanText(filters.asset_name);
	if (assetNameRaw) {
		const bytes = new TextEncoder().encode(assetNameRaw).length;
		if (bytes > MAX_ASSET_NAME_FILTER_BYTES) {
			return `资产名称筛选过长（按 UTF-8 最多 ${MAX_ASSET_NAME_FILTER_BYTES} 字节）`;
		}
	}

	const srcIpRaw = cleanText(filters.src_ip);
	if (srcIpRaw && normalizeIpAddress(srcIpRaw) === null) {
		return '来源 IP 需为有效的 IPv4 或 IPv6 地址';
	}
	const dstIpRaw = cleanText(filters.dst_ip);
	if (dstIpRaw && normalizeIpAddress(dstIpRaw) === null) {
		return '目标 IP 需为有效的 IPv4 或 IPv6 地址';
	}
	const cidrRaw = cleanText(filters.cidr);
	if (cidrRaw) {
		const canonical = normalizeCidr(cidrRaw);
		if (!canonical) {
			return 'CIDR 需为有效的 IPv4 或 IPv6 网段';
		}
		if (canonical.endsWith('/0')) {
			return 'CIDR 前缀长度不能为 0';
		}
	}
	const dstPortRaw = cleanText(filters.dst_port);
	if (dstPortRaw) {
		if (!/^\d+$/.test(dstPortRaw)) return '目的端口需为 0-65535 的整数';
		const port = Number(dstPortRaw);
		if (!Number.isInteger(port) || port < 0 || port > 65535) {
			return '目的端口需为 0-65535 的整数';
		}
	}
	const protoRaw = cleanText(filters.proto);
	if (protoRaw) {
		const bytes = new TextEncoder().encode(protoRaw).length;
		if (bytes > MAX_PROTO_BYTES) {
			return `协议筛选过长（按 UTF-8 最多 ${MAX_PROTO_BYTES} 字节）`;
		}
	}
	const assetGroupRaw = cleanText(filters.asset_group);
	if (assetGroupRaw) {
		const bytes = new TextEncoder().encode(assetGroupRaw).length;
		if (bytes > MAX_ASSET_GROUP_BYTES) {
			return `资产组筛选过长（按 UTF-8 最多 ${MAX_ASSET_GROUP_BYTES} 字节）`;
		}
	}
	const statusRaw = cleanText(filters.status);
	if (
		statusRaw &&
		!(TRIAGE_FILTER_VALUES as readonly string[]).includes(statusRaw)
	) {
		return '处置状态取值无效';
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
	const assetName = cleanText(filters.asset_name);
	if (
		assetName &&
		alert.src_asset !== assetName &&
		alert.dst_asset !== assetName
	) {
		return false;
	}

	const srcIpFilter = cleanText(filters.src_ip);
	if (srcIpFilter) {
		const wanted = normalizeIpAddress(srcIpFilter);
		if (wanted === null || normalizeIpAddress(alert.src_ip) !== wanted) return false;
	}
	const dstIpFilter = cleanText(filters.dst_ip);
	if (dstIpFilter) {
		const wanted = normalizeIpAddress(dstIpFilter);
		if (wanted === null || normalizeIpAddress(alert.dest_ip) !== wanted) return false;
	}
	const cidrFilter = cleanText(filters.cidr);
	if (
		cidrFilter &&
		!ipInCidr(cidrFilter, alert.src_ip) &&
		!ipInCidr(cidrFilter, alert.dest_ip)
	) {
		return false;
	}
	const dstPortFilter = cleanText(filters.dst_port);
	if (dstPortFilter && Number(dstPortFilter) !== alert.dest_port) return false;
	const protoFilter = cleanText(filters.proto);
	if (protoFilter && protoFilter !== alert.proto) return false;
	const assetGroupFilter = cleanText(filters.asset_group);
	if (assetGroupFilter && alert.asset_group !== assetGroupFilter) return false;
	const statusFilter = cleanText(filters.status);
	if (statusFilter) {
		const triageStatus = alert.triage_status ?? 'open';
		if (statusFilter === 'untriaged') {
			if (triageStatus !== 'open' || alert.triage_updated_at != null) return false;
		} else if (triageStatus !== statusFilter) {
			return false;
		}
	}

	if (filters.host_compromised === true) {
		// SSE-pushed alerts are not enriched (`host_compromised` is always
		// false), so this filter cannot be decided here. Keep the alert for the
		// SSE "new alerts" counter (optimistic match); the refreshed server list
		// is authoritative. The branch is explicit so adding more fields later
		// cannot silently change this behavior.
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
	const hostCompromisedRaw = params.get('host_compromised');
	if (hostCompromisedRaw !== null) {
		const normalized = hostCompromisedRaw.trim().toLowerCase();
		if (normalized !== 'true' && normalized !== 'false') {
			return '仅看失陷主机取值无效';
		}
	}
	for (const [field, message] of [
		['src_ip', '来源 IP 不能为空'],
		['dst_ip', '目标 IP 不能为空'],
		['cidr', 'CIDR 不能为空'],
		['dst_port', '目的端口不能为空'],
		['proto', '协议不能为空'],
		['asset_group', '资产组筛选不能为空'],
		['asset_name', '资产名称筛选不能为空'],
		['status', '处置状态不能为空']
	] as const) {
		const raw = params.get(field);
		if (raw !== null && !raw.trim()) return message;
	}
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

/**
 * RFC 3339 → value for `<input type="datetime-local" step="1">`, showing the
 * instant as Beijing time (Asia/Shanghai, UTC+8).
 */
export function rfc3339ToLocalInput(value: string): string {
	if (!value) return '';
	return formatShanghaiDateTimeLocal(value);
}

/**
 * `<input type="datetime-local">` value → RFC 3339 UTC. The naive value is
 * interpreted as Beijing time (Asia/Shanghai, UTC+8); invalid input returns ''.
 */
export function localInputToRfc3339(value: string): string {
	if (!value) return '';
	const date = parseShanghaiDateTimeLocal(value);
	if (!date) return '';
	return date.toISOString();
}

/** Start bound for a relative preset; the end stays open ("now"). */
export function presetFrom(hours: number, now = Date.now()): string {
	return new Date(now - hours * 3_600_000).toISOString();
}
