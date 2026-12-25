import {
	normalizeCidr,
	normalizeIpAddress,
	parseRfc3339Ms
} from '../alerts/filters';

export const EVENT_KINDS = ['dns', 'tls', 'http'] as const;
export type EventKind = (typeof EVENT_KINDS)[number];

export const MAX_U64_DECIMAL = '18446744073709551615';
/** Maximum UTF-8 byte length of the `proto` and `app_proto` filters (backend limit). */
export const MAX_PROTO_BYTES = 64;
/** Maximum UTF-8 byte length of the `domain` filter (backend limit). */
export const MAX_DOMAIN_BYTES = 253;

function utf8ByteLength(value: string): number {
	return new TextEncoder().encode(value).length;
}

export interface FlowFilters {
	from: string;
	to: string;
	sensor_id: string;
	flow_id: string;
	ip: string;
	src_ip: string;
	dst_ip: string;
	cidr: string;
	src_port: string;
	dst_port: string;
	port: string;
	proto: string;
	app_proto: string;
}

export interface EventFilters {
	from: string;
	to: string;
	sensor_id: string;
	flow_id: string;
	ip: string;
	src_ip: string;
	dst_ip: string;
	src_port: string;
	dst_port: string;
	port: string;
	domain: string;
}

export function emptyFlowFilters(): FlowFilters {
	return {
		from: '',
		to: '',
		sensor_id: '',
		flow_id: '',
		ip: '',
		src_ip: '',
		dst_ip: '',
		cidr: '',
		src_port: '',
		dst_port: '',
		port: '',
		proto: '',
		app_proto: ''
	};
}

export function emptyEventFilters(): EventFilters {
	return {
		from: '',
		to: '',
		sensor_id: '',
		flow_id: '',
		ip: '',
		src_ip: '',
		dst_ip: '',
		src_port: '',
		dst_port: '',
		port: '',
		domain: ''
	};
}

export function cloneFlowFilters(filters: FlowFilters): FlowFilters {
	return { ...filters };
}

export function cloneEventFilters(filters: EventFilters): EventFilters {
	return { ...filters };
}

function cleanText(value: string | null | undefined): string {
	return (value ?? '').trim();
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

function normalizeFlowIdField(value: string): string {
	return cleanText(value);
}

export function normalizeFlowFilters(filters: FlowFilters): FlowFilters {
	return {
		from: cleanText(filters.from),
		to: cleanText(filters.to),
		sensor_id: cleanText(filters.sensor_id),
		flow_id: normalizeFlowIdField(filters.flow_id),
		ip: normalizeIpField(filters.ip),
		src_ip: normalizeIpField(filters.src_ip),
		dst_ip: normalizeIpField(filters.dst_ip),
		cidr: normalizeCidrField(filters.cidr),
		src_port: normalizePortField(filters.src_port),
		dst_port: normalizePortField(filters.dst_port),
		port: normalizePortField(filters.port),
		proto: cleanText(filters.proto),
		app_proto: cleanText(filters.app_proto)
	};
}

export function normalizeEventFilters(filters: EventFilters): EventFilters {
	return {
		from: cleanText(filters.from),
		to: cleanText(filters.to),
		sensor_id: cleanText(filters.sensor_id),
		flow_id: normalizeFlowIdField(filters.flow_id),
		ip: normalizeIpField(filters.ip),
		src_ip: normalizeIpField(filters.src_ip),
		dst_ip: normalizeIpField(filters.dst_ip),
		src_port: normalizePortField(filters.src_port),
		dst_port: normalizePortField(filters.dst_port),
		port: normalizePortField(filters.port),
		domain: cleanText(filters.domain)
	};
}

export function parseFlowFilters(input: URLSearchParams | string): FlowFilters {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	return normalizeFlowFilters({
		from: params.get('from') ?? '',
		to: params.get('to') ?? '',
		sensor_id: params.get('sensor_id') ?? '',
		flow_id: params.get('flow_id') ?? '',
		ip: params.get('ip') ?? '',
		src_ip: params.get('src_ip') ?? '',
		dst_ip: params.get('dst_ip') ?? '',
		cidr: params.get('cidr') ?? '',
		src_port: params.get('src_port') ?? '',
		dst_port: params.get('dst_port') ?? '',
		port: params.get('port') ?? '',
		proto: params.get('proto') ?? '',
		app_proto: params.get('app_proto') ?? ''
	});
}

export function parseEventFilters(input: URLSearchParams | string): EventFilters {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	return normalizeEventFilters({
		from: params.get('from') ?? '',
		to: params.get('to') ?? '',
		sensor_id: params.get('sensor_id') ?? '',
		flow_id: params.get('flow_id') ?? '',
		ip: params.get('ip') ?? '',
		src_ip: params.get('src_ip') ?? '',
		dst_ip: params.get('dst_ip') ?? '',
		src_port: params.get('src_port') ?? '',
		dst_port: params.get('dst_port') ?? '',
		port: params.get('port') ?? '',
		domain: params.get('domain') ?? ''
	});
}

/** Visible flow state → URL query params (only non-empty, backend names). */
export function serializeFlowFilters(filters: FlowFilters): URLSearchParams {
	const normalized = normalizeFlowFilters(filters);
	const params = new URLSearchParams();
	const entries: Array<[string, string]> = [
		['from', normalized.from],
		['to', normalized.to],
		['sensor_id', normalized.sensor_id],
		['flow_id', normalized.flow_id],
		['ip', normalized.ip],
		['src_ip', normalized.src_ip],
		['dst_ip', normalized.dst_ip],
		['cidr', normalized.cidr],
		['src_port', normalized.src_port],
		['dst_port', normalized.dst_port],
		['port', normalized.port],
		['proto', normalized.proto],
		['app_proto', normalized.app_proto]
	];
	for (const [key, value] of entries) {
		if (value) params.set(key, value);
	}
	return params;
}

/** Visible event filter state → URL query params, with `type` first. */
export function serializeEventFilters(kind: EventKind, filters: EventFilters): URLSearchParams {
	const normalized = normalizeEventFilters(filters);
	const params = new URLSearchParams();
	params.set('type', kind);
	const entries: Array<[string, string]> = [
		['from', normalized.from],
		['to', normalized.to],
		['sensor_id', normalized.sensor_id],
		['flow_id', normalized.flow_id],
		['ip', normalized.ip],
		['src_ip', normalized.src_ip],
		['dst_ip', normalized.dst_ip],
		['src_port', normalized.src_port],
		['dst_port', normalized.dst_port],
		['port', normalized.port],
		['domain', normalized.domain]
	];
	for (const [key, value] of entries) {
		if (value) params.set(key, value);
	}
	return params;
}

export function buildFlowQuery(filters: FlowFilters): Record<string, string> {
	const params = serializeFlowFilters(filters);
	const query: Record<string, string> = {};
	for (const key of [
		'from',
		'to',
		'sensor_id',
		'flow_id',
		'ip',
		'src_ip',
		'dst_ip',
		'cidr',
		'src_port',
		'dst_port',
		'port',
		'proto',
		'app_proto'
	]) {
		const value = params.get(key);
		if (value) query[key] = value;
	}
	return query;
}

export function buildEventQuery(filters: EventFilters): Record<string, string> {
	const params = serializeEventFilters('dns', filters);
	const query: Record<string, string> = {};
	for (const key of [
		'from',
		'to',
		'sensor_id',
		'flow_id',
		'ip',
		'src_ip',
		'dst_ip',
		'src_port',
		'dst_port',
		'port',
		'domain'
	]) {
		const value = params.get(key);
		if (value) query[key] = value;
	}
	return query;
}

function validateTime(fromRaw: string, toRaw: string): string | null {
	let fromMs: number | null = null;
	let toMs: number | null = null;
	if (fromRaw) {
		fromMs = parseRfc3339Ms(fromRaw);
		if (fromMs === null) {
			return '开始时间需为标准时间格式（包含时刻与时区，如 2026-12-16T00:00:00Z）';
		}
	}
	if (toRaw) {
		toMs = parseRfc3339Ms(toRaw);
		if (toMs === null) {
			return '结束时间需为标准时间格式（包含时刻与时区，如 2026-12-16T00:00:00Z）';
		}
	}
	if (fromMs !== null && toMs !== null && fromMs >= toMs) {
		return '开始时间必须早于结束时间';
	}
	return null;
}

function validatePort(label: string, raw: string): string | null {
	if (!raw) return null;
	if (!/^\d+$/.test(raw)) return `${label}需为 0-65535 的整数`;
	const port = Number(raw);
	if (!Number.isInteger(port) || port < 0 || port > 65535) {
		return `${label}需为 0-65535 的整数`;
	}
	return null;
}

function validateFlowId(raw: string): string | null {
	if (!raw) return null;
	if (!/^\d+$/.test(raw)) return `流编号需为数字（0 到 ${MAX_U64_DECIMAL}）`;
	const normalized = raw.replace(/^0+/, '') || '0';
	if (
		normalized.length > MAX_U64_DECIMAL.length ||
		(normalized.length === MAX_U64_DECIMAL.length && normalized > MAX_U64_DECIMAL)
	) {
		return `流编号超出有效范围（最大 ${MAX_U64_DECIMAL}）`;
	}
	return null;
}

function validateCommon(
	from: string,
	to: string,
	flowId: string,
	ip: string,
	srcIp: string,
	dstIp: string,
	srcPort: string,
	dstPort: string,
	port: string
): string | null {
	const timeError = validateTime(cleanText(from), cleanText(to));
	if (timeError) return timeError;
	const flowIdError = validateFlowId(cleanText(flowId));
	if (flowIdError) return flowIdError;
	if (cleanText(ip) && normalizeIpAddress(cleanText(ip)) === null) {
		return '任意 IP 需为有效的 IPv4 或 IPv6 地址';
	}
	if (cleanText(srcIp) && normalizeIpAddress(cleanText(srcIp)) === null) {
		return '来源 IP 需为有效的 IPv4 或 IPv6 地址';
	}
	if (cleanText(dstIp) && normalizeIpAddress(cleanText(dstIp)) === null) {
		return '目标 IP 需为有效的 IPv4 或 IPv6 地址';
	}
	const portError =
		validatePort('来源端口', cleanText(srcPort)) ??
		validatePort('目的端口', cleanText(dstPort)) ??
		validatePort('任意端口', cleanText(port));
	if (portError) return portError;
	return null;
}

/** Client-side mirror of the backend's 400 checks for `/flows`. */
export function validateFlowFilters(filters: FlowFilters): string | null {
	const common = validateCommon(
		filters.from,
		filters.to,
		filters.flow_id,
		filters.ip,
		filters.src_ip,
		filters.dst_ip,
		filters.src_port,
		filters.dst_port,
		filters.port
	);
	if (common) return common;
	const cidrRaw = cleanText(filters.cidr);
	if (cidrRaw) {
		const canonical = normalizeCidr(cidrRaw);
		if (!canonical) return 'CIDR 需为有效的 IPv4 或 IPv6 网段';
		if (canonical.endsWith('/0')) return 'CIDR 前缀长度不能为 0';
	}
	const proto = cleanText(filters.proto);
	if (proto && utf8ByteLength(proto) > MAX_PROTO_BYTES) {
		return `协议筛选过长（按 UTF-8 最多 ${MAX_PROTO_BYTES} 字节）`;
	}
	const appProto = cleanText(filters.app_proto);
	if (appProto && utf8ByteLength(appProto) > MAX_PROTO_BYTES) {
		return `应用协议筛选过长（按 UTF-8 最多 ${MAX_PROTO_BYTES} 字节）`;
	}
	return null;
}

/** Client-side mirror of the backend's 400 checks for `/events/{type}`. */
export function validateEventFilters(filters: EventFilters): string | null {
	const common = validateCommon(
		filters.from,
		filters.to,
		filters.flow_id,
		filters.ip,
		filters.src_ip,
		filters.dst_ip,
		filters.src_port,
		filters.dst_port,
		filters.port
	);
	if (common) return common;
	const domain = cleanText(filters.domain);
	if (domain && utf8ByteLength(domain) > MAX_DOMAIN_BYTES) {
		return `域名筛选过长（按 UTF-8 最多 ${MAX_DOMAIN_BYTES} 字节）`;
	}
	return null;
}

export function parseEventKind(raw: string | null | undefined): {
	kind: EventKind;
	error: string | null;
} {
	const trimmed = (raw ?? '').trim().toLowerCase();
	if (!trimmed) return { kind: 'dns', error: null };
	if ((EVENT_KINDS as readonly string[]).includes(trimmed)) {
		return { kind: trimmed as EventKind, error: null };
	}
	return { kind: 'dns', error: `事件类型无效：仅支持 dns、tls、http（收到 ${trimmed}）` };
}

const COMMON_EMPTY_CHECKS: Array<[string, string]> = [
	['ip', '任意 IP 不能为空'],
	['src_ip', '来源 IP 不能为空'],
	['dst_ip', '目标 IP 不能为空'],
	['cidr', 'CIDR 不能为空'],
	['src_port', '来源端口不能为空'],
	['dst_port', '目的端口不能为空'],
	['port', '任意端口不能为空'],
	['flow_id', '流编号不能为空']
];

function emptyRawChecks(params: URLSearchParams, extra: Array<[string, string]>): string | null {
	for (const [field, message] of [...COMMON_EMPTY_CHECKS, ...extra]) {
		const raw = params.get(field);
		if (raw !== null && !raw.trim()) return message;
	}
	return null;
}

/**
 * Validate the raw URL query before parsing. Malformed tokens that parsing
 * would otherwise silently drop still surface as an error state. Empty
 * `from`/`to`/`sensor_id` values stay "unset" (same as `/alerts`): the
 * serializer omits them and the backend never receives an empty parameter.
 */
export function validateFlowQueryString(input: URLSearchParams | string): string | null {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	const rawError = emptyRawChecks(params, [
		['proto', '协议不能为空'],
		['app_proto', '应用协议不能为空']
	]);
	if (rawError) return rawError;
	return validateFlowFilters(parseFlowFilters(params));
}

export function validateEventQueryString(input: URLSearchParams | string): string | null {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	const { error: kindError } = parseEventKind(params.get('type'));
	if (kindError) return kindError;
	const rawError = emptyRawChecks(params, [['domain', '域名不能为空']]);
	if (rawError) return rawError;
	return validateEventFilters(parseEventFilters(params));
}

export function flowFiltersEqual(left: FlowFilters, right: FlowFilters): boolean {
	return serializeFlowFilters(left).toString() === serializeFlowFilters(right).toString();
}

export function eventFiltersEqual(
	leftKind: EventKind,
	left: EventFilters,
	rightKind: EventKind,
	right: EventFilters
): boolean {
	return (
		leftKind === rightKind &&
		serializeEventFilters(leftKind, left).toString() ===
			serializeEventFilters(rightKind, right).toString()
	);
}

export type TrafficUrlSyncAction = 'invalid' | 'reload' | 'noop';

export interface FlowUrlSyncDecision {
	filters: FlowFilters;
	validationError: string | null;
	filtersChanged: boolean;
	action: TrafficUrlSyncAction;
}

export function decideFlowUrlSync(input: {
	search: string;
	currentFilters: FlowFilters;
	urlInitialized: boolean;
}): FlowUrlSyncDecision {
	const filters = parseFlowFilters(input.search);
	const validationError = validateFlowQueryString(input.search);
	const filtersChanged =
		!input.urlInitialized || !flowFiltersEqual(filters, input.currentFilters);
	let action: TrafficUrlSyncAction = 'noop';
	if (validationError) action = 'invalid';
	else if (filtersChanged) action = 'reload';
	return { filters, validationError, filtersChanged, action };
}

export interface EventUrlSyncDecision {
	kind: EventKind;
	filters: EventFilters;
	validationError: string | null;
	filtersChanged: boolean;
	action: TrafficUrlSyncAction;
}

export function decideEventUrlSync(input: {
	search: string;
	currentKind: EventKind;
	currentFilters: EventFilters;
	urlInitialized: boolean;
}): EventUrlSyncDecision {
	const params = typeof input.search === 'string' ? new URLSearchParams(input.search) : input.search;
	const { kind } = parseEventKind(params.get('type'));
	const filters = parseEventFilters(params);
	const validationError = validateEventQueryString(params);
	const filtersChanged =
		!input.urlInitialized ||
		!eventFiltersEqual(kind, filters, input.currentKind, input.currentFilters);
	let action: TrafficUrlSyncAction = 'noop';
	if (validationError) action = 'invalid';
	else if (filtersChanged) action = 'reload';
	return { kind, filters, validationError, filtersChanged, action };
}

/**
 * Existing `/alerts` query model used for "view related alerts": the backend
 * supports src_ip/dst_ip/dst_port/sensor_id (no flow_id filter is exposed).
 */
export function buildAlertLinkQuery(target: {
	sensor_id: string;
	src_ip: string;
	dest_ip: string;
	dest_port: number;
}): string {
	const params = new URLSearchParams();
	if (target.src_ip) params.set('src_ip', target.src_ip);
	if (target.dest_ip) params.set('dst_ip', target.dest_ip);
	params.set('dst_port', String(target.dest_port));
	if (target.sensor_id) params.set('sensor_id', target.sensor_id);
	return params.toString();
}
