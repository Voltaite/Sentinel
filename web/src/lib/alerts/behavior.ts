import { formatNumber, formatTimestamp } from '../utils/format';
import { formatBytes, redactUpstreamNames } from './format';

/** One formatted evidence row; internal keys never leave this module. */
export interface BehaviorEvidenceEntry {
	label: string;
	value: string;
}

export interface BehaviorEvidenceView {
	modelLabel: string;
	confidenceLabel: string;
	scoreLabel: string;
	summary: string;
	windowLabel: string;
	entries: BehaviorEvidenceEntry[];
}

const MODEL_LABELS: Record<string, string> = {
	beacon: '周期信标',
	dns_tunnel: 'DNS 隧道',
	mining: '疑似挖矿',
	new_host: '内网新主机',
	new_service: '内网新服务',
	scan: '端口扫描',
	new_domain: '新增域名',
	new_asn: '新增 ASN',
	new_fingerprint: '新增指纹',
	self_signed: '自签证书',
	exfil: '异常外传'
};

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasCjk(text: string): boolean {
	return /[\u3400-\u9fff]/.test(text);
}

function sanitizeText(value: unknown): string {
	if (typeof value !== 'string') return '';
	return redactUpstreamNames(value)
		.replace(/(?<![A-Za-z0-9._-])EVE(?![A-Za-z0-9._-])/g, '事件')
		.replace(/\s+/g, ' ')
		.trim();
}

function parseNumber(value: unknown): number | null {
	if (typeof value === 'number' && Number.isFinite(value)) return value;
	if (typeof value === 'string' && value.trim() !== '') {
		const parsed = Number(value.trim());
		if (Number.isFinite(parsed)) return parsed;
	}
	return null;
}

function formatDecimal(value: number, digits = 2): string {
	if (!Number.isFinite(value)) return '';
	if (Number.isInteger(value)) return formatNumber(value);
	const fixed = value.toFixed(digits).replace(/\.?0+$/, '');
	return fixed === '' || fixed === '-' ? '0' : fixed;
}

// Ports and sample values are identifiers, not quantities: never add thousands separators.
function formatPlainDecimal(value: number, digits = 2): string {
	if (!Number.isFinite(value)) return '';
	if (Number.isInteger(value)) return String(value);
	const fixed = value.toFixed(digits).replace(/\.?0+$/, '');
	return fixed === '' || fixed === '-' ? '0' : fixed;
}

function formatPercent(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return `${formatDecimal(parsed * 100, 1)}%`;
}

function formatCount(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return formatDecimal(parsed, 2);
}

function formatSeconds(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return `${formatDecimal(parsed, 2)} 秒`;
}

function formatByteCount(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return formatBytes(parsed);
}

function formatTimestampValue(value: unknown): string {
	if (typeof value === 'number' && Number.isFinite(value)) {
		// Tolerate epoch seconds/milliseconds from older records without guessing units.
		const millis = value > 1e12 ? value : value > 1e9 ? value * 1000 : null;
		if (millis !== null) {
			const date = new Date(millis);
			if (Number.isNaN(date.getTime())) return '';
			const formatted = formatTimestamp(date.toISOString());
			return formatted === '—' ? '' : formatted;
		}
	}
	if (typeof value !== 'string') return '';
	const trimmed = value.trim();
	if (!trimmed) return '';
	const formatted = formatTimestamp(trimmed);
	return formatted === '—' ? '' : formatted;
}

function formatPort(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return formatPlainDecimal(parsed, 0);
}

function formatPoolPort(value: unknown): string {
	if (typeof value === 'boolean') return value ? '是' : '否';
	if (typeof value === 'string') {
		const normalized = value.trim().toLowerCase();
		if (normalized === 'true') return '是';
		if (normalized === 'false') return '否';
	}
	return formatPort(value);
}

function formatListItem(value: unknown): string {
	if (typeof value === 'number' && Number.isFinite(value)) return formatPlainDecimal(value, 2);
	if (typeof value === 'boolean') return value ? '是' : '否';
	if (typeof value === 'string') return sanitizeText(value);
	return '';
}

function formatList(value: unknown, separator = '、', limit = 8): string {
	const items = Array.isArray(value) ? value : [value];
	const formatted = items.map(formatListItem).filter((item) => item !== '');
	if (formatted.length === 0) return '';
	if (formatted.length <= limit) return formatted.join(separator);
	return `${formatted.slice(0, limit).join(separator)} 等共 ${formatted.length} 项`;
}

function formatPlainInteger(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return formatPlainDecimal(parsed, 0);
}

function formatValidityDays(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return `${formatPlainDecimal(parsed, 0)} 天`;
}

const REASON_LABELS: Record<string, string> = {
	long_connection: '长连接',
	large_outbound: '大流量外传'
};

function formatReasonItem(value: unknown): string {
	if (typeof value === 'string') {
		const trimmed = value.trim();
		if (Object.hasOwn(REASON_LABELS, trimmed)) return REASON_LABELS[trimmed];
		return sanitizeText(value);
	}
	return formatListItem(value);
}

function formatReasons(value: unknown, separator = '；', limit = 8): string {
	const items = Array.isArray(value) ? value : [value];
	const formatted = items.map(formatReasonItem).filter((item) => item !== '');
	if (formatted.length === 0) return '';
	if (formatted.length <= limit) return formatted.join(separator);
	return `${formatted.slice(0, limit).join(separator)} 等共 ${formatted.length} 项`;
}

function formatText(value: unknown): string {
	if (typeof value === 'string') return sanitizeText(value);
	if (typeof value === 'boolean') return value ? '是' : '否';
	if (typeof value === 'number' && Number.isFinite(value)) return formatDecimal(value, 2);
	return '';
}

function formatProtocol(value: unknown): string {
	if (typeof value !== 'string') return '';
	const trimmed = sanitizeText(value);
	if (!trimmed) return '';
	return /^[A-Za-z0-9-]{1,12}$/.test(trimmed) ? trimmed.toUpperCase() : trimmed;
}

function formatPortList(value: unknown): string {
	if (typeof value === 'number' && Number.isFinite(value)) {
		return `${formatDecimal(value, 0)} 个端口`;
	}
	return formatList(value);
}

function formatHostList(value: unknown): string {
	if (typeof value === 'number' && Number.isFinite(value)) {
		return `${formatDecimal(value, 0)} 台主机`;
	}
	return formatList(value);
}

function formatSourceList(value: unknown): string {
	if (typeof value === 'number' && Number.isFinite(value)) {
		return `${formatDecimal(value, 0)} 个源`;
	}
	return formatList(value);
}

function formatFlowList(value: unknown): string {
	if (typeof value === 'number' && Number.isFinite(value)) {
		return `${formatDecimal(value, 0)} 条流`;
	}
	return formatList(value);
}

interface EvidenceFieldDef {
	key: string;
	label: string;
	format: (value: unknown) => string;
}

const EVIDENCE_FIELDS: readonly EvidenceFieldDef[] = [
	{ key: 'connections', label: '连接数', format: formatCount },
	{ key: 'duration_secs', label: '持续时长', format: formatSeconds },
	{ key: 'interval_median_secs', label: '连接间隔中位数', format: formatSeconds },
	{ key: 'interval_stddev_secs', label: '连接间隔标准差', format: formatSeconds },
	{ key: 'jitter', label: '间隔抖动', format: formatPercent },
	{ key: 'bytes_toserver', label: '上行字节数', format: formatByteCount },
	{ key: 'bytes_toclient', label: '下行字节数', format: formatByteCount },
	{ key: 'queries', label: '查询次数', format: formatCount },
	{ key: 'unique_queries', label: '唯一查询数', format: formatCount },
	{ key: 'base_domain', label: '基础域名', format: formatText },
	{ key: 'avg_subdomain_len', label: '平均子域长度', format: formatCount },
	{ key: 'max_subdomain_len', label: '最大子域长度', format: formatCount },
	{ key: 'max_label_depth', label: '最大标签层数', format: formatCount },
	{ key: 'entropy', label: '熵值', format: formatCount },
	{ key: 'txt_null_queries', label: '异常类型查询数', format: formatCount },
	{ key: 'failure_ratio', label: '失败比例', format: formatPercent },
	{ key: 'sample_queries', label: '示例查询', format: (value) => formatList(value) },
	{ key: 'median_bytes', label: '字节中位数', format: formatByteCount },
	{ key: 'byte_cv', label: '字节变异系数', format: formatCount },
	{ key: 'pool_port', label: '矿池端口', format: formatPoolPort },
	{ key: 'reasons', label: '判定依据', format: (value) => formatReasons(value, '；') },
	{ key: 'domain', label: '域名', format: formatText },
	{ key: 'host', label: '主机', format: formatText },
	{ key: 'first_seen', label: '首次发现时间', format: formatTimestampValue },
	{ key: 'observed_flows', label: '观察到的流数', format: formatCount },
	{ key: 'dest_ip', label: '目的 IP', format: formatText },
	{ key: 'client_ip', label: '客户端 IP', format: formatText },
	{ key: 'dest_port', label: '目的端口', format: formatPort },
	{ key: 'proto', label: '协议', format: formatProtocol },
	{ key: 'ports', label: '涉及端口', format: formatPortList },
	{ key: 'hosts', label: '涉及主机', format: formatHostList },
	{ key: 'sources', label: '扫描源数', format: formatSourceList },
	{ key: 'flows', label: '涉及流', format: formatFlowList },
	{ key: 'window_secs', label: '统计窗口', format: formatSeconds },
	{ key: 'sample_ports', label: '示例端口', format: (value) => formatList(value) },
	{ key: 'sample_hosts', label: '示例主机', format: (value) => formatList(value) },
	{ key: 'sample_sources', label: '示例源', format: (value) => formatList(value) },
	{ key: 'src_ip', label: '来源 IP', format: formatText },
	{ key: 'asn', label: 'ASN', format: formatPlainInteger },
	{ key: 'org', label: '组织', format: formatText },
	{ key: 'country', label: '国家/地区', format: formatText },
	{ key: 'destinations', label: '目的地址数', format: formatCount },
	{ key: 'sample_destinations', label: '示例目的地址', format: (value) => formatList(value) },
	{ key: 'fingerprint_kind', label: '指纹类型', format: formatText },
	{ key: 'fingerprint', label: '指纹', format: formatText },
	{ key: 'ja3', label: 'JA3', format: formatText },
	{ key: 'ja4', label: 'JA4', format: formatText },
	{ key: 'sni', label: 'SNI', format: formatText },
	{ key: 'subject', label: '证书主题', format: formatText },
	{ key: 'issuer', label: '证书颁发者', format: formatText },
	{ key: 'tls_version', label: 'TLS 版本', format: formatText },
	{ key: 'not_before', label: '生效时间', format: formatTimestampValue },
	{ key: 'not_after', label: '过期时间', format: formatTimestampValue },
	{ key: 'validity_days', label: '证书有效期', format: formatValidityDays },
	{ key: 'outbound_ratio', label: '出站占比', format: formatPercent },
	{ key: 'packets_toserver', label: '上行包数', format: formatCount },
	{ key: 'packets_toclient', label: '下行包数', format: formatCount },
	{ key: 'app_proto', label: '应用协议', format: formatText },
	{ key: 'flow_start', label: '流开始时间', format: formatTimestampValue },
	{ key: 'flow_end', label: '流结束时间', format: formatTimestampValue }
];

function resolveModelLabel(model: unknown, modelName: unknown): string {
	const name = sanitizeText(modelName);
	if (name && hasCjk(name)) return name;
	if (typeof model === 'string') {
		const key = model.trim().toLowerCase();
		if (Object.hasOwn(MODEL_LABELS, key)) return MODEL_LABELS[key];
	}
	return '行为检测';
}

function formatConfidence(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null || parsed < 0) return '';
	const percent = parsed <= 1 ? parsed * 100 : parsed;
	if (percent > 100) return '';
	return `${formatDecimal(percent, 1)}%`;
}

function formatScore(value: unknown): string {
	const parsed = parseNumber(value);
	if (parsed === null) return '';
	return formatDecimal(parsed, 2);
}

function formatWindow(start: unknown, end: unknown): string {
	const startLabel = formatTimestampValue(start);
	const endLabel = formatTimestampValue(end);
	if (startLabel && endLabel) return `${startLabel} 至 ${endLabel}`;
	return startLabel || endLabel;
}

function formatEvidence(evidence: Record<string, unknown>): BehaviorEvidenceEntry[] {
	const entries: BehaviorEvidenceEntry[] = [];
	for (const field of EVIDENCE_FIELDS) {
		if (!Object.prototype.hasOwnProperty.call(evidence, field.key)) continue;
		const value = evidence[field.key];
		if (value === null || value === undefined) continue;
		const formatted = field.format(value);
		if (!formatted) continue;
		entries.push({ label: field.label, value: formatted });
	}
	return entries;
}

/**
 * Parse the sanitized raw alert JSON and extract a customer-readable view of
 * behavioral detection evidence. Unknown evidence keys are ignored so raw
 * internal keys and upstream names never reach the drawer.
 */
export function parseBehaviorEvidence(raw: string | null | undefined): BehaviorEvidenceView | null {
	const trimmed = (raw ?? '').trim();
	if (!trimmed) return null;
	let parsed: unknown;
	try {
		parsed = JSON.parse(trimmed);
	} catch {
		return null;
	}
	if (!isRecord(parsed) || !isRecord(parsed.behavior)) return null;
	const behavior = parsed.behavior;
	const evidence = isRecord(behavior.evidence) ? behavior.evidence : null;
	return {
		modelLabel: resolveModelLabel(behavior.model, behavior.model_name),
		confidenceLabel: formatConfidence(behavior.confidence),
		scoreLabel: formatScore(behavior.score),
		summary: sanitizeText(behavior.summary),
		windowLabel: formatWindow(behavior.window_start, behavior.window_end),
		entries: evidence ? formatEvidence(evidence) : []
	};
}
