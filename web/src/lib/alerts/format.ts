import type { AlertGroupEventItem, AlertItem, AlertStateStatus } from '$lib/api/client';
import { formatTimestamp } from '../utils/format';

export interface SeverityBadge {
	label: string;
	className: string;
}

/** Suricata severities are 1 (high) to 4 (low); 0 means the rule had none. */
export function severityBadge(code: number): SeverityBadge {
	if (code === 1) {
		return {
			label: '严重',
			className: 'border border-sev1-line bg-sev1-bg text-sev1'
		};
	}
	if (code === 2) {
		return {
			label: '高',
			className: 'border border-sev2-line bg-sev2-bg text-sev2'
		};
	}
	if (code === 3) {
		return {
			label: '中',
			className: 'border border-sev3-line bg-sev3-bg text-sev3'
		};
	}
	if (code === 4) {
		return {
			label: '低',
			className: 'border border-sev4-line bg-sev4-bg text-sev4'
		};
	}
	return {
		label: '未知',
		className: 'border border-sev4-line bg-sev4-bg text-sev4'
	};
}

/** Tooltip explaining the host-compromise judgement shown on badges. */
export const HOST_COMPROMISED_HINT =
	'关联流内容命中高危内容（系统凭据、私钥、数据库连接串等）；标记误报后不再提醒';

export function hostCompromisedBadge(): SeverityBadge {
	return {
		label: '主机已失陷',
		className: 'border border-danger-line bg-danger-bg text-danger'
	};
}

/** Non-empty asset names involved in a compromised alert, joined for the banner. */
export function hostCompromisedAssets(
	alert: Pick<AlertItem, 'src_asset' | 'dst_asset'>
): string {
	const names = [alert.src_asset, alert.dst_asset]
		.map((value) => (value ?? '').trim())
		.filter(Boolean);
	return names.length > 0 ? names.join(' / ') : '—';
}

/** Top-of-drawer warning text for a compromised alert. */
export function hostCompromisedBannerText(
	alert: Pick<AlertItem, 'src_asset' | 'dst_asset'>
): string {
	return `主机已失陷 —— 该告警关联流内容命中高危内容（系统凭据、私钥、数据库连接串等），涉及资产：${hostCompromisedAssets(alert)}`;
}

/** Customer-facing status for a detail `pcap_ref`; never expose the raw storage path. */
export function pcapRefStatusLabel(ref: string | null | undefined): string {
	return ref && ref.trim() ? '已生成，可在交互内容页签的抓包取证中下载' : '—';
}

/** Stable key for list selection/dedup; JSON keeps colons inside fields unambiguous. */
export function alertKey(alert: Pick<AlertItem, 'sensor_id' | 'alert_id' | 'ts'>): string {
	return JSON.stringify([alert.sensor_id, alert.alert_id, alert.ts]);
}

const PROTOCOL_SENTINEL_LABELS: Record<string, string> = {
	ip: 'IP',
	other: '其他',
	unknown: '未知'
};

/** Readable protocol text; sentinel values (`ip`, `other`, `unknown`) never show raw. */
export function formatProtocolValue(proto: string | null | undefined): string {
	const trimmed = (proto ?? '').trim();
	if (!trimmed) return '—';
	const key = trimmed.toLowerCase();
	if (Object.hasOwn(PROTOCOL_SENTINEL_LABELS, key)) {
		return PROTOCOL_SENTINEL_LABELS[key];
	}
	return trimmed;
}

export function protocolLabel(alert: Pick<AlertItem, 'proto' | 'app_proto'>): string {
	const proto = formatProtocolValue(alert.proto);
	const app = (alert.app_proto ?? '').trim();
	if (app && app !== (alert.proto ?? '').trim()) {
		return `${proto}/${app}`;
	}
	return proto;
}

const UNSPECIFIED_ADDRESS_VALUES = new Set([
	'',
	'::',
	'0.0.0.0',
	'::ffff:0.0.0.0',
	'::ffff:0:0'
]);

function isZeroIpv6Address(text: string): boolean {
	let value = text;
	if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
	const zoneIndex = value.indexOf('%');
	if (zoneIndex >= 0) value = value.slice(0, zoneIndex);
	if (value === '::' || value === '0::' || value === '::0') return true;
	if (value.includes('.')) return false;
	if (!value.includes(':')) return false;
	const sides = value.split('::');
	if (sides.length > 2) return false;
	if (sides.length === 2) {
		const pieces = [
			...(sides[0] ? sides[0].split(':') : []),
			...(sides[1] ? sides[1].split(':') : [])
		];
		return pieces.every((piece) => /^0{1,4}$/.test(piece));
	}
	const pieces = value.split(':');
	return pieces.length === 8 && pieces.every((piece) => /^0{1,4}$/.test(piece));
}

/** True for empty or unspecified addresses (`::`, `0.0.0.0`, IPv4-mapped zero). */
export function isUnspecifiedAddress(ip: string | null | undefined): boolean {
	const trimmed = (ip ?? '').trim().toLowerCase();
	if (UNSPECIFIED_ADDRESS_VALUES.has(trimmed)) return true;
	return isZeroIpv6Address(trimmed);
}

export interface EndpointPairInput {
	src_ip?: string | null;
	src_port?: number | null;
	dest_ip?: string | null;
	dest_port?: number | null;
}

export interface EndpointFormatOptions {
	includeSourcePort?: boolean;
	includeDestPort?: boolean;
}

function formatEndpointSide(
	ip: string | null | undefined,
	port: number | null | undefined,
	includePort: boolean
): string {
	if (isUnspecifiedAddress(ip)) return '—';
	const text = ip ?? '';
	if (!includePort || port === null || port === undefined) return text;
	return `${text}:${port}`;
}

/**
 * Format a source → destination endpoint pair. Unspecified sides collapse to
 * `—`, and a pair with two unspecified sides renders as a single `—`.
 */
export function formatEndpointPair(
	input: EndpointPairInput,
	options: EndpointFormatOptions = {}
): string {
	const includeSourcePort = options.includeSourcePort ?? true;
	const includeDestPort = options.includeDestPort ?? true;
	const srcUnspecified = isUnspecifiedAddress(input.src_ip);
	const destUnspecified = isUnspecifiedAddress(input.dest_ip);
	if (srcUnspecified && destUnspecified) return '—';
	return `${formatEndpointSide(input.src_ip, input.src_port, includeSourcePort)} → ${formatEndpointSide(
		input.dest_ip,
		input.dest_port,
		includeDestPort
	)}`;
}

/** Source → destination for raw alert rows and the alert drawer. */
export function formatAlertEndpoints(
	alert: Pick<AlertItem, 'src_ip' | 'src_port' | 'dest_ip' | 'dest_port'>
): string {
	return formatEndpointPair({
		src_ip: alert.src_ip,
		src_port: alert.src_port,
		dest_ip: alert.dest_ip,
		dest_port: alert.dest_port
	});
}

/** Source → destination for folded group rows (source port is not shown). */
export function formatGroupEndpoints(group: {
	src_ip: string;
	dst_ip: string;
	dst_port: number;
}): string {
	return formatEndpointPair(
		{ src_ip: group.src_ip, dest_ip: group.dst_ip, dest_port: group.dst_port },
		{ includeSourcePort: false }
	);
}

export interface EventTimeDisplay {
	label: string;
	title: string;
}

function eventBoundaryText(instant: string | null | undefined): string | null {
	const text = formatTimestamp(instant ?? '');
	return text === '—' ? null : text;
}

/**
 * Format a folded event's real alert time span in Asia/Shanghai. Uses the
 * event's `first_ts`/`last_ts` (`min(ts)`/`max(ts)` from the API) so the list
 * never shows the 60-second bucket start for non-zero seconds. Falls back to
 * the bucket start only when either boundary is missing or invalid; the
 * bucket itself stays the identity/query key.
 */
export function formatEventTimeRange(
	firstTs: string | null | undefined,
	lastTs: string | null | undefined,
	fallbackStart?: string | null | undefined
): EventTimeDisplay {
	const first = eventBoundaryText(firstTs);
	const last = eventBoundaryText(lastTs);
	if (!first || !last) {
		const fallback = formatTimestamp(fallbackStart ?? '');
		return { label: fallback, title: fallback };
	}
	if (first === last) {
		return { label: first, title: first };
	}
	const title = `${first} 至 ${last}`;
	if (first.slice(0, 10) === last.slice(0, 10)) {
		return { label: `${first}–${last.slice(11)}`, title };
	}
	return { label: `${first}–${last}`, title };
}

/** Format a folded event row's time from its real `first_ts`/`last_ts`. */
export function formatEventTime(
	event: Pick<AlertGroupEventItem, 'first_ts' | 'last_ts' | 'event_start'>
): EventTimeDisplay {
	return formatEventTimeRange(event.first_ts, event.last_ts, event.event_start);
}

/** Fallback label used when a signature is empty or only upstream brand names. */
export const FALLBACK_SIGNATURE_LABEL = '规则签名';

// Whole domains go first so `urlhaus.abuse.ch`, `threatfox-api.abuse.ch`, etc.
// are removed as a unit without leaving orphan dots such as `.abuse.ch`.
const UPSTREAM_DOMAIN_PATTERNS: ReadonlyArray<RegExp> = [
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*abuse\.ch\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi,
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*emergingthreats\.net\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi,
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*pawpatrules\.fr\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi,
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*the-hunters-ledger\.com\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi,
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*offseq\.com\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi,
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*ipfire\.org\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi,
	/(?:https?:\/\/)?\b(?:[a-z0-9-]+\.)*(?:github\.com|githubusercontent\.com)\/julioliraup\b(?:\/[a-z0-9._~%/-]+)?[ \t]*/gi
];

const UPSTREAM_REMOVE_PATTERNS: ReadonlyArray<RegExp> = [
	/\bemerging[ \t]*threats(?:[ \t]*open)?\b[ \t]*/gi,
	/\bet[ \t]+open\b[ \t]*/gi,
	/\bet\/open\b[ \t]*/gi,
	/\bthreatfox(?:-api)?\b[ \t]*/gi,
	/\bsslbl(?:-cert|-ja3)?\b[ \t]*/gi,
	/\burlhaus(?:-api)?\b[ \t]*/gi,
	/\bfeodo(?:[ \t]*tracker)?\b[ \t]*/gi,
	/\b(?:pawpatrules|paw(?:[ \t]+patrules)?|patrules)\b[ \t]*/gi,
	/\b(?:the[- \t]+)?hunters[- \t]+ledger\b[ \t]*/gi,
	/\boffseq\b[ \t]*/gi,
	/\bmirage\b[ \t]*/gi,
	/\bipfire\b[ \t]*/gi,
	/\bdbl\b[ \t]*/gi,
	/\bjulioliraup\b[ \t]*/gi,
	/\bantiphishing\b[ \t]*/gi,
	/\bsuricata\b[ \t]*/gi,
	/\bclickhouse\b[ \t]*/gi
];

// IPsum's rule_source is lowercase `ipsum`, so lowercase must be cleaned too
// while keeping the ordinary English phrase "lorem ipsum" intact. Only treat
// `ipsum` as a brand when it is a standalone token followed by a quote,
// whitespace, comma/brace/bracket or end of text (so URLs such as
// `/ipsum.txt` stay untouched); a preceding `lorem` protects the phrase.
const IPSUM_BRAND_PATTERN = /(?:\blorem[ \t]+)?\bipsum\b[ \t]*(?=["'\s,}\]]|$)/gi;

const UPSTREAM_NEUTRAL_PATTERN =
	/\b(?:maxmind|geolite2?|db-?ip)\b(?:[ \t]+(?:maxmind|geolite2?|db-?ip)\b)*/gi;
const UPSTREAM_NEUTRAL_REPLACEMENT = '地理位置数据';

/** Remove whole upstream feed domains/URLs while leaving other text intact. */
export function redactUpstreamDomains(text: string): string {
	let result = text;
	for (const pattern of UPSTREAM_DOMAIN_PATTERNS) {
		result = result.replace(pattern, '');
	}
	return result;
}

/**
 * Remove upstream brand names from raw text while keeping newlines,
 * indentation and whitespace intact. Used for JSON/EVE previews where
 * collapsing whitespace would destroy the tool output.
 */
export function redactUpstreamNames(text: string): string {
	let result = redactUpstreamDomains(text);
	for (const pattern of UPSTREAM_REMOVE_PATTERNS) {
		result = result.replace(pattern, '');
	}
	result = result.replace(IPSUM_BRAND_PATTERN, (match) =>
		/^lorem[ \t]+ipsum/i.test(match) ? match : ''
	);
	return result.replace(UPSTREAM_NEUTRAL_PATTERN, UPSTREAM_NEUTRAL_REPLACEMENT);
}

function cleanSignatureText(signature: string | null | undefined): string {
	let text = redactUpstreamNames(signature ?? '');
	text = text.replace(/\s+/g, ' ').trim();
	text = text.replace(/(?:地理位置数据\s+)+地理位置数据/g, UPSTREAM_NEUTRAL_REPLACEMENT);
	return text.replace(/^[:：\-–—|,;]+\s*/, '').trim();
}

/**
 * Strip upstream feed/product brand names from customer-facing signature text.
 *
 * Chinese labels come from the backend mapping/templates and never contain
 * these names; English originals shown before/alongside them are cleaned here
 * so customer pages and DOM attributes stay debranded. `ET <class>` prefixes
 * are kept. Blank or brand-only input falls back to a neutral placeholder.
 */
export function sanitizeSignatureText(signature: string | null | undefined): string {
	return cleanSignatureText(signature) || FALLBACK_SIGNATURE_LABEL;
}

/**
 * Prefer the backend Chinese label; fall back to the debranded English
 * signature. A blank signature returns `''` so callers can apply their own
 * empty placeholder; only brand-only text falls back to the neutral label.
 */
export function signatureLabel(
	signature: string | null | undefined,
	signatureZh: string | null | undefined
): string {
	if (signatureZh && signatureZh.trim()) return signatureZh;
	const raw = (signature ?? '').trim();
	if (!raw) return '';
	return cleanSignatureText(raw) || FALLBACK_SIGNATURE_LABEL;
}

/** True when the backend returned a non-blank Chinese signature label. */
export function hasTranslatedSignature(signatureZh: string | null | undefined): boolean {
	return Boolean(signatureZh && signatureZh.trim());
}

/**
 * Debranded original signature text when it differs from the Chinese label;
 * null when blank, brand-only/placeholder or identical to the Chinese label.
 */
export function signatureOriginal(
	signature: string | null | undefined,
	signatureZh: string | null | undefined
): string | null {
	const raw = (signature ?? '').trim();
	if (!raw) return null;
	const original = cleanSignatureText(raw);
	if (!original || original === FALLBACK_SIGNATURE_LABEL) return null;
	const zh = (signatureZh ?? '').trim();
	if (!zh || original === zh) return null;
	return original;
}

/** Tooltip text keeping both the Chinese label and the debranded original searchable. */
export function signatureTitle(
	signature: string | null | undefined,
	signatureZh: string | null | undefined
): string {
	const label = signatureLabel(signature, signatureZh) || FALLBACK_SIGNATURE_LABEL;
	const original = signatureOriginal(signature, signatureZh);
	if (!original) return label;
	return `${label} · ${original}`;
}

/** Prefer the backend Chinese category; fall back to the original category text. */
export function categoryLabel(
	category: string | null | undefined,
	categoryZh: string | null | undefined
): string {
	if (categoryZh && categoryZh.trim()) return categoryZh;
	return category ?? '';
}

function dictLabel(dict: Record<string, string>, key: string): string | undefined {
	return Object.hasOwn(dict, key) ? dict[key] : undefined;
}

export const EVENT_TYPE_LABELS: Record<string, string> = {
	scan_probe: '扫描探测',
	network_attack: '网络攻击',
	brute_force: '暴力破解',
	malware_c2: '恶意软件 / C2',
	anomalous_service: '异常服务',
	anomalous_traffic: '异常通讯',
	dns_event: 'DNS 事件',
	mining: '挖矿',
	exfiltration: '数据外传',
	remote_access: '远程访问',
	behavior: '行为检测',
	behavior_new_domain: '新增域名',
	behavior_new_asn: '新增 ASN',
	behavior_new_fingerprint: '新增指纹',
	behavior_self_signed: '自签证书',
	behavior_exfil: '异常外传',
	protocol_anomaly: '协议异常',
	other: '其他'
};

export function eventTypeLabel(value: string): string {
	if (!value) return '未分类';
	return dictLabel(EVENT_TYPE_LABELS, value) ?? value;
}

export const ACTION_LABELS: Record<string, string> = {
	allowed: '允许',
	blocked: '拦截',
	rejected: '拒绝',
	dropped: '丢弃'
};

export function actionLabel(value: string): string {
	return dictLabel(ACTION_LABELS, value) ?? value;
}

export const RULE_DIRECTION_LABELS: Record<string, string> = {
	to_server: '发往服务器',
	to_client: '发往客户端',
	'->': '单向',
	'<>': '双向',
	both: '双向'
};

export function ruleDirectionLabel(value: string): string {
	return dictLabel(RULE_DIRECTION_LABELS, value) ?? value;
}

export const MITRE_TACTIC_ZH: Record<string, string> = {
	TA0043: '侦察',
	TA0042: '资源开发',
	TA0001: '初始访问',
	TA0002: '执行',
	TA0003: '持久化',
	TA0004: '权限提升',
	TA0005: '防御规避',
	TA0006: '凭据访问',
	TA0007: '发现',
	TA0008: '横向移动',
	TA0009: '收集',
	TA0010: '数据渗出',
	TA0011: '命令与控制',
	TA0040: '影响'
};

export const MITRE_TECHNIQUE_ZH: Record<string, string> = {
	T1566: '钓鱼',
	T1059: '命令与脚本解释器',
	T1071: '应用层协议',
	'T1071.001': 'Web 协议',
	'T1071.004': 'DNS',
	T1041: '通过 C2 通道渗出',
	T1078: '有效账户',
	T1190: '利用面向公众的应用',
	T1055: '进程注入',
	T1547: '启动或登录自动执行',
	T1110: '暴力破解',
	T1046: '网络服务发现',
	T1021: '远程服务',
	T1003: '操作系统凭据转储',
	T1105: '入口工具传输',
	T1571: '非标准端口',
	T1573: '加密通道',
	T1095: '非应用层协议',
	T1136: '创建账户',
	T1053: '计划任务/作业',
	T1486: '为影响而加密数据',
	T1490: '阻止系统恢复',
	T1562: '削弱防御',
	T1204: '用户执行',
	T1106: '原生 API',
	T1090: '代理',
	T1219: '远程访问软件',
	T1074: '数据暂存',
	T1560: '归档收集的数据',
	T1595: '主动扫描',
	T1592: '收集受害者主机信息',
	T1589: '收集受害者身份信息',
	T1598: '信息钓鱼',
	T1027: '混淆文件或信息',
	T1036: '伪装',
	T1057: '进程发现',
	T1082: '系统信息发现',
	T1018: '远程系统发现',
	T1049: '系统网络连接发现',
	T1083: '文件和目录发现',
	T1112: '修改注册表',
	T1543: '创建或修改系统进程',
	T1546: '事件触发执行',
	T1569: '系统服务',
	T1203: '利用客户端执行',
	T1133: '外部远程服务',
	'T1021.001': '远程桌面协议',
	T1555: '凭据管理器中存储的凭据',
	T1552: '不安全凭据',
	T1558: '窃取 Kerberos 票据',
	T1550: '使用备用身份验证材料',
	T1531: '账户访问移除',
	T1537: '传输数据到云账户',
	T1567: '通过 Web 服务渗出',
	T1048: '通过备用协议渗出',
	T1070: '指标移除',
	T1113: '屏幕捕获',
	T1125: '视频捕获',
	T1020: '自动渗出',
	T1587: '开发能力',
	T1588: '获取能力',
	T1608: '准备阶段能力'
};

export function mitreLabel(
	id: string | null | undefined,
	name: string | null | undefined,
	dict: Record<string, string>
): string {
	const safeId = (id ?? '').trim();
	const safeName = (name ?? '').trim();
	const zh = safeId ? dictLabel(dict, safeId) : undefined;
	if (zh) return `${safeId} · ${zh}`;
	return [safeId, safeName].filter(Boolean).join(' · ');
}

export function mitreTacticLabel(
	id: string | null | undefined,
	name: string | null | undefined
): string {
	return mitreLabel(id, name, MITRE_TACTIC_ZH);
}

export function mitreTechniqueLabel(
	id: string | null | undefined,
	name: string | null | undefined
): string {
	return mitreLabel(id, name, MITRE_TECHNIQUE_ZH);
}

export interface TriageStatusMeta {
	label: string;
	className: string;
}

/**
 * Triage status colors for DOM inline bars and legends. CSS custom properties
 * follow the active theme automatically; ECharts options should use
 * `chartPalette(theme).status` for concrete hex values.
 */
export const TRIAGE_STATUS_COLORS: Record<AlertStateStatus, string> = {
	open: 'var(--color-st-open)',
	acknowledged: 'var(--color-st-ack)',
	closed: 'var(--color-st-closed)',
	false_positive: 'var(--color-st-fp)'
};

/** LED dot background class for each triage status (never used as body text color). */
export function triageStatusMeta(status: string): TriageStatusMeta {
	switch (status) {
		case 'acknowledged':
			return {
				label: '已确认',
				className: 'bg-st-ack'
			};
		case 'closed':
			return {
				label: '已关闭',
				className: 'bg-st-closed'
			};
		case 'false_positive':
			return {
				label: '误报',
				className: 'bg-st-fp'
			};
		case 'open':
		default:
			return {
				label: '待处理',
				className: 'bg-st-open'
			};
	}
}

export function statusActionLabel(status: AlertStateStatus): string {
	switch (status) {
		case 'acknowledged':
			return '已确认';
		case 'closed':
			return '已关闭';
		case 'false_positive':
			return '标记为误报';
		case 'open':
		default:
			return '重新打开';
	}
}

/** Confirmation notice shown after a triage action succeeds. */
export function triageNoticeLabel(status: AlertStateStatus): string {
	switch (status) {
		case 'acknowledged':
			return '已确认';
		case 'closed':
			return '已关闭';
		case 'false_positive':
			return '已标记为误报';
		case 'open':
		default:
			return '已重新打开';
	}
}

/**
 * Triage status displayed for a list row. The local state cache (opened drawer
 * or completed action) wins over the row's persisted `triage_status`, and rows
 * without any status default to open.
 */
export function resolveTriageStatus(
	localStatus: string | null | undefined,
	alertStatus: string | null | undefined
): AlertStateStatus {
	const status = localStatus ?? alertStatus;
	switch (status) {
		case 'acknowledged':
		case 'closed':
		case 'false_positive':
		case 'open':
			return status;
		default:
			return 'open';
	}
}

/** List-row alert count; rows from non-list sources (e.g. SSE) show an em dash. */
export function alertCountLabel(count: number | null | undefined): string {
	if (count === null || count === undefined || !Number.isFinite(count)) return '—';
	return String(count);
}

export function formatBytes(value: number): string {
	if (!Number.isFinite(value) || value < 0) return '—';
	if (value < 1024) return `${value} B`;
	if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
	if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
	return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

/** Flow ids are decimal strings; keep every digit and show "—" when absent. */
export function formatFlowId(flowId: string | null | undefined): string {
	const trimmed = (flowId ?? '').trim();
	return trimmed || '—';
}

/** Compact flow id for dense cards (first 4 + last 4 digits); full digits stay in `title`. */
export function formatShortFlowId(flowId: string | null | undefined): string {
	const trimmed = (flowId ?? '').trim();
	if (!trimmed) return '—';
	if (trimmed.length <= 12) return trimmed;
	return `${trimmed.slice(0, 4)}…${trimmed.slice(-4)}`;
}

export function timelineKindLabel(kind: string): string {
	switch (kind) {
		case 'alert':
			return '告警';
		case 'flow':
			return '流记录';
		case 'dns':
			return 'DNS';
		case 'tls':
			return 'TLS';
		case 'http':
			return 'HTTP';
		default:
			return kind || '事件';
	}
}
