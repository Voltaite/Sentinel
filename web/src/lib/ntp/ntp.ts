import { ApiError, type NtpStatusResponse, type SettingsPatch } from '../api/client';
import { formatShanghai } from '../utils/format';

/** Default NTP servers; mirrors `DEFAULT_NTP_SERVERS` in `crates/sentinel/src/config.rs`. */
export const DEFAULT_NTP_SERVERS: string[] = [
	'ntp.aliyun.com',
	'ntp.tencent.com',
	'cn.pool.ntp.org',
	'time.cloudflare.com'
];

/** Maximum number of NTP servers accepted by the backend (`MAX_NTP_SERVERS`). */
export const MAX_NTP_SERVERS = 8;

export const NTP_ERROR_EMPTY = '不能为空。';
export const NTP_ERROR_WHITESPACE = '不能包含首尾空白。';
export const NTP_ERROR_LENGTH = '长度不能超过 253 个字符。';
export const NTP_ERROR_CHARS = '只能包含字母、数字、点、冒号和连字符。';
export const NTP_ERROR_LEADING = '不能以 - 或 . 开头。';
export const NTP_ERROR_IPV4 = '不是有效的 IPv4 地址。';
export const NTP_ERROR_IPV6 = '不是有效的 IPv6 地址。';
export const NTP_ERROR_HOST = '不是有效的主机名或 IP 地址。';

const IPV4_SEGMENT_RE = /^[0-9]{1,3}$/;

function isStrictIpv4(value: string): boolean {
	const parts = value.split('.');
	if (parts.length !== 4) return false;
	for (const part of parts) {
		if (!IPV4_SEGMENT_RE.test(part)) return false;
		if (part.length > 1 && part.startsWith('0')) return false;
		const octet = Number(part);
		if (!Number.isInteger(octet) || octet < 0 || octet > 255) return false;
	}
	return true;
}

function parseIpv6Groups(part: string, allowIpv4: boolean): number | null {
	if (part === '') return 0;
	const segments = part.split(':');
	let groups = 0;
	for (let index = 0; index < segments.length; index += 1) {
		const segment = segments[index] ?? '';
		if (segment === '') return null;
		if (segment.includes('.')) {
			if (!allowIpv4 || index !== segments.length - 1) return null;
			if (!isStrictIpv4(segment)) return null;
			groups += 2;
		} else {
			if (!/^[0-9a-fA-F]{1,4}$/.test(segment)) return null;
			groups += 1;
		}
	}
	return groups;
}

/**
 * Strict IPv6 literal parser matching Rust's `Ipv6Addr::from_str` for the
 * shapes this form accepts: no brackets, port, or `%zone`, at most one `::`,
 * and an optional embedded IPv4 address in the final 32 bits.
 */
export function isValidIpv6(value: string): boolean {
	if (!value.includes(':')) return false;
	const doubleColon = value.indexOf('::');
	if (doubleColon !== -1 && value.indexOf('::', doubleColon + 1) !== -1) return false;
	if (doubleColon !== -1) {
		const leftGroups = parseIpv6Groups(value.slice(0, doubleColon), false);
		const rightGroups = parseIpv6Groups(value.slice(doubleColon + 2), true);
		if (leftGroups === null || rightGroups === null) return false;
		const total = leftGroups + rightGroups;
		return total >= 0 && total < 8;
	}
	return parseIpv6Groups(value, true) === 8;
}

/**
 * Validate one NTP server entry using the same rules as the backend
 * `validate_ntp_server` (empty/length/ASCII characters/leading `-` or `.`/
 * IPv4 or IPv6 strictness/hostname labels), with Chinese error text.
 * Returns `null` when valid. The raw value is checked; leading/trailing
 * whitespace is rejected rather than trimmed away.
 */
export function validateNtpServer(value: string): string | null {
	if (typeof value !== 'string' || value.length === 0) return NTP_ERROR_EMPTY;
	if (value.trim() !== value) return NTP_ERROR_WHITESPACE;
	if (value.length > 253) return NTP_ERROR_LENGTH;
	if (value[0] === '-' || value[0] === '.') return NTP_ERROR_LEADING;
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		const isAlnum =
			(code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
		if (!isAlnum && code !== 46 /* . */ && code !== 58 /* : */ && code !== 45 /* - */) {
			return NTP_ERROR_CHARS;
		}
	}
	let onlyDigitsAndDots = true;
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (!((code >= 48 && code <= 57) || code === 46)) {
			onlyDigitsAndDots = false;
			break;
		}
	}
	if (onlyDigitsAndDots) {
		return isStrictIpv4(value) ? null : NTP_ERROR_IPV4;
	}
	if (value.includes(':')) {
		return isValidIpv6(value) ? null : NTP_ERROR_IPV6;
	}
	for (const label of value.split('.')) {
		if (
			label.length === 0 ||
			label.length > 63 ||
			label.startsWith('-') ||
			label.endsWith('-') ||
			!/^[A-Za-z0-9-]+$/.test(label)
		) {
			return NTP_ERROR_HOST;
		}
	}
	return null;
}

export interface NtpFormInput {
	enabled: boolean;
	servers: readonly string[];
}

export interface NtpFormErrors {
	/** One error (or `null`) per server, in the same order as the input list. */
	servers: (string | null)[];
	/** Form-level error for count, enabled-empty or duplicate entries. */
	form: string | null;
}

export interface NtpFormValidation {
	valid: boolean;
	errors: NtpFormErrors;
}

/** Validate the whole NTP form using the same constraints as the backend. */
export function validateNtpForm(input: NtpFormInput): NtpFormValidation {
	const servers = Array.isArray(input.servers) ? input.servers : [];
	const serverErrors = servers.map((server) => validateNtpServer(server));
	const formErrors: string[] = [];

	if (servers.length > MAX_NTP_SERVERS) {
		formErrors.push(`最多配置 ${MAX_NTP_SERVERS} 个 NTP 服务器。`);
	}
	if (input.enabled && servers.length === 0) {
		formErrors.push('启用时间同步时至少需要 1 个 NTP 服务器。');
	}

	const seen = new Set<string>();
	const duplicates: string[] = [];
	servers.forEach((server, index) => {
		const trimmed = server.trim();
		if (!trimmed) return;
		const key = trimmed.toLowerCase();
		if (seen.has(key)) {
			const duplicateMessage = `服务器地址不能重复：${server}`;
			if (serverErrors[index] === null) {
				serverErrors[index] = duplicateMessage;
			}
			duplicates.push(server);
		} else {
			seen.add(key);
		}
	});
	if (duplicates.length > 0) {
		formErrors.push(`服务器地址不能重复：${duplicates[0]}`);
	}

	const form = formErrors.length > 0 ? formErrors.join(' ') : null;
	return {
		valid: form === null && serverErrors.every((error) => error === null),
		errors: { servers: serverErrors, form }
	};
}

/** Append an empty server when below the 8-server limit; always returns a new list. */
export function addNtpServer(list: readonly string[]): string[] {
	if (list.length >= MAX_NTP_SERVERS) return [...list];
	return [...list, ''];
}

/** Remove the server at `index`; out-of-range indices return an unchanged copy. */
export function removeNtpServer(list: readonly string[], index: number): string[] {
	if (!Number.isInteger(index) || index < 0 || index >= list.length) return [...list];
	return list.filter((_, current) => current !== index);
}

/** Move one server by `delta` (negative = up, positive = down); boundary moves are no-ops. */
export function moveNtpServer(
	list: readonly string[],
	index: number,
	delta: number
): string[] {
	const next = [...list];
	if (!Number.isInteger(index) || !Number.isInteger(delta) || delta === 0) return next;
	const target = index + delta;
	if (index < 0 || index >= next.length || target < 0 || target >= next.length) return next;
	const currentValue = next[index] ?? '';
	const targetValue = next[target] ?? '';
	next[index] = targetValue;
	next[target] = currentValue;
	return next;
}

/** Copy a server list preserving order and raw values (no trimming, empties kept). */
export function normalizeNtpServers(list: readonly string[]): string[] {
	return [...list];
}

/** Exact order- and case-sensitive comparison used for dirty tracking. */
export function serversEqual(a: readonly string[], b: readonly string[]): boolean {
	if (a.length !== b.length) return false;
	for (let index = 0; index < a.length; index += 1) {
		if (a[index] !== b[index]) return false;
	}
	return true;
}

export interface NtpSettingsValues {
	enabled: boolean;
	servers: readonly string[];
}

/** Exact comparison of the NTP enabled flag and server list. */
export function ntpValuesEqual(a: NtpSettingsValues, b: NtpSettingsValues): boolean {
	return a.enabled === b.enabled && serversEqual(a.servers, b.servers);
}

function cloneNtpValues(values: NtpSettingsValues): NtpSettingsValues {
	return { enabled: values.enabled, servers: [...values.servers] };
}

/** True when the editable draft differs from the baseline (`base`). */
export function isNtpDirty(
	base: NtpSettingsValues,
	draft: NtpSettingsValues
): boolean {
	return !ntpValuesEqual(base, draft);
}

/**
 * Draft state used to reconcile local edits with settings refreshed from the
 * server: `base` is the baseline dirty checks compare against, `draft` is the
 * form input, `latest` is the newest server snapshot, and `stale` marks a
 * dirty draft that was not rebased onto a newer `latest`.
 */
export interface NtpDraftState {
	base: NtpSettingsValues;
	draft: NtpSettingsValues;
	latest: NtpSettingsValues;
	stale: boolean;
}

/**
 * Apply a newer server snapshot: clean drafts follow it immediately; dirty
 * drafts keep `base`/`draft` and only update `latest` plus `stale=true`.
 */
export function resolveNtpDraftSync(
	state: NtpDraftState,
	incomingLatest: NtpSettingsValues
): NtpDraftState {
	if (ntpValuesEqual(state.latest, incomingLatest)) return state;
	const latest = cloneNtpValues(incomingLatest);
	if (!isNtpDirty(state.base, state.draft) || ntpValuesEqual(state.draft, latest)) {
		return {
			base: cloneNtpValues(latest),
			draft: cloneNtpValues(latest),
			latest,
			stale: false
		};
	}
	return {
		base: cloneNtpValues(state.base),
		draft: cloneNtpValues(state.draft),
		latest,
		stale: true
	};
}

/** Discard the draft and adopt the newest server snapshot as baseline. */
export function resetNtpDraftToLatest(state: NtpDraftState): NtpDraftState {
	const latest = cloneNtpValues(state.latest);
	return {
		base: cloneNtpValues(latest),
		draft: cloneNtpValues(latest),
		latest,
		stale: false
	};
}

/** Rebase on the settings returned by a successful PATCH and clear stale. */
export function applyNtpSavedValues(saved: NtpSettingsValues): NtpDraftState {
	const latest = cloneNtpValues(saved);
	return {
		base: cloneNtpValues(latest),
		draft: cloneNtpValues(latest),
		latest,
		stale: false
	};
}

/** Build the minimal `PATCH /api/v1/settings` body; returns `{}` when unchanged. */
export function buildNtpPatch(initial: NtpSettingsValues, draft: NtpSettingsValues): SettingsPatch {
	const patch: SettingsPatch = {};
	if (initial.enabled !== draft.enabled) patch.ntp_enabled = draft.enabled;
	if (!serversEqual(initial.servers, draft.servers)) patch.ntp_servers = [...draft.servers];
	return patch;
}

export type NtpTone = 'ok' | 'warn' | 'danger' | 'muted';

export interface NtpStatusModel {
	tone: NtpTone;
	statusLabel: string;
	serviceLabel: string;
	serverLabel: string;
	offsetLabel: string;
	lastSyncLabel: string;
	managedLabel: string;
	/** Translated diagnostic message, or `null` when the host reported none. */
	diagnostic: string | null;
	available: boolean;
	active: boolean;
	service: string | null;
	server: string | null;
	serverAddress: string | null;
}

function cleanText(value: string | null | undefined): string | null {
	const trimmed = value?.trim();
	return trimmed ? trimmed : null;
}

/** Signed millisecond offset such as `+52.094 ms` / `-1.200 ms`; `—` when unknown. */
export function formatNtpOffset(offsetMs: number | null | undefined): string {
	if (offsetMs === null || offsetMs === undefined || typeof offsetMs !== 'number') return '—';
	if (!Number.isFinite(offsetMs)) return '—';
	const sign = offsetMs < 0 ? '-' : '+';
	return `${sign}${Math.abs(offsetMs).toFixed(3)} ms`;
}

/** Replace host-side implementation names and paths in diagnostics with functional Chinese. */
function sanitizeHostText(text: string): string {
	return text
		.replace(/https?:\/\/[^\s"'<>]+/gi, '服务地址')
		.replace(/\bsentinel-control\.socket\b/gi, '服务控制组件')
		.replace(/\b[\w.-]+\.(?:socket|sock)\b/gi, '服务控制通道')
		.replace(
			/\/(?:etc|var|run|usr|opt|srv|home|tmp|root|proc|sys|dev|lib|mnt|media|data)(?:\/[^\s,;:)]*)?/gi,
			'本地路径'
		)
		.replace(/\b[\w.-]+\.(?:conf|sh|service|yaml|yml|toml|json|rules)\b/gi, '配置文件')
		.replace(/\bchronyc\b/gi, '主机时间同步服务')
		.replace(/\b(?:systemd-timesyncd|chronyd?|chrony|ntpsec)\b/gi, '主机时间同步服务')
		.replace(/\btimedatectl\b/gi, '主机时间同步服务')
		.replace(/\bsystemctl\b/gi, '系统服务')
		.replace(/\binstall\.sh\b/gi, '安装脚本')
		.replace(/\bhelper\b/gi, '服务控制组件')
		.replace(/\brc=(\d+)\b/gi, '退出码 $1')
		.replace(/\bconnection refused\b/gi, '连接被拒绝')
		.replace(/\bconnection reset by peer\b/gi, '连接被重置')
		.replace(/\bpermission denied\b/gi, '权限不足')
		.replace(/\bno such file or directory\b/gi, '文件或目录不存在')
		.replace(/\bdoes not include\b/gi, '未包含')
		.replace(/\bnot found\b/gi, '未找到')
		.replace(/\btimed? out\b|\btimeout\b/gi, '超时')
		.replace(/\b(?:invalid|unrecognized|unrecognised)\b/gi, '无效')
		.replace(/\b(?:cannot|can't|unable to)\b/gi, '无法')
		.replace(/\bfailed\b|\bfailure\b/gi, '失败')
		.replace(/\berror\b/gi, '错误')
		.replace(/\s+/g, ' ')
		.trim();
}

function isSafeChineseDetail(text: string): boolean {
	const withoutAllowed = text.replace(
		/\b(?:Sentinel|NTP|HTTP|HTTPS|TLS|URL|CSV|IP|API|IPv4|IPv6)\b/gi,
		''
	);
	if (/[A-Za-z]{2,}/.test(withoutAllowed)) return false;
	return /[\u4e00-\u9fff]/.test(text);
}

function cleanHostDetail(detail: string): string | null {
	const cleaned = sanitizeHostText(detail)
		.replace(/^[:：\s]+/, '')
		.replace(/[。.;；\s]+$/, '');
	if (!cleaned) return null;
	return isSafeChineseDetail(cleaned) ? cleaned : null;
}

/** Customer-facing label for the host NTP daemon name returned by the backend. */
function ntpServiceLabel(service: string | null): string {
	if (!service) return '未检测到受支持的时间同步服务';
	return '主机时间同步服务';
}

function translateStatusPart(part: string): string {
	const trimmed = part.trim();
	if (!trimmed) return '';
	if (/^no supported NTP service found\b/i.test(trimmed)) {
		return '主机上没有可管理的时间同步服务。';
	}
	if (/^service control is busy\b/i.test(trimmed)) {
		return '服务控制通道正忙（另一项服务操作正在进行），请稍后重试。';
	}
	if (/^service control channel is not installed\b/i.test(trimmed)) {
		return '服务控制组件未安装或未启动，请联系管理员检查。';
	}
	if (/^service control channel is not available\b/i.test(trimmed)) {
		return '服务控制组件不可用，请联系管理员检查。';
	}
	if (/^service control channel timed out\b/i.test(trimmed)) {
		return '服务控制通道超时，请稍后重试。';
	}
	if (/^service control channel (read|write) failed/i.test(trimmed)) {
		const detail = cleanHostDetail(
			trimmed.replace(/^service control channel (read|write) failed:?\s*/i, '')
		);
		return detail ? `服务控制通道通信失败：${detail}` : '服务控制通道通信失败，请稍后重试。';
	}
	if (/^service control closed the connection/i.test(trimmed)) {
		return '服务控制通道未返回响应，请稍后重试。';
	}
	if (/^service control channel is unavailable:?\s*/i.test(trimmed)) {
		return '服务控制组件不可用，请联系管理员检查。';
	}
	if (/^invalid ntp-status response:?\s*/i.test(trimmed)) {
		const detail = cleanHostDetail(trimmed.replace(/^invalid ntp-status response:?\s*/i, ''));
		return detail
			? `主机返回的 NTP 状态数据无效：${detail}`
			: '主机返回的 NTP 状态数据无效，请稍后重试。';
	}
	if (/^NTP configuration root is invalid$/i.test(trimmed)) {
		return 'NTP 配置根目录无效，请检查服务控制组件配置。';
	}
	if (/^status unavailable:?\s*/i.test(trimmed)) {
		const detail = cleanHostDetail(trimmed.replace(/^status unavailable:?\s*/i, ''));
		return detail ? `无法读取主机 NTP 状态：${detail}` : '无法读取主机 NTP 状态，请稍后重试。';
	}
	if (/^timedatectl returned an unrecognised sync state$/i.test(trimmed)) {
		return '主机时间同步服务返回了无法识别的同步状态。';
	}
	if (/^timedatectl did not report NTPSynchronized$/i.test(trimmed)) {
		return '主机时间同步服务未报告已同步状态。';
	}
	const timedatectlFailed = /^timedatectl (.+?) failed(?: \(rc=(\d+)\))?:?\s*(.*)$/i.exec(trimmed);
	if (timedatectlFailed) {
		const rc = timedatectlFailed[2];
		const detail = cleanHostDetail(timedatectlFailed[3] ?? '');
		const rcPart = rc ? `（退出码 ${rc}）` : '';
		return `主机时间同步服务状态查询失败${rcPart}${detail ? `：${detail}` : '，请稍后重试。'}`;
	}
	const chronycFailed = /^chronyc tracking failed(?: \(rc=(\d+)\))?:?\s*(.*)$/i.exec(trimmed);
	if (chronycFailed) {
		const rc = chronycFailed[1];
		const detail = cleanHostDetail(chronycFailed[2] ?? '');
		const rcPart = rc ? `（退出码 ${rc}）` : '';
		return `主机时间同步服务偏移查询失败${rcPart}${detail ? `：${detail}` : '，请稍后重试。'}`;
	}
	if (/^chronyc tracking did not report Leap status$/i.test(trimmed)) {
		return '主机时间同步服务未报告同步状态。';
	}
	if (/^cannot parse chrony reference time$/i.test(trimmed)) {
		return '无法解析主机时间同步服务的参考时间。';
	}
	if (/^pending settings (?:draft|changes) must be applied/i.test(trimmed)) {
		return '存在尚未保存生效的配置更改，请先保存配置后再下发 NTP 配置到主机。';
	}
	if (/^service control failed$/i.test(trimmed)) {
		return '主机服务控制操作失败。';
	}
	const fallbackDetail = cleanHostDetail(trimmed);
	return fallbackDetail
		? `诊断信息：${fallbackDetail}`
		: '主机时间同步服务返回未知状态，请稍后重试。';
}

/**
 * Translate a host status `message` (the helper joins diagnostics with `; `).
 * Known messages become Chinese; unknown parts keep the original text behind a
 * Chinese prefix so nothing is silently dropped.
 */
export function translateNtpStatusMessage(message: string | null | undefined): string | null {
	const raw = cleanText(message);
	if (!raw) return null;
	const parts = raw
		.split(/;\s+/)
		.map((part) => translateStatusPart(part))
		.filter(Boolean);
	return parts.length > 0 ? parts.join('；') : null;
}

function formatServerLabel(server: string | null, address: string | null): string {
	if (server && address && server !== address) return `${server}（${address}）`;
	if (server) return server;
	if (address) return address;
	return '—';
}

/** Build the Chinese display model for a host NTP status response. */
export function describeNtpStatus(status: NtpStatusResponse): NtpStatusModel {
	const service = cleanText(status.service);
	const server = cleanText(status.server);
	const serverAddress = cleanText(status.server_address);
	const available = Boolean(status.available) && service !== null;
	const active = Boolean(status.active);

	let tone: NtpTone;
	let statusLabel: string;
	if (!available || !service) {
		tone = 'danger';
		statusLabel = '服务不可用';
	} else if (!active) {
		tone = 'danger';
		statusLabel = '服务未运行';
	} else if (status.synchronized === true) {
		tone = 'ok';
		statusLabel = '已同步';
	} else if (status.synchronized === false) {
		tone = 'warn';
		statusLabel = '未同步';
	} else {
		tone = 'muted';
		statusLabel = '状态未知';
	}

	return {
		tone,
		statusLabel,
		serviceLabel: ntpServiceLabel(service),
		serverLabel: formatServerLabel(server, serverAddress),
		offsetLabel: formatNtpOffset(status.offset_ms),
		lastSyncLabel: formatShanghai(status.last_sync ?? null),
		managedLabel: status.managed ? '由 Sentinel 管理' : '使用系统默认配置',
		diagnostic: translateNtpStatusMessage(status.message),
		available,
		active,
		service,
		server,
		serverAddress
	};
}

const NO_NTP_SERVICE_MESSAGE = '主机上没有可管理的时间同步服务。';

/**
 * Translate a control-helper failure reason (`ntp_*: detail` or a plain helper
 * message) into Chinese. Unknown reasons keep the original text with a prefix.
 */
export function translateNtpControlError(message: string): string {
	let raw = (message ?? '').trim();
	if (!raw) return '主机 NTP 操作失败：未返回具体原因。';
	raw = raw.replace(/^error\s+/i, '');

	const codeMatch = /^(ntp_[a-z_]+)\s*:\s*(.*)$/i.exec(raw);
	if (codeMatch) {
		const code = (codeMatch[1] ?? '').toLowerCase();
		const detail = (codeMatch[2] ?? '').trim();
		switch (code) {
			case 'ntp_no_service':
				if (!detail || /^no supported NTP service found\b/i.test(detail)) {
					return NO_NTP_SERVICE_MESSAGE;
				}
				return `${NO_NTP_SERVICE_MESSAGE}（${cleanHostDetail(detail) ?? '请检查主机时间同步服务'}）`;
			case 'ntp_dir_missing':
				return '缺少 NTP 配置目录，请确认已正确安装并初始化。';
			case 'ntp_write_failed':
				return `写入 NTP 配置失败：${cleanHostDetail(detail) ?? '请检查主机配置目录权限'}`;
			case 'ntp_service_failed':
				return 'NTP 服务操作失败：服务未能启动或重载，请稍后重试。';
			case 'ntp_chrony_include_missing':
				return '主机时间同步服务的主配置未包含附加配置目录，请启用后重试。';
			case 'ntp_invalid_request':
				return `NTP 请求无效：${cleanHostDetail(detail) ?? '参数不合法'}`;
			default:
				return `NTP 操作失败：${cleanHostDetail(detail || raw) ?? '请稍后重试或联系管理员'}`;
		}
	}

	if (/^no supported NTP service found\b/i.test(raw)) return NO_NTP_SERVICE_MESSAGE;
	if (/^service control is busy\b/i.test(raw)) {
		return '服务控制通道正忙（另一项服务操作正在进行），请稍后重试。';
	}
	if (/^service control channel is not installed\b/i.test(raw)) {
		return '服务控制组件未安装或未启动，请联系管理员检查。';
	}
	if (/^service control channel is not available\b/i.test(raw)) {
		return '服务控制组件不可用，请联系管理员检查。';
	}
	if (/^service control channel timed out\b/i.test(raw)) {
		return '服务控制通道超时，请稍后重试。';
	}
	if (/^service control channel (read|write) failed/i.test(raw)) {
		const detail = cleanHostDetail(
			raw.replace(/^service control channel (read|write) failed:?\s*/i, '')
		);
		return detail ? `服务控制通道通信失败：${detail}` : '服务控制通道通信失败，请稍后重试。';
	}
	if (/^service control closed the connection/i.test(raw)) {
		return '服务控制通道未返回响应，请稍后重试。';
	}
	if (/^service control channel is unavailable:?\s*/i.test(raw)) {
		return '服务控制组件不可用，请联系管理员检查。';
	}
	if (/^invalid ntp-status response:?\s*/i.test(raw)) {
		const detail = cleanHostDetail(raw.replace(/^invalid ntp-status response:?\s*/i, ''));
		return detail
			? `主机返回的 NTP 状态数据无效：${detail}`
			: '主机返回的 NTP 状态数据无效，请稍后重试。';
	}
	if (/^pending settings (?:draft|changes) must be applied/i.test(raw)) {
		return '存在尚未保存生效的配置更改，请先保存配置后再下发 NTP 配置到主机。';
	}
	if (/^service control failed$/i.test(raw)) return '主机服务控制操作失败。';
	return `主机 NTP 控制失败：${cleanHostDetail(raw) ?? '请稍后重试或联系管理员'}`;
}

const NTP_VALIDATION_PREFIXES = [
	/^ntp\.servers\[\d+\]\s*:\s*/i,
	/^ntp\.servers\s*:\s*/i,
	/^ntp_servers\s*:\s*/i,
	/^ntp\.enabled\s*:\s*/i,
	/^ntp_enabled\s*:\s*/i
];

/** Translate backend `ntp_servers` / `ntp.servers` validation details into Chinese. */
export function translateNtpValidationDetail(detail: string): string {
	const trimmed = (detail ?? '').trim();
	if (!trimmed) return 'NTP 配置校验未通过。';
	const parts = trimmed
		.split('; ')
		.map((part) => part.trim())
		.filter(Boolean);
	const translated = parts.map((part) => {
		let body = part;
		for (const prefix of NTP_VALIDATION_PREFIXES) {
			const next = body.replace(prefix, '');
			if (next !== body) {
				body = next.trim();
				break;
			}
		}
		if (/^is not a valid hostname or IP address$/i.test(body)) return '不是有效的主机名或 IP 地址。';
		if (/^too many servers \(max \d+\)$/i.test(body)) return `最多配置 ${MAX_NTP_SERVERS} 个 NTP 服务器。`;
		if (/^at least one server is required when ntp is enabled$/i.test(body)) {
			return '启用时间同步时至少需要 1 个 NTP 服务器。';
		}
		if (/^duplicate server$/i.test(body)) return '服务器地址不能重复。';
		if (/^(?:is too long|must be at most \d+ characters)$/i.test(body)) {
			return '长度不能超过 253 个字符。';
		}
		if (/^(?:must be a boolean|invalid type:.*expected a boolean)$/i.test(body)) {
			return '启用系统时间同步必须是布尔值。';
		}
		if (/^(?:must not be empty)$/i.test(body)) return '不能为空。';
		if (/^(?:must be an array)$/i.test(body)) return 'NTP 服务器列表格式无效。';
		if (/^(?:invalid NTP server list|invalid NTP request)$/i.test(body)) {
			return 'NTP 服务器列表无效。';
		}
		return /[\u4e00-\u9fff]/.test(body) ? `NTP 配置校验失败：${body}` : 'NTP 配置校验未通过。';
	});
	return translated.join('；');
}

/**
 * Best-effort mapping of a server-side validation detail back to input rows.
 * Local validation normally catches these first; this covers races or hand
 * crafted requests where the backend rejects after a local pass.
 */
export function mapNtpServerDetailToRows(detail: string, servers: readonly string[]): (string | null)[] {
	const errors: (string | null)[] = servers.map(() => null);
	const lower = (detail ?? '').toLowerCase();
	if (lower.includes('is not a valid hostname or ip address')) {
		servers.forEach((server, index) => {
			if (validateNtpServer(server) !== null) errors[index] = '不是有效的主机名或 IP 地址。';
		});
	}
	if (lower.includes('duplicate server')) {
		const seen = new Set<string>();
		servers.forEach((server, index) => {
			const trimmed = server.trim();
			if (!trimmed) return;
			const key = trimmed.toLowerCase();
			if (seen.has(key)) {
				errors[index] = `服务器地址不能重复：${server}`;
			} else {
				seen.add(key);
			}
		});
	}
	if (lower.includes('is too long') || lower.includes('must be at most')) {
		servers.forEach((server, index) => {
			if (server.length > 253) errors[index] = '长度不能超过 253 个字符。';
		});
	}
	return errors;
}

/** Chinese description of a settings/NTP API failure (control or validation). */
export function describeNtpError(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return '登录状态已失效，请重新登录。';
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return '凭证已过期，请刷新页面或重新登录。';
			if (error.code === 'anonymous') {
				return '开放模式匿名身份不能执行此操作，请登录具名管理员账号。';
			}
			return '当前账号无权执行 NTP 操作（仅管理员）。';
		}
		if (error.status === 409) {
			const detail = (error.detail || error.message || '').trim();
			if (/pending settings (?:draft|changes) must be applied/i.test(detail)) {
				return '存在尚未保存生效的配置更改：请先通过顶栏保存应用配置，再下发 NTP 配置到主机。';
			}
			if (/service control is busy/i.test(detail)) {
				return '服务控制通道正忙（另一项服务操作正在进行），请稍后重试。';
			}
			return detail ? `操作冲突：${translateNtpControlError(detail)}` : '操作冲突，请稍后重试。';
		}
		if (error.status === 429) {
			const wait = error.retryAfterSeconds;
			if (wait !== undefined && wait > 0) {
				return `NTP 操作冷却中，请 ${wait} 秒后再试。`;
			}
			return 'NTP 操作冷却中，请稍后再试。';
		}
		if (error.status === 503) {
			const detail = (error.detail || error.message || '').trim();
			if (error.code === 'host_control_failed') {
				return translateNtpControlError(detail);
			}
			if (error.code === 'unavailable') {
				if (!detail) return '服务控制组件不可用，请联系管理员检查。';
				if (/^service control/i.test(detail)) return translateNtpControlError(detail);
				const cleaned = cleanHostDetail(detail);
				return cleaned
					? `服务控制组件不可用：${cleaned}`
					: '服务控制组件不可用，请联系管理员检查。';
			}
			const cleaned = cleanHostDetail(detail);
			return cleaned ? `服务暂不可用：${cleaned}` : '服务暂不可用，请稍后重试。';
		}
		if (error.status === 400) {
			return `校验失败：${translateNtpValidationDetail(error.detail || error.message || '')}`;
		}
		if (error.status === 500) {
			return '服务暂不可用，请稍后重试。';
		}
		return `请求失败（HTTP ${error.status}），请稍后重试。`;
	}
	if (error instanceof Error) {
		return '无法连接服务，请确认服务已启动或联系管理员。';
	}
	return '请求失败，请稍后重试。';
}
