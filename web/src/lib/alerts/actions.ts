import {
	ApiError,
	STATUS_FILTER_LIMIT_MESSAGE,
	describeApiError,
	isStatusFilterLimitDetail,
	type AlertItem,
	type AlertStateStatus,
	type SuppressionMatchType
} from '../api/client';
import { validateIpOrCidr } from '../assets/model';
import { parseShanghaiDateTimeLocal } from '../utils/format';
import { normalizeCidr, normalizeIpAddress, parseRfc3339Ms } from './filters';

export const NOTE_MAX_BYTES = 4096;

/** Only non-empty notes are sent; an empty textarea clears the stored note. */
export function normalizeNote(note: string | null | undefined): string | null {
	if (note === null || note === undefined) return null;
	const trimmed = note.trim();
	return trimmed.length === 0 ? null : note;
}

/** Validate a note against the backend's 4096-byte (UTF-8) limit. */
export function validateNote(note: string): string | null {
	const bytes = new TextEncoder().encode(note).length;
	if (bytes > NOTE_MAX_BYTES) {
		return `备注过长（${bytes} 字节），上限 ${NOTE_MAX_BYTES} 字节`;
	}
	return null;
}

export function buildAlertStateRequest(
	status: AlertStateStatus | string,
	note?: string | null
): { status: string; note: string | null } {
	return { status, note: normalizeNote(note) };
}

/** Map known backend alert validation details to actionable Chinese. */
function translateAlertActionDetail(detail: string): string | null {
	const lower = detail.trim().toLowerCase();
	if (!lower) return null;
	if (isStatusFilterLimitDetail(detail)) return STATUS_FILTER_LIMIT_MESSAGE;
	if (
		lower.includes('note must be at most 4096 bytes') ||
		lower.includes('note too long')
	) {
		return '备注内容过长（上限 4096 字节）';
	}
	if (lower.includes('status must be one of')) return '处置状态无效，请刷新页面后重试';
	if (lower.includes('assignee_id must be omitted when status is open')) {
		return '重新打开告警时不能指定负责人';
	}
	if (lower.includes('assignee_id does not refer to an active user')) {
		return '负责人无效或已停用';
	}
	if (lower.includes('assignee_id must not be empty')) return '负责人不能为空';
	if (
		lower.includes('alert_ids must be decimal') ||
		lower.includes('alert_ids must contain at least one')
	) {
		return '请重新选择要处置的告警';
	}
	if (lower.includes('alert_ids accepts at most')) return '所选告警数量超出上限';
	if (lower.includes('one or more alert_ids do not exist')) {
		return '部分告警不存在或已超出查询窗口';
	}
	if (lower.includes('from must be before to')) return '开始时间必须早于结束时间';
	if (lower.includes('status filter scan reached')) {
		return '查询范围过大，请缩小时间范围或减少筛选条件';
	}
	if (lower.includes('time range must not exceed')) return '时间范围超出上限，请缩小时间范围';
	if (lower.includes('window_seconds must be')) return '关联时间窗口无效';
	if (lower.includes('cursor')) return '查询分页参数无效，请刷新后重试';
	return null;
}

/** Map known backend suppression validation details to actionable Chinese. */
function translateSuppressionDetail(detail: string): string | null {
	const lower = detail.trim().toLowerCase();
	if (!lower) return null;
	if (
		lower.includes('match_type must be one of') ||
		lower.includes('unsupported match_type')
	) {
		return '请选择有效的匹配类型';
	}
	if (lower.includes('wildcards are not supported')) return '域名不支持通配符，需精确匹配';
	if (lower.includes('domain must be at most 253 bytes')) return '域名不能超过 253 字节';
	if (lower.includes('domain must not contain whitespace')) return '域名不能包含空白或控制字符';
	if (lower.includes('domain must not contain empty labels')) return '域名不能包含空标签';
	if (lower.includes('domain labels must be at most 63 bytes')) {
		return '单个域名标签不能超过 63 字节';
	}
	if (lower.includes('domain must contain only ascii')) {
		return '域名格式无效，IDN 请使用 punycode';
	}
	if (lower.includes('domain labels must not start or end with a hyphen')) {
		return '域名标签不能以连字符开头或结尾';
	}
	if (lower.includes('must not be empty') || lower.includes('empty domain')) {
		return '匹配值不能为空';
	}
	if (lower.includes('valid ipv4 or ipv6 address')) {
		return '匹配值需为有效的 IPv4 或 IPv6 地址';
	}
	if (lower.includes('valid ipv4 or ipv6 cidr')) {
		return '匹配值需为有效的 CIDR 网段或 IP 地址';
	}
	if (lower.includes('port number between 0 and 65535')) return '端口必须为 0-65535 的整数';
	if (lower.includes('weekdays must contain integers')) {
		return '生效星期需为 1（周一）至 7（周日）';
	}
	if (lower.includes('provided together')) {
		return '开始时间和结束时间必须同时填写或同时留空';
	}
	if (lower.includes('must differ; omit both for all day')) {
		return '开始时间和结束时间不能相同；全天请留空';
	}
	if (lower.includes('must be a local time in hh:mm')) {
		return '时间格式需为 HH:MM（00:00-23:59）';
	}
	if (lower.includes('must be an rfc 3339 timestamp')) return '过期时间格式无效';
	if (lower.includes('cursor')) return '查询分页参数无效，请刷新后重试';
	return null;
}

/** Chinese message for a failed triage action (state PATCH). */
export function triageErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'anonymous') return '开放模式下匿名操作不可用，请登录后重试';
			return '当前账号无权执行处置操作（仅分析员或管理员可执行）';
		}
		if (error.status === 404) return '告警不存在或已超出查询窗口';
		if (error.status === 400) {
			const translated = translateAlertActionDetail(error.detail);
			return translated ? `请求参数无效：${translated}` : '请求参数无效，请检查输入后重试';
		}
		if (error.status === 409) {
			return '操作冲突，告警可能已被其他操作更新，请刷新后重试';
		}
		return describeApiError(error);
	}
	return describeApiError(error);
}

export function suppressionErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 409) return '相同的抑制规则已存在';
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			return '当前账号无权创建或删除抑制规则';
		}
		if (error.status === 400) {
			const translated = translateSuppressionDetail(error.detail);
			return translated ? `抑制规则无效：${translated}` : '抑制规则无效，请检查输入后重试';
		}
	}
	return describeApiError(error);
}

export const SUPPRESSION_MATCH_TYPES: readonly SuppressionMatchType[] = [
	'category',
	'tag',
	'mitre_tactic',
	'signature',
	'src_ip',
	'dst_ip',
	'cidr',
	'port',
	'domain'
];

export const SUPPRESSION_STATUS_WEEKDAYS = [1, 2, 3, 4, 5, 6, 7] as const;

export const WEEKDAY_LABELS: Record<number, string> = {
	1: '周一',
	2: '周二',
	3: '周三',
	4: '周四',
	5: '周五',
	6: '周六',
	7: '周日'
};

export function isValidMatchType(value: string): value is SuppressionMatchType {
	return (SUPPRESSION_MATCH_TYPES as readonly string[]).includes(value);
}

function suggestedCidr(ip: string): string {
	const normalized = normalizeIpAddress(ip);
	if (!normalized) return '';
	return `${normalized}/${normalized.includes(':') ? 128 : 32}`;
}

/** Field values that best match the alert for each suppression match type. */
export function suppressionSuggestions(alert: AlertItem): Record<SuppressionMatchType, string> {
	return {
		signature: String(alert.signature_id),
		category: alert.category,
		tag: alert.tags[0] ?? '',
		mitre_tactic: alert.mitre_tactic_id || alert.mitre_tactic_name,
		src_ip: alert.src_ip,
		dst_ip: alert.dest_ip,
		cidr: suggestedCidr(alert.src_ip),
		port: String(alert.dest_port),
		domain: ''
	};
}

export interface SuppressionForm {
	match_type: SuppressionMatchType;
	match_value: string;
	reason: string;
	/** Value of `<input type="datetime-local">` or an RFC 3339 string; empty = never expires. */
	expires_at: string;
	/** 1 = Monday .. 7 = Sunday; omitted or [] means every day. */
	weekdays?: number[];
	/** Local `HH:MM` in the backend `rules.timezone`; must be paired with end_time. */
	start_time?: string;
	/** Local `HH:MM`; earlier than start_time spans midnight. */
	end_time?: string;
}

export interface SuppressionRequestPayload {
	match_type: SuppressionMatchType;
	match_value: string;
	reason: string | null;
	expires_at: string | null;
	weekdays?: number[];
	start_time?: string;
	end_time?: string;
}

const LOCAL_HHMM_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

export interface NormalizedSuppressionValue {
	value: string;
	error: string | null;
}

/** Client-side mirror of the backend `match_value` validation/normalization. */
export function normalizeSuppressionValue(
	matchType: SuppressionMatchType,
	raw: string
): NormalizedSuppressionValue {
	const trimmed = raw.trim();
	switch (matchType) {
		case 'src_ip':
		case 'dst_ip': {
			if (!trimmed) return { value: '', error: '请输入 IP 地址' };
			const normalized = normalizeIpAddress(trimmed);
			if (!normalized) return { value: trimmed, error: '不是有效的 IPv4 或 IPv6 地址' };
			return { value: normalized, error: null };
		}
		case 'cidr': {
			if (!trimmed) return { value: '', error: '请输入 CIDR 网段或 IP 地址' };
			const checked = validateIpOrCidr(trimmed);
			if (!checked.ok) return { value: trimmed, error: checked.error };
			const normalized = normalizeCidr(trimmed);
			if (!normalized) return { value: trimmed, error: 'CIDR 网段无效' };
			return { value: normalized, error: null };
		}
		case 'port': {
			if (!trimmed) return { value: '', error: '请输入端口号（0-65535）' };
			if (!/^\d{1,5}$/.test(trimmed) || Number(trimmed) > 65535) {
				return { value: trimmed, error: '端口必须是 0-65535 的整数（0 表示缺失端口）' };
			}
			return { value: String(Number(trimmed)), error: null };
		}
		case 'domain': {
			if (!trimmed) return { value: '', error: '请输入域名' };
			if (trimmed.includes('*')) {
				return { value: trimmed, error: '域名不支持通配符，需精确匹配' };
			}
			const lowered = trimmed.toLowerCase();
			const stripped = lowered.endsWith('.') ? lowered.slice(0, -1) : lowered;
			if (!stripped) return { value: stripped, error: '请输入域名' };
			if (new TextEncoder().encode(stripped).length > 253) {
				return { value: stripped, error: '域名不能超过 253 字节' };
			}
			const hasControlOrWhitespace = [...stripped].some((character) => {
				const code = character.charCodeAt(0);
				return /\s/.test(character) || code <= 0x1f || code === 0x7f;
			});
			if (hasControlOrWhitespace) {
				return { value: stripped, error: '域名不能包含空白或控制字符' };
			}
			for (const label of stripped.split('.')) {
				if (!label) return { value: stripped, error: '域名不能包含空标签' };
				if (label.length > 63) {
					return { value: stripped, error: '单个域名标签不能超过 63 字节' };
				}
				if (!/^[a-z0-9_-]+$/.test(label)) {
					return {
						value: stripped,
						error: '域名只能包含 ASCII 字母、数字、连字符和下划线（IDN 请用 punycode）'
					};
				}
				if (label.startsWith('-') || label.endsWith('-')) {
					return { value: stripped, error: '域名标签不能以连字符开头或结尾' };
				}
			}
			return { value: stripped, error: null };
		}
		default:
			if (!trimmed) return { value: '', error: '匹配值不能为空' };
			return { value: trimmed, error: null };
	}
}

function sortedWeekdays(days: number[] | undefined): number[] {
	if (!days || days.length === 0) return [...SUPPRESSION_STATUS_WEEKDAYS];
	return [...new Set(days)].sort((left, right) => left - right);
}

/** Human-readable weekday summary for the suppression list and tests. */
export function weekdaysText(weekdays: number[] | null | undefined): string {
	const days = sortedWeekdays(weekdays ?? undefined);
	if (days.length === 7) return '每天';
	if (days.join(',') === '1,2,3,4,5') return '周一至周五';
	if (days.join(',') === '6,7') return '周末';
	return days.map((day) => WEEKDAY_LABELS[day] ?? String(day)).join('、');
}

/** Human-readable local-time window, including cross-midnight orientation. */
export function suppressionWindowText(
	weekdays: number[] | null | undefined,
	startTime: string | null | undefined,
	endTime: string | null | undefined
): string {
	const days = weekdaysText(weekdays);
	const start = (startTime ?? '').trim();
	const end = (endTime ?? '').trim();
	if (!start && !end) return `${days} 全天`;
	const cross = Boolean(start && end && start > end);
	return `${days} ${start}–${end}${cross ? '（跨午夜，星期按开始日算）' : ''}`;
}

/** Window label for one suppression row returned by the API. */
export function suppressionWindowLabel(item: {
	weekdays?: number[] | null;
	start_time?: string | null;
	end_time?: string | null;
}): string {
	return suppressionWindowText(item.weekdays, item.start_time, item.end_time);
}

/**
 * Validate and convert the raw `<input type="datetime-local">` value, which is
 * interpreted as Beijing time (Asia/Shanghai, UTC+8), to a UTC ISO string. An
 * unparseable or calendar-invalid non-empty value is an error, never a silent
 * "never expires".
 */
export function resolveSuppressionExpiry(rawLocal: string): {
	iso: string | null;
	error: string | null;
} {
	const trimmed = rawLocal.trim();
	if (!trimmed) return { iso: null, error: null };
	const date = parseShanghaiDateTimeLocal(trimmed);
	if (!date) {
		return { iso: null, error: '过期时间格式无效' };
	}
	return { iso: date.toISOString(), error: null };
}

export function validateSuppressionForm(
	form: SuppressionForm,
	now = Date.now()
): string | null {
	if (!isValidMatchType(form.match_type)) return '请选择有效的匹配类型';
	const normalized = normalizeSuppressionValue(form.match_type, form.match_value);
	if (normalized.error) return normalized.error;
	if (form.weekdays !== undefined) {
		if (form.weekdays.some((day) => !Number.isInteger(day) || day < 1 || day > 7)) {
			return '星期取值必须为 1（周一）到 7（周日）';
		}
	}
	const start = (form.start_time ?? '').trim();
	const end = (form.end_time ?? '').trim();
	if (start || end) {
		if (!start || !end) return '开始时间和结束时间必须同时填写或同时留空';
		if (!LOCAL_HHMM_RE.test(start)) return '开始时间格式需为 HH:MM（00:00-23:59）';
		if (!LOCAL_HHMM_RE.test(end)) return '结束时间格式需为 HH:MM（00:00-23:59）';
		if (start === end) return '开始时间和结束时间不能相同；全天请留空';
	}
	const expires = form.expires_at.trim();
	if (expires) {
		const ms = parseRfc3339Ms(expires);
		if (ms === null) return '过期时间需为标准时间格式';
		if (ms <= now) return '过期时间必须晚于当前时间';
	}
	return null;
}

export function buildSuppressionRequest(
	form: SuppressionForm,
	expiresAtIso?: string
): SuppressionRequestPayload {
	const normalized = normalizeSuppressionValue(form.match_type, form.match_value);
	const matchValue = normalized.error ? form.match_value.trim() : normalized.value;
	const reason = form.reason.trim();
	let expires: string | null = null;
	if (expiresAtIso !== undefined) {
		const trimmed = expiresAtIso.trim();
		if (trimmed) {
			if (parseRfc3339Ms(trimmed) === null) {
				throw new Error('过期时间格式无效');
			}
			expires = trimmed;
		}
	} else if (form.expires_at.trim()) {
		const raw = form.expires_at.trim();
		if (parseRfc3339Ms(raw) !== null) {
			expires = new Date(raw).toISOString();
		} else {
			const parsed = parseShanghaiDateTimeLocal(raw);
			if (!parsed) throw new Error('过期时间格式无效');
			expires = parsed.toISOString();
		}
	}
	const payload: SuppressionRequestPayload = {
		match_type: form.match_type,
		match_value: matchValue,
		reason: reason || null,
		expires_at: expires
	};
	if (form.weekdays !== undefined && form.weekdays.length > 0) {
		payload.weekdays = sortedWeekdays(form.weekdays);
	}
	const start = (form.start_time ?? '').trim();
	const end = (form.end_time ?? '').trim();
	if (start && end) {
		payload.start_time = start;
		payload.end_time = end;
	}
	return payload;
}

/** Fallback download filename if the server omits Content-Disposition. */
export function pcapDownloadFilename(flowId: string, headerFilename?: string | null): string {
	return headerFilename?.trim() || `${flowId.trim()}.pcap.zst`;
}

/** Backend limit on unique alert ids in one batch state request. */
export const MAX_BATCH_ALERTS = 200;

export interface BatchAlertStatePayload {
	alert_ids: string[];
	status: string;
	note?: string | null;
	assignee_id?: string | null;
}

/** Deduplicate ids and include note/assignee only when supplied. */
export function buildBatchStateRequest(
	alertIds: string[],
	status: AlertStateStatus | string,
	note?: string | null,
	assigneeId?: string | null
): BatchAlertStatePayload {
	const unique: string[] = [];
	const seen = new Set<string>();
	for (const raw of alertIds) {
		const id = raw.trim();
		if (!id || seen.has(id)) continue;
		seen.add(id);
		unique.push(id);
	}
	const payload: BatchAlertStatePayload = { alert_ids: unique, status };
	const normalizedNote = normalizeNote(note);
	if (normalizedNote !== null) payload.note = normalizedNote;
	const trimmedAssignee = (assigneeId ?? '').trim();
	// `open` clears assignment; never send an assignee for it.
	if (status !== 'open' && trimmedAssignee) payload.assignee_id = trimmedAssignee;
	return payload;
}

/** Whether a blank batch note needs an explicit clear-confirmation prompt. */
export function batchNeedsEmptyNoteConfirm(note: string | null | undefined): boolean {
	return (note ?? '').trim().length === 0;
}

/** Chinese message for a failed batch triage action. */
export function batchErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'anonymous') return '开放模式下匿名操作不可用，请登录后重试';
			return '当前账号无权执行批量处置操作（仅分析员或管理员可执行）';
		}
		if (error.status === 400) {
			const translated = translateAlertActionDetail(error.detail);
			return translated
				? `批量处置参数无效：${translated}`
				: '批量处置参数无效，请检查输入后重试';
		}
		if (error.status === 500) {
			return '批量处置失败：数据库写入失败，所有告警均未修改，请稍后重试';
		}
		return describeApiError(error);
	}
	return describeApiError(error);
}

/** Fallback download filename for an alert export report. */
export function alertExportFilename(alertId: string, headerFilename?: string | null): string {
	return headerFilename?.trim() || `alert-${alertId.trim()}.json`;
}
