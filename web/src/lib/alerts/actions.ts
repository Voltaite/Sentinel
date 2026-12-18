import {
	ApiError,
	describeApiError,
	type AlertItem,
	type AlertStateStatus,
	type SuppressionMatchType
} from '../api/client';
import { parseShanghaiDateTimeLocal } from '../utils/format';
import { parseRfc3339Ms } from './filters';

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

/** Chinese message for a failed triage action (state PATCH). */
export function triageErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'anonymous') return '开放模式下匿名操作不可用，请登录后重试';
			return '当前账号无权执行处置操作（需要 analyst 或 admin）';
		}
		if (error.status === 404) return '告警不存在或已超出查询窗口';
		if (error.status === 400) {
			const detail = error.detail || error.message;
			return `请求参数无效：${detail}`;
		}
		if (error.status === 409) {
			return `操作冲突：${error.detail || error.message}`;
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
			return `抑制规则无效：${error.detail || error.message}`;
		}
	}
	return describeApiError(error);
}

export function isValidMatchType(value: string): value is SuppressionMatchType {
	return (
		value === 'category' || value === 'tag' || value === 'mitre_tactic' || value === 'signature'
	);
}

/** Field values that best match the alert for each suppression match type. */
export function suppressionSuggestions(alert: AlertItem): Record<SuppressionMatchType, string> {
	return {
		signature: String(alert.signature_id),
		category: alert.category,
		tag: alert.tags[0] ?? '',
		mitre_tactic: alert.mitre_tactic_id || alert.mitre_tactic_name
	};
}

export interface SuppressionForm {
	match_type: SuppressionMatchType;
	match_value: string;
	reason: string;
	/** Value of `<input type="datetime-local">` or an RFC 3339 string; empty = never expires. */
	expires_at: string;
}

export interface SuppressionRequestPayload {
	match_type: SuppressionMatchType;
	match_value: string;
	reason: string | null;
	expires_at: string | null;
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
	if (!form.match_value.trim()) return '匹配值不能为空';
	const expires = form.expires_at.trim();
	if (expires) {
		const ms = parseRfc3339Ms(expires);
		if (ms === null) return '过期时间需为 RFC 3339 时间';
		if (ms <= now) return '过期时间必须晚于当前时间';
	}
	return null;
}

export function buildSuppressionRequest(
	form: SuppressionForm,
	expiresAtIso?: string
): SuppressionRequestPayload {
	const matchValue = form.match_value.trim();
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
	return {
		match_type: form.match_type,
		match_value: matchValue,
		reason: reason || null,
		expires_at: expires
	};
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
			return '当前账号无权执行批量处置操作（需要 analyst 或 admin）';
		}
		if (error.status === 400) {
			const detail = error.detail || error.message;
			return `批量处置参数无效：${detail}`;
		}
		if (error.status === 500) {
			return '批量处置失败：数据库写入失败，所有告警均未修改，请稍后重试';
		}
		return describeApiError(error);
	}
	return '请求失败';
}

/** Fallback download filename for an alert export report. */
export function alertExportFilename(alertId: string, headerFilename?: string | null): string {
	return headerFilename?.trim() || `alert-${alertId.trim()}.json`;
}
