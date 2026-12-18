import type {
	AuditItem,
	SettingsExport,
	SettingsImportRequest,
	SettingsVersionItem,
	TokenCreateInput,
	TokenScope,
	TokenSummary
} from '../api/client';
import { formatTimestamp } from '../utils/format';
import { auditActionLabel } from './labels';
import {
	MAX_IMPORT_CONFIG_BYTES,
	MAX_IMPORT_SECRET_ENTRIES,
	utf8ByteLength
} from './model';

export interface BadgeMeta {
	label: string;
	className: string;
}

const neutral: BadgeMeta = {
	label: '未知',
	className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
};

/** Version row `status` from `config_versions`. */
export function versionStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'applied':
			return {
				label: '已应用',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'superseded':
			return {
				label: '已被取代',
				className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
			};
		case 'rejected':
			return { label: '被拒绝', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		case 'draft':
			return { label: '草稿', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
		default:
			return { label: status || '未知', className: neutral.className };
	}
}

/** Audit row `result` values. */
export function auditResultMeta(result: string | null | undefined): BadgeMeta {
	switch (result) {
		case 'success':
			return {
				label: '成功',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'failure':
			return { label: '失败', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
		case 'rate_limited':
			return {
				label: '限速',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		default:
			return { label: '—', className: neutral.className };
	}
}

export function auditActionText(action: string): string {
	const label = auditActionLabel(action);
	return label === action ? action : `${label}（${action}）`;
}

/** Actor label for a version row: username first, then id, then CLI. */
export function versionActorLabel(
	item: Pick<SettingsVersionItem, 'actor_username' | 'actor_id'>
): string {
	if (item.actor_username) return item.actor_username;
	if (item.actor_id) return `用户 ${item.actor_id}`;
	return 'CLI / 系统';
}

export function versionSourceLabel(sourceVersion: number | null | undefined): string {
	return sourceVersion == null ? '—' : `基于 v${sourceVersion}`;
}

export function versionStatusMessage(item: Pick<SettingsVersionItem, 'status_message'>): string {
	return item.status_message?.trim() || '—';
}

export function auditActorLabel(item: Pick<AuditItem, 'actor_id' | 'action' | 'object_id'>): string {
	if (item.actor_id) return item.actor_id;
	if (item.action.startsWith('auth.login') && item.object_id) {
		return `未认证（${item.object_id}）`;
	}
	return 'CLI / 未认证';
}

const OBJECT_TYPE_LABELS: Record<string, string> = {
	user: '用户',
	alert: '告警',
	asset: '资产',
	pcap: 'PCAP',
	rules: '规则',
	settings: '设置',
	api_token: 'API 令牌',
	suppression: '抑制规则'
};

export function auditObjectLabel(item: Pick<AuditItem, 'object_type' | 'object_id'>): string {
	const type = OBJECT_TYPE_LABELS[item.object_type] ?? item.object_type;
	return item.object_id ? `${type} / ${item.object_id}` : type;
}

export function auditSourceLabel(item: Pick<AuditItem, 'source_ip'>): string {
	return item.source_ip?.trim() || '—';
}

/**
 * Render audit `details` as plain text for escaped display. Valid JSON is
 * pretty-printed; anything else is shown verbatim. Callers must render this
 * as text (never `{@html}`).
 */
export function auditDetailsText(details: string | null | undefined): string {
	const trimmed = details?.trim();
	if (!trimmed) return '—';
	try {
		const parsed: unknown = JSON.parse(trimmed);
		if (parsed && typeof parsed === 'object') {
			return JSON.stringify(parsed, null, 2);
		}
	} catch {
		// Fall through and display the raw non-JSON text.
	}
	return trimmed;
}

export function tokenScopeMeta(scope: TokenScope | string): BadgeMeta {
	switch (scope) {
		case 'read':
			return { label: '只读（read）', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
		case 'write':
			return {
				label: '读写（write）',
				className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200'
			};
		default:
			return { label: scope || '未知', className: neutral.className };
	}
}

export function tokenExpiryLabel(expiresAt: string | null | undefined): string {
	if (expiresAt == null) return '永不过期';
	return formatTimestamp(expiresAt.trim());
}

export function tokenLastUsedLabel(token: Pick<TokenSummary, 'last_used_at'>): string {
	if (!token.last_used_at) return '从未使用';
	return formatTimestamp(token.last_used_at);
}

/** Human meaning of a secret value in the import form (never echo the value). */
export function secretActionLabel(value: string): string {
	if (value === '***') return '保持现有值（***）';
	if (value === '') return '清除（空串）';
	return '设置新值';
}

// --- import / export -------------------------------------------------------

export function exportFilename(entry: SettingsExport): string {
	const suffix = entry.version != null ? `v${entry.version}` : 'current';
	return `sentinel-settings-${suffix}.toml`;
}

export function exportVersionLabel(version: number | null | undefined): string {
	return version != null ? `已应用版本 v${version}` : '尚未应用版本（当前文件配置）';
}

export function secretsConfiguredLabel(keys: string[]): string {
	if (keys.length === 0) return '未配置密钥';
	return keys.join('、');
}

export interface ParsedSecrets {
	secrets: Record<string, string>;
	errors: string[];
}

/**
 * Parse the import secrets textarea. Each non-comment line is `key=value`;
 * `***` keeps the stored value, an empty value clears it, anything else sets
 * it. Whitespace around keys and values is ignored.
 */
export function parseSecretsText(text: string): ParsedSecrets {
	const secrets: Record<string, string> = {};
	const errors: string[] = [];
	const seen = new Set<string>();
	const lines = text.replace(/\r\n/g, '\n').split('\n');
	for (let index = 0; index < lines.length; index += 1) {
		const lineNo = index + 1;
		const trimmed = lines[index].trim();
		if (!trimmed || trimmed.startsWith('#')) continue;
		const separator = trimmed.indexOf('=');
		if (separator < 0) {
			errors.push(`第 ${lineNo} 行格式无效，应为“key=value”（或 key=*** / key=）。`);
			continue;
		}
		const key = trimmed.slice(0, separator).trim();
		const value = trimmed.slice(separator + 1).trim();
		if (!key) {
			errors.push(`第 ${lineNo} 行缺少密钥键名。`);
			continue;
		}
		if (seen.has(key)) {
			errors.push(`第 ${lineNo} 行密钥键重复：${key}。`);
			continue;
		}
		seen.add(key);
		secrets[key] = value;
	}
	return { secrets, errors };
}

export interface ImportFormErrors {
	config_toml?: string;
	secrets?: string;
}

export interface ImportBuildResult {
	request?: SettingsImportRequest;
	errors: ImportFormErrors;
}

/** Validate the import form and build the `POST /settings/import` body. */
export function buildImportRequest(configToml: string, secretsText: string): ImportBuildResult {
	const errors: ImportFormErrors = {};
	const toml = configToml.trim();
	if (!toml) {
		errors.config_toml = '请粘贴或从导出结果复制配置 TOML。';
	} else {
		const bytes = utf8ByteLength(toml);
		if (bytes > MAX_IMPORT_CONFIG_BYTES) {
			errors.config_toml = `配置 TOML 大小超过上限 ${MAX_IMPORT_CONFIG_BYTES} 字节（256 KiB）；当前 ${bytes} 字节。`;
		}
	}
	const parsed = parseSecretsText(secretsText);
	const secretProblems = [...parsed.errors];
	if (Object.keys(parsed.secrets).length > MAX_IMPORT_SECRET_ENTRIES) {
		secretProblems.push(
			`secrets 条目数超过上限 ${MAX_IMPORT_SECRET_ENTRIES} 条；当前 ${Object.keys(parsed.secrets).length} 条。`
		);
	}
	if (secretProblems.length > 0) errors.secrets = secretProblems.join(' ');
	if (Object.keys(errors).length > 0) return { errors };
	return {
		errors,
		request: { config_toml: toml, secrets: parsed.secrets }
	};
}

/** Template lines that keep every currently configured secret on import. */
export function secretsTemplate(keys: string[]): string {
	return keys.map((key) => `${key}=***`).join('\n');
}

// --- token creation --------------------------------------------------------

export interface TokenCreateFormValues {
	name: string;
	scope: TokenScope;
	ttl_days: string;
}

export function emptyTokenCreateForm(): TokenCreateFormValues {
	return { name: '', scope: 'read', ttl_days: '' };
}

export interface TokenCreateBuildResult {
	input?: TokenCreateInput;
	errors: Record<string, string>;
}

/** Validate the token form; empty name/ttl fall back to backend defaults. */
export function buildTokenCreateInput(values: TokenCreateFormValues): TokenCreateBuildResult {
	const errors: Record<string, string> = {};
	const input: TokenCreateInput = {};
	const name = values.name.trim();
	if (name) input.name = name;
	if (values.scope !== 'read' && values.scope !== 'write') {
		errors.scope = '权限范围必须是 read 或 write。';
	} else {
		input.scope = values.scope;
	}
	const ttlText = values.ttl_days.trim();
	if (ttlText) {
		if (!/^\d+$/.test(ttlText)) {
			errors.ttl_days = '有效期必须为 1 到 3650 之间的整数天（留空使用默认值）。';
		} else {
			const ttl = Number(ttlText);
			if (!Number.isSafeInteger(ttl) || ttl < 1 || ttl > 3650) {
				errors.ttl_days = '有效期必须为 1 到 3650 之间（0 不会被视为永不过期）。';
			} else {
				input.ttl_days = ttl;
			}
		}
	}
	if (Object.keys(errors).length > 0) return { errors };
	return { input, errors };
}

export function tokenCreatedNotice(name: string): string {
	return `已创建 API 令牌「${name}」。明文只显示这一次，请立即复制保存；关闭提示后将无法再次查看。`;
}
