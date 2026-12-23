import type {
	AuditItem,
	SettingsExport,
	SettingsImportRequest,
	SettingsVersionItem,
	TokenCreateInput,
	TokenScope,
	TokenSummary
} from '../api/client';
import { translateNtpControlError } from '../ntp/ntp';
import { formatTimestamp } from '../utils/format';
import { auditActionLabel, configKeyLabel } from './labels';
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
	className: 'border border-line bg-sunken text-ink-3'
};

/** Version row `status` from `config_versions`. */
export function versionStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'applied':
			return {
				label: '已应用',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'superseded':
			return {
				label: '已被取代',
				className: 'border border-line bg-sunken text-ink-3'
			};
		case 'rejected':
			return { label: '被拒绝', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'draft':
			return { label: '草稿', className: 'border border-primary-line bg-primary-tint text-primary' };
		default:
			return { label: '未知', className: neutral.className };
	}
}

/** Audit row `result` values. */
export function auditResultMeta(result: string | null | undefined): BadgeMeta {
	switch (result) {
		case 'success':
			return {
				label: '成功',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'failure':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'rate_limited':
			return {
				label: '限速',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		default:
			return { label: '—', className: neutral.className };
	}
}

export function auditActionText(action: string): string {
	return auditActionLabel(action);
}

/** Actor label for a version row: username first, then id, then CLI. */
export function versionActorLabel(
	item: Pick<SettingsVersionItem, 'actor_username' | 'actor_id'>
): string {
	if (item.actor_username) return item.actor_username;
	if (item.actor_id) return `用户 ${item.actor_id}`;
	return '系统任务';
}

export function versionSourceLabel(sourceVersion: number | null | undefined): string {
	return sourceVersion == null ? '—' : `基于 v${sourceVersion}`;
}

/** Customer-facing label for a generated runtime file; never expose directories. */
export function generatedFileNameLabel(path: string): string {
	const base = (path ?? '').split(/[\\/]/).pop()?.trim() ?? '';
	switch (base) {
		case 'suricata.yaml':
			return '检测引擎配置';
		case 'rules-include.yaml':
			return '规则包含文件';
		case 'retention-policy.json':
			return '数据保留策略';
		case 'syslog.json':
			return 'Syslog 配置';
		case 'sentinel.toml':
			return 'Sentinel 配置';
		default:
			return '配置文件';
	}
}

function isSafeChineseDetail(text: string): boolean {
	const withoutAllowed = text.replace(/\b(?:Sentinel|NTP|HTTP|HTTPS|TLS|URL|CSV|IP|API|TOML|Syslog)\b/gi, '');
	if (/[A-Za-z]{2,}/.test(withoutAllowed)) return false;
	return /[\u4e00-\u9fff]/.test(text);
}

function sanitizeVersionDetail(text: string): string | null {
	let cleaned = text
		.replace(/https?:\/\/[^\s"'<>]+/gi, '服务地址')
		.replace(/\/(?:etc|var|run|usr|opt|srv|home|tmp|root|proc|sys|dev|lib|mnt|media|data)(?:\/[^\s,;:)]*)?/gi, '本地路径')
		.replace(/\b[\w.-]+\.(?:conf|sh|service|socket|sock|yaml|yml|toml|json|rules)\b/gi, '配置文件')
		.replace(/\bsentinel-control\.socket\b/gi, '服务控制组件')
		.replace(/\bchronyc\b/gi, '主机时间同步服务')
		.replace(/\b(?:systemd-timesyncd|chronyd?|chrony|ntpsec)\b/gi, '主机时间同步服务')
		.replace(/\btimedatectl\b/gi, '主机时间同步服务')
		.replace(/\bsystemctl\b/gi, '系统服务')
		.replace(/\bhelper\b/gi, '服务控制组件')
		.replace(/\bsuricata\b/gi, '检测引擎')
		.replace(/\bclickhouse\b/gi, '数据存储')
		.replace(/\bconnection refused\b/gi, '连接被拒绝')
		.replace(/\bpermission denied\b/gi, '权限不足')
		.replace(/\bno such file or directory\b/gi, '文件或目录不存在')
		.replace(/\bis not installed\b|\bnot installed\b/gi, '未安装')
		.replace(/\bretry later\b/gi, '请稍后重试')
		.replace(/\bnot available\b|\bunavailable\b/gi, '不可用')
		.replace(/\bbusy\b/gi, '正忙')
		.replace(/\btimed? out\b/gi, '超时')
		.replace(/\bfailed\b/gi, '失败')
		.replace(/\berror\b/gi, '错误')
		.replace(/\s+/g, ' ')
		.trim();
	cleaned = cleaned.replace(/^[:：\s]+/, '').replace(/[。.;；\s]+$/, '');
	if (!cleaned) return null;
	if (!isSafeChineseDetail(cleaned)) return null;
	return cleaned;
}

const VERSION_STATUS_MESSAGES: Record<string, string> = {
	applied: '已应用',
	'candidate configuration failed validation': '配置校验未通过，已保留上一版本。',
	'bootstrap-only keys cannot be changed through settings':
		'启动期只读配置项不可通过设置修改，已保留上一版本。',
	'cannot record secret key list': '无法记录密钥项，已保留上一版本。',
	'cannot generate runtime configuration files': '无法生成运行配置文件，已保留上一版本。',
	'cannot install generated configuration files': '无法写入生成配置文件，已保留上一版本。',
	'cannot update stored secrets': '无法更新已保存的密钥，已保留上一版本。',
	'cannot prepare runtime configuration': '无法准备运行配置，已保留上一版本。',
	'cannot record generated file hashes': '无法记录生成文件校验值，已保留上一版本。',
	'cannot record configuration version': '无法记录配置版本，已保留上一版本。',
	'cannot record configuration version (host ntp rolled back)':
		'无法记录配置版本，已恢复主机时间同步配置。',
	'cannot record configuration version (host ntp rollback failed)':
		'无法记录配置版本，且主机时间同步配置恢复失败。'
};

export function versionStatusMessage(item: Pick<SettingsVersionItem, 'status_message'> & { status?: string }): string {
	const raw = item.status_message?.trim();
	if (!raw) return '—';
	const lower = raw.toLowerCase();
	const direct = VERSION_STATUS_MESSAGES[lower];
	if (direct) return direct;
	const applied = /^configuration version (\d+) applied$/i.exec(raw);
	if (applied) return `配置版本 v${applied[1]} 已应用。`;
	const ntpFailure = /^cannot apply NTP configuration on the host:\s*([\s\S]*)$/i.exec(raw);
	if (ntpFailure) {
		const reason = (ntpFailure[1] ?? '').trim();
		if (/^service control is busy\b/i.test(reason)) {
			return '无法将时间同步配置下发到主机：服务控制通道正忙，请稍后重试（已保留上一版本）。';
		}
		const translated = translateNtpControlError(reason);
		const safe = sanitizeVersionDetail(translated) ?? '主机时间同步服务操作失败，请稍后重试';
		return `无法将时间同步配置下发到主机：${safe}（已保留上一版本）。`;
	}
	const cleaned = sanitizeVersionDetail(raw);
	if (cleaned) return cleaned;
	return item.status === 'rejected' ? '配置应用未通过，已保留上一版本。' : '状态说明不可用。';
}

export function auditActorLabel(item: Pick<AuditItem, 'actor_id' | 'action' | 'object_id'>): string {
	if (item.actor_id) return item.actor_id;
	if (item.action.startsWith('auth.login') && item.object_id) {
		return `未认证（${item.object_id}）`;
	}
	return '系统 / 未认证';
}

const OBJECT_TYPE_LABELS: Record<string, string> = {
	user: '用户',
	alert: '告警',
	asset: '资产',
	pcap: '抓包文件',
	rules: '规则',
	settings: '设置',
	api_token: 'API 令牌',
	suppression: '抑制规则',
	system: '系统服务'
};

export function auditObjectLabel(item: Pick<AuditItem, 'object_type' | 'object_id'>): string {
	const type = OBJECT_TYPE_LABELS[item.object_type] ?? '其他对象';
	return item.object_id ? `${type} / ${item.object_id}` : type;
}

export function auditSourceLabel(item: Pick<AuditItem, 'source_ip'>): string {
	return item.source_ip?.trim() || '—';
}

const AUDIT_DETAIL_KEY_LABELS: Record<string, string> = {
	username: '用户名',
	object_id: '对象编号',
	role: '角色',
	route: '处理通道',
	result: '处理结果',
	truncated: '内容是否被截断',
	password_generated: '已生成临时口令',
	before: '变更前',
	after: '变更后',
	disabled: '已禁用',
	role_changed: '角色已变更',
	disabled_changed: '禁用状态已变更',
	sessions_revoked: '已撤销会话数',
	tokens_revoked: '已撤销令牌数',
	match_type: '匹配类型',
	match_value: '匹配值',
	weekdays: '生效星期',
	start_time: '开始时间',
	end_time: '结束时间',
	has_expiry: '设置过期时间',
	timezone: '时区',
	outcome: '结果',
	reason: '原因',
	enabled: '已启用',
	server_count: '服务器数量',
	operation_id: '操作编号'
};

const AUDIT_DETAIL_VALUE_LABELS: Record<string, string> = {
	success: '成功',
	succeeded: '成功',
	failure: '失败',
	failed: '失败',
	rate_limited: '操作过于频繁',
	applied: '已应用',
	resynced: '已重新同步',
	busy: '服务正忙',
	unavailable: '服务控制组件不可用',
	accepted: '已受理',
	conflict: '配置冲突',
	draft_pending: '存在未应用草稿',
	helper_busy: '服务控制组件正忙',
	control_unavailable: '服务控制组件不可用',
	control_failed: '服务控制操作失败',
	watchdog_timeout: '操作等待超时',
	settings_read_failed: '读取配置失败',
	operation_in_progress: '操作进行中',
	cooldown: '冷却中',
	rule_task_running: '规则任务进行中',
	rules_locked: '规则操作占用中',
	ntp_busy: '时间同步忙碌',
	operation_task_ended_unexpectedly: '操作任务意外结束',
	command_socket: '控制通道',
	helper: '系统服务',
	admin: '管理员',
	analyst: '分析员',
	viewer: '只读',
	category: '分类',
	tag: '标签',
	mitre_tactic: 'MITRE 战术',
	signature: '规则签名',
	src_ip: '来源 IP',
	dst_ip: '目标 IP',
	cidr: '网段',
	port: '目的端口',
	domain: '域名',
	ip: 'IP 地址',
	asset: '资产',
	suppression: '抑制规则'
};

const AUDIT_WEEKDAY_LABELS = ['', '周一', '周二', '周三', '周四', '周五', '周六', '周日'];

function auditWeekdaysLabel(value: unknown): string {
	if (!Array.isArray(value)) return auditDetailValue(value, false);
	if (value.length === 0) return '无';
	return value
		.map((item) => {
			if (typeof item === 'number' && Number.isInteger(item) && item >= 1 && item <= 7) {
				return AUDIT_WEEKDAY_LABELS[item] ?? String(item);
			}
			if (typeof item === 'string') {
				const number = Number(item);
				if (Number.isInteger(number) && number >= 1 && number <= 7) {
					return AUDIT_WEEKDAY_LABELS[number] ?? item;
				}
			}
			return auditDetailValue(item, false);
		})
		.join('、');
}

function sanitizeAuditReason(value: string): string {
	const raw = value.trim();
	if (!raw) return '—';
	const mapped = AUDIT_DETAIL_VALUE_LABELS[raw];
	if (mapped) return mapped;
	const candidate = /^(?:ntp_[a-z_]+|service control|chronyc|systemd-timesyncd|chronyd|ntpsec)/i.test(raw)
		? translateNtpControlError(raw)
		: raw;
	const cleaned = sanitizeVersionDetail(candidate) ?? sanitizeVersionDetail(raw);
	return cleaned ?? '操作未完成，请稍后重试或联系管理员';
}

const TRANSLATABLE_AUDIT_DETAIL_KEYS = new Set([
	'role',
	'outcome',
	'reason',
	'route',
	'result',
	'match_type'
]);

function auditDetailValue(value: unknown, translate: boolean, key?: string): string {
	if (value === null || value === undefined) return '—';
	if (typeof value === 'boolean') return value ? '是' : '否';
	if (typeof value === 'string') {
		const mapped = translate ? AUDIT_DETAIL_VALUE_LABELS[value] : undefined;
		if (mapped) return mapped;
		if (translate && key === 'reason') return sanitizeAuditReason(value);
		return value.trim() || '—';
	}
	if (typeof value === 'number') return String(value);
	if (Array.isArray(value)) {
		return value.length > 0
			? value.map((item) => auditDetailValue(item, translate, key)).join('、')
			: '无';
	}
	if (typeof value === 'object') {
		return formatAuditDetailObject(value as Record<string, unknown>);
	}
	return String(value);
}

function formatAuditDetailObject(record: Record<string, unknown>): string {
	const parts: string[] = [];
	for (const [key, value] of Object.entries(record)) {
		const label = AUDIT_DETAIL_KEY_LABELS[key] ?? '其他信息';
		const translate = TRANSLATABLE_AUDIT_DETAIL_KEYS.has(key);
		if (key === 'weekdays') {
			parts.push(`${label}：${auditWeekdaysLabel(value)}`);
		} else if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
			parts.push(`${label}：${formatAuditDetailObject(value as Record<string, unknown>)}`);
		} else {
			parts.push(`${label}：${auditDetailValue(value, translate, key)}`);
		}
	}
	return parts.join('；');
}

/**
 * Render audit `details` as customer-readable Chinese plain text for escaped
 * display. Known structured fields are translated; non-JSON legacy text is
 * still shown verbatim. Callers must render this as text (never `{@html}`).
 */
export function auditDetailsText(details: string | null | undefined): string {
	const trimmed = details?.trim();
	if (!trimmed) return '—';
	try {
		const parsed: unknown = JSON.parse(trimmed);
		if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
			const text = formatAuditDetailObject(parsed as Record<string, unknown>);
			return text || '—';
		}
	} catch {
		// Fall through and display the raw non-JSON text.
	}
	return trimmed;
}

export function tokenScopeMeta(scope: TokenScope | string): BadgeMeta {
	switch (scope) {
		case 'read':
			return { label: '只读', className: 'border border-primary-line bg-primary-tint text-primary' };
		case 'write':
			return {
				label: '读写',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		default:
			return { label: '未知', className: neutral.className };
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
	return keys.map(configKeyLabel).join('、');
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
			errors.push(`第 ${lineNo} 行格式无效，应为“名称=值”（或 名称=*** / 名称=）。`);
			continue;
		}
		const key = trimmed.slice(0, separator).trim();
		const value = trimmed.slice(separator + 1).trim();
		if (!key) {
			errors.push(`第 ${lineNo} 行缺少密钥项名称。`);
			continue;
		}
		if (seen.has(key)) {
			errors.push(`第 ${lineNo} 行密钥项重复。`);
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
		errors.config_toml = '请粘贴或从导出结果复制配置内容。';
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
			`密钥覆盖项数超过上限 ${MAX_IMPORT_SECRET_ENTRIES} 条；当前 ${Object.keys(parsed.secrets).length} 条。`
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

export interface SecretTemplateDisplay {
	text: string;
	aliases: Record<string, string>;
}

const SECRET_LABEL_FORBIDDEN =
	/(?:Suricata|ClickHouse|\bEVE\b|ET Open|Emerging Threats|abuse\.ch|SSLBL|ThreatFox|URLhaus|Feodo|IPsum|MaxMind|GeoLite|DB-IP|auth[-_]key|storage_clickhouse|rules\.sources|storage\.clickhouse|\/api\/)/i;

function isSafeSecretDisplayLabel(label: string): boolean {
	const trimmed = label.trim();
	if (!trimmed || !/[\u4e00-\u9fff]/.test(trimmed)) return false;
	if (/[._\\/]/.test(trimmed)) return false;
	if (SECRET_LABEL_FORBIDDEN.test(trimmed)) return false;
	return true;
}

/**
 * Customer-visible secret template: one `displayLabel=***` line per key with
 * Chinese labels only. Aliases map each unique display label back to its raw
 * configuration key, which stays in memory until the import request is built.
 */
export function secretsTemplateDisplay(keys: string[]): SecretTemplateDisplay {
	const aliases: Record<string, string> = {};
	const lines: string[] = [];
	const usedCounts = new Map<string, number>();
	keys.forEach((key, index) => {
		const candidate = configKeyLabel(key);
		const base = isSafeSecretDisplayLabel(candidate)
			? candidate.trim()
			: `密钥项 ${index + 1}`;
		let label = base;
		if (Object.prototype.hasOwnProperty.call(aliases, label)) {
			let suffix = (usedCounts.get(base) ?? 1) + 1;
			while (Object.prototype.hasOwnProperty.call(aliases, `${base}（${suffix}）`)) {
				suffix += 1;
			}
			label = `${base}（${suffix}）`;
			usedCounts.set(base, suffix);
		} else {
			usedCounts.set(base, 1);
		}
		aliases[label] = key;
		lines.push(`${label}=***`);
	});
	return { text: lines.join('\n'), aliases };
}

/**
 * Map display aliases back to raw configuration keys. Explicit raw keys in the
 * input take precedence over aliases; unrelated keys pass through unchanged.
 */
export function resolveSecretAliases(
	secrets: Record<string, string>,
	aliases: Record<string, string>
): Record<string, string> {
	const resolved: Record<string, string> = {};
	const hasOwn = (record: Record<string, string>, key: string): boolean =>
		Object.prototype.hasOwnProperty.call(record, key);
	for (const [key, value] of Object.entries(secrets)) {
		const mapped = hasOwn(aliases, key) ? aliases[key] : key;
		if (!mapped) continue;
		if (mapped !== key && hasOwn(secrets, mapped)) continue;
		if (mapped !== key && hasOwn(resolved, mapped)) continue;
		resolved[mapped] = value;
	}
	return resolved;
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
		errors.scope = '权限范围必须是只读或读写。';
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
