import {
	ApiError,
	type WatchHitsTarget,
	type WatchImportIssue,
	type WatchImportResult,
	type WatchTarget,
	type WatchTargetInput,
	type WatchTargetStats,
	type WatchTargetUpdateInput,
	type WatchTrafficSample
} from '../api/client';
import { normalizeCidr, normalizeIpAddress } from '../alerts/filters';
import { formatBytes, severityBadge } from '../alerts/format';
import { formatNumber, formatTimestamp } from '../utils/format';
import { UUID_RE } from './filters';

export const WATCH_TARGET_TYPE_OPTIONS = [
	{
		value: 'ip',
		label: 'IP 地址',
		placeholder: '203.0.113.10',
		hint: '单个 IPv4 或 IPv6 地址，不接受 CIDR 网段'
	},
	{
		value: 'cidr',
		label: '网段',
		placeholder: '203.0.113.0/24',
		hint: 'IPv4 或 IPv6 网段，前缀长度不能为 0'
	},
	{
		value: 'port',
		label: '端口',
		placeholder: '443',
		hint: '1-65535 的端口，仅匹配目的端口（dest_port）'
	},
	{
		value: 'domain',
		label: '域名',
		placeholder: 'example.com',
		hint: '精确域名及其子域名，不含通配符，仅匹配 DNS/TLS/HTTP 名称'
	}
] as const;

export const WATCH_PRIORITY_OPTIONS = [
	{ value: 'low', label: '低' },
	{ value: 'normal', label: '普通' },
	{ value: 'high', label: '高' },
	{ value: 'critical', label: '紧急' }
] as const;

export const WATCH_MATCH_OPTIONS = [
	{ value: 'any', label: '全部' },
	{ value: 'hit', label: '有命中' },
	{ value: 'alerts', label: '已产生告警' },
	{ value: 'traffic', label: '有流量' },
	{ value: 'no_traffic', label: '无流量' },
	{ value: 'no_hit', label: '无命中' }
] as const;

export const WATCH_DRAWER_DAY_OPTIONS = [7, 14, 30, 90] as const;

export const WATCHLIST_MATCH_HINT =
	'命中筛选按当前统计窗口计算；“有命中”包含告警或流量任一命中；选择非“全部”时会扫描候选项，命中统计不可用时返回错误。';
export const WATCHLIST_PORT_SCOPE_HINT = '端口目标仅匹配告警与流量的目的端口（dest_port），不匹配来源端口。';
export const WATCHLIST_DOMAIN_SCOPE_HINT =
	'域名目标匹配自身及子域名，作用于事件（DNS 查询、TLS SNI、HTTP Host）的精确名称匹配；告警数据不含域名字段，不关联告警。';
export const WATCHLIST_FLOW_RETENTION_HINT = '流量记录保留 14 天，超过保留期的窗口只反映已保留数据。';
export const WATCHLIST_EXPORT_HINT = '导出当前筛选（不含命中筛选与统计窗口），最多导出 1000 个目标。';
export const WATCHLIST_IMPORT_LIMIT_HINT = '单次导入最大 256 KiB、500 行；逐行校验，重复项会跳过。';
export const WATCHLIST_IMPORT_FORMAT_HINT =
	'CSV 表头需包含 target_type 和 value 列；JSON 支持目标数组或带 targets 数组的导出对象。';
export const WATCHLIST_PASSIVE_NOTE = '被动数据基于已入库事件实时聚合，不新增持久化记录；列表窗口最长 30 天。';

export function targetTypeLabel(value: string): string {
	return WATCH_TARGET_TYPE_OPTIONS.find((option) => option.value === value)?.label ?? '未知';
}

export function targetTypeOption(value: string) {
	return (
		WATCH_TARGET_TYPE_OPTIONS.find((option) => option.value === value) ??
		WATCH_TARGET_TYPE_OPTIONS[0]
	);
}

export function priorityLabel(value: string): string {
	return WATCH_PRIORITY_OPTIONS.find((option) => option.value === value)?.label ?? (value || '未知');
}

export function priorityMeta(value: string): { label: string; className: string } {
	switch (value) {
		case 'critical':
			return {
				label: '紧急',
				className: 'border border-sev1-line bg-sev1-bg text-sev1'
			};
		case 'high':
			return {
				label: '高',
				className: 'border border-sev2-line bg-sev2-bg text-sev2'
			};
		case 'low':
			return {
				label: '低',
				className: 'border border-line bg-sunken text-ink-2'
			};
		case 'normal':
		default:
			return {
				label: '普通',
				className: 'border border-sev4-line bg-sev4-bg text-sev4'
			};
	}
}

export function matchLabel(value: string): string {
	return WATCH_MATCH_OPTIONS.find((option) => option.value === value)?.label ?? '全部';
}

export function statsStatusLabel(status: string): string {
	switch (status) {
		case 'ok':
			return '正常';
		case 'partial':
			return '部分不可用';
		case 'unavailable':
			return '命中统计暂不可用';
		default:
			return '未知';
	}
}

export function hitStateLabel(stats: WatchTargetStats | null | undefined): string {
	if (!stats || stats.hit === null || stats.hit === undefined) return '未知';
	return stats.hit ? '有命中' : '无命中';
}

export function hitStateClass(stats: WatchTargetStats | null | undefined): string {
	if (stats?.hit === true) return 'border border-ok-line bg-ok-bg text-ok';
	if (stats?.hit === false) return 'border border-line bg-sunken text-ink-3';
	return 'border border-line bg-sunken text-ink-3';
}

/** Alerts column count text: unsupported → 不适用, unavailable/missing → —. */
export function alertsCellCount(stats: WatchTargetStats | null | undefined): string {
	if (!stats) return '—';
	if (stats.alerts_status === 'unsupported') return '不适用';
	if (stats.alerts_status !== 'ok' || !stats.alerts) return '—';
	return formatNumber(stats.alerts.count);
}

export function alertsCellTime(stats: WatchTargetStats | null | undefined): string {
	if (!stats || stats.alerts_status !== 'ok' || !stats.alerts?.last_at) return '';
	return formatTimestamp(stats.alerts.last_at);
}

export function trafficCellCount(stats: WatchTargetStats | null | undefined): string {
	if (!stats || stats.traffic_status !== 'ok' || !stats.traffic) return '—';
	return formatNumber(stats.traffic.count);
}

export function trafficCellTime(stats: WatchTargetStats | null | undefined): string {
	if (!stats || stats.traffic_status !== 'ok' || !stats.traffic?.last_at) return '';
	return formatTimestamp(stats.traffic.last_at);
}

export function trafficCellTitle(stats: WatchTargetStats | null | undefined): string | undefined {
	if (!stats || stats.traffic_status !== 'ok' || !stats.traffic) return undefined;
	const first = stats.traffic.first_at ? formatTimestamp(stats.traffic.first_at) : '—';
	const last = stats.traffic.last_at ? formatTimestamp(stats.traffic.last_at) : '—';
	return `首见 ${first} · 末见 ${last}`;
}

export function watchSeverityMeta(severity: string): { label: string; className: string } {
	switch (severity) {
		case 'critical':
			return severityBadge(1);
		case 'high':
			return severityBadge(2);
		case 'medium':
			return severityBadge(3);
		case 'low':
			return severityBadge(4);
		default:
			return severityBadge(0);
	}
}

export function formatStatTime(value: string | null | undefined): string {
	return value ? formatTimestamp(value) : '—';
}

export function formatWatchBytes(value: number | null | undefined): string {
	if (value === null || value === undefined) return '—';
	return formatBytes(value);
}

export function formatWatchCount(value: number | null | undefined): string {
	if (value === null || value === undefined) return '—';
	return formatNumber(value);
}

// --- form model -------------------------------------------------------------

export interface WatchTargetFormValues {
	target_type: string;
	value: string;
	name: string;
	note: string;
	group_id: string;
	tags: string;
	priority: string;
	enabled: boolean;
}

export type WatchlistFieldKey =
	| 'target_type'
	| 'value'
	| 'name'
	| 'note'
	| 'group_id'
	| 'tags'
	| 'priority'
	| 'enabled';
export type WatchlistFieldErrors = Partial<Record<WatchlistFieldKey, string>>;

export type TargetFormTarget = Pick<
	WatchTarget,
	'id' | 'target_type' | 'value' | 'name' | 'note' | 'group_id' | 'tags' | 'priority' | 'enabled'
>;

export function emptyTargetForm(): WatchTargetFormValues {
	return {
		target_type: 'ip',
		value: '',
		name: '',
		note: '',
		group_id: '',
		tags: '',
		priority: 'normal',
		enabled: true
	};
}

export function targetToForm(
	target: Pick<
		WatchTarget | WatchHitsTarget,
		'target_type' | 'value' | 'name' | 'note' | 'group_id' | 'tags' | 'priority' | 'enabled'
	>
): WatchTargetFormValues {
	return {
		target_type: target.target_type,
		value: target.value,
		name: target.name,
		note: target.note,
		group_id: target.group_id ?? '',
		tags: joinTags(target.tags),
		priority: target.priority || 'normal',
		enabled: target.enabled
	};
}

/** Split tag input by ASCII comma, Chinese comma or whitespace; dedupe in order. */
export function splitTags(input: string): string[] {
	const seen = new Set<string>();
	const tags: string[] = [];
	for (const raw of input.split(/[,，\s]+/)) {
		const trimmed = raw.trim();
		if (!trimmed || seen.has(trimmed)) continue;
		seen.add(trimmed);
		tags.push(trimmed);
	}
	return tags;
}

export function joinTags(tags: readonly string[]): string {
	return tags.join(', ');
}

function charCount(value: string): number {
	return [...value].length;
}

/** True when any ASCII control character (0x00-0x1F or 0x7F) is present. */
export function hasAsciiControl(value: string): boolean {
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (code < 0x20 || code === 0x7f) return true;
	}
	return false;
}

export function normalizeDomainValue(raw: string): string | null {
	const trimmed = raw.trim();
	if (!trimmed || trimmed.includes('*')) return null;
	const lowered = trimmed.toLowerCase();
	const normalized = lowered.endsWith('.') ? lowered.slice(0, -1) : lowered;
	if (!normalized || normalized.startsWith('.') || normalized.length > 253) return null;
	for (const label of normalized.split('.')) {
		if (!label || label.length > 63) return null;
		if (!/^[a-z0-9-]+$/.test(label)) return null;
		if (label.startsWith('-') || label.endsWith('-')) return null;
	}
	return normalized;
}

export interface TargetFormValidationResult {
	errors: WatchlistFieldErrors;
	createInput: WatchTargetInput | null;
	updateInput: WatchTargetUpdateInput | null;
}

export function validateTargetForm(
	values: WatchTargetFormValues,
	mode: 'create' | 'edit'
): TargetFormValidationResult {
	const errors: WatchlistFieldErrors = {};
	const targetType = values.target_type;
	const validType = WATCH_TARGET_TYPE_OPTIONS.some((option) => option.value === targetType);
	if (!validType) errors.target_type = '请选择有效的目标类型';

	const valueRaw = values.value.trim();
	let value = valueRaw;
	if (!valueRaw) {
		errors.value = '请输入目标值';
	} else if (validType) {
		switch (targetType) {
			case 'ip': {
				if (valueRaw.includes('/')) {
					errors.value = 'IP 目标不接受 CIDR 网段，请改用「网段」类型';
				} else {
					const normalized = normalizeIpAddress(valueRaw);
					if (!normalized) {
						errors.value = '请输入有效的 IPv4 或 IPv6 地址（例如 203.0.113.10）';
					} else {
						value = normalized;
					}
				}
				break;
			}
			case 'cidr': {
				const normalized = normalizeCidr(valueRaw);
				if (!normalized) {
					errors.value = '请输入有效的 IPv4 或 IPv6 网段（例如 203.0.113.0/24）';
				} else if (normalized.endsWith('/0')) {
					errors.value = '网段前缀不能为 0，请输入有效掩码';
				} else {
					value = normalized;
				}
				break;
			}
			case 'port': {
				if (!/^\d+$/.test(valueRaw)) {
					errors.value = '端口需为 1-65535 的整数';
				} else {
					const port = Number(valueRaw);
					if (!Number.isInteger(port) || port < 1 || port > 65535) {
						errors.value = '端口需为 1-65535 的整数';
					} else {
						value = String(port);
					}
				}
				break;
			}
			case 'domain': {
				const normalized = normalizeDomainValue(valueRaw);
				if (!normalized) {
					errors.value = '请输入有效的域名（仅支持 ASCII 字母、数字、连字符和点，不含通配符）';
				} else {
					value = normalized;
				}
				break;
			}
		}
	}

	if (hasAsciiControl(values.name)) {
		errors.name = '名称不能包含换行、Tab 或其他 ASCII 控制字符';
	}
	const name = values.name.trim();
	if (!errors.name) {
		if (mode === 'edit' && !name) {
			errors.name = '名称不能为空';
		} else if (charCount(name) > 128) {
			errors.name = '名称最多 128 个字符';
		}
	}

	if (values.note.includes('\0')) {
		errors.note = '备注不能包含 NUL 字符';
	} else {
		const note = values.note.trim();
		if (charCount(note) > 500) errors.note = '备注最多 500 个字符';
	}
	const note = values.note.trim();

	if (values.tags.includes(';')) {
		errors.tags = '标签不能包含分号（;）';
	} else if (hasAsciiControl(values.tags)) {
		errors.tags = '标签不能包含换行、Tab 或其他 ASCII 控制字符';
	} else {
		const tags = splitTags(values.tags);
		if (tags.length > 10) {
			errors.tags = '标签最多 10 个';
		} else if (tags.some((tag) => charCount(tag) > 32)) {
			errors.tags = '单个标签最多 32 个字符';
		}
	}
	const tags = splitTags(values.tags);

	if (!WATCH_PRIORITY_OPTIONS.some((option) => option.value === values.priority)) {
		errors.priority = '请选择有效的关注级别';
	}

	const groupId = values.group_id.trim();
	if (groupId && !UUID_RE.test(groupId)) {
		errors.group_id = '请选择有效的分组';
	}

	if (Object.keys(errors).length > 0) {
		return { errors, createInput: null, updateInput: null };
	}

	const normalizedType = targetType;
	const priority = values.priority;
	const enabled = Boolean(values.enabled);
	return {
		errors,
		createInput: {
			target_type: normalizedType,
			value,
			name: name || null,
			note: note || null,
			group_id: groupId || null,
			tags,
			priority,
			enabled
		},
		updateInput: {
			name,
			note: note || null,
			group_id: groupId || null,
			tags,
			priority,
			enabled
		}
	};
}

// --- group form model -------------------------------------------------------

export interface WatchGroupFormErrors {
	name?: string;
	description?: string;
}

export interface WatchGroupFormValidationResult {
	errors: WatchGroupFormErrors;
	name: string;
	description: string;
}

/** Mirror the backend group rules: name 1-64 without ASCII control chars; description ≤200. */
export function validateGroupForm(
	name: string,
	description: string
): WatchGroupFormValidationResult {
	const errors: WatchGroupFormErrors = {};
	if (hasAsciiControl(name)) {
		errors.name = '分组名称不能包含换行、Tab 或其他 ASCII 控制字符';
	}
	const trimmedName = name.trim();
	if (!errors.name) {
		if (!trimmedName) errors.name = '分组名称不能为空';
		else if (charCount(trimmedName) > 64) errors.name = '分组名称最多 64 个字符';
	}
	const trimmedDescription = description.trim();
	if (charCount(trimmedDescription) > 200) {
		errors.description = '分组描述最多 200 个字符';
	}
	return { errors, name: trimmedName, description: trimmedDescription };
}

// --- error mapping ----------------------------------------------------------

export interface WatchlistErrorView {
	message: string;
	fieldErrors: WatchlistFieldErrors;
}

function targetFieldMessage(field: WatchlistFieldKey, detail: string): string {
	const text = detail.toLowerCase();
	switch (field) {
		case 'target_type':
			return '请选择有效的目标类型';
		case 'value':
			if (text.includes('zero-length') || text.includes('zero length')) return '网段前缀不能为 0';
			if (text.includes('cidr')) return '目标值需为有效的 IPv4 或 IPv6 网段';
			if (text.includes('address')) return '目标值需为有效的 IP 地址';
			if (text.includes('port')) return '端口需为 1-65535 的整数';
			if (text.includes('domain') || text.includes('wildcard'))
				return '目标值需为有效的域名';
			return '目标值无效，请检查格式';
		case 'name':
			if (text.includes('control')) return '名称不能包含换行、Tab 或其他 ASCII 控制字符';
			return '名称需为 1-128 个字符';
		case 'note':
			if (text.includes('nul')) return '备注不能包含 NUL 字符';
			return '备注最多 500 个字符';
		case 'tags':
			if (text.includes(';') || text.includes('semicolon') || text.includes('control')) {
				return '标签不能包含分号（;）或控制字符';
			}
			if (text.includes('at most 10') || text.includes('10 tags')) return '标签最多 10 个';
			if (text.includes('32')) return '单个标签最多 32 个字符';
			return '标签无效，最多 10 个且每个最多 32 个字符';
		case 'group_id':
			return '分组不存在或已被删除，请重新选择';
		case 'priority':
			return '请选择有效的关注级别';
		case 'enabled':
			return '启用状态无效';
		default:
			return '请求参数无效';
	}
}

export function describeWatchTargetError(error: unknown): WatchlistErrorView {
	if (error instanceof ApiError) {
		if (error.status === 400) {
			const field = error.field as string | undefined;
			if (
				field &&
				['target_type', 'value', 'name', 'note', 'tags', 'group_id', 'priority', 'enabled'].includes(
					field
				)
			) {
				return {
					message: '请修正表单中标出的字段',
					fieldErrors: { [field]: targetFieldMessage(field as WatchlistFieldKey, error.detail) }
				};
			}
			if (error.detail.toLowerCase().includes('group_id')) {
				return {
					message: '请修正表单中标出的字段',
					fieldErrors: { group_id: '分组不存在或已被删除，请重新选择' }
				};
			}
			return { message: '提交内容无效，请检查填写内容。', fieldErrors: {} };
		}
		if (error.status === 409) {
			const detail = error.detail.toLowerCase();
			if (detail.includes('limit')) {
				return { message: '追踪目标数量已达上限（1000 个）。', fieldErrors: {} };
			}
			if (detail.includes('already exists') || error.field === 'value') {
				return { message: '相同类型和目标值的目标已存在。', fieldErrors: {} };
			}
			return { message: '操作冲突，请稍后重试。', fieldErrors: {} };
		}
		if (error.status === 404) {
			return { message: '追踪目标不存在或已被删除，请刷新列表。', fieldErrors: {} };
		}
		if (error.status === 401) {
			return { message: '登录状态已失效，请重新登录。', fieldErrors: {} };
		}
		if (error.status === 403) {
			return {
				message:
					error.code === 'csrf_failed'
						? '凭证已过期，请刷新页面或重新登录。'
						: '当前账号无权执行此操作。',
				fieldErrors: {}
			};
		}
		if (error.status === 503) {
			return { message: '数据服务暂不可用，请稍后重试。', fieldErrors: {} };
		}
		return { message: '请求失败，请稍后重试。', fieldErrors: {} };
	}
	if (error instanceof Error) {
		return { message: '无法连接服务，请确认服务已启动或联系管理员。', fieldErrors: {} };
	}
	return { message: '请求失败，请稍后重试。', fieldErrors: {} };
}

export interface WatchGroupErrorView {
	message: string;
	fieldErrors: Partial<Record<'name' | 'description', string>>;
}

export function describeWatchGroupError(error: unknown): WatchGroupErrorView {
	if (error instanceof ApiError) {
		if (error.status === 400) {
			if (error.field === 'name') {
				return {
					message: '请修正表单中标出的字段',
					fieldErrors: {
						name: error.detail.toLowerCase().includes('control')
							? '分组名称不能包含换行、Tab 或其他 ASCII 控制字符'
							: '分组名称需为 1-64 个字符'
					}
				};
			}
			if (error.field === 'description') {
				return {
					message: '请修正表单中标出的字段',
					fieldErrors: { description: '分组描述最多 200 个字符' }
				};
			}
			return { message: '提交内容无效，请检查填写内容。', fieldErrors: {} };
		}
		if (error.status === 409) {
			const detail = error.detail.toLowerCase();
			if (detail.includes('limit')) {
				return { message: '分组数量已达上限（100 个）。', fieldErrors: {} };
			}
			if (detail.includes('already exists') || error.field === 'name') {
				return {
					message: '请修正表单中标出的字段',
					fieldErrors: { name: '分组名称已存在' }
				};
			}
			return { message: '分组名称冲突或数量已达上限。', fieldErrors: {} };
		}
		if (error.status === 404) {
			return { message: '分组不存在或已被删除，请刷新列表。', fieldErrors: {} };
		}
		if (error.status === 401) {
			return { message: '登录状态已失效，请重新登录。', fieldErrors: {} };
		}
		if (error.status === 403) {
			return {
				message:
					error.code === 'csrf_failed'
						? '凭证已过期，请刷新页面或重新登录。'
						: '当前账号无权执行此操作。',
				fieldErrors: {}
			};
		}
		if (error.status === 503) {
			return { message: '数据服务暂不可用，请稍后重试。', fieldErrors: {} };
		}
		return { message: '请求失败，请稍后重试。', fieldErrors: {} };
	}
	if (error instanceof Error) {
		return { message: '无法连接服务，请确认服务已启动或联系管理员。', fieldErrors: {} };
	}
	return { message: '请求失败，请稍后重试。', fieldErrors: {} };
}

export function describeWatchImportError(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 400) {
			const detail = error.detail.toLowerCase();
			if (detail.includes('must be at most') && (detail.includes('262144') || detail.includes('bytes'))) {
				return '导入内容超过 256 KiB 上限';
			}
			if (detail.includes('must not be empty')) return '导入内容不能为空';
			if (detail.includes('must contain at most') && detail.includes('rows')) {
				return '导入数据行最多 500 行';
			}
			if (detail.includes('not valid json')) return 'JSON 格式无效，请检查内容';
			if (detail.includes('not valid csv')) return 'CSV 格式无效，请检查内容';
			if (detail.includes('csv header must include')) {
				return 'CSV 表头必须包含 target_type 和 value 列';
			}
			if (detail.includes('json import must be an array')) {
				return 'JSON 需为目标数组或包含 targets 数组的对象';
			}
			if (error.field === 'content') return '导入内容无效，请检查格式与字段';
			return '导入请求无效，请检查格式与内容';
		}
		if (error.status === 401) return '登录状态已失效，请重新登录。';
		if (error.status === 403) {
			return error.code === 'csrf_failed'
				? '凭证已过期，请刷新页面或重新登录。'
				: '当前账号无权执行导入操作。';
		}
		if (error.status === 503) return '数据服务暂不可用，请稍后重试。';
		return '导入失败，请稍后重试。';
	}
	if (error instanceof Error) return '无法连接服务，请确认服务已启动或联系管理员。';
	return '导入失败，请稍后重试。';
}

const IMPORT_ISSUE_REASONS: Record<string, string> = {
	invalid_type: '目标类型无效（仅支持 ip、cidr、port、domain）',
	invalid_value: '目标值无效或格式不正确',
	invalid_name: '名称无效（需为 1-128 个字符）',
	invalid_note: '备注无效（最多 500 个字符）',
	invalid_priority: '关注级别无效（仅支持 low、normal、high、critical）',
	invalid_enabled: '启用标记无效（仅支持 true 或 false）',
	invalid_tags: '标签无效（最多 10 个、每个最多 32 个字符）',
	invalid_group: '分组字段格式无效（需为字符串或 null）',
	group_not_found: '分组不存在',
	duplicate_existing: '与已有目标重复，已跳过',
	duplicate_in_file: '与文件内前面的行重复，已跳过',
	limit_exceeded: '追踪目标数量已达上限（1000 个）'
};

export function importIssueReason(issue: Pick<WatchImportIssue, 'code'> | string): string {
	const code = typeof issue === 'string' ? issue : issue.code;
	return IMPORT_ISSUE_REASONS[code] ?? '该行校验失败';
}

const IMPORT_ISSUE_FIELDS: Record<string, string> = {
	target_type: '目标类型',
	value: '目标值',
	name: '名称',
	note: '备注',
	group: '分组',
	tags: '标签',
	priority: '关注级别',
	enabled: '启用',
	row: '行'
};

export function importIssueFieldLabel(field: string): string {
	return IMPORT_ISSUE_FIELDS[field] ?? (field || '—');
}

export function importReportSummary(report: WatchImportResult): string {
	return `${report.dry_run ? '校验' : '导入'}完成：共 ${report.total_rows} 行，新建 ${report.created}，跳过 ${report.skipped}，失败 ${report.failed}`;
}

// --- quick links ------------------------------------------------------------

export interface WatchLinkWindow {
	from?: string | null;
	to?: string | null;
}

export interface WatchLinkBases {
	alerts?: string;
	flows?: string;
	events?: string;
	assets?: string;
}

interface WatchLinkTarget {
	target_type: string;
	value: string;
}

function linkBase(bases: WatchLinkBases, key: keyof WatchLinkBases, fallback: string): string {
	return bases[key] ?? fallback;
}

function applyWindow(params: URLSearchParams, window?: WatchLinkWindow | null): void {
	if (!window) return;
	if (window.from) params.set('from', window.from);
	if (window.to) params.set('to', window.to);
}

function withQuery(base: string, params: URLSearchParams): string {
	const search = params.toString();
	return search ? `${base}?${search}` : base;
}

/**
 * Link to `/alerts` matching the target: IP/CIDR → `cidr`, port → `dst_port`.
 * Domain targets return null (alerts have no domain column).
 */
export function buildAlertsLink(
	target: WatchLinkTarget,
	window?: WatchLinkWindow | null,
	bases: WatchLinkBases = {}
): string | null {
	const params = new URLSearchParams();
	if (target.target_type === 'ip' || target.target_type === 'cidr') {
		params.set('cidr', target.value.trim());
	} else if (target.target_type === 'port') {
		params.set('dst_port', target.value.trim());
	} else {
		return null;
	}
	applyWindow(params, window);
	return withQuery(linkBase(bases, 'alerts', '/alerts'), params);
}

/**
 * Link to `/flows`: IP → `ip`, CIDR → `cidr`, port → `dst_port`.
 * Domain targets return null (flows have no domain column).
 */
export function buildFlowsLink(
	target: WatchLinkTarget,
	window?: WatchLinkWindow | null,
	bases: WatchLinkBases = {}
): string | null {
	const params = new URLSearchParams();
	if (target.target_type === 'ip') {
		params.set('ip', target.value.trim());
	} else if (target.target_type === 'cidr') {
		params.set('cidr', target.value.trim());
	} else if (target.target_type === 'port') {
		params.set('dst_port', target.value.trim());
	} else {
		return null;
	}
	applyWindow(params, window);
	return withQuery(linkBase(bases, 'flows', '/flows'), params);
}

/**
 * Link to `/events` for domain targets. Events filter `domain` exactly
 * (case-insensitive) per event type; DNS is the default tab.
 */
export function buildEventsLink(
	target: WatchLinkTarget,
	window?: WatchLinkWindow | null,
	bases: WatchLinkBases = {}
): string | null {
	if (target.target_type !== 'domain') return null;
	const params = new URLSearchParams();
	params.set('type', 'dns');
	params.set('domain', target.value.trim());
	applyWindow(params, window);
	return withQuery(linkBase(bases, 'events', '/events'), params);
}

/** Link to the passive discovery view: IP → host profile, domain → domain search. */
export function buildPassiveLink(
	target: WatchLinkTarget,
	bases: WatchLinkBases = {}
): string | null {
	if (target.target_type !== 'ip' && target.target_type !== 'domain') return null;
	const params = new URLSearchParams();
	params.set('view', 'passive');
	if (target.target_type === 'ip') {
		params.set('type', 'hosts');
		params.set('host', target.value.trim());
	} else {
		params.set('type', 'domains');
		params.set('q', target.value.trim());
	}
	return withQuery(linkBase(bases, 'assets', '/assets'), params);
}

export function buildAlertSampleLink(alertId: string, bases: WatchLinkBases = {}): string {
	const params = new URLSearchParams();
	params.set('alert_id', alertId);
	return withQuery(linkBase(bases, 'alerts', '/alerts'), params);
}

/** Deep link from one hits traffic sample to its flow or event. */
export function buildTrafficSampleLink(
	sample: Pick<WatchTrafficSample, 'source' | 'flow_id' | 'domain'>,
	bases: WatchLinkBases = {}
): string | null {
	const flowId = (sample.flow_id ?? '').trim();
	if (sample.source === 'flows') {
		if (!flowId) return null;
		const params = new URLSearchParams({ flow_id: flowId });
		return withQuery(linkBase(bases, 'flows', '/flows'), params);
	}
	if (sample.source === 'dns' || sample.source === 'tls' || sample.source === 'http') {
		const params = new URLSearchParams({ type: sample.source });
		if (flowId) params.set('flow_id', flowId);
		else if (sample.domain?.trim()) params.set('domain', sample.domain.trim());
		else return null;
		return withQuery(linkBase(bases, 'events', '/events'), params);
	}
	return null;
}
