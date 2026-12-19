import {
	ApiError,
	type Me,
	type ResetPasswordInput,
	type ResetPasswordResult,
	type UserCreateInput,
	type UserCreated,
	type UserUpdateInput,
	type UserView
} from '../api/client';
import { utf8ByteLength } from './model';

export const USERNAME_MAX_BYTES = 64;

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface UserRoleOption {
	value: UserRole;
	label: string;
}

export const USER_ROLE_OPTIONS: UserRoleOption[] = [
	{ value: 'admin', label: '管理员（admin）' },
	{ value: 'analyst', label: '分析员（analyst）' },
	{ value: 'viewer', label: '只读（viewer）' }
];

export interface UserRoleBadge {
	label: string;
	className: string;
}

export function userRoleMeta(role: UserRole | string): UserRoleBadge {
	switch (role) {
		case 'admin':
			return {
				label: '管理员（admin）',
				className: 'bg-rose-50 text-rose-700 ring-1 ring-rose-200'
			};
		case 'analyst':
			return {
				label: '分析员（analyst）',
				className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200'
			};
		case 'viewer':
			return {
				label: '只读（viewer）',
				className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
			};
		default:
			return {
				label: role || '未知角色',
				className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200'
			};
	}
}

export function userRoleLabel(role: UserRole | string): string {
	switch (role) {
		case 'admin':
			return '管理员';
		case 'analyst':
			return '分析员';
		case 'viewer':
			return '只读';
		default:
			return role || '未知角色';
	}
}

export interface UserCreateFormValues {
	username: string;
	role: UserRole;
	generateTemporary: boolean;
	password: string;
}

export function emptyUserCreateForm(): UserCreateFormValues {
	return { username: '', role: 'viewer', generateTemporary: true, password: '' };
}

export interface UserCreateBuild {
	input?: UserCreateInput;
	errors: Record<string, string>;
}

function hasControlCharacter(value: string): boolean {
	for (const ch of value) {
		const code = ch.codePointAt(0) ?? 0;
		if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
	}
	return false;
}

/** Validate the create form and build the request body. */
export function buildUserCreateInput(form: UserCreateFormValues): UserCreateBuild {
	const errors: Record<string, string> = {};
	if (hasControlCharacter(form.username)) {
		errors.username = '用户名不能包含控制字符或空白字符。';
	}
	const username = form.username.trim();
	if (!username && !errors.username) {
		errors.username = '请输入用户名。';
	}
	if (username && /\s/.test(username)) {
		errors.username = '用户名不能包含控制字符或空白字符。';
	}
	if (username && utf8ByteLength(username) > USERNAME_MAX_BYTES) {
		errors.username = `用户名不能超过 ${USERNAME_MAX_BYTES} 字节（UTF-8）。`;
	}
	if (!USER_ROLE_OPTIONS.some((option) => option.value === form.role)) {
		errors.role = '角色必须为 admin、analyst 或 viewer。';
	}
	if (!form.generateTemporary && form.password !== '' && form.password.trim() === '') {
		errors.password = '口令不能为空或仅包含空白字符。';
	}
	if (Object.keys(errors).length > 0) return { errors };
	const input: UserCreateInput = { username, role: form.role };
	if (!form.generateTemporary && form.password !== '') {
		input.password = form.password;
	}
	return { input, errors };
}

export interface ResetPasswordFormValues {
	generateTemporary: boolean;
	password: string;
}

export function emptyResetPasswordForm(): ResetPasswordFormValues {
	return { generateTemporary: true, password: '' };
}

export interface ResetPasswordBuild {
	input?: ResetPasswordInput;
	errors: Record<string, string>;
}

/** Validate the reset form and build the request body. */
export function buildResetPasswordInput(form: ResetPasswordFormValues): ResetPasswordBuild {
	const errors: Record<string, string> = {};
	if (!form.generateTemporary && form.password !== '' && form.password.trim() === '') {
		errors.password = '口令不能为空或仅包含空白字符。';
	}
	if (Object.keys(errors).length > 0) return { errors };
	if (form.generateTemporary || form.password === '') return { input: {}, errors };
	return { input: { password: form.password }, errors };
}

export type OneTimePasswordKind = 'create' | 'reset';

export interface OneTimeSecret {
	username: string;
	password: string;
	kind: OneTimePasswordKind;
	/** Revoked session/token counts for reset responses. */
	sessionsRevoked?: number;
	tokensRevoked?: number;
}

export function oneTimePasswordNotice(secret: Pick<OneTimeSecret, 'username' | 'kind'>): string {
	const action = secret.kind === 'create' ? '创建用户' : '重置口令';
	return `已${action}：${secret.username} 的临时口令只显示这一次，请立即复制并妥善保存；关闭提示后无法再次查看。`;
}

export function createdWithPasswordNotice(username: string): string {
	return `已创建用户 ${username}（使用自定义口令）。`;
}

export function resetWithPasswordNotice(username: string): string {
	return `已重置用户 ${username} 的口令（使用自定义口令），该用户的会话与 API 令牌已撤销。`;
}

export function resetWithTemporaryNotice(result: Pick<ResetPasswordResult, 'username'>): string {
	return `已重置用户 ${result.username} 的口令（生成临时口令），该用户的会话与 API 令牌已撤销。`;
}

export function createdUserNotice(result: Pick<UserCreated, 'username'>): string {
	return `已创建用户 ${result.username}。`;
}

/** Whether the target is the currently signed-in account. */
export function isSelfUser(
	currentUser: Pick<Me, 'id'> | null | undefined,
	targetId: string
): boolean {
	return Boolean(currentUser?.id) && currentUser?.id === targetId;
}

/** Count enabled admin accounts in the list. */
export function enabledAdminCount(
	users: Pick<UserView, 'role' | 'disabled'>[]
): number {
	return users.filter((user) => user.role === 'admin' && !user.disabled).length;
}

/** Whether `targetId` is the last enabled admin in the list. */
export function isLastEnabledAdmin(
	users: Pick<UserView, 'id' | 'role' | 'disabled'>[],
	targetId: string
): boolean {
	const target = users.find((user) => user.id === targetId);
	if (!target || target.role !== 'admin' || target.disabled) return false;
	return enabledAdminCount(users) === 1;
}

/**
 * Why role/disable controls for one row must stay locked, or `null` when the
 * backend guard is the only remaining check (e.g. concurrent changes).
 */
export function userRestrictionReason(
	users: Pick<UserView, 'id' | 'role' | 'disabled'>[],
	currentUser: Pick<Me, 'id'> | null | undefined,
	target: Pick<UserView, 'id' | 'role' | 'disabled'>
): string | null {
	if (isSelfUser(currentUser, target.id)) {
		return '不能禁用或降级当前登录的管理员账号。';
	}
	if (isLastEnabledAdmin(users, target.id)) {
		return '不能禁用或降级最后一个启用的管理员。';
	}
	return null;
}

/**
 * Merge a refreshed user list into role drafts: keep unsaved drafts for users
 * that still exist, initialise newly listed users, and drop removed users.
 */
export function mergeRoleDrafts(
	users: Pick<UserView, 'id' | 'role'>[],
	previous: Record<string, UserRole>
): Record<string, UserRole> {
	const next: Record<string, UserRole> = {};
	for (const user of users) {
		next[user.id] = previous[user.id] ?? (user.role as UserRole);
	}
	return next;
}

/** Build a PATCH body from a role draft and/or disabled toggle. */
export function buildUserUpdateInput(
	changes: { role?: UserRole; disabled?: boolean }
): UserUpdateInput {
	const input: UserUpdateInput = {};
	if (changes.role !== undefined) input.role = changes.role;
	if (changes.disabled !== undefined) input.disabled = changes.disabled;
	return input;
}

function translateWeakReason(reason: string): string {
	const trimmed = reason.trim();
	switch (trimmed) {
		case 'it is a common weak password':
			return '常见弱口令';
		case 'it repeats a single character':
			return '单字符重复';
		case 'it is a repeated pattern':
			return '重复模式';
		case 'it is a sequential character run':
			return '连续字符序列';
		case 'it is empty or whitespace-only':
			return '空或仅空白';
		default:
			return trimmed || '过于简单';
	}
}

/** Translate user API validation messages into Chinese. */
export function translateUserValidationDetail(detail: string): string {
	const trimmed = detail.trim();
	if (!trimmed) return '请求参数校验未通过。';
	const minLength = /password must be at least (\d+) characters/i.exec(trimmed);
	if (minLength) return `口令至少需要 ${minLength[1]} 个字符。`;
	const weak = /password is too weak:\s*(.+)/i.exec(trimmed);
	if (weak) return `口令过弱：${translateWeakReason(weak[1])}，请换用更长且不常见的口令。`;
	if (/password must not be empty or whitespace-only/i.test(trimmed)) {
		return '口令不能为空或仅包含空白字符。';
	}
	if (/password must not be empty/i.test(trimmed)) {
		return '口令不能为空。';
	}
	if (/username must not be empty/i.test(trimmed)) {
		return '用户名不能为空。';
	}
	const maxBytes = /username must be at most (\d+) UTF-8 bytes/i.exec(trimmed);
	if (maxBytes) return `用户名不能超过 ${maxBytes[1]} 字节（UTF-8）。`;
	if (/username must not contain control characters or whitespace/i.test(trimmed)) {
		return '用户名不能包含控制字符或空白字符。';
	}
	if (/role must be admin, analyst or viewer/i.test(trimmed)) {
		return '角色必须为 admin、analyst 或 viewer。';
	}
	if (/at least one of role or disabled is required/i.test(trimmed)) {
		return '至少需要修改角色或禁用状态之一。';
	}
	if (/failed to parse JSON body|invalid type:|missing field/i.test(trimmed)) {
		return '请求体格式无效。';
	}
	return `校验失败：${trimmed}`;
}

function translateUserConflict(detail: string): string {
	const trimmed = detail.trim();
	if (/already exists/i.test(trimmed)) return '用户名已存在。';
	if (/last enabled admin/i.test(trimmed)) {
		return '不能禁用或降级最后一个启用的管理员。';
	}
	if (/own account/i.test(trimmed)) {
		return '不能禁用当前登录的管理员账号。';
	}
	if (/own admin role/i.test(trimmed)) {
		return '不能降级当前登录的管理员账号。';
	}
	if (/database is busy/i.test(trimmed)) {
		return '数据库繁忙，请稍后重试。';
	}
	return trimmed ? `操作冲突：${trimmed}` : '操作冲突，请刷新后重试。';
}

/** Chinese description for user management API errors. */
export function describeUserError(
	error: unknown,
	context: 'load' | 'create' | 'update' | 'reset' = 'load'
): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return '登录状态已失效，请重新登录';
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return '凭证已过期，请刷新页面或重新登录';
			if (error.code === 'anonymous') {
				return '开放模式匿名身份不能管理用户，请登录具名管理员账号。';
			}
			return '当前账号无权管理用户（仅管理员）。';
		}
		if (error.status === 404) return '用户不存在或已被删除。';
		if (error.status === 409) return translateUserConflict(error.detail || error.message);
		if (error.status === 400) return translateUserValidationDetail(error.detail || error.message);
		const detail = error.detail || error.message;
		if (context === 'load') return `加载用户列表失败：${detail || `HTTP ${error.status}`}`;
		return `请求失败（HTTP ${error.status}）：${detail || ''}`.trim();
	}
	if (error instanceof Error) return error.message || '请求失败';
	return '请求失败';
}
