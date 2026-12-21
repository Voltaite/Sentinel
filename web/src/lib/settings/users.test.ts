import { describe, expect, it } from 'vitest';

import { ApiError, type UserView } from '../api/client';
import {
	USER_ROLE_OPTIONS,
	buildResetPasswordInput,
	buildUserCreateInput,
	buildUserUpdateInput,
	createdUserNotice,
	createdWithPasswordNotice,
	describeUserError,
	emptyResetPasswordForm,
	emptyUserCreateForm,
	enabledAdminCount,
	isLastEnabledAdmin,
	isSelfUser,
	mergeRoleDrafts,
	oneTimePasswordNotice,
	resetWithPasswordNotice,
	resetWithTemporaryNotice,
	translateUserValidationDetail,
	userRestrictionReason,
	userRoleLabel,
	userRoleMeta
} from './users';

function user(overrides: Partial<UserView> = {}): UserView {
	return {
		id: 'u-1',
		username: 'alice',
		role: 'viewer',
		disabled: false,
		created_at: '2026-12-18T00:00:00Z',
		updated_at: '2026-12-18T00:00:00Z',
		...overrides
	};
}

describe('user role and form helpers', () => {
	it('labels roles in Chinese', () => {
		expect(USER_ROLE_OPTIONS.map((option) => option.value)).toEqual([
			'admin',
			'analyst',
			'viewer'
		]);
		expect(USER_ROLE_OPTIONS.map((option) => option.label)).toEqual(['管理员', '分析员', '只读']);
		expect(userRoleLabel('admin')).toBe('管理员');
		expect(userRoleLabel('analyst')).toBe('分析员');
		expect(userRoleLabel('viewer')).toBe('只读');
		expect(userRoleLabel('other' as never)).toBe('未知角色');
		expect(userRoleMeta('admin').label).toBe('管理员');
		expect(userRoleMeta('analyst').label).toBe('分析员');
		expect(userRoleMeta('viewer').label).toBe('只读');
		expect(userRoleMeta('unknown').label).toBe('未知角色');
	});

	it('validates the create form and omits the password when generating one', () => {
		const empty = emptyUserCreateForm();
		expect(empty).toEqual({
			username: '',
			role: 'viewer',
			generateTemporary: true,
			password: ''
		});
		const missing = buildUserCreateInput({ ...empty, username: '   ' });
		expect(missing.input).toBeUndefined();
		expect(missing.errors.username).toBeTruthy();

		for (const badName of [
			'a b',
			'bad\u0000name',
			'line\nbreak',
			'\tAlice',
			'Alice\n',
			'\u0000Alice'
		]) {
			const bad = buildUserCreateInput({ ...empty, username: badName });
			expect(bad.input, badName).toBeUndefined();
			expect(bad.errors.username, badName).toBeTruthy();
		}
		const tooLong = buildUserCreateInput({ ...empty, username: 'a'.repeat(65) });
		expect(tooLong.input).toBeUndefined();
		expect(tooLong.errors.username).toContain('64');
		const multibyte = buildUserCreateInput({ ...empty, username: '用'.repeat(22) }); // 66 bytes
		expect(multibyte.input).toBeUndefined();
		expect(multibyte.errors.username).toContain('64');

		const generated = buildUserCreateInput({
			...empty,
			username: '  alice  ',
			role: 'analyst',
			generateTemporary: true,
			password: 'leftover-password'
		});
		expect(generated.errors).toEqual({});
		expect(generated.input).toEqual({ username: 'alice', role: 'analyst' });
		expect('password' in (generated.input ?? {})).toBe(false);

		const customBlank = buildUserCreateInput({
			...empty,
			username: 'bob',
			role: 'viewer',
			generateTemporary: false,
			password: ''
		});
		expect(customBlank.errors).toEqual({});
		expect(customBlank.input).toEqual({ username: 'bob', role: 'viewer' });
		expect('password' in (customBlank.input ?? {})).toBe(false);

		const customMissing = buildUserCreateInput({
			...empty,
			username: 'bob',
			generateTemporary: false,
			password: '   '
		});
		expect(customMissing.input).toBeUndefined();
		expect(customMissing.errors.password).toBeTruthy();

		const custom = buildUserCreateInput({
			...empty,
			username: 'bob',
			role: 'admin',
			generateTemporary: false,
			password: 'Tz9#vK2mQp7!long'
		});
		expect(custom.errors).toEqual({});
		expect(custom.input).toEqual({
			username: 'bob',
			role: 'admin',
			password: 'Tz9#vK2mQp7!long'
		});

		const badRole = buildUserCreateInput({
			...empty,
			username: 'carol',
			role: 'owner' as never
		});
		expect(badRole.input).toBeUndefined();
		expect(badRole.errors.role).toBeTruthy();
	});

	it('validates the reset form and builds an empty body for generated passwords', () => {
		expect(emptyResetPasswordForm()).toEqual({ generateTemporary: true, password: '' });
		expect(buildResetPasswordInput(emptyResetPasswordForm()).input).toEqual({});
		expect(buildResetPasswordInput({ generateTemporary: false, password: '' }).input).toEqual({});
		const missing = buildResetPasswordInput({ generateTemporary: false, password: '  ' });
		expect(missing.input).toBeUndefined();
		expect(missing.errors.password).toBeTruthy();
		const custom = buildResetPasswordInput({
			generateTemporary: false,
			password: 'AnotherStrong!234'
		});
		expect(custom.input).toEqual({ password: 'AnotherStrong!234' });
	});

	it('keeps unsaved role drafts for existing users and drops removed ones', () => {
		const merged = mergeRoleDrafts(
			[
				{ id: 'u-1', role: 'viewer' },
				{ id: 'u-2', role: 'admin' },
				{ id: 'u-3', role: 'analyst' }
			],
			{ 'u-1': 'analyst', 'u-old': 'viewer' }
		);
		expect(merged).toEqual({
			'u-1': 'analyst',
			'u-2': 'admin',
			'u-3': 'analyst'
		});
	});

	it('builds PATCH inputs with only present fields', () => {
		expect(buildUserUpdateInput({ role: 'analyst' })).toEqual({ role: 'analyst' });
		expect(buildUserUpdateInput({ disabled: true })).toEqual({ disabled: true });
		expect(buildUserUpdateInput({ role: 'viewer', disabled: false })).toEqual({
			role: 'viewer',
			disabled: false
		});
		expect(buildUserUpdateInput({})).toEqual({});
	});
});

describe('self and last-admin guard helpers', () => {
	const adminA = user({ id: 'a', username: 'admin-a', role: 'admin' });
	const adminB = user({ id: 'b', username: 'admin-b', role: 'admin' });
	const viewer = user({ id: 'v', username: 'viewer', role: 'viewer' });

	it('identifies the current account and enabled admins', () => {
		expect(isSelfUser({ id: 'a' }, 'a')).toBe(true);
		expect(isSelfUser({ id: 'a' }, 'b')).toBe(false);
		expect(isSelfUser(null, 'a')).toBe(false);
		expect(enabledAdminCount([adminA, adminB, viewer])).toBe(2);
		expect(enabledAdminCount([adminA, { ...adminB, disabled: true }, viewer])).toBe(1);
		expect(isLastEnabledAdmin([adminA], 'a')).toBe(true);
		expect(isLastEnabledAdmin([adminA, adminB], 'a')).toBe(false);
		expect(isLastEnabledAdmin([adminA, { ...adminB, disabled: true }], 'a')).toBe(true);
		expect(isLastEnabledAdmin([viewer], 'v')).toBe(false);
	});

	it('locks self and last-admin rows in the UI', () => {
		expect(userRestrictionReason([adminA, adminB], { id: 'a' }, adminA)).toContain('当前登录');
		expect(userRestrictionReason([adminA], { id: 'a' }, adminA)).toContain('当前登录');
		expect(userRestrictionReason([adminA, adminB], { id: 'a' }, adminB)).toBeNull();
		expect(userRestrictionReason([adminA], { id: 'other' }, adminA)).toContain('最后一个启用');
		expect(userRestrictionReason([adminA, adminB], { id: 'a' }, viewer)).toBeNull();
	});
});

describe('one-time password and error text', () => {
	it('explains that a temporary password is shown once', () => {
		const create = oneTimePasswordNotice({ username: 'alice', kind: 'create' });
		expect(create).toContain('alice');
		expect(create).toContain('只显示这一次');
		const reset = oneTimePasswordNotice({ username: 'bob', kind: 'reset' });
		expect(reset).toContain('bob');
		expect(reset).toContain('只显示这一次');
		expect(createdUserNotice({ username: 'carol' })).toContain('carol');
		expect(createdWithPasswordNotice('carol')).toContain('carol');
		expect(resetWithPasswordNotice('carol')).toContain('会话与 API 令牌已撤销');
		expect(resetWithTemporaryNotice({ username: 'carol' })).toContain('临时口令');
	});

	it('translates password validation details into Chinese', () => {
		expect(translateUserValidationDetail('password must be at least 12 characters')).toBe(
			'口令至少需要 12 个字符。'
		);
		expect(translateUserValidationDetail('password is too weak: it is a common weak password')).toBe(
			'口令过弱：常见弱口令，请换用更长且不常见的口令。'
		);
		expect(translateUserValidationDetail('password must not be empty or whitespace-only')).toContain(
			'空白'
		);
		expect(translateUserValidationDetail('username must not be empty')).toContain('用户名');
		expect(translateUserValidationDetail('at least one of role or disabled is required')).toContain(
			'至少'
		);
		expect(
			translateUserValidationDetail('username must be at most 64 UTF-8 bytes')
		).toContain('64');
		expect(
			translateUserValidationDetail(
				'username must not contain control characters or whitespace'
			)
		).toContain('内部空白');
		expect(translateUserValidationDetail('role must be admin, analyst or viewer')).toBe(
			'角色必须为管理员、分析员或只读。'
		);
		expect(translateUserValidationDetail('some unknown english failure')).toBe(
			'请求参数校验未通过，请检查填写内容。'
		);
		expect(translateUserValidationDetail('some unknown english failure')).not.toContain('unknown');
	});

	it('maps user API errors with conflicts and auth failures', () => {
		expect(
			describeUserError(
				new ApiError(409, 'conflict', 'username "alice" already exists'),
				'create'
			)
		).toBe('用户名已存在。');
		expect(
			describeUserError(
				new ApiError(409, 'conflict', 'cannot disable or demote the last enabled admin'),
				'update'
			)
		).toContain('最后一个启用的管理员');
		expect(
			describeUserError(
				new ApiError(409, 'conflict', 'an administrator cannot disable their own account'),
				'update'
			)
		).toContain('当前登录的管理员');
		expect(
			describeUserError(
				new ApiError(409, 'conflict', 'database is busy; retry the operation'),
				'update'
			)
		).toContain('数据库繁忙');
		expect(
			describeUserError(
				new ApiError(400, 'invalid_argument', 'password must be at least 8 characters', {
					field: 'password'
				}),
				'create'
			)
		).toBe('口令至少需要 8 个字符。');
		expect(
			describeUserError(new ApiError(403, 'csrf_failed', 'bad csrf'), 'create')
		).toContain('凭证已过期');
		expect(
			describeUserError(new ApiError(403, 'forbidden', 'role viewer'), 'load')
		).toContain('仅管理员');
		expect(describeUserError(new ApiError(404, 'not_found', 'no user'), 'reset')).toContain(
			'用户不存在'
		);
		expect(describeUserError(new ApiError(401, 'unauthorized', 'auth'), 'load')).toContain(
			'登录状态已失效'
		);
		const internal = describeUserError(new ApiError(500, 'internal', 'boom'), 'load');
		expect(internal).toContain('加载用户列表失败');
		expect(internal).not.toContain('boom');
		const internalAction = describeUserError(
			new ApiError(500, 'internal', 'internal server error'),
			'create'
		);
		expect(internalAction).not.toMatch(/internal server error/i);
		expect(internalAction).toContain('请稍后重试');
		const network = describeUserError(new TypeError('Failed to fetch'), 'load');
		expect(network).toBe('无法连接服务，请确认服务已启动或联系管理员。');
		expect(network).not.toMatch(/failed to fetch/i);
	});
});
