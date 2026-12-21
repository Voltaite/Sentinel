import { describe, expect, it } from 'vitest';

import { ApiError } from '../api/client';
import { authErrorMessage, loginErrorMessage, sanitizeRedirect, validateLoginForm } from './login';

describe('validateLoginForm', () => {
	it('requires a non-empty username', () => {
		expect(validateLoginForm('', 'secret')).toBe('请输入用户名');
		expect(validateLoginForm('   ', 'secret')).toBe('请输入用户名');
	});

	it('requires a password', () => {
		expect(validateLoginForm('alice', '')).toBe('请输入密码');
	});

	it('accepts a filled form', () => {
		expect(validateLoginForm('alice', 'secret')).toBeNull();
	});
});

describe('sanitizeRedirect', () => {
	it('keeps internal paths with query strings', () => {
		expect(sanitizeRedirect('/alerts')).toBe('/alerts');
		expect(sanitizeRedirect('/alerts?severity=1')).toBe('/alerts?severity=1');
	});

	it('falls back to /dashboard when missing or unsafe', () => {
		expect(sanitizeRedirect(null)).toBe('/dashboard');
		expect(sanitizeRedirect('')).toBe('/dashboard');
		expect(sanitizeRedirect('/login')).toBe('/dashboard');
		expect(sanitizeRedirect('/login?redirectTo=/alerts')).toBe('/dashboard');
		expect(sanitizeRedirect('//evil.example/alerts')).toBe('/dashboard');
		expect(sanitizeRedirect('https://evil.example/alerts')).toBe('/dashboard');
		expect(sanitizeRedirect('/alerts\r\nSet-Cookie: x')).toBe('/dashboard');
	});
});

describe('loginErrorMessage', () => {
	it('maps 401 to a generic bad-credentials message', () => {
		expect(
			loginErrorMessage(new ApiError(401, 'invalid_credentials', 'invalid username or password'))
		).toBe('用户名或密码错误');
	});

	it('shows the Retry-After hint on 429', () => {
		const error = new ApiError(429, 'rate_limited', 'too many failed attempts', {
			retryAfterSeconds: 37
		});
		expect(loginErrorMessage(error)).toBe('登录尝试过于频繁，请在 37 秒后重试');
	});

	it('handles 429 without a Retry-After header', () => {
		const error = new ApiError(429, 'rate_limited', 'too many failed attempts');
		expect(loginErrorMessage(error)).toBe('登录尝试过于频繁，请稍后再试');
	});

	it('reports network failures as a service connection message', () => {
		const message = loginErrorMessage(new TypeError('fetch failed'));
		expect(message).toBe('无法连接服务，请确认服务已启动或联系管理员');
		expect(message).not.toContain('后端');
		expect(message).not.toContain('fetch failed');
	});

	it('uses a generic message for unexpected HTTP failures without exposing raw details', () => {
		const message = loginErrorMessage(new ApiError(500, 'internal', 'ClickHouse error: query at /var/lib/x'));
		expect(message).toBe('登录失败，请稍后重试');
		expect(message).not.toContain('ClickHouse');
		expect(message).not.toContain('/var/lib');
	});

	it('maps auth errors with functional Chinese and a caller fallback', () => {
		expect(authErrorMessage(new TypeError('fetch failed'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员'
		);
		expect(authErrorMessage(new ApiError(403, 'csrf_failed', 'bad'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(authErrorMessage(new ApiError(403, 'forbidden', 'no'))).toBe('当前账号无权执行此操作');
		expect(authErrorMessage(new ApiError(503, 'unavailable', 'x'))).toBe('服务暂时不可用，请稍后重试');
		expect(authErrorMessage(new ApiError(500, 'internal', 'boom'), '无法加载会话')).toBe('无法加载会话');
	});
});
