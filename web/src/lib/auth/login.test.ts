import { describe, expect, it } from 'vitest';

import { ApiError } from '../api/client';
import { loginErrorMessage, sanitizeRedirect, validateLoginForm } from './login';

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

	it('reports network failures separately', () => {
		expect(loginErrorMessage(new TypeError('fetch failed'))).toBe('无法连接后端：fetch failed');
	});
});
