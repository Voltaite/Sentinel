import { ApiError } from '../api/client';

/** Default landing page after a successful login or when visiting /login signed in. */
export const DEFAULT_LANDING = '/dashboard';

/** Basic client-side validation of the login form; returns a message or null. */
export function validateLoginForm(username: string, password: string): string | null {
	if (!username.trim()) return '请输入用户名';
	if (!password) return '请输入密码';
	return null;
}

/**
 * Only allow same-origin absolute paths as a post-login target. Values such as
 * `//evil.example` or `/login` fall back to the default landing page.
 */
export function sanitizeRedirect(raw: string | null | undefined, fallback = DEFAULT_LANDING): string {
	if (!raw) return fallback;
	const value = raw.trim();
	if (!value.startsWith('/') || value.startsWith('//')) return fallback;
	if (value.startsWith('/login')) return fallback;
	if (value.startsWith('/\\')) return fallback;
	for (const ch of value) {
		const code = ch.charCodeAt(0);
		if (code < 0x20 || code === 0x7f) return fallback;
	}
	return value;
}

/**
 * Turn a login failure into a Chinese message. 401 means bad credentials,
 * 429 comes with a Retry-After hint that is surfaced to the user.
 */
export function loginErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return '用户名或密码错误';
		if (error.status === 429) {
			if (error.retryAfterSeconds !== undefined) {
				return `登录尝试过于频繁，请在 ${error.retryAfterSeconds} 秒后重试`;
			}
			return '登录尝试过于频繁，请稍后再试';
		}
		if (error.status === 403) return '当前账号无法登录';
		if (error.status === 503) return '服务暂时不可用，请稍后重试';
		return `登录失败（HTTP ${error.status}）：${error.detail || error.message}`;
	}
	if (error instanceof Error) return `无法连接后端：${error.message}`;
	return '登录失败，请稍后重试';
}
