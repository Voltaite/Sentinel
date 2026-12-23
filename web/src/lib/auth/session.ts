import { get, writable } from 'svelte/store';

import {
	ApiError,
	advanceAuthEpoch,
	api,
	clearCsrfToken,
	getAuthEpoch,
	getMe,
	login as apiLogin,
	logout as apiLogout,
	setBearerToken,
	setCsrfToken,
	setUnauthorizedHandler,
	type ApiClient,
	type Me
} from '../api/client';
import { authErrorMessage } from './login';

export type SessionStatus = 'loading' | 'authenticated' | 'anonymous' | 'error';

export interface SessionState {
	/** `loading` only before the first `/auth/me` settles (or while retrying an error). */
	status: SessionStatus;
	/** The signed-in user, or the `anonymous` identity in open mode. */
	user: Me | null;
	/** Non-401 `/auth/me` failure shown on the session error screen. */
	error: string | null;
}

export const sessionStore = writable<SessionState>({
	status: 'loading',
	user: null,
	error: null
});

let inflight: Promise<void> | null = null;
/** Bumped whenever a manual login/logout or 401 invalidates an in-flight restore. */
let revision = 0;

function clearLocalSession(): void {
	clearCsrfToken();
	setBearerToken(null);
	sessionStore.set({ status: 'anonymous', user: null, error: null });
}

// A 401 from any API call (except /auth/login) means the session is gone, but
// only if it belongs to the current auth epoch: a stale request from before a
// re-login must not sign out the new session.
setUnauthorizedHandler((epoch) => {
	if (epoch !== getAuthEpoch()) return;
	advanceAuthEpoch();
	revision += 1;
	inflight = null;
	clearLocalSession();
});

/**
 * Resolve the current identity with `GET /api/v1/auth/me`.
 *
 * - 200 (including the open-mode `anonymous` identity) → `authenticated`
 * - 401 → `anonymous` (the route guard sends the user to /login)
 * - anything else → `error`, unless a known-good session already exists
 *
 * Concurrent calls share one request. Navigation revalidation keeps the
 * current status (authenticated or anonymous) so moving to /login does not
 * flash a loading screen; only the initial bootstrap and error retries show
 * `loading`.
 */
export function restoreSession(client: ApiClient = api): Promise<void> {
	if (inflight) return inflight;
	const ticket = revision;
	const current = get(sessionStore);
	if (current.status === 'error') {
		sessionStore.set({ status: 'loading', user: null, error: null });
	}

	const promise = (async () => {
		try {
			const me = await getMe(client);
			if (ticket !== revision) return;
			sessionStore.set({ status: 'authenticated', user: me, error: null });
		} catch (error) {
			if (ticket !== revision) return;
			if (error instanceof ApiError && error.status === 401) {
				clearLocalSession();
				return;
			}
			const existing = get(sessionStore);
			if (existing.status === 'authenticated' && existing.user) {
				// Keep the last known-good identity on a transient navigation error.
				return;
			}
			sessionStore.set({
				status: 'error',
				user: null,
				error: authErrorMessage(error, '无法加载会话，请确认服务已启动或联系管理员')
			});
		}
	})();

	inflight = promise;
	void promise.then(() => {
		if (inflight === promise) inflight = null;
	});
	return promise;
}

/**
 * Silently re-read the current identity with `GET /api/v1/auth/me`.
 *
 * Unlike {@link restoreSession}, this never puts the store into `loading` and
 * never shows the session error screen. It is meant for post-restart or
 * data-refresh checks where the UI must keep its last known state:
 *
 * - 200 → update to `authenticated` with the fresh identity
 * - 401 → existing unauthorized handling (advances epoch, clears local
 *   session to `anonymous`)
 * - other failures → keep the current store untouched and resolve `false`
 */
export async function refreshSession(client: ApiClient = api): Promise<boolean> {
	const ticket = revision;
	try {
		const me = await getMe(client);
		if (ticket !== revision) return false;
		sessionStore.set({ status: 'authenticated', user: me, error: null });
		return true;
	} catch (error) {
		if (ticket !== revision) return false;
		if (error instanceof ApiError && error.status === 401) {
			advanceAuthEpoch();
			revision += 1;
			inflight = null;
			clearLocalSession();
			return false;
		}
		return false;
	}
}

/** `POST /api/v1/auth/login`, then remember the session and CSRF token. */
export async function loginSession(
	username: string,
	password: string,
	client: ApiClient = api
): Promise<Me> {
	const result = await apiLogin(username.trim(), password, client);
	advanceAuthEpoch();
	revision += 1;
	inflight = null;
	setCsrfToken(result.csrf_token);
	sessionStore.set({ status: 'authenticated', user: result.user, error: null });
	return result.user;
}

/**
 * `POST /api/v1/auth/logout`.
 *
 * Only 204 and 401 count as signed out. Anything else (403 `csrf_failed`,
 * 5xx, network failure) keeps the local session intact and throws so the
 * caller can tell the user the logout failed.
 */
export async function logoutSession(client: ApiClient = api): Promise<void> {
	try {
		await apiLogout(client);
	} catch (error) {
		if (!(error instanceof ApiError && error.status === 401)) {
			throw error;
		}
		// 401 means the server session is already gone; treat it as logged out.
	}
	advanceAuthEpoch();
	revision += 1;
	inflight = null;
	clearLocalSession();
}
