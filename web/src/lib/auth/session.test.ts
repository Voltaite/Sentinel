import { get } from 'svelte/store';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
	clearCsrfToken,
	createApiClient,
	getBearerToken,
	getCsrfToken,
	setBearerToken,
	setCsrfToken,
	type ApiClientOptions,
	type Me,
	type Session
} from '../api/client';
import {
	loginSession,
	logoutSession,
	refreshSession,
	restoreSession,
	sessionStore
} from './session';

function makeClient(
	fetchMock: (request: Request) => Promise<Response>,
	options: Partial<ApiClientOptions> = {}
) {
	return createApiClient({
		baseUrl: 'http://sentinel.test',
		fetch: fetchMock,
		getOrigin: () => 'http://sentinel.test',
		...options
	});
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function errorResponse(status: number, code: string, message: string): Response {
	return jsonResponse({ error: { code, message, field: null } }, status);
}

const alice: Me = {
	id: 'u-alice',
	username: 'alice',
	role: 'analyst',
	effective_role: 'analyst',
	token_scope: null,
	auth: 'session'
};

const bob: Me = {
	id: 'u-bob',
	username: 'bob',
	role: 'admin',
	effective_role: 'admin',
	token_scope: null,
	auth: 'session'
};

const anonymous: Me = {
	id: '',
	username: 'anonymous',
	role: 'admin',
	effective_role: 'admin',
	token_scope: null,
	auth: 'anonymous'
};

function sessionResponse(user: Me, csrf = 'csrf-token'): Session {
	return {
		csrf_token: csrf,
		expires_at: '2026-12-16T12:00:00Z',
		user
	};
}

function signInAliceLocally(): void {
	sessionStore.set({ status: 'authenticated', user: alice, error: null });
	setCsrfToken('csrf-old');
}

beforeEach(() => {
	sessionStore.set({ status: 'loading', user: null, error: null });
	clearCsrfToken();
	setBearerToken(null);
});

describe('restoreSession', () => {
	it('stores the user and effective_role from /auth/me', async () => {
		const client = makeClient(async () => jsonResponse(alice));

		await restoreSession(client);

		const state = get(sessionStore);
		expect(state.status).toBe('authenticated');
		expect(state.user?.username).toBe('alice');
		expect(state.user?.effective_role).toBe('analyst');
		expect(state.error).toBeNull();
	});

	it('treats the open-mode anonymous identity as authenticated', async () => {
		const client = makeClient(async () => jsonResponse(anonymous));

		await restoreSession(client);

		const state = get(sessionStore);
		expect(state.status).toBe('authenticated');
		expect(state.user?.auth).toBe('anonymous');
		expect(state.user?.effective_role).toBe('admin');
	});

	it('becomes anonymous on 401', async () => {
		const client = makeClient(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);

		await restoreSession(client);

		const state = get(sessionStore);
		expect(state.status).toBe('anonymous');
		expect(state.user).toBeNull();
	});

	it('shows an error state on a non-401 failure', async () => {
		const client = makeClient(async () => errorResponse(500, 'internal', 'boom'));

		await restoreSession(client);

		const state = get(sessionStore);
		expect(state.status).toBe('error');
		expect(state.user).toBeNull();
		expect(state.error).toBe('无法加载会话，请确认服务已启动或联系管理员');
		expect(state.error).not.toContain('boom');
	});

	it('does not flash loading when revalidating an anonymous session', async () => {
		sessionStore.set({ status: 'anonymous', user: null, error: null });
		let resolveFetch!: (response: Response) => void;
		const client = makeClient(
			() =>
				new Promise<Response>((resolve) => {
					resolveFetch = resolve;
				})
		);

		const pending = restoreSession(client);
		expect(get(sessionStore).status).toBe('anonymous');

		resolveFetch(errorResponse(401, 'unauthorized', 'authentication required'));
		await pending;
		expect(get(sessionStore).status).toBe('anonymous');
	});
});

describe('refreshSession', () => {
	it('updates the identity without ever entering loading', async () => {
		sessionStore.set({ status: 'authenticated', user: alice, error: null });
		const statuses: string[] = [];
		const unsubscribe = sessionStore.subscribe((state) => statuses.push(state.status));
		const client = makeClient(async () => jsonResponse(bob));

		const refreshed = await refreshSession(client);
		unsubscribe();

		expect(refreshed).toBe(true);
		expect(statuses).not.toContain('loading');
		const state = get(sessionStore);
		expect(state.status).toBe('authenticated');
		expect(state.user?.username).toBe('bob');
		expect(state.error).toBeNull();
	});

	it('turns a 401 into the existing anonymous state', async () => {
		sessionStore.set({ status: 'authenticated', user: alice, error: null });
		const client = makeClient(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);

		await expect(refreshSession(client)).resolves.toBe(false);

		const state = get(sessionStore);
		expect(state.status).toBe('anonymous');
		expect(state.user).toBeNull();
	});

	it('keeps the last known identity on a transient failure', async () => {
		sessionStore.set({ status: 'authenticated', user: alice, error: null });
		const client = makeClient(async () => errorResponse(500, 'internal', 'boom'));

		await expect(refreshSession(client)).resolves.toBe(false);

		expect(get(sessionStore)).toEqual({
			status: 'authenticated',
			user: alice,
			error: null
		});
	});

	it('does not set the error screen when the session was never established', async () => {
		sessionStore.set({ status: 'loading', user: null, error: null });
		const client = makeClient(async () => errorResponse(503, 'unavailable', 'down'));

		await expect(refreshSession(client)).resolves.toBe(false);

		expect(get(sessionStore)).toEqual({
			status: 'loading',
			user: null,
			error: null
		});
	});
});

describe('loginSession', () => {
	it('trims the username, stores the user and the CSRF token', async () => {
		let seenBody: unknown;
		const fetchMock = vi.fn(async (request: Request) => {
			seenBody = await request.clone().json();
			return jsonResponse(sessionResponse(bob, 'csrf-bob'));
		});
		const client = makeClient(fetchMock);

		const user = await loginSession(' bob ', 'secret', client);

		expect(user.username).toBe('bob');
		expect(seenBody).toEqual({ username: 'bob', password: 'secret' });
		const state = get(sessionStore);
		expect(state.status).toBe('authenticated');
		expect(state.user?.effective_role).toBe('admin');
		expect(getCsrfToken()).toBe('csrf-bob');
	});
});

describe('logoutSession', () => {
	it('keeps the session and throws on 403 csrf_failed', async () => {
		signInAliceLocally();
		let sentCsrf: string | null = null;
		const fetchMock = vi.fn(async (request: Request) => {
			sentCsrf = request.headers.get('x-csrf-token');
			return errorResponse(403, 'csrf_failed', 'cookie-authenticated writes must send X-CSRF-Token');
		});
		const client = makeClient(fetchMock);

		await expect(logoutSession(client)).rejects.toMatchObject({
			status: 403,
			code: 'csrf_failed'
		});

		expect(sentCsrf).toBe('csrf-old');
		expect(get(sessionStore)).toMatchObject({ status: 'authenticated', user: alice });
		expect(getCsrfToken()).toBe('csrf-old');
	});

	it('keeps the session and throws on 5xx', async () => {
		signInAliceLocally();
		const client = makeClient(async () => errorResponse(500, 'internal', 'boom'));

		await expect(logoutSession(client)).rejects.toMatchObject({ status: 500 });
		expect(get(sessionStore)).toMatchObject({ status: 'authenticated', user: alice });
	});

	it('keeps the session and throws on a network failure', async () => {
		signInAliceLocally();
		const client = makeClient(async () => {
			throw new TypeError('fetch failed');
		});

		await expect(logoutSession(client)).rejects.toThrow('fetch failed');
		expect(get(sessionStore)).toMatchObject({ status: 'authenticated', user: alice });
	});

	it('clears the local session on 204', async () => {
		signInAliceLocally();
		setBearerToken('bearer-old');
		const client = makeClient(async () => new Response(null, { status: 204 }));

		await expect(logoutSession(client)).resolves.toBeUndefined();

		expect(get(sessionStore)).toEqual({ status: 'anonymous', user: null, error: null });
		expect(getCsrfToken()).toBeNull();
		expect(getBearerToken()).toBeNull();
	});

	it('treats 401 as already logged out', async () => {
		signInAliceLocally();
		setBearerToken('bearer-old');
		const client = makeClient(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);

		await expect(logoutSession(client)).resolves.toBeUndefined();

		expect(get(sessionStore)).toEqual({ status: 'anonymous', user: null, error: null });
		expect(getCsrfToken()).toBeNull();
		expect(getBearerToken()).toBeNull();
	});
});

describe('401 epoch handling', () => {
	it('clears the session on a 401 from the current epoch', async () => {
		sessionStore.set({ status: 'authenticated', user: alice, error: null });
		const client = makeClient(async () =>
			errorResponse(401, 'unauthorized', 'authentication required')
		);

		await client.GET('/api/v1/auth/me');

		expect(get(sessionStore).status).toBe('anonymous');
		expect(get(sessionStore).user).toBeNull();
	});

	it('ignores a stale 401 that arrives after a newer login', async () => {
		const meClient = makeClient(async () => jsonResponse(alice));
		await restoreSession(meClient);
		expect(get(sessionStore).user?.username).toBe('alice');

		let markStarted!: () => void;
		const started = new Promise<void>((resolve) => {
			markStarted = resolve;
		});
		let resolveOld!: (response: Response) => void;
		const oldClient = makeClient(() => {
			markStarted();
			return new Promise<Response>((resolve) => {
				resolveOld = resolve;
			});
		});
		const oldCall = oldClient.GET('/api/v1/auth/me');
		await started;

		const loginClient = makeClient(async () => jsonResponse(sessionResponse(bob, 'csrf-bob')));
		await loginSession('bob', 'secret', loginClient);
		expect(get(sessionStore).user?.username).toBe('bob');

		resolveOld(errorResponse(401, 'unauthorized', 'authentication required'));
		await oldCall;

		const state = get(sessionStore);
		expect(state.status).toBe('authenticated');
		expect(state.user?.username).toBe('bob');
	});
});
