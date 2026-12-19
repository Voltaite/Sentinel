import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	clearCsrfToken,
	createApiClient,
	createUser,
	listUsers,
	resetUserPassword,
	updateUser,
	type ApiClientOptions,
	type ResetPasswordResult,
	type UserCreated,
	type UserList,
	type UserView
} from './client';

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

function errorResponse(
	status: number,
	code: string,
	message: string,
	field: string | null = null
): Response {
	return jsonResponse({ error: { code, message, field } }, status);
}

function requestFrom(fetchMock: ReturnType<typeof vi.fn>, index = 0): Request {
	return fetchMock.mock.calls[index]?.[0] as Request;
}

function requestUrl(request: Request): string {
	const url = new URL(request.url);
	return url.pathname + url.search;
}

afterEach(() => {
	clearCsrfToken();
});

const userFixture = {
	id: 'u-1',
	username: 'alice',
	role: 'viewer',
	disabled: false,
	created_at: '2026-12-18T00:00:00Z',
	updated_at: '2026-12-18T00:00:00Z'
} as unknown as UserView;
const userListFixture = { items: [userFixture] } as UserList;
const createdFixture = {
	...userFixture,
	username: 'bob',
	temporary_password: 'temporary-value'
} as UserCreated;
const resetFixture = {
	id: 'u-1',
	username: 'alice',
	password_generated: true,
	temporary_password: 'temporary-value',
	sessions_revoked: 1,
	tokens_revoked: 2
} as ResetPasswordResult;

describe('user endpoints', () => {
	it('listUsers sends GET without CSRF', async () => {
		const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse(userListFixture));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(listUsers(client)).resolves.toEqual(userListFixture);
		const request = requestFrom(fetchMock, 0);
		expect(request.method).toBe('GET');
		expect(requestUrl(request)).toBe('/api/v1/users');
		expect(request.headers.get('x-csrf-token')).toBeNull();
	});

	it('createUser posts the body with CSRF', async () => {
		const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse(createdFixture, 201));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(
			createUser({ username: 'bob', role: 'analyst' }, client)
		).resolves.toEqual(createdFixture);
		const request = requestFrom(fetchMock, 0);
		expect(request.method).toBe('POST');
		expect(requestUrl(request)).toBe('/api/v1/users');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(request.json()).resolves.toEqual({ username: 'bob', role: 'analyst' });
	});

	it('updateUser PATCHes role/disabled with CSRF', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse({ ...userFixture, disabled: true }));
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(updateUser('u/1', { disabled: true }, client)).resolves.toMatchObject({
			disabled: true
		});
		const request = requestFrom(fetchMock, 0);
		expect(request.method).toBe('PATCH');
		expect(requestUrl(request)).toBe('/api/v1/users/u%2F1');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(request.json()).resolves.toEqual({ disabled: true });
	});

	it('resetUserPassword posts an optional password with CSRF', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse(resetFixture))
			.mockResolvedValueOnce(
				jsonResponse({ ...resetFixture, password_generated: false, temporary_password: null })
			);
		const client = makeClient(fetchMock, { getCsrfToken: () => 'csrf-1' });

		await expect(resetUserPassword('u-1', {}, client)).resolves.toEqual(resetFixture);
		const first = requestFrom(fetchMock, 0);
		expect(first.method).toBe('POST');
		expect(requestUrl(first)).toBe('/api/v1/users/u-1/reset-password');
		expect(first.headers.get('x-csrf-token')).toBe('csrf-1');
		await expect(first.json()).resolves.toEqual({});

		await resetUserPassword('u-1', { password: 'AnotherStrong!234' }, client);
		const second = requestFrom(fetchMock, 1);
		await expect(second.json()).resolves.toEqual({ password: 'AnotherStrong!234' });
	});

	it('surfaces 409/400/404 error envelopes', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				errorResponse(409, 'conflict', 'username "bob" already exists')
			)
			.mockResolvedValueOnce(
				errorResponse(400, 'invalid_argument', 'password must be at least 8 characters', 'password')
			)
			.mockResolvedValueOnce(errorResponse(404, 'not_found', 'no user "gone"'));
		const client = makeClient(fetchMock);

		await expect(createUser({ username: 'bob', role: 'viewer' }, client)).rejects.toMatchObject(
			{ status: 409, code: 'conflict' }
		);
		const bad = createUser({ username: 'bob', role: 'viewer', password: 'short' }, client);
		await expect(bad).rejects.toBeInstanceOf(ApiError);
		await expect(bad).rejects.toMatchObject({ status: 400, field: 'password' });
		await expect(updateUser('gone', { disabled: true }, client)).rejects.toMatchObject({
			status: 404,
			code: 'not_found'
		});
	});
});
