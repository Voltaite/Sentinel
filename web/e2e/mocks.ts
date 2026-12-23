import type { Page, Route } from '@playwright/test';

export type JsonRecord = Record<string, unknown>;

export async function fulfillJson(
	route: Route,
	body: unknown,
	status = 200,
	headers: Record<string, string> = {}
): Promise<void> {
	await route.fulfill({
		status,
		contentType: 'application/json',
		headers,
		body: JSON.stringify(body)
	});
}

export function errorBody(code: string, message: string, field: string | null = null): JsonRecord {
	return { error: { code, message, field } };
}

export interface RestartMockOptions {
	/** Uptime reported before the first restart is accepted. */
	previousUptimeSeconds?: number;
	/** Uptime reported once a restart has been accepted. */
	freshUptimeSeconds?: number;
	/** Operation status sequence returned by the operation endpoint. */
	operationStatuses?: readonly string[];
	/** Return 404 for operation polls after this many successful polls. */
	operationNotFoundAfter?: number;
}

export interface RestartMocks {
	restartPosts: number;
	healthRequests: number;
	operationRequests: number;
	requests: string[];
}

/**
 * Mock `POST /api/v1/system/restart`, `GET /api/v1/system/operations/**` and
 * `GET /api/v1/health` so a save that needs a restart never touches the real
 * host control helper. Health reports a fresh uptime after the restart POST;
 * the UI only accepts it after its two-second minimum wait.
 */
export async function installRestartMocks(
	page: Page,
	options: RestartMockOptions = {}
): Promise<RestartMocks> {
	const previousUptime = options.previousUptimeSeconds ?? 100;
	const freshUptime = options.freshUptimeSeconds ?? 5;
	const statuses = options.operationStatuses ?? ['running', 'succeeded'];
	const mocks: RestartMocks = {
		restartPosts: 0,
		healthRequests: 0,
		operationRequests: 0,
		requests: []
	};
	let lastHealthUptime = previousUptime;
	let operationPollIndex = 0;
	let operationNotFound = false;

	await page.route('**/api/v1/system/restart', async (route) => {
		const request = route.request();
		if (request.method() !== 'POST') {
			await route.continue();
			return;
		}
		mocks.restartPosts += 1;
		mocks.requests.push('POST /api/v1/system/restart');
		const id = `e2e-restart-${mocks.restartPosts}`;
		const startedAt = new Date().toISOString();
		await fulfillJson(
			route,
			{
				id,
				action: 'restart_sentinel',
				status: 'running',
				message: null,
				started_at: startedAt,
				finished_at: null,
				previous_uptime_seconds: lastHealthUptime
			},
			202,
			{
				location: `/api/v1/system/operations/${id}`,
				'retry-after': '2'
			}
		);
	});

	await page.route('**/api/v1/system/operations/**', async (route) => {
		const request = route.request();
		if (request.method() !== 'GET') {
			await route.continue();
			return;
		}
		mocks.operationRequests += 1;
		mocks.requests.push(`GET ${new URL(request.url()).pathname}`);
		if (
			options.operationNotFoundAfter !== undefined &&
			mocks.operationRequests > options.operationNotFoundAfter
		) {
			operationNotFound = true;
			await fulfillJson(route, errorBody('not_found', 'operation not found'), 404);
			return;
		}
		const id = new URL(request.url()).pathname.split('/').pop() ?? 'e2e-operation';
		const status = statuses[Math.min(operationPollIndex, statuses.length - 1)] ?? 'succeeded';
		operationPollIndex += 1;
		const now = new Date().toISOString();
		await fulfillJson(route, {
			id,
			action: 'restart_sentinel',
			status: operationNotFound ? 'succeeded' : status,
			message: null,
			started_at: now,
			finished_at: status === 'running' ? null : now
		});
	});

	await page.route('**/api/v1/health', async (route) => {
		const request = route.request();
		if (request.method() !== 'GET') {
			await route.continue();
			return;
		}
		mocks.healthRequests += 1;
		mocks.requests.push('GET /api/v1/health');
		const uptime = mocks.restartPosts > 0 ? freshUptime : previousUptime;
		lastHealthUptime = uptime;
		await fulfillJson(route, {
			status: 'ok',
			version: 'e2e',
			clickhouse: 'ok',
			schema_ready: true,
			uptime_seconds: uptime
		});
	});

	return mocks;
}
