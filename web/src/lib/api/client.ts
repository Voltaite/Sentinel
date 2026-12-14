import createClient, { type Client } from 'openapi-fetch';

import type { components, paths } from './schema';

/**
 * Client for the Rust binary's `/api/v1` API.
 *
 * `baseUrl` is empty: the SPA and the API share an origin, so relative paths
 * work in the embedded build and under `vite dev` (with a proxy) alike.
 * `schema.ts` is generated from `docs/openapi.json` by `pnpm gen:api`; do not
 * edit it by hand.
 *
 * The optional `client` argument on the helpers only exists so tests can pass
 * a client with an absolute base URL (Node's fetch rejects relative URLs).
 */
export const api: Client<paths> = createClient<paths>({ baseUrl: '' });

export type Health = components['schemas']['HealthResponse'];
export type Sensor = components['schemas']['SensorResponse'];
/**
 * One alert row. `alert_id` is a decimal string, not a number: it is a full
 * 64-bit hash and JavaScript numbers cannot hold it exactly.
 */
export type AlertItem = components['schemas']['AlertItem'];
export type AlertList = components['schemas']['AlertListResponse'];
export type ApiError = components['schemas']['ErrorResponse'];

/** Options accepted by {@link listAlerts}. */
export interface ListAlertsOptions {
	/** Page size, 1-500. The server defaults to 50. */
	limit?: number;
	/** `next_cursor` from the previous page. */
	cursor?: string;
}

/**
 * Turn an openapi-fetch error body into an `Error` carrying the server's
 * `code` and `message` so callers can log something useful.
 */
function toError(status: number, body: unknown): Error {
	if (body && typeof body === 'object' && 'error' in body) {
		const detail = (body as ApiError).error;
		return new Error(`${detail.code}: ${detail.message} (HTTP ${status})`);
	}
	return new Error(`request failed with HTTP ${status}`);
}

/**
 * `GET /api/v1/health`. Resolves to the payload or throws; callers decide how
 * to present an unreachable backend.
 */
export async function getHealth(client: Client<paths> = api): Promise<Health> {
	const { data, error, response } = await client.GET('/api/v1/health');
	if (error || !data) {
		throw toError(response.status, error);
	}
	return data;
}

/** `GET /api/v1/alerts`, newest first. */
export async function listAlerts(
	options: ListAlertsOptions = {},
	client: Client<paths> = api
): Promise<AlertList> {
	const query: { limit?: number; cursor?: string } = {};
	if (options.limit !== undefined) {
		query.limit = options.limit;
	}
	if (options.cursor !== undefined) {
		query.cursor = options.cursor;
	}

	const { data, error, response } = await client.GET('/api/v1/alerts', {
		params: { query }
	});
	if (error || !data) {
		throw toError(response.status, error);
	}
	return data;
}
