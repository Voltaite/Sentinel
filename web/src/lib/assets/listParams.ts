/** URL query model for `/assets`: `q`, `limit` and `cursor`. */

export const DEFAULT_ASSET_LIMIT = 50;
export const MAX_ASSET_LIMIT = 500;
export const MAX_ASSET_QUERY_BYTES = 256;
export const MAX_ASSET_CURSOR_BYTES = 2048;
export const ASSET_LIMIT_OPTIONS = [20, 50, 100] as const;

export interface AssetListQuery {
	q: string;
	limit: number;
	cursor: string;
}

export interface ParsedAssetListQuery {
	query: AssetListQuery;
	error: string | null;
}

export function defaultAssetListQuery(): AssetListQuery {
	return { q: '', limit: DEFAULT_ASSET_LIMIT, cursor: '' };
}

function isHexBytes(value: string): boolean {
	return value.length > 0 && value.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(value);
}

/**
 * Backend asset cursors are `hex(name):hex(id)`. Validate the shape before
 * sending so malformed URLs land in the recoverable parameter error state
 * instead of a failed list request.
 */
export function isValidAssetCursor(raw: string): boolean {
	if (!raw || raw.length > MAX_ASSET_CURSOR_BYTES) return false;
	const index = raw.indexOf(':');
	if (index <= 0 || raw.indexOf(':', index + 1) !== -1) return false;
	return isHexBytes(raw.slice(0, index)) && isHexBytes(raw.slice(index + 1));
}

function utf8Bytes(value: string): number {
	return new TextEncoder().encode(value).length;
}

/** Validate a normalized query before writing it to the URL / requesting. */
export function validateAssetListQuery(query: AssetListQuery): string | null {
	const q = query.q.trim();
	if (utf8Bytes(q) > MAX_ASSET_QUERY_BYTES) {
		return `搜索关键词过长（按 UTF-8 最多 ${MAX_ASSET_QUERY_BYTES} 字节）`;
	}
	if (
		!Number.isInteger(query.limit) ||
		query.limit < 1 ||
		query.limit > MAX_ASSET_LIMIT
	) {
		return `每页数量需为 1-${MAX_ASSET_LIMIT} 的整数`;
	}
	if (query.cursor) {
		if (query.cursor.length > MAX_ASSET_CURSOR_BYTES) {
			return `分页游标过长（最多 ${MAX_ASSET_CURSOR_BYTES} 字节）`;
		}
		if (!isValidAssetCursor(query.cursor)) {
			return '分页游标无效（格式不正确）';
		}
	}
	return null;
}

/**
 * Parse `/assets` URL parameters. Invalid or empty `limit`/`cursor` (or an
 * over-long `q`) produce a Chinese error instead of sending a request the
 * backend rejects. Empty/whitespace `q` means no search, matching the
 * backend.
 */
export function parseAssetListSearch(input: URLSearchParams | string): ParsedAssetListQuery {
	const params = typeof input === 'string' ? new URLSearchParams(input) : input;
	const q = (params.get('q') ?? '').trim();
	const rawLimit = params.get('limit');
	let limit = DEFAULT_ASSET_LIMIT;
	if (rawLimit !== null) {
		const trimmed = rawLimit.trim();
		if (!/^\d+$/.test(trimmed)) {
			return {
				query: { q, limit, cursor: '' },
				error: `每页数量需为 1-${MAX_ASSET_LIMIT} 的整数`
			};
		}
		const value = Number(trimmed);
		if (!Number.isInteger(value) || value < 1 || value > MAX_ASSET_LIMIT) {
			return {
				query: { q, limit, cursor: '' },
				error: `每页数量需为 1-${MAX_ASSET_LIMIT} 的整数`
			};
		}
		limit = value;
	}
	const rawCursor = params.get('cursor');
	let cursor = '';
	if (rawCursor !== null) {
		const trimmed = rawCursor.trim();
		if (!trimmed) {
			return { query: { q, limit, cursor: '' }, error: '分页游标无效（cursor 不能为空）' };
		}
		if (trimmed.length > MAX_ASSET_CURSOR_BYTES) {
			return {
				query: { q, limit, cursor: '' },
				error: `分页游标过长（最多 ${MAX_ASSET_CURSOR_BYTES} 字节）`
			};
		}
		if (!isValidAssetCursor(trimmed)) {
			return { query: { q, limit, cursor: '' }, error: '分页游标无效（格式不正确）' };
		}
		cursor = trimmed;
	}
	const query = { q, limit, cursor };
	const error = validateAssetListQuery(query);
	if (error) return { query: { q: '', limit, cursor: '' }, error };
	return { query, error: null };
}

/** Query state → `/assets` URL parameters (default limit omitted). */
export function serializeAssetListQuery(query: AssetListQuery): URLSearchParams {
	const params = new URLSearchParams();
	const q = query.q.trim();
	if (q) params.set('q', q);
	if (query.limit !== DEFAULT_ASSET_LIMIT) params.set('limit', String(query.limit));
	if (query.cursor) params.set('cursor', query.cursor);
	return params;
}

export function assetListQueryEqual(left: AssetListQuery, right: AssetListQuery): boolean {
	return (
		left.q.trim() === right.q.trim() &&
		left.limit === right.limit &&
		left.cursor === right.cursor
	);
}
