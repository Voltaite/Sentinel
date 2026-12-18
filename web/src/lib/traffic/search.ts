import { normalizeIpAddress } from '../alerts/filters';

/**
 * Unified search entry semantics (mirrors Flow Shadow's six query shapes):
 *
 * - `IP`            → `/flows?ip=<ip>`
 * - `端口`          → `/flows?port=<port>`
 * - `域名`          → `/events?type=dns&domain=<domain>`
 * - `IP 端口`       → `/flows?ip=<ip>&port=<port>`
 * - `IP>端口`       → `/flows?src_ip=<ip>&dst_port=<port>` (源 IP 到目标端口)
 * - `IP:端口`       → `/flows?dst_ip=<ip>&dst_port=<port>` (目标 IP 与目标端口)
 *
 * IPv6 addresses with a port require brackets (`[2001:db8::1]:443`); a bare
 * IPv6 literal is always treated as an IP, never split at a colon.
 */
export type SearchPage = 'flows' | 'events';

export interface SearchDestination {
	page: SearchPage;
	params: URLSearchParams;
}

export type ParseSearchResult =
	| { ok: true; destination: SearchDestination; summary: string }
	| { ok: false; error: string };

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;
const PORT_RE = /^\d{1,5}$/;

function normalizeDomain(raw: string): string | null {
	const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
	if (!trimmed || trimmed.length > 253) return null;
	if (!DOMAIN_RE.test(trimmed)) return null;
	return trimmed;
}

function normalizePort(raw: string): string | null {
	const trimmed = raw.trim();
	if (!PORT_RE.test(trimmed)) return null;
	const port = Number(trimmed);
	if (!Number.isInteger(port) || port < 0 || port > 65535) return null;
	return String(port);
}

function normalizeIp(raw: string): string | null {
	let trimmed = raw.trim();
	if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
		trimmed = trimmed.slice(1, -1).trim();
	}
	if (!trimmed) return null;
	return normalizeIpAddress(trimmed);
}

function flowsResult(
	params: Array<[string, string]>,
	summary: string
): ParseSearchResult {
	const query = new URLSearchParams();
	for (const [key, value] of params) query.set(key, value);
	return { ok: true, destination: { page: 'flows', params: query }, summary };
}

function invalid(error: string): ParseSearchResult {
	return { ok: false, error };
}

/**
 * Parse one unified search string into a destination page plus URL query.
 * Never throws and never calls the API; invalid input returns `ok: false`.
 */
export function parseSearchQuery(input: string): ParseSearchResult {
	const raw = input.trim();
	if (!raw) {
		return invalid(
			'请输入要检索的内容：IP、端口、域名、IP 端口、IP>端口 或 IP:端口（如 10.0.0.1>443）'
		);
	}

	// 1. Bare IP (including IPv6); checked before colon forms so a bare IPv6
	// literal is never split into IP:port.
	const bareIp = normalizeIp(raw);
	if (bareIp) {
		return flowsResult([['ip', bareIp]], `IP ${bareIp}`);
	}

	// 2. Bracketed IPv6 with :port or >port; IPv4 with :port or >port.
	const closedBracket = /^\[([^\]]+)\](?::|>)(\d+)$/.exec(raw);
	if (closedBracket) {
		const ip = normalizeIp(closedBracket[1]);
		const port = normalizePort(closedBracket[2]);
		if (!ip) return invalid('IP 地址无效：需为 IPv4 或 IPv6 地址');
		if (port === null) return invalid('端口需为 0-65535 的整数');
		if (raw.includes(']:')) {
			return flowsResult(
				[
					['dst_ip', ip],
					['dst_port', port]
				],
				`目标 ${ip}:${port}`
			);
		}
		return flowsResult(
			[
				['src_ip', ip],
				['dst_port', port]
			],
			`源 ${ip} > 端口 ${port}`
		);
	}

	// 3. `IP>端口` (source IP to destination port).
	const arrow = /^([^>\s]+)>(\S+)$/.exec(raw);
	if (arrow) {
		const ip = normalizeIp(arrow[1]);
		const port = normalizePort(arrow[2]);
		if (!ip) return invalid('IP>端口 格式无效：IP 需为 IPv4 或 IPv6 地址');
		if (port === null) return invalid('端口需为 0-65535 的整数');
		return flowsResult(
			[
				['src_ip', ip],
				['dst_port', port]
			],
			`源 ${ip} > 端口 ${port}`
		);
	}

	// 4. `IP:端口` (destination IP and port). Only IPv4 here: unbracketed IPv6
	// without a port was handled as a bare IP above, and anything else with
	// multiple colons is ambiguous and rejected.
	const colon = /^([^:\s]+):(\S+)$/.exec(raw);
	if (colon) {
		const ip = normalizeIp(colon[1]);
		// Only treat it as IP:port when the left side is a valid IPv4/IPv6
		// address; other colon inputs fall through to a generic hint.
		if (ip) {
			const port = normalizePort(colon[2]);
			if (port === null) return invalid('端口需为 0-65535 的整数');
			return flowsResult(
				[
					['dst_ip', ip],
					['dst_port', port]
				],
				`目标 ${ip}:${port}`
			);
		}
	}

	// 5. `IP 端口` (whitespace separated; any address, any port).
	const tokens = raw.split(/\s+/);
	if (tokens.length === 2) {
		const ip = normalizeIp(tokens[0]);
		const port = normalizePort(tokens[1]);
		if (!ip) return invalid('IP 端口 格式无效：IP 需为 IPv4 或 IPv6 地址');
		if (port === null) return invalid('端口需为 0-65535 的整数');
		return flowsResult(
			[
				['ip', ip],
				['port', port]
			],
			`IP ${ip} 端口 ${port}`
		);
	}

	// 6. Port alone.
	const portOnly = normalizePort(raw);
	if (portOnly !== null) {
		return flowsResult([['port', portOnly]], `端口 ${portOnly}`);
	}

	// 7. Domain → DNS events.
	const domain = normalizeDomain(raw);
	if (domain) {
		return {
			ok: true,
			destination: {
				page: 'events',
				params: new URLSearchParams({ type: 'dns', domain })
			},
			summary: `域名 ${domain}（DNS 事件）`
		};
	}

	if (/^\d+$/.test(raw)) {
		return invalid('端口需为 0-65535 的整数');
	}
	if (raw.includes(':') || raw.includes('>')) {
		return invalid('无法识别的检索条件：请检查 IP 与端口格式（IPv6 带端口请用 [地址]:端口）');
	}
	return invalid(
		'无法识别检索条件。支持：IP、端口、域名、IP 端口、IP>端口、IP:端口（如 10.0.0.1>443）'
	);
}

/** Pure helper for tests and callers: `/flows?...` or `/events?...`. */
export function buildSearchHref(result: Extract<ParseSearchResult, { ok: true }>): string {
	const { page, params } = result.destination;
	const query = params.toString();
	return `/${page}${query ? `?${query}` : ''}`;
}
