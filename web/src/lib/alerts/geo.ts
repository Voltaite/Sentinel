import { countryGeo } from '../geo/country';

/** Shown when the country is empty and the address is private/reserved. */
export const PRIVATE_GEO_LABEL = '内网地址，无地理归属';
/** Shown when the country is empty on a public address or uses an unknown code. */
export const UNKNOWN_GEO_LABEL = '未知';
/** Shown when no ASN was enriched. */
export const EMPTY_ASN_LABEL = '—';

function parseIpv4(text: string): number[] | null {
	const parts = text.split('.');
	if (parts.length !== 4) return null;
	const octets: number[] = [];
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		const value = Number(part);
		if (value < 0 || value > 255) return null;
		octets.push(value);
	}
	return octets;
}

function isPrivateIpv4(octets: readonly number[]): boolean {
	const [a, b] = octets;
	if (a === 10) return true;
	if (a === 172 && b >= 16 && b <= 31) return true;
	if (a === 192 && b === 168) return true;
	if (a === 127) return true;
	if (a === 169 && b === 254) return true;
	if (a === 100 && b >= 64 && b <= 127) return true;
	return false;
}

function parseIpv6(raw: string): number[] | null {
	let text = raw.trim().toLowerCase();
	if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
	const zoneIndex = text.indexOf('%');
	if (zoneIndex >= 0) text = text.slice(0, zoneIndex);
	if (!text.includes(':')) return null;

	// Expand a trailing dotted IPv4 (including `::ffff:10.0.0.1`) into two hextets.
	const lastColon = text.lastIndexOf(':');
	const tail = text.slice(lastColon + 1);
	if (tail.includes('.')) {
		const v4 = parseIpv4(tail);
		if (!v4) return null;
		const high = ((v4[0] << 8) | v4[1]).toString(16);
		const low = ((v4[2] << 8) | v4[3]).toString(16);
		text = `${text.slice(0, lastColon + 1)}${high}:${low}`;
	}

	const doubleIndex = text.indexOf('::');
	if (doubleIndex !== text.lastIndexOf('::')) return null;
	let pieces: string[];
	if (doubleIndex >= 0) {
		const leftText = text.slice(0, doubleIndex);
		const rightText = text.slice(doubleIndex + 2);
		const left = leftText ? leftText.split(':') : [];
		const right = rightText ? rightText.split(':') : [];
		const zeros = 8 - left.length - right.length;
		if (zeros < 0) return null;
		pieces = [...left, ...Array.from({ length: zeros }, () => '0'), ...right];
	} else {
		pieces = text.split(':');
		if (pieces.length !== 8) return null;
	}
	if (pieces.length !== 8) return null;
	const groups: number[] = [];
	for (const piece of pieces) {
		if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;
		groups.push(Number.parseInt(piece, 16));
	}
	return groups;
}

function isLoopbackIpv6(groups: readonly number[]): boolean {
	for (let index = 0; index < 7; index += 1) {
		if (groups[index] !== 0) return false;
	}
	return groups[7] === 1;
}

/**
 * True for private, loopback, link-local and carrier-grade NAT ranges used in
 * the UI: IPv4 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10 and
 * IPv6 ::1, fe80::/10, fc00::/7 (including IPv4-mapped `::ffff:` forms).
 */
export function isPrivateOrReservedIp(ip: string | null | undefined): boolean {
	const text = (ip ?? '').trim();
	if (!text) return false;

	const v4 = parseIpv4(text);
	if (v4) return isPrivateIpv4(v4);

	const v6 = parseIpv6(text);
	if (!v6) return false;
	const first = v6[0];
	// IPv4-mapped ::ffff:a.b.c.d → check the embedded IPv4 address.
	if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0xffff) {
		return isPrivateIpv4([
			(v6[6] >> 8) & 0xff,
			v6[6] & 0xff,
			(v6[7] >> 8) & 0xff,
			v6[7] & 0xff
		]);
	}
	if (isLoopbackIpv6(v6)) return true;
	if ((first & 0xffc0) === 0xfe80) return true;
	if ((first & 0xfe00) === 0xfc00) return true;
	return false;
}

/**
 * Customer-facing country label: `中文名（CODE）` for a known ISO alpha-2 code,
 * `内网地址，无地理归属` when the code is empty and the IP is private/reserved,
 * and `未知` for public addresses without a record or unknown/placeholder codes.
 */
export function formatCountryLabel(
	country: string | null | undefined,
	ip?: string | null
): string {
	const normalized = (country ?? '').trim().toUpperCase();
	if (normalized) {
		const geo = countryGeo(normalized);
		return geo ? `${geo.nameZh}（${normalized}）` : UNKNOWN_GEO_LABEL;
	}
	if (isPrivateOrReservedIp(ip)) return PRIVATE_GEO_LABEL;
	return UNKNOWN_GEO_LABEL;
}

/** Customer-facing ASN label (`AS37963`); zero or missing values show `—`. */
export function formatAsn(asn: number | null | undefined): string {
	if (typeof asn !== 'number' || !Number.isFinite(asn) || !Number.isInteger(asn) || asn <= 0) {
		return EMPTY_ASN_LABEL;
	}
	return `AS${asn}`;
}
