import { describe, expect, it } from 'vitest';

import { parseEventFilters, parseEventKind, parseFlowFilters } from './filters';
import { buildSearchHref, parseSearchQuery } from './search';

function parseOk(raw: string) {
	const result = parseSearchQuery(raw);
	if (!result.ok) throw new Error(`expected ok for ${raw}: ${result.error}`);
	return result;
}

function searchParams(result: ReturnType<typeof parseOk>): Record<string, string> {
	return Object.fromEntries(result.destination.params.entries());
}

describe('unified search semantics (6 forms)', () => {
	it('parses a bare IP to /flows?ip=', () => {
		const result = parseOk('10.0.0.1');
		expect(result.destination.page).toBe('flows');
		expect(searchParams(result)).toEqual({ ip: '10.0.0.1' });
		expect(buildSearchHref(result)).toBe('/flows?ip=10.0.0.1');

		const normalized = parseOk('::ffff:10.0.0.1');
		expect(searchParams(normalized)).toEqual({ ip: '10.0.0.1' });

		const v6 = parseOk('2001:0DB8::1');
		expect(searchParams(v6)).toEqual({ ip: '2001:db8::1' });
	});

	it('parses a bare port to /flows?port=', () => {
		const result = parseOk('443');
		expect(result.destination.page).toBe('flows');
		expect(searchParams(result)).toEqual({ port: '443' });
		expect(searchParams(parseOk('00443'))).toEqual({ port: '443' });
		expect(searchParams(parseOk('0'))).toEqual({ port: '0' });
		expect(searchParams(parseOk('65535'))).toEqual({ port: '65535' });
	});

	it('parses a domain to /events?type=dns&domain=', () => {
		const result = parseOk('Example.COM');
		expect(result.destination.page).toBe('events');
		expect(searchParams(result)).toEqual({ type: 'dns', domain: 'example.com' });
		expect(buildSearchHref(result)).toBe('/events?type=dns&domain=example.com');

		expect(searchParams(parseOk('_dmarc.example.com'))).toEqual({
			type: 'dns',
			domain: '_dmarc.example.com'
		});
		expect(searchParams(parseOk('example.com.'))).toEqual({
			type: 'dns',
			domain: 'example.com'
		});
	});

	it('parses IP + space + port to /flows?ip=&port=', () => {
		const result = parseOk('10.0.0.1 443');
		expect(result.destination.page).toBe('flows');
		expect(searchParams(result)).toEqual({ ip: '10.0.0.1', port: '443' });

		expect(searchParams(parseOk('  2001:db8::1   8080  '))).toEqual({
			ip: '2001:db8::1',
			port: '8080'
		});
	});

	it('parses IP>port as source IP to destination port', () => {
		const result = parseOk('10.0.0.1>443');
		expect(result.destination.page).toBe('flows');
		expect(searchParams(result)).toEqual({ src_ip: '10.0.0.1', dst_port: '443' });

		expect(searchParams(parseOk('[2001:db8::1]>8443'))).toEqual({
			src_ip: '2001:db8::1',
			dst_port: '8443'
		});
	});

	it('parses IP:port as destination IP and destination port', () => {
		const result = parseOk('10.0.0.10:443');
		expect(result.destination.page).toBe('flows');
		expect(searchParams(result)).toEqual({ dst_ip: '10.0.0.10', dst_port: '443' });

		expect(searchParams(parseOk('[2001:db8::1]:443'))).toEqual({
			dst_ip: '2001:db8::1',
			dst_port: '443'
		});
	});

	it('keeps a bare IPv6 literal as an IP instead of splitting a trailing colon', () => {
		const result = parseOk('2001:db8::1:443');
		expect(searchParams(result)).toEqual({ ip: '2001:db8::1:443' });
	});
});

describe('unified search rejects invalid input with hints', () => {
	it.each([
		['', '请输入'],
		['   ', '请输入'],
		['not-an-ip', '无法识别'],
		['10.0.0.1:99999', '端口需为 0-65535'],
		['10.0.0.1>abc', '端口需为 0-65535'],
		['10.0.0.1 443 55', '无法识别'],
		['999.999.999.999', '无法识别'],
		['localhost', '无法识别'],
		['70000', '端口需为 0-65535'],
		['10.0.0.1:', '无法识别'],
		['example.com:443', '无法识别']
	])('rejects %j', (input, message) => {
		const result = parseSearchQuery(input);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain(message);
	});
});

describe('unified search URLs round-trip through page filter parsers', () => {
	it('flows URLs parse back to the same filters', () => {
		for (const input of [
			'10.0.0.1',
			'443',
			'10.0.0.1 443',
			'10.0.0.1>443',
			'10.0.0.10:443',
			'[2001:db8::1]:8443'
		]) {
			const result = parseOk(input);
			const url = new URL(buildSearchHref(result), 'http://sentinel.test');
			expect(url.pathname).toBe('/flows');
			const filters = parseFlowFilters(url.search);
			for (const [key, value] of result.destination.params.entries()) {
				expect(filters[key as keyof typeof filters]).toBe(value);
			}
		}
	});

	it('domain URLs parse back to event type dns and the domain', () => {
		const result = parseOk('Example.com');
		const url = new URL(buildSearchHref(result), 'http://sentinel.test');
		expect(url.pathname).toBe('/events');
		expect(parseEventKind(url.searchParams.get('type'))).toEqual({ kind: 'dns', error: null });
		expect(parseEventFilters(url.search)).toMatchObject({ domain: 'example.com' });
	});
});
