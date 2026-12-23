import { describe, expect, it } from 'vitest';

import {
	EMPTY_ASN_LABEL,
	PRIVATE_GEO_LABEL,
	UNKNOWN_GEO_LABEL,
	formatAsn,
	formatCountryLabel,
	isPrivateOrReservedIp
} from './geo';

describe('isPrivateOrReservedIp', () => {
	it('matches private, loopback, link-local and CGNAT IPv4 ranges', () => {
		for (const ip of [
			'10.0.0.1',
			'10.255.255.255',
			'172.16.0.1',
			'172.31.255.255',
			'192.168.0.1',
			'192.168.255.255',
			'127.0.0.1',
			'127.255.255.254',
			'169.254.1.1',
			'100.64.0.1',
			'100.127.255.255'
		]) {
			expect(isPrivateOrReservedIp(ip), ip).toBe(true);
		}
	});

	it('does not flag public IPv4 neighbours of private ranges', () => {
		for (const ip of [
			'8.8.8.8',
			'11.0.0.1',
			'172.15.255.255',
			'172.32.0.0',
			'192.167.255.255',
			'192.169.0.1',
			'169.253.255.255',
			'169.255.0.1',
			'100.63.255.255',
			'100.128.0.0',
			'203.0.113.10',
			'223.5.5.5'
		]) {
			expect(isPrivateOrReservedIp(ip), ip).toBe(false);
		}
	});

	it('matches IPv6 loopback, link-local and unique-local addresses', () => {
		for (const ip of [
			'::1',
			'0:0:0:0:0:0:0:1',
			'fe80::1',
			'fe80::',
			'febf::1',
			'fc00::1',
			'fd12:3456:789a::1',
			'FD00::1',
			'[fe80::1%eth0]'
		]) {
			expect(isPrivateOrReservedIp(ip), ip).toBe(true);
		}
	});

	it('matches IPv4-mapped and public IPv6 addresses correctly', () => {
		for (const ip of [
			'::ffff:10.0.0.1',
			'::ffff:192.168.1.20',
			'::ffff:127.0.0.1',
			'::FFFF:172.16.4.5',
			'::ffff:169.254.1.1',
			'::ffff:100.64.0.1'
		]) {
			expect(isPrivateOrReservedIp(ip), ip).toBe(true);
		}
		for (const ip of [
			'::ffff:8.8.8.8',
			'2001:db8::1',
			'2606:4700:4700::1111',
			'fe00::1',
			'fbff::1'
		]) {
			expect(isPrivateOrReservedIp(ip), ip).toBe(false);
		}
	});

	it('returns false for blank and malformed input', () => {
		for (const ip of ['', '   ', null, undefined, 'not-an-ip', '10.0.0', '999.1.1.1', '::gg']) {
			expect(isPrivateOrReservedIp(ip), String(ip)).toBe(false);
		}
	});
});

describe('formatCountryLabel', () => {
	it('formats known codes as 中文名（CODE） with normalized input', () => {
		expect(formatCountryLabel('CN', '223.5.5.5')).toBe('中国（CN）');
		expect(formatCountryLabel(' us ', '203.0.113.10')).toBe('美国（US）');
		expect(formatCountryLabel('de', '203.0.113.20')).toBe('德国（DE）');
	});

	it('shows the private-address hint when the code is empty and the IP is private', () => {
		expect(formatCountryLabel('', '192.168.1.10')).toBe(PRIVATE_GEO_LABEL);
		expect(formatCountryLabel(null, '10.0.0.5')).toBe(PRIVATE_GEO_LABEL);
		expect(formatCountryLabel(undefined, '::1')).toBe(PRIVATE_GEO_LABEL);
		expect(formatCountryLabel('  ', '::ffff:172.16.0.9')).toBe(PRIVATE_GEO_LABEL);
		expect(PRIVATE_GEO_LABEL).toBe('内网地址，无地理归属');
	});

	it('shows 未知 for public addresses without a record', () => {
		expect(formatCountryLabel('', '8.8.8.8')).toBe(UNKNOWN_GEO_LABEL);
		expect(formatCountryLabel(null, '2001:db8::1')).toBe(UNKNOWN_GEO_LABEL);
		expect(formatCountryLabel('', '')).toBe(UNKNOWN_GEO_LABEL);
		expect(UNKNOWN_GEO_LABEL).toBe('未知');
	});

	it('shows 未知 for placeholder and unknown codes', () => {
		for (const code of ['ZZ', 'zz', '-99', 'USA', '00', 'CN-TW']) {
			expect(formatCountryLabel(code, '8.8.8.8'), code).toBe(UNKNOWN_GEO_LABEL);
			expect(formatCountryLabel(code, '10.0.0.1'), code).toBe(UNKNOWN_GEO_LABEL);
		}
	});
});

describe('formatAsn', () => {
	it('formats positive integer ASNs', () => {
		expect(formatAsn(37963)).toBe('AS37963');
		expect(formatAsn(64500)).toBe('AS64500');
		expect(formatAsn(1)).toBe('AS1');
	});

	it('shows an em dash for zero and missing values', () => {
		for (const value of [0, null, undefined, -1, Number.NaN, Number.POSITIVE_INFINITY, 12.5]) {
			expect(formatAsn(value), String(value)).toBe(EMPTY_ASN_LABEL);
		}
		expect(EMPTY_ASN_LABEL).toBe('—');
	});
});
