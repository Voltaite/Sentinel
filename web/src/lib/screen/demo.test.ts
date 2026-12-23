import { describe, expect, it } from 'vitest';

import { buildArcs, buildSnapshot } from './aggregate';
import { createDemoAlerts, DEMO_NOTICE_ZH, isDemoRequest } from './demo';
import { countryGeo } from './geo';

const NOW = Date.UTC(2026, 11, 20, 12, 0, 0);

const UPSTREAM_NAMES = [
	'suricata',
	'clickhouse',
	'emerging threats',
	'et open',
	'abuse.ch',
	'urlhaus',
	'threatfox',
	'feodo',
	'sslbl',
	'maxmind',
	'geolite',
	'ipsum',
	'cobe',
	'natural earth',
	'svelte',
	'tailwind'
];

describe('isDemoRequest', () => {
	it('accepts demo=1 and demo=true with or without a leading ?', () => {
		expect(isDemoRequest('?demo=1')).toBe(true);
		expect(isDemoRequest('demo=1')).toBe(true);
		expect(isDemoRequest('?demo=true')).toBe(true);
		expect(isDemoRequest('demo=true')).toBe(true);
		expect(isDemoRequest('?foo=bar&demo=1')).toBe(true);
		expect(isDemoRequest('?foo=bar&demo=true&baz=1')).toBe(true);
	});

	it('rejects other values and empty search strings', () => {
		expect(isDemoRequest('')).toBe(false);
		expect(isDemoRequest('?')).toBe(false);
		expect(isDemoRequest('?demo=0')).toBe(false);
		expect(isDemoRequest('?demo=false')).toBe(false);
		expect(isDemoRequest('?demo=')).toBe(false);
		expect(isDemoRequest('?demo=yes')).toBe(false);
		expect(isDemoRequest('?demo')).toBe(false);
		expect(isDemoRequest('?other=1')).toBe(false);
	});
});

describe('createDemoAlerts', () => {
	it('is deterministic and has at least 24 unique alerts', () => {
		const first = createDemoAlerts(NOW);
		const second = createDemoAlerts(NOW);
		expect(first).toEqual(second);
		expect(first.length).toBeGreaterThanOrEqual(24);
		const ids = new Set(first.map((alert) => alert.id));
		expect(ids.size).toBe(first.length);
	});

	it('covers at least 8 source and 8 destination countries and 8 arcs', () => {
		const alerts = createDemoAlerts(NOW);
		const sources = new Set(alerts.map((alert) => alert.srcCountry).filter(Boolean));
		const destinations = new Set(alerts.map((alert) => alert.dstCountry).filter(Boolean));
		const pairs = new Set(
			alerts
				.filter((alert) => alert.srcCountry !== alert.dstCountry)
				.map((alert) => `${alert.srcCountry}>${alert.dstCountry}`)
		);
		expect(sources.size).toBeGreaterThanOrEqual(8);
		expect(destinations.size).toBeGreaterThanOrEqual(8);
		expect(pairs.size).toBeGreaterThanOrEqual(8);
		for (const code of [...sources, ...destinations]) {
			expect(countryGeo(code)).toBeDefined();
		}
		expect(buildArcs(alerts, 100).length).toBeGreaterThanOrEqual(8);
		const snapshot = buildSnapshot(alerts, NOW);
		expect(snapshot.arcs.length).toBeGreaterThanOrEqual(8);
		expect(snapshot.markers.length).toBeGreaterThanOrEqual(8);
	});

	it('mixes severities, includes high alerts and stays within the last 20 minutes', () => {
		const alerts = createDemoAlerts(NOW);
		const severities = new Set(alerts.map((alert) => alert.severity));
		expect(severities.has(1)).toBe(true);
		expect(severities.size).toBeGreaterThanOrEqual(3);
		for (const alert of alerts) {
			expect(alert.ts).toBeLessThanOrEqual(NOW);
			expect(alert.ts).toBeGreaterThanOrEqual(NOW - 20 * 60 * 1000);
			expect(alert.signatureText.length).toBeGreaterThan(0);
			expect(alert.signatureZh).toMatch(/[\u4e00-\u9fff]/);
			expect(alert.signatureText).toMatch(/[\u4e00-\u9fff]/);
		}
	});

	it('uses only valid RFC 5737 IPv4 addresses', () => {
		const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
		const check = (ip: string): void => {
			expect(ip, `invalid IPv4 ${ip}`).toMatch(ipv4);
			for (const octet of ip.split('.')) {
				expect(Number(octet), `octet out of range in ${ip}`).toBeLessThanOrEqual(255);
			}
			expect(
				ip.startsWith('198.51.100.') || ip.startsWith('203.0.113.'),
				`${ip} should be a documentation range address`
			).toBe(true);
		};
		for (const alert of createDemoAlerts(NOW)) {
			check(alert.srcIp);
			check(alert.destIp);
		}
	});

	it('does not expose upstream or library names', () => {
		const payload = JSON.stringify(createDemoAlerts(NOW)).toLowerCase();
		for (const name of UPSTREAM_NAMES) {
			expect(payload).not.toContain(name);
		}
		expect(DEMO_NOTICE_ZH).toBe('演示数据');
	});
});
