import { describe, expect, it } from 'vitest';

import {
	buildArcs,
	buildMarkers,
	buildScreenView,
	buildSnapshot,
	buildTrend,
	DEFAULT_TREND_BUCKETS,
	mergeScreenAlerts,
	toScreenAlert,
	type ScreenAlert
} from './aggregate';
import { COUNTRY_GEO } from './geo';

const NOW = Date.UTC(2026, 11, 20, 12, 0, 0);

function makeAlert(overrides: Partial<ScreenAlert> = {}): ScreenAlert {
	return {
		id: 'a1',
		ts: NOW,
		severity: 2,
		srcIp: '198.51.100.1',
		destIp: '203.0.113.1',
		srcCountry: 'US',
		dstCountry: 'CN',
		signature: 'Web Application SQL Injection Attempt',
		signatureZh: 'Web 应用 SQL 注入尝试',
		signatureText: 'Web 应用 SQL 注入尝试',
		categoryZh: 'Web 应用攻击',
		eventType: 'network_attack',
		...overrides
	};
}

function rawAlert(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		alert_id: '9007199254740993',
		ts: '2026-12-14T03:04:05.123456Z',
		severity: 1,
		src_ip: '198.51.100.10',
		dest_ip: '203.0.113.20',
		src_country: 'us',
		dst_country: 'cn',
		signature: 'ET Malware Callback Attempt',
		signature_zh: '恶意软件回连尝试',
		category_zh: '恶意软件通信',
		event_type: 'malware_c2',
		...overrides
	};
}

describe('toScreenAlert', () => {
	it('maps the API alert shape into a screen summary', () => {
		const alert = toScreenAlert(rawAlert());
		expect(alert.id).toBe('9007199254740993');
		expect(alert.ts).toBe(Date.parse('2026-12-14T03:04:05.123Z'));
		expect(alert.severity).toBe(1);
		expect(alert.srcIp).toBe('198.51.100.10');
		expect(alert.destIp).toBe('203.0.113.20');
		expect(alert.srcCountry).toBe('US');
		expect(alert.dstCountry).toBe('CN');
		expect(alert.signatureText).toBe('恶意软件回连尝试');
		expect(alert.categoryZh).toBe('恶意软件通信');
		expect(alert.eventType).toBe('malware_c2');
	});

	it('tolerates missing fields, nulls, invalid timestamps and bad countries', () => {
		expect(() => toScreenAlert({})).not.toThrow();
		const empty = toScreenAlert({});
		expect(empty.ts).toBe(0);
		expect(empty.severity).toBe(0);
		expect(empty.srcIp).toBe('');
		expect(empty.srcCountry).toBe('');
		expect(empty.dstCountry).toBe('');
		expect(empty.signatureText).toBe('规则签名');
		expect(empty.id.length).toBeGreaterThan(0);

		const odd = toScreenAlert({
			alert_id: null,
			ts: 'not-a-timestamp',
			severity: 'high',
			src_country: null,
			dst_country: '',
			signature_zh: null,
			category_zh: null
		});
		expect(odd.ts).toBe(0);
		expect(odd.severity).toBe(0);
		expect(odd.srcCountry).toBe('');
		expect(odd.dstCountry).toBe('');

		const placeholders = toScreenAlert(
			rawAlert({ src_country: '-99', dst_country: 'ZZ', severity: 'invalid' })
		);
		expect(placeholders.srcCountry).toBe('');
		expect(placeholders.dstCountry).toBe('');
		expect(placeholders.severity).toBe(0);
	});

	it('accepts numeric epoch seconds and milliseconds', () => {
		const seconds = toScreenAlert(rawAlert({ ts: 1797227045 }));
		expect(seconds.ts).toBe(1797227045000);
		const millis = toScreenAlert(rawAlert({ ts: 1797227045123 }));
		expect(millis.ts).toBe(1797227045123);
	});

	it('debrands upstream names from the fallback signature', () => {
		const alert = toScreenAlert(
			rawAlert({
				signature: 'Emerging Threats URLhaus known bad host',
				signature_zh: null
			})
		);
		expect(alert.signatureText).not.toMatch(/emerging threats|urlhaus/i);
		expect(alert.signatureText).toBe('known bad host');
	});
});

describe('mergeScreenAlerts', () => {
	it('deduplicates by id with incoming winning, newest first', () => {
		const existing = [
			makeAlert({ id: 'a', ts: NOW - 3000, signatureText: '旧' }),
			makeAlert({ id: 'b', ts: NOW - 1000 })
		];
		const incoming = [
			makeAlert({ id: 'a', ts: NOW - 3000, signatureText: '新' }),
			makeAlert({ id: 'c', ts: NOW })
		];
		const merged = mergeScreenAlerts(existing, incoming);
		expect(merged.map((alert) => alert.id)).toEqual(['c', 'b', 'a']);
		expect(merged.find((alert) => alert.id === 'a')?.signatureText).toBe('新');
	});

	it('truncates to max and defaults to 300', () => {
		const alerts = Array.from({ length: 305 }, (_, index) =>
			makeAlert({ id: `id-${index}`, ts: NOW - index * 1000 })
		);
		const merged = mergeScreenAlerts([], alerts);
		expect(merged).toHaveLength(300);
		expect(merged[0].id).toBe('id-0');
		expect(merged[299].id).toBe('id-299');

		const limited = mergeScreenAlerts([], alerts, 2);
		expect(limited.map((alert) => alert.id)).toEqual(['id-0', 'id-1']);
		expect(mergeScreenAlerts([], alerts, 0)).toEqual([]);
	});
});

describe('buildArcs', () => {
	it('weights country pairs and skips invalid or same-country pairs', () => {
		const alerts = [
			makeAlert({ id: '1', srcCountry: 'US', dstCountry: 'CN' }),
			makeAlert({ id: '2', srcCountry: 'US', dstCountry: 'CN' }),
			makeAlert({ id: '3', srcCountry: 'RU', dstCountry: 'UA' }),
			makeAlert({ id: '4', srcCountry: 'CN', dstCountry: 'CN' }),
			makeAlert({ id: '5', srcCountry: 'XX', dstCountry: 'US' }),
			makeAlert({ id: '6', srcCountry: '', dstCountry: 'US' })
		];
		const arcs = buildArcs(alerts);
		expect(arcs).toHaveLength(2);
		expect(arcs[0]).toMatchObject({
			src: 'US',
			dst: 'CN',
			srcName: '美国',
			dstName: '中国',
			weight: 2,
			from: [COUNTRY_GEO.US.lat, COUNTRY_GEO.US.lng],
			to: [COUNTRY_GEO.CN.lat, COUNTRY_GEO.CN.lng]
		});
		expect(arcs[0].progress).toBeUndefined();
		expect(arcs[1]).toMatchObject({ src: 'RU', dst: 'UA', weight: 1 });
	});

	it('sorts by weight desc and honours the limit', () => {
		const alerts = [
			makeAlert({ id: '1', srcCountry: 'US', dstCountry: 'CN' }),
			makeAlert({ id: '2', srcCountry: 'DE', dstCountry: 'FR' }),
			makeAlert({ id: '3', srcCountry: 'DE', dstCountry: 'FR' }),
			makeAlert({ id: '4', srcCountry: 'RU', dstCountry: 'UA' })
		];
		const arcs = buildArcs(alerts, 2);
		expect(arcs.map((arc) => [arc.src, arc.dst, arc.weight])).toEqual([
			['DE', 'FR', 2],
			['RU', 'UA', 1]
		]);
		expect(buildArcs(alerts, 0)).toEqual([]);
	});
});

describe('buildMarkers', () => {
	it('merges roles and counts each alert once per country', () => {
		const alerts = [
			makeAlert({ id: '1', srcCountry: 'US', dstCountry: 'CN' }),
			makeAlert({ id: '2', srcCountry: 'US', dstCountry: 'CN' }),
			makeAlert({ id: '3', srcCountry: 'CN', dstCountry: 'US' }),
			makeAlert({ id: '4', srcCountry: 'RU', dstCountry: 'CN' }),
			makeAlert({ id: '5', srcCountry: 'CN', dstCountry: 'CN' }),
			makeAlert({ id: '6', srcCountry: 'XX', dstCountry: 'JP' })
		];
		const markers = buildMarkers(alerts);
		const byCode = new Map(markers.map((marker) => [marker.code, marker]));
		expect(byCode.get('CN')).toMatchObject({
			nameZh: '中国',
			role: 'both',
			location: [COUNTRY_GEO.CN.lat, COUNTRY_GEO.CN.lng],
			count: 5
		});
		expect(byCode.get('US')).toMatchObject({ role: 'both', count: 3 });
		expect(byCode.get('RU')).toMatchObject({ role: 'source', count: 1 });
		expect(byCode.get('JP')).toMatchObject({ role: 'target', count: 1 });
		expect(byCode.has('XX')).toBe(false);
		expect(markers[0].code).toBe('CN');
	});
});

describe('buildTrend', () => {
	it('defaults to 12 buckets over the last 60 minutes', () => {
		const alerts = [
			makeAlert({ id: 'old-edge', ts: NOW - 60 * 60 * 1000, severity: 1 }),
			makeAlert({ id: 'too-old', ts: NOW - 60 * 60 * 1000 - 1, severity: 1 }),
			makeAlert({ id: 'mid', ts: NOW - 30 * 60 * 1000, severity: 1 }),
			makeAlert({ id: 'now', ts: NOW, severity: 2 }),
			makeAlert({ id: 'future', ts: NOW + 1, severity: 1 })
		];
		const trend = buildTrend(alerts, NOW);
		expect(trend).toHaveLength(DEFAULT_TREND_BUCKETS);
		expect(trend[0].startMs).toBe(NOW - 60 * 60 * 1000);
		expect(trend[trend.length - 1].endMs).toBe(NOW);
		for (let index = 1; index < trend.length; index += 1) {
			expect(trend[index].startMs).toBe(trend[index - 1].endMs);
		}
		expect(trend[0]).toMatchObject({ count: 1, high: 1 });
		expect(trend[6]).toMatchObject({ count: 1, high: 1 });
		expect(trend[11]).toMatchObject({ count: 1, high: 0 });
		expect(trend.reduce((sum, bucket) => sum + bucket.count, 0)).toBe(3);
	});

	it('supports a custom window and bucket count', () => {
		const alerts = [
			makeAlert({ id: 'a', ts: NOW - 10_000, severity: 1 }),
			makeAlert({ id: 'b', ts: NOW - 16_000, severity: 2 }),
			makeAlert({ id: 'c', ts: NOW - 61_000, severity: 1 })
		];
		const trend = buildTrend(alerts, NOW, { windowMs: 60_000, buckets: 4 });
		expect(trend).toHaveLength(4);
		expect(trend.map((bucket) => bucket.count)).toEqual([0, 0, 1, 1]);
		expect(trend[3].high).toBe(1);
		expect(trend[2].high).toBe(0);
	});
});

describe('buildScreenView', () => {
	it('builds only the time-independent view fields and matches buildSnapshot', () => {
		const alerts = [
			makeAlert({ id: '1', ts: NOW - 60_000, severity: 1, srcCountry: 'US', dstCountry: 'CN' }),
			makeAlert({ id: '2', ts: NOW - 120_000, severity: 2, srcCountry: 'RU', dstCountry: 'CN' })
		];
		const view = buildScreenView(alerts);
		expect('trend' in view).toBe(false);
		expect(view.stats).toEqual({
			total: 2,
			high: 1,
			sourceCountries: 2,
			targetCountries: 1
		});
		expect(view.topSources).toHaveLength(2);
		expect(view.markers).toHaveLength(3);
		expect(view.arcs.map((arc) => [arc.src, arc.dst])).toEqual([
			['RU', 'CN'],
			['US', 'CN']
		]);
		const snapshot = buildSnapshot(alerts, NOW);
		expect(snapshot.stats).toEqual(view.stats);
		expect(snapshot.topSources).toEqual(view.topSources);
		expect(snapshot.typeDistribution).toEqual(view.typeDistribution);
		expect(snapshot.alerts).toEqual(view.alerts);
		expect(snapshot.arcs).toEqual(view.arcs);
		expect(snapshot.markers).toEqual(view.markers);
		expect(snapshot.trend.reduce((sum, bucket) => sum + bucket.count, 0)).toBe(2);
	});
});

describe('buildSnapshot', () => {
	it('returns zeroed stats and empty collections for no alerts', () => {
		const snapshot = buildSnapshot([], NOW);
		expect(snapshot.stats).toEqual({
			total: 0,
			high: 0,
			sourceCountries: 0,
			targetCountries: 0
		});
		expect(snapshot.topSources).toEqual([]);
		expect(snapshot.typeDistribution).toEqual([]);
		expect(snapshot.alerts).toEqual([]);
		expect(snapshot.arcs).toEqual([]);
		expect(snapshot.markers).toEqual([]);
		expect(snapshot.trend).toHaveLength(DEFAULT_TREND_BUCKETS);
	});

	it('computes stats, top sources, type distribution, arcs and trend', () => {
		const alerts = [
			makeAlert({ id: '1', ts: NOW - 60_000, severity: 1, srcCountry: 'US', dstCountry: 'CN', categoryZh: 'Web 应用攻击' }),
			makeAlert({ id: '2', ts: NOW - 120_000, severity: 2, srcCountry: 'US', dstCountry: 'CN', categoryZh: 'Web 应用攻击' }),
			makeAlert({ id: '3', ts: NOW - 180_000, severity: 1, srcCountry: 'RU', dstCountry: 'CN', categoryZh: '' , signatureZh: '端口扫描探测' }),
			makeAlert({ id: '4', ts: NOW - 240_000, severity: 3, srcCountry: 'RU', dstCountry: 'US', categoryZh: '', signatureZh: '', signature: '', signatureText: '规则签名', eventType: 'scan_probe' }),
			makeAlert({ id: '5', ts: NOW - 300_000, severity: 4, srcCountry: 'DE', dstCountry: 'JP', categoryZh: '', signatureZh: '', signature: '', signatureText: '规则签名', eventType: 'scan_probe' }),
			makeAlert({ id: '6', ts: NOW - 360_000, severity: 2, srcCountry: 'XX', dstCountry: '', categoryZh: '其他分类' })
		];
		const snapshot = buildSnapshot(alerts, NOW);
		expect(snapshot.stats).toEqual({
			total: 6,
			high: 2,
			sourceCountries: 3,
			targetCountries: 3
		});
		expect(snapshot.topSources.find((source) => source.code === 'US')).toMatchObject({
			code: 'US',
			nameZh: '美国',
			count: 2
		});
		expect(snapshot.topSources.every((source) => source.share === source.count / 6)).toBe(true);
		expect(snapshot.topSources.map((source) => source.code)).toEqual(['RU', 'US', 'DE']);
		expect(snapshot.typeDistribution).toEqual([
			{ label: 'Web 应用攻击', count: 2, share: 2 / 6 },
			{ label: '扫描探测', count: 2, share: 2 / 6 },
			{ label: '其他分类', count: 1, share: 1 / 6 },
			{ label: '端口扫描探测', count: 1, share: 1 / 6 }
		]);
		expect(snapshot.alerts.map((alert) => alert.id)).toEqual(['1', '2', '3', '4', '5', '6']);
		expect(snapshot.arcs.map((arc) => [arc.src, arc.dst, arc.weight])).toEqual([
			['US', 'CN', 2],
			['DE', 'JP', 1],
			['RU', 'CN', 1],
			['RU', 'US', 1]
		]);
		expect(snapshot.markers.length).toBe(5);
		expect(snapshot.trend.reduce((sum, bucket) => sum + bucket.count, 0)).toBe(6);
	});

	it('keeps at most 5 top sources, 6 types and 50 newest alerts', () => {
		const alerts = Array.from({ length: 55 }, (_, index) =>
			makeAlert({
				id: `id-${String(index).padStart(2, '0')}`,
				ts: NOW - index * 1000,
				severity: 2,
				srcCountry: `C${index}`,
				dstCountry: 'CN',
				categoryZh: `分类-${index}`
			})
		);
		// Use real codes for source countries so they enter topSources.
		const codes = ['US', 'CN', 'RU', 'DE', 'IR', 'KP', 'BR', 'IN'];
		const withRealCountries = alerts.map((alert, index) =>
			makeAlert({
				...alert,
				srcCountry: codes[index % codes.length],
				dstCountry: 'CN',
				categoryZh: `分类-${index % 8}`
			})
		);
		const snapshot = buildSnapshot(withRealCountries, NOW);
		expect(snapshot.topSources).toHaveLength(5);
		expect(snapshot.typeDistribution).toHaveLength(6);
		expect(snapshot.alerts).toHaveLength(50);
		expect(snapshot.alerts[0].id).toBe('id-00');
		expect(snapshot.alerts[49].id).toBe('id-49');
		const shares = snapshot.topSources.reduce((sum, source) => sum + source.share, 0);
		expect(shares).toBeLessThanOrEqual(1);
	});
});
