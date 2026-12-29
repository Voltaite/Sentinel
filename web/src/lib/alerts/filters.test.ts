import { describe, expect, it } from 'vitest';

import type { AlertItem } from '../api/client';
import {
	activeFilterCount,
	buildAlertListQuery,
	cloneAlertFilters,
	countMatchingAlerts,
	emptyAlertFilters,
	filtersEqual,
	hasActiveFilters,
	localInputToRfc3339,
	matchesAlertFilters,
	normalizeAlertFilters,
	parseAlertFilters,
	parseRfc3339Ms,
	presetFrom,
	reconcilePendingAlerts,
	rfc3339ToLocalInput,
	serializeAlertFilters,
	shouldApplyUrlFilters,
	validateAlertFilters,
	validateAlertQueryString
} from './filters';

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
	return {
		alert_id: '1234567890123456789',
		ts: '2026-12-16T03:04:05.123456Z',
		sensor_id: 'sensor-a',
		flow_id: '101',
		community_id: '1:abc',
		src_ip: '10.0.0.5',
		src_port: 12345,
		dest_ip: '192.168.1.10',
		dest_port: 443,
		proto: 'TCP',
		app_proto: 'tls',
		signature_id: 9001,
		signature: 'ET MALWARE Test',
		category: 'Malware',
		severity: 1,
		action: 'allowed',
		event_type: 'malware_c2',
		rule_source: 'et/open',
		rule_direction: 'to_server',
		src_country: 'US',
		src_asn: 64500,
		dst_country: 'DE',
		dst_asn: 64501,
		mitre_tactic_id: 'TA0011',
		mitre_tactic_name: 'Command and Control',
		mitre_technique_id: 'T1071',
		mitre_technique_name: 'Application Layer Protocol',
		tags: ['malware', 'c2'],
		cve: ['CVE-2026-0001'],
		src_asset: 'web-1',
		dst_asset: 'db-1',
		asset_group: 'core',
		criticality: 'high',
		pcap_ref: 'capture/101.pcap.zst',
		host_compromised: false,
		triage_status: 'open',
		assignee_id: null,
		triage_updated_at: null,
		...overrides
	};
}

describe('alert filter URL serialization', () => {
	it('parses every backend filter from the query string', () => {
		const filters = parseAlertFilters(
			'q=ssh&from=2026-12-16T00:00:00Z&to=2026-12-16T12:00:00Z&sensor_id=sensor-a' +
				'&signature_id=2001,2002&severity=3,1,1&event_type=scan_probe,brute_force&asset=web-1' +
				'&asset_name=web%2Cdb' +
				'&src_ip=%3A%3Affff%3A10.0.0.5&dst_ip=2001%3A0DB8%3A%3A1' +
				'&cidr=10.1.2.3%2F16&dst_port=0443' +
				'&proto=TCP&asset_group=core&host_compromised=TRUE'
		);
		expect(filters).toEqual({
			q: 'ssh',
			from: '2026-12-16T00:00:00Z',
			to: '2026-12-16T12:00:00Z',
			sensor_id: 'sensor-a',
			signature_id: '2001,2002',
			severity: [1, 3],
			event_type: 'scan_probe,brute_force',
			asset: 'web-1',
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '2001:db8::1',
			cidr: '10.1.0.0/16',
			dst_port: '443',
			proto: 'TCP',
			asset_group: 'core',
			host_compromised: true,
			status: ''
		});
	});

	it('omits empty values and canonicalizes severity order in the URL', () => {
		const filters = emptyAlertFilters();
		filters.severity = [3, 1];
		filters.sensor_id = ' sensor-a ';
		const params = serializeAlertFilters(filters);
		expect(params.toString()).toBe('sensor_id=sensor-a&severity=1%2C3');
		expect(parseAlertFilters(params.toString()).sensor_id).toBe('sensor-a');
	});

	it('round-trips through URLSearchParams', () => {
		const original = {
			q: 'scan me',
			from: '2026-12-16T00:00:00.000Z',
			to: '',
			sensor_id: 'sensor:a',
			signature_id: '1,2',
			severity: [2, 4],
			event_type: 'scan_probe',
			asset: 'web-1,db-1',
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '2001:db8::1',
			cidr: '10.1.0.0/16',
			dst_port: '443',
			proto: 'TCP',
			asset_group: 'core',
			host_compromised: true,
			status: 'acknowledged'
		};
		const parsed = parseAlertFilters(serializeAlertFilters(original).toString());
		expect(parsed).toEqual(original);
	});

	it('builds only non-empty backend query fields', () => {
		expect(buildAlertListQuery(emptyAlertFilters())).toEqual({});
		const filters = {
			...emptyAlertFilters(),
			q: 'dns',
			severity: [2, 1],
			asset: 'db-1',
			asset_name: ' web,db ',
			src_ip: ' ::ffff:10.0.0.5 ',
			dst_ip: '2001:0DB8::1',
			cidr: ' 10.1.2.3/16 ',
			dst_port: '0443',
			proto: ' TCP ',
			asset_group: ' core ',
			host_compromised: true
		};
		expect(buildAlertListQuery(filters)).toEqual({
			q: 'dns',
			severity: '1,2',
			asset: 'db-1',
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '2001:db8::1',
			cidr: '10.1.0.0/16',
			dst_port: '443',
			proto: 'TCP',
			asset_group: 'core',
			host_compromised: true
		});
		// Only `true` is serialized; false/absent is omitted.
		expect(serializeAlertFilters(emptyAlertFilters()).get('host_compromised')).toBeNull();
		expect(
			serializeAlertFilters({ ...emptyAlertFilters(), host_compromised: false }).get(
				'host_compromised'
			)
		).toBeNull();
		expect(
			serializeAlertFilters({ ...emptyAlertFilters(), host_compromised: true }).get(
				'host_compromised'
			)
		).toBe('true');
		expect(buildAlertListQuery({ ...emptyAlertFilters(), host_compromised: false })).toEqual({});
		expect(parseAlertFilters('host_compromised=false').host_compromised).toBe(false);
		expect(parseAlertFilters('host_compromised=true').host_compromised).toBe(true);
		expect(parseAlertFilters('host_compromised=bogus').host_compromised).toBe(false);
		expect(normalizeAlertFilters({ ...emptyAlertFilters(), host_compromised: true }).host_compromised).toBe(true);
		expect(hasActiveFilters({ ...emptyAlertFilters(), host_compromised: true })).toBe(true);
		expect(activeFilterCount({ ...emptyAlertFilters(), host_compromised: true })).toBe(1);
		expect(filtersEqual({ ...emptyAlertFilters(), host_compromised: false }, emptyAlertFilters())).toBe(true);
		expect(filtersEqual({ ...emptyAlertFilters(), host_compromised: true }, emptyAlertFilters())).toBe(false);
		// Port 0 is a valid dest_port value (unset/missing in ingest), not empty.
		expect(buildAlertListQuery({ ...emptyAlertFilters(), dst_port: '0' })).toEqual({
			dst_port: '0'
		});
		expect(parseAlertFilters('dst_port=0').dst_port).toBe('0');
		expect(serializeAlertFilters({ ...emptyAlertFilters(), dst_port: '0' }).get('dst_port')).toBe(
			'0'
		);
	});

	it('counts active backend filters but excludes q (ignored by the backend)', () => {
		const filters = { ...emptyAlertFilters(), q: 'x', sensor_id: 's', severity: [1] };
		expect(hasActiveFilters(filters)).toBe(true);
		expect(activeFilterCount(filters)).toBe(2);
		expect(activeFilterCount({ ...emptyAlertFilters(), q: 'only search' })).toBe(0);
		expect(hasActiveFilters({ ...emptyAlertFilters(), q: 'only search' })).toBe(true);
		expect(hasActiveFilters(emptyAlertFilters())).toBe(false);
		expect(activeFilterCount(emptyAlertFilters())).toBe(0);
	});

	it('normalizes whitespace and severity order before comparison', () => {
		const raw = { ...emptyAlertFilters(), sensor_id: '  sensor-a ', severity: [3, 1, 3] };
		const normalized = normalizeAlertFilters(raw);
		expect(normalized.sensor_id).toBe('sensor-a');
		expect(normalized.severity).toEqual([1, 3]);
		expect(filtersEqual(raw, normalized)).toBe(true);
		expect(filtersEqual(normalized, parseAlertFilters('severity=1,3&sensor_id=sensor-a'))).toBe(true);
	});

	it('only applies a changed URL filter set after the initial load', () => {
		const empty = emptyAlertFilters();
		const sensor = { ...empty, sensor_id: 'sensor-a' };
		expect(shouldApplyUrlFilters(empty, empty, false)).toBe(true);
		expect(shouldApplyUrlFilters(sensor, empty, true)).toBe(true);
		expect(shouldApplyUrlFilters(sensor, sensor, true)).toBe(false);
		expect(shouldApplyUrlFilters(parseAlertFilters('sensor_id=sensor-a '), sensor, true)).toBe(
			false
		);
	});

	it('reconciles pending SSE alerts against rows already in the list', () => {
		const visible = makeAlert({ alert_id: '1' });
		const pending = [
			makeAlert({ alert_id: '1' }),
			makeAlert({ alert_id: '2' }),
			makeAlert({ alert_id: '1', sensor_id: 'sensor-b' })
		];
		expect(reconcilePendingAlerts(pending, [visible])).toEqual([
			makeAlert({ alert_id: '2' }),
			makeAlert({ alert_id: '1', sensor_id: 'sensor-b' })
		]);
		expect(reconcilePendingAlerts([], [visible])).toEqual([]);
	});

	it('clones severity without sharing the array', () => {
		const filters = { ...emptyAlertFilters(), severity: [1] };
		const copy = cloneAlertFilters(filters);
		copy.severity.push(2);
		expect(filters.severity).toEqual([1]);
	});
});

describe('alert filter validation', () => {
	it('accepts valid filters', () => {
		expect(
			validateAlertFilters({
				...emptyAlertFilters(),
				from: '2026-12-16T00:00:00Z',
				to: '2026-12-16T01:00:00Z',
				signature_id: '1, 2',
				severity: [1, 2],
				event_type: 'scan_probe,brute_force',
				asset: 'web-1,db-1',
				src_ip: '10.0.0.5',
				dst_ip: '2001:db8::1',
				cidr: '10.1.0.0/16',
				dst_port: '443',
				proto: 'TCP',
				asset_group: 'core'
			})
		).toBeNull();
	});

	it('validates the optional cidr filter like the backend', () => {
		expect(validateAlertFilters({ ...emptyAlertFilters(), cidr: '10.1.0.0/16' })).toBeNull();
		expect(validateAlertFilters({ ...emptyAlertFilters(), cidr: '2001:db8::/32' })).toBeNull();
		// Bare IPs are accepted as host prefixes.
		expect(validateAlertFilters({ ...emptyAlertFilters(), cidr: '10.0.0.5' })).toBeNull();
		for (const bad of ['not-a-cidr', '10.0.0.0/33', '0.0.0.0/0', '::/0']) {
			expect(validateAlertFilters({ ...emptyAlertFilters(), cidr: bad }), bad).toContain('CIDR');
		}
		expect(validateAlertQueryString('cidr=')).toBe('CIDR 不能为空');
		expect(validateAlertQueryString('cidr=bogus')).toContain('CIDR');
		expect(validateAlertQueryString('cidr=10.1.0.0/16')).toBeNull();
	});

	it('validates the bounded exact proto filter', () => {
		expect(validateAlertFilters({ ...emptyAlertFilters(), proto: 'TCP' })).toBeNull();
		expect(validateAlertFilters({ ...emptyAlertFilters(), proto: 'x'.repeat(64) })).toBeNull();
		expect(validateAlertFilters({ ...emptyAlertFilters(), proto: 'x'.repeat(65) })).toContain(
			'64'
		);
		expect(validateAlertQueryString('proto=')).toBe('协议不能为空');
		expect(validateAlertQueryString('proto=%20%20')).toBe('协议不能为空');
		expect(validateAlertQueryString('proto=TCP')).toBeNull();
	});

	it('validates backend byte limits for sensor_id, event_type and asset values', () => {
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), sensor_id: 's'.repeat(256) })
		).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), sensor_id: 's'.repeat(257) })
		).toContain('传感器标识过长');
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), sensor_id: '传'.repeat(85) })
		).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), sensor_id: '传'.repeat(86) })
		).toContain('256');

		expect(
			validateAlertFilters({ ...emptyAlertFilters(), event_type: `${'e'.repeat(128)},scan_probe` })
		).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), event_type: `scan_probe,${'e'.repeat(129)}` })
		).toContain('事件类型每项过长');
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), event_type: '事'.repeat(43) })
		).toContain('128');

		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset: `${'a'.repeat(1024)},web-1` })
		).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset: `web-1,${'a'.repeat(1025)}` })
		).toContain('资产筛选每项过长');
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset: '组'.repeat(342) })
		).toContain('1024');

		expect(validateAlertQueryString(`sensor_id=${'s'.repeat(257)}`)).toContain('传感器标识过长');
		expect(validateAlertQueryString(`event_type=${'e'.repeat(129)}`)).toContain(
			'事件类型每项过长'
		);
		expect(validateAlertQueryString(`asset=${'a'.repeat(1025)}`)).toContain('资产筛选每项过长');
	});

	it('requires a strict RFC 3339 time with clock time and timezone', () => {
		expect(parseRfc3339Ms('2026-12-16T03:04:05Z')).not.toBeNull();
		expect(parseRfc3339Ms('2026-12-16T03:04:05.123456Z')).not.toBeNull();
		expect(parseRfc3339Ms('2026-12-16T03:04:05+08:00')).not.toBeNull();
		expect(parseRfc3339Ms('2026-12-16')).toBeNull();
		expect(parseRfc3339Ms('2026-12-16T03:04:05')).toBeNull();
		expect(parseRfc3339Ms('2026-12-16 03:04:05Z')).toBeNull();
		expect(parseRfc3339Ms('2026-13-40T03:04:05Z')).toBeNull();
		expect(parseRfc3339Ms('2026-02-30T03:04:05Z')).toBeNull();
		expect(parseRfc3339Ms('2026-12-16T25:04:05Z')).toBeNull();
		expect(parseRfc3339Ms('2026-12-16T03:04:05+25:00')).toBeNull();
	});

	it('rejects bad time ranges like the backend', () => {
		expect(validateAlertFilters({ ...emptyAlertFilters(), from: 'not-a-date' })).toContain(
			'标准时间格式'
		);
		expect(validateAlertFilters({ ...emptyAlertFilters(), from: '2026-12-16' })).toContain(
			'标准时间格式'
		);
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), to: '2026-12-16T12:00:00' })
		).toContain('标准时间格式');
		expect(validateAlertFilters({ ...emptyAlertFilters(), to: 'nope' })).toContain('标准时间格式');
		expect(
			validateAlertFilters({
				...emptyAlertFilters(),
				from: '2026-12-16T01:00:00Z',
				to: '2026-12-16T01:00:00Z'
			})
		).toBe('开始时间必须早于结束时间');
	});

	it('validates raw URL query strings, including tokens parsing would drop', () => {
		expect(validateAlertQueryString('')).toBeNull();
		expect(validateAlertQueryString('severity=1,3&from=2026-12-16T00:00:00Z')).toBeNull();
		expect(validateAlertQueryString('severity=abc')).toBe('严重级别需为 0-255 的整数（逗号分隔）');
		expect(validateAlertQueryString('severity=')).toBe('严重级别不能为空');
		expect(validateAlertQueryString('from=2026-12-16')).toContain('标准时间格式');
		expect(validateAlertQueryString('from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z')).toBe(
			'开始时间必须早于结束时间'
		);
		expect(validateAlertQueryString('src_ip=&dst_ip=&dst_port=&asset_group=')).toBe('来源 IP 不能为空');
		expect(validateAlertQueryString('dst_ip=')).toBe('目标 IP 不能为空');
		expect(validateAlertQueryString('dst_port=')).toBe('目的端口不能为空');
		expect(validateAlertQueryString('asset_group=%20')).toBe('资产组筛选不能为空');
		expect(validateAlertQueryString('host_compromised=true')).toBeNull();
		expect(validateAlertQueryString('host_compromised=FALSE')).toBeNull();
		expect(validateAlertQueryString('host_compromised=yes')).toBe('仅看失陷主机取值无效');
		expect(validateAlertQueryString('host_compromised=')).toBe('仅看失陷主机取值无效');
	});

	it('rejects invalid signature id lists', () => {
		expect(validateAlertFilters({ ...emptyAlertFilters(), signature_id: '1,abc' })).toBe(
			'规则编号需为逗号分隔的整数'
		);
		expect(validateAlertFilters({ ...emptyAlertFilters(), signature_id: '4294967296' })).toContain(
			'有效范围'
		);
		expect(validateAlertFilters({ ...emptyAlertFilters(), signature_id: ',' })).toBe('规则编号不能为空');
	});

	it('rejects an empty comma-only asset or event_type', () => {
		expect(validateAlertFilters({ ...emptyAlertFilters(), asset: ' , ' })).toBe('资产筛选不能为空');
		expect(validateAlertFilters({ ...emptyAlertFilters(), event_type: ',' })).toBe('事件类型不能为空');
	});

	it('validates exact asset_name length and raw empty tokens', () => {
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset_name: 'a'.repeat(1024) })
		).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset_name: 'a'.repeat(1025) })
		).toContain('1024');
		expect(validateAlertQueryString('asset_name=')).toBe('资产名称筛选不能为空');
		expect(validateAlertQueryString('asset_name=%20%20')).toBe('资产名称筛选不能为空');
	});

	it('validates IP addresses, destination port and asset group like the backend', () => {
		for (const bad of ['not-an-ip', '10.0.0.0/24', '1.2.3.256', '2001:::1']) {
			expect(validateAlertFilters({ ...emptyAlertFilters(), src_ip: bad })).toContain('来源 IP');
			expect(validateAlertFilters({ ...emptyAlertFilters(), dst_ip: bad })).toContain('目标 IP');
		}
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), src_ip: '::ffff:10.0.0.5' })
		).toBeNull();
		expect(validateAlertFilters({ ...emptyAlertFilters(), dst_ip: '2001:DB8::1' })).toBeNull();
		for (const bad of ['65536', 'abc', '1,2', '-1']) {
			expect(validateAlertFilters({ ...emptyAlertFilters(), dst_port: bad })).toContain(
				'目的端口'
			);
		}
		expect(validateAlertFilters({ ...emptyAlertFilters(), dst_port: '0' })).toBeNull();
		expect(validateAlertFilters({ ...emptyAlertFilters(), dst_port: '65535' })).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset_group: 'g'.repeat(256) })
		).toBeNull();
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset_group: 'g'.repeat(257) })
		).toContain('256');
		expect(
			validateAlertFilters({ ...emptyAlertFilters(), asset_group: '组'.repeat(86) })
		).toContain('256');
	});
});

describe('SSE alert filtering', () => {
	const alert = makeAlert();

	it('matches sensor, severity, signature, event type, asset and time', () => {
		const filters = {
			...emptyAlertFilters(),
			sensor_id: 'sensor-a',
			severity: [1],
			signature_id: '9001',
			event_type: 'malware_c2',
			asset: 'db-1',
			src_ip: '::ffff:10.0.0.5',
			dst_ip: '192.168.1.10',
			dst_port: '443',
			proto: 'TCP',
			asset_group: 'core',
			from: '2026-12-16T03:00:00Z',
			to: '2026-12-16T04:00:00Z'
		};
		expect(matchesAlertFilters(alert, filters)).toBe(true);
	});

	it('rejects non-matching criteria', () => {
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), sensor_id: 'other' })).toBe(false);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), severity: [3] })).toBe(false);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), signature_id: '9002' })).toBe(false);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), event_type: 'scan_probe' })).toBe(
			false
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), asset: 'other' })).toBe(false);
		const commaAlert = makeAlert({ src_asset: 'web,db', dst_asset: 'other' });
		expect(
			matchesAlertFilters(commaAlert, { ...emptyAlertFilters(), asset_name: 'web,db' })
		).toBe(true);
		expect(
			matchesAlertFilters(commaAlert, { ...emptyAlertFilters(), asset_name: 'web' })
		).toBe(false);
		expect(
			matchesAlertFilters(alert, { ...emptyAlertFilters(), asset_name: 'web-1' })
		).toBe(true);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), src_ip: '10.0.0.6' })).toBe(false);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), dst_ip: '192.168.1.11' })).toBe(
			false
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), cidr: '10.0.0.0/8' })).toBe(true);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), cidr: '192.168.0.0/16' })).toBe(
			true
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), cidr: '172.16.0.0/12' })).toBe(
			false
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), dst_port: '80' })).toBe(false);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), proto: 'UDP' })).toBe(false);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), proto: 'TCP' })).toBe(true);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), asset_group: 'other' })).toBe(
			false
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), from: '2026-12-16T04:00:00Z' })).toBe(
			false
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), to: '2026-12-16T03:00:00Z' })).toBe(
			false
		);
	});

	it('ignores q exactly like the backend (full-text search is not implemented)', () => {
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), q: 'nothing' })).toBe(true);
	});

	it('treats SSE alerts as matching when host_compromised is enabled (server unenriched)', () => {
		const unenriched = makeAlert({ host_compromised: false });
		expect(matchesAlertFilters(unenriched, { ...emptyAlertFilters(), host_compromised: true })).toBe(
			true
		);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), host_compromised: false })).toBe(
			true
		);
	});

	it('matches triage status filters with open including untriaged rows', () => {
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), status: 'open' })).toBe(true);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), status: 'untriaged' })).toBe(true);
		expect(matchesAlertFilters(alert, { ...emptyAlertFilters(), status: 'closed' })).toBe(false);
		const triaged = makeAlert({
			triage_status: 'acknowledged',
			assignee_id: 'u-1',
			triage_updated_at: '2026-12-16T03:05:00.000Z'
		});
		expect(matchesAlertFilters(triaged, { ...emptyAlertFilters(), status: 'acknowledged' })).toBe(
			true
		);
		expect(matchesAlertFilters(triaged, { ...emptyAlertFilters(), status: 'open' })).toBe(false);
		expect(matchesAlertFilters(triaged, { ...emptyAlertFilters(), status: 'untriaged' })).toBe(
			false
		);
		const explicitOpen = makeAlert({
			triage_status: 'open',
			triage_updated_at: '2026-12-16T03:05:00.000Z'
		});
		expect(matchesAlertFilters(explicitOpen, { ...emptyAlertFilters(), status: 'open' })).toBe(
			true
		);
		expect(matchesAlertFilters(explicitOpen, { ...emptyAlertFilters(), status: 'untriaged' })).toBe(
			false
		);
	});

	it('forwards the status filter in queries and validates it', () => {
		expect(buildAlertListQuery({ ...emptyAlertFilters(), status: ' acknowledged ' })).toEqual({
			status: 'acknowledged'
		});
		for (const status of [
			'open',
			'acknowledged',
			'closed',
			'false_positive',
			'untriaged'
		]) {
			expect(validateAlertFilters({ ...emptyAlertFilters(), status })).toBeNull();
		}
		expect(validateAlertFilters({ ...emptyAlertFilters(), status: 'resolved' })).toContain(
			'处置状态'
		);
		expect(validateAlertQueryString('status=')).toBe('处置状态不能为空');
		expect(validateAlertQueryString('status=resolved')).toContain('处置状态');
		expect(validateAlertQueryString('status=untriaged')).toBeNull();
	});

	it('counts only matching pending alerts', () => {
		const pending = [
			alert,
			makeAlert({ alert_id: '2', severity: 3 }),
			makeAlert({ alert_id: '3', sensor_id: 'sensor-b', severity: 2 })
		];
		expect(countMatchingAlerts(pending, { ...emptyAlertFilters(), severity: [1] })).toBe(1);
		expect(countMatchingAlerts(pending, emptyAlertFilters())).toBe(3);
	});
});

describe('time helpers', () => {
	it('computes a preset start bound relative to now and leaves the end open', () => {
		const now = Date.parse('2026-12-16T12:00:00Z');
		expect(presetFrom(1, now)).toBe('2026-12-16T11:00:00.000Z');
		expect(presetFrom(24 * 7, now)).toBe('2026-12-09T12:00:00.000Z');
	});

	it('round-trips datetime-local through RFC 3339 and rejects invalid input', () => {
		const iso = '2026-12-16T03:04:05.000Z';
		expect(rfc3339ToLocalInput(iso)).toBe('2026-12-16T11:04:05');
		expect(localInputToRfc3339('2026-12-16T11:04:05')).toBe(iso);
		expect(localInputToRfc3339(rfc3339ToLocalInput(iso))).toBe(iso);
		expect(rfc3339ToLocalInput('2026-12-31T16:00:00Z')).toBe('2027-01-01T00:00:00');
		expect(localInputToRfc3339('2027-01-01T00:00:00')).toBe('2026-12-31T16:00:00.000Z');
		expect(localInputToRfc3339('2024-02-29T00:00:00')).toBe('2024-02-28T16:00:00.000Z');
		expect(localInputToRfc3339('2026-02-30T00:00:00')).toBe('');
		expect(localInputToRfc3339('2026-02-29T00:00:00')).toBe('');
		expect(localInputToRfc3339('2026-12-16T24:00:00')).toBe('');
		expect(rfc3339ToLocalInput('')).toBe('');
		expect(rfc3339ToLocalInput('bad')).toBe('');
		expect(localInputToRfc3339('')).toBe('');
		expect(localInputToRfc3339('bad')).toBe('');
	});

	it('keeps Beijing-time input conversion stable across host timezones', () => {
		const originalTz = process.env.TZ;
		const hostOffsets: Record<string, number> = {
			UTC: 0,
			'America/New_York': 300,
			'Asia/Tokyo': -540
		};
		try {
			process.env.TZ = 'UTC';
			const utcOffset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
			expect(utcOffset).toBe(0);
			for (const tz of ['UTC', 'America/New_York', 'Asia/Tokyo']) {
				process.env.TZ = tz;
				const offset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
				expect(offset).toBe(hostOffsets[tz]);
				if (tz !== 'UTC') expect(offset).not.toBe(utcOffset);
				expect(rfc3339ToLocalInput('2026-12-16T03:04:05.000Z')).toBe('2026-12-16T11:04:05');
				expect(localInputToRfc3339('2026-12-16T11:04:05')).toBe('2026-12-16T03:04:05.000Z');
				expect(rfc3339ToLocalInput('2026-12-16T11:04:05')).toBe('');
			}
		} finally {
			if (originalTz === undefined) {
				delete process.env.TZ;
			} else {
				process.env.TZ = originalTz;
			}
		}
	});
});
