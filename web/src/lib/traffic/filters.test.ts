import { describe, expect, it } from 'vitest';

import type { EventItem, FlowItem } from '../api/client';
import {
	buildAlertLinkQuery,
	buildEventQuery,
	buildFlowQuery,
	decideEventUrlSync,
	decideFlowUrlSync,
	emptyEventFilters,
	emptyFlowFilters,
	normalizeEventFilters,
	normalizeFlowFilters,
	parseEventFilters,
	parseEventKind,
	parseFlowFilters,
	serializeEventFilters,
	serializeFlowFilters,
	validateEventFilters,
	validateEventQueryString,
	validateFlowFilters,
	validateFlowQueryString
} from './filters';

describe('flow/event URL filter serialization', () => {
	it('serializes only non-empty normalized values in backend parameter names', () => {
		const params = serializeFlowFilters({
			...emptyFlowFilters(),
			from: ' 2026-12-16T00:00:00Z ',
			to: '',
			sensor_id: ' sensor-a ',
			flow_id: ' 123 ',
			ip: '::ffff:10.0.0.1',
			src_ip: '2001:0DB8::1',
			dst_ip: '',
			cidr: ' 10.1.2.3/16 ',
			src_port: '00443',
			dst_port: ' 80 ',
			port: '',
			proto: ' TCP ',
			app_proto: 'tls'
		});
		expect(params.toString()).toBe(
			'from=2026-12-16T00%3A00%3A00Z&sensor_id=sensor-a&flow_id=123&ip=10.0.0.1' +
				'&src_ip=2001%3Adb8%3A%3A1&cidr=10.1.0.0%2F16&src_port=443&dst_port=80&proto=TCP&app_proto=tls'
		);
	});

	it('parses a URL query back to the same normalized filters', () => {
		const raw =
			'from=2026-12-16T00%3A00%3A00Z&to=2026-12-16T01%3A00%3A00Z&sensor_id=sensor-a' +
			'&flow_id=123&ip=%3A%3Affff%3A10.0.0.1&src_ip=10.0.0.2&dst_ip=2001%3Adb8%3A%3A1' +
			'&cidr=10.1.2.3%2F16&src_port=12345&dst_port=443&port=53&proto=TCP&app_proto=tls';
		const parsed = parseFlowFilters(raw);
		expect(parsed).toEqual({
			from: '2026-12-16T00:00:00Z',
			to: '2026-12-16T01:00:00Z',
			sensor_id: 'sensor-a',
			flow_id: '123',
			ip: '10.0.0.1',
			src_ip: '10.0.0.2',
			dst_ip: '2001:db8::1',
			cidr: '10.1.0.0/16',
			src_port: '12345',
			dst_port: '443',
			port: '53',
			proto: 'TCP',
			app_proto: 'tls'
		});
		expect(serializeFlowFilters(parsed).toString()).toBe(
			'from=2026-12-16T00%3A00%3A00Z&to=2026-12-16T01%3A00%3A00Z&sensor_id=sensor-a' +
				'&flow_id=123&ip=10.0.0.1&src_ip=10.0.0.2&dst_ip=2001%3Adb8%3A%3A1' +
				'&cidr=10.1.0.0%2F16&src_port=12345&dst_port=443&port=53&proto=TCP&app_proto=tls'
		);
	});

	it('serializes events with type first and keeps domain in URL and API query', () => {
		const filters = {
			...emptyEventFilters(),
			sensor_id: 'sensor-b',
			domain: ' example.com ',
			port: '53',
			ip: '10.0.0.5'
		};
		const params = serializeEventFilters('tls', filters);
		expect(params.toString()).toBe(
			'type=tls&sensor_id=sensor-b&ip=10.0.0.5&port=53&domain=example.com'
		);
		expect(parseEventFilters(params)).toEqual(normalizeEventFilters(filters));
		expect(buildEventQuery(filters)).toEqual({
			sensor_id: 'sensor-b',
			ip: '10.0.0.5',
			port: '53',
			domain: 'example.com'
		});
	});

	it('builds GET /flows and GET /events queries from filters', () => {
		expect(
			buildFlowQuery({
				...emptyFlowFilters(),
				ip: '10.0.0.1',
				cidr: '10.1.0.0/16',
				src_port: '443',
				dst_port: '80',
				port: '53',
				proto: 'TCP',
				app_proto: 'tls',
				flow_id: '9'
			})
		).toEqual({
			flow_id: '9',
			ip: '10.0.0.1',
			cidr: '10.1.0.0/16',
			src_port: '443',
			dst_port: '80',
			port: '53',
			proto: 'TCP',
			app_proto: 'tls'
		});
		expect(buildFlowQuery(emptyFlowFilters())).toEqual({});
		expect(buildEventQuery(emptyEventFilters())).toEqual({});
	});

	it('parses event kind with dns default and rejects unknown values', () => {
		expect(parseEventKind(null)).toEqual({ kind: 'dns', error: null });
		expect(parseEventKind('')).toEqual({ kind: 'dns', error: null });
		expect(parseEventKind('TLS')).toEqual({ kind: 'tls', error: null });
		expect(parseEventKind('http')).toEqual({ kind: 'http', error: null });
		const bad = parseEventKind('ssh');
		expect(bad.kind).toBe('dns');
		expect(bad.error).toContain('dns');
		expect(bad.error).toContain('tls');
		expect(bad.error).toContain('http');
	});
});

describe('flow/event filter validation', () => {
	it('mirrors backend IP, port, flow_id and time checks', () => {
		expect(validateFlowFilters(emptyFlowFilters())).toBeNull();
		expect(
			validateFlowFilters({
				...emptyFlowFilters(),
				from: '2026-12-16T00:00:00Z',
				to: '2026-12-16T01:00:00Z',
				ip: '::ffff:10.0.0.1',
				dst_port: '0',
				flow_id: '18446744073709551615'
			})
		).toBeNull();
		expect(validateFlowFilters({ ...emptyFlowFilters(), ip: 'not-an-ip' })).toContain('任意 IP');
		for (const bad of ['not-a-cidr', '10.0.0.0/0', '10.0.0.0/33', '::/0']) {
			expect(validateFlowFilters({ ...emptyFlowFilters(), cidr: bad }), bad).toContain('CIDR');
		}
		expect(validateFlowFilters({ ...emptyFlowFilters(), cidr: '10.1.2.3/16' })).toBeNull();
		expect(validateFlowQueryString('cidr=')).toBe('CIDR 不能为空');
		expect(validateFlowQueryString('cidr=10.1.0.0/16')).toBeNull();
		expect(validateFlowFilters({ ...emptyFlowFilters(), src_ip: '10.0.0.0/24' })).toContain(
			'来源 IP'
		);
		expect(validateFlowFilters({ ...emptyFlowFilters(), dst_ip: '2001:::1' })).toContain(
			'目标 IP'
		);
		expect(validateFlowFilters({ ...emptyFlowFilters(), src_port: '65536' })).toContain(
			'源端口'
		);
		expect(validateFlowFilters({ ...emptyFlowFilters(), dst_port: 'abc' })).toContain(
			'目的端口'
		);
		expect(validateFlowFilters({ ...emptyFlowFilters(), port: '-1' })).toContain('任意端口');
		expect(validateFlowFilters({ ...emptyFlowFilters(), flow_id: 'abc' })).toContain('流编号');
		expect(validateFlowFilters({ ...emptyFlowFilters(), flow_id: 'abc' })).toContain('数字');
		expect(
			validateFlowFilters({ ...emptyFlowFilters(), flow_id: '18446744073709551616' })
		).toContain('有效范围');
		expect(
			validateFlowFilters({
				...emptyFlowFilters(),
				from: '2026-12-16T02:00:00Z',
				to: '2026-12-16T01:00:00Z'
			})
		).toBe('开始时间必须早于结束时间');
		expect(validateFlowFilters({ ...emptyFlowFilters(), from: '2026-12-16' })).toContain(
			'标准时间格式'
		);
		expect(validateEventFilters({ ...emptyEventFilters(), domain: 'x'.repeat(254) })).toContain(
			'253'
		);
		expect(validateEventFilters({ ...emptyEventFilters(), domain: 'example.com' })).toBeNull();
	});

	it('enforces UTF-8 byte limits for proto, app_proto and domain', () => {
		const okProto = 'a'.repeat(64);
		const longProto = 'a'.repeat(65);
		expect(validateFlowFilters({ ...emptyFlowFilters(), proto: okProto })).toBeNull();
		expect(validateFlowFilters({ ...emptyFlowFilters(), proto: longProto })).toBe(
			'协议筛选过长（按 UTF-8 最多 64 字节）'
		);
		expect(validateFlowFilters({ ...emptyFlowFilters(), app_proto: okProto })).toBeNull();
		expect(validateFlowFilters({ ...emptyFlowFilters(), app_proto: longProto })).toBe(
			'应用协议筛选过长（按 UTF-8 最多 64 字节）'
		);
		// Multi-byte characters count by encoded bytes, not JS string length.
		expect(validateFlowFilters({ ...emptyFlowFilters(), proto: 'é'.repeat(32) })).toBeNull();
		expect(validateFlowFilters({ ...emptyFlowFilters(), proto: 'é'.repeat(33) })).toContain(
			'64 字节'
		);
		expect(validateFlowFilters({ ...emptyFlowFilters(), app_proto: 'é'.repeat(33) })).toContain(
			'64 字节'
		);

		const okDomain = 'a'.repeat(253);
		const longDomain = 'a'.repeat(254);
		expect(validateEventFilters({ ...emptyEventFilters(), domain: okDomain })).toBeNull();
		expect(validateEventFilters({ ...emptyEventFilters(), domain: longDomain })).toBe(
			'域名筛选过长（按 UTF-8 最多 253 字节）'
		);
		expect(validateEventFilters({ ...emptyEventFilters(), domain: '域'.repeat(84) })).toBeNull();
		expect(validateEventFilters({ ...emptyEventFilters(), domain: '域'.repeat(85) })).toContain(
			'253 字节'
		);
	});

	it('treats empty from/to/sensor_id like /alerts: unset, not an invalid token', () => {
		expect(validateFlowQueryString('from=&to=&sensor_id=')).toBeNull();
		expect(validateEventQueryString('type=dns&from=&to=&sensor_id=')).toBeNull();
		const parsed = parseFlowFilters('from=&to=&sensor_id=');
		expect(parsed.from).toBe('');
		expect(parsed.to).toBe('');
		expect(parsed.sensor_id).toBe('');
		expect(serializeFlowFilters(parsed).toString()).toBe('');
		expect(buildFlowQuery(parsed)).toEqual({});
		const eventParsed = parseEventFilters('type=dns&from=&to=&sensor_id=');
		expect(eventParsed).toEqual(emptyEventFilters());
		expect(serializeEventFilters('dns', eventParsed).toString()).toBe('type=dns');
	});

	it('validates raw URL tokens before normalization drops them', () => {
		expect(validateFlowQueryString('')).toBeNull();
		expect(validateFlowQueryString('ip=10.0.0.1&port=443')).toBeNull();
		expect(validateFlowQueryString('from=&to=&sensor_id=')).toBeNull();
		expect(validateFlowQueryString('ip=')).toBe('任意 IP 不能为空');
		expect(validateFlowQueryString('src_port=')).toBe('来源端口不能为空');
		expect(validateFlowQueryString('proto=%20')).toBe('协议不能为空');
		expect(validateFlowQueryString('app_proto=')).toBe('应用协议不能为空');
		expect(validateFlowQueryString('port=65536')).toContain('任意端口');
		expect(validateFlowQueryString('type=ssh')).toBeNull();

		expect(validateEventQueryString('type=dns&domain=example.com')).toBeNull();
		expect(validateEventQueryString('type=tls&domain=')).toBe('域名不能为空');
		expect(validateEventQueryString('type=ssh')).toContain('事件类型无效');
	});
});

describe('traffic URL sync decisions', () => {
	it('reloads on first load, skips equivalent URLs and rejects invalid raw tokens', () => {
		const current = emptyFlowFilters();
		const initial = decideFlowUrlSync({
			search: 'ip=10.0.0.1&port=443',
			currentFilters: current,
			urlInitialized: false
		});
		expect(initial.action).toBe('reload');
		expect(initial.filters.ip).toBe('10.0.0.1');
		expect(initial.filters.port).toBe('443');

		const equal = decideFlowUrlSync({
			search: 'ip=%3A%3Affff%3A10.0.0.1&port=0443',
			currentFilters: initial.filters,
			urlInitialized: true
		});
		expect(equal.action).toBe('noop');

		const changed = decideFlowUrlSync({
			search: 'src_ip=10.0.0.2',
			currentFilters: initial.filters,
			urlInitialized: true
		});
		expect(changed.action).toBe('reload');
		expect(changed.filters).toEqual(normalizeFlowFilters({ ...emptyFlowFilters(), src_ip: '10.0.0.2' }));

		const invalid = decideFlowUrlSync({
			search: 'ip=',
			currentFilters: initial.filters,
			urlInitialized: true
		});
		expect(invalid.action).toBe('invalid');
		expect(invalid.validationError).toBe('任意 IP 不能为空');
	});

	it('detects event kind switches independently from filter changes', () => {
		const filters = { ...emptyEventFilters(), domain: 'example.com' };
		const noop = decideEventUrlSync({
			search: 'type=dns&domain=example.com',
			currentKind: 'dns',
			currentFilters: filters,
			urlInitialized: true
		});
		expect(noop.action).toBe('noop');

		const switched = decideEventUrlSync({
			search: 'type=tls&domain=example.com',
			currentKind: 'dns',
			currentFilters: filters,
			urlInitialized: true
		});
		expect(switched.action).toBe('reload');
		expect(switched.kind).toBe('tls');

		const invalid = decideEventUrlSync({
			search: 'type=ssh&domain=example.com',
			currentKind: 'dns',
			currentFilters: filters,
			urlInitialized: false
		});
		expect(invalid.action).toBe('invalid');
		expect(invalid.kind).toBe('dns');
		expect(invalid.validationError).toContain('事件类型无效');
	});
});

describe('alert links from flows/events', () => {
	it('uses the existing alert filter parameters only', () => {
		const flow = {
			sensor_id: 'sensor-a',
			src_ip: '10.0.0.5',
			dest_ip: '2001:db8::10',
			dest_port: 443
		} as Pick<FlowItem, 'sensor_id' | 'src_ip' | 'dest_ip' | 'dest_port'>;
		const query = buildAlertLinkQuery(flow);
		const params = new URLSearchParams(query);
		expect(params.get('src_ip')).toBe('10.0.0.5');
		expect(params.get('dst_ip')).toBe('2001:db8::10');
		expect(params.get('dst_port')).toBe('443');
		expect(params.get('sensor_id')).toBe('sensor-a');
		expect(params.get('flow_id')).toBeNull();

		const event = {
			sensor_id: 'sensor-b',
			src_ip: '10.0.0.7',
			dest_ip: '10.0.0.20',
			dest_port: 53
		} as Pick<EventItem, 'sensor_id' | 'src_ip' | 'dest_ip' | 'dest_port'>;
		expect(new URLSearchParams(buildAlertLinkQuery(event)).toString()).toBe(
			'src_ip=10.0.0.7&dst_ip=10.0.0.20&dst_port=53&sensor_id=sensor-b'
		);
	});
});
