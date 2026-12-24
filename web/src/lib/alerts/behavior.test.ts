import { describe, expect, it } from 'vitest';

import { parseBehaviorEvidence } from './behavior';

function raw(behavior: Record<string, unknown>): string {
	return JSON.stringify({ event_type: 'behavior', behavior });
}

function entryMap(rawJson: string): Record<string, string> {
	const view = parseBehaviorEvidence(rawJson);
	expect(view).not.toBeNull();
	return Object.fromEntries((view?.entries ?? []).map((entry) => [entry.label, entry.value]));
}

describe('parseBehaviorEvidence', () => {
	it('parses beacon evidence with percentages, durations, bytes and neutral labels', () => {
		const parsed = parseBehaviorEvidence(
			raw({
				model: 'beacon',
				model_name: '周期信标',
				confidence: 0.86,
				score: 86,
				summary: '主机存在周期性信标通信',
				window_start: '2026-12-16T00:00:00Z',
				window_end: '2026-12-16T01:00:00Z',
				evidence: {
					connections: 24,
					duration_secs: 720,
					interval_median_secs: 30,
					interval_stddev_secs: 1.5,
					jitter: 0.05,
					bytes_toserver: 2048,
					bytes_toclient: 4096,
					domain: 'beacon.example.test',
					dest_ip: '198.51.100.20',
					dest_port: 443,
					proto: 'tcp'
				}
			})
		);
		expect(parsed).not.toBeNull();
		expect(parsed?.modelLabel).toBe('周期信标');
		expect(parsed?.confidenceLabel).toBe('86%');
		expect(parsed?.scoreLabel).toBe('86');
		expect(parsed?.summary).toBe('主机存在周期性信标通信');
		expect(parsed?.windowLabel).toBe('2026-12-16 08:00:00 至 2026-12-16 09:00:00');
		expect(entryMap(raw({
			model: 'beacon',
			model_name: '周期信标',
			evidence: {
				connections: 24,
				duration_secs: 720,
				interval_median_secs: 30,
				interval_stddev_secs: 1.5,
				jitter: 0.05,
				bytes_toserver: 2048,
				bytes_toclient: 4096,
				domain: 'beacon.example.test',
				dest_ip: '198.51.100.20',
				dest_port: 443,
				proto: 'tcp'
			}
		}))).toEqual({
			连接数: '24',
			持续时长: '720 秒',
			连接间隔中位数: '30 秒',
			连接间隔标准差: '1.5 秒',
			间隔抖动: '5%',
			上行字节数: '2.0 KiB',
			下行字节数: '4.0 KiB',
			域名: 'beacon.example.test',
			'目的 IP': '198.51.100.20',
			目的端口: '443',
			协议: 'TCP'
		});
		const serialized = JSON.stringify(parsed);
		for (const key of ['connections', 'duration_secs', 'dest_ip', 'interval_median_secs']) {
			expect(serialized).not.toContain(key);
		}
	});

	it('parses dns tunnel evidence and truncates long sample lists', () => {
		const queries = Array.from({ length: 10 }, (_, index) => `q${index}.tunnel.example.test`);
		const view = parseBehaviorEvidence(
			raw({
				model: 'dns_tunnel',
				confidence: 0.91,
				score: 91,
				evidence: {
					queries: 120,
					unique_queries: 100,
					base_domain: 'tunnel.example.test',
					avg_subdomain_len: 18.4,
					max_subdomain_len: 32,
					max_label_depth: 4,
					entropy: 4.2,
					txt_null_queries: 3,
					failure_ratio: 0.2,
					sample_queries: queries,
					median_bytes: 68,
					byte_cv: 0.35
				}
			})
		);
		expect(view?.modelLabel).toBe('DNS 隧道');
		expect(view?.confidenceLabel).toBe('91%');
		const entries = Object.fromEntries((view?.entries ?? []).map((entry) => [entry.label, entry.value]));
		expect(entries['查询次数']).toBe('120');
		expect(entries['唯一查询数']).toBe('100');
		expect(entries['基础域名']).toBe('tunnel.example.test');
		expect(entries['平均子域长度']).toBe('18.4');
		expect(entries['最大子域长度']).toBe('32');
		expect(entries['最大标签层数']).toBe('4');
		expect(entries['熵值']).toBe('4.2');
		expect(entries['异常类型查询数']).toBe('3');
		expect(entries['TXT 空响应查询数']).toBeUndefined();
		expect(entries['失败比例']).toBe('20%');
		expect(entries['字节中位数']).toBe('68 B');
		expect(entries['字节变异系数']).toBe('0.35');
		expect(entries['示例查询']).toContain('q0.tunnel.example.test');
		expect(entries['示例查询']).toContain('等共 10 项');
		expect(entries['示例查询']).not.toContain('q8.tunnel.example.test');
	});

	it('parses mining evidence and joins reasons in Chinese', () => {
		const view = parseBehaviorEvidence(
			raw({
				model: 'mining',
				model_name: '疑似挖矿',
				confidence: 0.74,
				score: 74.5,
				summary: '主机连接到矿池端口',
				evidence: {
					connections: 8,
					pool_port: true,
					reasons: ['持续连接固定端口', '连接间隔稳定'],
					dest_ip: '203.0.113.9',
					dest_port: 8443
				}
			})
		);
		expect(view?.modelLabel).toBe('疑似挖矿');
		expect(view?.scoreLabel).toBe('74.5');
		const entries = Object.fromEntries((view?.entries ?? []).map((entry) => [entry.label, entry.value]));
		expect(entries['连接数']).toBe('8');
		expect(entries['矿池端口']).toBe('是');
		expect(entries['判定依据']).toBe('持续连接固定端口；连接间隔稳定');
		expect(entries['目的 IP']).toBe('203.0.113.9');
		expect(entries['目的端口']).toBe('8443');
		expect(entries['目的端口']).not.toContain(',');

		const notPool = entryMap(
			raw({
				model: 'mining',
				evidence: {
					connections: 3,
					pool_port: false,
					reasons: ['域名匹配矿池关键词'],
					domain: 'stratum.example.test',
					dest_port: 14444
				}
			})
		);
		expect(notPool['矿池端口']).toBe('否');
		expect(notPool['目的端口']).toBe('14444');
		expect(notPool['目的端口']).not.toContain(',');
		expect(notPool['域名']).toBe('stratum.example.test');
	});

	it('formats discovery and scan evidence lists and model labels', () => {
		const entries = entryMap(
			raw({
				model: 'scan',
				evidence: {
					src_ip: '10.0.0.5',
					first_seen: '2026-12-16T02:00:00Z',
					observed_flows: 42,
					port_count: 999,
					ports: [22, 80, 443],
					hosts: ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'],
					flows: 17,
					window_secs: 60,
					sample_ports: [8080, 80],
					sample_hosts: ['10.0.0.1', '10.0.0.2']
				}
			})
		);
		expect(entries['来源 IP']).toBe('10.0.0.5');
		expect(entries['首次发现时间']).toBe('2026-12-16 10:00:00');
		expect(entries['观察到的流数']).toBe('42');
		expect(entries['涉及端口']).toBe('22、80、443');
		expect(entries['涉及主机']).toBe('10.0.0.1、10.0.0.2、10.0.0.3、10.0.0.4');
		expect(entries['涉及流']).toBe('17 条流');
		expect(entries['统计窗口']).toBe('60 秒');
		expect(entries['示例端口']).toBe('8080、80');
		expect(entries['示例端口']).not.toContain(',');
		expect(entries['示例主机']).toBe('10.0.0.1、10.0.0.2');
		expect(entries['端口数']).toBeUndefined();

		const models = [
			['beacon', '周期信标'],
			['dns_tunnel', 'DNS 隧道'],
			['mining', '疑似挖矿'],
			['new_host', '内网新主机'],
			['new_service', '内网新服务'],
			['scan', '端口扫描']
		] as const;
		for (const [model, label] of models) {
			expect(parseBehaviorEvidence(raw({ model }))?.modelLabel, model).toBe(label);
		}
	});

	it('parses new service evidence with client ip and destination fields', () => {
		const entries = entryMap(
			raw({
				model: 'new_service',
				model_name: '内网新服务',
				evidence: {
					dest_ip: '10.0.0.20',
					dest_port: 445,
					proto: 'TCP',
					first_seen: '2026-12-16T02:00:00Z',
					observed_flows: 5,
					client_ip: '10.0.0.7'
				}
			})
		);
		expect(entries['目的 IP']).toBe('10.0.0.20');
		expect(entries['目的端口']).toBe('445');
		expect(entries['协议']).toBe('TCP');
		expect(entries['首次发现时间']).toBe('2026-12-16 10:00:00');
		expect(entries['观察到的流数']).toBe('5');
		expect(entries['客户端 IP']).toBe('10.0.0.7');
	});

	it('covers every evidence key emitted by the backend models', () => {
		const entries = entryMap(
			raw({
				model: 'scan',
				evidence: {
					connections: 1,
					duration_secs: 60,
					interval_median_secs: 30,
					interval_stddev_secs: 1,
					jitter: 0.05,
					bytes_toserver: 1024,
					bytes_toclient: 2048,
					queries: 20,
					unique_queries: 10,
					base_domain: 'example.test',
					avg_subdomain_len: 12,
					max_subdomain_len: 24,
					max_label_depth: 4,
					entropy: 3.8,
					txt_null_queries: 2,
					failure_ratio: 0.1,
					sample_queries: ['a.example.test'],
					median_bytes: 128,
					byte_cv: 0.2,
					pool_port: false,
					reasons: ['判定依据'],
					domain: 'example.test',
					host: '10.0.0.5',
					first_seen: '2026-12-16T02:00:00Z',
					observed_flows: 3,
					dest_ip: '10.0.0.20',
					dest_port: 8080,
					client_ip: '10.0.0.7',
					proto: 'ip',
					ports: 10,
					hosts: 5,
					flows: 50,
					window_secs: 60,
					sample_ports: [8080, 80],
					sample_hosts: ['10.0.0.1'],
					src_ip: '10.0.0.5'
				}
			})
		);
		for (const label of [
			'连接数',
			'持续时长',
			'连接间隔中位数',
			'连接间隔标准差',
			'间隔抖动',
			'上行字节数',
			'下行字节数',
			'查询次数',
			'唯一查询数',
			'基础域名',
			'平均子域长度',
			'最大子域长度',
			'最大标签层数',
			'熵值',
			'异常类型查询数',
			'失败比例',
			'示例查询',
			'字节中位数',
			'字节变异系数',
			'矿池端口',
			'判定依据',
			'域名',
			'主机',
			'首次发现时间',
			'观察到的流数',
			'目的 IP',
			'客户端 IP',
			'目的端口',
			'协议',
			'涉及端口',
			'涉及主机',
			'涉及流',
			'统计窗口',
			'示例端口',
			'示例主机',
			'来源 IP'
		]) {
			expect(entries[label], label).toBeTruthy();
		}
		expect(entries['矿池端口']).toBe('否');
		expect(entries['协议']).toBe('IP');
		expect(entries['目的端口']).toBe('8080');
		expect(entries['示例端口']).toBe('8080、80');
	});

	it('redacts upstream names and ignores unknown evidence keys', () => {
		const view = parseBehaviorEvidence(
			raw({
				model: 'new_service',
				model_name: '内网新服务',
				summary: 'Suricata 检测到 ClickHouse 事件 ET Open EVE',
				evidence: {
					host: 'urlhaus.abuse.ch',
					internal_secret: 'do-not-show',
					'some.raw_key': 1,
					dest_port: 8443
				}
			})
		);
		expect(view?.modelLabel).toBe('内网新服务');
		expect(view?.summary).not.toMatch(/suricata|clickhouse|\beve\b|et open/i);
		const serialized = JSON.stringify(view);
		expect(serialized).not.toContain('internal_secret');
		expect(serialized).not.toContain('do-not-show');
		expect(serialized).not.toContain('some.raw_key');
		expect(serialized).not.toMatch(/urlhaus|abuse\.ch/i);
	});

	it('does not rewrite eve domain names while still redacting standalone EVE', () => {
		const view = parseBehaviorEvidence(
			raw({
				model: 'dns_tunnel',
				evidence: {
					base_domain: 'eve.example.com',
					sample_queries: ['eve.example.com', 'sub.eve.example.com', 'EVE.example.com']
				}
			})
		);
		const entries = Object.fromEntries((view?.entries ?? []).map((entry) => [entry.label, entry.value]));
		expect(entries['基础域名']).toBe('eve.example.com');
		expect(entries['示例查询']).toContain('eve.example.com');
		expect(entries['示例查询']).toContain('sub.eve.example.com');
		expect(entries['示例查询']).toContain('EVE.example.com');
		expect(entries['示例查询']).not.toContain('事件.example.com');

		const withBrand = parseBehaviorEvidence(
			raw({ model: 'mining', summary: 'EVE 与 eve.example.com 共存' })
		);
		expect(withBrand?.summary).toContain('eve.example.com');
		expect(withBrand?.summary).not.toMatch(/\bEVE\b/);
	});

	it('falls back safely for unknown models and returns null for malformed raw JSON', () => {
		expect(
			parseBehaviorEvidence(raw({ model: 'unknown_model', model_name: 'Unknown Model' }))?.modelLabel
		).toBe('行为检测');
		expect(parseBehaviorEvidence('not-json')).toBeNull();
		expect(parseBehaviorEvidence('[]')).toBeNull();
		expect(parseBehaviorEvidence('{"event_type":"alert"}')).toBeNull();
		expect(parseBehaviorEvidence('{"behavior":"text"}')).toBeNull();
		expect(parseBehaviorEvidence(null)).toBeNull();
		expect(parseBehaviorEvidence(undefined)).toBeNull();
		expect(parseBehaviorEvidence('   ')).toBeNull();
		expect(parseBehaviorEvidence(raw({ model: 'mining', evidence: 'text' }))?.entries).toEqual([]);
	});
});
