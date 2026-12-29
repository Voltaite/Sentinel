import { describe, expect, it } from 'vitest';

import type { TimelineEntry } from '$lib/api/client';

import {
	DEFAULT_TIMELINE_WINDOW_SECONDS,
	TIMELINE_NO_FLOW_NOTICE,
	TIMELINE_TRUNCATED_NOTICE,
	TIMELINE_WINDOW_OPTIONS,
	timelineEntryTimeLabel,
	timelineEntryTimeLines,
	timelineEntryView,
	timelineKindCounts,
	timelineMiniTicks,
	timelineWindowLabel
} from './timeline';

function entry(overrides: Partial<TimelineEntry> = {}): TimelineEntry {
	return {
		ts: '2026-12-16T03:04:05.000000Z',
		kind: 'alert',
		flow_id: '9001',
		summary: 'legacy summary',
		...overrides
	};
}

describe('timeline windows and time labels', () => {
	it('exposes 5m/1h/24h options and defaults to one hour', () => {
		expect(DEFAULT_TIMELINE_WINDOW_SECONDS).toBe(3600);
		expect(TIMELINE_WINDOW_OPTIONS.map((option) => option.seconds)).toEqual([300, 3600, 86400]);
		expect(timelineWindowLabel(300)).toBe('5 分钟');
		expect(timelineWindowLabel(3600)).toBe('1 小时');
		expect(timelineWindowLabel(86400)).toBe('24 小时');
		expect(timelineWindowLabel(42)).toBe('42 秒');
	});

	it('shows time only on the same Shanghai day and the full date across days', () => {
		const anchor = '2026-12-16T03:04:05.000000Z';
		expect(timelineEntryTimeLabel('2026-12-16T03:05:06.000000Z', anchor)).toBe('11:05:06');
		// 16:00 UTC is the next calendar day in Asia/Shanghai.
		expect(timelineEntryTimeLabel('2026-12-16T16:05:06.000000Z', anchor)).toBe(
			'2026-12-17 00:05:06'
		);
		expect(timelineEntryTimeLabel('bad', anchor)).toBe('—');
	});

	it('splits cross-day labels into date and time lines for narrow columns', () => {
		const anchor = '2026-12-16T03:04:05.000000Z';
		expect(timelineEntryTimeLines('2026-12-16T03:05:06.000000Z', anchor)).toEqual({
			date: '',
			time: '11:05:06'
		});
		expect(timelineEntryTimeLines('2026-12-16T16:05:06.000000Z', anchor)).toEqual({
			date: '2026-12-17',
			time: '00:05:06'
		});
		expect(timelineEntryTimeLines('bad', anchor)).toEqual({ date: '', time: '—' });
	});

	it('carries the truncation and flowless notices', () => {
		expect(TIMELINE_TRUNCATED_NOTICE).toBe('较早记录已截断（每类最多 200 条）');
		expect(TIMELINE_NO_FLOW_NOTICE).toBe('该告警没有关联流，无时间线');
	});

	it('counts timeline entries by kind in fixed order and appends unknown kinds', () => {
		const counts = timelineKindCounts([
			entry({ kind: 'alert' }),
			entry({ kind: 'flow' }),
			entry({ kind: 'flow' }),
			entry({ kind: 'custom' })
		]);
		expect(counts.map((item) => `${item.label}:${item.count}`)).toEqual([
			'告警:1',
			'流:2',
			'DNS:0',
			'HTTP:0',
			'TLS:0',
			'custom:1'
		]);
	});

	it('places mini timeline ticks inside the symmetric window and highlights the current alert', () => {
		const anchor = '2026-12-16T03:00:00Z';
		const ticks = timelineMiniTicks(
			[
				entry({ kind: 'alert', alert_id: '42', ts: '2026-12-16T03:00:00Z' }),
				entry({ kind: 'flow', alert_id: null, ts: '2026-12-16T04:00:00Z' }),
				entry({ kind: 'dns', alert_id: null, ts: '2026-12-16T05:00:00Z' })
			],
			anchor,
			3600,
			'42'
		);
		expect(ticks).toEqual([
			{ leftPercent: 50, kind: 'alert', current: true },
			{ leftPercent: 100, kind: 'flow', current: false },
			{ leftPercent: 100, kind: 'dns', current: false }
		]);
		expect(timelineMiniTicks([entry()], 'not-a-time', 3600, '1')).toEqual([]);
		// Out-of-window entries clamp to 0/100 and invalid timestamps are dropped.
		const clamped = timelineMiniTicks(
			[
				entry({ kind: 'flow', ts: '2026-12-16T01:00:00Z', alert_id: null }),
				entry({ kind: 'flow', ts: 'not-a-time', alert_id: null }),
				entry({ kind: 'flow', ts: '2026-12-16T09:00:00Z', alert_id: null })
			],
			anchor,
			3600,
			'42'
		);
		expect(clamped).toEqual([
			{ leftPercent: 0, kind: 'flow', current: false },
			{ leftPercent: 100, kind: 'flow', current: false }
		]);
	});
});

describe('structured timeline entry views', () => {
	it('renders alert structured fields and flags the current alert id', () => {
		const view = timelineEntryView(
			entry({
				kind: 'alert',
				alert_id: '3001',
				severity: 1,
				signature: 'ET TEST sig',
				signature_zh: '测试签名',
				category: 'Web Application Attack',
				action: 'allowed',
				proto: 'TCP',
				app_proto: 'http',
				pcap_ref: 'cap.pcap.zst'
			})
		);
		expect(view.fallback).toBe(false);
		expect(view.primary).toBe('测试签名');
		expect(view.severity).toBe(1);
		expect(view.alertId).toBe('3001');
		expect(view.details).toEqual([
			'分类：Web Application Attack',
			'动作：允许',
			'协议：TCP/http',
			'抓包已生成'
		]);
	});

	it('renders flow, dns, http and tls structured fields', () => {
		const flow = timelineEntryView(
			entry({
				kind: 'flow',
				flow_state: 'closed',
				bytes_toserver: 9000,
				bytes_toclient: 8000,
				packets_toserver: 90,
				packets_toclient: 80,
				flow_start: '2026-12-16T03:00:00Z',
				flow_end: '2026-12-16T03:10:00Z',
				pcap_ref: 'flow.pcap'
			})
		);
		expect(flow.fallback).toBe(false);
		expect(flow.primary).toBe('流 已关闭');
		expect(flow.details).toContain('发往服务器 8.8 KiB / 90 包');
		expect(flow.details).toContain('发往客户端 7.8 KiB / 80 包');
		expect(flow.details).toContain('开始 2026-12-16 11:00:00');
		expect(flow.details).toContain('结束 2026-12-16 11:10:00');
		expect(flow.details).toContain('抓包已生成');

		const dns = timelineEntryView(
			entry({
				kind: 'dns',
				query: 'evil.example',
				query_type: 'A',
				rcode: 'NOERROR',
				answers: ['192.0.2.1', '192.0.2.2']
			})
		);
		expect(dns.primary).toBe('evil.example（A）');
		expect(dns.details).toEqual(['类型 A', '响应码 NOERROR', '应答 192.0.2.1, 192.0.2.2']);

		const http = timelineEntryView(
			entry({
				kind: 'http',
				method: 'POST',
				hostname: 'example.com',
				uri: '/login?token=[REDACTED]',
				status: 200,
				request_body_len: 10,
				response_body_len: 20
			})
		);
		expect(http.primary).toBe('POST example.com/login?token=[REDACTED]');
		expect(http.details).toEqual([
			'状态码 200',
			'请求体 10 B',
			'响应体 20 B'
		]);

		const tls = timelineEntryView(
			entry({
				kind: 'tls',
				sni: 'tls.example',
				tls_version: 'TLSv1.3',
				ja3: 'ja3-hash',
				ja4: 'ja4-hash',
				pcap_ref: 'tls.pcap'
			})
		);
		expect(tls.primary).toBe('tls.example');
		expect(tls.details).toEqual([
			'版本 TLSv1.3',
			'JA3 ja3-hash',
			'JA4 ja4-hash',
			'抓包已生成'
		]);
	});

	it('falls back to the legacy summary when structured fields are absent', () => {
		const view = timelineEntryView(
			entry({
				kind: 'http',
				summary: 'HTTP 请求 GET example.test/a?b=1（状态码 200）',
				method: null,
				hostname: null,
				uri: null,
				status: null
			})
		);
		expect(view.fallback).toBe(true);
		expect(view.primary).toBe('HTTP 请求 GET example.test/a?b=1（状态码 200）');
		expect(view.details).toEqual([]);
	});

	it('falls back to summary for legacy alert rows while keeping severity and alert id', () => {
		const view = timelineEntryView(
			entry({
				kind: 'alert',
				alert_id: '424242',
				severity: 2,
				summary: '告警：legacy signature',
				pcap_ref: 'cap.pcap'
			})
		);
		expect(view.fallback).toBe(true);
		expect(view.primary).toBe('告警：legacy signature');
		expect(view.severity).toBe(2);
		expect(view.alertId).toBe('424242');
		expect(view.details).toEqual(['抓包已生成']);
	});

	it('keeps legacy summary for old flow, dns, http and tls rows carrying only old fields', () => {
		for (const [kind, summary] of [
			['flow', '流 已关闭（发往服务器 1 字节，发往客户端 2 字节）'],
			['dns', 'DNS 查询 example.test（类型 A，响应码 NOERROR）'],
			['http', 'HTTP 请求 GET example.test/a（状态码 200）'],
			['tls', 'TLS 连接 example.test（版本 TLSv1.3）']
		] as const) {
			const view = timelineEntryView(
				entry({
					kind,
					summary,
					severity: null,
					alert_id: null,
					pcap_ref: null
				})
			);
			expect(view.fallback, kind).toBe(true);
			expect(view.primary, kind).toBe(summary);
			expect(view.details, kind).toEqual([]);
		}
	});
});
