import { describe, expect, it } from 'vitest';

import type { AlertItem, FlowSummary } from '$lib/api/client';

import {
	flowRatio,
	flowRatioAriaLabel,
	flowRailView,
	flowStateLabel,
	flowSummaryView,
	formatFlowSeconds
} from './flow';

function summary(overrides: Partial<FlowSummary> = {}): FlowSummary {
	return {
		bytes_toserver: 600,
		bytes_toclient: 400,
		packets_toserver: 6,
		packets_toclient: 4,
		source: 'alert_flow',
		...overrides
	};
}

describe('flow summary state', () => {
	it('distinguishes flowless alerts and missing flow statistics', () => {
		const noFlow = flowSummaryView({ flow_id: '0', flow_summary: summary() });
		expect(noFlow.state).toBe('no-flow');
		expect(noFlow.summaryText).toBe('无流记录');
		expect(noFlow.ratio.totalBytes).toBe(0);

		const noStats = flowSummaryView({ flow_id: '123', flow_summary: undefined });
		expect(noStats.state).toBe('no-stats');
		expect(noStats.summaryText).toBe('无流量统计');
	});
});

describe('flow summary directions', () => {
	it('labels alert_flow by direction only and flow_record with flow endpoints', () => {
		const alertFlow = flowSummaryView({
			flow_id: '7001',
			flow_summary: summary({
				source: 'alert_flow',
				src_ip: '10.0.0.1',
				dest_ip: '10.0.0.2'
			})
		});
		expect(alertFlow.state).toBe('ready');
		expect(alertFlow.source).toBe('alert_flow');
		expect(alertFlow.endpointsLabel).toBe('发起方 → 响应方');
		expect(alertFlow.endpointsLabel).not.toContain('10.0.0.1');
		expect(alertFlow.note).toBe('按流首包方向');
		expect(alertFlow.toserverText).toBe('发往服务器 600 B · 6 包');
		expect(alertFlow.toclientText).toBe('发往客户端 400 B · 4 包');

		const flowRecord = flowSummaryView({
			flow_id: '7002',
			flow_summary: summary({
				source: 'flow_record',
				src_ip: '10.0.0.11',
				dest_ip: '10.0.0.12',
				bytes_toserver: 1200,
				bytes_toclient: 800
			})
		});
		expect(flowRecord.source).toBe('flow_record');
		expect(flowRecord.sourceLabel).toBe('来源：流记录表');
		expect(flowRecord.endpointsLabel).toBe('发起方 10.0.0.11 → 响应方 10.0.0.12');
		expect(flowRecord.ratio).toEqual({
			toserverPercent: 60,
			toclientPercent: 40,
			totalBytes: 2000,
			totalPackets: 10
		});
	});
});

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
	return {
		alert_id: '100',
		ts: '2026-12-16T03:04:05.000000Z',
		sensor_id: 'sensor-a',
		flow_id: '9001',
		community_id: '1:abc',
		src_ip: '10.0.0.5',
		src_port: 40000,
		dest_ip: '10.0.0.10',
		dest_port: 443,
		proto: 'TCP',
		app_proto: 'http',
		signature_id: 9001,
		signature: 'ET TEST Alpha',
		signature_zh: '测试签名甲',
		category: 'Test',
		severity: 2,
		action: 'allowed',
		event_type: 'network_attack',
		rule_source: 'local',
		rule_direction: 'to_server',
		src_country: 'US',
		src_asn: 64500,
		dst_country: 'CN',
		dst_asn: 37963,
		mitre_tactic_id: '',
		mitre_tactic_name: '',
		mitre_technique_id: '',
		mitre_technique_name: '',
		tags: [],
		cve: [],
		src_asset: '',
		dst_asset: 'web-01',
		asset_group: 'core',
		criticality: 'high',
		pcap_ref: '',
		host_compromised: false,
		triage_status: 'open',
		...overrides
	};
}

describe('flow rail presentation', () => {
	it('builds endpoint cards, direction label and omitted empty fields', () => {
		const view = flowRailView(
			makeAlert({
				flow_summary: summary({
					source: 'flow_record',
					src_ip: '10.0.0.5',
					dest_ip: '10.0.0.10',
					flow_state: 'established',
					flow_start: '2026-12-16T03:00:00Z',
					flow_end: '2026-12-16T03:00:12.400Z'
				})
			})
		);
		expect(view.sourceIp).toBe('10.0.0.5');
		expect(view.sourcePort).toBe('40000');
		expect(view.sourceMeta).toBe('US · AS64500');
		expect(view.targetIp).toBe('10.0.0.10');
		expect(view.targetPort).toBe('443');
		expect(view.targetAssetLine).toBe('资产 web-01 · 资产组 core');
		expect(view.targetLocationLine).toBe('CN · AS37963');
		expect(view.eventTypeLabel).toBe('网络攻击');
		expect(view.directionLabel).toBe('发往服务器');
		expect(view.toserverText).toBe('上行 600 B · 6 包');
		expect(view.toclientText).toBe('下行 400 B · 4 包');
		expect(view.flowMetaText).toBe('持续 12.4 s · 已建立');
		expect(view.provenanceText).toBe('发起方 10.0.0.5 → 响应方 10.0.0.10 · 按流首包方向 · 来源：流记录表');

		const alertFlow = flowRailView(
			makeAlert({
				flow_summary: summary({ source: 'alert_flow' })
			})
		);
		expect(alertFlow.provenanceText).toBe('发起方 → 响应方 · 按流首包方向 · 来源：告警原始记录');

		const sparse = flowRailView(
			makeAlert({
				src_ip: '0.0.0.0',
				dest_ip: '0.0.0.0',
				src_port: 0,
				dest_port: 0,
				src_country: '',
				src_asn: 0,
				dst_country: '',
				dst_asn: 0,
				dst_asset: '',
				asset_group: '',
				rule_direction: '',
				flow_id: '0',
				flow_summary: undefined
			})
		);
		expect(sparse.sourceIp).toBe('—');
		expect(sparse.sourcePort).toBe('');
		expect(sparse.sourceMeta).toBe('');
		expect(sparse.targetIp).toBe('—');
		expect(sparse.targetPort).toBe('');
		expect(sparse.targetAssetLine).toBe('');
		expect(sparse.targetLocationLine).toBe('');
		expect(sparse.directionLabel).toBe('');
		expect(sparse.flowState).toBe('no-flow');
		expect(sparse.flowSummaryText).toBe('无流记录');
		expect(sparse.provenanceText).toBe('');
	});

	it('omits source ports when missing, zero or unspecified', () => {
		const zeroPort = flowRailView(makeAlert({ src_port: 0 }));
		expect(zeroPort.sourceIp).toBe('10.0.0.5');
		expect(zeroPort.sourcePort).toBe('');
		expect(zeroPort.sourceMeta).toBe('US · AS64500');

		const missingPort = flowRailView({
			...makeAlert(),
			src_port: undefined
		} as unknown as AlertItem);
		expect(missingPort.sourceIp).toBe('10.0.0.5');
		expect(missingPort.sourcePort).toBe('');

		const unspecified = flowRailView(
			makeAlert({ src_ip: '0.0.0.0', src_port: 8080 })
		);
		expect(unspecified.sourceIp).toBe('—');
		expect(unspecified.sourcePort).toBe('');
		expect(unspecified.sourceMeta).toBe('');
	});

	it('omits empty asset fields and reports the no-stats branch without provenance', () => {
		const noAssets = flowRailView(makeAlert({ dst_asset: '', asset_group: '' }));
		expect(noAssets.targetAssetLine).toBe('');
		expect(noAssets.targetLocationLine).toBe('CN · AS37963');

		const onlyGroup = flowRailView(makeAlert({ dst_asset: '  ', asset_group: 'core' }));
		expect(onlyGroup.targetAssetLine).toBe('资产组 core');

		const noStats = flowRailView(makeAlert({ flow_summary: undefined }));
		expect(noStats.flowState).toBe('no-stats');
		expect(noStats.flowSummaryText).toBe('无流量统计');
		expect(noStats.toserverText).toBe('');
		expect(noStats.toclientText).toBe('');
		expect(noStats.provenanceText).toBe('');
	});

	it('formats flow durations only for valid positive ranges', () => {
		expect(formatFlowSeconds('2026-12-16T03:00:00Z', '2026-12-16T03:00:05Z')).toBe(
			'持续 5 s'
		);
		expect(formatFlowSeconds('2026-12-16T03:00:00Z', '2026-12-16T03:00:00Z')).toBe('');
		expect(formatFlowSeconds('2026-12-16T03:00:10Z', '2026-12-16T03:00:00Z')).toBe('');
		expect(formatFlowSeconds('not-a-time', '2026-12-16T03:00:05Z')).toBe('');
		expect(formatFlowSeconds('2026-12-16T03:00:00Z', '')).toBe('');
		expect(formatFlowSeconds(null, null)).toBe('');
	});

	it('labels the ratio band with existing wording', () => {
		expect(
			flowRatioAriaLabel({
				toserverPercent: 30,
				toclientPercent: 70,
				totalBytes: 100,
				totalPackets: 2
			})
		).toBe('流字节比例：发往服务器 30%，发往客户端 70%');
		expect(
			flowRatioAriaLabel({
				toserverPercent: 50,
				toclientPercent: 50,
				totalBytes: 0,
				totalPackets: 2
			})
		).toBe('流包数比例：发往服务器 50%，发往客户端 50%');
	});
});

describe('flow ratio and state labels', () => {
	it('computes byte ratios and handles zero totals', () => {
		expect(flowRatio(summary({ bytes_toserver: 1, bytes_toclient: 3 }))).toEqual({
			toserverPercent: 25,
			toclientPercent: 75,
			totalBytes: 4,
			totalPackets: 10
		});
		expect(
			flowRatio(
				summary({
					bytes_toserver: 0,
					bytes_toclient: 0,
					packets_toserver: 1,
					packets_toclient: 1
				})
			)
		).toEqual({
			toserverPercent: 50,
			toclientPercent: 50,
			totalBytes: 0,
			totalPackets: 2
		});
		expect(
			flowRatio(
				summary({
					bytes_toserver: 0,
					bytes_toclient: 0,
					packets_toserver: 0,
					packets_toclient: 0
				})
			)
		).toEqual({
			toserverPercent: 0,
			toclientPercent: 0,
			totalBytes: 0,
			totalPackets: 0
		});
	});

	it('maps flow states to Chinese and passes through unknown values', () => {
		expect(flowStateLabel('closed')).toBe('已关闭');
		expect(flowStateLabel('established')).toBe('已建立');
		expect(flowStateLabel('custom')).toBe('custom');
		expect(flowStateLabel('')).toBe('未知');
	});
});
