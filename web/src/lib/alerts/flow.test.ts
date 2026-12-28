import { describe, expect, it } from 'vitest';

import type { FlowSummary } from '$lib/api/client';

import { flowRatio, flowStateLabel, flowSummaryView } from './flow';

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
