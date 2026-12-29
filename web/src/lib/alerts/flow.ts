import type { AlertItem, FlowSummary } from '$lib/api/client';

import { formatNumber } from '../utils/format';
import { formatBytes } from './format';

export type FlowSummaryState = 'no-flow' | 'no-stats' | 'ready';

export interface FlowRatio {
	toserverPercent: number;
	toclientPercent: number;
	totalBytes: number;
	totalPackets: number;
}

export interface FlowSummaryView {
	state: FlowSummaryState;
	source: string;
	sourceLabel: string;
	summaryText: string;
	toserverText: string;
	toclientText: string;
	endpointsLabel: string;
	note: string;
	ratio: FlowRatio;
}

const EMPTY_RATIO: FlowRatio = {
	toserverPercent: 0,
	toclientPercent: 0,
	totalBytes: 0,
	totalPackets: 0
};

/** True for the flowless `flow_id = 0` placeholder (behavior/anomaly alerts). */
export function isFlowlessFlowId(flowId: string | null | undefined): boolean {
	return (flowId ?? '').trim() === '0';
}

export function flowStateLabel(state: string | null | undefined): string {
	const value = (state ?? '').trim();
	switch (value) {
		case 'new':
			return '新建';
		case 'established':
			return '已建立';
		case 'closed':
			return '已关闭';
		case 'open':
			return '打开';
		case 'rejected':
			return '已拒绝';
		case 'bypassed':
			return '已旁路';
		case 'local_bypass':
			return '本地旁路';
		default:
			return value || '未知';
	}
}

export function flowRatio(summary: FlowSummary): FlowRatio {
	const totalBytes = summary.bytes_toserver + summary.bytes_toclient;
	const totalPackets = summary.packets_toserver + summary.packets_toclient;
	const basis = totalBytes > 0 ? totalBytes : totalPackets;
	const toserver = totalBytes > 0 ? summary.bytes_toserver : summary.packets_toserver;
	const toserverPercent = basis > 0 ? Math.round((toserver / basis) * 100) : 0;
	return {
		toserverPercent,
		toclientPercent: basis > 0 ? 100 - toserverPercent : 0,
		totalBytes,
		totalPackets
	};
}

/**
 * Presentation model for the drawer header flow summary. `alert_flow` only
 * labels direction (its endpoints can differ from the alert's reversed
 * response-direction five-tuple); `flow_record` shows the flow's own endpoints.
 */
export function flowSummaryView(
	alert: Pick<AlertItem, 'flow_id' | 'flow_summary'>
): FlowSummaryView {
	if (isFlowlessFlowId(alert.flow_id)) {
		return {
			state: 'no-flow',
			source: '',
			sourceLabel: '',
			summaryText: '无流记录',
			toserverText: '',
			toclientText: '',
			endpointsLabel: '',
			note: '',
			ratio: EMPTY_RATIO
		};
	}
	const summary = alert.flow_summary;
	if (!summary) {
		return {
			state: 'no-stats',
			source: '',
			sourceLabel: '',
			summaryText: '无流量统计',
			toserverText: '',
			toclientText: '',
			endpointsLabel: '',
			note: '',
			ratio: EMPTY_RATIO
		};
	}
	const source = summary.source === 'flow_record' ? 'flow_record' : 'alert_flow';
	const toserverText = `发往服务器 ${formatBytes(summary.bytes_toserver)} · ${formatNumber(
		summary.packets_toserver
	)} 包`;
	const toclientText = `发往客户端 ${formatBytes(summary.bytes_toclient)} · ${formatNumber(
		summary.packets_toclient
	)} 包`;
	const endpointsLabel =
		source === 'flow_record'
			? `发起方 ${summary.src_ip?.trim() || '—'} → 响应方 ${summary.dest_ip?.trim() || '—'}`
			: '发起方 → 响应方';
	return {
		state: 'ready',
		source,
		sourceLabel: source === 'flow_record' ? '来源：流记录表' : '来源：告警原始记录',
		summaryText: `${toserverText} · ${toclientText}`,
		toserverText,
		toclientText,
		endpointsLabel,
		note: '按流首包方向',
		ratio: flowRatio(summary)
	};
}
