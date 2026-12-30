import type { AlertItem, FlowSummary } from '$lib/api/client';

import { formatNumber } from '../utils/format';
import {
	eventTypeLabel,
	formatBytes,
	isUnspecifiedAddress,
	ruleDirectionLabel,
	severityBadge
} from './format';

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

/** Accessible label for the flow direction ratio band. */
export function flowRatioAriaLabel(ratio: FlowRatio): string {
	const basis = ratio.totalBytes > 0 ? '流字节比例' : ratio.totalPackets > 0 ? '流包数比例' : '流量比例';
	return `${basis}：发往服务器 ${ratio.toserverPercent}%，发往客户端 ${ratio.toclientPercent}%`;
}

function nonEmpty(value: string | null | undefined): string {
	return (value ?? '').trim();
}

export function formatFlowSeconds(
	start: string | null | undefined,
	end: string | null | undefined
): string {
	const startText = nonEmpty(start);
	const endText = nonEmpty(end);
	if (!startText || !endText) return '';
	const startMs = Date.parse(startText);
	const endMs = Date.parse(endText);
	if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return '';
	const seconds = (endMs - startMs) / 1000;
	const rounded = Math.round(seconds * 10) / 10;
	const text = Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(1);
	return `持续 ${text} s`;
}

export interface FlowRailView {
	sourceIp: string;
	sourcePort: string;
	sourceMeta: string;
	targetIp: string;
	targetPort: string;
	targetAssetLine: string;
	targetLocationLine: string;
	eventTypeLabel: string;
	severityLabel: string;
	directionLabel: string;
	flowState: FlowSummaryState;
	flowSummaryText: string;
	ratio: FlowRatio;
	ratioLabel: string;
	toserverText: string;
	toclientText: string;
	flowMetaText: string;
	provenanceText: string;
}

/**
 * Presentation model for the drawer's attack-flow rail. Endpoint cards always
 * use the alert's own five-tuple; the traffic band keeps the existing
 * `flowSummaryView` direction semantics (flow first-packet direction).
 */
export function flowRailView(alert: AlertItem): FlowRailView {
	const sourceUnspecified = isUnspecifiedAddress(alert.src_ip);
	const targetUnspecified = isUnspecifiedAddress(alert.dest_ip);
	const sourceIp = sourceUnspecified ? '—' : nonEmpty(alert.src_ip);
	const targetIp = targetUnspecified ? '—' : nonEmpty(alert.dest_ip);

	const sourcePort =
		!sourceUnspecified && Number.isFinite(alert.src_port) && alert.src_port > 0
			? String(alert.src_port)
			: '';
	const sourceParts: string[] = [];
	if (!sourceUnspecified) {
		const country = nonEmpty(alert.src_country);
		if (country) sourceParts.push(country);
		if (Number.isFinite(alert.src_asn) && alert.src_asn > 0) {
			sourceParts.push(`AS${alert.src_asn}`);
		}
	}

	const targetPort =
		!targetUnspecified && Number.isFinite(alert.dest_port) && alert.dest_port > 0
			? String(alert.dest_port)
			: '';
	const targetAssetParts: string[] = [];
	if (!targetUnspecified) {
		const dstAsset = nonEmpty(alert.dst_asset);
		if (dstAsset) targetAssetParts.push(`资产 ${dstAsset}`);
		const assetGroup = nonEmpty(alert.asset_group);
		if (assetGroup) targetAssetParts.push(`资产组 ${assetGroup}`);
	}
	const targetAssetLine = targetAssetParts.join(' · ');
	const targetLocationParts: string[] = [];
	if (!targetUnspecified) {
		const country = nonEmpty(alert.dst_country);
		if (country) targetLocationParts.push(country);
		if (Number.isFinite(alert.dst_asn) && alert.dst_asn > 0) {
			targetLocationParts.push(`AS${alert.dst_asn}`);
		}
	}

	const flow = flowSummaryView(alert);
	const summary = alert.flow_summary;
	let toserverText = '';
	let toclientText = '';
	let flowMetaText = '';
	let provenanceText = '';
	if (flow.state === 'ready' && summary) {
		provenanceText = [flow.endpointsLabel, flow.note, flow.sourceLabel].filter(Boolean).join(' · ');
		toserverText = `上行 ${formatBytes(summary.bytes_toserver)} · ${formatNumber(
			summary.packets_toserver
		)} 包`;
		toclientText = `下行 ${formatBytes(summary.bytes_toclient)} · ${formatNumber(
			summary.packets_toclient
		)} 包`;
		const duration = formatFlowSeconds(summary.flow_start, summary.flow_end);
		const state = nonEmpty(summary.flow_state) ? flowStateLabel(summary.flow_state) : '';
		flowMetaText = [duration, state].filter(Boolean).join(' · ');
	}

	const direction = nonEmpty(alert.rule_direction);
	return {
		sourceIp,
		sourcePort,
		sourceMeta: sourceParts.join(' · '),
		targetIp,
		targetPort,
		targetAssetLine,
		targetLocationLine: targetLocationParts.join(' · '),
		eventTypeLabel: eventTypeLabel(alert.event_type),
		severityLabel: severityBadge(alert.severity).label,
		directionLabel: direction ? ruleDirectionLabel(direction) : '',
		flowState: flow.state,
		flowSummaryText: flow.summaryText,
		ratio: flow.ratio,
		ratioLabel: flowRatioAriaLabel(flow.ratio),
		toserverText,
		toclientText,
		flowMetaText,
		provenanceText
	};
}
