import type { TimelineEntry } from '$lib/api/client';
import { formatNumber, formatShanghaiTimeParts, formatTimestamp } from '../utils/format';
import { flowStateLabel } from './flow';
import {
	actionLabel,
	categoryLabel,
	formatBytes,
	protocolLabel,
	sanitizeSignatureText,
	signatureLabel,
	timelineKindLabel
} from './format';

export const TIMELINE_WINDOW_OPTIONS = [
	{ seconds: 300, label: '5 分钟' },
	{ seconds: 3600, label: '1 小时' },
	{ seconds: 86400, label: '24 小时' }
] as const;

export const DEFAULT_TIMELINE_WINDOW_SECONDS = 3600;
export const TIMELINE_TRUNCATED_NOTICE = '较早记录已截断（每类最多 200 条）';
export const TIMELINE_NO_FLOW_NOTICE = '该告警没有关联流，无时间线';

export function timelineWindowLabel(seconds: number): string {
	const match = TIMELINE_WINDOW_OPTIONS.find((option) => option.seconds === seconds);
	return match ? match.label : `${seconds} 秒`;
}

export interface TimelineKindCount {
	kind: string;
	label: string;
	count: number;
}

const TIMELINE_COUNT_DEFS = [
	{ kind: 'alert', label: '告警' },
	{ kind: 'flow', label: '流' },
	{ kind: 'dns', label: 'DNS' },
	{ kind: 'http', label: 'HTTP' },
	{ kind: 'tls', label: 'TLS' }
] as const;

/** Event type counts for the timeline summary row (fixed order, zeros included). */
export function timelineKindCounts(
	items: readonly Pick<TimelineEntry, 'kind'>[]
): TimelineKindCount[] {
	const counts = new Map<string, number>();
	for (const item of items) {
		counts.set(item.kind, (counts.get(item.kind) ?? 0) + 1);
	}
	const result: TimelineKindCount[] = TIMELINE_COUNT_DEFS.map((def) => ({
		kind: def.kind,
		label: def.label,
		count: counts.get(def.kind) ?? 0
	}));
	for (const [kind, count] of counts) {
		if (!TIMELINE_COUNT_DEFS.some((def) => def.kind === kind)) {
			result.push({ kind, label: timelineKindLabel(kind), count });
		}
	}
	return result;
}

export interface TimelineMiniTick {
	leftPercent: number;
	kind: string;
	current: boolean;
}

/**
 * Mini-timeline tick positions inside the symmetric backend window
 * `[anchor - window, anchor + window]`, clamped to 0..100%.
 */
export function timelineMiniTicks(
	items: readonly TimelineEntry[],
	anchorTs: string | null | undefined,
	windowSeconds: number,
	currentAlertId?: string | null
): TimelineMiniTick[] {
	const anchor = anchorTs ? Date.parse(anchorTs) : Number.NaN;
	if (!Number.isFinite(anchor)) return [];
	const spanMs =
		Number.isFinite(windowSeconds) && windowSeconds > 0 ? windowSeconds * 1000 : 3600 * 1000;
	const start = anchor - spanMs;
	const total = spanMs * 2;
	const ticks: TimelineMiniTick[] = [];
	for (const item of items) {
		const ts = Date.parse(item.ts);
		if (!Number.isFinite(ts)) continue;
		const ratio = (ts - start) / total;
		const leftPercent = Math.min(100, Math.max(0, Math.round(ratio * 1000) / 10));
		const current =
			item.kind === 'alert' &&
			Boolean(currentAlertId) &&
			Boolean(item.alert_id) &&
			item.alert_id === currentAlertId;
		ticks.push({ leftPercent, kind: item.kind, current });
	}
	return ticks;
}

export interface TimelineTimeLines {
	/** Empty on the same Shanghai day as the anchor. */
	date: string;
	time: string;
}

/** Split a timeline time label into date/time lines (same-day keeps time only). */
export function timelineEntryTimeLines(
	ts: string,
	anchorTs?: string | null
): TimelineTimeLines {
	const entry = formatShanghaiTimeParts(ts);
	if (!entry) return { date: '', time: '—' };
	const time = `${entry.hour}:${entry.minute}:${entry.second}`;
	const anchor = anchorTs ? formatShanghaiTimeParts(anchorTs) : null;
	if (
		anchor &&
		anchor.year === entry.year &&
		anchor.month === entry.month &&
		anchor.day === entry.day
	) {
		return { date: '', time };
	}
	return { date: `${entry.year}-${entry.month}-${entry.day}`, time };
}

/** Same-day timeline entries show time only; cross-day entries include the date. */
export function timelineEntryTimeLabel(
	ts: string,
	anchorTs?: string | null
): string {
	const lines = timelineEntryTimeLines(ts, anchorTs);
	return lines.date ? `${lines.date} ${lines.time}` : lines.time;
}

export interface TimelineEntryView {
	kind: string;
	kindLabel: string;
	primary: string;
	details: string[];
	fallback: boolean;
	severity?: number;
	alertId?: string | null;
	pcapRef?: string | null;
}

function text(value: string | null | undefined): string {
	return (value ?? '').trim();
}

function pushDetail(details: string[], value: string): void {
	if (value) details.push(value);
}

function pcapDetail(pcapRef: string | null | undefined): string {
	return text(pcapRef) ? '抓包已生成' : '';
}

function alertView(entry: TimelineEntry): TimelineEntryView {
	const signature = text(entry.signature);
	const signatureZh = text(entry.signature_zh);
	const category = text(entry.category);
	const action = text(entry.action);
	const proto = text(entry.proto);
	const appProto = text(entry.app_proto);
	// `severity` and `alert_id` existed on legacy timeline rows too; only the
	// structured alert fields added by this slice count for the structured view.
	const structured = Boolean(signature || signatureZh || category || action || proto || appProto);
	const details: string[] = [];
	if (structured) {
		const primary = signatureLabel(signature, signatureZh) || '告警';
		pushDetail(details, category ? `分类：${categoryLabel(category, null)}` : '');
		pushDetail(details, action ? `动作：${actionLabel(action)}` : '');
		pushDetail(details, `协议：${protocolLabel({ proto, app_proto: appProto })}`);
		pushDetail(details, pcapDetail(entry.pcap_ref));
		return {
			kind: entry.kind,
			kindLabel: timelineKindLabel(entry.kind),
			primary,
			details,
			fallback: false,
			severity: entry.severity ?? undefined,
			alertId: entry.alert_id ?? null,
			pcapRef: entry.pcap_ref ?? null
		};
	}
	pushDetail(details, pcapDetail(entry.pcap_ref));
	return {
		kind: entry.kind,
		kindLabel: timelineKindLabel(entry.kind),
		primary: sanitizeSignatureText(entry.summary),
		details,
		fallback: true,
		severity: entry.severity ?? undefined,
		alertId: entry.alert_id ?? null,
		pcapRef: entry.pcap_ref ?? null
	};
}

function flowView(entry: TimelineEntry): TimelineEntryView {
	const hasCounters =
		entry.bytes_toserver !== null && entry.bytes_toserver !== undefined ||
		entry.bytes_toclient !== null && entry.bytes_toclient !== undefined ||
		entry.packets_toserver !== null && entry.packets_toserver !== undefined ||
		entry.packets_toclient !== null && entry.packets_toclient !== undefined;
	const state = text(entry.flow_state);
	const structured = hasCounters || Boolean(state || text(entry.flow_start) || text(entry.flow_end));
	if (!structured) {
		const details = [pcapDetail(entry.pcap_ref)].filter(Boolean);
		return {
			kind: entry.kind,
			kindLabel: timelineKindLabel(entry.kind),
			primary: entry.summary,
			details,
			fallback: true,
			alertId: entry.alert_id ?? null,
			pcapRef: entry.pcap_ref ?? null
		};
	}
	const details: string[] = [];
	if (hasCounters || entry.packets_toserver !== undefined || entry.packets_toclient !== undefined) {
		pushDetail(
			details,
			`发往服务器 ${formatBytes(entry.bytes_toserver ?? 0)} / ${formatNumber(
				entry.packets_toserver ?? 0
			)} 包`
		);
		pushDetail(
			details,
			`发往客户端 ${formatBytes(entry.bytes_toclient ?? 0)} / ${formatNumber(
				entry.packets_toclient ?? 0
			)} 包`
		);
	}
	if (text(entry.flow_start)) pushDetail(details, `开始 ${formatTimestamp(entry.flow_start ?? '')}`);
	if (text(entry.flow_end)) pushDetail(details, `结束 ${formatTimestamp(entry.flow_end ?? '')}`);
	pushDetail(details, pcapDetail(entry.pcap_ref));
	return {
		kind: entry.kind,
		kindLabel: timelineKindLabel(entry.kind),
		primary: state ? `流 ${flowStateLabel(state)}` : '流记录',
		details,
		fallback: false,
		alertId: entry.alert_id ?? null,
		pcapRef: entry.pcap_ref ?? null
	};
}

function dnsView(entry: TimelineEntry): TimelineEntryView {
	const query = text(entry.query);
	const queryType = text(entry.query_type);
	const rcode = text(entry.rcode);
	const answers = entry.answers ?? [];
	const structured = Boolean(query || queryType || rcode || answers.length > 0);
	if (!structured) {
		const details = [pcapDetail(entry.pcap_ref)].filter(Boolean);
		return {
			kind: entry.kind,
			kindLabel: timelineKindLabel(entry.kind),
			primary: entry.summary,
			details,
			fallback: true,
			alertId: entry.alert_id ?? null,
			pcapRef: entry.pcap_ref ?? null
		};
	}
	const details: string[] = [];
	pushDetail(details, queryType ? `类型 ${queryType}` : '');
	pushDetail(details, rcode ? `响应码 ${rcode}` : '');
	if (answers.length > 0) pushDetail(details, `应答 ${answers.join(', ')}`);
	pushDetail(details, pcapDetail(entry.pcap_ref));
	return {
		kind: entry.kind,
		kindLabel: timelineKindLabel(entry.kind),
		primary: query ? `${query}${queryType ? `（${queryType}）` : ''}` : 'DNS 事件',
		details,
		fallback: false,
		alertId: entry.alert_id ?? null,
		pcapRef: entry.pcap_ref ?? null
	};
}

function httpView(entry: TimelineEntry): TimelineEntryView {
	const method = text(entry.method);
	const hostname = text(entry.hostname);
	const uri = text(entry.uri);
	const structured =
		Boolean(method || hostname || uri || text(entry.hostname)) ||
		entry.status !== null && entry.status !== undefined ||
		entry.request_body_len !== null && entry.request_body_len !== undefined ||
		entry.response_body_len !== null && entry.response_body_len !== undefined;
	if (!structured) {
		const details = [pcapDetail(entry.pcap_ref)].filter(Boolean);
		return {
			kind: entry.kind,
			kindLabel: timelineKindLabel(entry.kind),
			primary: entry.summary,
			details,
			fallback: true,
			alertId: entry.alert_id ?? null,
			pcapRef: entry.pcap_ref ?? null
		};
	}
	const details: string[] = [];
	pushDetail(details, entry.status !== null && entry.status !== undefined ? `状态码 ${entry.status}` : '');
	if (entry.request_body_len !== null && entry.request_body_len !== undefined) {
		pushDetail(details, `请求体 ${formatBytes(entry.request_body_len)}`);
	}
	if (entry.response_body_len !== null && entry.response_body_len !== undefined) {
		pushDetail(details, `响应体 ${formatBytes(entry.response_body_len)}`);
	}
	pushDetail(details, pcapDetail(entry.pcap_ref));
	const target = `${hostname}${uri}`;
	const primary = `${method} ${target}`.trim() || 'HTTP 请求';
	return {
		kind: entry.kind,
		kindLabel: timelineKindLabel(entry.kind),
		primary,
		details,
		fallback: false,
		alertId: entry.alert_id ?? null,
		pcapRef: entry.pcap_ref ?? null
	};
}

function tlsView(entry: TimelineEntry): TimelineEntryView {
	const sni = text(entry.sni);
	const version = text(entry.tls_version);
	const ja3 = text(entry.ja3);
	const ja4 = text(entry.ja4);
	const structured = Boolean(sni || version || ja3 || ja4);
	if (!structured) {
		const details = [pcapDetail(entry.pcap_ref)].filter(Boolean);
		return {
			kind: entry.kind,
			kindLabel: timelineKindLabel(entry.kind),
			primary: entry.summary,
			details,
			fallback: true,
			alertId: entry.alert_id ?? null,
			pcapRef: entry.pcap_ref ?? null
		};
	}
	const details: string[] = [];
	pushDetail(details, version ? `版本 ${version}` : '');
	pushDetail(details, ja3 ? `JA3 ${ja3}` : '');
	pushDetail(details, ja4 ? `JA4 ${ja4}` : '');
	pushDetail(details, pcapDetail(entry.pcap_ref));
	return {
		kind: entry.kind,
		kindLabel: timelineKindLabel(entry.kind),
		primary: sni || 'TLS 连接',
		details,
		fallback: false,
		alertId: entry.alert_id ?? null,
		pcapRef: entry.pcap_ref ?? null
	};
}

/** Structured timeline row view with legacy `summary` fallback per kind. */
export function timelineEntryView(entry: TimelineEntry): TimelineEntryView {
	switch (entry.kind) {
		case 'alert':
			return alertView(entry);
		case 'flow':
			return flowView(entry);
		case 'dns':
			return dnsView(entry);
		case 'http':
			return httpView(entry);
		case 'tls':
			return tlsView(entry);
		default: {
			const details = [pcapDetail(entry.pcap_ref)].filter(Boolean);
			return {
				kind: entry.kind,
				kindLabel: timelineKindLabel(entry.kind),
				primary: entry.summary,
				details,
				fallback: true,
				alertId: entry.alert_id ?? null,
				pcapRef: entry.pcap_ref ?? null
			};
		}
	}
}
