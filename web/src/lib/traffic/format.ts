import type { EventItem, FlowItem } from '../api/client';
import { formatProtocolValue } from '../alerts/format';
import type { EventKind } from './filters';

export const EVENT_KIND_LABELS: Record<EventKind, string> = {
	dns: 'DNS',
	tls: 'TLS',
	http: 'HTTP'
};

export function eventKindLabel(kind: string): string {
	if (kind in EVENT_KIND_LABELS) return EVENT_KIND_LABELS[kind as EventKind];
	return kind || '事件';
}

export function trafficProtocolLabel(item: Pick<FlowItem | EventItem, 'proto' | 'app_proto'>): string {
	const proto = formatProtocolValue(item.proto);
	const app = (item.app_proto ?? '').trim();
	if (app && app !== (item.proto ?? '').trim()) {
		return `${proto}/${app}`;
	}
	return proto;
}

export function flowStateLabel(state: string): string {
	switch (state) {
		case 'new':
			return '新建';
		case 'established':
			return '已建立';
		case 'closed':
			return '已关闭';
		case 'bypassed':
			return '已旁路';
		default:
			return state || '—';
	}
}

export function formatTrafficBytes(value: number): string {
	if (!Number.isFinite(value) || value < 0) return '—';
	if (value < 1024) return `${value} B`;
	if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
	if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
	return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function formatFlowId(flowId: string | null | undefined): string {
	const trimmed = (flowId ?? '').trim();
	return trimmed || '—';
}

/** Stable key for list dedup across load-more pages. */
export function flowKey(flow: Pick<FlowItem, 'sensor_id' | 'flow_id' | 'ts'>): string {
	return JSON.stringify([flow.sensor_id, flow.flow_id, flow.ts]);
}

export function eventKey(
	kind: string,
	event: Pick<EventItem, 'sensor_id' | 'flow_id' | 'ts'>
): string {
	return JSON.stringify([kind, event.sensor_id, event.flow_id, event.ts]);
}

export function eventNameValue(
	kind: EventKind,
	item: EventItem
): { label: string; value: string; detail: string } {
	if (kind === 'dns') {
		return {
			label: '查询域名',
			value: item.query ?? '—',
			detail: [item.query_type, item.rcode].filter(Boolean).join(' · ') || '—'
		};
	}
	if (kind === 'tls') {
		return {
			label: 'SNI',
			value: item.sni || '—',
			detail: [
				item.tls_version,
				item.ja4 ? `JA4 ${item.ja4}` : item.ja3 ? `JA3 ${item.ja3}` : ''
			]
				.filter(Boolean)
				.join(' · ') || '—'
		};
	}
	return {
		label: 'Host',
		value: item.hostname ?? '—',
		detail: [item.method, item.url, item.status ? `HTTP ${item.status}` : '']
			.filter(Boolean)
			.join(' · ') || '—'
	};
}
