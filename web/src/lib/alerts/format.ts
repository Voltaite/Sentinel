import type { AlertItem, AlertStateStatus } from '$lib/api/client';

export interface SeverityBadge {
	label: string;
	className: string;
}

/** Suricata severities are 1 (high) to 4 (low); 0 means the rule had none. */
export function severityBadge(code: number): SeverityBadge {
	if (code === 1) {
		return { label: '严重', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
	}
	if (code === 2) {
		return { label: '高', className: 'bg-orange-50 text-orange-700 ring-1 ring-orange-200' };
	}
	if (code === 3) {
		return { label: '中', className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200' };
	}
	if (code === 4) {
		return { label: '低', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
	}
	return { label: '未知', className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200' };
}

/** Stable key for list selection/dedup; JSON keeps colons inside fields unambiguous. */
export function alertKey(alert: Pick<AlertItem, 'sensor_id' | 'alert_id' | 'ts'>): string {
	return JSON.stringify([alert.sensor_id, alert.alert_id, alert.ts]);
}

export function protocolLabel(alert: Pick<AlertItem, 'proto' | 'app_proto'>): string {
	if (alert.app_proto && alert.app_proto !== alert.proto) {
		return `${alert.proto}/${alert.app_proto}`;
	}
	return alert.proto;
}

export const EVENT_TYPE_LABELS: Record<string, string> = {
	scan_probe: '扫描探测',
	network_attack: '网络攻击',
	brute_force: '暴力破解',
	malware_c2: '恶意软件 / C2',
	anomalous_service: '异常服务',
	anomalous_traffic: '异常通讯',
	dns_event: 'DNS 事件',
	mining: '挖矿',
	exfiltration: '数据外传',
	other: '其他'
};

export function eventTypeLabel(value: string): string {
	if (!value) return '未分类';
	return EVENT_TYPE_LABELS[value] ?? value;
}

export interface TriageStatusMeta {
	label: string;
	className: string;
}

export function triageStatusMeta(status: string): TriageStatusMeta {
	switch (status) {
		case 'acknowledged':
			return { label: '已确认', className: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' };
		case 'closed':
			return { label: '已关闭', className: 'bg-slate-100 text-slate-600 ring-1 ring-slate-200' };
		case 'false_positive':
			return {
				label: '误报',
				className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
			};
		case 'open':
		default:
			return { label: '待处理', className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200' };
	}
}

export function statusActionLabel(status: AlertStateStatus): string {
	switch (status) {
		case 'acknowledged':
			return '已确认';
		case 'closed':
			return '已关闭';
		case 'false_positive':
			return '标记为误报';
		case 'open':
		default:
			return '重新打开';
	}
}

export function formatBytes(value: number): string {
	if (!Number.isFinite(value) || value < 0) return '—';
	if (value < 1024) return `${value} B`;
	if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
	if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
	return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

/** Flow ids are decimal strings; keep every digit and show "—" when absent. */
export function formatFlowId(flowId: string | null | undefined): string {
	const trimmed = (flowId ?? '').trim();
	return trimmed || '—';
}

export function timelineKindLabel(kind: string): string {
	switch (kind) {
		case 'alert':
			return '告警';
		case 'flow':
			return '流';
		case 'dns':
			return 'DNS';
		case 'tls':
			return 'TLS';
		case 'http':
			return 'HTTP';
		default:
			return kind || '事件';
	}
}
