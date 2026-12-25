import { cloneAlertFilters, type AlertFilters } from '../alerts/filters';
import { eventTypeLabel, severityBadge, triageStatusMeta } from '../alerts/format';
import { formatShanghaiMinute } from './format';

export type AlertFilterChipKey =
	| 'q'
	| 'range'
	| 'sensor_id'
	| 'signature_id'
	| 'severity'
	| 'event_type'
	| 'asset'
	| 'asset_name'
	| 'src_ip'
	| 'dst_ip'
	| 'cidr'
	| 'dst_port'
	| 'proto'
	| 'asset_group'
	| 'status';

export interface AlertFilterChip {
	key: AlertFilterChipKey;
	label: string;
	value: string;
}

function eventTypeTokens(raw: string): string[] {
	return raw
		.split(',')
		.map((token) => token.trim())
		.filter((token) => token.length > 0);
}

function eventTypeDisplay(raw: string): string {
	const tokens = eventTypeTokens(raw);
	return tokens.map((token) => eventTypeLabel(token)).join('、') || raw.trim();
}

/** Chinese label for the status filter chip; `untriaged` matches the alerts page wording. */
export function statusFilterLabel(status: string): string {
	const trimmed = status.trim();
	if (trimmed === 'untriaged') return '未处置';
	if (trimmed === 'open' || trimmed === 'acknowledged' || trimmed === 'closed' || trimmed === 'false_positive') {
		return triageStatusMeta(trimmed).label;
	}
	return '未知';
}

/** Chinese chips describing the active alert filters, one per removable condition. */
export function describeAlertFilterChips(filters: AlertFilters): AlertFilterChip[] {
	const chips: AlertFilterChip[] = [];
	const push = (key: AlertFilterChipKey, label: string, value: string): void => {
		const trimmed = value.trim();
		if (trimmed) chips.push({ key, label, value: trimmed });
	};
	push('q', '搜索', filters.q);
	if (filters.from.trim() || filters.to.trim()) {
		const from = filters.from.trim() ? formatShanghaiMinute(filters.from) : '最早';
		const to = filters.to.trim() ? formatShanghaiMinute(filters.to) : '现在';
		chips.push({ key: 'range', label: '时间范围', value: `${from} – ${to}` });
	}
	push('severity', '严重级别', filters.severity.map((code) => severityBadge(code).label).join('、'));
	push('event_type', '事件类型', filters.event_type ? eventTypeDisplay(filters.event_type) : '');
	push('sensor_id', '传感器', filters.sensor_id);
	push('signature_id', '规则编号', filters.signature_id);
	push('src_ip', '来源 IP', filters.src_ip);
	push('dst_ip', '目标 IP', filters.dst_ip);
	push('cidr', 'CIDR 网段', filters.cidr);
	push('dst_port', '目的端口', filters.dst_port);
	push('proto', '协议', filters.proto);
	push('asset_group', '资产组', filters.asset_group);
	push('asset', '资产', filters.asset);
	push('asset_name', '资产名称', filters.asset_name);
	if (filters.status.trim()) {
		chips.push({
			key: 'status',
			label: '处置状态',
			value: statusFilterLabel(filters.status)
		});
	}
	return chips;
}

/** Clear one chip from the filter state; other conditions stay intact. */
export function removeAlertFilterChip(filters: AlertFilters, key: AlertFilterChipKey): AlertFilters {
	const next = cloneAlertFilters(filters);
	switch (key) {
		case 'range':
			next.from = '';
			next.to = '';
			break;
		case 'severity':
			next.severity = [];
			break;
		default:
			next[key] = '';
			break;
	}
	return next;
}
