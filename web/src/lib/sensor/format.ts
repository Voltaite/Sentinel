import type { Sensor } from '../api/client';

export interface BadgeMeta {
	label: string;
	className: string;
}

export type OverallHealth = 'healthy' | 'attention' | 'degraded';

/**
 * Minimal runtime shape check for `GET /api/v1/sensor`. The response is typed
 * by the OpenAPI schema, but an older/partial backend must not crash the page
 * by returning a non-object or missing one of the top-level blocks.
 */
export function sensorBlockIssues(value: unknown): string[] {
	if (!value || typeof value !== 'object' || Array.isArray(value)) {
		return ['响应不是 JSON 对象'];
	}
	const record = value as Record<string, unknown>;
	const issues: string[] = [];
	for (const key of ['capture', 'ingest', 'spool', 'storage'] as const) {
		const block = record[key];
		if (!block || typeof block !== 'object' || Array.isArray(block)) {
			issues.push(`缺少或无效的顶层块：${key}`);
		}
	}
	if (
		record.pcap !== undefined &&
		record.pcap !== null &&
		(typeof record.pcap !== 'object' || Array.isArray(record.pcap))
	) {
		issues.push('顶层块 pcap 不是对象或 null');
	}
	if (
		record.pcap_policy !== undefined &&
		(typeof record.pcap_policy !== 'object' ||
			record.pcap_policy === null ||
			Array.isArray(record.pcap_policy))
	) {
		issues.push('顶层块 pcap_policy 不是对象');
	}
	return issues;
}

/** A polling tick runs only while mounted and without a request in flight. */
export function shouldPollSensorTick(
	alive: boolean,
	loading: boolean,
	refreshing: boolean
): boolean {
	return alive && !loading && !refreshing;
}

/**
 * Overall sensor health from the fields the backend actually returns:
 * storage reachability, schema readiness and the ingest writer's last write.
 * An unconnected EVE socket is "attention" rather than degraded storage.
 */
export function sensorHealth(status: {
	capture: Pick<Sensor['capture'], 'eve_connected'>;
	ingest: Pick<Sensor['ingest'], 'clickhouse_healthy'>;
	storage: Pick<Sensor['storage'], 'clickhouse' | 'schema_ready'>;
}): {
	state: OverallHealth;
	badge: BadgeMeta;
} {
	if (
		status.storage.clickhouse !== 'ok' ||
		!status.storage.schema_ready ||
		!status.ingest.clickhouse_healthy
	) {
		return {
			state: 'degraded',
			badge: { label: '降级', className: 'bg-red-50 text-red-700 ring-1 ring-red-200' }
		};
	}
	if (!status.capture.eve_connected) {
		return {
			state: 'attention',
			badge: { label: 'EVE 未连接', className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200' }
		};
	}
	return {
		state: 'healthy',
		badge: { label: '健康', className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200' }
	};
}

export function okBadge(ok: boolean, okLabel = '正常', badLabel = '降级'): BadgeMeta {
	if (ok) {
		return { label: okLabel, className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200' };
	}
	return { label: badLabel, className: 'bg-red-50 text-red-700 ring-1 ring-red-200' };
}

export function yesNoBadge(ok: boolean, yesLabel = '已连接', noLabel = '未连接'): BadgeMeta {
	if (ok) {
		return { label: yesLabel, className: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200' };
	}
	return { label: noLabel, className: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200' };
}

/** Ratio numerator/denominator, or null when the denominator is not positive. */
export function safeRatio(numerator: number, denominator: number): number | null {
	if (!Number.isFinite(numerator) || !Number.isFinite(denominator) || denominator <= 0) {
		return null;
	}
	const value = numerator / denominator;
	if (!Number.isFinite(value)) return null;
	return Math.max(0, Math.min(1, value));
}

export function formatRatioPercent(ratio: number | null): string {
	if (ratio === null) return '—';
	return `${(ratio * 100).toFixed(1)}%`;
}

export function formatPercentOf(numerator: number, denominator: number): string {
	return formatRatioPercent(safeRatio(numerator, denominator));
}

/** Average packets per second since the capture started; null before uptime. */
export function averagePacketRate(packets: number, uptimeSeconds: number): number | null {
	if (!Number.isFinite(packets) || !Number.isFinite(uptimeSeconds) || uptimeSeconds <= 0) {
		return null;
	}
	return packets / uptimeSeconds;
}

const numberFormatter = new Intl.NumberFormat('en-US');

export function formatRate(rate: number | null, unit = '/s'): string {
	if (rate === null) return '—';
	if (rate >= 100) return `${numberFormatter.format(Math.round(rate))}${unit}`;
	return `${rate.toFixed(1)}${unit}`;
}

/** Human readable duration for capture uptime, e.g. `2 天 3 小时 5 分` or `12 秒`. */
export function formatUptime(seconds: number): string {
	if (!Number.isFinite(seconds) || seconds < 0) return '—';
	const total = Math.floor(seconds);
	if (total === 0) return '0 秒';
	const days = Math.floor(total / 86_400);
	const hours = Math.floor((total % 86_400) / 3600);
	const minutes = Math.floor((total % 3600) / 60);
	const secs = total % 60;
	const parts: string[] = [];
	if (days > 0) parts.push(`${days} 天`);
	if (hours > 0) parts.push(`${hours} 小时`);
	if (minutes > 0) parts.push(`${minutes} 分`);
	if (secs > 0 && days === 0) parts.push(`${secs} 秒`);
	return parts.length > 0 ? parts.join(' ') : '0 秒';
}

export function queueUsage(ingest: Pick<Sensor['ingest'], 'queue_depth' | 'queue_capacity'>): {
	depth: number;
	capacity: number;
	ratio: number | null;
} {
	return {
		depth: ingest.queue_depth,
		capacity: ingest.queue_capacity,
		ratio: safeRatio(ingest.queue_depth, ingest.queue_capacity)
	};
}

export function spoolUsage(spool: Pick<Sensor['spool'], 'bytes' | 'files' | 'max_bytes' | 'max_files'>): {
	byteRatio: number | null;
	fileRatio: number | null;
} {
	return {
		byteRatio: safeRatio(spool.bytes, spool.max_bytes),
		fileRatio: safeRatio(spool.files, spool.max_files)
	};
}

/** Chinese label for the effective PCAP mode. */
export function pcapModeLabel(mode: string | null | undefined): string {
	switch (mode) {
		case 'alerts':
			return '仅告警触发（alerts）';
		case 'all':
			return '全流量 ring（all）';
		case 'off':
			return '关闭（off）';
		default:
			return mode ? `未知模式（${mode}）` : '—';
	}
}

/** Chinese label for `pcap_policy.restart_required`. */
export function pcapRestartLabel(restartRequired: boolean): string {
	return restartRequired ? '是（需重启 serve 生效）' : '否';
}

/** Flow/ring occupancy ratios from `sensor.pcap_policy`. */
export function pcapUsage(policy: {
	flows_bytes: number;
	flows_max_bytes: number;
	ring_bytes: number;
	ring_budget_bytes: number;
}): { flowsByteRatio: number | null; ringByteRatio: number | null } {
	return {
		flowsByteRatio: safeRatio(policy.flows_bytes, policy.flows_max_bytes),
		ringByteRatio: safeRatio(policy.ring_bytes, policy.ring_budget_bytes)
	};
}

/** Pretty JSON for the raw response fold; tolerates circular values. */
export function formatSensorJson(value: unknown): string {
	try {
		return JSON.stringify(value, null, 2);
	} catch {
		return String(value);
	}
}
