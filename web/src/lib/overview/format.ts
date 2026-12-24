import type {
	OverviewEvents,
	OverviewEventTypeOverview,
	OverviewTraffic,
	OverviewTrendPoint,
	Sensor
} from '../api/client';
import { formatProtocolValue } from '../alerts/format';
import { formatShanghaiTimeParts } from '../utils/format';
import type { OverviewWindowPreset } from './window';

/** `YYYY-MM-DD HH:mm` in Beijing time (Asia/Shanghai); em dash for invalid input. */
export function formatShanghaiMinute(instant: string | null | undefined): string {
	const parts = formatShanghaiTimeParts(instant);
	if (!parts) return '—';
	return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}`;
}

/** `HH:mm:ss` in Beijing time; em dash for invalid input. */
export function formatShanghaiClock(instant: string | null | undefined): string {
	const parts = formatShanghaiTimeParts(instant);
	if (!parts) return '—';
	return `${parts.hour}:${parts.minute}:${parts.second}`;
}

/** `MM-DD HH:mm` in Beijing time for compact timeline endpoints. */
export function formatShanghaiShort(instant: string | null | undefined): string {
	const parts = formatShanghaiTimeParts(instant);
	if (!parts) return '—';
	return `${parts.month}-${parts.day} ${parts.hour}:${parts.minute}`;
}

/** `北京时间 <from> — <to> 窗口` in Beijing time. */
export function formatOverviewRange(
	from: string | null | undefined,
	to: string | null | undefined
): string {
	if (!from || !to) return '—';
	return `北京时间 ${formatShanghaiMinute(from)} — ${formatShanghaiMinute(to)} 窗口`;
}

/** EVE lag in milliseconds, shown as ms under one second and seconds above. */
export function formatOverviewEveLag(ms: number | null | undefined): string {
	if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—';
	if (ms >= 1000) return `${(ms / 1000).toFixed(1)} s`;
	return `${Math.round(ms)} ms`;
}

export interface OverviewTrendSummary {
	total: number;
	peak: number;
	hasAlerts: boolean;
}

export function summarizeOverviewTrend(trend: readonly OverviewTrendPoint[]): OverviewTrendSummary {
	let total = 0;
	let peak = 0;
	for (const point of trend) {
		const count = Number.isFinite(point.count) ? Math.max(0, point.count) : 0;
		total += count;
		if (count > peak) peak = count;
	}
	return { total, peak, hasAlerts: total > 0 };
}

/** Combined `proto/app_proto` label; empty app_proto or same as proto shows proto only. */
export function formatProtocolLabel(proto: string, appProto?: string | null): string {
	const transport = (proto ?? '').trim();
	const app = (appProto ?? '').trim();
	if (!transport && !app) return '未知';
	const label = transport ? formatProtocolValue(transport) : '未知';
	if (app && app !== transport) return `${label}/${app}`;
	return label;
}

export const SEVERITY_ROW_LABELS: Record<number, string> = {
	1: '高危',
	2: '中危',
	3: '低危',
	4: '信息'
};

export function severityRowLabel(severity: number): string {
	return Object.hasOwn(SEVERITY_ROW_LABELS, severity) ? SEVERITY_ROW_LABELS[severity] : '其他';
}

export interface CaptureStatusSummary {
	label: string;
	tone: 'ok' | 'danger' | 'unknown';
}

/** Capture health from the sensor fields the API actually returns. */
export function captureStatus(
	sensor:
		| {
				interface_up?: boolean | null;
				capture: Pick<Sensor['capture'], 'eve_connected'>;
		  }
		| null
		| undefined
): CaptureStatusSummary {
	if (!sensor) return { label: '未知', tone: 'unknown' };
	if (sensor.interface_up === false || !sensor.capture.eve_connected) {
		return { label: '异常', tone: 'danger' };
	}
	return { label: '正常', tone: 'ok' };
}

export interface OverviewTimelineTick {
	position: number;
	major: boolean;
}

/**
 * Decorative timeline ticks: 1h has 5-minute major ticks, 24h hourly ticks and
 * 7d daily ticks, with minor subdivisions in between.
 */
export function timelineTicks(preset: OverviewWindowPreset): OverviewTimelineTick[] {
	const divisions = preset === '1h' ? 60 : preset === '24h' ? 48 : 28;
	const majorEvery = preset === '1h' ? 5 : preset === '24h' ? 2 : 4;
	const ticks: OverviewTimelineTick[] = [];
	for (let index = 0; index <= divisions; index += 1) {
		ticks.push({
			position: (index / divisions) * 1000,
			major: index % majorEvery === 0
		});
	}
	return ticks;
}

export interface SeverityDistributionRow {
	key: string;
	severity: number | null;
	label: string;
	count: number;
	share: number;
}

/**
 * Severity rows 1..4 plus an extra 「未知」 row when `severity_distribution`
 * contains severities outside 1..4 (or the counts do not add up to total), so
 * the distribution shares always reconcile with the KPI total.
 */
export function severityDistributionRows(
	distribution: readonly { severity: number; count: number }[],
	total: number
): SeverityDistributionRow[] {
	const safeTotal = Number.isFinite(total) && total > 0 ? total : 0;
	let known = 0;
	const rows: SeverityDistributionRow[] = [1, 2, 3, 4].map((severity) => {
		const entry = distribution.find((item) => item.severity === severity);
		const count = entry && Number.isFinite(entry.count) && entry.count > 0 ? entry.count : 0;
		known += count;
		return {
			key: `sev-${severity}`,
			severity,
			label: severityRowLabel(severity),
			count,
			share: safeTotal > 0 ? count / safeTotal : 0
		};
	});
	const unknown = Math.max(0, safeTotal - known);
	if (unknown > 0) {
		rows.push({
			key: 'unknown',
			severity: null,
			label: '未知',
			count: unknown,
			share: safeTotal > 0 ? unknown / safeTotal : 0
		});
	}
	return rows;
}

/** True when a trend point counts alerts whose severity is outside sev1–sev4. */
export function trendHasUnknownSeverity(trend: readonly OverviewTrendPoint[]): boolean {
	return trend.some((point) => {
		const stacked = (point.severity_counts ?? []).reduce(
			(sum, value) => sum + (Number.isFinite(value) ? value : 0),
			0
		);
		return point.count > stacked;
	});
}

export interface OverviewProtocolRow {
	key: string;
	label: string;
	flows: number;
	bytes: number;
	packets: number;
	share: number;
}

/**
 * All traffic protocol groups returned by the backend (it already limits to
 * 12); no silent component-level truncation.
 */
export function overviewProtocolRows(
	traffic: Pick<OverviewTraffic, 'flows' | 'protocols'>
): OverviewProtocolRow[] {
	const total = Number.isFinite(traffic.flows) && traffic.flows > 0 ? traffic.flows : 0;
	return traffic.protocols.map((item, index) => ({
		key: `${item.proto}/${item.app_proto}/${index}`,
		label: formatProtocolLabel(item.proto, item.app_proto),
		flows: item.flows,
		bytes: item.bytes,
		packets: item.packets,
		share: total > 0 ? Math.min(1, Math.max(0, item.flows / total)) : 0
	}));
}

export interface AppEventColumn {
	key: 'dns' | 'tls' | 'http';
	title: string;
	subtitle: string;
	emptyTop: string;
	data: OverviewEventTypeOverview;
}

/** DNS/TLS/HTTP columns; an empty top list with count > 0 has its own message. */
export function appEventColumns(events: OverviewEvents): AppEventColumn[] {
	return [
		{
			key: 'dns',
			title: 'DNS',
			subtitle: '查询域名 Top 3',
			emptyTop: '暂无有效域名',
			data: events.dns
		},
		{
			key: 'tls',
			title: 'TLS',
			subtitle: 'SNI Top 3',
			emptyTop: '暂无有效 SNI',
			data: events.tls
		},
		{
			key: 'http',
			title: 'HTTP',
			subtitle: 'Host Top 3',
			emptyTop: '暂无有效 Host',
			data: events.http
		}
	];
}
