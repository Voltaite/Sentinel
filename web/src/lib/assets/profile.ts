import type {
	Asset,
	AssetProfile,
	AssetProfileAlert,
	AssetProfileWindow
} from '../api/client';
import { emptyAlertFilters, serializeAlertFilters } from '../alerts/filters';
import { eventTypeLabel, protocolLabel, severityBadge } from '../alerts/format';

export const ASSET_PROFILE_DAY_OPTIONS = [7, 30, 90, 180] as const;
export const DEFAULT_ASSET_PROFILE_DAYS = 30;
export const ASSET_PROFILE_TOP_LIMIT = 10;
export const ASSET_PROFILE_RECENT_LIMIT = 20;
export const ASSET_PROFILE_EVENT_TYPE_LIMIT = 50;

function alertsHref(
	filters: Partial<ReturnType<typeof emptyAlertFilters>>,
	window: Pick<AssetProfileWindow, 'from' | 'to'>,
	basePath: string,
	extra?: Record<string, string>
): string {
	const params = serializeAlertFilters({
		...emptyAlertFilters(),
		...filters,
		from: window.from,
		to: window.to
	});
	if (extra) {
		for (const [key, value] of Object.entries(extra)) {
			if (value) params.set(key, value);
		}
	}
	const search = params.toString();
	return search ? `${basePath}?${search}` : basePath;
}

/**
 * Link to `/alerts` filtered by the exact asset name (`asset_name`, which does
 * not split commas in asset names).
 */
export function buildAssetAlertsHref(
	asset: Pick<Asset, 'name'>,
	window: Pick<AssetProfileWindow, 'from' | 'to'>,
	basePath = '/alerts'
): string {
	return alertsHref({ asset_name: asset.name }, window, basePath);
}

/**
 * Link to `/alerts?asset_group=...` (destination assets belonging to the
 * group). Returns null when the asset has no group.
 */
export function buildAssetGroupAlertsHref(
	group: string | null | undefined,
	window: Pick<AssetProfileWindow, 'from' | 'to'>,
	basePath = '/alerts'
): string | null {
	const trimmed = (group ?? '').trim();
	if (!trimmed) return null;
	return alertsHref({ asset_group: trimmed }, window, basePath);
}

/** Deep link to `/alerts` focusing one recent alert by `alert_id`. */
export function buildProfileAlertHref(
	assetName: string,
	alert: Pick<AssetProfileAlert, 'alert_id' | 'sensor_id'>,
	window: Pick<AssetProfileWindow, 'from' | 'to'>,
	basePath = '/alerts'
): string {
	return alertsHref(
		{ asset_name: assetName, sensor_id: alert.sensor_id },
		window,
		basePath,
		{ alert_id: alert.alert_id }
	);
}

export interface ProfileSeverityRow {
	code: number;
	label: string;
	className: string;
	count: number;
	share: number;
}

export interface ProfileEventTypeRow {
	eventType: string;
	label: string;
	count: number;
	share: number;
}

export interface ProfileSignatureRow {
	signatureId: number;
	signature: string;
	signatureZh: string | null;
	category: string;
	severityLabel: string;
	severityClass: string;
	count: number;
}

export interface ProfileRecentAlertView extends AssetProfileAlert {
	signatureZh: string | null;
	severityLabel: string;
	severityClass: string;
	eventTypeLabel: string;
	protocolLabel: string;
}

export interface ProfileEventRow {
	key: 'flows' | 'dns' | 'tls' | 'http';
	label: string;
	total: number;
	asSource: number;
	asDestination: number;
}

export interface AssetProfileView {
	total: number;
	sourceCount: number;
	destinationCount: number;
	overlapCount: number;
	highCount: number;
	hasAlerts: boolean;
	severities: ProfileSeverityRow[];
	eventTypes: ProfileEventTypeRow[];
	topSignatures: ProfileSignatureRow[];
	topPorts: Array<{ port: number; count: number }>;
	topTargets: Array<{ ip: string; count: number }>;
	recent: ProfileRecentAlertView[];
	events: ProfileEventRow[];
	eventScopeLabel: string;
	retentionLabel: string;
	hasEvents: boolean;
}

/** Explain how flow/DNS/TLS/HTTP events were correlated to the asset. */
export function eventScopeLabel(profile: AssetProfile): string {
	const { scope, networks_used: networksUsed, truncated } = profile.events;
	if (scope === 'no_asset_networks') {
		return '资产未配置网段，无法按 IP 关联流量/DNS/TLS/HTTP 事件';
	}
	if (scope === 'no_valid_asset_networks') {
		return '资产配置的网段均无效，无法按 IP 关联流量/DNS/TLS/HTTP 事件';
	}
	if (scope === 'asset_networks_truncated' || truncated) {
		return `事件按资产前 ${networksUsed} 个网段 IP 匹配（网段过多已截断）`;
	}
	if (scope === 'asset_networks') {
		return `事件按资产网段 IP 匹配（来源 IP 或目标 IP 命中网段，共 ${networksUsed} 个网段）`;
	}
	return '事件匹配口径无法确定';
}

/** ClickHouse TTL hint per source table from the profile response. */
export function retentionLabel(profile: AssetProfile): string {
	const retention = profile.retention;
	return (
		`数据保留期：告警 ${retention.alerts_days} 天、流量 ${retention.flows_days} 天、` +
		`DNS/TLS/HTTP ${retention.dns_days}/${retention.tls_days}/${retention.http_days} 天；` +
		'超出保留期的数据不可查'
	);
}

export function buildAssetProfileView(profile: AssetProfile): AssetProfileView {
	const total = profile.alerts.total;
	const share = (count: number) => (total > 0 ? count / total : 0);
	const severities = profile.alerts.by_severity.map((row) => {
		const badge = severityBadge(row.severity);
		return {
			code: row.severity,
			label: badge.label,
			className: badge.className,
			count: row.count,
			share: share(row.count)
		};
	});
	const highCount = profile.alerts.by_severity.find((row) => row.severity === 1)?.count ?? 0;
	const eventTypes = profile.alerts.by_event_type.map((row) => ({
		eventType: row.event_type,
		label: eventTypeLabel(row.event_type),
		count: row.count,
		share: share(row.count)
	}));
	const topSignatures = profile.alerts.top_signatures.map((row) => {
		const badge = severityBadge(row.severity);
		return {
			signatureId: row.signature_id,
			signature: row.signature,
			signatureZh: row.signature_zh ?? null,
			category: row.category,
			severityLabel: badge.label,
			severityClass: badge.className,
			count: row.count
		};
	});
	const recent = profile.alerts.recent.map((alert) => {
		const badge = severityBadge(alert.severity);
		return {
			...alert,
			signatureZh: alert.signature_zh ?? null,
			severityLabel: badge.label,
			severityClass: badge.className,
			eventTypeLabel: eventTypeLabel(alert.event_type),
			protocolLabel: protocolLabel(alert)
		};
	});
	const eventRow = (
		key: ProfileEventRow['key'],
		label: string,
		stats: { total: number; as_source: number; as_destination: number }
	): ProfileEventRow => ({
		key,
		label,
		total: stats.total,
		asSource: stats.as_source,
		asDestination: stats.as_destination
	});
	const events: ProfileEventRow[] = [
		eventRow('flows', '流量', profile.events.flows),
		eventRow('dns', 'DNS', profile.events.dns),
		eventRow('tls', 'TLS', profile.events.tls),
		eventRow('http', 'HTTP', profile.events.http)
	];
	return {
		total,
		sourceCount: profile.alerts.source_count,
		destinationCount: profile.alerts.destination_count,
		overlapCount: Math.max(
			0,
			profile.alerts.source_count + profile.alerts.destination_count - total
		),
		highCount,
		hasAlerts: total > 0,
		severities,
		eventTypes,
		topSignatures,
		topPorts: profile.alerts.top_ports.map((row) => ({
			port: row.dest_port,
			count: row.count
		})),
		topTargets: profile.alerts.top_targets.map((row) => ({
			ip: row.dest_ip,
			count: row.count
		})),
		recent,
		events,
		eventScopeLabel: eventScopeLabel(profile),
		retentionLabel: retentionLabel(profile),
		hasEvents: events.some((row) => row.total > 0)
	};
}
