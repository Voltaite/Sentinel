import { describe, expect, it } from 'vitest';

import type { Asset, AssetProfile } from '../api/client';
import {
	ASSET_PROFILE_DAY_OPTIONS,
	ASSET_PROFILE_RECENT_LIMIT,
	DEFAULT_ASSET_PROFILE_DAYS,
	buildAssetAlertsHref,
	buildAssetGroupAlertsHref,
	buildAssetProfileView,
	buildProfileAlertHref,
	eventScopeLabel
} from './profile';

const asset: Asset = {
	id: 'a-1',
	name: 'db-1',
	asset_type: 'host',
	criticality: 'high',
	group: '核心',
	owner: 'Alice',
	tags: ['pci'],
	description: null,
	networks: [{ id: 'n-1', cidr: '10.0.0.10/32', note: null }]
};

const window = {
	from: '2026-11-18T00:00:00.000000Z',
	to: '2026-12-18T00:00:00.000000Z'
};

const profile: AssetProfile = {
	asset,
	window,
	retention: {
		alerts_days: 180,
		flows_days: 14,
		dns_days: 90,
		tls_days: 90,
		http_days: 90
	},
	alerts: {
		total: 4,
		source_count: 3,
		destination_count: 2,
		by_severity: [
			{ severity: 1, count: 2 },
			{ severity: 2, count: 1 },
			{ severity: 4, count: 1 }
		],
		by_event_type: [
			{ event_type: 'scan_probe', count: 2 },
			{ event_type: 'brute_force', count: 1 },
			{ event_type: 'anomalous_traffic', count: 1 }
		],
		top_signatures: [
			{
				signature_id: 9001,
				signature: 'sig one',
				signature_zh: '规则签名一',
				category: 'test',
				severity: 1,
				count: 2
			},
			{
				signature_id: 9002,
				signature: 'sig two',
				signature_zh: null,
				category: 'test',
				severity: 2,
				count: 1
			}
		],
		top_ports: [
			{ dest_port: 443, count: 2 },
			{ dest_port: 22, count: 1 }
		],
		top_targets: [
			{ dest_ip: '10.0.0.10', count: 2 },
			{ dest_ip: '10.0.0.20', count: 1 }
		],
		recent: [
			{
				alert_id: '18446744073709551615',
				ts: '2026-12-17T00:00:00.000000Z',
				sensor_id: 'sensor-a',
				src_ip: '10.0.0.10',
				src_port: 12345,
				dest_ip: '10.0.0.20',
				dest_port: 22,
				proto: 'TCP',
				app_proto: 'http',
				signature_id: 9002,
				signature: 'sig two',
				signature_zh: '规则签名二',
				category: 'test',
				severity: 2,
				action: 'allowed',
				event_type: 'brute_force',
				src_asset: 'db-1',
				dst_asset: 'other',
				asset_group: 'data',
				criticality: 'high'
			}
		]
	},
	events: {
		scope: 'asset_networks',
		networks_used: 1,
		truncated: false,
		flows: { total: 3, as_source: 2, as_destination: 2 },
		dns: { total: 1, as_source: 1, as_destination: 0 },
		tls: { total: 1, as_source: 0, as_destination: 1 },
		http: { total: 0, as_source: 0, as_destination: 0 }
	}
};

function queryOf(href: string): URLSearchParams {
	return new URL(href, 'http://sentinel.test').searchParams;
}

describe('asset profile alert links', () => {
	it('links to /alerts filtered by asset name and window', () => {
		const href = buildAssetAlertsHref(asset, window);
		expect(href.startsWith('/alerts?')).toBe(true);
		const params = queryOf(href);
		expect(params.get('asset_name')).toBe('db-1');
		expect(params.has('asset')).toBe(false);
		expect(params.get('from')).toBe(window.from);
		expect(params.get('to')).toBe(window.to);
		expect(params.has('asset_group')).toBe(false);
		expect(params.has('sensor_id')).toBe(false);
		expect(buildAssetAlertsHref(asset, window, '/x/alerts')).toContain('/x/alerts?');
		const comma = queryOf(buildAssetAlertsHref({ name: 'web,db' }, window));
		expect(comma.get('asset_name')).toBe('web,db');
		expect(comma.has('asset')).toBe(false);
	});

	it('builds group links only for a non-empty group', () => {
		const href = buildAssetGroupAlertsHref(' 核心 ', window);
		expect(href).not.toBeNull();
		const params = queryOf(href!);
		expect(params.get('asset_group')).toBe('核心');
		expect(params.get('from')).toBe(window.from);
		expect(params.get('to')).toBe(window.to);
		expect(params.has('asset')).toBe(false);
		expect(buildAssetGroupAlertsHref(null, window)).toBeNull();
		expect(buildAssetGroupAlertsHref('   ', window)).toBeNull();
	});

	it('deep-links a recent alert with full alert_id and sensor scope', () => {
		const alert = profile.alerts.recent[0]!;
		const href = buildProfileAlertHref(asset.name, alert, window);
		const params = queryOf(href);
		expect(params.get('asset_name')).toBe('db-1');
		expect(params.has('asset')).toBe(false);
		expect(params.get('sensor_id')).toBe('sensor-a');
		expect(params.get('from')).toBe(window.from);
		expect(params.get('to')).toBe(window.to);
		expect(params.get('alert_id')).toBe('18446744073709551615');
	});
});

describe('asset profile view conversion', () => {
	it('maps counts, labels, shares and event rows into Chinese view data', () => {
		const view = buildAssetProfileView(profile);
		expect(view.total).toBe(4);
		expect(view.sourceCount).toBe(3);
		expect(view.destinationCount).toBe(2);
		expect(view.overlapCount).toBe(1);
		expect(view.highCount).toBe(2);
		expect(view.hasAlerts).toBe(true);
		expect(view.severities[0]).toMatchObject({
			code: 1,
			label: '严重',
			count: 2,
			share: 0.5
		});
		expect(view.eventTypes[0]).toMatchObject({
			eventType: 'scan_probe',
			label: '扫描探测',
			count: 2,
			share: 0.5
		});
		expect(view.topSignatures[0]).toMatchObject({
			signatureId: 9001,
			signature: 'sig one',
			signatureZh: '规则签名一',
			severityLabel: '严重',
			count: 2
		});
		expect(view.topSignatures[1]).toMatchObject({
			signatureId: 9002,
			signature: 'sig two',
			signatureZh: null,
			severityLabel: '高',
			count: 1
		});
		expect(view.topPorts).toEqual([
			{ port: 443, count: 2 },
			{ port: 22, count: 1 }
		]);
		expect(view.topTargets).toEqual([
			{ ip: '10.0.0.10', count: 2 },
			{ ip: '10.0.0.20', count: 1 }
		]);
		expect(view.recent[0]).toMatchObject({
			alert_id: '18446744073709551615',
			signature: 'sig two',
			signatureZh: '规则签名二',
			severityLabel: '高',
			eventTypeLabel: '暴力破解',
			protocolLabel: 'TCP/http'
		});
		expect(view.events.map((row) => row.key)).toEqual(['flows', 'dns', 'tls', 'http']);
		expect(view.events[0]).toMatchObject({
			label: '流量',
			total: 3,
			asSource: 2,
			asDestination: 2
		});
		expect(view.hasEvents).toBe(true);
		expect(view.eventScopeLabel).toContain('资产网段 IP 匹配');
		expect(view.eventScopeLabel).toContain('1 个网段');
		expect(view.retentionLabel).toContain('告警 180 天');
		expect(view.retentionLabel).toContain('流量 14 天');
		expect(view.retentionLabel).toContain('DNS/TLS/HTTP 90/90/90 天');
	});

	it('maps missing recent signature_zh to null', () => {
		const withoutZh: AssetProfile = {
			...profile,
			alerts: {
				...profile.alerts,
				recent: [{ ...profile.alerts.recent[0]!, signature_zh: undefined }]
			}
		};
		expect(buildAssetProfileView(withoutZh).recent[0]?.signatureZh).toBeNull();
	});

	it('handles zero alerts and missing networks honestly', () => {
		const empty: AssetProfile = {
			...profile,
			alerts: {
				...profile.alerts,
				total: 0,
				source_count: 0,
				destination_count: 0,
				by_severity: [],
				by_event_type: [],
				top_signatures: [],
				top_ports: [],
				top_targets: [],
				recent: []
			},
			events: {
				scope: 'no_asset_networks',
				networks_used: 0,
				truncated: false,
				flows: { total: 0, as_source: 0, as_destination: 0 },
				dns: { total: 0, as_source: 0, as_destination: 0 },
				tls: { total: 0, as_source: 0, as_destination: 0 },
				http: { total: 0, as_source: 0, as_destination: 0 }
			}
		};
		const view = buildAssetProfileView(empty);
		expect(view.hasAlerts).toBe(false);
		expect(view.hasEvents).toBe(false);
		expect(view.overlapCount).toBe(0);
		expect(eventScopeLabel(empty)).toContain('未配置网段');

		const invalidOnly: AssetProfile = {
			...empty,
			events: { ...empty.events, scope: 'no_valid_asset_networks' }
		};
		expect(eventScopeLabel(invalidOnly)).toContain('均无效');

		const truncated: AssetProfile = {
			...profile,
			events: { ...profile.events, scope: 'asset_networks_truncated', truncated: true, networks_used: 64 }
		};
		expect(eventScopeLabel(truncated)).toContain('前 64 个网段');
		expect(eventScopeLabel(truncated)).toContain('截断');
	});

	it('exposes profile window choices with a 30 day default', () => {
		expect(ASSET_PROFILE_DAY_OPTIONS).toEqual([7, 30, 90, 180]);
		expect(ASSET_PROFILE_DAY_OPTIONS).toContain(DEFAULT_ASSET_PROFILE_DAYS);
		expect(ASSET_PROFILE_RECENT_LIMIT).toBe(20);
	});
});
