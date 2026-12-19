/**
 * Deterministic seed data for the browser E2E suite.
 *
 * All ids exceed 2^53 on purpose: they exercise the decimal-string contract of
 * alert_id and flow_id end to end without losing precision in the browser.
 */
export const SENSOR_ID = 'sensor-e2e';

export const ADMIN = { username: 'e2e-admin', password: 'e2e-admin-password' };
export const VIEWER = { username: 'e2e-viewer', password: 'e2e-viewer-password' };
export const ANALYST = { username: 'e2e-analyst', password: 'e2e-analyst-password' };

export const HIGH_ALERT = {
	alertId: '9007199254740993',
	flowId: '1234567890123456789',
	signature: 'E2E High Severity Exploit',
	signatureZh: 'E2E 高危漏洞利用',
	signatureId: 9000001,
	eventType: 'network_attack',
	eventTypeLabel: '网络攻击',
	severity: 1,
	srcIp: '10.0.0.5',
	dstIp: '10.0.0.10',
	dstPort: 443,
	srcAsset: '',
	dstAsset: 'db-1',
	assetGroup: 'core'
};

export const RELATED_ALERT = {
	alertId: '9007199254740994',
	flowId: HIGH_ALERT.flowId,
	signature: 'E2E Related Flow Alert',
	signatureZh: 'E2E 关联流告警',
	eventType: 'network_attack',
	severity: 2
};

export const DNS_ALERT = {
	alertId: '9007199254740995',
	flowId: '2234567890123456789',
	signature: 'E2E DNS Tunnel Query',
	signatureZh: 'E2E DNS 隧道查询',
	signatureId: 9000003,
	eventType: 'dns_event',
	eventTypeLabel: 'DNS 事件',
	severity: 2,
	srcIp: '10.0.0.7',
	dstIp: '10.0.0.20',
	dstPort: 53,
	dstAsset: 'web-1',
	assetGroup: 'dmz'
};

export const SCAN_ALERT = {
	alertId: '9007199254740996',
	flowId: '3234567890123456789',
	signature: 'E2E Port Scan Probe',
	signatureZh: 'E2E 端口扫描探测',
	signatureId: 9000004,
	eventType: 'scan_probe',
	eventTypeLabel: '扫描探测',
	severity: 3,
	srcIp: '10.0.0.9',
	dstIp: '10.0.0.30',
	dstPort: 22
};

export const LIVE_ALERT = {
	alertId: '9007199254741001',
	flowId: '4234567890123456789',
	signature: 'E2E Live Stream Alert',
	signatureZh: 'E2E 实时流告警',
	signatureId: 9000005,
	eventType: 'anomalous_traffic',
	severity: 4,
	srcIp: '10.0.0.11',
	dstIp: '10.0.0.40',
	dstPort: 8080
};

export const ASSETS = [
	{
		name: 'db-1',
		assetType: 'host',
		group: 'core',
		owner: 'platform',
		criticality: 'critical',
		cidr: '10.0.0.10',
		description: 'E2E database host'
	},
	{
		name: 'web-1',
		assetType: 'host',
		group: 'dmz',
		owner: 'web',
		criticality: 'high',
		cidr: '10.0.0.20',
		description: 'E2E web host'
	}
];

/** Bytes written to the seeded capture; the browser download must match. */
export const PCAP_CONTENT = 'SENTINEL_E2E_PCAP_PAYLOAD_v1\n0001020304050607\n';

export const SYSLOG_HOST_A = 'siem-a.e2e.test';
export const SYSLOG_HOST_B = 'siem-b.e2e.test';

export const RULE_SOURCE = {
	name: 'e2e-rules',
	url: 'https://example.test/e2e.rules'
};
export const SYSLOG_HOST_OPEN = 'siem-open.e2e.test';
