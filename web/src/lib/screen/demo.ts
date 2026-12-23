import { toScreenAlert, type ScreenAlert } from './aggregate';

/** Visible banner marker for demo mode. */
export const DEMO_NOTICE_ZH = '演示数据';

/** `?demo=1` or `?demo=true` enables demo mode; anything else is false. */
export function isDemoRequest(search: string): boolean {
	const value = new URLSearchParams(search).get('demo');
	return value === '1' || value === 'true';
}

interface DemoRow {
	srcCountry: string;
	dstCountry: string;
	severity: number;
	srcIp: string;
	destIp: string;
	signature: string;
	signatureZh: string;
	categoryZh: string;
	eventType: string;
}

const DEMO_ROWS: readonly DemoRow[] = [
	{
		srcCountry: 'US',
		dstCountry: 'CN',
		severity: 1,
		srcIp: '198.51.100.17',
		destIp: '203.0.113.31',
		signature: 'Web Application SQL Injection Attempt',
		signatureZh: 'Web 应用 SQL 注入尝试',
		categoryZh: 'Web 应用攻击',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'RU',
		dstCountry: 'UA',
		severity: 1,
		srcIp: '198.51.100.24',
		destIp: '203.0.113.38',
		signature: 'Horizontal Port Scan Detected',
		signatureZh: '横向端口扫描探测',
		categoryZh: '端口扫描',
		eventType: 'scan_probe'
	},
	{
		srcCountry: 'CN',
		dstCountry: 'US',
		severity: 2,
		srcIp: '198.51.100.31',
		destIp: '203.0.113.45',
		signature: 'SSH Password Brute Force Attempt',
		signatureZh: 'SSH 密码暴力破解尝试',
		categoryZh: '暴力破解',
		eventType: 'brute_force'
	},
	{
		srcCountry: 'NL',
		dstCountry: 'DE',
		severity: 2,
		srcIp: '198.51.100.38',
		destIp: '203.0.113.52',
		signature: 'Malware Command and Control Callback',
		signatureZh: '恶意软件命令与控制回连',
		categoryZh: '恶意软件通信',
		eventType: 'malware_c2'
	},
	{
		srcCountry: 'IR',
		dstCountry: 'IL',
		severity: 1,
		srcIp: '198.51.100.45',
		destIp: '203.0.113.59',
		signature: 'System Service Exploit Attempt',
		signatureZh: '系统服务漏洞利用尝试',
		categoryZh: '漏洞利用',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'KP',
		dstCountry: 'KR',
		severity: 1,
		srcIp: '198.51.100.52',
		destIp: '203.0.113.66',
		signature: 'Suspicious DNS Tunnel Communication',
		signatureZh: 'DNS 隧道可疑通信',
		categoryZh: '可疑 DNS 活动',
		eventType: 'dns_event'
	},
	{
		srcCountry: 'BR',
		dstCountry: 'US',
		severity: 3,
		srcIp: '198.51.100.59',
		destIp: '203.0.113.73',
		signature: 'Cryptomining Traffic Detected',
		signatureZh: '挖矿程序外联行为',
		categoryZh: '挖矿活动',
		eventType: 'mining'
	},
	{
		srcCountry: 'IN',
		dstCountry: 'SG',
		severity: 2,
		srcIp: '198.51.100.66',
		destIp: '203.0.113.80',
		signature: 'Unauthorized Database Access Attempt',
		signatureZh: '数据库未授权访问尝试',
		categoryZh: '数据库攻击',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'DE',
		dstCountry: 'GB',
		severity: 2,
		srcIp: '198.51.100.73',
		destIp: '203.0.113.87',
		signature: 'Web Application Command Execution Attempt',
		signatureZh: 'Web 应用命令执行尝试',
		categoryZh: 'Web 应用攻击',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'UA',
		dstCountry: 'PL',
		severity: 2,
		srcIp: '198.51.100.80',
		destIp: '203.0.113.94',
		signature: 'Suspicious File Exfiltration',
		signatureZh: '可疑文件外传行为',
		categoryZh: '数据外泄',
		eventType: 'exfiltration'
	},
	{
		srcCountry: 'SG',
		dstCountry: 'HK',
		severity: 3,
		srcIp: '198.51.100.87',
		destIp: '203.0.113.101',
		signature: 'Suspicious HTTP Script Download',
		signatureZh: 'HTTP 可疑脚本下载',
		categoryZh: 'Web 应用攻击',
		eventType: 'anomalous_traffic'
	},
	{
		srcCountry: 'VN',
		dstCountry: 'TW',
		severity: 2,
		srcIp: '198.51.100.94',
		destIp: '203.0.113.108',
		signature: 'Abnormal Remote Desktop Login',
		signatureZh: '远程桌面异常登录',
		categoryZh: '远程访问',
		eventType: 'anomalous_service'
	},
	{
		srcCountry: 'TR',
		dstCountry: 'FR',
		severity: 3,
		srcIp: '198.51.100.101',
		destIp: '203.0.113.115',
		signature: 'Self-Signed TLS Certificate Communication',
		signatureZh: 'TLS 自签名证书通信',
		categoryZh: '证书异常',
		eventType: 'anomalous_traffic'
	},
	{
		srcCountry: 'US',
		dstCountry: 'JP',
		severity: 2,
		srcIp: '198.51.100.108',
		destIp: '203.0.113.122',
		signature: 'Abnormal SMB Share Access',
		signatureZh: 'SMB 共享异常访问',
		categoryZh: '横向移动',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'RU',
		dstCountry: 'DE',
		severity: 1,
		srcIp: '198.51.100.115',
		destIp: '203.0.113.129',
		signature: 'Web Application Command Execution Attempt',
		signatureZh: 'Web 应用命令执行尝试',
		categoryZh: 'Web 应用攻击',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'CN',
		dstCountry: 'TW',
		severity: 2,
		srcIp: '198.51.100.122',
		destIp: '203.0.113.136',
		signature: 'Horizontal Port Scan Detected',
		signatureZh: '横向端口扫描探测',
		categoryZh: '端口扫描',
		eventType: 'scan_probe'
	},
	{
		srcCountry: 'NL',
		dstCountry: 'US',
		severity: 2,
		srcIp: '198.51.100.129',
		destIp: '203.0.113.143',
		signature: 'Unauthorized Database Access Attempt',
		signatureZh: '数据库未授权访问尝试',
		categoryZh: '数据库攻击',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'IR',
		dstCountry: 'SG',
		severity: 1,
		srcIp: '198.51.100.136',
		destIp: '203.0.113.150',
		signature: 'Malware Command and Control Callback',
		signatureZh: '恶意软件命令与控制回连',
		categoryZh: '恶意软件通信',
		eventType: 'malware_c2'
	},
	{
		srcCountry: 'BR',
		dstCountry: 'CN',
		severity: 3,
		srcIp: '198.51.100.143',
		destIp: '203.0.113.157',
		signature: 'Cryptomining Traffic Detected',
		signatureZh: '挖矿程序外联行为',
		categoryZh: '挖矿活动',
		eventType: 'mining'
	},
	{
		srcCountry: 'KP',
		dstCountry: 'JP',
		severity: 2,
		srcIp: '198.51.100.150',
		destIp: '203.0.113.164',
		signature: 'Suspicious File Exfiltration',
		signatureZh: '可疑文件外传行为',
		categoryZh: '数据外泄',
		eventType: 'exfiltration'
	},
	{
		srcCountry: 'IN',
		dstCountry: 'US',
		severity: 2,
		srcIp: '198.51.100.157',
		destIp: '203.0.113.171',
		signature: 'Web Application SQL Injection Attempt',
		signatureZh: 'Web 应用 SQL 注入尝试',
		categoryZh: 'Web 应用攻击',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'DE',
		dstCountry: 'CN',
		severity: 1,
		srcIp: '198.51.100.164',
		destIp: '203.0.113.178',
		signature: 'System Service Exploit Attempt',
		signatureZh: '系统服务漏洞利用尝试',
		categoryZh: '漏洞利用',
		eventType: 'network_attack'
	},
	{
		srcCountry: 'UA',
		dstCountry: 'US',
		severity: 3,
		srcIp: '198.51.100.171',
		destIp: '203.0.113.185',
		signature: 'Horizontal Port Scan Detected',
		signatureZh: '横向端口扫描探测',
		categoryZh: '端口扫描',
		eventType: 'scan_probe'
	},
	{
		srcCountry: 'SG',
		dstCountry: 'AU',
		severity: 2,
		srcIp: '198.51.100.178',
		destIp: '203.0.113.192',
		signature: 'Abnormal Mail Service Authentication',
		signatureZh: '邮件服务异常认证',
		categoryZh: '暴力破解',
		eventType: 'brute_force'
	},
	{
		srcCountry: 'VN',
		dstCountry: 'ID',
		severity: 3,
		srcIp: '198.51.100.185',
		destIp: '203.0.113.199',
		signature: 'Abnormal IoT Device Outbound Connection',
		signatureZh: '物联网设备异常外联',
		categoryZh: '异常通讯',
		eventType: 'anomalous_traffic'
	},
	{
		srcCountry: 'TR',
		dstCountry: 'DE',
		severity: 2,
		srcIp: '198.51.100.192',
		destIp: '203.0.113.206',
		signature: 'SSH Password Brute Force Attempt',
		signatureZh: 'SSH 密码暴力破解尝试',
		categoryZh: '暴力破解',
		eventType: 'brute_force'
	},
	{
		srcCountry: 'US',
		dstCountry: 'GB',
		severity: 1,
		srcIp: '198.51.100.199',
		destIp: '203.0.113.213',
		signature: 'Suspicious DNS Tunnel Communication',
		signatureZh: 'DNS 隧道可疑通信',
		categoryZh: '可疑 DNS 活动',
		eventType: 'dns_event'
	},
	{
		srcCountry: 'RU',
		dstCountry: 'FR',
		severity: 2,
		srcIp: '198.51.100.206',
		destIp: '203.0.113.220',
		signature: 'Abnormal Remote Desktop Login',
		signatureZh: '远程桌面异常登录',
		categoryZh: '远程访问',
		eventType: 'anomalous_service'
	},
	{
		srcCountry: 'CN',
		dstCountry: 'HK',
		severity: 2,
		srcIp: '198.51.100.213',
		destIp: '203.0.113.227',
		signature: 'Self-Signed TLS Certificate Communication',
		signatureZh: 'TLS 自签名证书通信',
		categoryZh: '证书异常',
		eventType: 'anomalous_traffic'
	},
	{
		srcCountry: 'IR',
		dstCountry: 'US',
		severity: 1,
		srcIp: '198.51.100.220',
		destIp: '203.0.113.234',
		signature: 'Unauthorized Database Access Attempt',
		signatureZh: '数据库未授权访问尝试',
		categoryZh: '数据库攻击',
		eventType: 'network_attack'
	}
];

/**
 * Deterministic demo alerts covering 13 source and 15 destination countries
 * within the trailing 20 minutes before `nowMs`.
 */
export function createDemoAlerts(nowMs: number = Date.now()): ScreenAlert[] {
	const total = DEMO_ROWS.length;
	return DEMO_ROWS.map((row, index) => {
		// Spread from 20 seconds to ~19.5 minutes ago, newest first.
		const secondsAgo = 20 + Math.round((index * 1150) / (total - 1));
		const ts = nowMs - secondsAgo * 1000;
		return toScreenAlert({
			alert_id: `demo-${String(index + 1).padStart(3, '0')}`,
			ts: new Date(ts).toISOString(),
			severity: row.severity,
			src_ip: row.srcIp,
			dest_ip: row.destIp,
			src_country: row.srcCountry,
			dst_country: row.dstCountry,
			signature: row.signature,
			signature_zh: row.signatureZh,
			category_zh: row.categoryZh,
			event_type: row.eventType
		});
	});
}
