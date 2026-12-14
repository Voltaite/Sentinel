export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export interface Alert {
	id: string;
	timestamp: string;
	severity: Severity;
	signature: string;
	srcIp: string;
	srcPort: number;
	dstIp: string;
	dstPort: number;
	proto: 'TCP' | 'UDP' | 'ICMP';
}

export const alerts: Alert[] = [
	{
		id: '1',
		timestamp: '2026-12-14T03:04:05.000Z',
		severity: 'critical',
		signature: 'ET EXPLOIT Possible Log4Shell exploitation attempt',
		srcIp: '10.0.4.21',
		srcPort: 51844,
		dstIp: '10.0.9.15',
		dstPort: 8080,
		proto: 'TCP'
	},
	{
		id: '2',
		timestamp: '2026-12-14T03:02:51.000Z',
		severity: 'high',
		signature: 'ET POLICY SSH brute force attempt',
		srcIp: '192.0.2.77',
		srcPort: 40211,
		dstIp: '10.0.9.22',
		dstPort: 22,
		proto: 'TCP'
	},
	{
		id: '3',
		timestamp: '2026-12-14T02:58:12.000Z',
		severity: 'medium',
		signature: 'ET INFO Suspicious TLS certificate subject',
		srcIp: '10.0.4.8',
		srcPort: 38772,
		dstIp: '203.0.113.44',
		dstPort: 443,
		proto: 'TCP'
	},
	{
		id: '4',
		timestamp: '2026-12-14T02:51:40.000Z',
		severity: 'low',
		signature: 'ET INFO DNS query for newly registered domain',
		srcIp: '10.0.4.33',
		srcPort: 55214,
		dstIp: '198.51.100.53',
		dstPort: 53,
		proto: 'UDP'
	},
	{
		id: '5',
		timestamp: '2026-12-14T02:47:08.000Z',
		severity: 'high',
		signature: 'ET SCAN Nmap Scripting Engine user-agent detected',
		srcIp: '192.0.2.201',
		srcPort: 44902,
		dstIp: '10.0.9.30',
		dstPort: 445,
		proto: 'TCP'
	},
	{
		id: '6',
		timestamp: '2026-12-14T02:39:55.000Z',
		severity: 'medium',
		signature: 'ET DOS Possible ICMP flood detected',
		srcIp: '10.0.4.99',
		srcPort: 0,
		dstIp: '10.0.9.2',
		dstPort: 0,
		proto: 'ICMP'
	}
];
