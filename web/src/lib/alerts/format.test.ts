import { describe, expect, it } from 'vitest';

import {
	actionLabel,
	alertCountLabel,
	alertKey,
	categoryLabel,
	EVENT_TYPE_LABELS,
	eventTypeLabel,
	formatAlertEndpoints,
	formatBytes,
	formatEndpointPair,
	formatEventTime,
	formatEventTimeRange,
	formatFlowId,
	formatGroupEndpoints,
	formatShortFlowId,
	formatProtocolValue,
	HOST_COMPROMISED_HINT,
	hostCompromisedAssets,
	hostCompromisedBadge,
	hostCompromisedBannerText,
	isUnspecifiedAddress,
	mitreTacticLabel,
	mitreTechniqueLabel,
	pcapRefStatusLabel,
	protocolLabel,
	resolveTriageStatus,
	ruleDirectionLabel,
	redactUpstreamNames,
	sanitizeSignatureText,
	severityBadge,
	hasTranslatedSignature,
	signatureLabel,
	signatureOriginal,
	signatureTitle,
	statusActionLabel,
	TRIAGE_STATUS_COLORS,
	triageNoticeLabel,
	triageStatusMeta
} from './format';

describe('host compromise labels', () => {
	it('returns the red badge label, classes and judgement hint', () => {
		expect(hostCompromisedBadge()).toEqual({
			label: '主机已失陷',
			className: 'border border-danger-line bg-danger-bg text-danger'
		});
		expect(HOST_COMPROMISED_HINT).toContain('关联流内容命中高危内容');
		expect(HOST_COMPROMISED_HINT).toContain('系统凭据、私钥、数据库连接串等');
		expect(HOST_COMPROMISED_HINT).toContain('标记误报后不再提醒');
		expect(HOST_COMPROMISED_HINT).not.toContain('流已建立');
	});

	it('lists only non-empty assets and formats the drawer banner', () => {
		expect(hostCompromisedAssets({ src_asset: '', dst_asset: 'web' })).toBe('web');
		expect(hostCompromisedAssets({ src_asset: 'app', dst_asset: '   ' })).toBe('app');
		expect(hostCompromisedAssets({ src_asset: 'app', dst_asset: 'web' })).toBe('app / web');
		expect(hostCompromisedAssets({ src_asset: '', dst_asset: '' })).toBe('—');
		const banner = hostCompromisedBannerText({ src_asset: 'app', dst_asset: 'web' });
		expect(banner).toBe(
			'主机已失陷 —— 该告警关联流内容命中高危内容（系统凭据、私钥、数据库连接串等），涉及资产：app / web'
		);
		expect(banner).not.toContain('流状态');
	});
});

describe('alertKey', () => {
	it('does not collide when an id contains colons', () => {
		const colonInId = alertKey({
			sensor_id: 'a:b',
			alert_id: 'c',
			ts: '2026-12-16T00:00:00Z'
		});
		const colonInSensor = alertKey({
			sensor_id: 'a',
			alert_id: 'b:c',
			ts: '2026-12-16T00:00:00Z'
		});
		expect(colonInId).not.toBe(colonInSensor);
	});

	it('is stable for identical keys and distinguishes sensors/timestamps', () => {
		const base = { sensor_id: 's', alert_id: '1', ts: 't' };
		expect(alertKey(base)).toBe(alertKey({ ...base }));
		expect(alertKey(base)).not.toBe(alertKey({ ...base, sensor_id: 's2' }));
		expect(alertKey(base)).not.toBe(alertKey({ ...base, ts: 't2' }));
	});
});

describe('endpoint formatting', () => {
	it('detects empty and unspecified IPv4/IPv6 addresses after trim and lowercase', () => {
		for (const value of [
			'',
			'   ',
			'::',
			' :: ',
			'0.0.0.0',
			'::ffff:0.0.0.0',
			'::FFFF:0.0.0.0',
			'0:0:0:0:0:0:0:0',
			'[::]',
			'::0',
			'0::'
		]) {
			expect(isUnspecifiedAddress(value), value).toBe(true);
		}
		expect(isUnspecifiedAddress(null)).toBe(true);
		expect(isUnspecifiedAddress(undefined)).toBe(true);
		for (const value of ['10.0.0.1', '0.0.0.1', '2001:db8::1', '::1', 'fe80::1']) {
			expect(isUnspecifiedAddress(value), value).toBe(false);
		}
	});

	it('formats raw alert endpoints and collapses unspecified sides to —', () => {
		expect(
			formatAlertEndpoints({
				src_ip: '10.0.0.5',
				src_port: 12345,
				dest_ip: '198.51.100.10',
				dest_port: 443
			})
		).toBe('10.0.0.5:12345 → 198.51.100.10:443');
		expect(
			formatAlertEndpoints({
				src_ip: '2001:db8::1',
				src_port: 12345,
				dest_ip: '198.51.100.10',
				dest_port: 80
			})
		).toBe('2001:db8::1:12345 → 198.51.100.10:80');
		expect(
			formatAlertEndpoints({ src_ip: '::', src_port: 0, dest_ip: '::', dest_port: 0 })
		).toBe('—');
		expect(
			formatAlertEndpoints({
				src_ip: '0.0.0.0',
				src_port: 0,
				dest_ip: '::ffff:0.0.0.0',
				dest_port: 0
			})
		).toBe('—');
		expect(
			formatAlertEndpoints({
				src_ip: '::',
				src_port: 0,
				dest_ip: '198.51.100.10',
				dest_port: 443
			})
		).toBe('— → 198.51.100.10:443');
		expect(
			formatAlertEndpoints({
				src_ip: '10.0.0.5',
				src_port: 12345,
				dest_ip: '::',
				dest_port: 0
			})
		).toBe('10.0.0.5:12345 → —');
		for (const text of [
			formatAlertEndpoints({ src_ip: '::', src_port: 0, dest_ip: '::', dest_port: 0 }),
			formatAlertEndpoints({ src_ip: '::', src_port: 0, dest_ip: '198.51.100.10', dest_port: 443 }),
			formatAlertEndpoints({ src_ip: '10.0.0.5', src_port: 12345, dest_ip: '::', dest_port: 0 })
		]) {
			expect(text).not.toContain(':::0');
			expect(text).not.toMatch(/::\s*:\s*0/);
		}
	});

	it('formats group endpoints without source ports and uses a single — for both sides', () => {
		expect(
			formatGroupEndpoints({ src_ip: '10.0.0.5', dst_ip: '10.0.0.10', dst_port: 443 })
		).toBe('10.0.0.5 → 10.0.0.10:443');
		expect(formatGroupEndpoints({ src_ip: '::', dst_ip: '::', dst_port: 0 })).toBe('—');
		expect(
			formatGroupEndpoints({ src_ip: '::', dst_ip: '198.51.100.10', dst_port: 443 })
		).toBe('— → 198.51.100.10:443');
		expect(
			formatGroupEndpoints({ src_ip: '10.0.0.5', dst_ip: '0.0.0.0', dst_port: 0 })
		).toBe('10.0.0.5 → —');
		expect(
			formatEndpointPair(
				{ src_ip: '10.0.0.5', src_port: 1, dest_ip: '10.0.0.10', dest_port: 2 },
				{ includeSourcePort: false }
			)
		).toBe('10.0.0.5 → 10.0.0.10:2');
	});
});

describe('formatEventTime', () => {
	it('uses real first/last alert times instead of the 60-second bucket start', () => {
		expect(
			formatEventTime({
				event_start: '2026-12-23T16:14:00Z',
				first_ts: '2026-12-23T16:14:05.123456Z',
				last_ts: '2026-12-23T16:14:05.900000Z'
			})
		).toEqual({
			label: '2026-12-24 00:14:05',
			title: '2026-12-24 00:14:05'
		});
	});

	it('formats same-day and cross-day ranges with an en dash and full title', () => {
		expect(
			formatEventTimeRange(
				'2026-12-24T03:33:12.123456Z',
				'2026-12-24T03:33:54.000000Z'
			)
		).toEqual({
			label: '2026-12-24 11:33:12–11:33:54',
			title: '2026-12-24 11:33:12 至 2026-12-24 11:33:54'
		});
		const crossDay = formatEventTimeRange(
			'2026-12-23T15:59:10Z',
			'2026-12-23T16:00:20Z'
		);
		expect(crossDay.label).toBe('2026-12-23 23:59:10–2026-12-24 00:00:20');
		expect(crossDay.title).toBe('2026-12-23 23:59:10 至 2026-12-24 00:00:20');
	});

	it('falls back to formatTimestamp(event_start) only for missing or invalid boundaries', () => {
		expect(formatEventTimeRange(undefined, undefined, '2026-12-23T16:14:00Z')).toEqual({
			label: '2026-12-24 00:14:00',
			title: '2026-12-24 00:14:00'
		});
		expect(
			formatEventTimeRange('bad', 'bad', '2026-12-23T16:14:00Z').label
		).toBe('2026-12-24 00:14:00');
		expect(
			formatEventTimeRange('2026-12-24T03:33:12Z', '', '2026-12-24T03:33:00Z').label
		).toBe('2026-12-24 11:33:00');
		expect(formatEventTimeRange('bad', 'bad')).toEqual({ label: '—', title: '—' });
		expect(
			formatEventTime({ event_start: '2026-12-23T16:14:00Z', first_ts: '', last_ts: '' })
		).toEqual({
			label: '2026-12-24 00:14:00',
			title: '2026-12-24 00:14:00'
		});
	});

	it('keeps Asia/Shanghai wall time independent of the host timezone', () => {
		// 16:14 UTC is the next calendar day in Beijing; host-local Date getters would disagree.
		expect(
			formatEventTimeRange('2026-12-23T16:14:05Z', '2026-12-23T16:15:05Z')
		).toEqual({
			label: '2026-12-24 00:14:05–00:15:05',
			title: '2026-12-24 00:14:05 至 2026-12-24 00:15:05'
		});
	});
});

describe('presentation helpers', () => {
	it('maps triage statuses and event types to Chinese labels', () => {
		expect(triageStatusMeta('open').label).toBe('待处理');
		expect(triageStatusMeta('acknowledged').label).toBe('已确认');
		expect(triageStatusMeta('closed').label).toBe('已关闭');
		expect(triageStatusMeta('false_positive').label).toBe('误报');
		expect(eventTypeLabel('scan_probe')).toBe('扫描探测');
		expect(eventTypeLabel('remote_access')).toBe('远程访问');
		expect(eventTypeLabel('behavior')).toBe('行为检测');
		expect(eventTypeLabel('behavior_new_domain')).toBe('新增域名');
		expect(eventTypeLabel('behavior_new_asn')).toBe('新增 ASN');
		expect(eventTypeLabel('behavior_new_fingerprint')).toBe('新增指纹');
		expect(eventTypeLabel('behavior_self_signed')).toBe('自签证书');
		expect(eventTypeLabel('behavior_exfil')).toBe('异常外传');
		expect(eventTypeLabel('protocol_anomaly')).toBe('协议异常');
		expect(eventTypeLabel('custom_type')).toBe('custom_type');
		expect(EVENT_TYPE_LABELS.protocol_anomaly).toBe('协议异常');
		for (const label of Object.values(EVENT_TYPE_LABELS)) {
			expect(label).not.toMatch(/suricata|clickhouse|\beve\b/i);
		}
	});

	it('maps triage statuses to LED dot classes and status chart colors', () => {
		expect(triageStatusMeta('open').className).toBe('bg-st-open');
		expect(triageStatusMeta('acknowledged').className).toBe('bg-st-ack');
		expect(triageStatusMeta('closed').className).toBe('bg-st-closed');
		expect(triageStatusMeta('false_positive').className).toBe('bg-st-fp');
		for (const status of ['open', 'acknowledged', 'closed', 'false_positive'] as const) {
			expect(triageStatusMeta(status).className).not.toContain('text-st-');
		}
		expect(TRIAGE_STATUS_COLORS).toEqual({
			open: 'var(--color-st-open)',
			acknowledged: 'var(--color-st-ack)',
			closed: 'var(--color-st-closed)',
			false_positive: 'var(--color-st-fp)'
		});
	});

	it('uses square thin-border severity badges for every level', () => {
		expect(severityBadge(1)).toEqual({
			label: '严重',
			className: 'border border-sev1-line bg-sev1-bg text-sev1'
		});
		expect(severityBadge(2).className).toBe('border border-sev2-line bg-sev2-bg text-sev2');
		expect(severityBadge(3).className).toBe('border border-sev3-line bg-sev3-bg text-sev3');
		expect(severityBadge(4).className).toBe('border border-sev4-line bg-sev4-bg text-sev4');
		expect(severityBadge(0).label).toBe('未知');
		expect(severityBadge(0).className).not.toContain('text-on-primary');
	});

	it('hides raw pcap paths behind a customer-facing status', () => {
		expect(pcapRefStatusLabel('capture/2026/101.pcap.zst')).toBe(
			'已生成，可在交互内容页签的抓包取证中下载'
		);
		expect(pcapRefStatusLabel('capture/2026/101.pcap.zst')).not.toContain('capture');
		expect(pcapRefStatusLabel('')).toBe('—');
		expect(pcapRefStatusLabel(null)).toBe('—');
		expect(pcapRefStatusLabel('   ')).toBe('—');
	});

	it('formats protocol sentinel values without exposing raw internal keys or blanks', () => {
		expect(protocolLabel({ proto: 'ip', app_proto: '' })).toBe('IP');
		expect(protocolLabel({ proto: 'IP', app_proto: '' })).toBe('IP');
		expect(protocolLabel({ proto: 'other', app_proto: '' })).toBe('其他');
		expect(protocolLabel({ proto: 'unknown', app_proto: '' })).toBe('未知');
		expect(protocolLabel({ proto: '', app_proto: '' })).toBe('—');
		expect(protocolLabel({ proto: '   ', app_proto: '' })).toBe('—');
		expect(protocolLabel({ proto: 'TCP', app_proto: 'http' })).toBe('TCP/http');
		expect(protocolLabel({ proto: 'TCP', app_proto: 'TCP' })).toBe('TCP');
		expect(formatProtocolValue('ip')).toBe('IP');
		expect(formatProtocolValue('OTHER')).toBe('其他');
		expect(formatProtocolValue('Unknown')).toBe('未知');
		expect(formatProtocolValue('other')).toBe('其他');
		expect(formatProtocolValue('unknown')).toBe('未知');
		expect(formatProtocolValue('')).toBe('—');
		expect(formatProtocolValue(null)).toBe('—');
		for (const key of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
			expect(formatProtocolValue(key), key).toBe(key);
			expect(protocolLabel({ proto: key, app_proto: '' }), key).toBe(key);
			expect(typeof formatProtocolValue(key), key).toBe('string');
		}
		expect(formatProtocolValue('tcp')).toBe('tcp');
		expect(formatProtocolValue('UDP')).toBe('UDP');
	});

	it('maps actions and rule directions to Chinese labels and falls back to the raw value', () => {
		expect(actionLabel('allowed')).toBe('允许');
		expect(actionLabel('blocked')).toBe('拦截');
		expect(actionLabel('rejected')).toBe('拒绝');
		expect(actionLabel('dropped')).toBe('丢弃');
		expect(actionLabel('custom_action')).toBe('custom_action');
		expect(actionLabel('')).toBe('');

		expect(ruleDirectionLabel('to_server')).toBe('发往服务器');
		expect(ruleDirectionLabel('to_client')).toBe('发往客户端');
		expect(ruleDirectionLabel('->')).toBe('单向');
		expect(ruleDirectionLabel('<>')).toBe('双向');
		expect(ruleDirectionLabel('both')).toBe('双向');
		expect(ruleDirectionLabel('custom_dir')).toBe('custom_dir');
	});

	it('handles empty labels and prototype-chain keys safely', () => {
		expect(eventTypeLabel('')).toBe('未分类');
		expect(eventTypeLabel('constructor')).toBe('constructor');
		expect(eventTypeLabel('__proto__')).toBe('__proto__');
		expect(actionLabel('constructor')).toBe('constructor');
		expect(actionLabel('__proto__')).toBe('__proto__');
		expect(actionLabel('toString')).toBe('toString');
		expect(ruleDirectionLabel('')).toBe('');
		expect(ruleDirectionLabel('constructor')).toBe('constructor');
		expect(ruleDirectionLabel('__proto__')).toBe('__proto__');
		expect(mitreTacticLabel('constructor', 'Custom Tactic')).toBe('constructor · Custom Tactic');
		expect(mitreTacticLabel('__proto__', '')).toBe('__proto__');
		expect(mitreTechniqueLabel('toString', 'Custom Technique')).toBe('toString · Custom Technique');
	});

	it('prefers Chinese signature/category labels and falls back to the debranded value', () => {
		expect(signatureLabel('E2E High Severity Exploit', 'E2E 高危漏洞利用')).toBe(
			'E2E 高危漏洞利用'
		);
		expect(signatureLabel('E2E High Severity Exploit', null)).toBe('E2E High Severity Exploit');
		expect(signatureLabel('E2E High Severity Exploit', '')).toBe('E2E High Severity Exploit');
		expect(signatureLabel('E2E High Severity Exploit', '   ')).toBe('E2E High Severity Exploit');
		expect(signatureLabel('', null)).toBe('');
		expect(signatureLabel(null, null)).toBe('');
		expect(signatureLabel('   ', null)).toBe('');
		expect(signatureLabel('ThreatFox SSLBL URLhaus', null)).toBe('规则签名');

		expect(categoryLabel('Attempted Administrator Privilege Gain', '尝试获取管理员权限')).toBe(
			'尝试获取管理员权限'
		);
		expect(categoryLabel('Custom Category', null)).toBe('Custom Category');
		expect(categoryLabel('Custom Category', ' ')).toBe('Custom Category');
		expect(categoryLabel('', null)).toBe('');
		expect(categoryLabel(null, undefined)).toBe('');
	});

	it('keeps the original signature reachable only when a distinct Chinese label exists', () => {
		expect(hasTranslatedSignature('ET 信息 443 端口上的 HTTP 通信（POST）')).toBe(true);
		expect(hasTranslatedSignature('   ')).toBe(false);
		expect(hasTranslatedSignature(null)).toBe(false);

		expect(signatureOriginal('ET INFO HTTP traffic on port 443 (POST)', 'ET 信息 443 端口上的 HTTP 通信（POST）')).toBe(
			'ET INFO HTTP traffic on port 443 (POST)'
		);
		expect(signatureOriginal('ET INFO HTTP traffic on port 443 (POST)', null)).toBeNull();
		expect(signatureOriginal('ET INFO HTTP traffic on port 443 (POST)', '  ')).toBeNull();
		expect(signatureOriginal('Same text', 'Same text')).toBeNull();
		expect(signatureOriginal('', '中文标签')).toBeNull();
		expect(signatureOriginal(null, '中文标签')).toBeNull();
		expect(signatureOriginal('ThreatFox SSLBL URLhaus', '中文标签')).toBeNull();
		expect(signatureOriginal('规则签名', '中文标签')).toBeNull();
		expect(signatureOriginal('规则签名', null)).toBeNull();

		expect(signatureTitle('ET INFO HTTP traffic on port 443 (POST)', 'ET 信息 443 端口上的 HTTP 通信（POST）')).toBe(
			'ET 信息 443 端口上的 HTTP 通信（POST） · ET INFO HTTP traffic on port 443 (POST)'
		);
		expect(signatureTitle('Unknown Signature Probe', null)).toBe('Unknown Signature Probe');
		expect(signatureTitle(null, null)).toBe('规则签名');
	});

	it('sanitizes upstream brand names from customer-facing signature text', () => {
		expect(
			sanitizeSignatureText(
				'ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)'
			)
		).toBe('NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)');
		expect(
			sanitizeSignatureText('SSLBL: Malicious SSL certificate detected (Amadey C&C)')
		).toBe('Malicious SSL certificate detected (Amadey C&C)');
		expect(sanitizeSignatureText('URLhaus Known malware download URL detected (4238478)')).toBe(
			'Known malware download URL detected (4238478)'
		);
		expect(sanitizeSignatureText('Feodo Tracker C2 203.0.113.9 (online) Dridex')).toBe(
			'C2 203.0.113.9 (online) Dridex'
		);
		expect(sanitizeSignatureText('IPsum listed scanner or abusive host')).toBe(
			'listed scanner or abusive host'
		);
		expect(
			sanitizeSignatureText(
				'ET Open Emerging Threats abuse.ch abuse.ch/sslbl ET MALWARE Cobalt Strike'
			)
		).toBe('ET MALWARE Cobalt Strike');
		expect(sanitizeSignatureText('ET INFO HTTP traffic on port 443 (POST)')).toBe(
			'ET INFO HTTP traffic on port 443 (POST)'
		);
		expect(sanitizeSignatureText('MaxMind GeoLite2 DB-IP location data')).toBe(
			'地理位置数据 location data'
		);
		expect(sanitizeSignatureText('ThreatFox SSLBL URLhaus Feodo Tracker IPsum')).toBe('规则签名');
		expect(sanitizeSignatureText('   ')).toBe('规则签名');
		expect(sanitizeSignatureText(null)).toBe('规则签名');
		// Case-insensitive and whitespace-collapsing.
		expect(sanitizeSignatureText('  threatfox   unknown   action (domain) ')).toBe(
			'unknown action (domain)'
		);
		// Domains are removed as a unit (no orphan dots) and feed hostnames vanish.
		expect(sanitizeSignatureText('urlhaus.abuse.ch')).toBe('规则签名');
		expect(sanitizeSignatureText('sslbl.abuse.ch threat activity')).toBe('threat activity');
		expect(sanitizeSignatureText('see urlhaus.abuse.ch and sslbl.abuse.ch now')).toBe(
			'see and now'
		);
		expect(sanitizeSignatureText('see emergingthreats.net now')).toBe('see now');
		expect(sanitizeSignatureText('rules.emergingthreats.net')).toBe('规则签名');
		// Compact spellings without a space are removed too; ET prefixes stay.
		expect(sanitizeSignatureText('emergingthreats ET MALWARE Cobalt Strike')).toBe(
			'ET MALWARE Cobalt Strike'
		);
		expect(sanitizeSignatureText('feodotracker C2 203.0.113.9 (online) Dridex')).toBe(
			'C2 203.0.113.9 (online) Dridex'
		);
		// Lowercase `ipsum` is an upstream rule_source value and is cleaned,
		// while the ordinary English phrase "lorem ipsum" is untouched.
		expect(sanitizeSignatureText('lorem ipsum dolor sit amet')).toBe('lorem ipsum dolor sit amet');
		expect(sanitizeSignatureText('Lorem Ipsum Dolor')).toBe('Lorem Ipsum Dolor');
		expect(sanitizeSignatureText('source ipsum')).toBe('source');
		expect(sanitizeSignatureText('IPSUM listed scanner')).toBe('listed scanner');
		expect(sanitizeSignatureText('IPsum listed scanner')).toBe('listed scanner');
		expect(sanitizeSignatureText('ipsum listed scanner')).toBe('listed scanner');
		// Additional continuously updated feeds are debranded case-insensitively.
		expect(sanitizeSignatureText('PAW Patrules suspicious tool traffic')).toBe(
			'suspicious tool traffic'
		);
		expect(
			sanitizeSignatureText(
				'The Hunters Ledger OFFSEQ Mirage IPFire DBL julioliraup AntiPhishing activity'
			)
		).toBe('activity');
		expect(
			sanitizeSignatureText(
				'PAW Patrules The Hunters Ledger OFFSEQ Mirage IPFire DBL julioliraup AntiPhishing'
			)
		).toBe('规则签名');
		// URLs from the new feeds are removed as a unit.
		expect(sanitizeSignatureText('see https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz now')).toBe(
			'see now'
		);
		expect(
			sanitizeSignatureText(
				'https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz'
			)
		).toBe('规则签名');
		expect(sanitizeSignatureText('https://dbl.ipfire.org/lists/suricata.tar.gz')).toBe(
			'规则签名'
		);
	});

	it('redacts brand names in JSON/EVE previews without reformatting', () => {
		const rawJson = JSON.stringify(
			{
				event_type: 'alert',
				alert: {
					signature:
						'ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)',
					rule_source: 'abuse.ch/threatfox'
				},
				rule_source: 'et/open',
				source_url: 'https://urlhaus.abuse.ch/downloads/a',
				geo: 'MaxMind GeoLite2 DB-IP',
				note: 'keep   spacing'
			},
			null,
			2
		);
		const cleaned = redactUpstreamNames(rawJson);
		expect(cleaned).not.toMatch(
			/threatfox|sslbl|urlhaus|feodo|ipsum|abuse\.ch|et\/open|maxmind|geolite|db-?ip/i
		);
		expect(cleaned.split('\n')).toHaveLength(rawJson.split('\n').length);
		expect(cleaned).toContain('\n  "alert": {\n');
		const parsed = JSON.parse(cleaned) as {
			alert: { signature: string; rule_source: string };
			rule_source: string;
			note: string;
		};
		expect(parsed.alert.signature).toBe(
			'NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)'
		);
		expect(parsed.alert.rule_source).toBe('');
		expect(parsed.rule_source).toBe('');
		expect(parsed.note).toBe('keep   spacing');
		expect((JSON.parse(cleaned) as { source_url: string }).source_url).toBe('');

		// Real IPsum rule_source JSON value (lowercase) is cleaned; lorem ipsum
		// notes are preserved.
		const ipsumRaw = JSON.stringify(
			{
				alert: { signature: 'listed scanner or abusive host' },
				rule_source: 'ipsum',
				note: 'lorem ipsum keep'
			},
			null,
			2
		);
		const ipsumCleaned = redactUpstreamNames(ipsumRaw);
		expect(ipsumCleaned).not.toMatch(/"ipsum"|: "ipsum"/i);
		const ipsumParsed = JSON.parse(ipsumCleaned) as {
			rule_source: string;
			note: string;
		};
		expect(ipsumParsed.rule_source).toBe('');
		expect(ipsumParsed.note).toBe('lorem ipsum keep');
		expect(redactUpstreamNames('"rule_source": "ipsum"')).toBe('"rule_source": ""');
		expect(sanitizeSignatureText('emergingthreats.net rules')).toBe('rules');
		expect(sanitizeSignatureText('see https://urlhaus.abuse.ch/downloads/a now')).toBe(
			'see now'
		);

		const rawEve =
			'{"alert":{"signature":"SSLBL: Malicious SSL certificate detected (Amadey C&C)","rule_source":"abuse.ch/sslbl-cert"},"note":"keep   spaces"}';
		const cleanedEve = redactUpstreamNames(rawEve);
		expect(cleanedEve).not.toMatch(/sslbl|abuse\.ch/i);
		expect(cleanedEve).toContain('Malicious SSL certificate detected (Amadey C&C)');
		expect(cleanedEve).toContain('"note":"keep   spaces"');
		expect(cleanedEve).not.toContain('\n');
		expect(redactUpstreamNames('ET INFO HTTP traffic on port 443 (POST)')).toBe(
			'ET INFO HTTP traffic on port 443 (POST)'
		);

		const newBrandRaw = JSON.stringify(
			{
				alert: {
					signature:
						'PAW Patrules The Hunters Ledger OFFSEQ Mirage IPFire DBL julioliraup AntiPhishing',
					rule_source: 'the-hunters-ledger/open'
				},
				rule_source: 'pawpatrules',
				scanner_source: 'offseq/mirage',
				domain_source: 'ipfire/dbl',
				phishing_source: 'julioliraup/antiphishing',
				source_url: 'https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz',
				feed_url: 'https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules',
				mirror_url: 'https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz',
				blocklist_url: 'https://dbl.ipfire.org/lists/suricata.tar.gz',
				github_url:
					'https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz',
				note: 'keep   spacing'
			},
			null,
			2
		);
		expect(newBrandRaw).toContain('pawpatrules');
		const newBrandCleaned = redactUpstreamNames(newBrandRaw);
		expect(newBrandCleaned).not.toMatch(
			/pawpatrules|\bpaw\b|the-hunters-ledger|hunters-ledger|offseq|mirage|ipfire|\bdbl\b|julioliraup|antiphishing/i
		);
		expect(newBrandCleaned.split('\n')).toHaveLength(newBrandRaw.split('\n').length);
		expect((JSON.parse(newBrandCleaned) as { note: string }).note).toBe('keep   spacing');
	});

	it('never returns upstream brand names in labels, originals or titles', () => {
		const raw = 'ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)';
		const cleaned = 'NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 99%)';
		expect(signatureLabel(raw, null)).toBe(cleaned);
		expect(signatureLabel(raw, '恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）')).toBe(
			'恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）'
		);
		for (const text of [
			signatureLabel(raw, null),
			signatureOriginal(raw, '中文标签') ?? '',
			signatureTitle(raw, '中文标签')
		]) {
			expect(text).not.toMatch(/threatfox|sslbl|urlhaus|feodo|ipsum|abuse\.ch/i);
		}
		expect(signatureOriginal(raw, '中文标签')).toBe(cleaned);
		expect(signatureTitle(raw, '中文标签')).toBe(`中文标签 · ${cleaned}`);
		expect(signatureOriginal('SSLBL: Malicious SSL certificate detected (Amadey C&C)', null)).toBeNull();
		expect(signatureOriginal('   ', '中文标签')).toBeNull();
	});

	it('labels known MITRE tactics/techniques in Chinese and keeps the id · name shape', () => {
		expect(mitreTacticLabel('TA0011', 'Command and Control')).toBe('TA0011 · 命令与控制');
		expect(mitreTacticLabel('TA0043', '')).toBe('TA0043 · 侦察');
		expect(mitreTacticLabel('TA9999', 'Custom Tactic')).toBe('TA9999 · Custom Tactic');
		expect(mitreTacticLabel('', 'Custom Tactic')).toBe('Custom Tactic');
		expect(mitreTacticLabel('', '')).toBe('');

		expect(mitreTechniqueLabel('T1071', 'Application Layer Protocol')).toBe(
			'T1071 · 应用层协议'
		);
		expect(mitreTechniqueLabel('T1071.001', 'Web Protocols')).toBe('T1071.001 · Web 协议');
		expect(mitreTechniqueLabel('T1059', '')).toBe('T1059 · 命令与脚本解释器');
		expect(mitreTechniqueLabel('T9999', 'Custom Technique')).toBe('T9999 · Custom Technique');
		expect(mitreTechniqueLabel('', 'Custom Technique')).toBe('Custom Technique');
		expect(mitreTechniqueLabel(null, null)).toBe('');
	});

	it('maps successful triage notices without duplicating the 已 prefix', () => {
		expect(triageNoticeLabel('acknowledged')).toBe('已确认');
		expect(triageNoticeLabel('closed')).toBe('已关闭');
		expect(triageNoticeLabel('false_positive')).toBe('已标记为误报');
		expect(triageNoticeLabel('open')).toBe('已重新打开');
	});

	it('keeps the drawer action button labels unchanged', () => {
		expect(statusActionLabel('acknowledged')).toBe('已确认');
		expect(statusActionLabel('closed')).toBe('已关闭');
		expect(statusActionLabel('false_positive')).toBe('标记为误报');
		expect(statusActionLabel('open')).toBe('重新打开');
	});

	it('resolves row triage status with local cache first, then persisted list status, then open', () => {
		expect(resolveTriageStatus('acknowledged', 'closed')).toBe('acknowledged');
		expect(resolveTriageStatus('closed', undefined)).toBe('closed');
		expect(resolveTriageStatus(undefined, 'false_positive')).toBe('false_positive');
		expect(resolveTriageStatus(null, null)).toBe('open');
		expect(resolveTriageStatus(undefined, undefined)).toBe('open');
		expect(resolveTriageStatus('open', 'acknowledged')).toBe('open');
		expect(resolveTriageStatus('unknown', 'closed')).toBe('open');
	});

	it('renders alert counts and an em dash when the count is missing', () => {
		expect(alertCountLabel(2)).toBe('2');
		expect(alertCountLabel(0)).toBe('0');
		expect(alertCountLabel(1234)).toBe('1234');
		expect(alertCountLabel(null)).toBe('—');
		expect(alertCountLabel(undefined)).toBe('—');
		expect(alertCountLabel(Number.NaN)).toBe('—');
	});

	it('formats byte sizes', () => {
		expect(formatBytes(512)).toBe('512 B');
		expect(formatBytes(2048)).toBe('2.0 KiB');
	});

	it('keeps every digit of a decimal string flow id', () => {
		expect(formatFlowId('1234567890123456789')).toBe('1234567890123456789');
		expect(formatFlowId('18446744073709551615')).toBe('18446744073709551615');
		expect(formatFlowId('')).toBe('—');
		expect(formatFlowId(null)).toBe('—');
	});

	it('shortens long flow ids only for dense cards', () => {
		expect(formatShortFlowId('1234567890123456789')).toBe('1234…6789');
		expect(formatShortFlowId('123456789012')).toBe('123456789012');
		expect(formatShortFlowId('')).toBe('—');
		expect(formatShortFlowId(null)).toBe('—');
	});
});
