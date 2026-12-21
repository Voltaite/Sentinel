import { describe, expect, it } from 'vitest';

import {
	actionLabel,
	alertCountLabel,
	alertKey,
	categoryLabel,
	eventTypeLabel,
	formatBytes,
	formatFlowId,
	mitreTacticLabel,
	mitreTechniqueLabel,
	pcapRefStatusLabel,
	resolveTriageStatus,
	ruleDirectionLabel,
	severityBadge,
	signatureLabel,
	statusActionLabel,
	TRIAGE_STATUS_COLORS,
	triageNoticeLabel,
	triageStatusMeta
} from './format';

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

describe('presentation helpers', () => {
	it('maps triage statuses and event types to Chinese labels', () => {
		expect(triageStatusMeta('open').label).toBe('待处理');
		expect(triageStatusMeta('acknowledged').label).toBe('已确认');
		expect(triageStatusMeta('closed').label).toBe('已关闭');
		expect(triageStatusMeta('false_positive').label).toBe('误报');
		expect(eventTypeLabel('scan_probe')).toBe('扫描探测');
		expect(eventTypeLabel('custom_type')).toBe('custom_type');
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
			'已生成，可在下方抓包取证中下载'
		);
		expect(pcapRefStatusLabel('capture/2026/101.pcap.zst')).not.toContain('capture');
		expect(pcapRefStatusLabel('')).toBe('—');
		expect(pcapRefStatusLabel(null)).toBe('—');
		expect(pcapRefStatusLabel('   ')).toBe('—');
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

	it('prefers Chinese signature/category labels and falls back to the raw value', () => {
		expect(signatureLabel('E2E High Severity Exploit', 'E2E 高危漏洞利用')).toBe(
			'E2E 高危漏洞利用'
		);
		expect(signatureLabel('E2E High Severity Exploit', null)).toBe('E2E High Severity Exploit');
		expect(signatureLabel('E2E High Severity Exploit', '')).toBe('E2E High Severity Exploit');
		expect(signatureLabel('E2E High Severity Exploit', '   ')).toBe('E2E High Severity Exploit');
		expect(signatureLabel('', null)).toBe('');
		expect(signatureLabel(null, null)).toBe('');

		expect(categoryLabel('Attempted Administrator Privilege Gain', '尝试获取管理员权限')).toBe(
			'尝试获取管理员权限'
		);
		expect(categoryLabel('Custom Category', null)).toBe('Custom Category');
		expect(categoryLabel('Custom Category', ' ')).toBe('Custom Category');
		expect(categoryLabel('', null)).toBe('');
		expect(categoryLabel(null, undefined)).toBe('');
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
});
