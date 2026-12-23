import { describe, expect, it } from 'vitest';

import {
	formatBeijingClock,
	formatBeijingDate,
	formatBeijingDateTime,
	formatBeijingShortTime,
	screenSignatureText,
	screenTypeLabel,
	severityText
} from './format';

describe('Beijing time formatting', () => {
	it('formats wall-clock values independent of the host timezone', () => {
		expect(formatBeijingClock(new Date('2026-12-20T01:31:42Z'))).toBe('09:31:42');
		expect(formatBeijingClock(Date.UTC(2026, 11, 20, 16, 0, 0))).toBe('00:00:00');
		expect(formatBeijingDate(new Date('2026-12-20T01:31:42Z'))).toBe('2026-12-20');
		expect(formatBeijingDate(Date.UTC(2026, 11, 20, 16, 0, 0))).toBe('2026-12-21');
		expect(formatBeijingDateTime('2026-12-20T01:31:42Z')).toBe('12-20 09:31:42');
		expect(formatBeijingShortTime('2026-12-20T01:31:42Z')).toBe('09:31:42');
	});

	it('rolls over day, month and year boundaries at Beijing midnight', () => {
		expect(formatBeijingDateTime('2026-12-15T16:00:00Z')).toBe('12-16 00:00:00');
		expect(formatBeijingDateTime('2026-12-31T16:00:05Z')).toBe('01-01 00:00:05');
		expect(formatBeijingDate(new Date('2026-12-31T16:00:00Z'))).toBe('2027-01-01');
		expect(formatBeijingShortTime('2026-12-31T16:00:05Z')).toBe('00:00:05');
	});

	it('accepts epoch milliseconds and microsecond ISO input', () => {
		const ms = Date.parse('2026-12-14T03:04:05.123Z');
		expect(formatBeijingDateTime(ms)).toBe('12-14 11:04:05');
		expect(formatBeijingShortTime(ms)).toBe('11:04:05');
		expect(formatBeijingDateTime('2026-12-14T03:04:05.123456Z')).toBe('12-14 11:04:05');
		expect(formatBeijingClock(ms)).toBe('11:04:05');
	});

	it('returns -- for invalid input', () => {
		expect(formatBeijingClock(new Date('invalid'))).toBe('--');
		expect(formatBeijingClock(Number.NaN)).toBe('--');
		expect(formatBeijingDate(new Date(Number.NaN))).toBe('--');
		expect(formatBeijingDateTime('not-a-date')).toBe('--');
		expect(formatBeijingDateTime('')).toBe('--');
		expect(formatBeijingShortTime('bad')).toBe('--');
		expect(formatBeijingShortTime(Number.POSITIVE_INFINITY)).toBe('--');
	});
});

describe('severityText', () => {
	it('maps severities to the overview copy', () => {
		expect(severityText(1)).toBe('高危');
		expect(severityText(2)).toBe('中危');
		expect(severityText(3)).toBe('低危');
		expect(severityText(4)).toBe('信息');
	});

	it('falls back to 未知 for unknown or non-integer values', () => {
		expect(severityText(0)).toBe('未知');
		expect(severityText(5)).toBe('未知');
		expect(severityText(-1)).toBe('未知');
		expect(severityText(1.5)).toBe('未知');
		expect(severityText(Number.NaN)).toBe('未知');
	});
});

describe('screenSignatureText', () => {
	it('prefers the Chinese label and removes upstream brands from it', () => {
		expect(screenSignatureText({ signatureZh: 'Web 应用 SQL 注入尝试' })).toBe(
			'Web 应用 SQL 注入尝试'
		);
		expect(screenSignatureText({ signatureZh: 'Suricata Web 应用攻击' })).toBe('Web 应用攻击');
	});

	it('falls back to the debranded English signature', () => {
		const text = screenSignatureText({
			signature: 'Emerging Threats emerging threats malware host',
			signatureZh: null
		});
		expect(text).toBe('malware host');
		expect(screenSignatureText({ signature: 'abuse.ch botnet' })).toBe('botnet');
	});

	it('uses a neutral label for blank or brand-only signatures', () => {
		expect(screenSignatureText({})).toBe('规则签名');
		expect(screenSignatureText({ signature: '   ', signatureZh: '  ' })).toBe('规则签名');
		expect(screenSignatureText({ signature: 'Suricata' })).toBe('规则签名');
	});
});

describe('screenTypeLabel', () => {
	it('prioritises category_zh, then signature, then event_type', () => {
		expect(
			screenTypeLabel({
				categoryZh: 'Web 应用攻击',
				signatureZh: 'SSH 密码暴力破解尝试',
				eventType: 'brute_force'
			})
		).toBe('Web 应用攻击');
		expect(
			screenTypeLabel({
				categoryZh: '',
				signatureZh: 'SSH 密码暴力破解尝试',
				eventType: 'brute_force'
			})
		).toBe('SSH 密码暴力破解尝试');
		expect(screenTypeLabel({ eventType: 'scan_probe' })).toBe('扫描探测');
		expect(screenTypeLabel({})).toBe('未分类');
	});
});
