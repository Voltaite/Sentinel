import { describe, expect, it } from 'vitest';

import { alertKey, eventTypeLabel, formatBytes, formatFlowId, triageStatusMeta } from './format';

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
