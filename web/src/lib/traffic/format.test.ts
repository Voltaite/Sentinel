import { describe, expect, it } from 'vitest';

import type { EventItem } from '../api/client';
import { eventNameValue, trafficProtocolLabel } from './format';

function event(overrides: Partial<EventItem>): EventItem {
	return { ...overrides } as EventItem;
}

describe('trafficProtocolLabel', () => {
	it('maps sentinel protocol values and keeps normal pairs readable', () => {
		expect(trafficProtocolLabel({ proto: 'ip', app_proto: '' })).toBe('IP');
		expect(trafficProtocolLabel({ proto: 'other', app_proto: '' })).toBe('其他');
		expect(trafficProtocolLabel({ proto: 'unknown', app_proto: '' })).toBe('未知');
		expect(trafficProtocolLabel({ proto: '', app_proto: '' })).toBe('—');
		expect(trafficProtocolLabel({ proto: 'TCP', app_proto: 'http' })).toBe('TCP/http');
	});
});

describe('eventNameValue', () => {
	it('shows an em dash when TLS SNI is empty', () => {
		const value = eventNameValue('tls', event({ sni: '', tls_version: '', ja3: '', ja4: '' }));
		expect(value.label).toBe('SNI');
		expect(value.value).toBe('—');
		expect(value.detail).toBe('—');
	});

	it('keeps a non-empty TLS SNI', () => {
		const value = eventNameValue(
			'tls',
			event({ sni: 'repro.example.test', tls_version: 'TLSv1.3', ja4: 'abc' })
		);
		expect(value.value).toBe('repro.example.test');
		expect(value.detail).toBe('TLSv1.3 · JA4 abc');
	});
});
