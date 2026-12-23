import { describe, expect, it } from 'vitest';

import type { EventItem } from '../api/client';
import { eventNameValue } from './format';

function event(overrides: Partial<EventItem>): EventItem {
	return { ...overrides } as EventItem;
}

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
