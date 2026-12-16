import { describe, expect, it } from 'vitest';

import { formatNumber, formatTimestamp } from './format';

describe('formatNumber', () => {
	it('adds thousands separators', () => {
		expect(formatNumber(1234567)).toBe('1,234,567');
	});

	it('keeps small numbers unchanged', () => {
		expect(formatNumber(42)).toBe('42');
	});
});

describe('formatTimestamp', () => {
	it('renders an ISO timestamp in UTC', () => {
		expect(formatTimestamp('2026-12-14T03:04:05.000Z')).toBe('2026-12-14 03:04:05 UTC');
	});

	it('drops any number of fractional digits', () => {
		expect(formatTimestamp('2026-12-14T03:04:05.123456Z')).toBe('2026-12-14 03:04:05 UTC');
		expect(formatTimestamp('2026-12-14T03:04:05.1Z')).toBe('2026-12-14 03:04:05 UTC');
	});

	it('returns an em dash for empty or unparseable input', () => {
		expect(formatTimestamp('not-a-timestamp')).toBe('—');
		expect(formatTimestamp('')).toBe('—');
	});
});
