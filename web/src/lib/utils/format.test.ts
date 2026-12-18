import { afterEach, describe, expect, it } from 'vitest';

import {
	formatNumber,
	formatShanghai,
	formatShanghaiDateTimeLocal,
	formatShanghaiTimeParts,
	formatTimestamp,
	parseShanghaiDateTimeLocal
} from './format';

describe('formatNumber', () => {
	it('adds thousands separators', () => {
		expect(formatNumber(1234567)).toBe('1,234,567');
	});

	it('keeps small numbers unchanged', () => {
		expect(formatNumber(42)).toBe('42');
	});
});

describe('formatTimestamp / formatShanghai', () => {
	it('renders an ISO timestamp in Beijing time without a UTC suffix', () => {
		expect(formatTimestamp('2026-12-14T03:04:05.000Z')).toBe('2026-12-14 11:04:05');
		expect(formatShanghai('2026-12-14T03:04:05.000Z')).toBe('2026-12-14 11:04:05');
	});

	it('drops any number of fractional digits', () => {
		expect(formatTimestamp('2026-12-14T03:04:05.123456Z')).toBe('2026-12-14 11:04:05');
		expect(formatTimestamp('2026-12-14T03:04:05.1Z')).toBe('2026-12-14 11:04:05');
	});

	it('rolls over day, month and year boundaries in Beijing time', () => {
		expect(formatTimestamp('2026-12-14T16:30:00Z')).toBe('2026-12-15 00:30:00');
		expect(formatTimestamp('2026-12-31T16:00:00Z')).toBe('2027-01-01 00:00:00');
		expect(formatTimestamp('2026-02-28T16:00:00Z')).toBe('2026-03-01 00:00:00');
	});

	it('ignores other timezones DST transition instants', () => {
		// America/New_York springs forward at 2026-03-08T07:00Z and falls back
		// at 2026-11-01T06:00Z; Beijing stays UTC+8.
		expect(formatTimestamp('2026-03-08T06:30:00Z')).toBe('2026-03-08 14:30:00');
		expect(formatTimestamp('2026-03-08T07:30:00Z')).toBe('2026-03-08 15:30:00');
		expect(formatTimestamp('2026-11-01T05:30:00Z')).toBe('2026-11-01 13:30:00');
		expect(formatTimestamp('2026-11-01T06:30:00Z')).toBe('2026-11-01 14:30:00');
	});

	it('returns an em dash for empty or unparseable input', () => {
		expect(formatTimestamp('not-a-timestamp')).toBe('—');
		expect(formatTimestamp('')).toBe('—');
		expect(formatShanghai(null)).toBe('—');
		expect(formatShanghai(undefined)).toBe('—');
	});

	it('rejects strings without an explicit timezone and accepts UTC/offset strings', () => {
		expect(formatTimestamp('2026-12-16T11:04:05')).toBe('—');
		expect(formatTimestamp('2026-12-16 11:04:05')).toBe('—');
		expect(formatTimestamp('2026-12-16')).toBe('—');
		expect(formatTimestamp('2026-12-16T11:04:05+0800')).toBe('—');
		expect(formatShanghai('2026-12-16T11:04:05')).toBe('—');
		expect(formatTimestamp('2026-12-16T11:04:05+08:00')).toBe('2026-12-16 11:04:05');
		expect(formatTimestamp('2026-12-16T11:04:05-05:00')).toBe('2026-12-17 00:04:05');
	});
});

describe('formatShanghaiTimeParts', () => {
	it('returns zero-padded Beijing wall-clock parts', () => {
		expect(formatShanghaiTimeParts('2026-12-16T03:04:05.123456Z')).toEqual({
			year: '2026',
			month: '12',
			day: '16',
			hour: '11',
			minute: '04',
			second: '05'
		});
		expect(formatShanghaiTimeParts('2026-12-31T16:00:00Z')).toEqual({
			year: '2027',
			month: '01',
			day: '01',
			hour: '00',
			minute: '00',
			second: '00'
		});
	});

	it('returns null for invalid or timezone-less input', () => {
		expect(formatShanghaiTimeParts('bad')).toBeNull();
		expect(formatShanghaiTimeParts('')).toBeNull();
		expect(formatShanghaiTimeParts(null)).toBeNull();
		expect(formatShanghaiTimeParts('2026-12-16T11:04:05')).toBeNull();
		expect(formatShanghaiTimeParts('2026-12-16T11:04:05+08:00')).toEqual({
			year: '2026',
			month: '12',
			day: '16',
			hour: '11',
			minute: '04',
			second: '05'
		});
	});

	it('always uses h23 at Beijing midnight across day/month/year boundaries', () => {
		for (const iso of [
			'2026-12-15T16:00:00Z',
			'2026-12-31T16:00:00Z',
			'2026-02-28T16:00:00Z'
		]) {
			const parts = formatShanghaiTimeParts(iso);
			expect(parts?.hour).toBe('00');
			expect(parts?.minute).toBe('00');
			expect(parts?.second).toBe('00');
		}
	});

	it('does not depend on getUTC*/get* host helpers', () => {
		// Midnight Beijing is previous-day 16:00 UTC; parts must use Asia/Shanghai.
		expect(formatShanghaiTimeParts('2026-12-15T16:00:00Z')).toMatchObject({
			year: '2026',
			month: '12',
			day: '16',
			hour: '00',
			minute: '00',
			second: '00'
		});
	});
});

describe('datetime-local conversion in Beijing time', () => {
	it('formats instants as naive YYYY-MM-DDTHH:mm:ss in Beijing time', () => {
		expect(formatShanghaiDateTimeLocal('2026-12-16T03:04:05.000Z')).toBe('2026-12-16T11:04:05');
		expect(formatShanghaiDateTimeLocal('2026-12-31T16:00:00Z')).toBe('2027-01-01T00:00:00');
		expect(formatShanghaiDateTimeLocal('bad')).toBe('');
		expect(formatShanghaiDateTimeLocal('')).toBe('');
	});

	it('parses naive values as Asia/Shanghai and yields the UTC instant', () => {
		const parsed = parseShanghaiDateTimeLocal('2026-12-16T11:04:05');
		expect(parsed?.toISOString()).toBe('2026-12-16T03:04:05.000Z');
		expect(parseShanghaiDateTimeLocal('2026-12-16T00:00')?.toISOString()).toBe(
			'2026-12-15T16:00:00.000Z'
		);
		expect(parseShanghaiDateTimeLocal('2026-12-31T23:59:59')?.toISOString()).toBe(
			'2026-12-31T15:59:59.000Z'
		);
		expect(parseShanghaiDateTimeLocal('2024-02-29T00:00:00')?.toISOString()).toBe(
			'2024-02-28T16:00:00.000Z'
		);
	});

	it('rejects malformed values and impossible calendar dates', () => {
		expect(parseShanghaiDateTimeLocal('bad')).toBeNull();
		expect(parseShanghaiDateTimeLocal('')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-02-30T00:00:00')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-02-29T00:00:00')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-13-01T00:00:00')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-12-16T24:00:00')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-12-16T12:60:00')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-12-16T12:00:60')).toBeNull();
		expect(parseShanghaiDateTimeLocal('2026-12-16')).toBeNull();
	});
});

describe('timezone independence', () => {
	const originalTz = process.env.TZ;

	afterEach(() => {
		if (originalTz === undefined) {
			delete process.env.TZ;
		} else {
			process.env.TZ = originalTz;
		}
	});

	const hostOffsets: Record<string, number> = {
		UTC: 0,
		'America/New_York': 300,
		'Asia/Tokyo': -540
	};

	const instants = [
		'2026-12-14T03:04:05.000Z',
		'2026-12-14T16:30:00Z',
		'2026-12-31T16:00:00Z',
		'2026-03-08T07:30:00Z',
		'2026-11-01T06:30:00Z'
	];

	for (const tz of ['UTC', 'America/New_York', 'Asia/Tokyo']) {
		it(`produces identical Beijing-time output under TZ=${tz}`, () => {
			process.env.TZ = 'UTC';
			const utcOffset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
			expect(utcOffset).toBe(0);
			process.env.TZ = tz;
			// Prove the runtime actually applies the TZ switch before testing output.
			const offset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
			expect(offset).toBe(hostOffsets[tz]);
			if (tz !== 'UTC') expect(offset).not.toBe(utcOffset);

			expect(instants.map(formatTimestamp)).toEqual([
				'2026-12-14 11:04:05',
				'2026-12-15 00:30:00',
				'2027-01-01 00:00:00',
				'2026-03-08 15:30:00',
				'2026-11-01 14:30:00'
			]);
			expect(formatShanghaiDateTimeLocal('2026-12-16T03:04:05.000Z')).toBe(
				'2026-12-16T11:04:05'
			);
			expect(parseShanghaiDateTimeLocal('2026-12-16T11:04:05')?.toISOString()).toBe(
				'2026-12-16T03:04:05.000Z'
			);
			// Timezone-less input is rejected identically rather than drifting with TZ.
			expect(formatTimestamp('2026-12-16T11:04:05')).toBe('—');
			expect(formatShanghaiTimeParts('2026-12-16T11:04:05')).toBeNull();
			expect(formatShanghaiDateTimeLocal('2026-12-16T11:04:05')).toBe('');
		});
	}
});
