import { describe, expect, it } from 'vitest';

import { COUNTRY_GEO } from '../geo/countries';
import { countryGeo, countryNameZh } from './geo';

describe('COUNTRY_GEO table', () => {
	it('contains exactly 250 unique valid two-letter codes', () => {
		const codes = Object.keys(COUNTRY_GEO);
		expect(codes.length).toBe(250);
		expect(new Set(codes).size).toBe(codes.length);
		for (const code of codes) {
			expect(code).toMatch(/^[A-Z]{2}$/);
			const entry = COUNTRY_GEO[code];
			expect(entry.code).toBe(code);
			expect(entry.nameZh.trim().length).toBeGreaterThan(0);
			expect(Number.isFinite(entry.lat)).toBe(true);
			expect(Number.isFinite(entry.lng)).toBe(true);
			expect(entry.lat).toBeGreaterThanOrEqual(-90);
			expect(entry.lat).toBeLessThanOrEqual(90);
			expect(entry.lng).toBeGreaterThanOrEqual(-180);
			expect(entry.lng).toBeLessThanOrEqual(180);
		}
	});

	it('covers common attack and target countries with natural Chinese names', () => {
		const expected: Record<string, string> = {
			US: '美国',
			CN: '中国',
			DE: '德国',
			RU: '俄罗斯',
			IR: '伊朗',
			KP: '朝鲜',
			KR: '韩国',
			IN: '印度',
			BR: '巴西',
			JP: '日本',
			UA: '乌克兰',
			SG: '新加坡',
			TR: '土耳其',
			VN: '越南',
			TW: '台湾',
			HK: '香港'
		};
		for (const [code, nameZh] of Object.entries(expected)) {
			expect(countryNameZh(code)).toBe(nameZh);
			expect(COUNTRY_GEO[code]?.nameZh).toBe(nameZh);
		}
	});

	it('covers the key ISO set with expected Chinese names and coordinates', () => {
		const expected: Record<string, { nameZh: string; lat: number; lng: number }> = {
			US: { nameZh: '美国', lat: 39.5385, lng: -97.4826 },
			CN: { nameZh: '中国', lat: 32.4982, lng: 106.3373 },
			RU: { nameZh: '俄罗斯', lat: 58.2494, lng: 44.6865 },
			DE: { nameZh: '德国', lat: 50.9617, lng: 9.6783 },
			GB: { nameZh: '英国', lat: 54.4027, lng: -2.1163 },
			FR: { nameZh: '法国', lat: 46.6961, lng: 2.5523 },
			JP: { nameZh: '日本', lat: 36.1425, lng: 138.4422 },
			KR: { nameZh: '韩国', lat: 36.3849, lng: 128.1295 },
			IR: { nameZh: '伊朗', lat: 32.1662, lng: 54.9315 },
			KP: { nameZh: '朝鲜', lat: 39.8853, lng: 126.4445 },
			XK: { nameZh: '科索沃', lat: 42.5936, lng: 20.8607 }
		};
		for (const [code, expectedEntry] of Object.entries(expected)) {
			const entry = COUNTRY_GEO[code];
			expect(entry, `${code} should exist in COUNTRY_GEO`).toBeDefined();
			expect(entry.code).toBe(code);
			expect(entry.nameZh).toBe(expectedEntry.nameZh);
			expect(entry.lat).toBeCloseTo(expectedEntry.lat, 3);
			expect(entry.lng).toBeCloseTo(expectedEntry.lng, 3);
		}
		const br = COUNTRY_GEO.BR;
		expect(br).toBeDefined();
		expect(br.lat).toBeGreaterThan(-35);
		expect(br.lat).toBeLessThan(5);
		expect(br.lng).toBeGreaterThan(-75);
		expect(br.lng).toBeLessThan(-35);
	});

	it('keeps manually supplemented codes and Natural Earth extras', () => {
		for (const code of ['BQ', 'BV', 'CC', 'CX', 'GF', 'GP', 'MQ', 'RE', 'SJ', 'TK', 'YT', 'XK']) {
			expect(COUNTRY_GEO[code]).toBeDefined();
		}
	});
});

describe('countryGeo and countryNameZh', () => {
	it('trims and uppercases valid codes', () => {
		expect(countryGeo(' us ')?.code).toBe('US');
		expect(countryGeo('cn')?.nameZh).toBe('中国');
		expect(countryGeo('tw')?.lng).toBeCloseTo(120.8682, 3);
		expect(countryNameZh('ru')).toBe('俄罗斯');
		expect(countryNameZh(' Us ')).toBe('美国');
	});

	it('returns undefined for blank, invalid and placeholder values', () => {
		for (const value of ['', '   ', null, undefined, '-99', 'ZZ', 'USA', 'CN-TW', '00']) {
			expect(countryGeo(value)).toBeUndefined();
		}
	});

	it('falls back to the normalized code or 未知 for names', () => {
		expect(countryNameZh('')).toBe('未知');
		expect(countryNameZh('  ')).toBe('未知');
		expect(countryNameZh(null)).toBe('未知');
		expect(countryNameZh(undefined)).toBe('未知');
		expect(countryNameZh('zz')).toBe('ZZ');
		expect(countryNameZh('-99')).toBe('-99');
	});
});
