import { describe, expect, it } from 'vitest';

import {
	DEFAULT_OVERVIEW_WINDOW,
	isOverviewWindow,
	parseOverviewWindow,
	serializeOverviewWindow
} from './window';

describe('overview window parameter', () => {
	it('parses the three presets and defaults to 24h', () => {
		expect(DEFAULT_OVERVIEW_WINDOW).toBe('24h');
		expect(parseOverviewWindow('1h')).toBe('1h');
		expect(parseOverviewWindow('24h')).toBe('24h');
		expect(parseOverviewWindow('7d')).toBe('7d');
		expect(parseOverviewWindow(' 7D ')).toBe('7d');
	});

	it('falls back to 24h for missing, empty or unknown values', () => {
		expect(parseOverviewWindow(null)).toBe('24h');
		expect(parseOverviewWindow(undefined)).toBe('24h');
		expect(parseOverviewWindow('')).toBe('24h');
		expect(parseOverviewWindow('30d')).toBe('24h');
		expect(parseOverviewWindow('1')).toBe('24h');
	});

	it('omits the default 24h when serializing and keeps 1h/7d', () => {
		expect(serializeOverviewWindow('24h')).toBeNull();
		expect(serializeOverviewWindow('1h')).toBe('1h');
		expect(serializeOverviewWindow('7d')).toBe('7d');
		expect(serializeOverviewWindow('bogus')).toBeNull();
		expect(serializeOverviewWindow(null)).toBeNull();
	});

	it('guards the preset union', () => {
		expect(isOverviewWindow('1h')).toBe(true);
		expect(isOverviewWindow('24h')).toBe(true);
		expect(isOverviewWindow('7d')).toBe(true);
		expect(isOverviewWindow('30d')).toBe(false);
		expect(isOverviewWindow(null)).toBe(false);
	});
});
