import { describe, expect, it } from 'vitest';

import { contrastRatio, parseHexColor } from './contrast';
import { DARK_PALETTE, LIGHT_PALETTE, chartPalette, type ThemePalette } from './palette';

function allHexValues(palette: ThemePalette): string[] {
	return [
		palette.canvas,
		palette.surface,
		palette.text,
		palette.axisLabel,
		palette.axisLine,
		palette.gridLine,
		palette.tooltipBg,
		palette.tooltipBorder,
		palette.tooltipText,
		...palette.eventType,
		palette.sankey.source,
		palette.sankey.eventType,
		palette.sankey.target,
		palette.sankey.assetGroup,
		palette.sankey.fallback,
		palette.sankey.ungrouped,
		palette.sankey.nodeBorder,
		palette.sankey.label,
		palette.trend,
		palette.high,
		...Object.values(palette.status),
		...Object.values(palette.severity),
		...Object.values(palette.terminal)
	];
}

describe('chartPalette', () => {
	it('defaults to the dark palette and exposes distinct light/dark palettes', () => {
		expect(chartPalette()).toBe(DARK_PALETTE);
		expect(chartPalette('dark')).toBe(DARK_PALETTE);
		expect(chartPalette('light')).toBe(LIGHT_PALETTE);
		expect(DARK_PALETTE.theme).toBe('dark');
		expect(LIGHT_PALETTE.theme).toBe('light');
		expect(DARK_PALETTE.eventType).not.toEqual(LIGHT_PALETTE.eventType);
	});

	it('only contains valid hex colors', () => {
		for (const palette of [LIGHT_PALETTE, DARK_PALETTE]) {
			for (const value of allHexValues(palette)) {
				expect(parseHexColor(value), `${palette.theme}: ${value}`).not.toBeNull();
			}
		}
	});

	it('keeps ten distinct event colors and all status/severity keys', () => {
		for (const palette of [LIGHT_PALETTE, DARK_PALETTE]) {
			expect(palette.eventType).toHaveLength(10);
			expect(new Set(palette.eventType).size).toBe(10);
			expect(Object.keys(palette.status).sort()).toEqual([
				'acknowledged',
				'closed',
				'false_positive',
				'open'
			]);
			expect(Object.keys(palette.severity).sort()).toEqual(['1', '2', '3', '4']);
		}
	});

	it('keeps chart and terminal colors readable on their backgrounds', () => {
		for (const palette of [LIGHT_PALETTE, DARK_PALETTE]) {
			for (const color of palette.eventType) {
				expect(
					contrastRatio(color, palette.surface),
					`${palette.theme} event color ${color}`
				).toBeGreaterThanOrEqual(3);
			}
			expect(contrastRatio(palette.trend, palette.surface)).toBeGreaterThanOrEqual(3);
			expect(contrastRatio(palette.high, palette.surface)).toBeGreaterThanOrEqual(3);
			for (const color of Object.values(palette.severity)) {
				expect(contrastRatio(color, palette.surface)).toBeGreaterThanOrEqual(3);
			}
			for (const color of Object.values(palette.status)) {
				expect(contrastRatio(color, palette.surface)).toBeGreaterThanOrEqual(3);
			}
			for (const color of [palette.text, palette.axisLabel, palette.tooltipText]) {
				expect(contrastRatio(color, palette.tooltipBg)).toBeGreaterThanOrEqual(4.5);
			}
			for (const color of [
				palette.terminal.ink,
				palette.terminal.muted,
				palette.terminal.accent,
				palette.terminal.warn,
				palette.terminal.danger
			]) {
				expect(contrastRatio(color, palette.terminal.background)).toBeGreaterThanOrEqual(4.5);
			}
		}
	});
});
