import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { contrastRatio } from './contrast';
import { chartPalette, type ThemePalette } from './palette';

function readWebFile(relativePath: string): string {
	const candidates = [
		resolve(process.cwd(), relativePath),
		resolve(process.cwd(), 'web', relativePath)
	];
	for (const candidate of candidates) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

function extractBlock(css: string, marker: string): string {
	const start = css.indexOf(marker);
	if (start < 0) throw new Error(`Missing block marker: ${marker}`);
	const open = css.indexOf('{', start + marker.length - 1);
	if (open < 0) throw new Error(`Missing opening brace: ${marker}`);
	let depth = 0;
	for (let index = open; index < css.length; index += 1) {
		const char = css[index];
		if (char === '{') depth += 1;
		else if (char === '}') {
			depth -= 1;
			if (depth === 0) return css.slice(open + 1, index);
		}
	}
	throw new Error(`Unclosed block: ${marker}`);
}

function parseCustomProperties(block: string): Record<string, string> {
	const values: Record<string, string> = {};
	for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
		values[match[1]] = match[2].trim();
	}
	return values;
}

const css = readWebFile('src/app.css');
const appHtml = readWebFile('src/app.html');
const themeBlock = extractBlock(css, '@theme static {');
const darkBlock = extractBlock(css, ":root[data-theme='dark'] {");
const lightTokens = parseCustomProperties(themeBlock);
const darkOverrides = parseCustomProperties(darkBlock);
const darkTokens: Record<string, string> = { ...lightTokens, ...darkOverrides };

function color(tokens: Record<string, string>, name: string): string {
	const value = tokens[`--color-${name}`];
	if (!value) throw new Error(`Missing --color-${name}`);
	return value;
}

function ratio(tokens: Record<string, string>, foreground: string, background: string): number {
	return contrastRatio(color(tokens, foreground), color(tokens, background));
}

const SEMANTIC_TOKENS = [
	'topbar',
	'topbar-line',
	'topbar-ink',
	'topbar-muted',
	'topbar-accent',
	'topbar-field',
	'topbar-field-line',
	'canvas',
	'surface',
	'sunken',
	'surface-2',
	'line',
	'line-strong',
	'hairline',
	'grid',
	'row-hover',
	'ink',
	'ink-2',
	'ink-3',
	'ink-4',
	'primary',
	'primary-hover',
	'primary-tint',
	'primary-line',
	'on-primary',
	'link',
	'link-hover',
	'link-tint',
	'link-line',
	'ok',
	'ok-bg',
	'ok-line',
	'warn',
	'warn-bg',
	'warn-line',
	'danger',
	'danger-hover',
	'danger-hover-bg',
	'danger-bg',
	'danger-line',
	'sev1',
	'sev1-signal',
	'sev1-bg',
	'sev1-line',
	'sev2',
	'sev2-signal',
	'sev2-bg',
	'sev2-line',
	'sev3',
	'sev3-signal',
	'sev3-bg',
	'sev3-line',
	'sev4',
	'sev4-signal',
	'sev4-bg',
	'sev4-line',
	'st-open',
	'st-ack',
	'st-closed',
	'st-fp',
	'chart-1',
	'chart-2',
	'chart-3',
	'chart-4',
	'chart-5',
	'chart-6',
	'chart-7',
	'chart-8',
	'chart-9',
	'chart-10',
	'chart-trend',
	'signal',
	'signal-cyan',
	'signal-amber',
	'sankey-source',
	'sankey-event',
	'sankey-target',
	'sankey-group',
	'overlay',
	'term-bg',
	'term-surface',
	'term-line',
	'term-ink',
	'term-muted',
	'term-accent',
	'term-warn',
	'term-danger'
];

describe('app.css theme tokens', () => {
	it('keeps the light palette tokens (including the light topbar) aligned with app.css', () => {
		const expectedLight: Record<string, string> = {
			topbar: '#f8fafc',
			'topbar-line': '#cbd6e0',
			'topbar-ink': '#0c1720',
			'topbar-muted': '#4b5c69',
			'topbar-accent': '#0b6e4f',
			'topbar-field': '#ffffff',
			'topbar-field-line': '#7b8b9a',
			brand: '#149d66',
			'brand-ink': '#07130d',
			canvas: '#eef2f6',
			surface: '#ffffff',
			sunken: '#f6f8fa',
			'surface-2': '#f9fbfc',
			line: '#d7dfe7',
			'line-strong': '#7b8b9a',
			hairline: '#e4e9ee',
			grid: '#e4e9ee',
			'row-hover': '#f3faf6',
			ink: '#0c1720',
			'ink-2': '#33424f',
			'ink-3': '#52616e',
			'ink-4': '#5b6b78',
			primary: '#0b6e4f',
			'primary-hover': '#095940',
			'primary-tint': '#e6f4ed',
			'primary-line': '#b7dccb',
			'on-primary': '#ffffff',
			link: '#175da8',
			'link-hover': '#104a87',
			'link-tint': '#eaf2fb',
			'link-line': '#bbd4ec',
			ok: '#0b6e4f',
			'ok-bg': '#e6f4ed',
			'ok-line': '#b7dccb',
			warn: '#8a6200',
			'warn-bg': '#fff7d6',
			'warn-line': '#e3cb7d',
			danger: '#a51f15',
			'danger-hover': '#7f1710',
			'danger-hover-bg': '#fad9d4',
			'danger-bg': '#fdecea',
			'danger-line': '#f0b5ae',
			sev1: '#a51f15',
			'sev1-signal': '#d92d20',
			'sev1-bg': '#fdecea',
			'sev1-line': '#f0b5ae',
			sev2: '#b04a0b',
			'sev2-signal': '#c4510a',
			'sev2-bg': '#fff2e6',
			'sev2-line': '#f1c29c',
			sev3: '#8a6200',
			'sev3-signal': '#8a6200',
			'sev3-bg': '#fff7d6',
			'sev3-line': '#e3cb7d',
			sev4: '#3d5a73',
			'sev4-signal': '#3d5a73',
			'sev4-bg': '#edf2f6',
			'sev4-line': '#c9d6e0',
			'st-open': '#b45309',
			'st-ack': '#1f5fbf',
			'st-closed': '#5b6b78',
			'st-fp': '#0b6e4f',
			'chart-1': '#0b6e4f',
			'chart-2': '#1f5fbf',
			'chart-3': '#b04a0b',
			'chart-4': '#8a6200',
			'chart-5': '#3d5a73',
			'chart-6': '#6b4fa3',
			'chart-7': '#0f7c89',
			'chart-8': '#8b3a62',
			'chart-9': '#7a5c2e',
			'chart-10': '#4b5563',
			'chart-trend': '#2e7d5b',
			signal: '#0b6e4f',
			'signal-cyan': '#175da8',
			'signal-amber': '#8a6200',
			'sankey-source': '#b04a0b',
			'sankey-event': '#1f5fbf',
			'sankey-target': '#8a6200',
			'sankey-group': '#0b6e4f',
			overlay: 'rgba(6, 12, 18, 0.48)',
			'term-bg': '#0c141c',
			'term-surface': '#111b25',
			'term-line': '#2a3948',
			'term-ink': '#d7e1ea',
			'term-muted': '#9fb0be',
			'term-accent': '#5ee6a8',
			'term-warn': '#f0b45a',
			'term-danger': '#ff8a80'
		};
		for (const [name, value] of Object.entries(expectedLight)) {
			expect(color(lightTokens, name), `light --color-${name}`).toBe(value);
		}
	});

	it('keeps the dark topbar palette tokens aligned with app.css', () => {
		const expectedDarkTopbar: Record<string, string> = {
			topbar: '#08111a',
			'topbar-line': '#1c3142',
			'topbar-ink': '#f1f5f9',
			'topbar-muted': '#9fb0be',
			'topbar-accent': '#3bf0b0',
			'topbar-field': '#0b1723',
			'topbar-field-line': '#54738a'
		};
		for (const [name, value] of Object.entries(expectedDarkTopbar)) {
			expect(color(darkOverrides, name), `dark override --color-${name}`).toBe(value);
			expect(color(darkTokens, name), `dark --color-${name}`).toBe(value);
		}
	});

	it('keeps the drawer sankey tokens aligned across themes', () => {
		const expectedDarkSankey: Record<string, string> = {
			'sankey-source': '#49cbff',
			'sankey-event': '#3bf0b0',
			'sankey-target': '#f4b54b',
			'sankey-group': '#9db2c2'
		};
		for (const [name, value] of Object.entries(expectedDarkSankey)) {
			expect(color(darkOverrides, name), `dark --color-${name}`).toBe(value);
			expect(color(darkTokens, name), `dark --color-${name}`).toBe(value);
			expect(color(lightTokens, name), `light --color-${name}`).toBeTruthy();
		}
		// Light values mirror the existing chart legend tokens.
		expect(color(lightTokens, 'sankey-source')).toBe(color(lightTokens, 'chart-3'));
		expect(color(lightTokens, 'sankey-event')).toBe(color(lightTokens, 'chart-2'));
		expect(color(lightTokens, 'sankey-target')).toBe(color(lightTokens, 'chart-4'));
		expect(color(lightTokens, 'sankey-group')).toBe(color(lightTokens, 'chart-1'));
		// Dark values mirror the dark chart/signal legend tokens.
		expect(color(darkTokens, 'sankey-source')).toBe(color(darkTokens, 'signal-cyan'));
		expect(color(darkTokens, 'sankey-event')).toBe(color(darkTokens, 'signal'));
		expect(color(darkTokens, 'sankey-target')).toBe(color(darkTokens, 'signal-amber'));
		expect(color(darkTokens, 'sankey-group')).toBe(color(darkTokens, 'ink-3'));
	});

	it('defines every semantic token in both themes and only overrides known tokens', () => {
		for (const name of SEMANTIC_TOKENS) {
			expect(color(lightTokens, name), `light --color-${name}`).toBeTruthy();
			expect(color(darkTokens, name), `dark --color-${name}`).toBeTruthy();
			expect(color(darkOverrides, name), `dark override --color-${name}`).toBeTruthy();
		}
		for (const name of Object.keys(darkOverrides)) {
			expect(themeBlock, `dark override ${name} must exist in @theme`).toContain(name);
		}
		expect(darkOverrides['--shadow-drawer']).toBe('-12px 0 32px rgba(0, 0, 0, 0.55)');
		expect(darkOverrides['--shadow-dialog']).toBe('0 18px 48px rgba(0, 0, 0, 0.55)');
	});

	it('switches color-scheme, canvas background and scopes dark tokens to screen', () => {
		expect(css).toMatch(/html\s*\{[^}]*color-scheme:\s*light;/);
		expect(css).toMatch(/html\s*\{[^}]*background-color:\s*var\(--color-canvas\);/);
		expect(darkBlock).toMatch(/color-scheme:\s*dark;/);
		const darkSelector = css.indexOf(":root[data-theme='dark'] {");
		const screenMedia = css.lastIndexOf('@media screen', darkSelector);
		expect(screenMedia).toBeGreaterThan(-1);
		expect(darkSelector).toBeGreaterThan(screenMedia);
	});

	it('keeps light palettes aligned with the CSS tokens', () => {
		const palette = chartPalette('light');
		expectPaletteAlignment(palette, lightTokens, 'light');
	});

	it('keeps dark palettes aligned with the CSS tokens', () => {
		const palette = chartPalette('dark');
		expectPaletteAlignment(palette, darkTokens, 'dark');
	});
});

function expectPaletteAlignment(
	palette: ThemePalette,
	tokens: Record<string, string>,
	theme: 'light' | 'dark'
): void {
	expect(palette.canvas).toBe(color(tokens, 'canvas'));
	expect(palette.surface).toBe(color(tokens, 'surface'));
	expect(palette.text).toBe(color(tokens, 'ink-2'));
	expect(palette.axisLabel).toBe(color(tokens, 'ink-3'));
	expect(palette.axisLine).toBe(color(tokens, 'line'));
	expect(palette.gridLine).toBe(color(tokens, 'grid'));
	expect(palette.tooltipBg).toBe(color(tokens, 'surface'));
	expect(palette.tooltipBorder).toBe(
		color(tokens, theme === 'dark' ? 'line-strong' : 'line')
	);
	expect(palette.tooltipText).toBe(color(tokens, 'ink-2'));
	expect(palette.eventType).toEqual(
		Array.from({ length: 10 }, (_, index) => color(tokens, `chart-${index + 1}`))
	);
	expect(palette.trend).toBe(color(tokens, 'chart-trend'));
	expect(palette.high).toBe(color(tokens, 'sev1'));
	expect(palette.status).toEqual({
		open: color(tokens, 'st-open'),
		acknowledged: color(tokens, 'st-ack'),
		closed: color(tokens, 'st-closed'),
		false_positive: color(tokens, 'st-fp')
	});
	expect(palette.severity).toEqual({
		1: color(tokens, 'sev1-signal'),
		2: color(tokens, 'sev2-signal'),
		3: color(tokens, 'sev3-signal'),
		4: color(tokens, 'sev4-signal')
	});
	expect(palette.sankey.nodeBorder).toBe(color(tokens, 'surface'));
	expect(palette.sankey.label).toBe(color(tokens, 'ink-2'));
	expect(palette.sankey.ungrouped).toBe(color(tokens, 'st-closed'));
	if (theme === 'light') {
		expect(palette.sankey.source).toBe(color(tokens, 'chart-3'));
		expect(palette.sankey.eventType).toBe(color(tokens, 'chart-2'));
		expect(palette.sankey.target).toBe(color(tokens, 'chart-4'));
		expect(palette.sankey.assetGroup).toBe(color(tokens, 'chart-1'));
	} else {
		expect(palette.sankey.source).toBe(color(tokens, 'signal-cyan'));
		expect(palette.sankey.eventType).toBe(color(tokens, 'signal'));
		expect(palette.sankey.target).toBe(color(tokens, 'signal-amber'));
		expect(palette.sankey.assetGroup).toBe(color(tokens, 'ink-3'));
		expect(palette.sankey.fallback).toBe(color(tokens, 'ink-4'));
	}
	expect(palette.terminal).toEqual({
		background: color(tokens, 'term-bg'),
		surface: color(tokens, 'term-surface'),
		line: color(tokens, 'term-line'),
		ink: color(tokens, 'term-ink'),
		muted: color(tokens, 'term-muted'),
		accent: color(tokens, 'term-accent'),
		warn: color(tokens, 'term-warn'),
		danger: color(tokens, 'term-danger')
	});
}

describe('WCAG contrast in both themes', () => {
	const themes: Array<{ name: string; tokens: Record<string, string> }> = [
		{ name: 'light', tokens: lightTokens },
		{ name: 'dark', tokens: darkTokens }
	];

	for (const { name, tokens } of themes) {
		describe(name, () => {
			it('keeps body text and muted text at 4.5:1 or better', () => {
				for (const surface of ['canvas', 'surface', 'sunken']) {
					for (const ink of ['ink', 'ink-2', 'ink-3']) {
						expect(
							ratio(tokens, ink, surface),
							`${name}: ${ink} on ${surface}`
						).toBeGreaterThanOrEqual(4.5);
					}
				}
				for (const surface of ['canvas', 'surface', 'sunken']) {
					expect(
						ratio(tokens, 'ink-4', surface),
						`${name}: ink-4 on ${surface}`
					).toBeGreaterThanOrEqual(4.5);
				}
			});

			it('keeps the filter chip remove-button hover pair readable', () => {
				// OverviewFilterBar hover changes the remove button to bg-primary + text-on-primary.
				expect(ratio(tokens, 'on-primary', 'primary')).toBeGreaterThanOrEqual(4.5);
			});

			it('keeps severity signal bars visible against the line track', () => {
				for (const level of [1, 2, 3, 4]) {
					expect(
						ratio(tokens, `sev${level}-signal`, 'line'),
						`${name}: sev${level}-signal on line track`
					).toBeGreaterThanOrEqual(3);
				}
			});

			it('keeps the topbar control border visible on the topbar field and topbar', () => {
				expect(ratio(tokens, 'topbar-field-line', 'topbar-field')).toBeGreaterThanOrEqual(3);
				expect(ratio(tokens, 'topbar-field-line', 'topbar')).toBeGreaterThanOrEqual(3);
			});

			it('keeps filled buttons and semantic status text readable', () => {
				expect(ratio(tokens, 'on-primary', 'primary')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'on-primary', 'danger')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'primary', 'primary-tint')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'link', 'link-tint')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'ok', 'ok-bg')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'warn', 'warn-bg')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'danger', 'danger-bg')).toBeGreaterThanOrEqual(4.5);
				expect(ratio(tokens, 'danger-hover', 'danger-hover-bg')).toBeGreaterThanOrEqual(4.5);
				for (const status of ['ok', 'warn', 'danger', 'link', 'primary']) {
					expect(ratio(tokens, status, 'surface')).toBeGreaterThanOrEqual(4.5);
				}
			});

			it('keeps all four alert levels readable on their badges', () => {
				for (const level of [1, 2, 3, 4]) {
					expect(
						ratio(tokens, `sev${level}`, `sev${level}-bg`),
						`${name}: sev${level} on sev${level}-bg`
					).toBeGreaterThanOrEqual(4.5);
					expect(
						ratio(tokens, `sev${level}-signal`, 'surface'),
						`${name}: sev${level}-signal on surface`
					).toBeGreaterThanOrEqual(3);
				}
			});

			it('keeps triage, signal, chart, line and terminal graphics distinguishable', () => {
				for (const status of ['st-open', 'st-ack', 'st-closed', 'st-fp']) {
					expect(ratio(tokens, status, 'surface')).toBeGreaterThanOrEqual(3);
				}
				for (const signal of ['signal', 'signal-cyan', 'signal-amber']) {
					expect(ratio(tokens, signal, 'surface')).toBeGreaterThanOrEqual(4.5);
					expect(ratio(tokens, signal, 'canvas')).toBeGreaterThanOrEqual(4.5);
				}
				expect(ratio(tokens, 'line-strong', 'surface')).toBeGreaterThanOrEqual(3);
				for (let index = 1; index <= 10; index += 1) {
					expect(
						ratio(tokens, `chart-${index}`, 'surface'),
						`${name}: chart-${index} on surface`
					).toBeGreaterThanOrEqual(3);
				}
				expect(ratio(tokens, 'chart-trend', 'surface')).toBeGreaterThanOrEqual(3);
				for (const sankey of [
					'sankey-source',
					'sankey-event',
					'sankey-target',
					'sankey-group'
				]) {
					expect(ratio(tokens, sankey, 'surface'), `${name}: ${sankey} on surface`).toBeGreaterThanOrEqual(3);
				}
				for (const terminalInk of [
					'term-ink',
					'term-muted',
					'term-accent',
					'term-warn',
					'term-danger'
				]) {
					expect(
						ratio(tokens, terminalInk, 'term-bg'),
						`${name}: ${terminalInk} on term-bg`
					).toBeGreaterThanOrEqual(4.5);
				}
			});

			it('keeps topbar text and accent readable', () => {
				for (const ink of ['topbar-ink', 'topbar-muted', 'topbar-accent']) {
					expect(ratio(tokens, ink, 'topbar')).toBeGreaterThanOrEqual(4.5);
				}
				for (const ink of ['topbar-ink', 'topbar-muted']) {
					expect(ratio(tokens, ink, 'topbar-field')).toBeGreaterThanOrEqual(4.5);
				}
				// Focus ring and focused input border use topbar-accent on topbar-field.
				expect(ratio(tokens, 'topbar-accent', 'topbar-field')).toBeGreaterThanOrEqual(4.5);
			});
		});
	}

	it('keeps the light topbar surface light and distinct from the dark topbar', () => {
		expect(contrastRatio(color(lightTokens, 'topbar'), '#000000')).toBeGreaterThan(10);
		expect(color(lightTokens, 'topbar')).not.toBe(color(darkTokens, 'topbar'));
		expect(contrastRatio(color(darkTokens, 'topbar'), '#ffffff')).toBeGreaterThan(10);
	});

	it('keeps dark-only surface-2 and terminal boundary visible; topbar-line is decorative', () => {
		expect(ratio(darkTokens, 'ink-4', 'surface-2')).toBeGreaterThanOrEqual(4.5);
		expect(ratio(darkTokens, 'term-line', 'surface')).toBeGreaterThanOrEqual(3);
		expect(ratio(darkTokens, 'term-line', 'term-bg')).toBeGreaterThanOrEqual(3);
		// topbar-line only separates the topbar from the page; interactive topbar
		// controls use topbar-field-line (asserted at 3:1 per theme above).
		expect(color(lightTokens, 'topbar-line')).toBe('#cbd6e0');
	});
});

describe('app.html pre-paint theme script', () => {
	it('defaults to dark with theme-color and an inline localStorage pre-paint script', () => {
		expect(appHtml).toContain('<html lang="zh-CN" data-theme="dark">');
		expect(appHtml).toContain('<meta name="theme-color" content="#071019" />');
		expect(appHtml).toContain("localStorage.getItem('sentinel.theme.v1') === 'light'");
		expect(appHtml).toContain("theme === 'light' ? '#F8FAFC' : '#071019'");
		expect(appHtml).toContain('try {');
		expect(appHtml).toContain('catch (e) {}');
		const themeColorIndex = appHtml.indexOf('name="theme-color"');
		const scriptIndex = appHtml.indexOf("localStorage.getItem('sentinel.theme.v1')");
		const headIndex = appHtml.indexOf('%sveltekit.head%');
		expect(themeColorIndex).toBeGreaterThan(-1);
		expect(scriptIndex).toBeGreaterThan(themeColorIndex);
		expect(headIndex).toBeGreaterThan(scriptIndex);
		expect(appHtml).not.toMatch(/<script[^>]+src=/i);
		expect(appHtml).not.toContain('http://');
		expect(appHtml).not.toContain('https://');
	});
});
