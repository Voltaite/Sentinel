import type { AlertStateStatus } from '../api/client';
import { DEFAULT_THEME, type Theme } from './theme';

export interface SankeyPalette {
	source: string;
	eventType: string;
	target: string;
	assetGroup: string;
	fallback: string;
	ungrouped: string;
	nodeBorder: string;
	label: string;
}

export interface TerminalPalette {
	background: string;
	surface: string;
	line: string;
	ink: string;
	muted: string;
	accent: string;
	warn: string;
	danger: string;
}

/**
 * Colors handed to ECharts (which cannot resolve CSS custom properties itself)
 * and to DOM inline styles that need concrete hex. Values mirror the semantic
 * tokens in `app.css`; `tokens.test.ts` verifies the alignment.
 */
export interface ThemePalette {
	theme: Theme;
	canvas: string;
	surface: string;
	text: string;
	axisLabel: string;
	axisLine: string;
	gridLine: string;
	tooltipBg: string;
	tooltipBorder: string;
	tooltipText: string;
	eventType: readonly string[];
	sankey: SankeyPalette;
	trend: string;
	high: string;
	status: Record<AlertStateStatus, string>;
	severity: Record<1 | 2 | 3 | 4, string>;
	terminal: TerminalPalette;
}

export const LIGHT_PALETTE: ThemePalette = {
	theme: 'light',
	canvas: '#eef2f6',
	surface: '#ffffff',
	text: '#33424f',
	axisLabel: '#52616e',
	axisLine: '#d7dfe7',
	gridLine: '#e4e9ee',
	tooltipBg: '#ffffff',
	tooltipBorder: '#d7dfe7',
	tooltipText: '#33424f',
	eventType: [
		'#0b6e4f',
		'#1f5fbf',
		'#b04a0b',
		'#8a6200',
		'#3d5a73',
		'#6b4fa3',
		'#0f7c89',
		'#8b3a62',
		'#7a5c2e',
		'#4b5563'
	],
	sankey: {
		source: '#b04a0b',
		eventType: '#1f5fbf',
		target: '#8a6200',
		assetGroup: '#0b6e4f',
		fallback: '#94a3ae',
		ungrouped: '#5b6b78',
		nodeBorder: '#ffffff',
		label: '#33424f'
	},
	trend: '#2e7d5b',
	high: '#a51f15',
	status: {
		open: '#b45309',
		acknowledged: '#1f5fbf',
		closed: '#5b6b78',
		false_positive: '#0b6e4f'
	},
	severity: {
		1: '#d92d20',
		2: '#c4510a',
		3: '#8a6200',
		4: '#3d5a73'
	},
	terminal: {
		background: '#0c141c',
		surface: '#111b25',
		line: '#2a3948',
		ink: '#d7e1ea',
		muted: '#9fb0be',
		accent: '#5ee6a8',
		warn: '#f0b45a',
		danger: '#ff8a80'
	}
};

export const DARK_PALETTE: ThemePalette = {
	theme: 'dark',
	canvas: '#071019',
	surface: '#0b1723',
	text: '#c2d4e0',
	axisLabel: '#9db2c2',
	axisLine: '#1c3142',
	gridLine: '#142635',
	tooltipBg: '#0b1723',
	tooltipBorder: '#54738a',
	tooltipText: '#c2d4e0',
	eventType: [
		'#3bf0b0',
		'#6cb6ff',
		'#f7a34b',
		'#f5d565',
		'#8aa9c0',
		'#b59cf5',
		'#49cbff',
		'#ff8fb8',
		'#d6a56a',
		'#8a9aaa'
	],
	sankey: {
		source: '#49cbff',
		eventType: '#3bf0b0',
		target: '#f4b54b',
		assetGroup: '#9db2c2',
		fallback: '#8098aa',
		ungrouped: '#8a9aaa',
		nodeBorder: '#0b1723',
		label: '#c2d4e0'
	},
	trend: '#5ef4bd',
	high: '#ff8a80',
	status: {
		open: '#f4b54b',
		acknowledged: '#6cb6ff',
		closed: '#8a9aaa',
		false_positive: '#3bf0b0'
	},
	severity: {
		1: '#ff6b5e',
		2: '#f7a34b',
		3: '#e8c14a',
		4: '#5cc8f5'
	},
	terminal: {
		background: '#060d14',
		surface: '#0b1723',
		line: '#4c6b82',
		ink: '#d7e1ea',
		muted: '#9fb0be',
		accent: '#5ee6a8',
		warn: '#f0b45a',
		danger: '#ff8a80'
	}
};

export function chartPalette(theme: Theme = DEFAULT_THEME): ThemePalette {
	return theme === 'light' ? LIGHT_PALETTE : DARK_PALETTE;
}
