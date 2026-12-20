import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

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

function parseClassTokens(tag: string, label: string): Set<string> {
	const classMatch = tag.match(/\bclass="([^"]*)"/);
	if (!classMatch) throw new Error(`Missing class attribute: ${label}`);
	return new Set(classMatch[1].split(/\s+/).filter(Boolean));
}

function rootSectionTokens(relativePath: string): Set<string> {
	const source = readWebFile(relativePath);
	const section = source.match(/<section\b[^>]*>/);
	if (!section) throw new Error(`Missing root <section> in ${relativePath}`);
	return parseClassTokens(section[0], `${relativePath} root`);
}

function uniqueMarkerIndex(source: string, marker: string, file: string): number {
	let firstIndex = -1;
	let count = 0;
	let index = source.indexOf(marker);
	while (index !== -1) {
		count += 1;
		if (firstIndex === -1) firstIndex = index;
		index = source.indexOf(marker, index + marker.length);
	}
	if (count !== 1) {
		throw new Error(
			`${file}: expected marker ${JSON.stringify(marker)} exactly once, found ${count}`
		);
	}
	return firstIndex;
}

function divTokensAfter(source: string, marker: string, file: string): Set<string> {
	const markerIndex = uniqueMarkerIndex(source, marker, file);
	const rest = source.slice(markerIndex + marker.length);
	const match = rest.match(/^\s*(?:<!--[\s\S]*?-->\s*)*<div\b[^>]*>/);
	if (!match) {
		throw new Error(
			`${file}: expected a <div ...> immediately after unique marker ${JSON.stringify(marker)}`
		);
	}
	return parseClassTokens(match[0], `${file} <div> after ${marker}`);
}

function expectClassTokens(tokens: Set<string>, expected: string[], label: string): void {
	for (const token of expected) {
		expect(tokens.has(token), `${label} should include class token "${token}"`).toBe(true);
	}
}

const recentHighPath = 'src/lib/components/overview/OverviewRecentHigh.svelte';
const recentHigh = readWebFile(recentHighPath);

describe('overview card heights', () => {
	it('stretches and flexes the recent-high card so the empty body fills the grid row', () => {
		const root = rootSectionTokens(recentHighPath);
		expectClassTokens(root, ['ov-panel', 'flex', 'flex-col', 'h-full'], '最近高危告警 root');

		const empty = divTokensAfter(recentHigh, '{#if events.length === 0}', recentHighPath);
		expectClassTokens(
			empty,
			['flex', 'flex-1', 'flex-col', 'items-center', 'justify-center', 'border-t'],
			'最近高危告警 empty state'
		);

		const data = divTokensAfter(recentHigh, '{:else}', recentHighPath);
		expectClassTokens(data, ['min-h-0', 'flex-1', 'overflow-x-auto'], '最近高危告警 data body');
	});

	it('keeps h-full on cards that share a grid row with equal-height siblings', () => {
		for (const [relativePath, label] of [
			['src/lib/components/overview/OverviewRules.svelte', '规则与情报源'],
			['src/lib/components/dashboard/DashboardSankey.svelte', '攻击关系 Sankey'],
			['src/lib/components/overview/OverviewSensorHealth.svelte', '传感器与摄取健康']
		] as const) {
			expectClassTokens(rootSectionTokens(relativePath), ['h-full'], `${label} root`);
		}
	});
});
