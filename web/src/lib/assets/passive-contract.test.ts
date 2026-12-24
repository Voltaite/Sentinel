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

function sliceBetween(source: string, startMarker: string, endMarker: string): string {
	const start = source.indexOf(startMarker);
	expect(start, `missing marker: ${startMarker}`).toBeGreaterThanOrEqual(0);
	const end = source.indexOf(endMarker, start + startMarker.length);
	expect(end, `missing end marker after ${startMarker}: ${endMarker}`).toBeGreaterThan(start);
	return source.slice(start, end);
}

const assetsPage = readWebFile('src/routes/assets/+page.svelte');
const passivePanel = readWebFile('src/lib/components/assets/PassiveDiscoveryPanel.svelte');

describe('asset tablists accessibility contract', () => {
	it('top-level asset tabs use roving tabindex, keyboard navigation and never disable on load', () => {
		expect(assetsPage).toContain("import { nextTabIndex } from '$lib/ui/tabs';");
		expect(assetsPage).toContain('onkeydown={handleAssetTabKeydown}');
		expect(assetsPage).toContain('nextTabIndex(');
		expect(assetsPage).toContain('tabindex={activeTab === \'manual\' ? 0 : -1}');
		expect(assetsPage).toContain('tabindex={activeTab === \'passive\' ? 0 : -1}');
		const tablist = sliceBetween(
			assetsPage,
			'role="tablist"\n\t\taria-label="资产管理标签页"',
			'{#if activeTab === \'manual\'}'
		);
		expect(tablist).not.toContain('disabled=');
	});

	it('passive subtype tabs use roving tabindex and keyboard navigation without load-time disabling', () => {
		expect(passivePanel).toContain("import { nextTabIndex } from '$lib/ui/tabs';");
		expect(passivePanel).toContain('onkeydown={handleTypeTabKeydown}');
		expect(passivePanel).toContain('nextTabIndex(');
		expect(passivePanel).toContain('tabindex={query.type === type.id ? 0 : -1}');
		const tablist = sliceBetween(
			passivePanel,
			'aria-label="被动发现类型"',
			'<form'
		);
		expect(tablist).not.toContain('disabled=');
	});

	it('resets loadingMore when a newer list request supersedes load-more', () => {
		const loadFirst = sliceBetween(
			passivePanel,
			'async function loadFirst(',
			'async function loadMore('
		);
		expect(loadFirst).toContain('const current = ++requestId;');
		expect(loadFirst).toContain('loadingMore = false;');
		const loadMore = sliceBetween(
			passivePanel,
			'async function loadMore(',
			'function retryFailed('
		);
		expect(loadMore).toContain('if (!alive || current !== requestId) return;');
		expect(loadMore).toContain('loadingMore = false;');
	});

	it('keeps URL hash and restores the last passive query across tab switches', () => {
		expect(assetsPage).toContain('const hash = page.url.hash;');
		expect(assetsPage).toContain('lastPassiveSearch = currentSearch;');
		expect(assetsPage).toContain('lastPassiveSearch || `?${serializePassiveQuery(defaultPassiveQuery()).toString()}`');
		expect(assetsPage).toContain('manualNeedsReload = true;');
		expect(assetsPage).toContain(
			'if (unchanged && (manualLoaded || loading || refreshing) && !manualNeedsReload) return;'
		);
		expect(passivePanel).toContain('const target = `${assetsPath}?${search}${page.url.hash}`;');
	});
});
