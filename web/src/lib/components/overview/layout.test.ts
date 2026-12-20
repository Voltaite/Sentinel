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

const timelineComponentPath = 'src/lib/components/overview/OverviewTimeline.svelte';
const timelineComponent = readWebFile(timelineComponentPath);
const timelineModule = readWebFile('src/lib/overview/timeline.ts');
const overviewHeader = readWebFile('src/lib/components/overview/OverviewHeader.svelte');
const dashboardPage = readWebFile('src/routes/dashboard/+page.svelte');

describe('overview timeline static contract', () => {
	it('exposes the data-testid hooks on an accessible root without hiding the block', () => {
		const root = timelineComponent.match(
			/<div\b[^>]*data-testid="overview-timeline"[^>]*>/
		);
		expect(root, 'missing overview-timeline root').not.toBeNull();
		expect(root![0]).toContain('role="group"');
		expect(root![0]).toContain('aria-label="时间分布"');
		expect(root![0]).not.toContain('aria-hidden');
		expect(root![0]).toContain('class="relative mt-2 min-w-0"');
		expect(timelineComponent).toContain('data-bucket-count={buckets.length}');
		expect(timelineComponent).toContain("data-empty={isEmpty ? 'true' : 'false'}");
		expect(timelineComponent).toContain('class="sr-only" data-testid="overview-timeline-summary"');
		expect(timelineComponent).toContain('data-testid="overview-timeline-tick"');
		expect(timelineComponent).toContain('data-testid="overview-timeline-alert-bar"');
		expect(timelineComponent).toContain('data-testid="overview-timeline-alert-segment"');
		expect(timelineComponent).toContain('data-testid="overview-timeline-traffic-bar"');
		expect(timelineComponent).toContain('data-testid="overview-timeline-bucket"');
		expect(timelineComponent).toContain('data-testid="overview-timeline-tooltip"');
		expect(timelineComponent).toContain('id="overview-timeline-tooltip"');
		expect(timelineComponent).toContain('role="tooltip"');
		expect(timelineComponent).toContain('aria-describedby=');
		expect(timelineComponent).toContain('data-bucket-index');
		expect(timelineComponent).toContain('data-height');
		expect(timelineComponent).toContain('data-severity');
		expect(timelineComponent).toContain('data-flows');
		expect(timelineComponent).toContain('data-bytes');
	});

	it('keeps the SVG decorative while buttons and sr-only text carry accessibility', () => {
		const svg = timelineComponent.match(/<svg\b[^>]*>/);
		expect(svg).not.toBeNull();
		expect(svg![0]).toContain('aria-hidden="true"');
		expect(timelineComponent).toContain('vector-effect="non-scaling-stroke"');
		expect(timelineComponent).toContain('focus-visible:');
		expect(timelineComponent).toContain('Escape');
		expect(timelineComponent).toContain('onfocus=');
		expect(timelineComponent).toContain('onblur=');
		expect(timelineComponent).toContain('onmouseenter=');
		expect(timelineComponent).toContain('onmouseleave=');
		expect(timelineComponent).toContain('onclick=');
	});

	it('uses theme signal tokens, keeps the tooltip in-container and print/quiet-motion safe', () => {
		for (const token of [
			'var(--color-sev1-signal)',
			'var(--color-sev2-signal)',
			'var(--color-sev3-signal)',
			'var(--color-sev4-signal)',
			'var(--color-ink-4)',
			'var(--color-signal-cyan)',
			'var(--color-line)',
			'var(--color-line-strong)',
			'bg-surface',
			'text-ink',
			'var(--color-primary-tint)',
			'focus-visible:outline-primary'
		]) {
			expect(timelineComponent, `missing token ${token}`).toContain(token);
		}
		expect(timelineComponent).toContain('pointer-events-none');
		expect(timelineComponent).toContain('z-20');
		expect(timelineComponent).toContain('w-[min(18rem,100%)]');
		expect(timelineComponent).toContain('max-w-full');
		expect(timelineComponent).toContain('top-full');
		expect(timelineComponent).toContain('print:hidden');
		expect(timelineComponent).toContain('motion-reduce:transition-none');
		expect(timelineComponent).not.toContain('echarts');
		expect(timelineModule).not.toContain('echarts');
	});

	it('renders the timeline only inside the header custom-range guard and passes timeline through', () => {
		expect(overviewHeader).toContain('timeline?: OverviewTimelineData | null');
		const guardIndex = overviewHeader.indexOf('{#if !customRange}');
		expect(guardIndex, 'missing {#if !customRange} guard').toBeGreaterThanOrEqual(0);
		const guardEnd = overviewHeader.indexOf('{/if}', guardIndex);
		expect(guardEnd, 'missing closing {/if} after custom-range guard').toBeGreaterThan(
			guardIndex
		);
		expect(overviewHeader.split('<OverviewTimeline').length - 1).toBe(1);
		const componentIndex = overviewHeader.indexOf('<OverviewTimeline');
		expect(componentIndex).toBeGreaterThan(guardIndex);
		expect(componentIndex).toBeLessThan(guardEnd);
		const componentTagEnd = overviewHeader.indexOf('/>', componentIndex);
		expect(componentTagEnd).toBeGreaterThan(componentIndex);
		expect(overviewHeader.slice(componentIndex, componentTagEnd)).toContain('{timeline}');
	});

	it('feeds overview trends only in overview mode and keeps filtered views null', () => {
		expect(dashboardPage).toContain('timeline={timelineData}');
		const derivedMatch = dashboardPage.match(
			/let timelineData = \$derived<OverviewTimelineData \| null>\(([\s\S]*?)\n\t\);/
		);
		expect(derivedMatch, 'missing timelineData derived declaration').not.toBeNull();
		const derived = derivedMatch![1];
		expect(derived).toContain("viewMode === 'overview' && overview");
		expect(derived).toContain(': null');
		expect(derived).toContain('alertsTrend: overview.alerts.trend');
		expect(derived).toContain('trafficTrend: overview.traffic.trend');
		expect(derived).toContain('from: overview.window.from');
		expect(derived).toContain('to: overview.window.to');
		expect(derived).toContain('bucketSeconds: overview.window.bucket_seconds');
		expect(derived).not.toContain("viewMode === 'filtered'");
	});
});
