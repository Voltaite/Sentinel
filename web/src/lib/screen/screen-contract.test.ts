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

const pagePath = 'src/routes/screen/+page.svelte';
const globePath = 'src/lib/components/screen/ScreenGlobe.svelte';
const page = readWebFile(pagePath);
const globe = readWebFile(globePath);

describe('screen page data dependencies', () => {
	it('derives static view fields from alerts only and keeps the trend separate from the 1s clock', () => {
		const view = sliceBetween(page, 'let view = $derived(', ');');
		expect(view).toContain('buildScreenView(alerts)');
		expect(view).not.toContain('nowMs');
		expect(view).not.toContain('trendNowMs');
		expect(view).not.toContain('Date.now');

		const trend = sliceBetween(page, 'let trend = $derived(', ');');
		expect(trend).toContain('buildTrend(alerts, trendNowMs)');

		const tickClock = sliceBetween(page, 'function tickClock(', '\n\t}');
		expect(tickClock).toContain('nowMs = now;');
		expect(tickClock).toContain('now - trendNowMs >= TREND_TICK_MS');
		expect(tickClock.match(/trendNowMs = now/g)?.length).toBe(1);

		const globeTag = page.match(/<ScreenGlobe\b[\s\S]*?\/>/)?.[0] ?? '';
		expect(globeTag).toContain('markers={view.markers}');
		expect(globeTag).toContain('arcs={view.arcs}');
		expect(globeTag).not.toContain('nowMs');
		expect(globeTag).not.toContain('trendNowMs');
	});

	it('merges initial/resync results with existing alerts and wires lag/open/reconnect resync', () => {
		expect(page.match(/mergeScreenAlerts\(alerts, list\.items\.map\(toScreenAlert\)\)/g)?.length).toBe(
			2
		);
		expect(page).not.toContain('mergeScreenAlerts([],');

		const resync = sliceBetween(page, 'function resyncAlerts(', '\n\t}');
		expect(resync).toContain('if (resyncInFlight)');
		expect(resync).toContain('resyncAgain = true;');
		expect(resync).toContain('resyncAgain = false;');
		expect(resync).toContain('while (resyncAgain');

		const streamStart = sliceBetween(page, 'function startStream(', '\n\t}');
		expect(streamStart).toContain('onLag: () =>');
		expect(streamStart).toContain('onReconnectGap: () =>');
		expect(streamStart).toContain("status === 'open' && !openedOnce");
		expect(streamStart.match(/void resyncAlerts\(\);/g)?.length).toBe(3);
	});
});

const headerPath = 'src/lib/components/screen/ScreenHeader.svelte';
const screenCssPath = 'src/lib/components/screen/screen.css';
const header = readWebFile(headerPath);
const screenCss = readWebFile(screenCssPath);

function classTokens(tag: string): string[] {
	const match = tag.match(/\bclass\s*=\s*"([^"]*)"/);
	return match ? match[1].split(/\s+/).filter(Boolean) : [];
}

function findTag(
	source: string,
	tagName: string,
	requiredClass: string
): { tag: string; index: number } | null {
	const pattern = new RegExp(`<${tagName}\\b[^>]*>`, 'g');
	for (const match of source.matchAll(pattern)) {
		if (classTokens(match[0]).includes(requiredClass)) {
			return { tag: match[0], index: match.index ?? 0 };
		}
	}
	return null;
}

function matchingBraceBlock(source: string, openIndex: number): string {
	expect(openIndex, 'missing opening brace').toBeGreaterThanOrEqual(0);
	let depth = 0;
	for (let index = openIndex; index < source.length; index += 1) {
		if (source[index] === '{') depth += 1;
		else if (source[index] === '}') {
			depth -= 1;
			if (depth === 0) return source.slice(openIndex, index + 1);
		}
	}
	throw new Error('unterminated CSS block');
}

function cssRuleBlock(css: string, selector: string): string {
	const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	const pattern = new RegExp(`(?:^|[}\\s])${escaped}\\s*\\{`, 'm');
	const match = pattern.exec(css);
	expect(match, `missing CSS rule ${selector}`).not.toBeNull();
	const openIndex = css.indexOf('{', match!.index);
	return matchingBraceBlock(css, openIndex);
}

function cssMediaBlock(css: string, condition: string): string {
	const escaped = condition.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	const pattern = new RegExp(`@media\\s*\\(\\s*${escaped}\\s*\\)\\s*\\{`);
	const match = pattern.exec(css);
	expect(match, `missing media query ${condition}`).not.toBeNull();
	const openIndex = css.indexOf('{', match!.index);
	return matchingBraceBlock(css, openIndex);
}

function cssDeclarations(block: string): Record<string, string> {
	const body = block.slice(block.indexOf('{') + 1, block.lastIndexOf('}'));
	const declarations: Record<string, string> = {};
	for (const part of body.split(';')) {
		const colon = part.indexOf(':');
		if (colon < 0) continue;
		const property = part.slice(0, colon).trim();
		if (property) declarations[property] = part.slice(colon + 1).trim();
	}
	return declarations;
}

describe('ScreenHeader two-line clock contract', () => {
	it('renders the clock as a meta row (zone + date) above the time row', () => {
		const clock = findTag(header, 'div', 'sc-header-clock');
		const right = findTag(header, 'div', 'sc-header-right');
		expect(clock, 'missing sc-header-clock block').not.toBeNull();
		expect(right, 'missing sc-header-right sibling').not.toBeNull();
		expect(clock!.tag).toContain('aria-label="北京时间"');
		expect(right!.index).toBeGreaterThan(clock!.index);
		const block = header.slice(clock!.index, right!.index);

		const meta = findTag(block, 'div', 'sc-header-clock-meta');
		const time = findTag(block, 'span', 'sc-header-time');
		const zone = findTag(block, 'span', 'sc-header-zone');
		const date = findTag(block, 'span', 'sc-header-date');
		expect(meta, 'missing sc-header-clock-meta row').not.toBeNull();
		expect(time, 'missing sc-header-time').not.toBeNull();
		expect(zone, 'missing sc-header-zone').not.toBeNull();
		expect(date, 'missing sc-header-date').not.toBeNull();
		const metaClose = block.indexOf('</div>', meta!.index);
		expect(metaClose).toBeGreaterThan(meta!.index);
		expect(zone!.index).toBeGreaterThan(meta!.index);
		expect(date!.index).toBeGreaterThan(meta!.index);
		expect(zone!.index).toBeLessThan(metaClose);
		expect(date!.index).toBeLessThan(metaClose);
		expect(time!.index).toBeGreaterThan(metaClose);
		expect(classTokens(date!.tag)).toContain('sc-num');
		expect(classTokens(time!.tag)).toContain('sc-num');
		expect(block).toContain('北京时间');
		expect(block).toContain('{dateText}');
		expect(block).toContain('{timeText}');
		expect(header).toContain('formatBeijingClock');
		expect(header).toContain('formatBeijingDate');
	});

	it('styles the clock column with meta row and removes the old single-line baseline rules', () => {
		const clock = cssDeclarations(cssRuleBlock(screenCss, '.sc-header-clock'));
		expect(clock['display']).toBe('flex');
		expect(clock['flex-direction']).toBe('column');
		expect(clock['justify-content']).toBe('center');
		expect(clock['gap']).toBe('3px');
		expect(clock['padding-left']).toBe('14px');
		expect(clock['border-left']).toBe('1px solid var(--sc-line)');
		expect(clock['white-space']).toBe('nowrap');
		expect(clock['align-items']).toBeUndefined();

		const meta = cssDeclarations(cssRuleBlock(screenCss, '.sc-header-clock-meta'));
		expect(meta['display']).toBe('flex');
		expect(meta['align-items']).toBe('baseline');
		expect(meta['gap']).toBe('8px');

		const zone = cssDeclarations(cssRuleBlock(screenCss, '.sc-header-zone'));
		expect(zone['font-size']).toBe('11px');
		expect(zone['line-height']).toBe('1');
		expect(zone['letter-spacing']).toBe('0.08em');
		expect(zone['color']).toBe('var(--sc-ink-3)');

		const date = cssDeclarations(cssRuleBlock(screenCss, '.sc-header-date'));
		expect(date['font-size']).toBe('12px');
		expect(date['line-height']).toBe('1');
		expect(date['letter-spacing']).toBe('0.02em');
		expect(date['color']).toBe('var(--sc-ink-2)');
		expect(date['letter-spacing']).not.toBe('0.06em');

		const time = cssDeclarations(cssRuleBlock(screenCss, '.sc-header-time'));
		expect(time['font-size']).toBe('26px');
		expect(time['font-weight']).toBe('600');
		expect(time['line-height']).toBe('1');
		expect(time['letter-spacing']).toBe('0');
		expect(time['color']).toBe('#eafff8');
		expect(time['letter-spacing']).not.toBe('0.06em');

		const num = cssDeclarations(cssRuleBlock(screenCss, '.sc-num'));
		expect(num['font-variant-numeric']).toBe('tabular-nums');
	});

	it('keeps compact media queries: 1440px padding, 820px height time size and 1100px hide', () => {
		const compact = cssMediaBlock(screenCss, 'max-width: 1440px');
		expect(cssDeclarations(cssRuleBlock(compact, '.sc-header-clock'))['padding-left']).toBe('10px');

		const short = cssMediaBlock(screenCss, 'max-height: 820px');
		expect(cssDeclarations(cssRuleBlock(short, '.sc-header-clock'))['gap']).toBe('2px');
		expect(cssDeclarations(cssRuleBlock(short, '.sc-header-time'))['font-size']).toBe('21px');

		const hide = cssMediaBlock(screenCss, 'max-width: 1100px');
		expect(cssDeclarations(cssRuleBlock(hide, '.sc-header-clock'))['display']).toBe('none');
	});
});

describe('ScreenGlobe update and WebGL contract', () => {
	it('keeps width/height out of per-frame updates and sends them only on resize', () => {
		const globeRender = sliceBetween(globe, 'function renderCurrent(', '\n\t}');
		expect(globeRender).toContain('createGlobeUpdate({');
		expect(globeRender).toContain('...(updateSize ? { width: size.width, height: size.height } : {})');

		const frame = sliceBetween(globe, 'function frame(', '\n\t}');
		expect(frame).toContain('renderCurrent(animMs, true);');
		expect(frame).not.toContain('size.width');
		expect(frame).not.toContain('size.height');

		const resize = sliceBetween(globe, 'resizeObserver = new ResizeObserver(', '});');
		expect(resize).toContain('renderCurrent(animMs, !reducedMotion && !paused, true)');
		expect(globe).not.toContain('devicePixelRatio:');

		const options = sliceBetween(globe, 'createGlobeOptions({', '})');
		expect(options).toContain('width: size.width');
		expect(options).toContain('height: size.height');
		expect(options).toContain('dpr: clampDpr(window.devicePixelRatio)');
	});

	it('checks the real canvas WebGL context and handles context loss with a Chinese fallback', () => {
		expect(globe).toContain('webglcontextlost');
		expect(globe).toContain("cv.removeEventListener('webglcontextlost', handleContextLost)");
		expect(globe).toContain("cv.getContext('webgl2') || cv.getContext('webgl')");
		expect(globe).toContain('context.isContextLost()');
		expect(globe).toContain("webglReason = 'lost'");
		expect(globe).toContain('WebGL 上下文已丢失，其余态势数据仍会正常更新。');
		expect(globe).toContain('data-webgl-reason');
		expect(globe).toContain('当前环境无法渲染三维地球');
	});
});
