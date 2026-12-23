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
