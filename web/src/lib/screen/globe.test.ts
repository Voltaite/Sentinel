import { describe, expect, it } from 'vitest';

import type { ScreenArc, ScreenMarker } from './aggregate';
import {
	GLOBE_ARC_PULSE_MS,
	GLOBE_ARC_PULSE_SEGMENT,
	GLOBE_COLORS,
	GLOBE_DPR_CAP,
	GLOBE_MARKER_ELEVATION,
	GLOBE_THETA,
	arcBaseColor,
	arcPulseProgress,
	buildGlobeArcs,
	buildGlobeMarkers,
	clampDpr,
	createGlobeOptions,
	createGlobeUpdate,
	hexToGlobeColor,
	markerColorForRole,
	markerSizeForCount,
	projectGlobePoint,
	targetPulse
} from './globe';

const marker = (overrides: Partial<ScreenMarker> = {}): ScreenMarker => ({
	code: 'CN',
	nameZh: '中国',
	location: [35, 105],
	role: 'target',
	count: 5,
	...overrides
});

const arc = (overrides: Partial<ScreenArc> = {}): ScreenArc => ({
	src: 'US',
	dst: 'CN',
	srcName: '美国',
	dstName: '中国',
	from: [39, -98],
	to: [35, 105],
	weight: 3,
	...overrides
});

describe('hexToGlobeColor', () => {
	it('converts hex to 0..1 rgb', () => {
		expect(hexToGlobeColor('#ff566b')).toEqual([1, 86 / 255, 107 / 255]);
		expect(hexToGlobeColor('#040b12')).toEqual([4 / 255, 11 / 255, 18 / 255]);
	});

	it('supports shorthand and rejects invalid input', () => {
		expect(hexToGlobeColor('#fff')).toEqual([1, 1, 1]);
		expect(() => hexToGlobeColor('nope')).toThrow();
	});
});

describe('clampDpr', () => {
	it('clamps to 1..2 and tolerates bad input', () => {
		expect(clampDpr(0.5)).toBe(1);
		expect(clampDpr(1.5)).toBe(1.5);
		expect(clampDpr(3)).toBe(GLOBE_DPR_CAP);
		expect(clampDpr(undefined)).toBe(1);
		expect(clampDpr(Number.NaN)).toBe(1);
	});
});

describe('projectGlobePoint', () => {
	const state = {
		phi: 0,
		theta: GLOBE_THETA,
		aspect: 1,
		scale: 1,
		dpr: 1,
		width: 800,
		height: 800,
		markerElevation: GLOBE_MARKER_ELEVATION
	};

	it('projects a front-facing point inside the canvas and marks back points hidden', () => {
		// phi = -π/2 centres longitude 0 on screen.
		const front = projectGlobePoint([0, 0], { ...state, phi: -Math.PI / 2 });
		expect(front.visible).toBe(true);
		expect(front.x).toBeCloseTo(0.5, 4);
		expect(front.y).toBeGreaterThan(0.5);
		expect(front.y).toBeLessThan(0.75);

		const back = projectGlobePoint([0, 0], { ...state, phi: Math.PI / 2 });
		expect(back.visible).toBe(false);
	});

	it('moves labels horizontally as the globe rotates', () => {
		const left = projectGlobePoint([0, -20], { ...state, phi: -Math.PI / 2 });
		const right = projectGlobePoint([0, 20], { ...state, phi: -Math.PI / 2 });
		expect(left.visible).toBe(true);
		expect(right.visible).toBe(true);
		expect(left.x).toBeLessThan(0.5);
		expect(right.x).toBeGreaterThan(0.5);
	});

	it('is symmetric for equal latitude at the centred longitude', () => {
		const north = projectGlobePoint([40, 0], { ...state, phi: -Math.PI / 2 });
		const south = projectGlobePoint([-40, 0], { ...state, phi: -Math.PI / 2 });
		expect(north.visible).toBe(true);
		expect(south.visible).toBe(true);
		expect(north.y).toBeLessThan(south.y);
		expect(north.x).toBeCloseTo(south.x, 5);
	});
});

describe('buildGlobeMarkers', () => {
	it('omits cobe ids, maps role colors and keeps bounded sizes', () => {
		const markers = buildGlobeMarkers(
			[
				marker({ code: 'US', role: 'source', count: 100 }),
				marker({ code: 'CN', role: 'target', count: 2 }),
				marker({ code: 'DE', role: 'both', count: 0 })
			],
			0,
			true
		);
		expect(markers.every((item) => !('id' in item))).toBe(true);
		expect(markers[0].color).toEqual([...GLOBE_COLORS.source]);
		expect(markers[1].color).toEqual([...GLOBE_COLORS.target]);
		expect(markers[2].color).toEqual([...GLOBE_COLORS.both]);
		expect(markers[0].size).toBeGreaterThan(markers[1].size);
		for (const item of markers) {
			expect(item.size).toBeGreaterThanOrEqual(0.03);
			expect(item.size).toBeLessThan(0.08);
		}
	});

	it('pulses target markers over time but keeps sources steady', () => {
		const source = buildGlobeMarkers([marker({ role: 'source' })], 400, true)[0];
		const targetA = buildGlobeMarkers([marker({ role: 'target' })], 0, true)[0];
		const targetB = buildGlobeMarkers([marker({ role: 'target' })], 750, true)[0];
		expect(source.size).toBe(markerSizeForCount(5, 0));
		expect(targetA.size).not.toBeCloseTo(targetB.size, 5);
		expect(targetPulse(400, 0, false)).toBe(0);
		expect(markerColorForRole('unknown')).toEqual([...GLOBE_COLORS.source]);
		expect(markerSizeForCount(Number.NaN)).toBe(0.03);
	});
});

describe('buildGlobeArcs', () => {
	it('creates a full dim base arc plus a pulse when animating', () => {
		const arcs = buildGlobeArcs([arc()], 500, true);
		expect(arcs).toHaveLength(2);
		expect(arcs.every((item) => !('id' in item))).toBe(true);
		expect(arcs[0].progress).toBe(1);
		expect(arcs[0].color).toEqual(arcBaseColor(3, 3));
		const pulse = arcs[1].progress as [number, number];
		expect(pulse[0]).toBeGreaterThanOrEqual(0);
		expect(pulse[1]).toBeLessThanOrEqual(1);
		expect(pulse[1]).toBeGreaterThan(pulse[0]);
		expect(arcs[1].color).toEqual([...GLOBE_COLORS.arcPulse]);
	});

	it('omits pulses when reduced motion is requested', () => {
		const arcs = buildGlobeArcs([arc(), arc({ src: 'RU', dst: 'UA' })], 500, false);
		expect(arcs).toHaveLength(2);
		expect(arcs.every((item) => item.progress === 1)).toBe(true);
	});

	it('brightens base arcs with higher relative weight', () => {
		const light = arcBaseColor(1, 10);
		const heavy = arcBaseColor(10, 10);
		expect(heavy[0]).toBeGreaterThan(light[0]);
		expect(arcBaseColor(5, 0)).toEqual(arcBaseColor(5, 5));
	});

	it('keeps the pulse segment inside bounds across the cycle and moves forward', () => {
		const samples: Array<[number, number]> = [];
		for (let ms = 0; ms <= GLOBE_ARC_PULSE_MS * 2; ms += 90) {
			const p = arcPulseProgress(ms, 0, 3, 3);
			if (!p) continue;
			samples.push(p);
			expect(p[0]).toBeGreaterThanOrEqual(0);
			expect(p[1]).toBeLessThanOrEqual(1);
			expect(p[1]).toBeGreaterThan(p[0]);
			expect(p[1] - p[0]).toBeLessThanOrEqual(GLOBE_ARC_PULSE_SEGMENT + 1e-9);
		}
		expect(samples.length).toBeGreaterThan(10);
	});

	it('produces null only for a fully collapsed head', () => {
		// Find a cycle start where head is exactly 0.
		const collapsed = arcPulseProgress(0, 0, 0, 0);
		expect(collapsed).toBeNull();
	});
});

describe('createGlobeUpdate', () => {
	it('sends only animation fields for per-frame updates', () => {
		const markers = buildGlobeMarkers([marker()]);
		const arcs = buildGlobeArcs([arc()], 0, false);
		const update = createGlobeUpdate({ phi: 1.25, markers, arcs });
		expect(update.phi).toBe(1.25);
		expect(update.markers).toBe(markers);
		expect(update.arcs).toBe(arcs);
		expect('width' in update).toBe(false);
		expect('height' in update).toBe(false);
		expect('devicePixelRatio' in update).toBe(false);
	});

	it('includes rounded width and height only for resize updates', () => {
		const update = createGlobeUpdate({
			phi: 0,
			markers: [],
			arcs: [],
			width: 640.4,
			height: 360.6
		});
		expect(update.width).toBe(640);
		expect(update.height).toBe(361);
		expect('devicePixelRatio' in update).toBe(false);
	});
});

describe('createGlobeOptions', () => {
	it('uses flat dot shading, capped dpr and integer canvas size', () => {
		const options = createGlobeOptions({ width: 0, height: 600.4, dpr: 3, phi: 1.2 });
		expect(options.width).toBe(1);
		expect(options.height).toBe(600);
		expect(options.phi).toBe(1.2);
		expect(options.theta).toBe(GLOBE_THETA);
		expect(options.shading).toBe(0);
		expect(options.flatten).toBe(0);
		expect(options.devicePixelRatio).toBe(GLOBE_DPR_CAP);
		expect(options.mapColor).toEqual([...GLOBE_COLORS.map]);
		expect(options.baseColor).toEqual([...GLOBE_COLORS.base]);
		expect(options.markerElevation).toBe(GLOBE_MARKER_ELEVATION);
		expect(options.markers).toEqual([]);
		expect(options.arcs).toEqual([]);
	});

	it('passes through markers and arcs', () => {
		const markers = buildGlobeMarkers([marker()]);
		const arcs = buildGlobeArcs([arc()], 0, false);
		const options = createGlobeOptions({
			width: 400,
			height: 400,
			dpr: 2,
			phi: 0,
			markers,
			arcs
		});
		expect(options.markers).toEqual(markers);
		expect(options.arcs).toEqual(arcs);
	});
});
