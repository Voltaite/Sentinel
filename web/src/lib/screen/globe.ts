import type { Arc, COBEOptions, Marker } from 'cobe';

import type { ScreenArc, ScreenMarker } from './aggregate';

/** sRGB components in the 0..1 range cobe expects. */
export type GlobeColor = [number, number, number];

/**
 * Screen globe palette. Kept in one place so the WebGL scene, labels and
 * fallbacks agree; values are converted from the page's signal colors:
 * background #040b12, cyan #3bf0b0, attack red #ff566b, source amber #ffb454.
 */
export const GLOBE_COLORS = {
	/** Opaque-ish globe surface just above the page background. */
	base: [0.024, 0.078, 0.114] as GlobeColor,
	/** Flat land dots. */
	map: [0.231, 0.941, 0.69] as GlobeColor,
	/** Subtle rim glow for the flat globe. */
	glow: [0.02, 0.13, 0.11] as GlobeColor,
	/** Attack source marker (amber). */
	source: [1, 0.706, 0.329] as GlobeColor,
	/** Attack target marker (red). */
	target: [1, 0.337, 0.42] as GlobeColor,
	/** Country that is both source and target. */
	both: [1, 0.5, 0.43] as GlobeColor,
	/** Base attack arc (red, dimmed by weight). */
	arc: [0.86, 0.22, 0.29] as GlobeColor,
	/** Flow pulse travelling along the arc. */
	arcPulse: [1, 0.58, 0.64] as GlobeColor,
	/** Marker fallback when a color is omitted. */
	marker: [1, 0.706, 0.329] as GlobeColor
} as const;

export const GLOBE_THETA = 0.26;
export const GLOBE_SCALE = 1.04;
export const GLOBE_MARKER_ELEVATION = 0.02;
/** Centres the view on roughly 60°E (Europe, Africa and Asia) at startup. */
export const GLOBE_INITIAL_PHI = -2.6;
/** Radians per second; ~0.00375 per frame at 60 fps. */
export const GLOBE_PHI_SPEED = 0.225;
export const GLOBE_DPR_CAP = 2;
export const GLOBE_MAP_SAMPLES = 10000;
export const GLOBE_ARC_PULSE_MS = 3600;
export const GLOBE_ARC_PULSE_SEGMENT = 0.24;
/** Labels shown on the globe (top countries by alert volume). */
export const GLOBE_MAX_LABELS = 10;

/** Convert `#rrggbb` (or `#rgb`) to cobe's 0..1 RGB tuple. */
export function hexToGlobeColor(hex: string): GlobeColor {
	const raw = hex.trim().replace(/^#/, '');
	const full =
		raw.length === 3
			? raw
					.split('')
					.map((part) => part + part)
					.join('')
			: raw;
	if (!/^[0-9a-fA-F]{6}$/.test(full)) {
		throw new Error(`Invalid hex color: ${hex}`);
	}
	const channel = (offset: number) => parseInt(full.slice(offset, offset + 2), 16) / 255;
	return [channel(0), channel(2), channel(4)];
}

/** Device pixel ratio clamped to `[1, 2]` (caps canvas pixels on 3x screens). */
export function clampDpr(dpr: number | null | undefined): number {
	if (typeof dpr !== 'number' || !Number.isFinite(dpr)) return 1;
	return Math.min(Math.max(dpr, 1), GLOBE_DPR_CAP);
}

export interface GlobeProjectionState {
	phi: number;
	theta: number;
	/** Canvas CSS width / height. */
	aspect: number;
	scale?: number;
	offset?: [number, number];
	dpr?: number;
	width?: number;
	height?: number;
	flatten?: number;
	markerElevation?: number;
}

export interface GlobeProjectedPoint {
	/** 0..1 horizontal position inside the canvas (left to right). */
	x: number;
	/** 0..1 vertical position inside the canvas (top to bottom). */
	y: number;
	/** False when the point is on the far side of the globe. */
	visible: boolean;
}

const DEG_TO_RAD = Math.PI / 180;

/** Unit sphere point for `[lat, lng]` using the same axes as cobe. */
function locationToUnitVector(location: readonly [number, number]): [number, number, number] {
	const lat = location[0] * DEG_TO_RAD;
	const lng = location[1] * DEG_TO_RAD - Math.PI;
	const cosLat = Math.cos(lat);
	return [-cosLat * Math.cos(lng), Math.sin(lat), cosLat * Math.sin(lng)];
}

/**
 * Mirror of cobe 2.2.1's internal marker projection (no flatten, no offset by
 * default). Used to hide labels on the far side of the globe; cobe itself
 * positions the marker dots and arc anchors.
 */
export function projectGlobePoint(
	location: readonly [number, number],
	state: GlobeProjectionState
): GlobeProjectedPoint {
	const phi = Number.isFinite(state.phi) ? state.phi : 0;
	const theta = Number.isFinite(state.theta) ? state.theta : 0;
	const flatten = Number.isFinite(state.flatten) ? (state.flatten as number) : 0;
	const elevation = Number.isFinite(state.markerElevation)
		? (state.markerElevation as number)
		: 0;
	const scale = Number.isFinite(state.scale) ? (state.scale as number) : 1;
	const aspect = Number.isFinite(state.aspect) && state.aspect > 0 ? state.aspect : 1;
	const offset = state.offset ?? [0, 0];
	const dpr = Number.isFinite(state.dpr) && (state.dpr as number) > 0 ? (state.dpr as number) : 1;
	const width = Number.isFinite(state.width) && (state.width as number) > 0 ? (state.width as number) : 1;
	const height =
		Number.isFinite(state.height) && (state.height as number) > 0 ? (state.height as number) : 1;

	const unit = locationToUnitVector(location);
	const radius = 0.8 + elevation;
	// cobe scales the marker point by (0.8 + markerElevation), then rotates by phi.
	const px = unit[0] * radius;
	const py = unit[1] * radius;
	const pz = unit[2] * radius;
	const cosPhi = Math.cos(phi);
	const sinPhi = Math.sin(phi);
	const tx = cosPhi * px + sinPhi * pz;
	const ty = py;
	const tz = cosPhi * pz - sinPhi * px;

	const flattenFactor = Math.max(1 - flatten, 0.01);
	const baseRadius = 0.8 / flattenFactor;
	const tilt = theta * flattenFactor;
	const cosTilt = Math.cos(tilt);
	const sinTilt = Math.sin(tilt);
	const length = Math.hypot(tx, ty, tz) || Number.EPSILON;
	const longitude = Math.atan2(tx, tz);
	const latitude = flattenFactor * Math.asin(Math.max(-1, Math.min(1, ty / length)));
	const adjustedLongitude = flattenFactor * longitude;
	const distance = baseRadius + length - 0.8;
	const h = Math.cos(latitude) * Math.sin(adjustedLongitude) * distance;
	const a = Math.sin(latitude) * distance;
	const b = Math.cos(latitude) * Math.cos(adjustedLongitude) * distance;
	const g = cosTilt * a - sinTilt * (b + baseRadius - 0.8);

	const flattenScale = Math.max(1 - flatten, 0.01);
	const sinFlattenA = Math.sin(Math.min(flattenScale * Math.PI, Math.PI / 2)) / flattenScale;
	const sinFlattenB = Math.sin((flattenScale * Math.PI) / 2) / flattenScale;
	const projectionScale =
		(scale * Math.min(aspect / sinFlattenA, 1 / sinFlattenB)) / Math.min(aspect, 1);

	const offsetX = (offset[0] * projectionScale * dpr) / width;
	const offsetY = (offset[1] * projectionScale * dpr) / height;
	const x = (h / aspect * projectionScale + offsetX + 1) / 2;
	const y = (-g * projectionScale + offsetY + 1) / 2;

	const visible =
		(sinTilt * a + cosTilt * b >= 0 ||
			Math.hypot(h, g - sinTilt * (baseRadius - 0.8)) >= baseRadius) &&
		(flattenFactor >= 0.5 || Math.abs(longitude) <= Math.PI);

	return { x, y, visible };
}

/** Marker radius: small pins for rare countries, larger ones for busy ones. */
export function markerSizeForCount(count: number, pulse = 0): number {
	const safeCount = Number.isFinite(count) ? Math.max(0, count) : 0;
	const weight = Math.min(safeCount, 12) / 12;
	const base = 0.03 + weight * 0.03;
	const pulseBoost = Number.isFinite(pulse) ? Math.max(0, Math.min(1, pulse)) * 0.014 : 0;
	return base + pulseBoost;
}

export function markerColorForRole(role: ScreenMarker['role'] | string): GlobeColor {
	if (role === 'target') return [...GLOBE_COLORS.target] as GlobeColor;
	if (role === 'both') return [...GLOBE_COLORS.both] as GlobeColor;
	return [...GLOBE_COLORS.source] as GlobeColor;
}

/** Smooth 0..1 pulse used for target marker size. */
export function targetPulse(animMs: number, index: number, animate = true): number {
	if (!animate) return 0;
	const time = (Number.isFinite(animMs) ? animMs : 0) / 1000;
	const phase = time * 2.1 + index * 0.75;
	return (Math.sin(phase) + 1) / 2;
}

/**
 * Convert aggregated markers into cobe markers. Deliberately omits cobe's
 * optional `id`: cobe creates DOM anchor elements and `--cobe-*` head styles
 * for marked ids, while label tracking is done by the Svelte projection.
 * Target markers pulse in size.
 */
export function buildGlobeMarkers(
	markers: readonly ScreenMarker[],
	animMs = 0,
	animate = true
): Marker[] {
	return markers.map((marker, index) => {
		const pulse = marker.role === 'source' ? 0 : targetPulse(animMs, index, animate);
		return {
			location: [marker.location[0], marker.location[1]] as [number, number],
			size: markerSizeForCount(marker.count, pulse),
			color: markerColorForRole(marker.role)
		};
	});
}

/** Arc base color brightens with normalized weight (0..1). */
export function arcBaseColor(weight: number, maxWeight: number): GlobeColor {
	const safeMax = Number.isFinite(maxWeight) && maxWeight > 0 ? maxWeight : 1;
	const ratio = Number.isFinite(weight) ? Math.max(0, Math.min(1, weight / safeMax)) : 0;
	const strength = 0.55 + ratio * 0.45;
	return [
		GLOBE_COLORS.arc[0] * strength,
		GLOBE_COLORS.arc[1] * strength,
		GLOBE_COLORS.arc[2] * strength
	];
}

/**
 * Moving arc segment for one attack link. Returns a `[start, end]` range in
 * 0..1 or null when the pulse is fully collapsed. Heavier links move faster.
 */
export function arcPulseProgress(
	animMs: number,
	index: number,
	weight: number,
	maxWeight: number
): [number, number] | null {
	const safeMax = Number.isFinite(maxWeight) && maxWeight > 0 ? maxWeight : 1;
	const ratio = Number.isFinite(weight) ? Math.max(0, Math.min(1, weight / safeMax)) : 0;
	const duration = GLOBE_ARC_PULSE_MS - ratio * 1100;
	const time = Number.isFinite(animMs) ? Math.max(0, animMs) : 0;
	const cycle = (time / duration + index * 0.6180339887) % 1;
	const head = cycle * (1 + GLOBE_ARC_PULSE_SEGMENT);
	const start = Math.max(0, Math.min(1, head - GLOBE_ARC_PULSE_SEGMENT));
	const end = Math.max(0, Math.min(1, head));
	if (end - start < 0.002) return null;
	return [start, end];
}

/**
 * Build cobe arcs: one full dim arc per link plus a bright travelling pulse.
 * `animate: false` renders only the static full arcs (reduced motion).
 */
export function buildGlobeArcs(
	arcs: readonly ScreenArc[],
	animMs = 0,
	animate = true
): Arc[] {
	const maxWeight = arcs.reduce((max, arc) => Math.max(max, arc.weight), 0) || 1;
	const result: Arc[] = [];
	arcs.forEach((arc, index) => {
		const from: [number, number] = [arc.from[0], arc.from[1]];
		const to: [number, number] = [arc.to[0], arc.to[1]];
		result.push({
			from,
			to,
			color: arcBaseColor(arc.weight, maxWeight),
			progress: 1
		});
		if (!animate) return;
		const pulse = arcPulseProgress(animMs, index, arc.weight, maxWeight);
		if (!pulse) return;
		result.push({
			from,
			to,
			color: [...GLOBE_COLORS.arcPulse] as GlobeColor,
			progress: pulse
		});
	});
	return result;
}

export interface GlobeOptionInput {
	width: number;
	height: number;
	dpr: number;
	phi: number;
	markers?: Marker[];
	arcs?: Arc[];
}

export interface GlobeUpdateInput {
	phi: number;
	markers: Marker[];
	arcs: Arc[];
	/** Include only when the canvas CSS size actually changed (init/resize). */
	width?: number;
	height?: number;
}

/**
 * Build the cobe `update` payload. Animation frames pass only phi/markers/arcs;
 * width/height are included only for actual size changes, because cobe resets
 * the canvas backing store whenever width/height are present. DPR is fixed at
 * creation and never updated here.
 */
export function createGlobeUpdate(input: GlobeUpdateInput): Partial<COBEOptions> {
	const update: Partial<COBEOptions> = {
		phi: input.phi,
		markers: input.markers,
		arcs: input.arcs
	};
	if (input.width !== undefined && input.height !== undefined) {
		update.width = Math.max(1, Math.round(input.width));
		update.height = Math.max(1, Math.round(input.height));
	}
	return update;
}

/** Base cobe options for the dark flat-dot globe. */
export function createGlobeOptions(input: GlobeOptionInput): COBEOptions {
	const width = Math.max(1, Math.round(input.width));
	const height = Math.max(1, Math.round(input.height));
	return {
		width,
		height,
		devicePixelRatio: clampDpr(input.dpr),
		phi: input.phi,
		theta: GLOBE_THETA,
		mapSamples: GLOBE_MAP_SAMPLES,
		mapBrightness: 1.85,
		mapBaseBrightness: 0,
		mapColor: [...GLOBE_COLORS.map] as GlobeColor,
		mapFade: 0.32,
		shading: 0,
		baseColor: [...GLOBE_COLORS.base] as GlobeColor,
		glowColor: [...GLOBE_COLORS.glow] as GlobeColor,
		markerColor: [...GLOBE_COLORS.marker] as GlobeColor,
		markers: input.markers ?? [],
		arcs: input.arcs ?? [],
		arcColor: [...GLOBE_COLORS.arc] as GlobeColor,
		arcWidth: 1.15,
		arcHeight: 0.26,
		markerElevation: GLOBE_MARKER_ELEVATION,
		markerSurface: 0,
		flatten: 0,
		dark: 0,
		diffuse: 1,
		opacity: 1,
		offset: [0, 0],
		scale: GLOBE_SCALE
	};
}
