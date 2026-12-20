/** Pure helper for reduced-motion chart options. */
export type MotionChartOption = Record<string, unknown>;

/** Disable ECharts animation when the user prefers reduced motion. */
export function applyMotionPreference(
	option: MotionChartOption,
	reducedMotion: boolean
): MotionChartOption {
	if (!reducedMotion) return option;
	return { ...option, animation: false };
}

/** Whether the current environment prefers reduced motion (SSR-safe). */
export function prefersReducedMotion(): boolean {
	if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
	try {
		return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
	} catch {
		return false;
	}
}
