/** Automatic overview refresh period in milliseconds. */
export const OVERVIEW_AUTO_REFRESH_MS = 60_000;

export interface AutoRefreshTick {
	autoRefresh: boolean;
	visibilityState: string;
	inFlight: boolean;
}

/** Whether a 60s tick may refresh: enabled, visible tab, no request in flight. */
export function shouldAutoRefreshTick(tick: AutoRefreshTick): boolean {
	return tick.autoRefresh && tick.visibilityState === 'visible' && !tick.inFlight;
}

export interface AutoRefreshResetInput {
	viewMode: string;
	preset: string;
	filterKey: string;
	manualNonce: number;
}

/**
 * Key the auto-refresh timer effect depends on. A preset/filter change or a
 * manual refresh resets the 60s countdown so the user never gets a second
 * tick immediately after acting.
 */
export function autoRefreshResetKey(input: AutoRefreshResetInput): string {
	return `${input.viewMode}|${input.preset}|${input.filterKey}|${input.manualNonce}`;
}
