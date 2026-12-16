/**
 * Pure helpers for the `/alerts` list request ticket. The page keeps one
 * incrementing ticket and only the latest request may clear the loading
 * skeleton; a silent refresh that becomes the latest request must also be
 * able to end a loading state started by an earlier non-silent request.
 */
export function nextRequestTicket(current: number): number {
	return current + 1;
}

export function loadingOnStart(current: boolean, silent: boolean): boolean {
	return silent ? current : true;
}

/** True when a finishing request is still the latest one. */
export function isLatestRequest(ticket: number, latest: number): boolean {
	return ticket === latest;
}

/** The latest finishing request always clears loading, silent or not. */
export function shouldClearLoading(ticket: number, latest: number): boolean {
	return ticket === latest;
}
