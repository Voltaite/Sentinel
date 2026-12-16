import { describe, expect, it } from 'vitest';

import {
	isLatestRequest,
	loadingOnStart,
	nextRequestTicket,
	shouldClearLoading
} from './listRequest';

describe('list request loading race helpers', () => {
	it('lets a silent refresh that becomes latest end an earlier loading state', () => {
		let latest = 0;
		let loading = false;

		// Initial non-silent load starts the skeleton.
		const ticket1 = nextRequestTicket(latest);
		latest = ticket1;
		loading = loadingOnStart(loading, false);
		expect(ticket1).toBe(1);
		expect(loading).toBe(true);

		// A silent refresh supersedes it before it finishes.
		const ticket2 = nextRequestTicket(latest);
		latest = ticket2;
		loading = loadingOnStart(loading, true);
		expect(ticket2).toBe(2);
		expect(loading).toBe(true);

		// The stale request finishing must not clear loading.
		expect(isLatestRequest(ticket1, latest)).toBe(false);
		expect(shouldClearLoading(ticket1, latest)).toBe(false);

		// The latest request is silent, yet still clears loading on success/error.
		expect(isLatestRequest(ticket2, latest)).toBe(true);
		expect(shouldClearLoading(ticket2, latest)).toBe(true);
		loading = false;
		expect(loading).toBe(false);
	});

	it('does not let an old request clear loading for a newer one', () => {
		expect(shouldClearLoading(1, 3)).toBe(false);
		expect(shouldClearLoading(3, 3)).toBe(true);
	});

	it('keeps loading unchanged when a silent refresh starts without an active load', () => {
		expect(loadingOnStart(false, true)).toBe(false);
		expect(loadingOnStart(false, false)).toBe(true);
		expect(loadingOnStart(true, true)).toBe(true);
	});
});
