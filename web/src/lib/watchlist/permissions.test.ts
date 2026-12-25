import { describe, expect, it } from 'vitest';

import { canWriteWatchlist, isWatchlistReadOnly, watchlistReadOnlyReason } from './permissions';

describe('watchlist permissions', () => {
	it('allows admin and analyst only', () => {
		expect(canWriteWatchlist('admin')).toBe(true);
		expect(canWriteWatchlist('analyst')).toBe(true);
		expect(canWriteWatchlist('viewer')).toBe(false);
		expect(canWriteWatchlist(null)).toBe(false);
		expect(canWriteWatchlist(undefined)).toBe(false);
		expect(isWatchlistReadOnly('viewer')).toBe(true);
		expect(isWatchlistReadOnly('analyst')).toBe(false);
	});

	it('returns Chinese read-only reasons with an empty reason for writers', () => {
		expect(watchlistReadOnlyReason('admin')).toBe('');
		expect(watchlistReadOnlyReason('analyst')).toBe('');
		expect(watchlistReadOnlyReason('viewer')).toContain('只读');
		expect(watchlistReadOnlyReason('viewer')).not.toContain('viewer');
		expect(watchlistReadOnlyReason('viewer')).toContain('导出');
		expect(watchlistReadOnlyReason(null)).toContain('未登录');
		expect(watchlistReadOnlyReason('unknown')).toContain('权限不足');
	});
});
