import { describe, expect, it } from 'vitest';

import { nextTabIndex } from './tabs';

describe('tablist keyboard navigation', () => {
	it('moves with ArrowLeft/ArrowRight and wraps at both ends', () => {
		expect(nextTabIndex(0, 2, 'ArrowRight')).toBe(1);
		expect(nextTabIndex(1, 2, 'ArrowRight')).toBe(0);
		expect(nextTabIndex(0, 2, 'ArrowLeft')).toBe(1);
		expect(nextTabIndex(1, 5, 'ArrowLeft')).toBe(0);
		expect(nextTabIndex(0, 5, 'ArrowLeft')).toBe(4);
	});

	it('handles Home/End and ignores unrelated or invalid input', () => {
		expect(nextTabIndex(2, 5, 'Home')).toBe(0);
		expect(nextTabIndex(2, 5, 'End')).toBe(4);
		expect(nextTabIndex(2, 5, 'Tab')).toBeNull();
		expect(nextTabIndex(2, 5, 'Enter')).toBeNull();
		expect(nextTabIndex(-1, 5, 'ArrowRight')).toBeNull();
		expect(nextTabIndex(5, 5, 'ArrowRight')).toBeNull();
		expect(nextTabIndex(0, 0, 'ArrowRight')).toBeNull();
	});
});
