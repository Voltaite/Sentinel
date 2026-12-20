import { describe, expect, it } from 'vitest';

import { applyMotionPreference, prefersReducedMotion } from './motion';

describe('applyMotionPreference', () => {
	const option = {
		animationDuration: 250,
		series: [{ type: 'bar', data: [1, 2] }]
	};

	it('leaves the option untouched when reduced motion is not requested', () => {
		const result = applyMotionPreference(option, false);
		expect(result).toBe(option);
		expect(result).not.toHaveProperty('animation', false);
	});

	it('forces animation off without mutating the original option', () => {
		const result = applyMotionPreference(option, true) as {
			animation?: boolean;
			animationDuration?: number;
			series?: unknown;
		};
		expect(result).not.toBe(option);
		expect(result.animation).toBe(false);
		expect(result.animationDuration).toBe(250);
		expect(result.series).toBe(option.series);
		expect(option).not.toHaveProperty('animation');
	});
});

describe('prefersReducedMotion', () => {
	it('is false in a non-browser environment', () => {
		expect(prefersReducedMotion()).toBe(false);
	});
});
