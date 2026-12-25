import { describe, expect, it } from 'vitest';

import { isNavActive, navItems, type NavHref } from './nav';

const EXPECTED_ITEMS: { href: NavHref; label: string }[] = [
	{ href: '/dashboard', label: '总览' },
	{ href: '/alerts', label: '告警处置' },
	{ href: '/flows', label: '流量' },
	{ href: '/events', label: '事件' },
	{ href: '/rules', label: '规则' },
	{ href: '/assets', label: '资产' },
	{ href: '/tracking', label: '追踪' },
	{ href: '/sensor', label: '传感器' },
	{ href: '/settings', label: '设置' }
];

describe('navItems', () => {
	it('keeps the nine destinations in order with Chinese labels', () => {
		expect(navItems.map(({ href, label }) => ({ href, label }))).toEqual(EXPECTED_ITEMS);
		expect(navItems).toHaveLength(9);
	});

	it('uses unique hrefs', () => {
		const hrefs = navItems.map((item) => item.href);
		expect(new Set(hrefs).size).toBe(hrefs.length);
	});

	it('describes every destination', () => {
		for (const item of navItems) {
			expect(item.description.length).toBeGreaterThan(0);
		}
	});
});

describe('isNavActive', () => {
	it('matches the exact nav path', () => {
		for (const { href } of EXPECTED_ITEMS) {
			expect(isNavActive(href, href)).toBe(true);
		}
	});

	it('matches nested subpaths below a nav path', () => {
		expect(isNavActive('/alerts/alert-123', '/alerts')).toBe(true);
		expect(isNavActive('/dashboard/', '/dashboard')).toBe(true);
		expect(isNavActive('/dashboard/overview', '/dashboard')).toBe(true);
		expect(isNavActive('/settings/users', '/settings')).toBe(true);
	});

	it('does not treat a longer sibling path as a prefix match', () => {
		expect(isNavActive('/alertsx', '/alerts')).toBe(false);
		expect(isNavActive('/dashboardx', '/dashboard')).toBe(false);
		expect(isNavActive('/flows-archive', '/flows')).toBe(false);
		expect(isNavActive('/sensored', '/sensor')).toBe(false);
	});

	it('activates 总览 on /dashboard but not on the root or login path', () => {
		expect(isNavActive('/dashboard', '/dashboard')).toBe(true);
		expect(isNavActive('/', '/dashboard')).toBe(false);
		expect(isNavActive('/login', '/dashboard')).toBe(false);
	});

	it('does not activate unrelated destinations', () => {
		expect(isNavActive('/alerts', '/events')).toBe(false);
		expect(isNavActive('/alerts-overview', '/alerts')).toBe(false);
	});
});
