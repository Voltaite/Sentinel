import { describe, expect, it } from 'vitest';

import type { Me } from '../api/client';
import { canWriteAlerts, isReadOnlyUser, readOnlyReason } from './permissions';

describe('alert triage permissions', () => {
	it('allows admin and analyst effective roles', () => {
		expect(canWriteAlerts({ effective_role: 'admin' })).toBe(true);
		expect(canWriteAlerts({ effective_role: 'analyst' })).toBe(true);
		expect(isReadOnlyUser({ effective_role: 'analyst' })).toBe(false);
	});

	it('keeps viewer read-only with a Chinese reason', () => {
		expect(canWriteAlerts({ effective_role: 'viewer' })).toBe(false);
		expect(isReadOnlyUser({ effective_role: 'viewer' })).toBe(true);
		expect(readOnlyReason({ effective_role: 'viewer' })).toContain('只读');
		expect(readOnlyReason({ effective_role: 'viewer' })).not.toContain('viewer');
	});

	it('treats missing or anonymous-unavailable users as read-only', () => {
		expect(canWriteAlerts(null)).toBe(false);
		expect(canWriteAlerts(undefined)).toBe(false);
		expect(isReadOnlyUser(null)).toBe(true);
		expect(readOnlyReason(null)).toContain('未登录');
	});

	it('respects token-scope capped effective roles', () => {
		// A read-scope token on an admin account is reported as effective_role=viewer.
		const cappedAdmin: Pick<Me, 'role' | 'effective_role'> = {
			role: 'admin',
			effective_role: 'viewer'
		};
		expect(canWriteAlerts(cappedAdmin)).toBe(false);
		expect(isReadOnlyUser(cappedAdmin)).toBe(true);
		expect(canWriteAlerts({ effective_role: 'admin' })).toBe(true);
		const elevated: Pick<Me, 'role' | 'effective_role'> = {
			role: 'viewer',
			effective_role: 'admin'
		};
		expect(canWriteAlerts(elevated)).toBe(true);
	});

	it('allows open-mode anonymous identity because effective_role is admin', () => {
		expect(canWriteAlerts({ effective_role: 'admin' })).toBe(true);
	});
});
