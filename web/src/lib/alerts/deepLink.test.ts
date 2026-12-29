import { describe, expect, it } from 'vitest';

import {
	MAX_U64_DECIMAL,
	decideAlertUrlSync,
	isCurrentFocus,
	parseFocusAlertId
} from './deepLink';
import { emptyAlertFilters, parseAlertFilters } from './filters';

describe('parseFocusAlertId', () => {
	it('accepts decimal u64 ids and normalizes leading zeros', () => {
		expect(parseFocusAlertId(null)).toEqual({ alertId: null, error: null, raw: null });
		expect(parseFocusAlertId(undefined)).toEqual({ alertId: null, error: null, raw: null });
		expect(parseFocusAlertId('')).toEqual({ alertId: null, error: null, raw: null });
		expect(parseFocusAlertId('   ')).toEqual({ alertId: null, error: null, raw: null });
		expect(parseFocusAlertId(' 42 ')).toEqual({ alertId: '42', error: null, raw: '42' });
		expect(parseFocusAlertId('00123')).toEqual({ alertId: '123', error: null, raw: '00123' });
		expect(parseFocusAlertId('0')).toEqual({ alertId: '0', error: null, raw: '0' });
		expect(parseFocusAlertId(MAX_U64_DECIMAL)).toEqual({
			alertId: MAX_U64_DECIMAL,
			error: null,
			raw: MAX_U64_DECIMAL
		});
	});

	it('rejects non-digits and out-of-range values with Chinese messages', () => {
		for (const raw of ['abc', '12a', '-1', '1.5', '+1', '0x10']) {
			const parsed = parseFocusAlertId(raw);
			expect(parsed.alertId).toBeNull();
			expect(parsed.error).toContain('告警 ID 格式无效');
			expect(parsed.raw).toBe(raw);
		}
		const overflow = parseFocusAlertId('18446744073709551616');
		expect(overflow.alertId).toBeNull();
		expect(overflow.error).toContain('有效范围');
		expect(overflow.error).toContain(MAX_U64_DECIMAL);
		expect(parseFocusAlertId('99999999999999999999').error).toContain('有效范围');
	});
});

describe('decideAlertUrlSync', () => {
	const base = { ...emptyAlertFilters(), severity: [1] };

	it('reloads on the initial URL and on filter changes', () => {
		expect(
			decideAlertUrlSync({
				search: '',
				currentFilters: emptyAlertFilters(),
				urlInitialized: false,
				lastFocusKey: null
			}).action
		).toBe('reload');

		const changed = decideAlertUrlSync({
			search: 'severity=1',
			currentFilters: emptyAlertFilters(),
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(changed.action).toBe('reload');
		expect(changed.filtersChanged).toBe(true);
		expect(changed.filters.severity).toEqual([1]);
	});

	it('reloads on the new S9 filter fields and rejects malformed values', () => {
		const base = emptyAlertFilters();
		for (const [search, expected] of [
			['src_ip=10.0.0.5', { src_ip: '10.0.0.5' }],
			['dst_ip=2001:db8::10', { dst_ip: '2001:db8::10' }],
			['dst_port=443', { dst_port: '443' }],
			['dst_port=0', { dst_port: '0' }],
			['asset_group=dmz', { asset_group: 'dmz' }]
		] as const) {
			const decision = decideAlertUrlSync({
				search,
				currentFilters: base,
				urlInitialized: true,
				lastFocusKey: null
			});
			expect(decision.action).toBe('reload');
			expect(decision.validationError).toBeNull();
			expect(decision.filters).toMatchObject(expected);
		}

		for (const search of ['src_ip=not-ip', 'dst_ip=10.0.0.0%2F24', 'dst_port=65536', 'asset_group=']) {
			const decision = decideAlertUrlSync({
				search,
				currentFilters: base,
				urlInitialized: true,
				lastFocusKey: null
			});
			expect(decision.action, search).toBe('invalid');
			expect(decision.validationError, search).not.toBeNull();
		}
	});

	it('syncs host_compromised true/false changes and rejects invalid raw values', () => {
		const base = emptyAlertFilters();
		const enabled = decideAlertUrlSync({
			search: 'host_compromised=true',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(enabled.action).toBe('reload');
		expect(enabled.validationError).toBeNull();
		expect(enabled.filters.host_compromised).toBe(true);

		const noop = decideAlertUrlSync({
			search: 'host_compromised=TRUE',
			currentFilters: enabled.filters,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(noop.action).toBe('noop');
		expect(noop.filters.host_compromised).toBe(true);

		const cleared = decideAlertUrlSync({
			search: '',
			currentFilters: enabled.filters,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(cleared.action).toBe('reload');
		expect(cleared.filters.host_compromised).toBe(false);

		const disabled = decideAlertUrlSync({
			search: 'host_compromised=false',
			currentFilters: enabled.filters,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(disabled.action).toBe('reload');
		expect(disabled.filters.host_compromised).toBe(false);

		const invalid = decideAlertUrlSync({
			search: 'host_compromised=maybe',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(invalid.action).toBe('invalid');
		expect(invalid.validationError).toBe('仅看失陷主机取值无效');
	});

	it('handles alert_id add, change and clear even when normalized filters are equal', () => {
		const added = decideAlertUrlSync({
			search: 'severity=1&alert_id=123',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(added.filtersChanged).toBe(false);
		expect(added.focusChanged).toBe(true);
		expect(added.action).toBe('focus');
		expect(added.focus.alertId).toBe('123');

		const changed = decideAlertUrlSync({
			search: 'severity=1&alert_id=456',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: '123'
		});
		expect(changed.action).toBe('focus');
		expect(changed.focus.alertId).toBe('456');

		const cleared = decideAlertUrlSync({
			search: 'severity=1',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: '123'
		});
		expect(cleared.filtersChanged).toBe(false);
		expect(cleared.focusChanged).toBe(true);
		expect(cleared.action).toBe('clear-focus');
		expect(cleared.focus.alertId).toBeNull();
	});

	it('reports focus-error for a malformed alert_id without a list reload', () => {
		const decision = decideAlertUrlSync({
			search: 'severity=1&alert_id=abc',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(decision.filtersChanged).toBe(false);
		expect(decision.action).toBe('focus-error');
		expect(decision.focus.alertId).toBeNull();
		expect(decision.focus.error).toContain('告警 ID 格式无效');
	});

	it('shows the error state for an invalid raw token even when normalization is equal', () => {
		const decision = decideAlertUrlSync({
			search: 'severity=',
			currentFilters: emptyAlertFilters(),
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(decision.filters).toEqual(emptyAlertFilters());
		expect(decision.filtersChanged).toBe(false);
		expect(decision.validationError).toBe('严重级别不能为空');
		expect(decision.action).toBe('invalid');
	});

	it('ignores a search that only reorders equivalent filters', () => {
		const current = { ...emptyAlertFilters(), severity: [1, 3] };
		const decision = decideAlertUrlSync({
			search: 'severity=3,1',
			currentFilters: current,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(decision.filtersChanged).toBe(false);
		expect(decision.focusChanged).toBe(false);
		expect(decision.action).toBe('noop');
		expect(decision.validationError).toBeNull();
	});

	it('reloads and carries the requested focus when filters and alert_id change together', () => {
		const decision = decideAlertUrlSync({
			search: 'severity=2&alert_id=999',
			currentFilters: base,
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(decision.action).toBe('reload');
		expect(decision.filtersChanged).toBe(true);
		expect(decision.filters.severity).toEqual([2]);
		expect(decision.focus.alertId).toBe('999');
	});

	it('keeps invalid alert_id notice on initial load without blocking list reload', () => {
		const decision = decideAlertUrlSync({
			search: 'alert_id=not-a-number&severity=1',
			currentFilters: emptyAlertFilters(),
			urlInitialized: false,
			lastFocusKey: null
		});
		expect(decision.action).toBe('reload');
		expect(decision.focus.error).toContain('告警 ID 格式无效');
	});

	it('normalizes filters with the same parser used by /alerts', () => {
		const decision = decideAlertUrlSync({
			search: 'sensor_id=sensor-a&severity=3,1',
			currentFilters: parseAlertFilters('sensor_id=sensor-a&severity=1,3'),
			urlInitialized: true,
			lastFocusKey: null
		});
		expect(decision.action).toBe('noop');
	});
});

describe('isCurrentFocus', () => {
	it('accepts only the matching token and active focus id', () => {
		expect(isCurrentFocus(2, 2, '123', '123')).toBe(true);
		expect(isCurrentFocus(1, 2, '123', '123')).toBe(false);
		expect(isCurrentFocus(2, 2, '123', '456')).toBe(false);
		expect(isCurrentFocus(2, 2, '123', null)).toBe(false);
	});
});
