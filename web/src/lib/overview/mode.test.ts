import { describe, expect, it } from 'vitest';

import { dashboardViewMode, hasAlertFilterParams } from './mode';

describe('overview vs filtered view determination', () => {
	it('opens the overview when only window or unknown params are present', () => {
		expect(dashboardViewMode('')).toBe('overview');
		expect(dashboardViewMode('window=1h')).toBe('overview');
		expect(dashboardViewMode('window=7d&foo=bar')).toBe('overview');
		expect(hasAlertFilterParams('window=24h')).toBe(false);
		expect(hasAlertFilterParams('q=&event_type=')).toBe(false);
	});

	it('opens the filtered view for any non-empty alert filter parameter', () => {
		for (const query of [
			'from=2026-12-15T00:00:00Z',
			'to=2026-12-16T00:00:00Z',
			'sensor_id=sensor-a',
			'signature_id=2001',
			'severity=1%2C3',
			'event_type=scan_probe',
			'asset=web-1',
			'asset_name=web',
			'src_ip=10.0.0.5',
			'dst_ip=10.0.0.10',
			'dst_port=443',
			'proto=TCP',
			'asset_group=dmz',
			'q=ssh',
			'status=open'
		]) {
			expect(hasAlertFilterParams(query)).toBe(true);
			expect(dashboardViewMode(query)).toBe('filtered');
		}
		expect(dashboardViewMode('window=1h&event_type=scan_probe')).toBe('filtered');
	});

	it('keeps invalid filter parameters in the filtered error path', () => {
		expect(dashboardViewMode('severity=abc')).toBe('filtered');
		expect(dashboardViewMode('severity=')).toBe('filtered');
		expect(dashboardViewMode('from=not-a-time')).toBe('filtered');
	});
});
