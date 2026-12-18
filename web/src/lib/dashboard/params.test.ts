import { describe, expect, it } from 'vitest';

import {
	buildAlertListQuery,
	emptyAlertFilters,
	parseAlertFilters,
	serializeAlertFilters,
	validateAlertQueryString
} from '../alerts/filters';
import {
	dashboardAlertsSearch,
	eventTypeTokens,
	filterFromSankeyNode,
	isEventTypeActive,
	withAssetGroupFilter,
	withEventTypeFilter,
	withSankeyNodeFilter,
	withSourceFilter,
	withTargetFilter
} from './links';
import {
	DASHBOARD_TIME_PRESETS,
	buildDashboardQuery,
	decideDashboardUrlSync,
	parseDashboardFilters,
	presetFrom,
	serializeDashboardFilters,
	validateDashboardQueryString
} from './params';

describe('dashboard filter parameter reuse', () => {
	const raw =
		'q=ssh&from=2026-12-15T00:00:00Z&to=2026-12-16T00:00:00Z&sensor_id=sensor-a' +
		'&signature_id=2001,2002&severity=3,1,1&event_type=scan_probe,brute_force&asset=web-1' +
		'&asset_name=web%2Cdb' +
		'&src_ip=%3A%3Affff%3A10.0.0.5&dst_ip=2001%3Adb8%3A%3A10&dst_port=443&asset_group=dmz';

	it('parses with the exact /alerts parser (same grammar and normalization)', () => {
		expect(parseDashboardFilters(raw)).toEqual(parseAlertFilters(raw));
		expect(parseDashboardFilters(raw)).toEqual({
			q: 'ssh',
			from: '2026-12-15T00:00:00Z',
			to: '2026-12-16T00:00:00Z',
			sensor_id: 'sensor-a',
			signature_id: '2001,2002',
			severity: [1, 3],
			event_type: 'scan_probe,brute_force',
			asset: 'web-1',
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '2001:db8::10',
			dst_port: '443',
			asset_group: 'dmz',
			status: ''
		});
	});

	it('serializes to URL with the same canonical form as /alerts', () => {
		const filters = {
			...emptyAlertFilters(),
			sensor_id: ' sensor-a ',
			severity: [3, 1],
			asset: 'db-1'
		};
		const params = serializeDashboardFilters(filters);
		expect(params.toString()).toBe(serializeAlertFilters(filters).toString());
		expect(params.toString()).toBe('sensor_id=sensor-a&severity=1%2C3&asset=db-1');
	});

	it('drops the alerts-only status filter from the dashboard query', () => {
		const filters = {
			...emptyAlertFilters(),
			sensor_id: 'sensor-a',
			status: 'acknowledged'
		};
		const query = buildDashboardQuery(filters);
		expect(query).toMatchObject({ sensor_id: 'sensor-a' });
		expect(query).not.toHaveProperty('status');
	});

	it('builds the GET /api/v1/dashboard query with the same fields as alerts', () => {
		const filters = {
			...emptyAlertFilters(),
			q: 'dns',
			from: '2026-12-15T00:00:00Z',
			severity: [2, 1],
			event_type: 'scan_probe',
			asset: 'db-1',
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '2001:db8::10',
			dst_port: '443',
			asset_group: 'dmz'
		};
		expect(buildDashboardQuery(filters)).toEqual(buildAlertListQuery(filters));
		expect(buildDashboardQuery(filters)).toEqual({
			q: 'dns',
			from: '2026-12-15T00:00:00Z',
			severity: '1,2',
			event_type: 'scan_probe',
			asset: 'db-1',
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '2001:db8::10',
			dst_port: '443',
			asset_group: 'dmz'
		});
		expect(buildDashboardQuery(emptyAlertFilters())).toEqual({});
	});

	it('validates raw URL query strings like /alerts', () => {
		expect(validateDashboardQueryString('')).toBeNull();
		expect(validateDashboardQueryString('severity=1,3&from=2026-12-16T00:00:00Z')).toBeNull();
		expect(validateDashboardQueryString('severity=abc')).toBe(
			validateAlertQueryString('severity=abc')
		);
		expect(validateDashboardQueryString('from=2026-12-16')).toContain('RFC 3339');
		expect(
			validateDashboardQueryString('from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z')
		).toBe('开始时间必须早于结束时间');
	});

	it('exposes the 1h / 24h / 7d / 30d presets using the shared presetFrom helper', () => {
		expect(DASHBOARD_TIME_PRESETS.map((preset) => preset.hours)).toEqual([1, 24, 168, 720]);
		const now = Date.parse('2026-12-16T12:00:00Z');
		expect(presetFrom(24, now)).toBe('2026-12-15T12:00:00.000Z');
	});

	it('reports invalid raw URL tokens even when normalized filters are unchanged', () => {
		const current = emptyAlertFilters();
		const decision = decideDashboardUrlSync({
			search: 'severity=',
			currentFilters: current,
			urlInitialized: true
		});
		expect(decision.filters).toEqual(current);
		expect(decision.filtersChanged).toBe(false);
		expect(decision.validationError).toBe('严重级别不能为空');
		expect(decision.action).toBe('invalid');

		const initial = decideDashboardUrlSync({
			search: 'severity=abc',
			currentFilters: current,
			urlInitialized: false
		});
		expect(initial.action).toBe('invalid');
		expect(initial.validationError).toContain('严重级别');
	});

	it('skips requests for equivalent or unchanged URLs and reloads real changes', () => {
		const current = { ...emptyAlertFilters(), severity: [1, 3] };
		expect(
			decideDashboardUrlSync({
				search: 'severity=3,1',
				currentFilters: current,
				urlInitialized: true
			}).action
		).toBe('noop');

		const changed = decideDashboardUrlSync({
			search: 'severity=2&from=2026-12-16T00:00:00Z',
			currentFilters: current,
			urlInitialized: true
		});
		expect(changed.action).toBe('reload');
		expect(changed.filters.severity).toEqual([2]);
		expect(changed.filters.from).toBe('2026-12-16T00:00:00Z');
		expect(changed.validationError).toBeNull();
	});
});

describe('dashboard click filters and alert links', () => {
	it('toggles one event_type token without mutating or dropping other filters', () => {
		const base = { ...emptyAlertFilters(), sensor_id: 'sensor-a', severity: [1] };
		const selected = withEventTypeFilter(base, 'scan_probe');
		expect(selected.event_type).toBe('scan_probe');
		expect(selected.sensor_id).toBe('sensor-a');
		expect(selected.severity).toEqual([1]);
		expect(base.event_type).toBe('');

		const cleared = withEventTypeFilter(selected, 'scan_probe');
		expect(cleared.event_type).toBe('');
		expect(cleared.sensor_id).toBe('sensor-a');

		const multi = { ...base, event_type: 'scan_probe,brute_force' };
		expect(withEventTypeFilter(multi, 'scan_probe').event_type).toBe('brute_force');
		expect(withEventTypeFilter(multi, 'brute_force').event_type).toBe('scan_probe');
		expect(withEventTypeFilter(multi, 'dns_event').event_type).toBe(
			'scan_probe,brute_force,dns_event'
		);
		expect(withEventTypeFilter(multi, ' scan_probe ').event_type).toBe('brute_force');
		expect(withEventTypeFilter(selected, '').event_type).toBe('');
	});

	it('detects active tokens in a multi-select event_type filter', () => {
		expect(isEventTypeActive('scan_probe,brute_force', 'brute_force')).toBe(true);
		expect(isEventTypeActive('scan_probe,brute_force', 'scan_probe')).toBe(true);
		expect(isEventTypeActive('scan_probe,brute_force', 'dns_event')).toBe(false);
		expect(isEventTypeActive('', 'scan_probe')).toBe(false);
		expect(isEventTypeActive('scan_probe', '')).toBe(false);
		expect(eventTypeTokens('scan_probe, brute_force,scan_probe,')).toEqual([
			'scan_probe',
			'brute_force'
		]);
	});

	it('builds alerts query strings with the effective window and optional alert_id', () => {
		const filters = { ...emptyAlertFilters(), event_type: 'scan_probe', sensor_id: 's-1' };
		const window = {
			from: '2026-12-15T00:00:00Z',
			to: '2026-12-16T00:00:00Z'
		};
		const search = dashboardAlertsSearch(filters, window, { alertId: '1234567890123456789' });
		const params = new URLSearchParams(search);
		expect(params.get('event_type')).toBe('scan_probe');
		expect(params.get('sensor_id')).toBe('s-1');
		expect(params.get('from')).toBe('2026-12-15T00:00:00Z');
		expect(params.get('to')).toBe('2026-12-16T00:00:00Z');
		expect(params.get('alert_id')).toBe('1234567890123456789');

		const noFocus = new URLSearchParams(dashboardAlertsSearch(filters, window));
		expect(noFocus.get('alert_id')).toBeNull();
		expect(noFocus.get('from')).toBe('2026-12-15T00:00:00Z');
	});

	it('sets src_ip, dst_ip(+dst_port) and asset_group filters without dropping other filters', () => {
		const base = { ...emptyAlertFilters(), event_type: 'scan_probe', severity: [1] };
		const bySource = withSourceFilter(base, ' 10.0.0.5 ');
		expect(bySource.src_ip).toBe('10.0.0.5');
		expect(bySource.event_type).toBe('scan_probe');
		expect(base.src_ip).toBe('');

		const byTarget = withTargetFilter(bySource, '2001:db8::10', 443);
		expect(byTarget.src_ip).toBe('10.0.0.5');
		expect(byTarget.dst_ip).toBe('2001:db8::10');
		expect(byTarget.dst_port).toBe('443');
		expect(withTargetFilter(byTarget, '10.0.0.20').dst_port).toBe('');
		expect(withTargetFilter(byTarget, '10.0.0.20', 0).dst_port).toBe('0');

		const byGroup = withAssetGroupFilter(base, ' dmz ');
		expect(byGroup.asset_group).toBe('dmz');
		expect(byGroup.event_type).toBe('scan_probe');
		expect(serializeDashboardFilters(byGroup).get('asset_group')).toBe('dmz');
	});

	it('parses Sankey node ids into filter patches and keeps IPv6 target ports intact', () => {
		expect(filterFromSankeyNode({ kind: 'source', id: 'src:10.0.0.5' })).toEqual({
			src_ip: '10.0.0.5'
		});
		expect(filterFromSankeyNode({ kind: 'source', id: 'src:2001:db8::5' })).toEqual({
			src_ip: '2001:db8::5'
		});
		expect(
			filterFromSankeyNode({ kind: 'target', id: 'target:10.0.0.10:443' })
		).toEqual({ dst_ip: '10.0.0.10', dst_port: '443' });
		expect(
			filterFromSankeyNode({ kind: 'target', id: 'target:2001:db8::10:443' })
		).toEqual({ dst_ip: '2001:db8::10', dst_port: '443' });
		expect(
			filterFromSankeyNode({ kind: 'target', id: 'target:10.0.0.10:0' })
		).toEqual({ dst_ip: '10.0.0.10', dst_port: '0' });
		expect(filterFromSankeyNode({ kind: 'asset_group', id: 'group:dmz' })).toEqual({
			asset_group: 'dmz'
		});
		expect(filterFromSankeyNode({ kind: 'asset_group', id: 'group:__ungrouped__' })).toBeNull();
		expect(filterFromSankeyNode({ kind: 'event_type', id: 'type:scan_probe' })).toBeNull();
		expect(filterFromSankeyNode({ kind: 'target', id: 'target:10.0.0.5:bad' })).toBeNull();

		const base = { ...emptyAlertFilters(), event_type: 'scan_probe' };
		const fromSource = withSankeyNodeFilter(base, { kind: 'source', id: 'src:10.0.0.5' });
		expect(fromSource?.src_ip).toBe('10.0.0.5');
		expect(fromSource?.event_type).toBe('scan_probe');
		const fromTarget = withSankeyNodeFilter(fromSource!, {
			kind: 'target',
			id: 'target:2001:db8::10:443'
		});
		expect(fromTarget?.dst_ip).toBe('2001:db8::10');
		expect(fromTarget?.dst_port).toBe('443');
		const fromZeroPort = withSankeyNodeFilter(fromSource!, {
			kind: 'target',
			id: 'target:10.0.0.10:0'
		});
		expect(fromZeroPort?.dst_ip).toBe('10.0.0.10');
		expect(fromZeroPort?.dst_port).toBe('0');
		const fromGroup = withSankeyNodeFilter(base, { kind: 'asset_group', id: 'group:dmz' });
		expect(fromGroup?.asset_group).toBe('dmz');
		expect(withSankeyNodeFilter(base, { kind: 'asset_group', id: 'group:__ungrouped__' })).toBeNull();
	});

	it('overrides a different from/to with the effective dashboard window', () => {
		const filters = {
			...emptyAlertFilters(),
			from: '2026-12-01T00:00:00Z',
			to: '2026-12-02T00:00:00Z'
		};
		const params = new URLSearchParams(
			dashboardAlertsSearch(filters, {
				from: '2026-12-15T00:00:00Z',
				to: '2026-12-16T00:00:00Z'
			})
		);
		expect(params.get('from')).toBe('2026-12-15T00:00:00Z');
		expect(params.get('to')).toBe('2026-12-16T00:00:00Z');
	});

	it('carries the new S9 filters into /alerts deep links', () => {
		const filters = {
			...emptyAlertFilters(),
			src_ip: '::ffff:10.0.0.5',
			dst_ip: '2001:0DB8::10',
			dst_port: '443',
			asset_group: 'dmz'
		};
		const params = new URLSearchParams(
			dashboardAlertsSearch(filters, {
				from: '2026-12-15T00:00:00Z',
				to: '2026-12-16T00:00:00Z'
			})
		);
		expect(params.get('src_ip')).toBe('10.0.0.5');
		expect(params.get('dst_ip')).toBe('2001:db8::10');
		expect(params.get('dst_port')).toBe('443');
		expect(params.get('asset_group')).toBe('dmz');
	});
});
