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
	isOtherSankeyNode,
	isUngroupedSankeyNode,
	withAssetGroupFilter,
	withDestPortFilter,
	withEventTypeFilter,
	withSankeyNodeFilter,
	withSignatureFilter,
	withSourceFilter,
	withTargetFilter
} from './links';
import {
	DASHBOARD_TIME_PRESETS,
	buildDashboardQuery,
	buildDashboardWindowQuery,
	dashboardFilterKey,
	decideDashboardUrlSync,
	hasExplicitDashboardRange,
	parseDashboardFilters,
	parseDashboardSearch,
	parseOverviewWindow,
	presetFrom,
	serializeDashboardFilters,
	serializeDashboardSearch,
	serializeOverviewWindow,
	validateDashboardQueryString,
	windowPresetRange
} from './params';

describe('dashboard filter parameter reuse', () => {
	const raw =
		'q=ssh&from=2026-12-15T00:00:00Z&to=2026-12-16T00:00:00Z&sensor_id=sensor-a' +
		'&signature_id=2001,2002&severity=3,1,1&event_type=scan_probe,brute_force&asset=web-1' +
		'&asset_name=web%2Cdb' +
		'&src_ip=%3A%3Affff%3A10.0.0.5&dst_ip=2001%3Adb8%3A%3A10&dst_port=443&proto=TCP&asset_group=dmz';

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
			cidr: '',
			dst_port: '443',
			proto: 'TCP',
			asset_group: 'dmz',
			host_compromised: false,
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

	it('retains proto and drops the alerts-only status filter from the dashboard query', () => {
		const filters = {
			...emptyAlertFilters(),
			sensor_id: 'sensor-a',
			dst_port: '443',
			proto: 'TCP',
			host_compromised: true,
			status: 'acknowledged'
		};
		const query = buildDashboardQuery(filters);
		expect(query).toMatchObject({ sensor_id: 'sensor-a', dst_port: '443', proto: 'TCP' });
		expect(query).not.toHaveProperty('status');
		expect(query).not.toHaveProperty('host_compromised');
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
			proto: 'TCP',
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
			proto: 'TCP',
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
		expect(validateDashboardQueryString('from=2026-12-16')).toContain('标准时间格式');
		expect(
			validateDashboardQueryString('from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z')
		).toBe('开始时间必须早于结束时间');
	});

	it('exposes the 1h / 24h / 7d / 30d presets using the shared presetFrom helper', () => {
		expect(DASHBOARD_TIME_PRESETS.map((preset) => preset.hours)).toEqual([1, 24, 168, 720]);
		const now = Date.parse('2026-12-16T12:00:00Z');
		expect(presetFrom(24, now)).toBe('2026-12-15T12:00:00.000Z');
	});

	it('drops host_compromised from dashboard state while still validating raw values', () => {
		expect(validateDashboardQueryString('host_compromised=true')).toBeNull();
		expect(validateDashboardQueryString('host_compromised=yes')).toBe('仅看失陷主机取值无效');
		const state = parseDashboardSearch('host_compromised=true');
		expect(state.mode).toBe('overview');
		expect(state.filters.host_compromised).toBe(false);
		expect(serializeDashboardSearch(state.filters, '24h').toString()).toBe('');
		expect(parseDashboardFilters('host_compromised=true').host_compromised).toBe(false);
		expect(parseDashboardFilters('host_compromised=true&event_type=scan_probe')).toMatchObject({
			event_type: 'scan_probe',
			host_compromised: false
		});
		expect(
			serializeDashboardSearch(
				parseDashboardFilters('host_compromised=true&event_type=scan_probe'),
				'24h'
			).toString()
		).toBe('event_type=scan_probe');
		const sync = decideDashboardUrlSync({
			search: 'host_compromised=true',
			currentFilters: emptyAlertFilters(),
			urlInitialized: true
		});
		expect(sync.validationError).toBeNull();
		expect(sync.filtersChanged).toBe(false);
		expect(sync.filters.host_compromised).toBe(false);
		expect(sync.action).toBe('noop');
		const invalid = decideDashboardUrlSync({
			search: 'host_compromised=yes',
			currentFilters: emptyAlertFilters(),
			urlInitialized: true
		});
		expect(invalid.action).toBe('invalid');
		expect(invalid.validationError).toBe('仅看失陷主机取值无效');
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
		const filters = {
			...emptyAlertFilters(),
			event_type: 'scan_probe',
			sensor_id: 's-1',
			host_compromised: true
		};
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
		expect(params.get('host_compromised')).toBe('true');

		const noFocus = new URLSearchParams(dashboardAlertsSearch(filters, window));
		expect(noFocus.get('alert_id')).toBeNull();
		expect(noFocus.get('host_compromised')).toBe('true');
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
		expect(isUngroupedSankeyNode({ kind: 'asset_group', id: 'group:__ungrouped__' })).toBe(true);
		expect(isUngroupedSankeyNode({ kind: 'asset_group', id: 'group:未分组' })).toBe(false);
		expect(isUngroupedSankeyNode({ kind: 'source', id: 'group:__ungrouped__' })).toBe(false);
		expect(filterFromSankeyNode({ kind: 'asset_group', id: 'group:未分组' })).toEqual({
			asset_group: '未分组'
		});
		expect(filterFromSankeyNode({ kind: 'event_type', id: 'type:scan_probe' })).toBeNull();
		expect(filterFromSankeyNode({ kind: 'target', id: 'target:10.0.0.5:bad' })).toBeNull();

		expect(filterFromSankeyNode({ kind: 'source', id: 'src:__other__' })).toBeNull();
		expect(filterFromSankeyNode({ kind: 'event_type', id: 'type:__other__' })).toBeNull();
		expect(filterFromSankeyNode({ kind: 'target', id: 'target:__other__' })).toBeNull();
		expect(filterFromSankeyNode({ kind: 'asset_group', id: 'group:__other__' })).toBeNull();
		expect(isOtherSankeyNode({ kind: 'source', id: 'src:__other__' })).toBe(true);
		expect(isOtherSankeyNode({ kind: 'event_type', id: 'type:__other__' })).toBe(true);
		expect(isOtherSankeyNode({ kind: 'target', id: 'target:__other__' })).toBe(true);
		expect(isOtherSankeyNode({ kind: 'asset_group', id: 'group:__other__' })).toBe(true);
		expect(isOtherSankeyNode({ kind: 'source', id: 'src:1.2.3.4' })).toBe(false);
		expect(isOtherSankeyNode({ kind: 'asset_group', id: 'group:__ungrouped__' })).toBe(false);
		expect(isOtherSankeyNode({ kind: 'asset_group', id: 'group:foo:__other__' })).toBe(false);
		expect(isOtherSankeyNode({ kind: 'target', id: 'target:1.2.3.4:80:__other__' })).toBe(false);
		expect(
			filterFromSankeyNode({ kind: 'asset_group', id: 'group:foo:__other__' })
		).toEqual({ asset_group: 'foo:__other__' });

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
		expect(withSankeyNodeFilter(base, { kind: 'source', id: 'src:__other__' })).toBeNull();
		expect(withSankeyNodeFilter(base, { kind: 'target', id: 'target:__other__' })).toBeNull();
		expect(
			withSankeyNodeFilter(base, { kind: 'asset_group', id: 'group:foo:__other__' })
				?.asset_group
		).toBe('foo:__other__');
		expect(
			withSankeyNodeFilter(base, { kind: 'target', id: 'target:1.2.3.4:80:__other__' })
		).toBeNull();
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

describe('dashboard window parameter coexistence', () => {
	it('parses window alongside legacy alert filters', () => {
		const state = parseDashboardSearch('window=7d&event_type=scan_probe&severity=1%2C3&dst_port=443');
		expect(state.window).toBe('7d');
		expect(state.mode).toBe('filtered');
		expect(state.validationError).toBeNull();
		expect(state.filters.event_type).toBe('scan_probe');
		expect(state.filters.severity).toEqual([1, 3]);
		expect(state.filters.dst_port).toBe('443');
	});

	it('defaults window to 24h and opens the overview for a window-only URL', () => {
		expect(parseDashboardSearch('').window).toBe('24h');
		expect(parseDashboardSearch('').mode).toBe('overview');
		expect(parseDashboardSearch('window=1h')).toMatchObject({
			window: '1h',
			mode: 'overview',
			validationError: null
		});
		expect(parseDashboardSearch('window=bogus').window).toBe('24h');
	});

	it('reports invalid filters and keeps them in filtered mode', () => {
		const invalid = parseDashboardSearch('window=1h&severity=abc');
		expect(invalid.mode).toBe('filtered');
		expect(invalid.window).toBe('1h');
		expect(invalid.validationError).toContain('严重级别');
	});

	it('round-trips filters and window; default 24h is omitted from the URL', () => {
		const filters = parseDashboardFilters('event_type=scan_probe&sensor_id=sensor-a');
		expect(serializeDashboardSearch(filters, '24h').toString()).toBe(
			'sensor_id=sensor-a&event_type=scan_probe'
		);
		const withWindow = serializeDashboardSearch(filters, '7d');
		expect(withWindow.get('window')).toBe('7d');
		expect(withWindow.get('event_type')).toBe('scan_probe');
		expect(withWindow.get('sensor_id')).toBe('sensor-a');
		expect(serializeOverviewWindow('24h')).toBeNull();
		expect(parseOverviewWindow('1h')).toBe('1h');
	});
});

describe('overview click filters', () => {
	it('sets signature_id and dst_port filters without dropping other conditions', () => {
		const base = { ...emptyAlertFilters(), event_type: 'scan_probe', severity: [1] };
		const bySignature = withSignatureFilter(base, 2001);
		expect(bySignature.signature_id).toBe('2001');
		expect(bySignature.event_type).toBe('scan_probe');
		expect(base.signature_id).toBe('');

		const byPort = withDestPortFilter(bySignature, 443);
		expect(byPort.dst_port).toBe('443');
		expect(byPort.signature_id).toBe('2001');
		expect(withDestPortFilter(bySignature, '0').dst_port).toBe('0');
		expect(withDestPortFilter(bySignature, '65535').dst_port).toBe('65535');
		expect(withDestPortFilter(bySignature, '70000').dst_port).toBe('');
		expect(withDestPortFilter(bySignature, 'abc').dst_port).toBe('');
		expect(withDestPortFilter(bySignature, '').dst_port).toBe('');
	});
});

describe('filtered view window semantics', () => {
	const now = Date.parse('2026-12-20T12:00:00.000Z');

	it('maps 1h / 24h / 7d presets to exact RFC 3339 ranges', () => {
		for (const [preset, hours] of [
			['1h', 1],
			['24h', 24],
			['7d', 24 * 7]
		] as const) {
			const range = windowPresetRange(preset, now);
			expect(range.to).toBe('2026-12-20T12:00:00.000Z');
			expect(Date.parse(range.to) - Date.parse(range.from)).toBe(hours * 3_600_000);
			expect(range.from).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
		}
	});

	it('derives from/to from the preset when the URL has no explicit range', () => {
		const filters = {
			...emptyAlertFilters(),
			event_type: 'network_attack',
			signature_id: '2001',
			status: 'open'
		};
		expect(hasExplicitDashboardRange(filters)).toBe(false);
		const sevenDay = buildDashboardWindowQuery(filters, '7d', now);
		expect(sevenDay).toEqual({
			event_type: 'network_attack',
			signature_id: '2001',
			from: '2026-12-13T12:00:00.000Z',
			to: '2026-12-20T12:00:00.000Z'
		});
		expect(sevenDay).not.toHaveProperty('status');

		const oneHour = buildDashboardWindowQuery(emptyAlertFilters(), '1h', now);
		expect(oneHour.from).toBe('2026-12-20T11:00:00.000Z');
		expect(oneHour.to).toBe('2026-12-20T12:00:00.000Z');
	});

	it('keeps explicit from/to ahead of the window preset', () => {
		const explicit = {
			...emptyAlertFilters(),
			from: '2026-12-01T00:00:00Z',
			to: '2026-12-02T00:00:00Z',
			event_type: 'scan_probe'
		};
		expect(hasExplicitDashboardRange(explicit)).toBe(true);
		const query = buildDashboardWindowQuery(explicit, '1h', now);
		expect(query).toEqual({
			from: '2026-12-01T00:00:00Z',
			to: '2026-12-02T00:00:00Z',
			event_type: 'scan_probe'
		});

		const onlyFrom = { ...emptyAlertFilters(), from: '2026-12-01T00:00:00Z' };
		expect(hasExplicitDashboardRange(onlyFrom)).toBe(true);
		expect(buildDashboardWindowQuery(onlyFrom, '7d', now)).toEqual({
			from: '2026-12-01T00:00:00Z'
		});
	});

	it('includes the preset, filters and explicit from/to in the reload key', () => {
		const filters = { ...emptyAlertFilters(), event_type: 'scan_probe' };
		const base = dashboardFilterKey(filters, '24h');
		expect(dashboardFilterKey({ ...filters }, '24h')).toBe(base);
		expect(dashboardFilterKey(filters, '7d')).not.toBe(base);
		expect(
			dashboardFilterKey({ ...filters, from: '2026-12-19T00:00:00Z' }, '24h')
		).not.toBe(base);
		expect(dashboardFilterKey({ ...filters, src_ip: '10.0.0.5' }, '24h')).not.toBe(base);
	});
});
