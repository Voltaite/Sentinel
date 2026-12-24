import { describe, expect, it } from 'vitest';

import type { PassiveHostGeo, PassiveHostProfile } from '../api/client';
import {
	PASSIVE_DEFAULT_LIMIT,
	PASSIVE_LIST_DAY_OPTIONS,
	PASSIVE_MAX_Q_CHARS,
	PASSIVE_PROFILE_DAY_OPTIONS,
	PASSIVE_TRIAGE_ORDER,
	PASSIVE_WINDOW_LIMIT_NOTE,
	buildPassiveGeoView,
	buildPassiveSeverityRows,
	buildPassiveTriageRows,
	defaultPassiveQuery,
	geoSourceLabel,
	manualAssetLabel,
	parsePassiveSearch,
	passiveHostAlertHref,
	passiveHostProfileHref,
	passiveListDays,
	passiveListQueryEqual,
	passiveProfileDays,
	passiveRetentionLabel,
	passiveRuleSourceLabel,
	serializePassiveQuery,
	serviceRoleLabel,
	truncatedLabel,
	validatePassiveQuery
} from './passive';

const emptyGeo: PassiveHostGeo = {
	country: '',
	city: '',
	asn: 0,
	org: '',
	source: 'none',
	available: false
};

const window = {
	from: '2026-12-10T00:00:00.000000Z',
	to: '2026-12-17T00:00:00.000000Z'
};

describe('passive discovery URL parameters', () => {
	it('parses defaults and full URL state', () => {
		expect(parsePassiveSearch('')).toEqual({
			query: defaultPassiveQuery(),
			error: null
		});
		expect(
			parsePassiveSearch(
				'?view=passive&type=services&days=30&q=%20http%20&limit=20&cursor=123%3A10.0.0.1&host=10.0.0.10'
			)
		).toEqual({
			query: {
				type: 'services',
				days: 30,
				q: 'http',
				limit: 20,
				cursor: '123:10.0.0.1',
				host: '10.0.0.10'
			},
			error: null
		});
		expect(parsePassiveSearch('view=passive&host=10.0.0.10&days=7').query).toEqual({
			type: 'hosts',
			days: 7,
			q: '',
			limit: PASSIVE_DEFAULT_LIMIT,
			cursor: '',
			host: '10.0.0.10'
		});
		// A 90-day profile deep link is accepted even though lists cap at 30.
		expect(parsePassiveSearch('view=passive&host=2001%3Adb8%3A%3A1&days=90').query.days).toBe(90);
	});

	it('rejects invalid type, days, limit, q and cursor with Chinese messages', () => {
		expect(parsePassiveSearch('type=unknown').error).toContain('类型');
		for (const raw of ['days=0', 'days=2', 'days=31', 'days=91', 'days=abc', 'days=']) {
			expect(parsePassiveSearch(raw).error, raw).toContain('时间窗口');
		}
		for (const raw of ['limit=0', 'limit=201', 'limit=abc', 'limit=']) {
			expect(parsePassiveSearch(raw).error, raw).toContain('每页数量');
		}
		expect(parsePassiveSearch(`q=${'a'.repeat(PASSIVE_MAX_Q_CHARS + 1)}`).error).toContain(
			'128'
		);
		expect(parsePassiveSearch(`q=${'a'.repeat(PASSIVE_MAX_Q_CHARS)}`).error).toBeNull();
		expect(parsePassiveSearch('cursor=').error).toContain('分页游标');
		expect(parsePassiveSearch(`cursor=${'a'.repeat(4097)}`).error).toContain('4096');
		expect(parsePassiveSearch(`host=${'a'.repeat(513)}`).error).toContain('主机地址过长');
	});

	it('serializes state and round-trips defaults away except view/type/days', () => {
		const defaults = serializePassiveQuery(defaultPassiveQuery());
		expect(defaults.get('view')).toBe('passive');
		expect(defaults.get('type')).toBe('hosts');
		expect(defaults.get('days')).toBe('7');
		expect(defaults.has('q')).toBe(false);
		expect(defaults.has('limit')).toBe(false);
		expect(defaults.has('cursor')).toBe(false);
		expect(defaults.has('host')).toBe(false);

		const query = {
			type: 'domains' as const,
			days: 30,
			q: '  example.test ',
			limit: 20,
			cursor: '123:self',
			host: '10.0.0.10'
		};
		const params = serializePassiveQuery(query);
		expect(params.get('view')).toBe('passive');
		expect(params.get('type')).toBe('domains');
		expect(params.get('days')).toBe('30');
		expect(params.get('q')).toBe('example.test');
		expect(params.get('limit')).toBe('20');
		expect(params.get('cursor')).toBe('123:self');
		expect(params.get('host')).toBe('10.0.0.10');
		expect(parsePassiveSearch(params.toString())).toEqual({
			query: { ...query, q: 'example.test' },
			error: null
		});
	});

	it('validates queries and compares list state separately from the host drawer', () => {
		const query = defaultPassiveQuery();
		expect(validatePassiveQuery(query)).toBeNull();
		expect(
			validatePassiveQuery({ ...query, type: 'other' as typeof query.type })
		).toContain('类型');
		expect(validatePassiveQuery({ ...query, days: 3 })).toContain('时间窗口');
		expect(validatePassiveQuery({ ...query, limit: 0 })).toContain('每页数量');
		expect(validatePassiveQuery({ ...query, q: 'x'.repeat(129) })).toContain('128');
		expect(validatePassiveQuery({ ...query, cursor: 'x'.repeat(4097) })).toContain('4096');

		expect(
			passiveListQueryEqual({ ...query, host: '10.0.0.10' }, { ...query, host: '10.0.0.11' })
		).toBe(true);
		expect(passiveListQueryEqual(query, { ...query, q: 'x' })).toBe(false);
		expect(passiveListQueryEqual(query, { ...query, days: 30 })).toBe(false);
		expect(passiveListQueryEqual(query, { ...query, cursor: '123:10.0.0.1' })).toBe(false);
	});
});

describe('passive day windows and deep links', () => {
	it('exposes the expected day options and clamps list/profile days', () => {
		expect(PASSIVE_LIST_DAY_OPTIONS.map((option) => option.days)).toEqual([1, 7, 30]);
		expect(PASSIVE_PROFILE_DAY_OPTIONS).toEqual([7, 30, 90]);
		expect(passiveListDays(1)).toBe(1);
		expect(passiveListDays(7)).toBe(7);
		expect(passiveListDays(30)).toBe(30);
		expect(passiveListDays(90)).toBe(30);
		expect(passiveListDays(12)).toBe(7);
		expect(passiveProfileDays(1)).toBe(7);
		expect(passiveProfileDays(7)).toBe(7);
		expect(passiveProfileDays(30)).toBe(30);
		expect(passiveProfileDays(90)).toBe(90);
	});

	it('builds the host profile deep link with an encoded IP and default 7 days', () => {
		expect(passiveHostProfileHref('10.0.0.10')).toBe(
			'/assets?view=passive&host=10.0.0.10&days=7'
		);
		expect(passiveHostProfileHref('2001:db8::1', 30)).toBe(
			'/assets?view=passive&host=2001%3Adb8%3A%3A1&days=30'
		);
		expect(passiveHostProfileHref('10.0.0.10', 1, '/custom')).toBe(
			'/custom?view=passive&host=10.0.0.10&days=7'
		);
		expect(passiveHostProfileHref('10.0.0.10', 90)).toContain('days=90');
	});

	it('builds recent alert links with alert_id, sensor and window', () => {
		const href = passiveHostAlertHref(
			{ alert_id: '9007199254740993', sensor_id: 'sensor-e2e' },
			window
		);
		const url = new URL(href, 'http://sentinel.test');
		expect(url.pathname).toBe('/alerts');
		expect(url.searchParams.get('alert_id')).toBe('9007199254740993');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-e2e');
		expect(url.searchParams.get('from')).toBe(window.from);
		expect(url.searchParams.get('to')).toBe(window.to);
		expect(url.searchParams.has('asset_name')).toBe(false);
	});
});

describe('passive presentation mappings', () => {
	it('maps geo availability to neutral notices without upstream names', () => {
		const internal = buildPassiveGeoView(emptyGeo, '10.0.0.10');
		expect(internal.isInternal).toBe(true);
		expect(internal.countryLabel).toBe('内网地址，无地理归属');
		expect(internal.cityLabel).toBe('—');
		expect(internal.asnLabel).toBe('—');
		expect(internal.orgLabel).toBe('—');
		expect(internal.sourceLabel).toBe('无');
		expect(internal.unavailableNotice).toBe('内网地址，无地理位置信息');

		const external = buildPassiveGeoView(emptyGeo, '203.0.113.10');
		expect(external.unavailableNotice).toBe('地理位置数据不可用');
		expect(external.countryLabel).toBe('未知');

		const alertGeo = buildPassiveGeoView(
			{
				country: 'CN',
				city: 'Hangzhou',
				asn: 37963,
				org: 'Example Org',
				source: 'alerts',
				available: true
			},
			'10.0.0.10'
		);
		expect(alertGeo.countryLabel).toBe('中国（CN）');
		expect(alertGeo.cityLabel).toBe('Hangzhou');
		expect(alertGeo.asnLabel).toBe('AS37963');
		expect(alertGeo.orgLabel).toBe('Example Org');
		expect(alertGeo.sourceLabel).toBe('告警地理信息');
		expect(alertGeo.unavailableNotice).toBeNull();
		expect(geoSourceLabel('geoip')).toBe('地理位置数据');
		expect(geoSourceLabel('none')).toBe('无');
		expect(geoSourceLabel('weird')).toBe('未知来源');
	});

	it('maps rule sources to neutral customer-facing names', () => {
		expect(passiveRuleSourceLabel('abuse.ch/threatfox')).toBe('恶意软件情报规则');
		expect(passiveRuleSourceLabel('abuse.ch/sslbl-cert')).toBe('恶意证书指纹规则');
		expect(passiveRuleSourceLabel('abuse.ch/urlhaus')).toBe('恶意 URL 拦截规则');
		expect(passiveRuleSourceLabel('behavior')).toBe('行为检测规则');
		expect(passiveRuleSourceLabel('et/open')).toBe('通用威胁检测规则');
		expect(passiveRuleSourceLabel('local')).toBe('本地自定义规则');
		expect(passiveRuleSourceLabel('abuse.ch/unknown-feed')).toBe('其他规则');
		expect(passiveRuleSourceLabel('')).toBe('其他规则');
		expect(passiveRuleSourceLabel(null)).toBe('其他规则');
		expect(passiveRuleSourceLabel('custom/rules')).toBe('其他规则');
		for (const unknown of [
			'custom/rules',
			'abuse.ch/unknown-feed',
			'ThreatFox private feed',
			'Suricata custom',
			'MaxMind GeoLite'
		]) {
			expect(passiveRuleSourceLabel(unknown), unknown).not.toMatch(
				/abuse\.ch|threatfox|suricata|maxmind|geolite|db-?ip|sslbl|urlhaus|feodo|ipsum/i
			);
		}
	});

	it('maps service roles and manual asset badges', () => {
		expect(serviceRoleLabel('source')).toBe('外联');
		expect(serviceRoleLabel('destination')).toBe('监听');
		expect(serviceRoleLabel('other')).toBe('未知');
		expect(manualAssetLabel({ name: 'db-1' })).toBe('已手工录入：db-1');
		expect(manualAssetLabel(null)).toBe('');
	});

	it('fills the four triage buckets in fixed order and formats severity rows', () => {
		const triage = buildPassiveTriageRows([{ status: 'closed', count: 2 }]);
		expect(triage.map((row) => row.status)).toEqual([...PASSIVE_TRIAGE_ORDER]);
		expect(triage.map((row) => row.label)).toEqual(['待处理', '已确认', '已关闭', '误报']);
		expect(triage.map((row) => row.count)).toEqual([0, 0, 2, 0]);

		const severity = buildPassiveSeverityRows(
			[
				{ severity: 1, count: 3 },
				{ severity: 3, count: 1 }
			],
			4
		);
		expect(severity[0]).toMatchObject({ code: 1, label: '严重', count: 3, share: 0.75 });
		expect(severity[1]).toMatchObject({ code: 3, label: '中', count: 1, share: 0.25 });
	});

	it('formats retention, window and truncation hints', () => {
		const profile = {
			retention: {
				alerts_days: 180,
				flows_days: 14,
				dns_days: 90,
				tls_days: 90,
				http_days: 90
			}
		} as unknown as PassiveHostProfile;
		expect(passiveRetentionLabel(profile.retention)).toContain('告警 180 天、流量 14 天');
		expect(passiveRetentionLabel(profile.retention)).toContain('DNS 90 天、TLS 90 天、HTTP 90 天');
		expect(PASSIVE_WINDOW_LIMIT_NOTE).toContain('列表时间窗口最长 30 天');
		expect(PASSIVE_WINDOW_LIMIT_NOTE).toContain('主机画像最长 90 天');
		expect(PASSIVE_WINDOW_LIMIT_NOTE).toContain('实时聚合');
		expect(truncatedLabel('services')).toContain('50');
		expect(truncatedLabel('domains')).toContain('50');
		expect(truncatedLabel('http')).toContain('20');
		expect(truncatedLabel('tls')).toContain('20');
		expect(truncatedLabel('recent')).toContain('20');
		expect(truncatedLabel('triage')).toContain('5000');
		expect(truncatedLabel('services-list', 30)).toContain('30');
		expect(truncatedLabel('services-list')).toContain('50');
	});
});
