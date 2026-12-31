import { describe, expect, it } from 'vitest';

import {
	ApiError,
	STATUS_FILTER_LIMIT_MESSAGE,
	type AlertGroupEventItem,
	type AlertGroupRule
} from '../api/client';
import { parseAlertFilters } from './filters';
import {
	GROUP_MIXED_LABEL,
	MAX_GROUP_BATCH,
	OTHER_RULE_SOURCE_LABEL,
	allPageGroupsSelected,
	buildEventAlertsQuery,
	buildGroupEventsQuery,
	buildGroupStateRequest,
	buildGroupStateScope,
	clearGroupTriageErrors,
	groupBatchValidationError,
	groupEventKey,
	groupKey,
	groupKeyOf,
	expandedCacheNeedsLoad,
	groupRuleDisplay,
	groupRuleSourceLabel,
	groupStateErrorMessage,
	intersectEventWindow,
	mutationGuardCurrent,
	parseGroupKey,
	planExpandedCacheRefresh,
	refreshEpochCurrent,
	removeSelectedGroupKeys,
	reconcileSelectedGroupKeys,
	resolveSelectedGroupSelectors,
	somePageGroupsSelected,
	summarizeGroupTriage,
	togglePageGroupSelection
} from './group';
import type { AlertGroupItem } from '../api/client';

const group = {
	sensor_id: 'sensor-a',
	src_ip: '10.0.0.5',
	dst_ip: '10.0.0.10',
	dst_port: 443,
	proto: 'TCP'
};

function rule(overrides: Partial<AlertGroupRule> = {}): AlertGroupRule {
	return {
		signature_id: 9001,
		signature: 'ET MALWARE Test',
		signature_zh: '恶意软件测试规则',
		rule_source: 'et/open',
		count: 3,
		severity: 1,
		...overrides
	};
}

function groupItem(overrides: Partial<AlertGroupItem> = {}): AlertGroupItem {
	return {
		sensor_id: 'sensor-a',
		src_ip: '10.0.0.5',
		dst_ip: '10.0.0.10',
		dst_port: 443,
		proto: 'TCP',
		event_count: 2,
		alert_count: 5,
		first_ts: '2026-12-16T03:04:00.000000Z',
		last_ts: '2026-12-16T03:05:00.000000Z',
		severity: 1,
		triage_status: 'open',
		triage_counts: { open: 5 },
		rules: [rule()],
		host_compromised: false,
		...overrides
	};
}

describe('group keys', () => {
	it('encodes all five key fields without ambiguity and copies request key fields', () => {
		const key = groupKey(group);
		expect(JSON.parse(key)).toEqual([
			'sensor-a',
			'10.0.0.5',
			'10.0.0.10',
			443,
			'TCP'
		]);
		expect(key).toBe(groupKey({ ...group }));
		expect(key).not.toBe(groupKey({ ...group, src_ip: '10.0.0.6' }));
		expect(key).not.toBe(groupKey({ ...group, dst_port: 80 }));
		expect(key).not.toBe(groupKey({ ...group, proto: 'UDP' }));
		expect(groupKeyOf(group)).toEqual({
			sensor_id: 'sensor-a',
			src_ip: '10.0.0.5',
			dst_ip: '10.0.0.10',
			dst_port: 443,
			proto: 'TCP'
		});
		expect(groupEventKey(key, '2026-12-16T03:04:00.000000Z')).toBe(
			JSON.stringify([key, '2026-12-16T03:04:00.000000Z'])
		);
	});
});

describe('group key parsing and selected-key resolution', () => {
	it('round-trips a selection key and rejects malformed keys', () => {
		const key = groupKey(group);
		expect(parseGroupKey(key)).toEqual(group);
		expect(groupKey(parseGroupKey(key)!)).toBe(key);
		for (const bad of [
			'not-json',
			'[]',
			'["sensor-a","10.0.0.1","10.0.0.2",443]',
			'["","10.0.0.1","10.0.0.2",443,"TCP"]',
			'["sensor-a","10.0.0.1","10.0.0.2","443","TCP"]',
			'["sensor-a","10.0.0.1","10.0.0.2",65536,"TCP"]',
			'["sensor-a","10.0.0.1","10.0.0.2",443,null]'
		]) {
			expect(parseGroupKey(bad), bad).toBeNull();
		}
	});

	it('round-trips groups whose proto is empty and keeps proto explicit in queries', () => {
		const emptyProto = { ...group, proto: '' };
		const key = groupKey(emptyProto);
		expect(JSON.parse(key)).toEqual([
			'sensor-a',
			'10.0.0.5',
			'10.0.0.10',
			443,
			''
		]);
		expect(parseGroupKey(key)).toEqual(emptyProto);
		expect(groupKey(parseGroupKey(key)!)).toBe(key);
		expect(resolveSelectedGroupSelectors([key])).toEqual({
			groups: [emptyProto],
			invalidKeys: []
		});

		const filters = parseAlertFilters('');
		const eventsQuery = buildGroupEventsQuery(emptyProto, filters, { limit: 20 });
		expect(eventsQuery.proto).toBe('');
		expect('proto' in eventsQuery).toBe(true);
		const rawQuery = buildEventAlertsQuery(
			emptyProto,
			{
				event_start: '2026-12-16T03:04:00.000000Z',
				event_end: '2026-12-16T03:05:00.000000Z'
			},
			filters
		);
		expect(rawQuery?.proto).toBe('');
		expect(rawQuery && 'proto' in rawQuery).toBe(true);
		const stateRequest = buildGroupStateRequest([emptyProto], filters, 'closed');
		expect(stateRequest.groups[0].proto).toBe('');

		expect(
			parseGroupKey(JSON.stringify(['sensor-a', '10.0.0.5', '10.0.0.10', 443, '  TCP  ']))
		).toEqual({ ...group, proto: 'TCP' });
		expect(
			parseGroupKey(JSON.stringify(['sensor-a', '10.0.0.5', '10.0.0.10', 443, '   ']))
		).toEqual(emptyProto);
	});

	it('resolves selectors without loaded rows and reports invalid keys for cleanup', () => {
		const second = { ...group, dst_port: 8443 };
		const other = { ...group, proto: 'UDP' };
		expect(
			resolveSelectedGroupSelectors([groupKey(group), 'bad', groupKey(second), groupKey(group), groupKey(other)])
		).toEqual({
			groups: [group, second, other],
			invalidKeys: ['bad']
		});
		expect(resolveSelectedGroupSelectors([])).toEqual({ groups: [], invalidKeys: [] });
	});
});

describe('group state scope and requests', () => {
	it('converts active list filters into backend arrays and keeps only set fields', () => {
		const filters = parseAlertFilters(
			'from=2026-12-16T00:00:00Z&to=2026-12-16T12:00:00Z&sensor_id=sensor-a' +
				'&signature_id=2001,2002&severity=3,1&event_type=scan_probe,malware_c2' +
				'&asset=web-1,db-1&asset_name=web%2Cdb&src_ip=%3A%3Affff%3A10.0.0.5' +
				'&dst_ip=10.0.0.10&dst_port=0443&proto=TCP&asset_group=core' +
				'&host_compromised=true&status=open&q=ssh'
		);
		expect(buildGroupStateScope(filters)).toEqual({
			from: '2026-12-16T00:00:00Z',
			to: '2026-12-16T12:00:00Z',
			sensor_id: 'sensor-a',
			signature_id: [2001, 2002],
			severity: [1, 3],
			event_type: ['scan_probe', 'malware_c2'],
			asset: ['web-1', 'db-1'],
			asset_name: 'web,db',
			src_ip: '10.0.0.5',
			dst_ip: '10.0.0.10',
			dst_port: 443,
			proto: 'TCP',
			asset_group: 'core',
			host_compromised: true,
			status: 'open',
			q: 'ssh'
		});
		expect(buildGroupStateScope(parseAlertFilters(''))).toEqual({});
	});

	it('keeps scope.status separate from the target status', () => {
		const filters = parseAlertFilters('status=open&proto=UDP');
		const body = buildGroupStateRequest(
			[groupItem()],
			filters,
			'closed',
			'  investigated  ',
			' u-7 '
		);
		expect(body).toEqual({
			groups: [groupKeyOf(group)],
			scope: { proto: 'UDP', status: 'open' },
			status: 'closed',
			note: '  investigated  ',
			assignee_id: 'u-7'
		});
	});

	it('deduplicates groups and omits blank notes and open assignees', () => {
		const other = { ...group, dst_port: 8443 };
		const body = buildGroupStateRequest(
			[groupItem(), groupItem(), groupItem(other)],
			parseAlertFilters(''),
			'open',
			'   ',
			'u-1'
		);
		expect(body.groups).toEqual([groupKeyOf(group), groupKeyOf(other)]);
		expect(body.scope).toEqual({});
		expect(body.status).toBe('open');
		expect(body).not.toHaveProperty('note');
		expect(body).not.toHaveProperty('assignee_id');
	});
});

describe('group events and event alert queries', () => {
	const filters = parseAlertFilters(
		'from=2026-12-16T03:04:30Z&to=2026-12-16T04:00:00Z&sensor_id=other' +
			'&signature_id=2001&severity=1&asset=web-1&asset_name=web%2Cdb' +
			'&src_ip=192.0.2.1&dst_ip=192.0.2.2&dst_port=80&proto=UDP' +
			'&asset_group=core&host_compromised=true&status=open&q=ssh'
	);

	it('builds the events query with the group key authoritative and scope filters kept', () => {
		expect(
			buildGroupEventsQuery(group, filters, { limit: 20, cursor: 'next' })
		).toEqual({
			sensor_id: 'sensor-a',
			src_ip: '10.0.0.5',
			dst_ip: '10.0.0.10',
			dst_port: 443,
			proto: 'TCP',
			limit: 20,
			cursor: 'next',
			from: '2026-12-16T03:04:30Z',
			to: '2026-12-16T04:00:00Z',
			signature_id: '2001',
			severity: '1',
			asset: 'web-1',
			asset_name: 'web,db',
			asset_group: 'core',
			host_compromised: true,
			status: 'open',
			q: 'ssh'
		});
	});

	it('intersects an event bucket with the active from/to window', () => {
		expect(
			intersectEventWindow(
				'2026-12-16T03:04:00.000000Z',
				'2026-12-16T03:05:00.000000Z',
				'',
				''
			)
		).toEqual({
			from: '2026-12-16T03:04:00.000000Z',
			to: '2026-12-16T03:05:00.000000Z',
			empty: false
		});
		// Filter from later than bucket start, filter to earlier than bucket end.
		expect(
			intersectEventWindow(
				'2026-12-16T03:04:00.000000Z',
				'2026-12-16T03:05:00.000000Z',
				'2026-12-16T03:04:30.000Z',
				'2026-12-16T03:04:45.000Z'
			)
		).toEqual({
			from: '2026-12-16T03:04:30.000Z',
			to: '2026-12-16T03:04:45.000Z',
			empty: false
		});
		// Filter narrower on one side keeps the bucket boundary on the other.
		const left = intersectEventWindow(
			'2026-12-16T03:04:00.000000Z',
			'2026-12-16T03:05:00.000000Z',
			'2026-12-16T03:04:10.000Z',
			''
		);
		expect(left).toEqual({
			from: '2026-12-16T03:04:10.000Z',
			to: '2026-12-16T03:05:00.000000Z',
			empty: false
		});
		// Touching at a boundary is an empty half-open interval.
		expect(
			intersectEventWindow(
				'2026-12-16T03:04:00.000000Z',
				'2026-12-16T03:05:00.000000Z',
				'2026-12-16T03:05:00.000Z',
				''
			).empty
		).toBe(true);
		expect(
			intersectEventWindow(
				'2026-12-16T03:04:00.000000Z',
				'2026-12-16T03:05:00.000000Z',
				'',
				'2026-12-16T03:04:00.000Z'
			).empty
		).toBe(true);
	});

	it('builds the raw-alert query with the intersection and group key overrides', () => {
		const event: Pick<AlertGroupEventItem, 'event_start' | 'event_end'> = {
			event_start: '2026-12-16T03:04:00.000000Z',
			event_end: '2026-12-16T03:05:00.000000Z'
		};
		expect(buildEventAlertsQuery(group, event, filters)).toEqual({
			from: '2026-12-16T03:04:30Z',
			to: '2026-12-16T03:05:00.000000Z',
			signature_id: '2001',
			severity: '1',
			asset: 'web-1',
			asset_name: 'web,db',
			asset_group: 'core',
			host_compromised: true,
			status: 'open',
			q: 'ssh',
			sensor_id: 'sensor-a',
			src_ip: '10.0.0.5',
			dst_ip: '10.0.0.10',
			dst_port: '443',
			proto: 'TCP'
		});
		expect(
			buildEventAlertsQuery(group, event, parseAlertFilters('from=2026-12-16T03:05:00Z'))
		).toBeNull();
	});
});

describe('rule source badges', () => {
	it('maps known sources to neutral functional names and unknown/empty to other', () => {
		expect(groupRuleSourceLabel('et/open')).toBe('通用威胁检测规则');
		expect(groupRuleSourceLabel('abuse.ch/sslbl-cert')).toBe('恶意证书指纹规则');
		expect(groupRuleSourceLabel('abuse.ch/threatfox')).toBe('恶意软件情报规则');
		expect(groupRuleSourceLabel('abuse.ch/urlhaus')).toBe('恶意 URL 拦截规则');
		expect(groupRuleSourceLabel('pawpatrules')).toBe('扩展检测规则');
		expect(groupRuleSourceLabel('the-hunters-ledger/open')).toBe('威胁活动检测规则');
		expect(groupRuleSourceLabel('offseq/mirage')).toBe('攻击者情报规则');
		expect(groupRuleSourceLabel('ipfire/dbl')).toBe('恶意域名拦截规则');
		expect(groupRuleSourceLabel('julioliraup/antiphishing')).toBe('钓鱼站点拦截规则');
		expect(groupRuleSourceLabel('ipsum')).toBe('恶意扫描 IP 规则');
		expect(groupRuleSourceLabel('local')).toBe('本地自定义规则');
		expect(groupRuleSourceLabel('behavior')).toBe('行为检测规则');
		expect(groupRuleSourceLabel('protocol_anomaly')).toBe('协议异常检测');
		expect(groupRuleSourceLabel('protocol_anomaly')).not.toMatch(
			/protocol_anomaly|suricata|clickhouse|eve/i
		);
		expect(groupRuleSourceLabel('')).toBe(OTHER_RULE_SOURCE_LABEL);
		expect(groupRuleSourceLabel('   ')).toBe(OTHER_RULE_SOURCE_LABEL);
		expect(groupRuleSourceLabel(null)).toBe(OTHER_RULE_SOURCE_LABEL);
		expect(groupRuleSourceLabel('custom-source')).toBe(OTHER_RULE_SOURCE_LABEL);
		expect(groupRuleSourceLabel('abuse.ch/other')).toBe(OTHER_RULE_SOURCE_LABEL);
		expect(OTHER_RULE_SOURCE_LABEL).toBe('其他规则');
		for (const key of [
			'et/open',
			'abuse.ch/sslbl-cert',
			'abuse.ch/threatfox',
			'abuse.ch/urlhaus',
			'pawpatrules',
			'the-hunters-ledger/open',
			'offseq/mirage',
			'ipfire/dbl',
			'julioliraup/antiphishing',
			'ipsum',
			'local',
			'behavior',
			'protocol_anomaly',
			'unknown'
		]) {
			expect(groupRuleSourceLabel(key)).not.toMatch(
				/abuse\.ch|threatfox|urlhaus|sslbl|emerging|et\/open|ipsum|pawpatrules|\bpaw\b|hunters-ledger|offseq|mirage|ipfire|\bdbl\b|julioliraup|antiphishing/i
			);
		}
	});

	it('formats rule labels, debrands signatures and counts', () => {
		const display = groupRuleDisplay(
			rule({
				signature: 'ThreatFox NetSupportManager RAT botnet C2 traffic',
				signature_zh: '恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信',
				rule_source: 'abuse.ch/threatfox',
				count: 1200
			})
		);
		expect(display.label).toBe('恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信');
		expect(display.sourceLabel).toBe('恶意软件情报规则');
		expect(display.countLabel).toBe('×1,200');
		expect(display.title).not.toMatch(/threatfox/i);
		expect(display.key).toContain('9001');
		const fallback = groupRuleDisplay(rule({ signature: '', signature_zh: null }));
		expect(fallback.label).toBe('规则签名');
		expect(fallback.sourceLabel).toBe('通用威胁检测规则');
	});
});

describe('group triage summary', () => {
	it('labels uniform status using shared Chinese triage labels', () => {
		expect(summarizeGroupTriage('open', { open: 5 })).toMatchObject({
			mixed: false,
			label: '待处理',
			detail: '待处理 5'
		});
		expect(summarizeGroupTriage('acknowledged', { acknowledged: 2 })).toMatchObject({
			mixed: false,
			label: '已确认'
		});
		expect(summarizeGroupTriage('closed', { closed: 3 })).toMatchObject({
			mixed: false,
			label: '已关闭'
		});
		expect(summarizeGroupTriage('false_positive', { false_positive: 1 })).toMatchObject({
			mixed: false,
			label: '误报'
		});
	});

	it('labels mixed groups with per-status counts in a fixed order', () => {
		const summary = summarizeGroupTriage('mixed', {
			false_positive: 1,
			open: 100,
			closed: 25,
			acknowledged: 2
		});
		expect(summary.mixed).toBe(true);
		expect(summary.label).toBe(GROUP_MIXED_LABEL);
		expect(summary.label).toBe('混合状态');
		expect(summary.counts).toEqual([
			{ status: 'open', label: '待处理', count: 100 },
			{ status: 'acknowledged', label: '已确认', count: 2 },
			{ status: 'closed', label: '已关闭', count: 25 },
			{ status: 'false_positive', label: '误报', count: 1 }
		]);
		expect(summary.detail).toBe('待处理 100 · 已确认 2 · 已关闭 25 · 误报 1');
	});

	it('infers mixed state from counts and ignores zero/unknown entries safely', () => {
		expect(summarizeGroupTriage('open', { open: 2, closed: 1 })).toMatchObject({
			mixed: true,
			label: '混合状态',
			detail: '待处理 2 · 已关闭 1'
		});
		expect(summarizeGroupTriage('bogus', { open: 0 })).toMatchObject({
			mixed: false,
			label: '待处理',
			detail: ''
		});
		expect(summarizeGroupTriage('mixed', null).label).toBe('混合状态');
	});
});

describe('group selection helpers', () => {
	const groups = [groupItem(), groupItem({ dst_port: 8443 }), groupItem({ proto: 'UDP' })];
	const keys = groups.map(groupKey);

	it('reconciles selected keys to loaded groups', () => {
		expect(reconcileSelectedGroupKeys([], groups)).toEqual([]);
		expect(reconcileSelectedGroupKeys([keys[0], 'stale', keys[2]], groups)).toEqual([
			keys[0],
			keys[2]
		]);
	});

	it('computes all/some page selection and toggles the current page', () => {
		expect(allPageGroupsSelected(groups, [])).toBe(false);
		expect(allPageGroupsSelected(groups, keys)).toBe(true);
		expect(somePageGroupsSelected(groups, [keys[1]])).toBe(true);
		expect(somePageGroupsSelected(groups, keys)).toBe(true);
		expect(somePageGroupsSelected(groups, ['stale'])).toBe(false);
		expect(togglePageGroupSelection([keys[0], 'stale'], groups, true)).toEqual([
			keys[0],
			'stale',
			keys[1],
			keys[2]
		]);
		expect(togglePageGroupSelection([...keys, 'stale'], groups, false)).toEqual(['stale']);
		expect(removeSelectedGroupKeys(keys, [keys[0], keys[2]])).toEqual([keys[1]]);
	});

	it('validates batch selection bounds', () => {
		expect(groupBatchValidationError(0)).toBe('请先选择至少一个告警组');
		expect(groupBatchValidationError(1)).toBeNull();
		expect(groupBatchValidationError(MAX_GROUP_BATCH)).toBeNull();
		expect(groupBatchValidationError(MAX_GROUP_BATCH + 1)).toContain(String(MAX_GROUP_BATCH));
	});
});

describe('expanded cache refresh plan', () => {
	it('keeps expanded groups open but clears every child cache for reload', () => {
		const plan = planExpandedCacheRefresh({
			expandedGroups: { g1: true, g2: false },
			groupEvents: { g1: { loaded: true }, g2: { loaded: true } },
			expandedEvents: { e1: true, e2: false },
			eventAlerts: { e1: { loaded: true }, e2: { loaded: true } },
			visibleGroupKeys: ['g1', 'g2']
		});
		expect(plan.expandedGroups).toEqual({ g1: true });
		expect(plan.reloadGroupKeys).toEqual(['g1']);
		expect(plan.groupEvents).toEqual({});
		expect(plan.expandedEvents).toEqual({});
		expect(plan.eventAlerts).toEqual({});
		// Expanded group reloads its events from page one; its events collapse.
		expect(expandedCacheNeedsLoad(plan.groupEvents.g1, true)).toBe(true);
		expect(expandedCacheNeedsLoad(plan.eventAlerts.e1, true)).toBe(true);
	});

	it('collapsed groups lose loaded caches so re-expanding requests fresh data', () => {
		// Simulate expand -> collapse -> triage invalidation -> re-expand.
		const expandedGroups = { g1: true };
		const groupEvents = { g1: { items: 3, loaded: true } };
		expandedGroups.g1 = false;
		const plan = planExpandedCacheRefresh({
			expandedGroups,
			groupEvents,
			expandedEvents: { e1: true },
			eventAlerts: { e1: { loaded: true } },
			visibleGroupKeys: ['g1']
		});
		expect(plan.expandedGroups).toEqual({});
		expect(plan.reloadGroupKeys).toEqual([]);
		expect(plan.groupEvents).toEqual({});
		expect(expandedCacheNeedsLoad(plan.groupEvents.g1, true)).toBe(true);
		// Re-expanding the group starts a fresh load instead of showing old rows.
		expect(expandedCacheNeedsLoad(undefined, true)).toBe(true);
		expect(expandedCacheNeedsLoad({ loaded: false, loading: true }, true)).toBe(false);
	});

	it('drops expanded groups that disappeared from the visible list', () => {
		const plan = planExpandedCacheRefresh({
			expandedGroups: { visible: true, gone: true },
			groupEvents: { visible: {}, gone: {} },
			expandedEvents: {},
			eventAlerts: {},
			visibleGroupKeys: ['visible']
		});
		expect(plan.expandedGroups).toEqual({ visible: true });
		expect(plan.reloadGroupKeys).toEqual(['visible']);
	});
});

describe('mutation and refresh guards', () => {
	it('clears all or only selected per-group errors', () => {
		const errors = { a: 'first error', b: 'second error' };
		expect(clearGroupTriageErrors(errors)).toEqual({});
		expect(clearGroupTriageErrors(errors, ['a'])).toEqual({ b: 'second error' });
		expect(clearGroupTriageErrors(errors, ['a', 'b'])).toEqual({});
		expect(errors).toEqual({ a: 'first error', b: 'second error' });
	});

	it('checks token and generation together', () => {
		expect(mutationGuardCurrent(2, 2, 5, 5)).toBe(true);
		expect(mutationGuardCurrent(1, 2, 5, 5)).toBe(false);
		expect(mutationGuardCurrent(2, 2, 4, 5)).toBe(false);
		expect(refreshEpochCurrent(3, 3)).toBe(true);
		expect(refreshEpochCurrent(3, 4)).toBe(false);
	});
});

describe('group state error mapping', () => {
	const error = (status: number, code: string, detail = '') =>
		new ApiError(status, code, detail);

	it('maps permission and validation failures to actionable Chinese', () => {
		expect(groupStateErrorMessage(error(403, 'forbidden'))).toContain('无权执行告警组处置操作');
		expect(groupStateErrorMessage(error(403, 'forbidden'), { batch: true })).toContain(
			'批量告警组处置操作'
		);
		expect(groupStateErrorMessage(error(403, 'csrf_failed'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(groupStateErrorMessage(error(403, 'anonymous'))).toContain('匿名操作不可用');
		expect(
			groupStateErrorMessage(
				error(400, 'invalid_argument', 'selected groups contain more than 2000 alerts')
			)
		).toContain('超过 2000 条');
		expect(
			groupStateErrorMessage(
				error(400, 'invalid_argument', 'one or more selected groups have no matching alerts in scope')
			)
		).toContain('没有匹配的告警');
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'note must be at most 4096 bytes'))
		).toContain('4096');
		expect(
			groupStateErrorMessage(
				error(400, 'invalid_argument', 'assignee_id must be omitted when status is open')
			)
		).toContain('不能指定负责人');
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'status must be one of open'))
		).toContain('处置状态无效');
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'groups must contain between 1 and 200 unique groups'))
		).toContain('最多 200 组');
		expect(groupStateErrorMessage(error(409, 'conflict'))).toContain('操作冲突');
		expect(groupStateErrorMessage(error(500, 'internal'))).toContain('服务处理失败');
		expect(groupStateErrorMessage(error(500, 'internal'))).toContain('均未修改');
		expect(
			groupStateErrorMessage(
				error(
					400,
					'invalid_argument',
					'status filter matches or excludes more than 1000 alert_state rows globally; clear the status filter for the grouped view'
				)
			)
		).toBe(STATUS_FILTER_LIMIT_MESSAGE);
		expect(
			groupStateErrorMessage(
				error(
					400,
					'invalid_argument',
					'status filter matches or excludes more than 1000 alert_state rows globally; clear the status filter for the grouped view'
				),
				{ batch: true }
			)
		).toBe(STATUS_FILTER_LIMIT_MESSAGE);
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'proto must be at most 64 bytes'))
		).toContain('协议筛选过长');
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'proto must be at most 64 UTF-8 bytes'))
		).toContain('协议筛选过长');
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'proto must not be empty'))
		).toContain('协议筛选不能为空');
		expect(
			groupStateErrorMessage(error(400, 'invalid_argument', 'dst_port must be an integer between 0 and 65535'))
		).toContain('目的端口');
		expect(groupStateErrorMessage(new ApiError(503, 'unavailable', ''))).toBe(
			'数据服务暂不可用，请稍后重试'
		);
	});
});
