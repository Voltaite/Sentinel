import { describe, expect, it } from 'vitest';

import { ApiError, type WatchImportResult, type WatchTarget } from '../api/client';
import {
	WATCHLIST_FLOW_RETENTION_HINT,
	WATCHLIST_IMPORT_LIMIT_HINT,
	alertsCellCount,
	alertsCellTime,
	buildAlertSampleLink,
	buildAlertsLink,
	buildEventsLink,
	buildFlowsLink,
	buildPassiveLink,
	buildTrafficSampleLink,
	describeWatchGroupError,
	describeWatchImportError,
	describeWatchTargetError,
	emptyTargetForm,
	formatStatTime,
	hitStateClass,
	hitStateLabel,
	importIssueFieldLabel,
	importIssueReason,
	importReportSummary,
	joinTags,
	normalizeDomainValue,
	priorityMeta,
	splitTags,
	statsStatusLabel,
	targetToForm,
	targetTypeLabel,
	trafficCellCount,
	trafficCellTime,
	trafficCellTitle,
	validateGroupForm,
	validateTargetForm,
	watchSeverityMeta,
	type WatchTargetFormValues
} from './model';

function form(overrides: Partial<WatchTargetFormValues> = {}): WatchTargetFormValues {
	return {
		target_type: 'ip',
		value: '203.0.113.10',
		name: '网关',
		note: '出口设备',
		group_id: '',
		tags: '生产, 出口 生产',
		priority: 'high',
		enabled: true,
		...overrides
	};
}

describe('watchlist labels, tags and stats helpers', () => {
	it('maps target types, priorities, severities and stats statuses', () => {
		expect(targetTypeLabel('ip')).toBe('IP 地址');
		expect(targetTypeLabel('cidr')).toBe('网段');
		expect(targetTypeLabel('port')).toBe('端口');
		expect(targetTypeLabel('domain')).toBe('域名');
		expect(targetTypeLabel('other')).toBe('未知');
		expect(priorityMeta('critical')).toMatchObject({ label: '紧急' });
		expect(priorityMeta('high').label).toBe('高');
		expect(priorityMeta('normal').label).toBe('普通');
		expect(priorityMeta('low').label).toBe('低');
		for (const level of ['critical', 'high', 'normal', 'low']) {
			expect(priorityMeta(level).className).not.toMatch(/\bbg-sev\d\b(?!-)/);
		}
		expect(statsStatusLabel('ok')).toBe('正常');
		expect(statsStatusLabel('partial')).toBe('部分不可用');
		expect(statsStatusLabel('unavailable')).toBe('命中统计暂不可用');
		expect(watchSeverityMeta('critical').label).toBe('严重');
		expect(watchSeverityMeta('high').label).toBe('高');
		expect(watchSeverityMeta('medium').label).toBe('中');
		expect(watchSeverityMeta('low').label).toBe('低');
	});

	it('splits, dedupes and joins tags across commas and whitespace', () => {
		expect(splitTags(' pci, 生产，对外\n核心\tpci ')).toEqual(['pci', '生产', '对外', '核心']);
		expect(splitTags('   ')).toEqual([]);
		expect(joinTags(['pci', '生产'])).toBe('pci, 生产');
	});

	it('summarizes hit cells for unsupported, unavailable and available stats', () => {
		expect(alertsCellCount(undefined)).toBe('—');
		expect(alertsCellCount({ alerts_status: 'unsupported', traffic_status: 'ok' } as never)).toBe(
			'不适用'
		);
		expect(alertsCellCount({ alerts_status: 'unavailable', traffic_status: 'ok' } as never)).toBe(
			'—'
		);
		const stats = {
			window_days: 7,
			computed_at: '2026-12-24T00:00:00Z',
			alerts_status: 'ok',
			alerts: { count: 3, first_at: '2026-12-20T00:00:00Z', last_at: '2026-12-23T00:00:00Z' },
			traffic_status: 'ok',
			traffic: { count: 12, first_at: '2026-12-19T00:00:00Z', last_at: '2026-12-23T00:00:00Z' },
			hit: true,
			last_hit_at: '2026-12-23T00:00:00Z'
		};
		expect(alertsCellCount(stats)).toBe('3');
		expect(alertsCellCount(stats)).toContain('3');
		expect(alertsCellTime(stats)).not.toBe('');
		expect(trafficCellCount(stats)).toBe('12');
		expect(trafficCellTime(stats)).not.toBe('');
		expect(trafficCellTitle(stats)).toContain('首见');
		expect(hitStateLabel(stats)).toBe('有命中');
		expect(hitStateClass(stats)).toContain('text-ok');
		expect(hitStateLabel({ ...stats, hit: false })).toBe('无命中');
		expect(hitStateLabel({ ...stats, hit: null })).toBe('未知');
		expect(hitStateLabel(null)).toBe('未知');
		expect(formatStatTime(null)).toBe('—');
		expect(formatStatTime('2026-12-24T00:00:00Z')).not.toBe('—');
	});
});

describe('watchlist target form validation', () => {
	it('starts with defaults and maps a target back to form values', () => {
		expect(emptyTargetForm()).toEqual({
			target_type: 'ip',
			value: '',
			name: '',
			note: '',
			group_id: '',
			tags: '',
			priority: 'normal',
			enabled: true
		});
		const target: WatchTarget = {
			id: 't-1',
			target_type: 'domain',
			value: 'example.com',
			name: 'example',
			note: '备注',
			group_id: 'g-1',
			group_name: '核心',
			tags: ['a', 'b'],
			priority: 'critical',
			enabled: false,
			created_at: '2026-12-20T00:00:00Z',
			updated_at: '2026-12-21T00:00:00Z',
			stats: null
		};
		expect(targetToForm(target)).toMatchObject({
			target_type: 'domain',
			value: 'example.com',
			name: 'example',
			note: '备注',
			group_id: 'g-1',
			tags: 'a, b',
			priority: 'critical',
			enabled: false
		});
	});

	it('validates and builds create/update bodies for IP targets', () => {
		const result = validateTargetForm(
			form({
				value: ' ::ffff:203.0.113.10 ',
				name: '  ',
				note: '  ',
				group_id: '11111111-2222-3333-4444-555555555555',
				tags: ' pci, 生产，pci '
			}),
			'create'
		);
		expect(result.errors).toEqual({});
		expect(result.createInput).toEqual({
			target_type: 'ip',
			value: '203.0.113.10',
			name: null,
			note: null,
			group_id: '11111111-2222-3333-4444-555555555555',
			tags: ['pci', '生产'],
			priority: 'high',
			enabled: true
		});
		expect(result.updateInput).toEqual({
			name: '',
			note: null,
			group_id: '11111111-2222-3333-4444-555555555555',
			tags: ['pci', '生产'],
			priority: 'high',
			enabled: true
		});
		const edit = validateTargetForm(form({ name: '   ' }), 'edit');
		expect(edit.createInput).toBeNull();
		expect(edit.errors.name).toContain('不能为空');
	});

	it('rejects invalid values per type with Chinese messages', () => {
		expect(validateTargetForm(form({ value: '' }), 'create').errors.value).toContain('请输入目标值');
		expect(validateTargetForm(form({ value: '10.0.0.0/8' }), 'create').errors.value).toContain(
			'CIDR'
		);
		expect(validateTargetForm(form({ value: 'nope' }), 'create').errors.value).toContain('IP');
		const cidr = validateTargetForm(
			form({ target_type: 'cidr', value: '10.1.2.3/16' }),
			'create'
		);
		expect(cidr.createInput?.value).toBe('10.1.0.0/16');
		expect(
			validateTargetForm(form({ target_type: 'cidr', value: '0.0.0.0/0' }), 'create').errors
				.value
		).toContain('前缀不能为 0');
		expect(
			validateTargetForm(form({ target_type: 'cidr', value: '10.0.0.5' }), 'create').createInput
				?.value
		).toBe('10.0.0.5/32');
		expect(
			validateTargetForm(form({ target_type: 'port', value: '0080' }), 'create').createInput
				?.value
		).toBe('80');
		for (const bad of ['0', '65536', 'http', '-1']) {
			expect(
				validateTargetForm(form({ target_type: 'port', value: bad }), 'create').errors.value,
				bad
			).toContain('1-65535');
		}
		expect(normalizeDomainValue(' Example.COM. ')).toBe('example.com');
		expect(normalizeDomainValue('intranet-host')).toBe('intranet-host');
		for (const bad of ['', '*.example.com', '-bad.example.com', 'a..b', 'a'.repeat(64)]) {
			expect(normalizeDomainValue(bad), bad).toBeNull();
		}
		expect(
			validateTargetForm(
				form({ target_type: 'domain', value: ' Example.COM. ' }),
				'create'
			).createInput?.value
		).toBe('example.com');
	});

	it('enforces name, note, tags, priority and type rules', () => {
		expect(validateTargetForm(form({ name: 'x'.repeat(129) }), 'create').errors.name).toContain(
			'128'
		);
		expect(validateTargetForm(form({ note: 'x'.repeat(501) }), 'create').errors.note).toContain(
			'500'
		);
		expect(
			validateTargetForm(form({ tags: Array.from({ length: 11 }, (_, i) => `t${i}`).join(',') }), 'create')
				.errors.tags
		).toContain('最多 10');
		expect(validateTargetForm(form({ tags: 'x'.repeat(33) }), 'create').errors.tags).toContain('32');
		expect(validateTargetForm(form({ priority: 'urgent' }), 'create').errors.priority).toContain(
			'关注级别'
		);
		expect(validateTargetForm(form({ target_type: 'url' }), 'create').errors.target_type).toContain(
			'目标类型'
		);
		expect(validateTargetForm(form({ group_id: 'bad' }), 'create').errors.group_id).toContain('分组');
	});

	it('validates group names and descriptions like the backend', () => {
		expect(validateGroupForm(' 核心 ', ' 描述 ')).toEqual({
			errors: {},
			name: '核心',
			description: '描述'
		});
		expect(validateGroupForm('', '').errors.name).toBe('分组名称不能为空');
		expect(validateGroupForm('核心'.repeat(33), '').errors.name).toContain('64');
		expect(validateGroupForm('核心'.repeat(32), '').errors.name).toBeUndefined();
		for (const name of ['核心\n业务', '核心\t业务', '核心\u0000业务', '核心\u007f业务']) {
			const result = validateGroupForm(name, '');
			expect(result.errors.name, JSON.stringify(name)).toContain('控制字符');
		}
		// Description only has the trimmed 200-character limit (no NUL/control rule).
		expect(validateGroupForm('核心', 'x'.repeat(200)).errors.description).toBeUndefined();
		expect(validateGroupForm('核心', 'x'.repeat(201)).errors.description).toContain('200');
		expect(validateGroupForm('核心', '描述\u0000允许').errors.description).toBeUndefined();
	});

	it('aligns name, note and tag validation with the backend control-character rules', () => {
		for (const name of [
			'网关\n备机',
			'网关\t备机',
			'网关\u0000备机',
			'网关\u001f备机',
			'网关\u007f备机'
		]) {
			const result = validateTargetForm(form({ name }), 'create');
			expect(result.createInput, JSON.stringify(name)).toBeNull();
			expect(result.updateInput, JSON.stringify(name)).toBeNull();
			expect(result.errors.name).toContain('控制字符');
		}
		// Note allows newlines and tabs, but rejects NUL.
		expect(validateTargetForm(form({ note: '第一行\n第二行\t说明' }), 'create').errors.note).toBeUndefined();
		const nulNote = validateTargetForm(form({ note: '备注\u0000结尾' }), 'create');
		expect(nulNote.errors.note).toContain('NUL');
		for (const tagInput of [
			'生产;核心',
			'生产\n核心',
			'生产\t核心',
			'生产\u0000核心',
			'生产\u0001核心',
			'生产\u007f核心'
		]) {
			const result = validateTargetForm(form({ tags: tagInput }), 'create');
			expect(result.createInput, JSON.stringify(tagInput)).toBeNull();
			expect(result.updateInput, JSON.stringify(tagInput)).toBeNull();
			expect(result.errors.tags).toBeDefined();
		}
		expect(validateTargetForm(form({ tags: '生产;核心' }), 'create').errors.tags).toContain('分号');
		expect(validateTargetForm(form({ tags: '生产\n核心' }), 'create').errors.tags).toContain(
			'控制字符'
		);
	});
});

describe('watchlist error mapping', () => {
	it('maps target 400 fields, conflicts and other failures to Chinese', () => {
		const valueError = describeWatchTargetError(
			new ApiError(400, 'invalid_argument', 'value must not use a zero-length prefix', {
				field: 'value'
			})
		);
		expect(valueError.fieldErrors.value).toContain('前缀不能为 0');
		expect(valueError.message).toContain('修正表单');
		expect(
			describeWatchTargetError(
				new ApiError(400, 'invalid_argument', 'tags error', { field: 'tags' })
			).fieldErrors.tags
		).toContain('标签');
		expect(
			describeWatchTargetError(
				new ApiError(
					400,
					'invalid_argument',
					"tags must not contain ';' or ASCII control characters",
					{ field: 'tags' }
				)
			).fieldErrors.tags
		).toContain('分号');
		expect(
			describeWatchTargetError(
				new ApiError(400, 'invalid_argument', 'name must not contain ASCII control characters', {
					field: 'name'
				})
			).fieldErrors.name
		).toContain('控制字符');
		expect(
			describeWatchTargetError(
				new ApiError(400, 'invalid_argument', 'note must not contain NUL characters', {
					field: 'note'
				})
			).fieldErrors.note
		).toContain('NUL');
		expect(
			describeWatchTargetError(
				new ApiError(400, 'invalid_argument', 'group_id does not exist', { field: 'body' })
			).fieldErrors.group_id
		).toContain('分组');
		expect(
			describeWatchTargetError(new ApiError(409, 'conflict', 'target ip "1.2.3.4" already exists'))
				.message
		).toContain('已存在');
		expect(
			describeWatchTargetError(new ApiError(409, 'conflict', 'watchlist target limit of 1000 reached'))
				.message
		).toContain('上限');
		expect(describeWatchTargetError(new ApiError(404, 'not_found', 'x')).message).toContain('不存在');
		expect(describeWatchTargetError(new ApiError(403, 'forbidden', 'x')).message).toContain('无权');
		expect(describeWatchTargetError(new Error('network')).message).toContain('无法连接服务');
	});

	it('maps group and import errors and issue codes', () => {
		expect(
			describeWatchGroupError(new ApiError(409, 'conflict', 'watchlist group "a" already exists', { field: 'name' }))
				.fieldErrors.name
		).toContain('已存在');
		expect(
			describeWatchGroupError(new ApiError(409, 'conflict', 'watchlist group limit of 100 reached'))
				.message
		).toContain('上限');
		expect(
			describeWatchGroupError(new ApiError(400, 'invalid_argument', 'x', { field: 'description' }))
				.fieldErrors.description
		).toContain('200');
		expect(
			describeWatchGroupError(
				new ApiError(400, 'invalid_argument', 'group name must not contain ASCII control characters', {
					field: 'name'
				})
			).fieldErrors.name
		).toContain('控制字符');

		expect(
			describeWatchImportError(
				new ApiError(400, 'invalid_argument', 'content must be at most 262144 bytes', { field: 'content' })
			)
		).toContain('256 KiB');
		expect(
			describeWatchImportError(
				new ApiError(400, 'invalid_argument', 'content is not valid JSON: x', { field: 'content' })
			)
		).toContain('JSON');
		expect(
			describeWatchImportError(
				new ApiError(400, 'invalid_argument', 'CSV header must include target_type and value columns', {
					field: 'content'
				})
			)
		).toContain('表头');
		expect(describeWatchImportError(new ApiError(403, 'forbidden', 'no'))).toContain('无权');
		expect(describeWatchImportError(new ApiError(503, 'unavailable', 'no'))).toContain('不可用');

		expect(importIssueReason({ code: 'invalid_value' })).toContain('目标值');
		expect(importIssueReason('invalid_group')).toContain('字符串或 null');
		expect(importIssueReason('duplicate_existing')).toContain('已有目标重复');
		expect(importIssueReason('duplicate_in_file')).toContain('文件内');
		expect(importIssueReason('limit_exceeded')).toContain('1000');
		expect(importIssueReason('group_not_found')).toContain('分组不存在');
		expect(importIssueReason('mystery')).toBe('该行校验失败');
		for (const code of [
			'invalid_type',
			'invalid_value',
			'invalid_name',
			'invalid_note',
			'invalid_priority',
			'invalid_enabled',
			'invalid_tags',
			'invalid_group',
			'group_not_found',
			'duplicate_existing',
			'duplicate_in_file',
			'limit_exceeded'
		]) {
			expect(importIssueReason(code), code).not.toBe('该行校验失败');
		}
		expect(importIssueFieldLabel('target_type')).toBe('目标类型');
		expect(importIssueFieldLabel('mystery')).toBe('mystery');
		const report: WatchImportResult = {
			format: 'csv',
			dry_run: true,
			total_rows: 3,
			created: 1,
			skipped: 1,
			failed: 1,
			issues: []
		};
		expect(importReportSummary(report)).toContain('校验完成');
		expect(WATCHLIST_IMPORT_LIMIT_HINT).toContain('256 KiB');
		expect(WATCHLIST_IMPORT_LIMIT_HINT).toContain('500 行');
		expect(WATCHLIST_FLOW_RETENTION_HINT).toContain('14 天');
	});
});

describe('watchlist quick links', () => {
	function paramsOf(href: string | null): URLSearchParams {
		expect(href).not.toBeNull();
		const url = new URL(href!, 'http://sentinel.test');
		return url.searchParams;
	}

	it('builds alerts and flows links by target type and carries the window', () => {
		const window = { from: '2026-12-10T00:00:00Z', to: '2026-12-17T00:00:00Z' };
		const ip = { target_type: 'ip', value: '203.0.113.10' };
		const cidr = { target_type: 'cidr', value: '203.0.113.0/24' };
		const port = { target_type: 'port', value: '443' };
		const domain = { target_type: 'domain', value: 'example.com' };

		const alertsIp = new URL(buildAlertsLink(ip, window)!, 'http://sentinel.test');
		expect(alertsIp.pathname).toBe('/alerts');
		expect(alertsIp.searchParams.get('cidr')).toBe('203.0.113.10');
		expect(alertsIp.searchParams.get('from')).toBe(window.from);
		expect(alertsIp.searchParams.get('to')).toBe(window.to);
		expect(paramsOf(buildAlertsLink(cidr)).get('cidr')).toBe('203.0.113.0/24');
		expect(paramsOf(buildAlertsLink(port)).get('dst_port')).toBe('443');
		expect(buildAlertsLink(domain)).toBeNull();

		const flowsIp = new URL(buildFlowsLink(ip, window)!, 'http://sentinel.test');
		expect(flowsIp.pathname).toBe('/flows');
		expect(flowsIp.searchParams.get('ip')).toBe('203.0.113.10');
		expect(flowsIp.searchParams.get('from')).toBe(window.from);
		expect(paramsOf(buildFlowsLink(cidr)).get('cidr')).toBe('203.0.113.0/24');
		expect(paramsOf(buildFlowsLink(port)).get('dst_port')).toBe('443');
		expect(buildFlowsLink(domain)).toBeNull();
	});

	it('builds events, passive and sample links with resolved bases', () => {
		const bases = { alerts: '/base/alerts', flows: '/base/flows', events: '/base/events', assets: '/base/assets' };
		const events = buildEventsLink(
			{ target_type: 'domain', value: 'Example.com' },
			{ from: '2026-12-10T00:00:00Z' },
			bases
		)!;
		const eventsUrl = new URL(events, 'http://sentinel.test');
		expect(eventsUrl.pathname).toBe('/base/events');
		expect(eventsUrl.searchParams.get('type')).toBe('dns');
		expect(eventsUrl.searchParams.get('domain')).toBe('Example.com');
		expect(eventsUrl.searchParams.get('from')).toBe('2026-12-10T00:00:00Z');
		expect(buildEventsLink({ target_type: 'ip', value: '1.2.3.4' })).toBeNull();

		const ipPassive = new URL(
			buildPassiveLink({ target_type: 'ip', value: '10.0.0.10' }, bases)!,
			'http://sentinel.test'
		);
		expect(ipPassive.pathname).toBe('/base/assets');
		expect(ipPassive.searchParams.get('view')).toBe('passive');
		expect(ipPassive.searchParams.get('type')).toBe('hosts');
		expect(ipPassive.searchParams.get('host')).toBe('10.0.0.10');
		const domainPassive = new URL(
			buildPassiveLink({ target_type: 'domain', value: 'example.com' })!,
			'http://sentinel.test'
		);
		expect(domainPassive.pathname).toBe('/assets');
		expect(domainPassive.searchParams.get('type')).toBe('domains');
		expect(domainPassive.searchParams.get('q')).toBe('example.com');
		expect(buildPassiveLink({ target_type: 'cidr', value: '10.0.0.0/8' })).toBeNull();
		expect(buildPassiveLink({ target_type: 'port', value: '443' })).toBeNull();

		expect(paramsOf(buildAlertSampleLink('1234567890123456789', bases)).get('alert_id')).toBe(
			'1234567890123456789'
		);
		const flowSample = buildTrafficSampleLink(
			{ source: 'flows', flow_id: '99', domain: null },
			bases
		)!;
		expect(new URL(flowSample, 'http://sentinel.test').pathname).toBe('/base/flows');
		expect(new URL(flowSample, 'http://sentinel.test').searchParams.get('flow_id')).toBe('99');
		const eventSample = buildTrafficSampleLink(
			{ source: 'tls', flow_id: '77', domain: 'example.com' },
			bases
		)!;
		const eventUrl = new URL(eventSample, 'http://sentinel.test');
		expect(eventUrl.pathname).toBe('/base/events');
		expect(eventUrl.searchParams.get('type')).toBe('tls');
		expect(eventUrl.searchParams.get('flow_id')).toBe('77');
		const domainOnly = buildTrafficSampleLink(
			{ source: 'dns', flow_id: null, domain: 'example.com' },
			bases
		)!;
		expect(new URL(domainOnly, 'http://sentinel.test').searchParams.get('domain')).toBe(
			'example.com'
		);
		expect(
			buildTrafficSampleLink({ source: 'flows', flow_id: null, domain: null }, bases)
		).toBeNull();
	});
});
