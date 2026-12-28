import { describe, expect, it } from 'vitest';

import { ApiError, type AlertItem } from '../api/client';
import {
	alertExportFilename,
	batchErrorMessage,
	batchNeedsEmptyNoteConfirm,
	buildAlertStateRequest,
	buildBatchStateRequest,
	buildSuppressionRequest,
	normalizeNote,
	normalizeSuppressionValue,
	pcapDownloadFilename,
	resolveSuppressionExpiry,
	suppressionErrorMessage,
	suppressionSuggestions,
	suppressionWindowLabel,
	suppressionWindowText,
	triageErrorMessage,
	validateNote,
	validateSuppressionForm,
	weekdaysText
} from './actions';

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
	return {
		alert_id: '1234567890123456789',
		ts: '2026-12-16T03:04:05.123456Z',
		sensor_id: 'sensor-a',
		flow_id: '101',
		community_id: '1:abc',
		src_ip: '10.0.0.5',
		src_port: 12345,
		dest_ip: '192.168.1.10',
		dest_port: 443,
		proto: 'TCP',
		app_proto: 'tls',
		signature_id: 9001,
		signature: 'ET MALWARE Test',
		category: 'Malware',
		severity: 1,
		action: 'allowed',
		event_type: 'malware_c2',
		rule_source: 'et/open',
		rule_direction: 'to_server',
		src_country: 'US',
		src_asn: 64500,
		dst_country: 'DE',
		dst_asn: 64501,
		mitre_tactic_id: 'TA0011',
		mitre_tactic_name: 'Command and Control',
		mitre_technique_id: 'T1071',
		mitre_technique_name: 'Application Layer Protocol',
		tags: ['malware', 'c2'],
		cve: ['CVE-2026-0001'],
		src_asset: 'web-1',
		dst_asset: 'db-1',
		asset_group: 'core',
		criticality: 'high',
		pcap_ref: '',
		host_compromised: false,
		triage_status: 'open',
		assignee_id: null,
		triage_updated_at: null,
		...overrides
	};
}

describe('triage state requests', () => {
	it('normalizes notes and builds the PATCH body', () => {
		expect(normalizeNote('  seen  ')).toBe('  seen  ');
		expect(normalizeNote('   ')).toBeNull();
		expect(normalizeNote(null)).toBeNull();
		expect(buildAlertStateRequest('acknowledged', 'triaged')).toEqual({
			status: 'acknowledged',
			note: 'triaged'
		});
		expect(buildAlertStateRequest('closed', '')).toEqual({ status: 'closed', note: null });
		expect(buildAlertStateRequest('open')).toEqual({ status: 'open', note: null });
	});

	it('enforces the backend 4096-byte note limit', () => {
		expect(validateNote('a'.repeat(4096))).toBeNull();
		expect(validateNote('a'.repeat(4097))).toContain('4096');
		// 1366 Chinese characters are 4098 UTF-8 bytes.
		expect(validateNote('中'.repeat(1366))).toContain('4098');
		expect(validateNote('中'.repeat(1365))).toBeNull();
	});

	it('maps triage API failures to Chinese messages', () => {
		expect(triageErrorMessage(new ApiError(403, 'forbidden', 'role viewer'))).toContain('无权');
		expect(triageErrorMessage(new ApiError(403, 'csrf_failed', 'bad token'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(triageErrorMessage(new ApiError(404, 'not_found', 'missing'))).toContain('告警不存在');
		const noteTooLong = triageErrorMessage(new ApiError(400, 'invalid_argument', 'note too long'));
		expect(noteTooLong).toBe('请求参数无效：备注内容过长（上限 4096 字节）');
		expect(noteTooLong).not.toContain('note too long');
		const rawDetail = triageErrorMessage(
			new ApiError(400, 'invalid_argument', 'Failed to fetch /var/lib/sentinel/secret')
		);
		expect(rawDetail).toBe('请求参数无效，请检查输入后重试');
		expect(rawDetail).not.toMatch(/Failed|fetch|\/var/i);
		const conflict = triageErrorMessage(
			new ApiError(409, 'conflict', 'a rule is already running (task abc)')
		);
		expect(conflict).toContain('操作冲突');
		expect(conflict).not.toContain('task abc');
		expect(triageErrorMessage(new ApiError(503, 'unavailable', 'no ch'))).toBe('数据服务暂不可用，请稍后重试');
		expect(triageErrorMessage(new TypeError('fetch failed'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员'
		);
		expect(triageErrorMessage(new Error('Failed to fetch'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员'
		);
		expect(triageErrorMessage('boom')).toBe('请求失败');
	});
});

describe('batch triage and export helpers', () => {
	it('deduplicates ids and omits blank optional fields', () => {
		expect(
			buildBatchStateRequest([' 1 ', '1', '2', ''], 'acknowledged', '  note  ', ' u-1 ')
		).toEqual({
			alert_ids: ['1', '2'],
			status: 'acknowledged',
			note: '  note  ',
			assignee_id: 'u-1'
		});
		expect(buildBatchStateRequest(['3'], 'closed', '   ', '   ')).toEqual({
			alert_ids: ['3'],
			status: 'closed'
		});
		expect(buildBatchStateRequest(['4'], 'open', null, null)).toEqual({
			alert_ids: ['4'],
			status: 'open'
		});
		// `open` clears assignment; an assignee is never sent for it.
		expect(buildBatchStateRequest(['4'], 'open', null, 'u-1')).toEqual({
			alert_ids: ['4'],
			status: 'open'
		});
		expect(batchNeedsEmptyNoteConfirm('')).toBe(true);
		expect(batchNeedsEmptyNoteConfirm('   ')).toBe(true);
		expect(batchNeedsEmptyNoteConfirm('note')).toBe(false);
	});

	it('maps batch errors to Chinese messages', () => {
		expect(batchErrorMessage(new ApiError(403, 'forbidden', 'role viewer'))).toContain('无权');
		expect(batchErrorMessage(new ApiError(403, 'csrf_failed', 'bad token'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		const badIds = batchErrorMessage(new ApiError(400, 'invalid_argument', 'bad ids'));
		expect(badIds).toBe('批量处置参数无效，请检查输入后重试');
		expect(badIds).not.toContain('bad ids');
		expect(
			batchErrorMessage(
				new ApiError(400, 'invalid_argument', 'alert_ids accepts at most 200 unique alert ids')
			)
		).toBe('批量处置参数无效：所选告警数量超出上限');
		expect(
			batchErrorMessage(
				new ApiError(
					400,
					'invalid_argument',
					'one or more alert_ids do not exist in the retained alert window'
				)
			)
		).toBe('批量处置参数无效：部分告警不存在或已超出查询窗口');
		expect(batchErrorMessage(new ApiError(500, 'internal', 'internal server error'))).toContain(
			'所有告警均未修改'
		);
		expect(batchErrorMessage(new ApiError(503, 'unavailable', 'no ch'))).toBe('数据服务暂不可用，请稍后重试');
		expect(batchErrorMessage(new Error('Failed to fetch'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员'
		);
		expect(batchErrorMessage('boom')).toBe('请求失败');
	});

	it('falls back to the server filename or a safe alert id filename', () => {
		expect(alertExportFilename('42', 'alert-42.json')).toBe('alert-42.json');
		expect(alertExportFilename('42', null)).toBe('alert-42.json');
		expect(pcapDownloadFilename('7', null)).toBe('7.pcap.zst');
	});
});

describe('suppression forms', () => {
	const alert = makeAlert();

	it('suggests a value for every match type', () => {
		expect(suppressionSuggestions(alert)).toEqual({
			signature: '9001',
			category: 'Malware',
			tag: 'malware',
			mitre_tactic: 'TA0011',
			src_ip: '10.0.0.5',
			dst_ip: '192.168.1.10',
			cidr: '10.0.0.5/32',
			port: '443',
			domain: ''
		});
		expect(
			suppressionSuggestions(makeAlert({ tags: [], mitre_tactic_id: '', mitre_tactic_name: 'Recon' }))
				.mitre_tactic
		).toBe('Recon');
		expect(suppressionSuggestions(makeAlert({ tags: [] })).tag).toBe('');
		expect(suppressionSuggestions(makeAlert({ src_ip: '2001:db8::1' })).cidr).toBe(
			'2001:db8::1/128'
		);
	});

	it('validates the suppression form', () => {
		const now = Date.parse('2026-12-16T00:00:00Z');
		expect(
			validateSuppressionForm(
				{ match_type: 'signature', match_value: ' 9001 ', reason: '', expires_at: '' },
				now
			)
		).toBeNull();
		expect(
			validateSuppressionForm(
				{ match_type: 'signature', match_value: ' ', reason: '', expires_at: '' },
				now
			)
		).toBe('匹配值不能为空');
		expect(
			validateSuppressionForm(
				{ match_type: 'signature', match_value: '9001', reason: '', expires_at: 'bad' },
				now
			)
		).toBe('过期时间需为标准时间格式');
		expect(
			validateSuppressionForm(
				{
					match_type: 'signature',
					match_value: '9001',
					reason: '',
					expires_at: '2026-12-16'
				},
				now
			)
		).toBe('过期时间需为标准时间格式');
		expect(
			validateSuppressionForm(
				{
					match_type: 'signature',
					match_value: '9001',
					reason: '',
					expires_at: '2026-12-15T23:00:00Z'
				},
				now
			)
		).toBe('过期时间必须晚于当前时间');
		expect(
			validateSuppressionForm(
				{
					match_type: 'signature',
					match_value: '9001',
					reason: '',
					expires_at: '2026-12-17T00:00:00Z'
				},
				now
			)
		).toBeNull();
	});

	it('resolves datetime-local expiry without silently treating bad input as never', () => {
		expect(resolveSuppressionExpiry('')).toEqual({ iso: null, error: null });
		expect(resolveSuppressionExpiry('not-a-date')).toEqual({
			iso: null,
			error: '过期时间格式无效'
		});
		expect(resolveSuppressionExpiry('2026-12-16')).toEqual({
			iso: null,
			error: '过期时间格式无效'
		});
		expect(resolveSuppressionExpiry('2026-02-30T08:30:00')).toEqual({
			iso: null,
			error: '过期时间格式无效'
		});
		const valid = resolveSuppressionExpiry('2026-12-17T08:30:00');
		expect(valid.error).toBeNull();
		expect(valid.iso).toBe('2026-12-17T00:30:00.000Z');
	});

	it('converts datetime-local fallback in buildSuppressionRequest as Beijing time', () => {
		const naive = buildSuppressionRequest({
			match_type: 'tag',
			match_value: 'c2',
			reason: '',
			expires_at: '2026-12-17T08:30:00'
		});
		expect(naive.expires_at).toBe('2026-12-17T00:30:00.000Z');
		const rfc = buildSuppressionRequest({
			match_type: 'tag',
			match_value: 'c2',
			reason: '',
			expires_at: '2026-12-17T00:30:00Z'
		});
		expect(rfc.expires_at).toBe('2026-12-17T00:30:00.000Z');
		expect(() =>
			buildSuppressionRequest({
				match_type: 'tag',
				match_value: 'c2',
				reason: '',
				expires_at: '2026-02-30T00:00:00'
			})
		).toThrow('过期时间格式无效');
		expect(() =>
			buildSuppressionRequest({
				match_type: 'tag',
				match_value: 'c2',
				reason: '',
				expires_at: 'not-a-date'
			})
		).toThrow('过期时间格式无效');
		expect(() =>
			buildSuppressionRequest(
				{ match_type: 'tag', match_value: 'c2', reason: '', expires_at: '' },
				'not-a-date'
			)
		).toThrow('过期时间格式无效');
	});

	it('is independent of the host timezone for datetime-local conversion', () => {
		const originalTz = process.env.TZ;
		const hostOffsets: Record<string, number> = {
			UTC: 0,
			'America/New_York': 300,
			'Asia/Tokyo': -540
		};
		try {
			process.env.TZ = 'UTC';
			const utcOffset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
			expect(utcOffset).toBe(0);
			for (const tz of ['UTC', 'America/New_York', 'Asia/Tokyo']) {
				process.env.TZ = tz;
				const offset = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
				expect(offset).toBe(hostOffsets[tz]);
				if (tz !== 'UTC') expect(offset).not.toBe(utcOffset);
				expect(resolveSuppressionExpiry('2026-12-17T08:30:00')).toEqual({
					iso: '2026-12-17T00:30:00.000Z',
					error: null
				});
			}
		} finally {
			if (originalTz === undefined) {
				delete process.env.TZ;
			} else {
				process.env.TZ = originalTz;
			}
		}
	});

	it('builds the POST body and trims values', () => {
		const payload = buildSuppressionRequest(
			{
				match_type: 'category',
				match_value: ' ET SCAN ',
				reason: ' noisy ',
				expires_at: ''
			},
			''
		);
		expect(payload).toEqual({
			match_type: 'category',
			match_value: 'ET SCAN',
			reason: 'noisy',
			expires_at: null
		});
		const withExpiry = buildSuppressionRequest(
			{ match_type: 'tag', match_value: 'c2', reason: '', expires_at: '' },
			'2026-12-17T00:00:00.000Z'
		);
		expect(withExpiry.expires_at).toBe('2026-12-17T00:00:00.000Z');
		expect(withExpiry.reason).toBeNull();
	});

	it('maps suppression API failures', () => {
		expect(suppressionErrorMessage(new ApiError(409, 'conflict', 'duplicate'))).toBe(
			'相同的抑制规则已存在'
		);
		expect(suppressionErrorMessage(new ApiError(403, 'forbidden', 'no'))).toContain('无权');
		const badMatch = suppressionErrorMessage(new ApiError(400, 'invalid_argument', 'bad match'));
		expect(badMatch).toBe('抑制规则无效，请检查输入后重试');
		expect(badMatch).not.toContain('bad match');
		expect(
			suppressionErrorMessage(
				new ApiError(
					400,
					'invalid_argument',
					'domain wildcards are not supported; matching is exact'
				)
			)
		).toBe('抑制规则无效：域名不支持通配符，需精确匹配');
		expect(
			suppressionErrorMessage(
				new ApiError(
					400,
					'invalid_argument',
					'time range must not exceed 7 days at /var/lib/sentinel'
				)
			)
		).toBe('抑制规则无效，请检查输入后重试');
		expect(suppressionErrorMessage(new Error('Failed to fetch'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员'
		);
		expect(suppressionErrorMessage(new ApiError(403, 'csrf_failed', 'csrf'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
	});

	it('validates and normalizes the new IP, CIDR, port and domain match types', () => {
		expect(normalizeSuppressionValue('src_ip', ' ::ffff:10.0.0.1 ')).toEqual({
			value: '10.0.0.1',
			error: null
		});
		expect(normalizeSuppressionValue('dst_ip', '2001:0DB8::0001')).toEqual({
			value: '2001:db8::1',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '10.0.0.0/8')).toEqual({
			value: '10.0.0.0/8',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '10.1.2.3/16')).toEqual({
			value: '10.1.0.0/16',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '::ffff:192.0.2.0/120')).toEqual({
			value: '192.0.2.0/24',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '192.0.2.9')).toEqual({
			value: '192.0.2.9/32',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '2001:0DB8::1')).toEqual({
			value: '2001:db8::1/128',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '2001:0db8::1/64')).toEqual({
			value: '2001:db8::/64',
			error: null
		});
		expect(normalizeSuppressionValue('cidr', '10.0.0.0/33').error).toContain('0-32');
		expect(normalizeSuppressionValue('cidr', '2001:db8::/129').error).toContain('0-128');
		expect(normalizeSuppressionValue('port', ' 0080 ')).toEqual({
			value: '80',
			error: null
		});
		expect(normalizeSuppressionValue('port', '0')).toEqual({ value: '0', error: null });
		expect(normalizeSuppressionValue('port', '65536').error).toContain('0-65535');
		expect(normalizeSuppressionValue('port', 'http').error).toContain('0-65535');
		expect(normalizeSuppressionValue('domain', ' Example.COM. ')).toEqual({
			value: 'example.com',
			error: null
		});
		expect(normalizeSuppressionValue('domain', '*.example.com').error).toContain('通配符');
		expect(normalizeSuppressionValue('domain', 'a b.example.com').error).toContain('空白');
		expect(normalizeSuppressionValue('domain', 'a..example.com').error).toContain('空标签');
		expect(normalizeSuppressionValue('domain', '').error).toBe('请输入域名');
	});

	it('validates weekdays and the paired local time window', () => {
		const now = Date.parse('2026-12-16T00:00:00Z');
		const base = {
			match_type: 'port' as const,
			match_value: '443',
			reason: '',
			expires_at: ''
		};
		expect(
			validateSuppressionForm(
				{ ...base, weekdays: [1, 3, 5], start_time: '09:00', end_time: '17:00' },
				now
			)
		).toBeNull();
		expect(
			validateSuppressionForm(
				{ ...base, weekdays: [1, 2, 3, 4, 5, 6, 7], start_time: '22:00', end_time: '06:00' },
				now
			)
		).toBeNull();
		expect(validateSuppressionForm({ ...base, weekdays: [0] }, now)).toContain('星期');
		expect(validateSuppressionForm({ ...base, start_time: '09:00' }, now)).toBe(
			'开始时间和结束时间必须同时填写或同时留空'
		);
		expect(validateSuppressionForm({ ...base, end_time: '09:00' }, now)).toBe(
			'开始时间和结束时间必须同时填写或同时留空'
		);
		expect(
			validateSuppressionForm({ ...base, start_time: '9:00', end_time: '17:00' }, now)
		).toContain('HH:MM');
		expect(
			validateSuppressionForm({ ...base, start_time: '09:00', end_time: '24:00' }, now)
		).toContain('HH:MM');
		expect(
			validateSuppressionForm({ ...base, start_time: '09:00', end_time: '09:00' }, now)
		).toContain('不能相同');
	});

	it('builds window payloads and omits all-day defaults', () => {
		const payload = buildSuppressionRequest(
			{
				match_type: 'cidr',
				match_value: ' 10.1.2.3/16 ',
				reason: 'noise',
				expires_at: '',
				weekdays: [5, 1, 1, 3],
				start_time: '22:00',
				end_time: '06:00'
			},
			''
		);
		expect(payload).toEqual({
			match_type: 'cidr',
			match_value: '10.1.0.0/16',
			reason: 'noise',
			expires_at: null,
			weekdays: [1, 3, 5],
			start_time: '22:00',
			end_time: '06:00'
		});
		const defaults = buildSuppressionRequest(
			{
				match_type: 'domain',
				match_value: ' Example.COM. ',
				reason: '',
				expires_at: '',
				weekdays: [],
				start_time: '',
				end_time: ''
			},
			''
		);
		expect(defaults).toEqual({
			match_type: 'domain',
			match_value: 'example.com',
			reason: null,
			expires_at: null
		});
	});

	it('formats weekday and time-window summaries', () => {
		expect(weekdaysText([1, 2, 3, 4, 5, 6, 7])).toBe('每天');
		expect(weekdaysText([])).toBe('每天');
		expect(weekdaysText([5, 1, 2, 3, 4])).toBe('周一至周五');
		expect(weekdaysText([6, 7])).toBe('周末');
		expect(weekdaysText([1, 3])).toBe('周一、周三');
		expect(suppressionWindowText([1, 2, 3, 4, 5], null, null)).toBe('周一至周五 全天');
		expect(suppressionWindowText([1, 3, 5], '09:00', '17:00')).toBe(
			'周一、周三、周五 09:00–17:00'
		);
		expect(suppressionWindowText([1, 3, 5], '22:00', '06:00')).toContain('跨午夜');
		expect(
			suppressionWindowLabel({
				weekdays: undefined,
				start_time: null,
				end_time: null
			})
		).toBe('每天 全天');
	});

	it('falls back to a flow-id filename for PCAP downloads', () => {
		expect(pcapDownloadFilename('123', null)).toBe('123.pcap.zst');
		expect(pcapDownloadFilename('1234567890123456789', null)).toBe(
			'1234567890123456789.pcap.zst'
		);
		expect(pcapDownloadFilename('1234567890123456789', 'custom.pcap.zst')).toBe('custom.pcap.zst');
	});
});
