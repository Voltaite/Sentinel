import { describe, expect, it } from 'vitest';

import { ApiError, type NtpStatusResponse } from '../api/client';
import {
	DEFAULT_NTP_SERVERS,
	MAX_NTP_SERVERS,
	addNtpServer,
	applyNtpSavedValues,
	buildNtpPatch,
	describeNtpError,
	describeNtpStatus,
	formatNtpOffset,
	isNtpDirty,
	isValidIpv6,
	mapNtpServerDetailToRows,
	moveNtpServer,
	normalizeNtpServers,
	ntpValuesEqual,
	removeNtpServer,
	resetNtpDraftToLatest,
	resolveNtpDraftSync,
	serversEqual,
	translateNtpControlError,
	translateNtpStatusMessage,
	translateNtpValidationDetail,
	validateNtpForm,
	validateNtpServer,
	type NtpDraftState,
	type NtpSettingsValues
} from './ntp';

function statusFixture(overrides: Partial<NtpStatusResponse> = {}): NtpStatusResponse {
	return {
		available: true,
		active: true,
		service: 'systemd-timesyncd',
		synchronized: true,
		server: 'ntp.aliyun.com',
		server_address: '203.0.113.10',
		offset_ms: 52.094,
		last_sync: '2026-12-20T01:02:03Z',
		managed: true,
		message: null,
		...overrides
	};
}

describe('validateNtpServer', () => {
	it('accepts hostnames, IPv4 and IPv6 literals', () => {
		const valid = [
			'ntp.aliyun.com',
			'NTP.EXAMPLE.COM',
			'time-1.example.test',
			'localhost',
			'192.0.2.10',
			'203.0.113.254',
			'123abc',
			'123.example.com',
			'2001:db8::1',
			'::1',
			'::',
			'::ffff:192.0.2.1',
			'fe80::1',
			`${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}`
		];
		for (const server of valid) {
			expect(validateNtpServer(server), server).toBeNull();
		}
	});

	it('reports specific Chinese messages for empty, whitespace, length and characters', () => {
		expect(validateNtpServer('')).toBe('不能为空。');
		expect(validateNtpServer(' ntp.example.com')).toBe('不能包含首尾空白。');
		expect(validateNtpServer('ntp.example.com ')).toBe('不能包含首尾空白。');
		expect(validateNtpServer('ntp example.com')).toBe('只能包含字母、数字、点、冒号和连字符。');
		expect(validateNtpServer('ntp/example')).toBe('只能包含字母、数字、点、冒号和连字符。');
		expect(validateNtpServer('ntp%example')).toBe('只能包含字母、数字、点、冒号和连字符。');
		expect(validateNtpServer('例子.example.com')).toBe('只能包含字母、数字、点、冒号和连字符。');
		expect(validateNtpServer('a'.repeat(254))).toBe('长度不能超过 253 个字符。');
		expect(validateNtpServer('-oops')).toBe('不能以 - 或 . 开头。');
		expect(validateNtpServer('.example.com')).toBe('不能以 - 或 . 开头。');
		expect(validateNtpServer('-::1')).toBe('不能以 - 或 . 开头。');
	});

	it('treats all-digit and dot strings as IPv4 candidates', () => {
		for (const server of [
			'123',
			'1.2.3',
			'123.',
			'1.2.3.4.5',
			'256.0.0.1',
			'999.1.1.1',
			'01.2.3.4'
		]) {
			expect(validateNtpServer(server), server).toBe('不是有效的 IPv4 地址。');
		}
	});

	it('rejects malformed IPv6 literals (no zones, brackets or ports)', () => {
		for (const server of [
			':',
			':1',
			'::1 ',
			'::1:zz',
			'2001:db8::zz',
			'2001:db8:::1',
			'ntp.example.com:123',
			'2001:db8::1::2'
		]) {
			const error = validateNtpServer(server);
			expect(error, server).toBeTruthy();
			expect(['不是有效的 IPv6 地址。', '只能包含字母、数字、点、冒号和连字符。', '不能包含首尾空白。']).toContain(error);
		}
		expect(validateNtpServer('fe80::1%eth0')).toBe('只能包含字母、数字、点、冒号和连字符。');
		expect(validateNtpServer('[2001:db8::1]')).toBe('只能包含字母、数字、点、冒号和连字符。');
	});

	it('rejects invalid hostname labels and trailing dots', () => {
		for (const server of [
			'a..b.example.com',
			'ntp.example.com.',
			'-ntp.example.com',
			'ntp-.example.com',
			'ntp_example.com',
			`${'a'.repeat(64)}.example.com`
		]) {
			const error = validateNtpServer(server);
			expect(error, server).toBeTruthy();
		}
		expect(validateNtpServer('a..b.example.com')).toBe('不是有效的主机名或 IP 地址。');
		expect(validateNtpServer('ntp.example.com.')).toBe('不是有效的主机名或 IP 地址。');
		expect(validateNtpServer('ntp-.example.com')).toBe('不是有效的主机名或 IP 地址。');
		expect(validateNtpServer(`${'a'.repeat(64)}.example.com`)).toBe('不是有效的主机名或 IP 地址。');
	});

	it('isValidIpv6 matches Rust shape acceptance', () => {
		expect(isValidIpv6('::')).toBe(true);
		expect(isValidIpv6('::1')).toBe(true);
		expect(isValidIpv6('2001:db8::1')).toBe(true);
		expect(isValidIpv6('::ffff:192.0.2.1')).toBe(true);
		expect(isValidIpv6('1:2:3:4:5:6:7:8')).toBe(true);
		expect(isValidIpv6('1:2:3:4:5:6:7::')).toBe(true);
		expect(isValidIpv6('1:2:3:4:5:6:7:8::')).toBe(false);
		expect(isValidIpv6('1:2:3:4:5:6:7')).toBe(false);
		expect(isValidIpv6(':::')).toBe(false);
		expect(isValidIpv6('127.0.0.1')).toBe(false);
	});
});

describe('validateNtpForm', () => {
	it('validates defaults and allows an empty list only when disabled', () => {
		expect(
			validateNtpForm({ enabled: true, servers: DEFAULT_NTP_SERVERS })
		).toEqual({ valid: true, errors: { servers: [null, null, null, null], form: null } });

		const disabledEmpty = validateNtpForm({ enabled: false, servers: [] });
		expect(disabledEmpty.valid).toBe(true);
		expect(disabledEmpty.errors).toEqual({ servers: [], form: null });

		const enabledEmpty = validateNtpForm({ enabled: true, servers: [] });
		expect(enabledEmpty.valid).toBe(false);
		expect(enabledEmpty.errors.form).toBe('启用时间同步时至少需要 1 个 NTP 服务器。');
	});

	it('rejects empty entries, duplicates (case-insensitive) and too many servers', () => {
		const duplicates = validateNtpForm({
			enabled: true,
			servers: ['ntp.example.com', 'NTP.EXAMPLE.COM']
		});
		expect(duplicates.valid).toBe(false);
		expect(duplicates.errors.servers[1]).toBe('服务器地址不能重复：NTP.EXAMPLE.COM');
		expect(duplicates.errors.form).toBe('服务器地址不能重复：NTP.EXAMPLE.COM');

		const tooMany = validateNtpForm({
			enabled: true,
			servers: Array.from({ length: MAX_NTP_SERVERS + 1 }, (_, index) => `ntp${index}.example.com`)
		});
		expect(tooMany.valid).toBe(false);
		expect(tooMany.errors.form).toContain('最多配置 8 个 NTP 服务器。');

		const emptyEntry = validateNtpForm({ enabled: true, servers: [''] });
		expect(emptyEntry.valid).toBe(false);
		expect(emptyEntry.errors.servers[0]).toBe('不能为空。');

		const whitespace = validateNtpForm({ enabled: true, servers: [' ntp.example.com '] });
		expect(whitespace.valid).toBe(false);
		expect(whitespace.errors.servers[0]).toBe('不能包含首尾空白。');
	});

	it('still validates non-empty entries when disabled', () => {
		const result = validateNtpForm({ enabled: false, servers: ['192.0.2.1', '-bad'] });
		expect(result.valid).toBe(false);
		expect(result.errors.servers).toEqual([null, '不能以 - 或 . 开头。']);
		expect(result.errors.form).toBeNull();
	});
});

describe('NTP list helpers and patch builder', () => {
	it('adds entries up to the limit and keeps inputs immutable', () => {
		const base = ['a.example.com'];
		const added = addNtpServer(base);
		expect(added).toEqual(['a.example.com', '']);
		expect(base).toEqual(['a.example.com']);

		const full = Array.from({ length: MAX_NTP_SERVERS }, (_, index) => `ntp${index}.example.com`);
		const overflow = addNtpServer(full);
		expect(overflow).toHaveLength(MAX_NTP_SERVERS);
		expect(overflow).not.toBe(full);
	});

	it('removes, moves and preserves raw values without trimming', () => {
		const list = ['a.example.com', ' b.example.com ', 'c.example.com'];
		expect(removeNtpServer(list, 1)).toEqual(['a.example.com', 'c.example.com']);
		expect(removeNtpServer(list, 9)).toEqual(list);
		expect(moveNtpServer(list, 0, 1)).toEqual([' b.example.com ', 'a.example.com', 'c.example.com']);
		expect(moveNtpServer(list, 0, -1)).toEqual(list);
		expect(moveNtpServer(list, 2, 1)).toEqual(list);
		expect(moveNtpServer(list, 2, -1)).toEqual(['a.example.com', 'c.example.com', ' b.example.com ']);
		expect(normalizeNtpServers(list)).toEqual(list);
		expect(normalizeNtpServers(list)).not.toBe(list);
		expect(serversEqual(list, [...list])).toBe(true);
		expect(serversEqual(list, ['b.example.com', 'a.example.com', 'c.example.com'])).toBe(false);
	});

	it('builds a patch only for changed fields', () => {
		const initial = { enabled: true, servers: [...DEFAULT_NTP_SERVERS] };
		expect(buildNtpPatch(initial, { enabled: true, servers: [...DEFAULT_NTP_SERVERS] })).toEqual({});
		expect(buildNtpPatch(initial, { enabled: false, servers: [...DEFAULT_NTP_SERVERS] })).toEqual({
			ntp_enabled: false
		});
		expect(buildNtpPatch(initial, { enabled: true, servers: ['ntp.aliyun.com'] })).toEqual({
			ntp_servers: ['ntp.aliyun.com']
		});
		expect(
			buildNtpPatch(initial, { enabled: false, servers: ['ntp.aliyun.com', 'ntp.tencent.com'] })
		).toEqual({
			ntp_enabled: false,
			ntp_servers: ['ntp.aliyun.com', 'ntp.tencent.com']
		});
	});
});

describe('NTP draft sync with external refreshes', () => {
	const initial: NtpSettingsValues = {
		enabled: true,
		servers: ['ntp.one.example', 'ntp.two.example']
	};
	const external: NtpSettingsValues = {
		enabled: false,
		servers: ['ntp.external.example']
	};
	function cleanState(values: NtpSettingsValues): NtpDraftState {
		return {
			base: values,
			draft: { enabled: values.enabled, servers: [...values.servers] },
			latest: { enabled: values.enabled, servers: [...values.servers] },
			stale: false
		};
	}

	it('syncs base, draft and latest when the form is clean', () => {
		const synced = resolveNtpDraftSync(cleanState(initial), external);
		expect(synced).toEqual({
			base: external,
			draft: external,
			latest: external,
			stale: false
		});
		expect(isNtpDirty(synced.base, synced.draft)).toBe(false);
		expect(ntpValuesEqual(synced.latest, external)).toBe(true);
	});

	it('keeps a dirty draft and marks stale when newer settings arrive', () => {
		const dirtyState: NtpDraftState = {
			base: initial,
			draft: { enabled: true, servers: ['ntp.one.example', 'ntp.local.example'] },
			latest: { enabled: initial.enabled, servers: [...initial.servers] },
			stale: false
		};
		expect(isNtpDirty(dirtyState.base, dirtyState.draft)).toBe(true);
		const synced = resolveNtpDraftSync(dirtyState, external);
		expect(synced).toEqual({
			base: initial,
			draft: dirtyState.draft,
			latest: external,
			stale: true
		});
		expect(synced.draft).not.toBe(dirtyState.draft);
		expect(synced.base).not.toBe(dirtyState.base);
	});

	it('adopts an incoming snapshot that matches the dirty draft as clean baseline', () => {
		const draft = { enabled: initial.enabled, servers: ['ntp.one.example', 'ntp.local.example'] };
		const dirtyState: NtpDraftState = {
			base: initial,
			draft,
			latest: { enabled: initial.enabled, servers: [...initial.servers] },
			stale: false
		};
		const synced = resolveNtpDraftSync(dirtyState, draft);
		expect(synced).toEqual({
			base: draft,
			draft,
			latest: draft,
			stale: false
		});
		expect(isNtpDirty(synced.base, synced.draft)).toBe(false);
	});

	it('ignores an incoming snapshot identical to latest', () => {
		const state = cleanState(initial);
		expect(resolveNtpDraftSync(state, initial)).toBe(state);
	});

	it('resets a stale dirty draft to the latest snapshot and clears dirty/stale', () => {
		const staleState: NtpDraftState = {
			base: initial,
			draft: { enabled: true, servers: ['ntp.one.example', 'ntp.local.example'] },
			latest: external,
			stale: true
		};
		const reset = resetNtpDraftToLatest(staleState);
		expect(reset).toEqual({
			base: external,
			draft: external,
			latest: external,
			stale: false
		});
		expect(isNtpDirty(reset.base, reset.draft)).toBe(false);
	});

	it('rebases base, draft and latest on the PATCH response and clears stale', () => {
		const saved: NtpSettingsValues = {
			enabled: true,
			servers: ['ntp.one.example', 'ntp.saved.example']
		};
		const rebased = applyNtpSavedValues(saved);
		expect(rebased).toEqual({
			base: saved,
			draft: saved,
			latest: saved,
			stale: false
		});
		expect(isNtpDirty(rebased.base, rebased.draft)).toBe(false);
	});
});

describe('describeNtpStatus', () => {
	it('formats a synchronized status with offset, Beijing time and management label', () => {
		const model = describeNtpStatus(statusFixture());
		expect(model.tone).toBe('ok');
		expect(model.statusLabel).toBe('已同步');
		expect(model.serviceLabel).toBe('主机时间同步服务');
		expect(model.serverLabel).toBe('ntp.aliyun.com（203.0.113.10）');
		expect(model.offsetLabel).toBe('+52.094 ms');
		expect(model.lastSyncLabel).toBe('2026-12-20 09:02:03');
		expect(model.managedLabel).toBe('由 Sentinel 管理');
		expect(model.diagnostic).toBeNull();
	});

	it('formats chrony/unsynchronized/unknown states and missing values', () => {
		const chrony = describeNtpStatus(
			statusFixture({
				service: 'chrony',
				synchronized: false,
				server: 'time.cloudflare.com',
				server_address: null,
				offset_ms: -1.2,
				last_sync: null,
				managed: false
			})
		);
		expect(chrony.tone).toBe('warn');
		expect(chrony.statusLabel).toBe('未同步');
		expect(chrony.serviceLabel).toBe('主机时间同步服务');
		expect(chrony.serverLabel).toBe('time.cloudflare.com');
		expect(chrony.offsetLabel).toBe('-1.200 ms');
		expect(chrony.lastSyncLabel).toBe('—');
		expect(chrony.managedLabel).toBe('使用系统默认配置');

		const unknown = describeNtpStatus(statusFixture({ synchronized: null, offset_ms: null }));
		expect(unknown.tone).toBe('muted');
		expect(unknown.statusLabel).toBe('状态未知');
		expect(unknown.offsetLabel).toBe('—');

		const unavailable = describeNtpStatus(
			statusFixture({
				available: false,
				active: false,
				service: null,
				server: null,
				server_address: null,
				managed: false,
				message: 'no supported NTP service found'
			})
		);
		expect(unavailable.tone).toBe('danger');
		expect(unavailable.statusLabel).toBe('服务不可用');
		expect(unavailable.serviceLabel).toBe('未检测到受支持的时间同步服务');
		expect(unavailable.serverLabel).toBe('—');
		expect(unavailable.diagnostic).toBe('主机上没有可管理的时间同步服务。');
	});

	it('formats offsets consistently', () => {
		expect(formatNtpOffset(0)).toBe('+0.000 ms');
		expect(formatNtpOffset(52.094)).toBe('+52.094 ms');
		expect(formatNtpOffset(-1.2)).toBe('-1.200 ms');
		expect(formatNtpOffset(null)).toBe('—');
		expect(formatNtpOffset(undefined)).toBe('—');
		expect(formatNtpOffset(Number.NaN)).toBe('—');
	});
});

describe('host message translation', () => {
	it('translates known diagnostics and prefixes unknown ones', () => {
		expect(translateNtpStatusMessage(null)).toBeNull();
		expect(translateNtpStatusMessage('no supported NTP service found')).toBe(
			'主机上没有可管理的时间同步服务。'
		);
		const translated = translateNtpStatusMessage(
			'timedatectl show failed (rc=1): Connection refused; chronyc tracking did not report Leap status'
		);
		expect(translated).toContain('主机时间同步服务状态查询失败（退出码 1）：连接被拒绝');
		expect(translated).toContain('主机时间同步服务未报告同步状态。');
		expect(translated).not.toMatch(/timedatectl|chronyc/);
		const unknown = translateNtpStatusMessage('something odd happened');
		expect(unknown).not.toContain('something');
		expect(unknown).toContain('请稍后重试');
		const sanitized = translateNtpStatusMessage(
			'service control channel read failed: /etc/chrony/chrony.conf: permission denied; status unavailable: systemd-timesyncd failed; invalid ntp-status response: chronyc bad output'
		);
		expect(sanitized).toContain('权限不足');
		expect(sanitized).not.toMatch(/sentinel-control|chrony|chronyc|timedatectl|systemctl|install\.sh|\/etc\/|status unavailable|invalid ntp-status/i);
	});

	it('translates helper error codes and plain control messages', () => {
		expect(translateNtpControlError('ntp_no_service: no supported NTP service found')).toBe(
			'主机上没有可管理的时间同步服务。'
		);
		expect(
			translateNtpControlError('ntp_dir_missing: NTP configuration directory is missing: /etc/chrony')
		).toBe('缺少 NTP 配置目录，请确认已正确安装并初始化。');
		expect(translateNtpControlError('ntp_write_failed: permission denied')).toBe(
			'写入 NTP 配置失败：权限不足'
		);
		const serviceFailed = translateNtpControlError('ntp_service_failed: systemctl failed (rc=1)');
		expect(serviceFailed).toContain('NTP 服务操作失败');
		expect(serviceFailed).not.toContain('systemctl');
		const includeMissing = translateNtpControlError(
			'ntp_chrony_include_missing: chrony.conf does not include /etc/chrony/sources.d'
		);
		expect(includeMissing).toContain('附加配置目录');
		expect(includeMissing).not.toMatch(/chrony/);
		expect(translateNtpControlError('ntp_invalid_request: invalid NTP request')).toBe(
			'NTP 请求无效：参数不合法'
		);
		expect(translateNtpControlError('no supported NTP service found')).toBe(
			'主机上没有可管理的时间同步服务。'
		);
		const notInstalled = translateNtpControlError('service control channel is not installed');
		expect(notInstalled).toContain('服务控制组件未安装或未启动');
		expect(notInstalled).not.toContain('sentinel-control');
		expect(translateNtpControlError('service control is busy')).toBe(
			'服务控制通道正忙（另一项服务操作正在进行），请稍后重试。'
		);
		expect(translateNtpControlError('error ntp_no_service: no supported NTP service found')).toBe(
			'主机上没有可管理的时间同步服务。'
		);
		const weird = translateNtpControlError('weird failure');
		expect(weird).toContain('主机 NTP 控制失败');
		expect(weird).not.toContain('weird');
		expect(weird).toContain('请稍后重试或联系管理员');
		const socketDetail = translateNtpControlError(
			'service control channel read failed: /run/sentinel/sentinel-control.socket: No such file or directory'
		);
		expect(socketDetail).toContain('服务控制通道通信失败');
		expect(socketDetail).not.toContain('sentinel-control');
		expect(socketDetail).not.toContain('/run/');
		const badResponse = translateNtpControlError('invalid ntp-status response: chronyc bad output');
		expect(badResponse).toContain('NTP 状态数据无效');
		expect(badResponse).not.toContain('chronyc');
	});

	it('translates backend validation details and maps rows', () => {
		expect(translateNtpValidationDetail('ntp.servers: is not a valid hostname or IP address')).toBe(
			'不是有效的主机名或 IP 地址。'
		);
		expect(translateNtpValidationDetail('ntp.servers: too many servers (max 8)')).toBe(
			'最多配置 8 个 NTP 服务器。'
		);
		expect(
			translateNtpValidationDetail('ntp.servers: at least one server is required when ntp is enabled')
		).toBe('启用时间同步时至少需要 1 个 NTP 服务器。');
		expect(translateNtpValidationDetail('ntp.servers: duplicate server')).toBe('服务器地址不能重复。');
		expect(
			translateNtpValidationDetail(
				'ntp.servers: is not a valid hostname or IP address; ntp.servers: duplicate server'
			)
		).toBe('不是有效的主机名或 IP 地址。；服务器地址不能重复。');

		const rows = mapNtpServerDetailToRows(
			'ntp.servers: is not a valid hostname or IP address; ntp.servers: duplicate server',
			['ntp.example.com', 'bad host', 'NTP.EXAMPLE.COM']
		);
		expect(rows).toEqual([
			null,
			'不是有效的主机名或 IP 地址。',
			'服务器地址不能重复：NTP.EXAMPLE.COM'
		]);
	});
});

describe('describeNtpError', () => {
	it('maps permission, CSRF and unknown errors to Chinese', () => {
		expect(describeNtpError(new ApiError(401, 'unauthorized', 'login'))).toContain('登录状态已失效');
		expect(describeNtpError(new ApiError(403, 'forbidden', 'no'))).toContain('仅管理员');
		expect(describeNtpError(new ApiError(403, 'csrf_failed', 'csrf'))).toContain('凭证已过期');
		expect(describeNtpError(new TypeError('fetch failed'))).toBe(
			'无法连接服务，请确认服务已启动或联系管理员。'
		);
		expect(describeNtpError(new TypeError('Failed to fetch'))).not.toContain('后端');
	});

	it('maps 409 pending changes, 429 cooldown and 503 helper failures', () => {
		expect(
			describeNtpError(
				new ApiError(
					409,
					'conflict',
					'pending settings changes must be applied before pushing NTP configuration to the host'
				)
			)
		).toContain('存在尚未保存生效的配置更改');
		expect(
			describeNtpError(
				new ApiError(
					409,
					'conflict',
					'service control is busy: an upgrade, rollback or other service operation is in progress'
				)
			)
		).toContain('服务控制通道正忙');
		expect(
			describeNtpError(
				new ApiError(429, 'rate_limited', 'retry later', { retryAfterSeconds: 7 })
			)
		).toBe('NTP 操作冷却中，请 7 秒后再试。');
		expect(describeNtpError(new ApiError(429, 'rate_limited', 'retry later'))).toBe(
			'NTP 操作冷却中，请稍后再试。'
		);
		expect(
			describeNtpError(
				new ApiError(503, 'host_control_failed', 'ntp_no_service: no supported NTP service found')
			)
		).toBe('主机上没有可管理的时间同步服务。');
		const unavailable = describeNtpError(
			new ApiError(503, 'unavailable', 'service control channel is not installed')
		);
		expect(unavailable).toContain('服务控制组件未安装或未启动');
		expect(unavailable).not.toContain('sentinel-control');
		const rawDetail = describeNtpError(
			new ApiError(503, 'unavailable', 'systemd-timesyncd exploded: /etc/chrony')
		);
		expect(rawDetail).not.toMatch(/systemd-timesyncd|chrony|\/etc\//);
		const raw500 = describeNtpError(new ApiError(500, 'internal', 'database exploded'));
		expect(raw500).toBe('服务暂不可用，请稍后重试。');
		expect(raw500).not.toContain('database');
	});

	it('maps 400 validation failures', () => {
		const error = new ApiError(400, 'invalid_config', 'ntp.servers: is not a valid hostname or IP address');
		expect(describeNtpError(error)).toBe('校验失败：不是有效的主机名或 IP 地址。');
	});
});
