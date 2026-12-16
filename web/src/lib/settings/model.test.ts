import { describe, expect, it } from 'vitest';

import { ApiError, type SettingsSummary } from '../api/client';
import {
	canAccessSettings,
	canManageTokens,
	dirtyFieldsByGroup,
	errorFieldErrors,
	settingsErrorMessage,
	settingsFieldKeyForError,
	settingsToDraft,
	settingsAccessMessage,
	buildPatch,
	emptyDraft,
	tokensUnavailableReason,
	translateRollbackConflict,
	translateValidationDetail,
	type SettingsDraft
} from './model';

function makeSettings(overrides: Partial<Record<string, unknown>> = {}): SettingsSummary {
	return {
		editable: true,
		note: 'PATCH saves a draft; POST /settings/apply applies it',
		sensor_id: 'sensor-1',
		capture_interface: 'eth0',
		capture_mode: 'auto',
		capture_threads: 2,
		capture_promisc: false,
		capture_ring_dir: '/var/lib/sentinel/ring',
		ingest_queue_capacity: 10000,
		ingest_eve_max_line_bytes: 1048576,
		ingest_accept_uids: [0, 1000],
		pcap_enabled: true,
		pcap_flows_dir: '/var/lib/sentinel/pcap',
		pcap_ring_dir: null,
		pcap_retention_days: 30,
		pcap_max_bytes: 1073741824,
		pcap_disk_high_watermark: 0.9,
		pcap_per_flow_max_bytes: 10485760,
		pcap_extract_before_sec: 60,
		pcap_extract_after_sec: 60,
		pcap_full_capture_ring: false,
		rules_enabled: false,
		rules_dir: '/var/lib/sentinel/rules',
		rule_sources: [],
		syslog_enabled: false,
		syslog_host: '127.0.0.1',
		syslog_port: 514,
		syslog_protocol: 'udp',
		syslog_facility: 'local0',
		syslog_tls_ca: null,
		syslog_tls_cert: null,
		syslog_tls_key: null,
		syslog_queue_capacity: 1000,
		syslog_timeout_ms: 2000,
		syslog_alert_url_template: 'http://sentinel/alerts?alert_id={alert_id}',
		syslog_send_test_on_start: false,
		syslog_retry_attempts: 2,
		syslog_retry_backoff_ms: 500,
		auth_require_auth: true,
		auth_session_ttl_minutes: 1440,
		auth_token_ttl_days: 30,
		storage_clickhouse_url: 'http://127.0.0.1:8123',
		storage_database: 'sentinel',
		storage_clickhouse_user: 'default',
		storage_clickhouse_password: '',
		storage_clickhouse_password_configured: false,
		storage_operation_timeout_ms: 10000,
		storage_clickhouse_flush_interval_ms: 1000,
		storage_clickhouse_flush_max_rows: 5000,
		storage_clickhouse_spool_max_bytes: 2147483648,
		storage_clickhouse_spool_max_files: 20000,
		storage_clickhouse_spool_dir: '/var/lib/sentinel/spool',
		geoip_enabled: false,
		geoip_dir: '/var/lib/sentinel/geoip',
		geoip_warning_days: 30,
		applied_version: 3,
		draft_pending: false,
		diff: '',
		drift: false,
		drift_files: [],
		needs_restart: [],
		last_applied_at: '2026-12-16T00:00:00Z',
		...(overrides as Record<string, unknown>)
	} as unknown as SettingsSummary;
}

describe('settingsToDraft', () => {
	it('converts numbers, booleans, lists and nullable paths into form values', () => {
		const draft = settingsToDraft(makeSettings());
		expect(draft.fields.sensor_id).toBe('sensor-1');
		expect(draft.fields.capture_threads).toBe('2');
		expect(draft.fields.capture_promisc).toBe(false);
		expect(draft.fields.ingest_accept_uids).toBe('0, 1000');
		expect(draft.fields.pcap_ring_dir).toBe('');
		expect(draft.fields.syslog_tls_ca).toBe('');
		expect(draft.passwordMode).toBe('keep');
		expect(draft.passwordValue).toBe('');
	});

	it('never prefills the ClickHouse password', () => {
		const draft = settingsToDraft(
			makeSettings({
				storage_clickhouse_password: '***',
				storage_clickhouse_password_configured: true
			})
		);
		expect(draft.passwordMode).toBe('keep');
		expect(draft.passwordValue).toBe('');
		expect(JSON.stringify(draft)).not.toContain('***');
	});
});

describe('buildPatch', () => {
	it('returns no changes for an unchanged draft', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const draft = settingsToDraft(settings);
		const result = buildPatch(initial, draft, {
			passwordConfigured: settings.storage_clickhouse_password_configured
		});
		expect(result.changed).toEqual([]);
		expect(result.patch).toEqual({});
		expect(result.errors).toEqual({});
	});

	it('sends only dirty fields with typed values and trimmed paths', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const draft: SettingsDraft = {
			fields: {
				...initial.fields,
				sensor_id: '  sensor-2  ',
				capture_mode: 'af-packet',
				capture_promisc: true,
				capture_threads: '8',
				ingest_accept_uids: '0, 1000, 2000',
				pcap_ring_dir: '',
				syslog_alert_url_template: 'http://x/{alert_id}'
			},
			passwordMode: 'keep',
			passwordValue: ''
		};
		const result = buildPatch(initial, draft, { passwordConfigured: false });
		expect(result.errors).toEqual({});
		expect(result.patch).toEqual({
			sensor_id: 'sensor-2',
			capture_mode: 'af-packet',
			capture_promisc: true,
			capture_threads: 8,
			ingest_accept_uids: [0, 1000, 2000],
			syslog_alert_url_template: 'http://x/{alert_id}'
		});
		expect(result.changed).toEqual([
			'sensor_id',
			'capture_mode',
			'capture_threads',
			'capture_promisc',
			'ingest_accept_uids',
			'syslog_alert_url_template'
		]);
	});

	it('treats semantically equal number/uid input as unchanged', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const draft: SettingsDraft = {
			fields: {
				...initial.fields,
				capture_threads: '02',
				ingest_accept_uids: '0，1000'
			},
			passwordMode: 'keep',
			passwordValue: ''
		};
		const result = buildPatch(initial, draft, { passwordConfigured: false });
		expect(result.changed).toEqual([]);
		expect(result.patch).toEqual({});
	});

	it('validates field values and reports Chinese errors', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const draft: SettingsDraft = {
			fields: {
				...initial.fields,
				sensor_id: '   ',
				capture_threads: '0',
				pcap_disk_high_watermark: '1.5',
				capture_mode: 'bogus',
				ingest_accept_uids: '1, abc',
				storage_clickhouse_url: 'http://user:pass@host:8123',
				storage_database: 'bad-name',
				pcap_ring_dir: ' /tmp/ring '
			},
			passwordMode: 'keep',
			passwordValue: ''
		};
		const result = buildPatch(initial, draft, { passwordConfigured: false });
		expect(result.errors.sensor_id).toBe('不能为空。');
		expect(result.errors.capture_threads).toContain('不能小于 1');
		expect(result.errors.pcap_disk_high_watermark).toContain('不能超过 1');
		expect(result.errors.capture_mode).toContain('必须是以下值之一');
		expect(result.errors.ingest_accept_uids).toContain('非负整数');
		expect(result.errors.storage_clickhouse_url).toContain('内嵌');
		expect(result.errors.storage_database).toContain('字母、数字和下划线');
		expect(result.errors.pcap_ring_dir).toBeUndefined();
		expect(result.patch.pcap_ring_dir).toBe('/tmp/ring');
		expect(result.patch.sensor_id).toBeUndefined();
		expect(result.changed).toContain('sensor_id');
	});

	it('enforces secret semantics: keep omits, set sends value, clear sends empty string', () => {
		const settings = makeSettings({
			storage_clickhouse_password: '***',
			storage_clickhouse_password_configured: true
		});
		const initial = settingsToDraft(settings);

		const keep = buildPatch(initial, { ...initial, passwordMode: 'keep' }, {
			passwordConfigured: true
		});
		expect(keep.patch).toEqual({});
		expect(keep.passwordAction).toBe('keep');

		const set = buildPatch(
			initial,
			{ ...initial, passwordMode: 'set', passwordValue: ' new-pass ' },
			{ passwordConfigured: true }
		);
		expect(set.patch.storage_clickhouse_password).toBe(' new-pass ');
		expect(set.changed).toContain('storage_clickhouse_password');

		const clear = buildPatch(initial, { ...initial, passwordMode: 'clear' }, {
			passwordConfigured: true
		});
		expect(clear.patch.storage_clickhouse_password).toBe('');
		expect(clear.changed).toContain('storage_clickhouse_password');
	});

	it('rejects empty/***/too-long new secrets and clearing an unconfigured password', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);

		const empty = buildPatch(initial, { ...initial, passwordMode: 'set', passwordValue: '' }, {
			passwordConfigured: false
		});
		expect(empty.errors.storage_clickhouse_password).toContain('请输入新密码');

		const mask = buildPatch(initial, { ...initial, passwordMode: 'set', passwordValue: '***' }, {
			passwordConfigured: false
		});
		expect(mask.errors.storage_clickhouse_password).toContain('不能是 ***');

		const long = buildPatch(
			initial,
			{ ...initial, passwordMode: 'set', passwordValue: 'x'.repeat(4097) },
			{ passwordConfigured: false }
		);
		expect(long.errors.storage_clickhouse_password).toContain('4096');

		const clearMissing = buildPatch(initial, { ...initial, passwordMode: 'clear' }, {
			passwordConfigured: false
		});
		expect(clearMissing.errors.storage_clickhouse_password).toContain('未配置');
		expect(clearMissing.patch.storage_clickhouse_password).toBeUndefined();
	});
});

describe('dirtyFieldsByGroup', () => {
	it('counts dirty fields per group including the secret action', () => {
		const settings = makeSettings({
			storage_clickhouse_password_configured: true
		});
		const initial = settingsToDraft(settings);
		const draft: SettingsDraft = {
			fields: { ...initial.fields, capture_promisc: true, syslog_enabled: true },
			passwordMode: 'clear',
			passwordValue: ''
		};
		const counts = dirtyFieldsByGroup(initial, draft);
		expect(counts.capture).toBe(1);
		expect(counts.syslog).toBe(1);
		expect(counts.storage).toBe(1);
		expect(counts.geoip).toBe(0);
	});
});

describe('permissions', () => {
	it('requires effective_role=admin (token scope cap applies)', () => {
		expect(canAccessSettings({ effective_role: 'admin' })).toBe(true);
		expect(canAccessSettings({ effective_role: 'analyst' })).toBe(false);
		expect(canAccessSettings({ effective_role: 'viewer' })).toBe(false);
		expect(canAccessSettings(null)).toBe(false);
		expect(settingsAccessMessage({ effective_role: 'viewer' })).toContain('仅管理员');
		expect(settingsAccessMessage({ effective_role: 'admin' })).toBe('');
	});

	it('blocks token management in anonymous open mode', () => {
		expect(canManageTokens({ auth: 'session', effective_role: 'admin' })).toBe(true);
		expect(canManageTokens({ auth: 'token', effective_role: 'admin' })).toBe(true);
		expect(canManageTokens({ auth: 'anonymous', effective_role: 'admin' })).toBe(false);
		expect(canManageTokens({ auth: 'session', effective_role: 'analyst' })).toBe(false);
		expect(tokensUnavailableReason({ auth: 'anonymous', effective_role: 'admin' })).toContain(
			'匿名'
		);
	});
});

describe('validation error mapping', () => {
	it('maps flat and dotted field names to form fields', () => {
		expect(settingsFieldKeyForError('capture_threads')).toBe('capture_threads');
		expect(settingsFieldKeyForError('capture.threads')).toBe('capture_threads');
		expect(settingsFieldKeyForError('storage.clickhouse.password')).toBe(
			'storage_clickhouse_password'
		);
		expect(settingsFieldKeyForError('storage_clickhouse_password')).toBe(
			'storage_clickhouse_password'
		);
		expect(settingsFieldKeyForError('syslog.tls_cert and syslog.tls_key')).toBe('syslog_tls_cert');
		expect(settingsFieldKeyForError('server.bind')).toBeNull();
		expect(settingsFieldKeyForError('body')).toBeNull();
		expect(settingsFieldKeyForError(null)).toBeNull();
	});

	it('builds field errors from an ApiError envelope', () => {
		const error = new ApiError(400, 'invalid_argument', 'capture.threads: must be greater than 0', {
			field: 'capture.threads'
		});
		expect(errorFieldErrors(error)).toEqual({
			capture_threads: '采集线程数（capture.threads）必须大于 0。'
		});
		const bootstrap = new ApiError(
			400,
			'invalid_argument',
			'server.bind is a bootstrap-only key and cannot be changed through settings',
			{ field: 'server.bind' }
		);
		expect(errorFieldErrors(bootstrap)).toEqual({});
		const notValidation = new ApiError(403, 'forbidden', 'role viewer may not perform this');
		expect(errorFieldErrors(notValidation)).toEqual({});
	});

	it('translates common backend validation messages into Chinese', () => {
		expect(translateValidationDetail('config_toml is not valid TOML')).toBe(
			'TOML 格式无效，请检查语法与字段名。'
		);
		expect(translateValidationDetail('unsupported secret key "foo.bar"')).toBe(
			'不支持的密钥键：foo.bar。'
		);
		expect(
			translateValidationDetail(
				'capture.threads: must be greater than 0; pcap.retention_days: must be at most 36500'
			)
		).toBe('采集线程数（capture.threads）必须大于 0。；保留天数（pcap.retention_days）不能超过 36500。');
		expect(
			translateValidationDetail(
				'storage.clickhouse.url: must not embed credentials; set user and password instead'
			)
		).toContain('不能内嵌凭据');
		expect(
			translateValidationDetail('syslog.tls_cert and syslog.tls_key: must be set together or both omitted')
		).toContain('必须同时设置或同时省略');
	});
});

describe('settingsErrorMessage', () => {
	it('maps import validation failures to Chinese', () => {
		const invalidToml = new ApiError(400, 'invalid_argument', 'config_toml is not valid TOML', {
			field: 'config_toml'
		});
		expect(settingsErrorMessage(invalidToml, 'import')).toBe(
			'导入校验失败：TOML 格式无效，请检查语法与字段名。'
		);
		const bootstrap = new ApiError(
			400,
			'invalid_argument',
			'storage.sqlite.path is a bootstrap-only key and cannot be changed through settings',
			{ field: 'storage.sqlite.path' }
		);
		expect(settingsErrorMessage(bootstrap, 'import')).toContain('bootstrap 只读键');
		expect(settingsErrorMessage(bootstrap, 'import')).toContain('storage.sqlite.path');
		const badSecret = new ApiError(400, 'invalid_argument', 'unsupported secret key "x"', {
			field: 'secrets'
		});
		expect(settingsErrorMessage(badSecret, 'import')).toContain('不支持的密钥键：x');
	});

	it('maps apply, rollback, syslog and auth failures by context', () => {
		const applyFailed = new ApiError(
			500,
			'apply_failed',
			'configuration apply failed; previous version preserved'
		);
		expect(settingsErrorMessage(applyFailed, 'apply')).toContain('已保留上一版本');
		expect(settingsErrorMessage(applyFailed, 'import')).toContain('已保留上一版本');

		const syslogDisabled = new ApiError(409, 'conflict', 'syslog.enabled is false');
		expect(settingsErrorMessage(syslogDisabled, 'syslogTest')).toContain('syslog 未启用');

		const syslogDown = new ApiError(503, 'unavailable', 'test message failed: connection refused');
		expect(settingsErrorMessage(syslogDown, 'syslogTest')).toContain('测试发送失败');

		const rollbackConflict = new ApiError(409, 'conflict', 'configuration version 2 is rejected');
		expect(settingsErrorMessage(rollbackConflict, 'rollback')).toContain('不可回滚');

		const rollbackMissing = new ApiError(404, 'not_found', 'configuration version 9 not found');
		expect(settingsErrorMessage(rollbackMissing, 'rollback')).toContain('配置版本不存在');

		const csrf = new ApiError(403, 'csrf_failed', 'cookie-authenticated writes need CSRF');
		expect(settingsErrorMessage(csrf, 'patch')).toBe('凭证已过期，请刷新页面或重新登录');

		const forbidden = new ApiError(403, 'forbidden', 'role viewer may not perform this');
		expect(settingsErrorMessage(forbidden, 'patch')).toContain('仅管理员');

		const anonymous = new ApiError(403, 'anonymous', 'anonymous callers cannot manage tokens');
		expect(settingsErrorMessage(anonymous, 'tokens')).toContain('匿名身份');

		const tokenMissing = new ApiError(404, 'not_found', 'no token x');
		expect(settingsErrorMessage(tokenMissing, 'tokens')).toContain('令牌不存在');
	});
});

describe('additional local validation', () => {
	it('validates pcap per-flow cap against total max bytes', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const tooLarge = buildPatch(
			initial,
			{
				fields: { ...initial.fields, pcap_per_flow_max_bytes: '2000000000' },
				passwordMode: 'keep',
				passwordValue: ''
			},
			{ passwordConfigured: false }
		);
		expect(tooLarge.errors.pcap_per_flow_max_bytes).toContain('不能大于总容量预算');
		expect(tooLarge.patch.pcap_per_flow_max_bytes).toBeUndefined();
		expect(tooLarge.changed).toContain('pcap_per_flow_max_bytes');

		const reducedMax = buildPatch(
			initial,
			{
				fields: { ...initial.fields, pcap_max_bytes: '100' },
				passwordMode: 'keep',
				passwordValue: ''
			},
			{ passwordConfigured: false }
		);
		expect(reducedMax.errors.pcap_per_flow_max_bytes).toContain('不能大于总容量预算');
	});

	it('requires lowercase http/https and enforces syslog length limits', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const result = buildPatch(
			initial,
			{
				fields: {
					...initial.fields,
					storage_clickhouse_url: 'HTTP://127.0.0.1:8123',
					syslog_host: 'h'.repeat(256),
					syslog_alert_url_template: 't'.repeat(4097)
				},
				passwordMode: 'keep',
				passwordValue: ''
			},
			{ passwordConfigured: false }
		);
		expect(result.errors.storage_clickhouse_url).toContain('小写 http');
		expect(result.errors.syslog_host).toContain('255');
		expect(result.errors.syslog_alert_url_template).toContain('4096');
	});

	it('only treats userinfo before /?# as embedded credentials', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const pathAt = buildPatch(
			initial,
			{
				fields: {
					...initial.fields,
					storage_clickhouse_url: 'http://127.0.0.1:8123/path?email=a@b'
				},
				passwordMode: 'keep',
				passwordValue: ''
			},
			{ passwordConfigured: false }
		);
		expect(pathAt.errors.storage_clickhouse_url).toBeUndefined();
		expect(pathAt.patch.storage_clickhouse_url).toBe(
			'http://127.0.0.1:8123/path?email=a@b'
		);

		const queryAt = buildPatch(
			initial,
			{
				fields: {
					...initial.fields,
					storage_clickhouse_url: 'http://127.0.0.1:8123?email=a@b'
				},
				passwordMode: 'keep',
				passwordValue: ''
			},
			{ passwordConfigured: false }
		);
		expect(queryAt.errors.storage_clickhouse_url).toBeUndefined();

		const authorityAt = buildPatch(
			initial,
			{
				fields: {
					...initial.fields,
					storage_clickhouse_url: 'http://user@127.0.0.1:8123'
				},
				passwordMode: 'keep',
				passwordValue: ''
			},
			{ passwordConfigured: false }
		);
		expect(authorityAt.errors.storage_clickhouse_url).toContain('内嵌');
	});
});

describe('additional backend message mapping', () => {
	it('maps watermark range with a value prefix', () => {
		expect(
			translateValidationDetail('pcap.disk_high_watermark: 0.9 must be in (0.0, 1.0]')
		).toBe('磁盘高水位阈值（pcap.disk_high_watermark）必须在 (0.0, 1.0] 范围内。');
	});

	it('maps import size and secrets count limits', () => {
		expect(translateValidationDetail('config_toml must be at most 262144 bytes')).toContain(
			'262144'
		);
		expect(translateValidationDetail('config_toml must be at most 262144 bytes')).toContain(
			'256 KiB'
		);
		expect(translateValidationDetail('secrets must have at most 128 entries')).toBe(
			'secrets 条目数不能超过 128 条。'
		);
	});

	it('translates rollback 409 conflicts into Chinese', () => {
		expect(
			translateRollbackConflict('configuration version 2 is rejected and cannot be rolled back to')
		).toContain('配置版本 v2 状态为被拒绝');
		expect(
			translateRollbackConflict(
				'configuration version 5 has no snapshot (created before configuration management)'
			)
		).toContain('配置版本 v5 没有配置快照');
		const conflict = new ApiError(
			409,
			'conflict',
			'configuration version 2 is rejected and cannot be rolled back to'
		);
		expect(settingsErrorMessage(conflict, 'rollback')).toContain('状态为被拒绝');
		expect(settingsErrorMessage(conflict, 'rollback')).not.toContain('cannot be rolled back');
	});
});

describe('emptyDraft', () => {
	it('starts with booleans false and strings empty', () => {
		const draft = emptyDraft();
		expect(draft.fields.capture_promisc).toBe(false);
		expect(draft.fields.sensor_id).toBe('');
		expect(draft.passwordMode).toBe('keep');
	});
});
