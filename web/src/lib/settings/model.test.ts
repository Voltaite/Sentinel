import { describe, expect, it } from 'vitest';

import { ApiError, type SettingsPatch, type SettingsSummary } from '../api/client';
import {
	RULE_AUTH_KEY_INTENT_LABELS,
	canAccessSettings,
	canManageTokens,
	dirtyFieldsByGroup,
	errorFieldErrors,
	resetDraftToInitial,
	ruleAuthKeyClearChecked,
	ruleAuthKeyFieldKey,
	ruleAuthKeyIntent,
	ruleAuthKeySlot,
	ruleAuthKeyValue,
	ruleSourceAuthKeyHint,
	ruleSourceNeedsAuthKey,
	settingsErrorMessage,
	settingsFieldKeyForError,
	settingsToDraft,
	settingsAccessMessage,
	buildPatch,
	emptyDraft,
	tokensUnavailableReason,
	translateRollbackConflict,
	translateValidationDetail,
	validateRuleAuthKeyValue,
	type SettingsDraft
} from './model';
import { settingKeyLabel } from './labels';

function withRuleAuthKeyValues(
	initial: SettingsDraft,
	values: Record<string, string>
): SettingsDraft['ruleAuthKeyValues'] {
	const next = { ...initial.ruleAuthKeyValues };
	for (const [name, value] of Object.entries(values)) next[ruleAuthKeySlot(name)] = value;
	return next;
}

function withRuleAuthKeyClear(
	initial: SettingsDraft,
	clearNames: string[]
): SettingsDraft['ruleAuthKeyClear'] {
	const next = { ...initial.ruleAuthKeyClear };
	for (const name of clearNames) next[ruleAuthKeySlot(name)] = true;
	return next;
}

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
		pcap_mode: 'alerts',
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
		pcap_ring_file_bytes: 134217728,
		pcap_ring_max_files: 32,
		pcap_ring_budget_bytes: 8589934592,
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
		expect(draft.fields.pcap_mode).toBe('alerts');
		expect(draft.fields.pcap_ring_file_bytes).toBe('134217728');
		expect(draft.fields.pcap_ring_max_files).toBe('32');
		expect(draft.fields.pcap_ring_budget_bytes).toBe('8589934592');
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

	it('initializes blank rule source Auth-Key drafts and never prefills saved values', () => {
		const draft = settingsToDraft(
			makeSettings({
				rule_sources: [
					{
						name: 'feed-a',
						url: 'https://example.test/a.rules',
						enabled: true,
						auth_key_configured: false
					},
					{
						name: 'feed-b',
						url: 'https://example.test/b.rules',
						enabled: false,
						auth_key_configured: true
					}
				]
			})
		);
		expect(ruleAuthKeyValue(draft, 'feed-a')).toBe('');
		expect(ruleAuthKeyValue(draft, 'feed-b')).toBe('');
		expect(ruleAuthKeyClearChecked(draft, 'feed-a')).toBe(false);
		expect(ruleAuthKeyClearChecked(draft, 'feed-b')).toBe(false);
		expect(Object.keys(draft.ruleAuthKeyValues)).toEqual([
			ruleAuthKeySlot('feed-a'),
			ruleAuthKeySlot('feed-b')
		]);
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
			passwordValue: '',
			ruleAuthKeyValues: {},
			ruleAuthKeyClear: {}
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
			passwordValue: '',
			ruleAuthKeyValues: {},
			ruleAuthKeyClear: {}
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
			passwordValue: '',
			ruleAuthKeyValues: {},
			ruleAuthKeyClear: {}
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
			passwordValue: '',
			ruleAuthKeyValues: {},
			ruleAuthKeyClear: {}
		};
		const counts = dirtyFieldsByGroup(initial, draft);
		expect(counts.capture).toBe(1);
		expect(counts.syslog).toBe(1);
		expect(counts.storage).toBe(1);
		expect(counts.geoip).toBe(0);
	});
});

describe('rule source Auth-Key draft and patch', () => {
	const sources = [
		{
			name: 'feed-a',
			url: 'https://example.test/a.rules',
			enabled: true,
			auth_key_configured: false
		},
		{
			name: 'feed-b',
			url: 'https://example.test/b.rules',
			enabled: false,
			auth_key_configured: true
		}
	] as const;

	function setup() {
		const settings = makeSettings({ rule_sources: sources });
		return {
			initial: settingsToDraft(settings),
			ruleSources: settings.rule_sources
		};
	}

	function options(ruleSources: SettingsSummary['rule_sources']) {
		return { passwordConfigured: false, ruleSources };
	}

	it('omits rule_source_auth_keys when every input is left blank', () => {
		const { initial, ruleSources } = setup();
		const result = buildPatch(initial, initial, options(ruleSources));
		expect(result.patch).toEqual({});
		expect(result.changed).toEqual([]);
		expect(result.errors).toEqual({});
	});

	it('sends a new value for a source and marks it dirty in the rules group', () => {
		const { initial, ruleSources } = setup();
		const draft: SettingsDraft = {
			...initial,
			ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': 'new-auth-key' })
		};
		const result = buildPatch(initial, draft, options(ruleSources));
		expect(result.errors).toEqual({});
		expect(result.changed).toEqual(['rule_source_auth_keys.feed-a']);
		expect(result.patch).toEqual({
			rule_source_auth_keys: { 'feed-a': 'new-auth-key' }
		});
		const patch: SettingsPatch = result.patch;
		expect(patch.rule_source_auth_keys?.['feed-a']).toBe('new-auth-key');
		expect(dirtyFieldsByGroup(initial, draft).rules).toBe(1);
	});

	it('sends an empty string to clear a configured source and rejects clearing an unconfigured one', () => {
		const { initial, ruleSources } = setup();
		const clearDraft: SettingsDraft = {
			...initial,
			ruleAuthKeyClear: withRuleAuthKeyClear(initial, ['feed-b'])
		};
		const cleared = buildPatch(initial, clearDraft, options(ruleSources));
		expect(cleared.errors).toEqual({});
		expect(cleared.patch).toEqual({
			rule_source_auth_keys: { 'feed-b': '' }
		});

		const badDraft: SettingsDraft = {
			...initial,
			ruleAuthKeyClear: withRuleAuthKeyClear(initial, ['feed-a'])
		};
		const rejected = buildPatch(initial, badDraft, options(ruleSources));
		expect(rejected.errors['rule_source_auth_keys.feed-a']).toContain('未配置');
		expect(rejected.patch.rule_source_auth_keys).toBeUndefined();
	});

	it('handles multiple sources independently and counts each change under rules', () => {
		const { initial, ruleSources } = setup();
		const draft: SettingsDraft = {
			...initial,
			fields: { ...initial.fields, rules_enabled: true },
			ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': 'key-a' }),
			ruleAuthKeyClear: withRuleAuthKeyClear(initial, ['feed-b'])
		};
		const result = buildPatch(initial, draft, options(ruleSources));
		expect(result.errors).toEqual({});
		expect(result.changed).toEqual([
			'rules_enabled',
			'rule_source_auth_keys.feed-a',
			'rule_source_auth_keys.feed-b'
		]);
		expect(result.patch).toEqual({
			rules_enabled: true,
			rule_source_auth_keys: { 'feed-a': 'key-a', 'feed-b': '' }
		});
		const counts = dirtyFieldsByGroup(initial, draft);
		expect(counts.rules).toBe(3);
		expect(counts.storage).toBe(0);
	});

	it('rejects literal *** and invalid values locally without sending them', () => {
		const { initial, ruleSources } = setup();
		const mask = buildPatch(
			initial,
			{
				...initial,
				ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': '***' })
			},
			options(ruleSources)
		);
		expect(mask.errors['rule_source_auth_keys.feed-a']).toContain('不能是 ***');
		expect(mask.patch.rule_source_auth_keys).toBeUndefined();
		expect(mask.changed).toContain('rule_source_auth_keys.feed-a');

		const tooLongValue = 'secret-value-' + 'x'.repeat(4097);
		const tooLong = buildPatch(
			initial,
			{
				...initial,
				ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': tooLongValue })
			},
			options(ruleSources)
		);
		expect(tooLong.errors['rule_source_auth_keys.feed-a']).toContain('4096');
		expect(tooLong.errors['rule_source_auth_keys.feed-a']).not.toContain(tooLongValue);
		expect(tooLong.patch.rule_source_auth_keys).toBeUndefined();

		const control = buildPatch(
			initial,
			{
				...initial,
				ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': 'bad\nvalue' })
			},
			options(ruleSources)
		);
		expect(control.errors['rule_source_auth_keys.feed-a']).toContain('控制字符');
		expect(control.errors['rule_source_auth_keys.feed-a']).not.toContain('bad');
		expect(control.patch.rule_source_auth_keys).toBeUndefined();
	});

	it('rejects non-ASCII Auth-Key values locally without echoing them', () => {
		const { initial, ruleSources } = setup();
		const nonAsciiValue = '密钥-key';
		const nonAscii = buildPatch(
			initial,
			{
				...initial,
				ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': nonAsciiValue })
			},
			options(ruleSources)
		);
		expect(nonAscii.errors['rule_source_auth_keys.feed-a']).toBe(
			'访问密钥只能包含可见 ASCII 字符，不能包含控制字符、换行或非 ASCII 字符。'
		);
		expect(nonAscii.errors['rule_source_auth_keys.feed-a']).not.toContain(nonAsciiValue);
		expect(nonAscii.errors['rule_source_auth_keys.feed-a']).not.toContain('密钥-key');
		expect(nonAscii.patch.rule_source_auth_keys).toBeUndefined();
	});

	it('handles a source named __proto__ without prototype pollution', () => {
		const protoSource = {
			name: '__proto__',
			url: 'https://example.test/proto.rules',
			enabled: true,
			auth_key_configured: false
		};
		const settings = makeSettings({ rule_sources: [protoSource] });
		const initial = settingsToDraft(settings);
		expect(ruleAuthKeyValue(initial, '__proto__')).toBe('');
		expect(ruleAuthKeyClearChecked(initial, '__proto__')).toBe(false);
		expect(Object.hasOwn(initial.ruleAuthKeyValues, ruleAuthKeySlot('__proto__'))).toBe(true);
		expect(Object.hasOwn(initial.ruleAuthKeyClear, ruleAuthKeySlot('__proto__'))).toBe(true);
		expect(JSON.stringify(initial.ruleAuthKeyValues)).not.toContain('[object Object]');

		const draft: SettingsDraft = {
			...initial,
			ruleAuthKeyValues: withRuleAuthKeyValues(initial, { ['__proto__']: 'proto-key' })
		};
		const result = buildPatch(initial, draft, options(settings.rule_sources));
		expect(result.errors).toEqual({});
		expect(result.changed).toEqual(['rule_source_auth_keys.__proto__']);
		expect(
			Object.hasOwn(result.patch.rule_source_auth_keys ?? {}, '__proto__')
		).toBe(true);
		expect(result.patch.rule_source_auth_keys?.['__proto__']).toBe('proto-key');
		expect(JSON.parse(JSON.stringify(result.patch))).toEqual({
			rule_source_auth_keys: { ['__proto__']: 'proto-key' }
		});

		const configured = makeSettings({
			rule_sources: [{ ...protoSource, auth_key_configured: true }]
		});
		const configuredInitial = settingsToDraft(configured);
		const cleared = buildPatch(
			configuredInitial,
			{
				...configuredInitial,
				ruleAuthKeyClear: withRuleAuthKeyClear(configuredInitial, ['__proto__'])
			},
			options(configured.rule_sources)
		);
		expect(cleared.errors).toEqual({});
		expect(cleared.patch.rule_source_auth_keys?.['__proto__']).toBe('');
		expect(Object.hasOwn(cleared.patch.rule_source_auth_keys ?? {}, '__proto__')).toBe(true);
	});

	it('resets draft Auth-Key inputs back to blank and keep', () => {
		const { initial, ruleSources } = setup();
		const dirty: SettingsDraft = {
			...initial,
			ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': 'secret-value' }),
			ruleAuthKeyClear: withRuleAuthKeyClear(initial, ['feed-b'])
		};
		const reset = resetDraftToInitial(initial);
		expect(ruleAuthKeyValue(reset, 'feed-a')).toBe('');
		expect(ruleAuthKeyValue(reset, 'feed-b')).toBe('');
		expect(ruleAuthKeyClearChecked(reset, 'feed-a')).toBe(false);
		expect(ruleAuthKeyClearChecked(reset, 'feed-b')).toBe(false);
		expect(JSON.stringify(reset)).not.toContain('secret-value');
		const result = buildPatch(initial, reset, options(ruleSources));
		expect(result.patch).toEqual({});
		expect(result.changed).toEqual([]);
		expect(dirty.ruleAuthKeyValues[ruleAuthKeySlot('feed-a')]).toBe('secret-value');
	});

	it('reports the current intent label for each source', () => {
		const { initial } = setup();
		expect(ruleAuthKeyFieldKey('feed/a')).toBe('rule_source_auth_keys.feed/a');
		expect(RULE_AUTH_KEY_INTENT_LABELS).toEqual({
			keep: '保持不变',
			set: '本次将设置',
			clear: '清除'
		});
		expect(ruleAuthKeyIntent({ name: 'feed-a' }, initial)).toBe('keep');
		expect(
			ruleAuthKeyIntent(
				{ name: 'feed-a' },
				{ ...initial, ruleAuthKeyValues: withRuleAuthKeyValues(initial, { 'feed-a': 'k' }) }
			)
		).toBe('set');
		expect(
			ruleAuthKeyIntent(
				{ name: 'feed-b' },
				{ ...initial, ruleAuthKeyClear: withRuleAuthKeyClear(initial, ['feed-b']) }
			)
		).toBe('clear');
	});

	it('flags placeholder sources that still lack a saved Auth-Key', () => {
		const template = 'https://abuse.ch/feeds/urlhaus/{auth_key}/rules.txt';
		expect(ruleSourceNeedsAuthKey(template, false)).toBe(true);
		expect(ruleSourceNeedsAuthKey(template, true)).toBe(false);
		expect(ruleSourceNeedsAuthKey('https://example.test/a.rules', false)).toBe(false);
		expect(ruleSourceNeedsAuthKey('https://example.test/a.rules', true)).toBe(false);

		const settings = makeSettings({
			rule_sources: [
				{ name: 'placeholder', url: template, enabled: true, auth_key_configured: false },
				{ name: 'configured', url: template, enabled: true, auth_key_configured: true },
				{
					name: 'plain',
					url: 'https://example.test/a.rules',
					enabled: true,
					auth_key_configured: false
				}
			]
		});
		const draft = settingsToDraft(settings);
		const unconfigured = { name: 'placeholder', url: template, auth_key_configured: false };
		const configured = { name: 'configured', url: template, auth_key_configured: true };
		const plain = {
			name: 'plain',
			url: 'https://example.test/a.rules',
			auth_key_configured: false
		};

		expect(ruleSourceAuthKeyHint(unconfigured, draft)).toContain('需要访问密钥');
		expect(ruleSourceAuthKeyHint(unconfigured, draft)).toContain('Sentinel 服务');
		expect(ruleSourceAuthKeyHint(configured, draft)).toBeNull();
		expect(ruleSourceAuthKeyHint(plain, draft)).toBeNull();

		const filling = {
			...draft,
			ruleAuthKeyValues: withRuleAuthKeyValues(draft, { placeholder: 'new-key' })
		};
		expect(ruleSourceAuthKeyHint(unconfigured, filling)).toContain('已填写新值');
	});

	it('keeps the existing intent badge and hides the hint when clearing is pending', () => {
		const template = 'https://abuse.ch/feeds/urlhaus/{auth_key}/rules.txt';
		const settings = makeSettings({
			rule_sources: [
				{ name: 'placeholder', url: template, enabled: true, auth_key_configured: false },
				{ name: 'configured', url: template, enabled: true, auth_key_configured: true }
			]
		});
		const draft = settingsToDraft(settings);
		const configured = { name: 'configured', url: template, auth_key_configured: true };
		const unconfigured = { name: 'placeholder', url: template, auth_key_configured: false };

		const clearing = {
			...draft,
			ruleAuthKeyClear: withRuleAuthKeyClear(draft, ['configured', 'placeholder'])
		};
		expect(ruleAuthKeyIntent(configured, clearing)).toBe('clear');
		expect(ruleSourceNeedsAuthKey(configured.url, configured.auth_key_configured)).toBe(false);
		expect(ruleSourceAuthKeyHint(configured, clearing)).toBeNull();
		expect(ruleSourceAuthKeyHint(unconfigured, clearing)).toBeNull();
	});

	it('respects enabled=false for disabled placeholder sources', () => {
		const template = 'https://abuse.ch/feeds/urlhaus/{auth_key}/rules.txt';
		const settings = makeSettings({
			rule_sources: [
				{ name: 'disabled', url: template, enabled: false, auth_key_configured: false },
				{ name: 'enabled', url: template, enabled: true, auth_key_configured: false }
			]
		});
		const draft = settingsToDraft(settings);
		const disabled = {
			name: 'disabled',
			url: template,
			enabled: false,
			auth_key_configured: false
		};
		const enabled = {
			name: 'enabled',
			url: template,
			enabled: true,
			auth_key_configured: false
		};
		expect(ruleSourceNeedsAuthKey(template, false, false)).toBe(false);
		expect(ruleSourceNeedsAuthKey(template, false, true)).toBe(true);
		expect(ruleSourceAuthKeyHint(disabled, draft)).toBeNull();
		expect(ruleSourceAuthKeyHint(enabled, draft)).toContain('需要访问密钥');
	});

	it('validates placeholder keys as one path-safe segment but keeps header mode permissive', () => {
		const template = 'https://abuse.ch/feeds/urlhaus/{auth_key}/rules.txt';
		const headerUrl = 'https://example.test/feed.rules';
		expect(validateRuleAuthKeyValue('abc-._~XYZ019', template)).toBeNull();
		for (const bad of ['.', '..', 'has space', 'a/b', 'a?b', 'a#b', 'a%20b', 'a+b', '中文']) {
			const problem = validateRuleAuthKeyValue(bad, template);
			expect(problem, bad).not.toBeNull();
			if (bad.length > 2) expect(problem, bad).not.toContain(bad);
		}
		expect(validateRuleAuthKeyValue('has space', headerUrl)).toBeNull();
		expect(validateRuleAuthKeyValue('a/b?c', headerUrl)).toBeNull();
		for (const bad of ['a{b', 'a}b', '{auth_key}']) {
			expect(validateRuleAuthKeyValue(bad, template), bad).not.toBeNull();
			expect(validateRuleAuthKeyValue(bad, headerUrl), bad).not.toBeNull();
		}
		expect(validateRuleAuthKeyValue('x'.repeat(4097), headerUrl)).toContain('4096');

		// buildPatch mirrors the backend for a placeholder source.
		const settings = makeSettings({
			rule_sources: [
				{ name: 'placeholder', url: template, enabled: true, auth_key_configured: false }
			]
		});
		const initial = settingsToDraft(settings);
		const good = {
			...initial,
			ruleAuthKeyValues: withRuleAuthKeyValues(initial, { placeholder: 'ok-key.1~_' })
		};
		const accepted = buildPatch(initial, good, options(settings.rule_sources));
		expect(accepted.errors).toEqual({});
		expect(accepted.patch.rule_source_auth_keys).toEqual({ placeholder: 'ok-key.1~_' });

		for (const bad of ['bad key', 'bad/key', 'bad?key', 'bad#key', 'bad%20key', '.', '..', 'a{b']) {
			const draft = {
				...initial,
				ruleAuthKeyValues: withRuleAuthKeyValues(initial, { placeholder: bad })
			};
			const built = buildPatch(initial, draft, options(settings.rule_sources));
			expect(built.errors['rule_source_auth_keys.placeholder'], bad).toBeTruthy();
			if (bad.length > 2) {
				expect(built.errors['rule_source_auth_keys.placeholder'], bad).not.toContain(bad);
			}
			expect(built.patch.rule_source_auth_keys, bad).toBeUndefined();
		}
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
		expect(settingsFieldKeyForError('rule_source_auth_keys.feed-a')).toBe(
			'rule_source_auth_keys.feed-a'
		);
	});

	it('maps rule source Auth-Key backend errors without echoing secret values', () => {
		const header = new ApiError(
			400,
			'invalid_argument',
			'must be a valid visible-ASCII HTTP header value',
			{ field: 'rule_source_auth_keys.feed-a' }
		);
		const headerMapped = errorFieldErrors(header);
		expect(headerMapped).toEqual({
			'rule_source_auth_keys.feed-a':
				'必须是有效的可见 ASCII 文本（不能包含控制字符、换行或非 ASCII 字符）。'
		});
		expect(headerMapped['rule_source_auth_keys.feed-a']).not.toContain('must be');
		expect(headerMapped['rule_source_auth_keys.feed-a']).not.toContain('visible-ASCII');

		const unknown = new ApiError(400, 'invalid_argument', 'unknown rule source', {
			field: 'rule_source_auth_keys.missing'
		});
		expect(errorFieldErrors(unknown)).toEqual({
			'rule_source_auth_keys.missing': '未找到该规则源（名称未知）。'
		});

		const tooLong = new ApiError(
			400,
			'invalid_argument',
			'must be at most 4096 characters',
			{ field: 'rule_source_auth_keys.feed-a' }
		);
		const mapped = errorFieldErrors(tooLong);
		expect(mapped['rule_source_auth_keys.feed-a']).toBe('长度不能超过 4096 个字符。');
		expect(mapped['rule_source_auth_keys.feed-a']).not.toContain('must be');
	});

	it('builds field errors from an ApiError envelope', () => {
		const error = new ApiError(400, 'invalid_argument', 'capture.threads: must be greater than 0', {
			field: 'capture.threads'
		});
		expect(errorFieldErrors(error)).toEqual({
			capture_threads: '采集线程数必须大于 0。'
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
		expect(translateValidationDetail('unsupported secret key "foo.bar"')).toBe('包含不支持的密钥项。');
		expect(
			translateValidationDetail(
				'capture.threads: must be greater than 0; pcap.retention_days: must be at most 36500'
			)
		).toBe('采集线程数必须大于 0。；保留天数不能超过 36500。');
		expect(
			translateValidationDetail(
				'storage.clickhouse.url: must not embed credentials; set user and password instead'
			)
		).toContain('不能内嵌凭据');
		expect(translateValidationDetail('pcap.mode: must be alerts, all or off')).toBe(
			'抓包模式必须为 alerts、all 或 off。'
		);
		for (const raw of [
			'rules.sources[0].auth_key: must use only ASCII letters, digits and -._~ when the URL contains {auth_key}',
			'must use only ASCII letters, digits and -._~ when the URL contains {auth_key}'
		]) {
			expect(translateValidationDetail(raw)).toContain('只能包含 ASCII 字母、数字和 -._~');
		}
		expect(
			translateValidationDetail(
				'rules.sources[0].auth_key: must not be . or .. when the URL contains {auth_key}'
			)
		).toContain('不能是 . 或 ..');
		expect(
			translateValidationDetail("rules.sources[0].auth_key: must not contain '{' or '}'")
		).toContain('花括号');
		expect(
			translateValidationDetail(
				'rules.sources[0].url: must use {auth_key} as a complete path segment'
			)
		).toContain('必须作为完整路径段出现一次');
		expect(
			translateValidationDetail(
				'rules.sources[0].url: must contain {auth_key} at most once'
			)
		).toContain('最多出现一次');
		expect(
			translateValidationDetail(
				'rules.sources[0].url: must not contain braces other than the {auth_key} placeholder'
			)
		).toContain('以外的花括号');
		expect(
			translateValidationDetail(
				'rules.sources[0].url: query must not carry credential/secret parameters; use rules.sources[0].auth_key'
			)
		).toContain('查询参数不能携带凭据');
		expect(
			translateValidationDetail(
				'rules.sources[0].auth_key: must be at most 4096 bytes'
			)
		).toContain('4096 字节');
		expect(
			translateValidationDetail(
				'pcap.ring_budget_bytes: must be at least pcap.ring_file_bytes * pcap.ring_max_files (33554432)'
			)
		).toContain('不能小于单文件上限 × 每采集线程文件数');
		expect(
			translateValidationDetail(
				'pcap.ring_file_bytes: must be at least 4194304 (Suricata pcap-log limit minimum)'
			)
		).toContain('检测引擎最小 4 MiB');
		expect(
			translateValidationDetail('pcap.mode conflicts with pcap_enabled; omit the legacy flag')
		).toContain('旧版启用开关冲突');
		expect(
			translateValidationDetail(
				'pcap.mode conflicts with pcap_full_capture_ring; omit the legacy flag'
			)
		).toContain('旧版全流量开关冲突');
		expect(settingsFieldKeyForError('pcap.ring_budget_bytes')).toBe('pcap_ring_budget_bytes');
		expect(settingsFieldKeyForError('pcap.mode')).toBe('pcap_mode');
		expect(
			translateValidationDetail('syslog.tls_cert and syslog.tls_key: must be set together or both omitted')
		).toContain('必须同时设置或同时省略');
		expect(translateValidationDetail('must be at most 4096 characters')).toBe(
			'长度不能超过 4096 个字符。'
		);
		expect(translateValidationDetail('must be a valid HTTP header value')).toBe(
			'必须是有效的可见 ASCII 文本（不能包含控制字符、换行或非 ASCII 字符）。'
		);
		const prefixedHeader = translateValidationDetail(
			'rules.sources[0].auth_key: must be a valid visible-ASCII HTTP header value'
		);
		expect(prefixedHeader).toBe(
			'规则源访问密钥必须是有效的可见 ASCII 文本（不能包含控制字符、换行或非 ASCII 字符）。'
		);
		expect(prefixedHeader).not.toContain('must be');
		const prefixedTooLong = translateValidationDetail(
			'rules.sources[0].auth_key: must be at most 4096 characters'
		);
		expect(prefixedTooLong).toBe('规则源访问密钥长度不能超过 4096 个字符。');
		expect(prefixedTooLong).not.toContain('must be');
		expect(
			translateValidationDetail('secret rules.sources[0].auth_key value is too long')
		).toBe('密钥值过长（最多 4096 个字符）。');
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
		expect(settingsErrorMessage(bootstrap, 'import')).toContain('启动期只读项');
		expect(settingsErrorMessage(bootstrap, 'import')).not.toContain('storage.sqlite.path');
		expect(settingsErrorMessage(bootstrap, 'import')).toContain('Sentinel 服务');
		const badSecret = new ApiError(400, 'invalid_argument', 'unsupported secret key "x"', {
			field: 'secrets'
		});
		expect(settingsErrorMessage(badSecret, 'import')).toContain('不支持的密钥项');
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

	it('surfaces NTP host-control failures and pending draft conflicts', () => {
		const noService = new ApiError(
			503,
			'host_control_failed',
			'ntp_no_service: no supported NTP service found'
		);
		expect(settingsErrorMessage(noService, 'apply')).toBe(
			'NTP 配置未应用到主机：主机上没有可管理的时间同步服务。（已保留上一版本，可在版本历史查看被拒绝记录）。'
		);
		const missingDir = new ApiError(
			503,
			'host_control_failed',
			'ntp_dir_missing: NTP configuration directory is missing: /etc/chrony'
		);
		expect(settingsErrorMessage(missingDir, 'rollback')).toContain(
			'NTP 配置未应用到主机：缺少 NTP 配置目录，请确认已正确安装并初始化。'
		);
		expect(settingsErrorMessage(missingDir, 'rollback')).toContain('已保留上一版本');

		const pendingDraft = new ApiError(
			409,
			'conflict',
			'pending settings draft must be applied before pushing NTP configuration to the host'
		);
		expect(settingsErrorMessage(pendingDraft, 'apply')).toBe(
			'存在未应用的配置草稿，请先到「应用」页应用配置后再下发到主机。'
		);
		expect(settingsErrorMessage(pendingDraft, 'patch')).toBe(
			'存在未应用的配置草稿，请先到「应用」页应用配置后再下发到主机。'
		);

		const plainUnavailable = new ApiError(503, 'unavailable', 'backend down');
		expect(settingsErrorMessage(plainUnavailable, 'apply')).toBe('服务暂不可用，请稍后重试。');
	});

	it('uses functional Chinese fallbacks for unknown errors without leaking raw details', () => {
		const unknown400 = new ApiError(400, 'invalid', 'some unknown validation detail');
		expect(settingsErrorMessage(unknown400, 'patch')).toBe('校验失败：配置校验未通过，请检查填写内容。');
		expect(settingsErrorMessage(unknown400, 'patch')).not.toContain('some unknown');
		expect(translateValidationDetail('some unknown validation detail')).toBe(
			'配置校验未通过，请检查填写内容。'
		);
		const unknown404 = new ApiError(404, 'not_found', 'missing thing');
		expect(settingsErrorMessage(unknown404, 'load')).toBe('请求的资源不存在或已被删除。');
		const unknown409 = new ApiError(409, 'conflict', 'some conflict detail');
		expect(settingsErrorMessage(unknown409, 'patch')).toBe('操作冲突，请刷新后重试。');
		const unknown500 = new ApiError(500, 'internal', 'internal server error');
		expect(settingsErrorMessage(unknown500, 'load')).toBe('服务暂不可用，请稍后重试。');
		const unknownStatus = new ApiError(418, 'teapot', 'short and stout');
		expect(settingsErrorMessage(unknownStatus, 'load')).toBe('请求失败（HTTP 418），请稍后重试。');
		expect(unknownStatus.detail ? settingsErrorMessage(unknownStatus, 'load') : '').not.toContain(
			'short and stout'
		);
		const network = new TypeError('Failed to fetch');
		expect(settingsErrorMessage(network, 'load')).toBe('无法连接服务，请确认服务已启动或联系管理员。');
		expect(settingsErrorMessage(network, 'load')).not.toContain('后端');
		const syslogDown = new ApiError(503, 'unavailable', 'test message failed: helper exploded');
		expect(settingsErrorMessage(syslogDown, 'syslogTest')).toBe(
			'syslog 测试发送失败或收集端不可达。'
		);
		const syslogRefused = new ApiError(503, 'unavailable', 'test message failed: connection refused');
		expect(settingsErrorMessage(syslogRefused, 'syslogTest')).toContain('连接被拒绝');
	});
});

describe('settings terminology labels', () => {
	it('uses the unified functional terminology', () => {
		expect(settingKeyLabel('pcap.mode')).toBe('抓包模式');
		expect(settingKeyLabel('geoip.dir')).toBe('地理位置库目录');
		expect(settingKeyLabel('capture.ring_dir')).toBe('采集缓存目录');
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
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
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
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		expect(reducedMax.errors.pcap_per_flow_max_bytes).toContain('不能大于总容量预算');
	});

	it('validates pcap mode and ring budget fields', () => {
		const settings = makeSettings();
		const initial = settingsToDraft(settings);
		const badMode = buildPatch(
			initial,
			{
				fields: { ...initial.fields, pcap_mode: 'bogus' },
				passwordMode: 'keep',
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		expect(badMode.errors.pcap_mode).toContain('必须是以下值之一');
		expect(badMode.patch.pcap_mode).toBeUndefined();

		const tooSmallBudget = buildPatch(
			initial,
			{
				fields: {
					...initial.fields,
					pcap_ring_file_bytes: '4194304',
					pcap_ring_max_files: '32',
					pcap_ring_budget_bytes: '4194304'
				},
				passwordMode: 'keep',
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		for (const key of ['pcap_ring_file_bytes', 'pcap_ring_budget_bytes'] as const) {
			expect(tooSmallBudget.errors[key]).toContain('不能小于单文件上限');
			expect(tooSmallBudget.patch[key]).toBeUndefined();
		}
		expect(tooSmallBudget.errors.pcap_ring_max_files).toBeUndefined();

		// Attribute the product error to the field that actually changed.
		const fileOnly = buildPatch(
			initial,
			{
				fields: { ...initial.fields, pcap_ring_file_bytes: '500000000' },
				passwordMode: 'keep',
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		expect(fileOnly.errors.pcap_ring_file_bytes).toContain('不能小于单文件上限');
		expect(fileOnly.errors.pcap_ring_budget_bytes).toBeUndefined();
		expect(fileOnly.patch.pcap_ring_file_bytes).toBeUndefined();

		const maxOnly = buildPatch(
			initial,
			{
				fields: { ...initial.fields, pcap_ring_max_files: '100' },
				passwordMode: 'keep',
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		expect(maxOnly.errors.pcap_ring_max_files).toContain('不能小于单文件上限');
		expect(maxOnly.errors.pcap_ring_budget_bytes).toBeUndefined();
		expect(maxOnly.patch.pcap_ring_max_files).toBeUndefined();

		const budgetOnly = buildPatch(
			initial,
			{
				fields: { ...initial.fields, pcap_ring_budget_bytes: '4194304' },
				passwordMode: 'keep',
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		expect(budgetOnly.errors.pcap_ring_budget_bytes).toContain('不能小于单文件上限');
		expect(budgetOnly.errors.pcap_ring_file_bytes).toBeUndefined();
		expect(budgetOnly.patch.pcap_ring_budget_bytes).toBeUndefined();

		const valid = buildPatch(
			initial,
			{
				fields: {
					...initial.fields,
					pcap_mode: 'all',
					pcap_ring_file_bytes: '4194304',
					pcap_ring_max_files: '8',
					pcap_ring_budget_bytes: '33554432'
				},
				passwordMode: 'keep',
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
			},
			{ passwordConfigured: false }
		);
		expect(valid.errors).toEqual({});
		expect(valid.patch.pcap_mode).toBe('all');
		expect(valid.patch.pcap_ring_budget_bytes).toBe(33554432);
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
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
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
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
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
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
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
				passwordValue: '',
				ruleAuthKeyValues: {},
				ruleAuthKeyClear: {}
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
		).toBe('磁盘高水位阈值必须在 (0.0, 1.0] 范围内。');
	});

	it('maps import size and secrets count limits', () => {
		expect(translateValidationDetail('config_toml must be at most 262144 bytes')).toContain(
			'262144'
		);
		expect(translateValidationDetail('config_toml must be at most 262144 bytes')).toContain(
			'256 KiB'
		);
		expect(translateValidationDetail('secrets must have at most 128 entries')).toBe(
			'密钥覆盖项数不能超过 128 条。'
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
