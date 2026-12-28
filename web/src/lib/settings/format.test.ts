import { describe, expect, it } from 'vitest';

import type { AuditItem, SettingsExport } from '../api/client';
import { auditActionFilterValue, configKeyLabel } from './labels';
import {
	auditActionText,
	auditActorLabel,
	auditDetailsText,
	auditObjectLabel,
	auditResultMeta,
	auditSourceLabel,
	buildImportRequest,
	buildTokenCreateInput,
	emptyTokenCreateForm,
	exportFilename,
	generatedFileNameLabel,
	parseSecretsText,
	resolveSecretAliases,
	secretsConfiguredLabel,
	secretsTemplate,
	secretsTemplateDisplay,
	secretActionLabel,
	tokenCreatedNotice,
	tokenExpiryLabel,
	tokenLastUsedLabel,
	tokenScopeMeta,
} from './format';

function audit(overrides: Partial<AuditItem> = {}): AuditItem {
	return {
		id: 'audit-1',
		actor_id: 'user-1',
		action: 'settings.apply',
		object_type: 'settings',
		object_id: '3',
		result: 'success',
		source_ip: '10.0.0.1',
		details: null,
		created_at: '2026-12-16T00:00:00Z',
		...overrides
	};
}

describe('generated file labels', () => {
	it('maps generated file names to functional labels without paths', () => {
		expect(generatedFileNameLabel('/var/lib/sentinel/generated/suricata.yaml')).toBe('检测引擎配置');
		expect(generatedFileNameLabel('/run/sentinel/suricata.yaml')).toBe('检测引擎配置');
		expect(generatedFileNameLabel('/data/generated/rules-include.yaml')).toBe('规则包含文件');
		expect(generatedFileNameLabel('/data/generated/retention-policy.json')).toBe('数据保留策略');
		expect(generatedFileNameLabel('/data/generated/syslog.json')).toBe('Syslog 配置');
		expect(generatedFileNameLabel('/data/generated/sentinel.toml')).toBe('Sentinel 配置');
		expect(generatedFileNameLabel('/data/generated/other.json')).toBe('配置文件');
		expect(generatedFileNameLabel('')).toBe('配置文件');
	});
});

describe('audit formatting', () => {
	it('labels actions and results in Chinese', () => {
		expect(auditActionText('settings.apply')).toBe('应用配置');
		expect(auditActionText('system.restart_sentinel')).toBe('重启 Sentinel 服务');
		expect(auditActionText('system.reload_suricata')).toBe('重载检测规则');
		expect(auditActionText('alert.raw')).toBe('查看原始告警记录');
		expect(auditActionText('alert.payload')).toBe('查看告警载荷');
		expect(auditActionText('unknown.action')).toBe('其他操作');
		expect(auditResultMeta('success').label).toBe('成功');
		expect(auditResultMeta('failure').label).toBe('失败');
		expect(auditResultMeta('rate_limited').label).toBe('限速');
		expect(auditResultMeta(null).label).toBe('—');
	});

	it('formats actor, object and source IP without secret details', () => {
		expect(auditActorLabel(audit())).toBe('user-1');
		expect(auditActorLabel(audit({ actor_id: null, action: 'auth.login', object_id: 'admin' }))).toBe(
			'未认证（admin）'
		);
		expect(auditActorLabel(audit({ actor_id: null, action: 'settings.update' }))).toBe('系统 / 未认证');
		expect(auditObjectLabel(audit())).toBe('设置 / 3');
		expect(auditObjectLabel(audit({ object_type: 'api_token', object_id: null }))).toBe('API 令牌');
		expect(auditSourceLabel(audit())).toBe('10.0.0.1');
		expect(auditSourceLabel(audit({ source_ip: null }))).toBe('—');
		expect(auditDetailsText(null)).toBe('—');
		expect(auditDetailsText('  ')).toBe('—');
		expect(auditDetailsText('{"username":"alice","role":"viewer"}')).toBe('用户名：alice；角色：只读');
		expect(auditDetailsText('{"username":"admin","role":"admin"}')).toBe(
			'用户名：admin；角色：管理员'
		);
		const details = auditDetailsText(
			'{"outcome":"failed","reason":"draft_pending","operation_id":"op-1"}'
		);
		expect(details).toContain('结果：失败');
		expect(details).toContain('原因：存在未生效的配置更改');
		expect(details).not.toContain('outcome');
		expect(details).not.toContain('operation_id');
		expect(auditDetailsText('{"reason":"pending_changes"}')).toContain(
			'原因：存在未生效的配置更改'
		);
		const mapped = auditDetailsText(
			'{"object_id":"admin","outcome":"succeeded","reason":"operation_in_progress","route":"command_socket","result":"helper","truncated":true}'
		);
		expect(mapped).toContain('对象编号：admin');
		expect(mapped).toContain('结果：成功');
		expect(mapped).toContain('原因：操作进行中');
		expect(mapped).toContain('处理通道：控制通道');
		expect(mapped).toContain('处理结果：系统服务');
		expect(mapped).toContain('内容是否被截断：是');
		for (const [raw, zh] of [
			['succeeded', '成功'],
			['operation_in_progress', '操作进行中'],
			['cooldown', '冷却中'],
			['rule_task_running', '规则任务进行中'],
			['rules_locked', '规则操作占用中'],
			['ntp_busy', '时间同步忙碌'],
			['operation_task_ended_unexpectedly', '操作任务意外结束'],
			['command_socket', '控制通道'],
			['helper', '系统服务']
		] as const) {
			expect(auditDetailsText(`{"reason":"${raw}"}`), raw).toContain(zh);
		}
		const unknownField = auditDetailsText('{"future_field":"值"}');
		expect(unknownField).toBe('其他信息：值');
		expect(unknownField).not.toContain('future_field');
		expect(auditDetailsText('<script>alert(1)</script>')).toBe('<script>alert(1)</script>');
	});

	it('maps suppression match types, weekdays and unsafe reasons safely', () => {
		for (const [raw, zh] of [
			['category', '分类'],
			['tag', '标签'],
			['mitre_tactic', 'MITRE 战术'],
			['signature', '规则签名'],
			['src_ip', '来源 IP'],
			['dst_ip', '目标 IP'],
			['cidr', '网段'],
			['port', '目的端口'],
			['domain', '域名']
		] as const) {
			expect(auditDetailsText(`{"match_type":"${raw}"}`), raw).toContain(`匹配类型：${zh}`);
		}
		expect(auditDetailsText('{"weekdays":[1,2,3,4,5,6,7]}')).toBe(
			'生效星期：周一、周二、周三、周四、周五、周六、周日'
		);
		expect(auditDetailsText('{"weekdays":[1,3,7]}')).toBe('生效星期：周一、周三、周日');
		const noService = auditDetailsText(
			'{"outcome":"failed","reason":"ntp_no_service: systemd-timesyncd is not installed retry later"}'
		);
		expect(noService).toContain('原因：主机上没有可管理的时间同步服务');
		expect(noService).not.toMatch(/ntp_no_service|systemd-timesyncd|installed|retry later/i);
		const chronyReason = auditDetailsText(
			'{"reason":"chronyc tracking failed: /run/chrony.sock permission denied"}'
		);
		expect(chronyReason).not.toMatch(/chronyc|\/run\/|permission denied/i);
		expect(chronyReason).toContain('原因：');
		const unknownReason = auditDetailsText('{"reason":"unexpected english detail"}');
		expect(unknownReason).toContain('原因：');
		expect(unknownReason).not.toMatch(/unexpected|english|detail/i);
	});

	it('resolves audit action filter input to raw values and passes unknowns through', () => {
		expect(auditActionFilterValue('应用配置')).toBe('settings.apply');
		expect(auditActionFilterValue('settings.apply')).toBe('settings.apply');
		expect(auditActionFilterValue('  settings.apply  ')).toBe('settings.apply');
		expect(auditActionFilterValue('unknown.action')).toBe('unknown.action');
		expect(auditActionFilterValue('   ')).toBe('');
	});

	it('labels per-source auth keys with functional source names', () => {
		expect(configKeyLabel('rules.sources.et/open.auth_key')).toBe(
			'规则源访问密钥（通用威胁检测规则）'
		);
		expect(configKeyLabel('rules.sources.abuse.ch/threatfox.auth_key')).toBe(
			'规则源访问密钥（恶意软件情报规则）'
		);
		expect(configKeyLabel('rules.sources.behavior.auth_key')).toBe(
			'规则源访问密钥（行为检测规则）'
		);
		expect(configKeyLabel('rules.sources.unknown.auth_key')).toBe('规则源访问密钥');
		expect(configKeyLabel('unknown.config.key')).toBe('配置项');
	});

	it('labels the rules reload timeout key in Chinese', () => {
		expect(configKeyLabel('rules.reload_timeout_ms')).toBe('规则重载总超时（毫秒）');
		expect(configKeyLabel('rules.reload_settle_ms')).toBe('规则重载等待（毫秒）');
		expect(configKeyLabel('rules.check_timeout_ms')).toBe('检查超时（毫秒）');
	});

	it('labels the anomaly section and every anomaly key in Chinese', () => {
		expect(configKeyLabel('anomaly')).toBe('协议异常');
		expect(configKeyLabel('anomaly.ignore_events[0]')).toBe('忽略的事件列表');
		expect(configKeyLabel('rules.sources[0].auth_key')).toBe('规则源访问密钥');
		const labels: Record<string, string> = {
			'anomaly.enabled': '启用协议异常告警',
			'anomaly.decode_enabled': '收录解码层异常',
			'anomaly.stream_enabled': '收录流层异常',
			'anomaly.applayer_enabled': '收录应用层异常',
			'anomaly.ignore_events': '忽略的事件列表',
			'anomaly.dedupe_window_secs': '去重冷却窗口（秒）',
			'anomaly.max_alerts_per_minute': '每分钟入库上限（条）'
		};
		for (const [key, label] of Object.entries(labels)) {
			expect(configKeyLabel(key), key).toBe(label);
			expect(configKeyLabel(key), key).not.toContain('anomaly');
			expect(configKeyLabel(key), key).not.toMatch(/suricata|clickhouse|\beve\b/i);
		}
	});

	it('labels the behavior section and every behavior key in Chinese', () => {
		expect(configKeyLabel('behavior')).toBe('行为检测');
		const labels: Record<string, string> = {
			'behavior.enabled': '启用行为检测',
			'behavior.interval_secs': '行为分析周期（秒）',
			'behavior.lookback_secs': '行为分析回溯窗口（秒）',
			'behavior.cooldown_secs': '行为告警冷却时间（秒）',
			'behavior.query_timeout_ms': '行为分析查询超时（毫秒）',
			'behavior.max_alerts_per_run': '单次分析最多告警数',
			'behavior.beacon_enabled': '启用周期信标检测',
			'behavior.beacon_min_connections': '信标检测最少连接数',
			'behavior.beacon_max_jitter': '信标检测最大抖动比例',
			'behavior.dns_tunnel_enabled': '启用 DNS 隧道检测',
			'behavior.dns_tunnel_min_queries': 'DNS 隧道检测最少查询数',
			'behavior.dns_tunnel_min_entropy': 'DNS 隧道检测最小熵值',
			'behavior.mining_enabled': '启用疑似挖矿检测',
			'behavior.mining_min_connections': '挖矿检测最少连接数',
			'behavior.discovery_scan_enabled': '启用内网发现与端口扫描检测',
			'behavior.scan_min_ports': '端口扫描最少端口数',
			'behavior.scan_min_hosts': '扫描检测最少主机数',
			'behavior.scan_window_secs': '扫描检测时间窗口（秒）',
			'behavior.new_domain_enabled': '新增域名基线',
			'behavior.new_asn_enabled': '新增外联 ASN 基线',
			'behavior.new_fingerprint_enabled': '新增 TLS 指纹基线',
			'behavior.self_signed_enabled': '自签证书检测',
			'behavior.exfil_enabled': '长连接大流量外传检测',
			'behavior.exfil_min_duration_secs': '外传最小持续时间（秒）',
			'behavior.exfil_min_bytes': '外传最小上行字节数',
			'behavior.exfil_min_ratio': '外传最小出站占比',
			'behavior.baseline_seed_window_secs': '基线冷启动播种窗口（秒）'
		};
		for (const [key, label] of Object.entries(labels)) {
			expect(configKeyLabel(key), key).toBe(label);
			expect(configKeyLabel(key), key).not.toContain('behavior');
		}
	});
});

describe('token formatting and validation', () => {
	it('formats scopes, expiry and last-used timestamps', () => {
		expect(tokenScopeMeta('read').label).toBe('只读');
		expect(tokenScopeMeta('write').label).toBe('读写');
		expect(tokenExpiryLabel(null)).toBe('永不过期');
		expect(tokenExpiryLabel('2027-01-01T00:00:00Z')).toBe('2027-01-01 08:00:00');
		expect(tokenLastUsedLabel({ last_used_at: null })).toBe('从未使用');
		expect(tokenLastUsedLabel({ last_used_at: '2026-12-16T01:02:03Z' })).toBe(
			'2026-12-16 09:02:03'
		);
		expect(tokenCreatedNotice('ci')).toContain('只显示这一次');
	});

	it('builds create input and validates ttl/scope', () => {
		expect(buildTokenCreateInput(emptyTokenCreateForm()).input).toEqual({ scope: 'read' });
		expect(
			buildTokenCreateInput({ name: '  ci  ', scope: 'write', ttl_days: ' 30 ' }).input
		).toEqual({ name: 'ci', scope: 'write', ttl_days: 30 });
		expect(buildTokenCreateInput({ name: '', scope: 'read', ttl_days: '0' }).errors.ttl_days).toContain(
			'1 到 3650'
		);
		expect(buildTokenCreateInput({ name: '', scope: 'read', ttl_days: '3651' }).errors.ttl_days).toContain(
			'3650'
		);
		expect(buildTokenCreateInput({ name: '', scope: 'read', ttl_days: 'abc' }).errors.ttl_days).toContain(
			'整数天'
		);
		expect(buildTokenCreateInput({ name: '', scope: 'admin' as never, ttl_days: '' }).errors.scope).toContain(
			'只读或读写'
		);
	});
});

describe('import/export helpers', () => {
	const exported = {
		format: 'sentinel-settings/v1',
		exported_at: '2026-12-16T00:00:00Z',
		config_toml: '[sensor]\nid = "s1"\n',
		secrets_configured: ['storage.clickhouse.password', 'rules.sources.et.auth_key']
	} as SettingsExport;

	it('formats export metadata, filename and secret labels', () => {
		expect(exportFilename(exported)).toBe('sentinel-settings-20261216T000000Z.toml');
		expect(exportFilename({ ...exported, exported_at: '' })).toBe('sentinel-settings-current.toml');
		expect(secretsConfiguredLabel(exported.secrets_configured)).toBe(
			'数据存储密码、规则源访问密钥（通用威胁检测规则）'
		);
		expect(secretsConfiguredLabel([])).toBe('未配置密钥');
		expect(secretsTemplate(exported.secrets_configured)).toBe(
			'storage.clickhouse.password=***\nrules.sources.et.auth_key=***'
		);
		expect(secretActionLabel('***')).toContain('保持');
		expect(secretActionLabel('')).toContain('清除');
		expect(secretActionLabel('secret')).toBe('设置新值');
	});

	it('renders Chinese display labels in secret templates and resolves aliases back to raw keys', () => {
		const keys = [
			'storage.clickhouse.password',
			'rules.sources.et.auth_key',
			'rules.sources.custom.auth_key'
		];
		const display = secretsTemplateDisplay(keys);
		expect(display.text.split('\n')).toEqual([
			'数据存储密码=***',
			'规则源访问密钥（通用威胁检测规则）=***',
			'规则源访问密钥=***'
		]);
		expect(Object.keys(display.aliases)).toEqual([
			'数据存储密码',
			'规则源访问密钥（通用威胁检测规则）',
			'规则源访问密钥'
		]);
		expect(display.aliases['数据存储密码']).toBe('storage.clickhouse.password');
		expect(display.aliases['规则源访问密钥（通用威胁检测规则）']).toBe(
			'rules.sources.et.auth_key'
		);
		expect(display.aliases['规则源访问密钥']).toBe('rules.sources.custom.auth_key');
		const forbidden =
			/(?:Suricata|ClickHouse|\bEVE\b|ET Open|Emerging Threats|abuse\.ch|SSLBL|ThreatFox|URLhaus|Feodo|IPsum|MaxMind|GeoLite|DB-IP|auth[-_]key|storage_clickhouse|rules\.sources|storage\.clickhouse|\/api\/)/i;
		for (const line of display.text.split('\n')) {
			expect(line).toMatch(/^[^=]+=\*\*\*$/);
			expect(line).not.toMatch(forbidden);
		}
		for (const key of keys) {
			expect(display.text).not.toContain(key);
		}

		const duplicate = secretsTemplateDisplay([
			'rules.sources.custom1.auth_key',
			'rules.sources.custom2.auth_key'
		]);
		expect(duplicate.text.split('\n')).toEqual([
			'规则源访问密钥=***',
			'规则源访问密钥（2）=***'
		]);
		expect(duplicate.aliases['规则源访问密钥']).toBe('rules.sources.custom1.auth_key');
		expect(duplicate.aliases['规则源访问密钥（2）']).toBe('rules.sources.custom2.auth_key');

		const oddKeys = [
			'storage.clickhouse.url',
			'rules.sources.abuse.ch/urlhaus.auth_key',
			'foo.bar'
		];
		const odd = secretsTemplateDisplay(oddKeys);
		for (const line of odd.text.split('\n')) {
			expect(line).not.toMatch(forbidden);
			expect(line.split('=')[0]).toMatch(/[\u4e00-\u9fff]/);
		}
		for (const key of oddKeys) expect(odd.text).not.toContain(key);

		const resolved = resolveSecretAliases(
			{
				'数据存储密码': '***',
				'规则源访问密钥（通用威胁检测规则）': 'new-value',
				'unknown.key': 'keep'
			},
			display.aliases
		);
		expect(resolved).toEqual({
			'storage.clickhouse.password': '***',
			'rules.sources.et.auth_key': 'new-value',
			'unknown.key': 'keep'
		});

		const secretsInput = {
			'数据存储密码': '***',
			'storage.clickhouse.password': 'explicit-value',
			'other.key': ''
		};
		const aliasesInput = { ...display.aliases };
		const explicit = resolveSecretAliases(secretsInput, aliasesInput);
		expect(explicit).toEqual({
			'storage.clickhouse.password': 'explicit-value',
			'other.key': ''
		});
		expect(explicit['数据存储密码']).toBeUndefined();
		expect(secretsInput).toEqual({
			'数据存储密码': '***',
			'storage.clickhouse.password': 'explicit-value',
			'other.key': ''
		});
		expect(aliasesInput).toEqual(display.aliases);
	});

	it('parses secrets lines with comments, blanks and actions', () => {
		const parsed = parseSecretsText(
			'# comment\n\nstorage.clickhouse.password = ***\nrules.sources.et.auth_key=\nfoo.bar = new = value\n'
		);
		expect(parsed.errors).toEqual([]);
		expect(parsed.secrets).toEqual({
			'storage.clickhouse.password': '***',
			'rules.sources.et.auth_key': '',
			'foo.bar': 'new = value'
		});
	});

	it('reports malformed and duplicate secret lines', () => {
		const parsed = parseSecretsText('missing-equals\n=value\na=1\na=2\n');
		expect(parsed.errors).toHaveLength(3);
		expect(parsed.errors[0]).toContain('第 1 行');
		expect(parsed.errors[1]).toContain('缺少密钥项名称');
		expect(parsed.errors[2]).toContain('密钥项重复');
		expect(parsed.secrets).toEqual({ a: '1' });
	});

	it('enforces local TOML byte and secret entry limits', () => {
		const tooBig = buildImportRequest('x'.repeat(256 * 1024 + 1), '');
		expect(tooBig.request).toBeUndefined();
		expect(tooBig.errors.config_toml).toContain('256 KiB');
		expect(tooBig.errors.config_toml).toContain('当前');

		const lines = Array.from({ length: 129 }, (_, i) => `k${i}=v`).join('\n');
		const tooMany = buildImportRequest('[sensor]\nid = "s1"', lines);
		expect(tooMany.request).toBeUndefined();
		expect(tooMany.errors.secrets).toContain('128');
	});

	it('builds import requests and rejects empty TOML or bad secrets', () => {
		const built = buildImportRequest('  [sensor]\nid = "s1"\n', 'storage.clickhouse.password=***');
		expect(built.errors).toEqual({});
		expect(built.request).toEqual({
			config_toml: '[sensor]\nid = "s1"',
			secrets: { 'storage.clickhouse.password': '***' }
		});

		const empty = buildImportRequest('   ', '');
		expect(empty.errors.config_toml).toContain('请粘贴');
		expect(empty.request).toBeUndefined();

		const badSecret = buildImportRequest('[sensor]\nid = "s1"', 'broken');
		expect(badSecret.errors.secrets).toContain('第 1 行');
		expect(badSecret.request).toBeUndefined();
	});
});
