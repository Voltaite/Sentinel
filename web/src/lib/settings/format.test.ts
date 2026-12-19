import { describe, expect, it } from 'vitest';

import type { AuditItem, SettingsExport, SettingsVersionItem } from '../api/client';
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
	exportVersionLabel,
	parseSecretsText,
	secretsConfiguredLabel,
	secretsTemplate,
	secretActionLabel,
	tokenCreatedNotice,
	tokenExpiryLabel,
	tokenLastUsedLabel,
	tokenScopeMeta,
	versionActorLabel,
	versionSourceLabel,
	versionStatusMessage,
	versionStatusMeta
} from './format';

function version(overrides: Partial<SettingsVersionItem> = {}): SettingsVersionItem {
	return {
		id: 'v-id',
		version: 3,
		status: 'applied',
		diff: '',
		actor_id: null,
		actor_username: null,
		created_at: '2026-12-16T00:00:00Z',
		updated_at: '2026-12-16T00:00:00Z',
		status_message: null,
		source_version: null,
		files: [],
		...overrides
	};
}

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

describe('version formatting', () => {
	it('maps version status to Chinese badges', () => {
		expect(versionStatusMeta('applied').label).toBe('已应用');
		expect(versionStatusMeta('superseded').label).toBe('已被取代');
		expect(versionStatusMeta('rejected').label).toBe('被拒绝');
		expect(versionStatusMeta('other').label).toBe('other');
	});

	it('formats actor, source version and message', () => {
		expect(versionActorLabel(version({ actor_username: 'admin' }))).toBe('admin');
		expect(versionActorLabel(version({ actor_id: 'u-1' }))).toBe('用户 u-1');
		expect(versionActorLabel(version())).toBe('CLI / 系统');
		expect(versionSourceLabel(2)).toBe('基于 v2');
		expect(versionSourceLabel(null)).toBe('—');
		expect(versionStatusMessage(version({ status_message: '  ok  ' }))).toBe('ok');
		expect(versionStatusMessage(version())).toBe('—');
	});
});

describe('audit formatting', () => {
	it('labels actions and results in Chinese', () => {
		expect(auditActionText('settings.apply')).toBe('应用配置（settings.apply）');
		expect(auditActionText('system.restart_sentinel')).toBe(
			'重启 Sentinel 服务（system.restart_sentinel）'
		);
		expect(auditActionText('system.reload_suricata')).toBe(
			'重载 Suricata 规则（system.reload_suricata）'
		);
		expect(auditActionText('unknown.action')).toBe('unknown.action');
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
		expect(auditActorLabel(audit({ actor_id: null, action: 'settings.update' }))).toBe('CLI / 未认证');
		expect(auditObjectLabel(audit())).toBe('设置 / 3');
		expect(auditObjectLabel(audit({ object_type: 'api_token', object_id: null }))).toBe('API 令牌');
		expect(auditSourceLabel(audit())).toBe('10.0.0.1');
		expect(auditSourceLabel(audit({ source_ip: null }))).toBe('—');
		expect(auditDetailsText(null)).toBe('—');
		expect(auditDetailsText('  ')).toBe('—');
		expect(auditDetailsText('{"username":"alice","role":"viewer"}')).toContain('"username": "alice"');
		expect(auditDetailsText('<script>alert(1)</script>')).toBe('<script>alert(1)</script>');
	});
});

describe('token formatting and validation', () => {
	it('formats scopes, expiry and last-used timestamps', () => {
		expect(tokenScopeMeta('read').label).toBe('只读（read）');
		expect(tokenScopeMeta('write').label).toBe('读写（write）');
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
			'read 或 write'
		);
	});
});

describe('import/export helpers', () => {
	const exported = {
		format: 'sentinel-settings/v1',
		exported_at: '2026-12-16T00:00:00Z',
		version: 4,
		config_toml: '[sensor]\nid = "s1"\n',
		secrets_configured: ['storage.clickhouse.password', 'rules.sources.et.auth_key']
	} as SettingsExport;

	it('formats export metadata, filename and secret labels', () => {
		expect(exportFilename(exported)).toBe('sentinel-settings-v4.toml');
		expect(exportFilename({ ...exported, version: null })).toBe('sentinel-settings-current.toml');
		expect(exportVersionLabel(4)).toBe('已应用版本 v4');
		expect(exportVersionLabel(null)).toBe('尚未应用版本（当前文件配置）');
		expect(secretsConfiguredLabel(exported.secrets_configured)).toContain(
			'storage.clickhouse.password'
		);
		expect(secretsConfiguredLabel([])).toBe('未配置密钥');
		expect(secretsTemplate(exported.secrets_configured)).toBe(
			'storage.clickhouse.password=***\nrules.sources.et.auth_key=***'
		);
		expect(secretActionLabel('***')).toContain('保持');
		expect(secretActionLabel('')).toContain('清除');
		expect(secretActionLabel('secret')).toBe('设置新值');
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
		expect(parsed.errors[1]).toContain('缺少密钥键名');
		expect(parsed.errors[2]).toContain('密钥键重复');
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
