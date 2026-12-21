import { describe, expect, it } from 'vitest';

import { ApiError, type RulesStatus } from '../api/client';
import {
	canManageRules,
	ruleActionErrorMessage,
	rulesReadOnlyReason,
	shouldPollRules,
	sourceDescription,
	sourceFormatLabel,
	sourceLicenseLabel,
	sourceStatusMeta,
	taskKindLabel,
	taskStateMeta,
	updateStatusMeta
} from './format';

function statusWithTask(state: string): RulesStatus {
	return {
		enabled: false,
		current_version: 'v1',
		rules: 10,
		sources: [],
		next_scheduled: null,
		next_retry: null,
		consecutive_failures: 0,
		last_error: null,
		last_update: null,
		task: {
			id: 't-1',
			kind: 'update',
			state,
			check: false,
			started_at: '2026-12-16T00:00:00Z',
			finished_at: null,
			message: null,
			version: null
		}
	};
}

describe('rule status mapping', () => {
	it('maps source statuses to Chinese labels', () => {
		expect(sourceStatusMeta('success').label).toBe('正常');
		expect(sourceStatusMeta('not-modified').label).toBe('未变更');
		expect(sourceStatusMeta('cached').label).toBe('缓存回退');
		expect(sourceStatusMeta('needs_auth_key').label).toBe('需要 Auth-Key');
		expect(sourceStatusMeta('needs_auth_key').className).toContain('text-warn');
		expect(sourceStatusMeta('failed').label).toBe('失败');
		expect(sourceStatusMeta('disabled').label).toBe('已禁用');
		expect(sourceStatusMeta('unknown').label).toBe('未知');
		expect(sourceStatusMeta('weird').label).toBe('weird');
	});

	it('labels source licenses accurately (ET Open mixed, URLhaus is not CC0)', () => {
		expect(sourceLicenseLabel('et/open')).toContain('BSD/GPLv2 混合');
		expect(sourceLicenseLabel('et/open')).toContain('规则文件头部');
		expect(sourceLicenseLabel('abuse.ch/sslbl-cert')).toBe('CC0-1.0');
		expect(sourceLicenseLabel('abuse.ch/feodotracker')).toBe('CC0-1.0');
		expect(sourceLicenseLabel('abuse.ch/sslbl-ja3')).toBe('CC0-1.0');
		expect(sourceLicenseLabel('abuse.ch/urlhaus')).toContain('Terms of Use');
		expect(sourceLicenseLabel('abuse.ch/urlhaus')).toContain('商业使用可能需订阅');
		expect(sourceLicenseLabel('abuse.ch/urlhaus')).not.toContain('CC0');
		expect(sourceLicenseLabel('abuse.ch/threatfox')).toContain('Terms of Use');
		expect(sourceLicenseLabel('abuse.ch/threatfox')).toContain('商业使用可能需订阅');
		expect(sourceLicenseLabel('abuse.ch/threatfox')).not.toContain('CC0');
		expect(sourceLicenseLabel('abuse.ch/other')).toBe('abuse.ch Terms of Use');
		expect(sourceLicenseLabel('local')).toBe('本地自定义规则');
		expect(sourceLicenseLabel('ipsum')).toBe('Unlicense（公共领域）');
		expect(sourceLicenseLabel('custom')).toBe('未标注');
	});

	it('describes the default, optional and legacy sources and ignores unknown ones', () => {
		expect(sourceDescription('et/open')).toContain('Emerging Threats');
		expect(sourceDescription('et/open')).toContain('Suricata');
		expect(sourceDescription('abuse.ch/sslbl-cert')).toContain('SSLBL');
		expect(sourceDescription('abuse.ch/sslbl-cert')).toContain('证书');
		expect(sourceDescription('abuse.ch/threatfox')).toContain('ThreatFox');
		expect(sourceDescription('abuse.ch/threatfox')).toContain('恶意软件');
		expect(sourceDescription('abuse.ch/threatfox')).toContain('IOC');
		expect(sourceDescription('abuse.ch/threatfox')).toContain('URL');
		expect(sourceDescription('abuse.ch/urlhaus')).toContain('URLhaus');
		expect(sourceDescription('abuse.ch/urlhaus')).toContain('URL');
		expect(sourceDescription('abuse.ch/urlhaus')).toContain('HTTP');

		expect(sourceDescription('ipsum')).toContain('IPsum');
		expect(sourceDescription('ipsum')).toContain('ip-list');
		expect(sourceDescription('local')).toContain('本地');
		expect(sourceDescription('abuse.ch/feodotracker')).toContain('Feodo');
		expect(sourceDescription('abuse.ch/feodotracker')).toContain('历史兼容');
		expect(sourceDescription('abuse.ch/sslbl-ja3')).toContain('JA3');
		expect(sourceDescription('abuse.ch/sslbl-ja3')).toContain('历史兼容');

		expect(sourceDescription('e2e-rules')).toBeNull();
		expect(sourceDescription('foo')).toBeNull();
		expect(sourceDescription('abuse.ch/other')).toBeNull();
		expect(sourceDescription('')).toBeNull();
	});

	it('maps configured source formats to labels and passes unknown values through', () => {
		expect(sourceFormatLabel('rules')).toBe('Suricata 规则');
		expect(sourceFormatLabel('tar.gz')).toBe('规则归档 (tar.gz)');
		expect(sourceFormatLabel('feodo-csv')).toBe('Feodo CSV');
		expect(sourceFormatLabel('ip-list')).toBe('IP/CIDR 列表');
		expect(sourceFormatLabel('future-format')).toBe('future-format');
		expect(sourceFormatLabel('')).toBe('未知');
	});

	it('maps update and task states and task kinds', () => {
		expect(updateStatusMeta('success').label).toBe('成功');
		expect(updateStatusMeta('partial').label).toBe('部分成功');
		expect(updateStatusMeta('rolled-back').label).toBe('已回滚');
		expect(taskStateMeta('running').label).toBe('进行中');
		expect(taskStateMeta('failed').label).toBe('失败');
		expect(taskKindLabel('update')).toBe('规则更新');
		expect(taskKindLabel('check')).toBe('规则检查');
		expect(taskKindLabel('rollback')).toBe('规则回滚');
	});

	it('polls only while a task is running', () => {
		expect(shouldPollRules(statusWithTask('running'))).toBe(true);
		expect(shouldPollRules(statusWithTask('success'))).toBe(false);
		expect(shouldPollRules(statusWithTask('failed'))).toBe(false);
		expect(shouldPollRules(null)).toBe(false);
		expect(shouldPollRules(undefined)).toBe(false);
	});
});

describe('rule permissions and action errors', () => {
	it('allows rule actions only for effective_role=admin', () => {
		expect(canManageRules({ effective_role: 'admin' })).toBe(true);
		expect(canManageRules({ effective_role: 'analyst' })).toBe(false);
		expect(canManageRules({ effective_role: 'viewer' })).toBe(false);
		expect(canManageRules(null)).toBe(false);
		expect(rulesReadOnlyReason({ effective_role: 'viewer' })).toContain('只读');
		expect(rulesReadOnlyReason({ effective_role: 'analyst' })).toContain('分析员');
		expect(rulesReadOnlyReason(null)).toContain('未登录');
		expect(rulesReadOnlyReason({ effective_role: 'admin' })).toBe('');
	});

	it('explains 409 busy, 403 forbidden and other failures in Chinese', () => {
		const busy = ruleActionErrorMessage(
			new ApiError(409, 'conflict', 'a rule update is already running (task abc)')
		);
		expect(busy).toContain('正在运行');
		expect(busy).toContain('task abc');
		expect(ruleActionErrorMessage(new ApiError(409, 'conflict', ''))).toContain('已有规则');
		expect(ruleActionErrorMessage(new ApiError(403, 'forbidden', 'no'))).toContain('仅管理员');
		expect(ruleActionErrorMessage(new ApiError(403, 'csrf_failed', 'token mismatch'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(ruleActionErrorMessage(new ApiError(403, 'other', 'no'))).toContain('无权');
		expect(ruleActionErrorMessage(new ApiError(503, 'unavailable', 'x'))).toContain('ClickHouse');
		expect(ruleActionErrorMessage(new ApiError(400, 'invalid_argument', 'bad'))).toContain(
			'HTTP 400'
		);
	});
});
