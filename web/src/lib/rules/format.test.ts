import { describe, expect, it } from 'vitest';

import { ApiError, type RulesStatus } from '../api/client';
import {
	canManageRules,
	displayRuleApiError,
	displayRuleMessage,
	groupRuleSources,
	ruleActionErrorMessage,
	ruleSourceCategory,
	ruleSourceCategoryLabel,
	rulesReadOnlyReason,
	shouldPollRules,
	sourceDescription,
	sourceDisplayName,
	sourceFormatLabel,
	sourceKeyFromDisplayName,
	sourceStateToken,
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
		expect(sourceStatusMeta('needs_auth_key').label).toBe('需要访问密钥');
		expect(sourceStatusMeta('needs_auth_key').className).toContain('text-warn');
		expect(sourceStatusMeta('failed').label).toBe('失败');
		expect(sourceStatusMeta('disabled').label).toBe('已禁用');
		expect(sourceStatusMeta('unknown').label).toBe('未知');
		expect(sourceStatusMeta('weird').label).toBe('未知');
	});

	it('exposes DOM-safe source status tokens without raw backend keys', () => {
		expect(sourceStateToken('success')).toBe('success');
		expect(sourceStateToken('not-modified')).toBe('not-modified');
		expect(sourceStateToken('cached')).toBe('cached');
		expect(sourceStateToken('failed')).toBe('failed');
		expect(sourceStateToken('disabled')).toBe('disabled');
		expect(sourceStateToken('needs_auth_key')).toBe('needs-config');
		expect(sourceStateToken('weird')).toBe('unknown');
		for (const status of ['success', 'needs_auth_key', 'weird', '']) {
			expect(sourceStateToken(status)).not.toMatch(/auth|key|abuse|sslbl|eve/i);
		}
	});

	it('maps source keys to functional display names and preserves custom names', () => {
		expect(sourceDisplayName('et/open')).toBe('通用威胁检测规则');
		expect(sourceDisplayName('abuse.ch/sslbl-cert')).toBe('恶意证书指纹规则');
		expect(sourceDisplayName('abuse.ch/threatfox')).toBe('恶意软件情报规则');
		expect(sourceDisplayName('abuse.ch/urlhaus')).toBe('恶意 URL 拦截规则');
		expect(sourceDisplayName('ipsum')).toBe('恶意扫描 IP 规则');
		expect(sourceDisplayName('local')).toBe('本地自定义规则');
		expect(sourceDisplayName('behavior')).toBe('行为检测规则');
		expect(sourceDisplayName('protocol_anomaly')).toBe('协议异常检测');
		expect(sourceDisplayName('protocol_anomaly')).not.toMatch(/suricata|clickhouse|eve/i);
		expect(sourceDisplayName('abuse.ch/feodotracker')).toBe('僵尸网络 C2 规则（历史兼容）');
		expect(sourceDisplayName('abuse.ch/sslbl-ja3')).toBe('恶意 TLS 指纹规则（历史兼容）');
		expect(sourceDisplayName('pawpatrules')).toBe('扩展检测规则');
		expect(sourceDisplayName('the-hunters-ledger/open')).toBe('威胁活动检测规则');
		expect(sourceDisplayName('offseq/mirage')).toBe('攻击者情报规则');
		expect(sourceDisplayName('ipfire/dbl')).toBe('恶意域名拦截规则');
		expect(sourceDisplayName('julioliraup/antiphishing')).toBe('钓鱼站点拦截规则');
		expect(sourceDisplayName('custom-source')).toBe('custom-source');
		expect(sourceDisplayName(' et/open ')).toBe('通用威胁检测规则');
		expect(sourceDisplayName(' custom-source ')).toBe('custom-source');
		expect(sourceDisplayName('')).toBe('未知来源');
		expect(sourceDisplayName('   ')).toBe('未知来源');
		expect(sourceKeyFromDisplayName('通用威胁检测规则')).toBe('et/open');
		expect(sourceKeyFromDisplayName(' 本地自定义规则 ')).toBe('local');
		expect(sourceKeyFromDisplayName('行为检测规则')).toBe('behavior');
		expect(sourceKeyFromDisplayName('协议异常检测')).toBe('protocol_anomaly');
		expect(sourceKeyFromDisplayName('扩展检测规则')).toBe('pawpatrules');
		expect(sourceKeyFromDisplayName('威胁活动检测规则')).toBe('the-hunters-ledger/open');
		expect(sourceKeyFromDisplayName('攻击者情报规则')).toBe('offseq/mirage');
		expect(sourceKeyFromDisplayName('恶意域名拦截规则')).toBe('ipfire/dbl');
		expect(sourceKeyFromDisplayName('钓鱼站点拦截规则')).toBe('julioliraup/antiphishing');
		expect(sourceKeyFromDisplayName('et/open')).toBeNull();
		expect(sourceKeyFromDisplayName('')).toBeNull();
	});

	it('maps rule sources to the IPS, URL, tool and other categories', () => {
		for (const name of ['et/open', 'local', 'pawpatrules', 'the-hunters-ledger/open']) {
			expect(ruleSourceCategory(name), name).toBe('ips');
		}
		for (const name of ['abuse.ch/urlhaus', 'ipfire/dbl', 'julioliraup/antiphishing']) {
			expect(ruleSourceCategory(name), name).toBe('url');
		}
		for (const name of [
			'abuse.ch/threatfox',
			'abuse.ch/sslbl-cert',
			'offseq/mirage',
			'ipsum',
			'abuse.ch/feodotracker',
			'abuse.ch/sslbl-ja3'
		]) {
			expect(ruleSourceCategory(name), name).toBe('tool');
		}
		expect(ruleSourceCategory('custom/rules')).toBe('other');
		expect(ruleSourceCategory('')).toBe('other');
		expect(ruleSourceCategory(' pawpatrules ')).toBe('ips');

		expect(ruleSourceCategoryLabel('ips')).toBe('IPS 规则');
		expect(ruleSourceCategoryLabel('url')).toBe('URL');
		expect(ruleSourceCategoryLabel('tool')).toBe('恶意工具');
		expect(ruleSourceCategoryLabel('other')).toBe('其他');
	});

	it('groups sources in the fixed order, preserves indexes and hides empty groups', () => {
		const sources = [
			{ name: 'custom/rules' },
			{ name: 'abuse.ch/threatfox' },
			{ name: 'abuse.ch/urlhaus' },
			{ name: 'et/open' }
		];
		const groups = groupRuleSources(sources);
		expect(groups.map((group) => group.category)).toEqual(['ips', 'url', 'tool', 'other']);
		expect(groups.map((group) => group.label)).toEqual([
			'IPS 规则',
			'URL',
			'恶意工具',
			'其他'
		]);
		expect(groups[0].entries.map((entry) => entry.source.name)).toEqual(['et/open']);
		expect(groups[0].entries[0].index).toBe(3);
		expect(groups[1].entries.map((entry) => entry.source.name)).toEqual(['abuse.ch/urlhaus']);
		expect(groups[1].entries[0].index).toBe(2);
		expect(groups[3].entries.map((entry) => entry.source.name)).toEqual(['custom/rules']);
		expect(groups[3].entries[0].index).toBe(0);
		expect(groupRuleSources([{ name: 'et/open' }]).map((group) => group.category)).toEqual([
			'ips'
		]);
		expect(groupRuleSources([])).toEqual([]);
	});

	it('describes the default, optional and legacy sources with functional wording', () => {
		expect(sourceDescription('et/open')).toBe('覆盖常见攻击与恶意行为的通用检测规则');
		expect(sourceDescription('abuse.ch/sslbl-cert')).toBe('按 TLS 证书指纹拦截已知恶意证书');
		expect(sourceDescription('abuse.ch/threatfox')).toBe('按 IP、域名、URL 等指标识别恶意软件活动');
		expect(sourceDescription('abuse.ch/urlhaus')).toBe('精确匹配并拦截恶意 URL');
		expect(sourceDescription('pawpatrules')).toBe(
			'覆盖恶意工具、脆弱系统、横向移动与影子 IT 等可疑流量'
		);
		expect(sourceDescription('the-hunters-ledger/open')).toBe(
			'基于公开恶意活动调查补充威胁检测规则'
		);
		expect(sourceDescription('offseq/mirage')).toBe(
			'按蜜罐观测到的攻击者地址、请求路径与 User-Agent 匹配'
		);
		expect(sourceDescription('ipfire/dbl')).toBe('按域名匹配恶意软件、钓鱼与不良内容站点');
		expect(sourceDescription('julioliraup/antiphishing')).toBe('按域名与 URL 匹配钓鱼站点');
		expect(sourceDescription('ipsum')).toBe('汇总高风险 IP，拦截扫描与滥用主机');
		expect(sourceDescription('local')).toBe('由部署方自行维护的本地规则');
		expect(sourceDescription('behavior')).toContain('行为特征');
		expect(sourceDescription('protocol_anomaly')).toBe(
			'检测引擎对畸形报文、流状态异常和协议解析错误生成的告警，不依赖特征规则'
		);
		expect(sourceDescription('protocol_anomaly')).not.toMatch(/suricata|clickhouse|eve/i);
		expect(sourceDescription('abuse.ch/feodotracker')).toBe('拦截僵尸网络命令与控制地址（历史兼容来源）');
		expect(sourceDescription('abuse.ch/sslbl-ja3')).toBe('按 TLS 客户端指纹拦截已知恶意程序（历史兼容来源）');

		expect(sourceDescription(' et/open ')).toBe('覆盖常见攻击与恶意行为的通用检测规则');
		expect(sourceDescription('e2e-rules')).toBeNull();
		expect(sourceDescription('foo')).toBeNull();
		expect(sourceDescription('abuse.ch/other')).toBeNull();
		expect(sourceDescription('')).toBeNull();
		expect(sourceDescription('   ')).toBeNull();
	});

	it('maps configured source formats to functional labels', () => {
		expect(sourceFormatLabel('rules')).toBe('检测规则');
		expect(sourceFormatLabel('tar.gz')).toBe('规则归档');
		expect(sourceFormatLabel('feodo-csv')).toBe('CSV 威胁列表');
		expect(sourceFormatLabel('ip-list')).toBe('IP / CIDR 列表');
		expect(sourceFormatLabel('future-format')).toBe('未知格式');
		expect(sourceFormatLabel('')).toBe('未知格式');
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
		const viewerReason = rulesReadOnlyReason({ effective_role: 'viewer' });
		expect(viewerReason).toContain('只读');
		expect(viewerReason).not.toMatch(/viewer|admin/);
		const analystReason = rulesReadOnlyReason({ effective_role: 'analyst' });
		expect(analystReason).toContain('分析员');
		expect(analystReason).not.toMatch(/analyst|admin/);
		expect(rulesReadOnlyReason(null)).toContain('未登录');
		expect(rulesReadOnlyReason({ effective_role: 'admin' })).toBe('');
	});

	it('explains 409 busy, 403 forbidden and other failures in Chinese', () => {
		const busy = ruleActionErrorMessage(
			new ApiError(409, 'conflict', 'a rule update is already running (task abc)')
		);
		expect(busy).toContain('正在运行');
		expect(busy).not.toContain('task abc');
		expect(busy).not.toMatch(/already running/i);
		expect(ruleActionErrorMessage(new ApiError(409, 'conflict', ''))).toContain('已有规则');
		expect(ruleActionErrorMessage(new ApiError(403, 'forbidden', 'no'))).toContain('仅管理员');
		expect(ruleActionErrorMessage(new ApiError(403, 'csrf_failed', 'token mismatch'))).toBe(
			'凭证已过期，请刷新页面或重新登录'
		);
		expect(ruleActionErrorMessage(new ApiError(403, 'other', 'no'))).toContain('无权');
		expect(ruleActionErrorMessage(new ApiError(503, 'unavailable', 'x'))).toBe('数据服务暂不可用，请稍后重试');
		expect(ruleActionErrorMessage(new ApiError(400, 'invalid_argument', 'bad'))).toContain(
			'HTTP 400'
		);
	});
});

describe('displayRuleMessage', () => {
	const forbidden =
		/suricata|clickhouse|\beve\b|auth[-_ ]?key|socket|schema|required tables|kernel_drops|storage\.clickhouse|rules\.sources|\/var\/|https?:\/\/|abuse\.ch|emerging|urlhaus|threatfox|sslbl|feodo|ipsum|maxmind|geolite|db-ip/i;

	it('returns an empty string for missing or blank input', () => {
		expect(displayRuleMessage(null)).toBe('');
		expect(displayRuleMessage(undefined)).toBe('');
		expect(displayRuleMessage('   ')).toBe('');
	});

	it('translates known engine, storage and source failures without leaking terms', () => {
		const cases: Array<[string, string]> = [
			['suricata -T failed', '规则校验'],
			['cannot use the Suricata command socket: /var/run/suricata/command.socket', '服务控制通道'],
			['ClickHouse error: query', '数据存储'],
			['schema error (required tables: alerts, flows, rule_sources)', '数据结构未就绪'],
			['Suricata kernel_drops=4 in the latest stats record', '内核丢包'],
			['no EVE events for 1800s (last event at 2026-12-16T01:00:00Z)', '事件'],
			['GeoIP city/ASN database is older than geoip.warning_days', '地理位置数据'],
			['et/open: HTTP 404: <html>abuse.ch</html>', '状态码 404'],
			['storage.clickhouse.url: connection refused', '数据存储'],
			['rules.reload_timeout_ms: timeout', '规则重载总超时'],
			['rule update timed out after 600s', '规则更新超时']
		];
		for (const [input, expected] of cases) {
			const output = displayRuleMessage(input);
			expect(output, input).toContain(expected);
			expect(output, input).not.toMatch(forbidden);
		}
	});

	it('translates rule success/rollback summaries into Chinese', () => {
		const updated = displayRuleMessage(
			'updated to 20261220T010000Z: +10 -5 ~3 SIDs, 100 rules (forced) [installed, waiting for Suricata verification]'
		);
		expect(updated).toContain('已更新到版本 20261220T010000Z');
		expect(updated).toContain('强制更新');
		expect(updated).not.toMatch(forbidden);

		const checked = displayRuleMessage('check only: +1 -2 ~3 SIDs, 100 rules');
		expect(checked).toContain('仅检查');
		expect(checked).not.toMatch(/SID|suricata/i);

		const rolledBack = displayRuleMessage('rolled back to 20261220T010000Z');
		expect(rolledBack).toBe('已回滚到版本 20261220T010000Z');
	});

	it('falls back to a visible Chinese failure message for unknown technical details', () => {
		const output = displayRuleMessage('failed at /var/lib/sentinel/private/status.json: error 13');
		expect(output).toBe('操作失败，请检查服务状态或联系管理员');
		expect(output).not.toMatch(forbidden);

		const custom = displayRuleMessage('raw upstream failure', '规则源获取失败，请稍后重试');
		expect(custom).toBe('规则源获取失败，请稍后重试');
	});

	it('keeps already functional Chinese messages', () => {
		expect(displayRuleMessage('已提交规则更新任务，正在后台执行…')).toBe(
			'已提交规则更新任务，正在后台执行…'
		);
	});

	it('maps local override failures before source-key replacement', () => {
		const output = displayRuleMessage('the local overrides removed every rule');
		expect(output).toBe('本地覆盖移除了所有规则，请检查本地规则');
		expect(output).not.toContain('本地自定义规则');
	});

	it('replaces source keys only with token boundaries and explicit context', () => {
		expect(displayRuleMessage('local: HTTP 404: timeout')).toContain('本地自定义规则');
		const localhost = displayRuleMessage('localhost: HTTP 404: timeout');
		expect(localhost).not.toContain('本地自定义规则');
		expect(localhost).not.toContain('localhost');
		expect(displayRuleMessage('behavior: invalid source URL')).toContain('行为检测规则');
		expect(displayRuleMessage('behavior: invalid source URL')).not.toContain('behavior');
		const netOpen = displayRuleMessage('net/open: HTTP 404: timeout');
		expect(netOpen).not.toContain('通用威胁检测规则');
		expect(netOpen).not.toContain('net/open');
	});

	it('translates rollback success and not-running summaries', () => {
		expect(displayRuleMessage('rolled back to 20261220T010000Z, 100 rules loaded, 2 failed')).toBe(
			'已回滚到版本 20261220T010000Z，已加载 100 条规则，2 条失败'
		);
		expect(displayRuleMessage('rolled back to 20261220T010000Z; Suricata is not running')).toBe(
			'已回滚到版本 20261220T010000Z；检测引擎未运行'
		);
		expect(displayRuleMessage('rolled back to 20261220T010000Z but reload failed: refused')).toBe(
			'已回滚到版本 20261220T010000Z，但重新加载检测引擎失败'
		);
		const notRunning = displayRuleMessage(
			'Suricata is not running; 20261220T010000Z takes effect on the next start'
		);
		expect(notRunning).toContain('检测引擎未运行');
		expect(notRunning).toContain('20261220T010000Z');
		expect(notRunning).not.toMatch(/suricata/i);
	});

	it('bounds untrusted input length and drops residual addresses, numbers and paths', () => {
		expect(displayRuleMessage('x'.repeat(100_000))).toBe('操作失败，请检查服务状态或联系管理员');
		expect(displayRuleMessage('connection refused 10.0.0.1:8080')).toBe(
			'操作失败，请检查服务状态或联系管理员'
		);
		expect(displayRuleMessage('connection refused 2001:db8::1')).toBe(
			'操作失败，请检查服务状态或联系管理员'
		);
		expect(displayRuleMessage('query failed 1234567890123456789')).toBe(
			'操作失败，请检查服务状态或联系管理员'
		);
		expect(displayRuleMessage('invalid /api/v1/secret/file')).toBe(
			'操作失败，请检查服务状态或联系管理员'
		);
	});
});

describe('displayRuleApiError', () => {
	it('keeps structured HTTP 400 semantics and translates actionable details', () => {
		const window = displayRuleApiError(
			new ApiError(
				400,
				'invalid_argument',
				'window contains more than 200000 distinct signatures; narrow days or filter by sensor_id'
			)
		);
		expect(window).toBe(
			'请求失败（HTTP 400）：命中规则范围过大，请缩小时间范围或按传感器筛选'
		);
		for (const error of [
			new ApiError(
				400,
				'invalid_argument',
				'daily trend exceeds 50000 rows; narrow days or the page size'
			),
			new ApiError(
				400,
				'invalid_argument',
				'rule diff exceeds the supported limit (max 20000 changed rules or 8388608 estimated bytes); compare a closer version or use the CLI'
			)
		]) {
			const output = displayRuleApiError(error);
			expect(output).toContain('请求失败（HTTP 400）：');
			expect(output).not.toMatch(/narrow|exceeds|CLI/i);
		}
		expect(
			displayRuleApiError(
				new ApiError(400, 'invalid_argument', 'daily trend exceeds 50000 rows; narrow days or the page size')
			)
		).toContain('减小每页条数');
		expect(
			displayRuleApiError(
				new ApiError(
					400,
					'invalid_argument',
					'rule diff exceeds the supported limit (max 20000 changed rules or 8388608 estimated bytes); compare a closer version or use the CLI'
				)
			)
		).toContain('选择更接近的版本对比或使用管理员命令行');

		const generic = displayRuleApiError(
			new ApiError(400, 'invalid_argument', 'raw backend detail')
		);
		expect(generic).toContain('请求失败（HTTP 400）：');
		expect(generic).not.toContain('raw backend detail');
	});

	it('cleans 404/409 conflicts and hides task ids or English details', () => {
		const missing = displayRuleApiError(
			new ApiError(404, 'not_found', 'rule version 20260101T000000Z was not found')
		);
		expect(missing).toContain('请求失败（HTTP 404）：');
		expect(missing).not.toContain('20260101T000000Z');

		const conflict = displayRuleApiError(
			new ApiError(409, 'conflict', 'a rule update is already running (task abc)')
		);
		expect(conflict).toContain('请求失败（HTTP 409）：');
		expect(conflict).toContain('正在运行');
		expect(conflict).not.toContain('task abc');
	});

	it('uses fallback / Chinese service hints for 500, network and aborts', () => {
		const fallback = '规则有效性加载失败，请检查服务状态或联系管理员';
		expect(
			displayRuleApiError(new ApiError(500, 'internal', 'raw stack trace'), fallback)
		).toBe(fallback);
		expect(displayRuleApiError(new TypeError('fetch failed'), fallback)).toBe(fallback);
		expect(displayRuleApiError({ name: 'AbortError' })).toBe('请求已取消');
		expect(displayRuleApiError(new ApiError(503, 'unavailable', 'x'))).toBe(
			'数据服务暂不可用，请稍后重试'
		);
	});
});
