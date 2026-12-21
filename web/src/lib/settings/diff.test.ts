import { describe, expect, it } from 'vitest';

import {
	diffChangeSummary,
	displayDiffLineText,
	localizeDiffNote,
	parseDiff,
	sanitizeConfigTomlForDisplay
} from './diff';

const sampleDiff = `--- applied
+++ desired
# secret storage.clickhouse.password: configured
 [sensor]
 id = "sensor-1"
 [capture]
-threads = 2
+threads = 4
+promisc = true
 [rules.sources]
 name = "et_open"
-name = "old"
+url = "https://rules.example/open"
# no configuration changes
`;

describe('parseDiff', () => {
	it('parses headers, notes, sections, context, additions and deletions', () => {
		const summary = parseDiff(sampleDiff);
		expect(summary.added).toBe(3);
		expect(summary.removed).toBe(2);
		expect(summary.context).toBe(5);
		expect(summary.notes).toBe(2);

		const lines = summary.lines;
		expect(lines[0]).toMatchObject({ kind: 'header', text: '已应用版本' });
		expect(lines[1]).toMatchObject({ kind: 'header', text: '草稿版本' });
		expect(lines[2]).toMatchObject({
			kind: 'note',
			label: '备注',
			text: '数据存储密码：已配置'
		});
		const section = lines.find((line) => line.text === '[capture]');
		expect(section).toMatchObject({
			kind: 'context',
			fieldLabel: '采集',
			key: 'capture'
		});
		const removed = lines.find((line) => line.kind === 'del' && line.text === 'threads = 2');
		expect(removed).toMatchObject({
			label: '删除',
			key: 'capture.threads',
			fieldLabel: '采集线程数'
		});
		const added = lines.find((line) => line.kind === 'add' && line.text === 'threads = 4');
		expect(added).toMatchObject({
			label: '新增',
			key: 'capture.threads',
			fieldLabel: '采集线程数'
		});
		const promisc = lines.find((line) => line.kind === 'add' && line.text === 'promisc = true');
		expect(promisc?.fieldLabel).toBe('混杂模式');
		const sourceUrl = lines.find((line) => line.text.startsWith('url ='));
		expect(sourceUrl?.fieldLabel).toBe('规则源 URL');
		expect(lines[lines.length - 1]).toMatchObject({ kind: 'note', text: '没有配置变更' });
	});

	it('handles array-of-table headers, empty lines and missing trailing newline', () => {
		const diff = [
			'--- applied',
			'+++ desired',
			' [[rules.sources]]',
			'+name = "et_open"',
			'+enabled = true',
			'',
			'# regenerate requested'
		].join('\n');
		const summary = parseDiff(diff);
		expect(summary.added).toBe(2);
		expect(summary.lines.some((line) => line.kind === 'empty')).toBe(true);
		expect(summary.lines.find((line) => line.text === 'name = "et_open"')?.fieldLabel).toBe(
			'规则源名称'
		);
		expect(summary.lines.find((line) => line.text === 'enabled = true')?.fieldLabel).toBe(
			'规则源启用'
		);
		expect(summary.lines[summary.lines.length - 1]).toMatchObject({
			kind: 'note',
			text: '已请求重新生成生成文件'
		});
	});

	it('returns an empty summary for null/empty diff', () => {
		expect(parseDiff(null)).toEqual({ added: 0, removed: 0, context: 0, notes: 0, lines: [] });
		expect(parseDiff('')).toEqual({ added: 0, removed: 0, context: 0, notes: 0, lines: [] });
	});

	it('localizes unknown keys by falling back to the raw dotted key', () => {
		const summary = parseDiff('--- applied\n+++ desired\n+custom_key = "v"\n');
		expect(summary.lines[2]?.key).toBe('custom_key');
		expect(summary.lines[2]?.fieldLabel).toBeUndefined();
		expect(summary.lines[2]?.text).toBe('custom_key = "v"');
	});

	it('also handles lines without a leading prefix as context', () => {
		const summary = parseDiff('--- applied\n+++ desired\nplain = 1');
		expect(summary.context).toBe(1);
		expect(summary.lines[2]?.kind).toBe('context');
	});
});

describe('localizeDiffNote', () => {
	it('translates backend notes', () => {
		expect(localizeDiffNote('# secret storage.clickhouse.password: updated (***)')).toContain(
			'已更新（值脱敏为 ***）'
		);
		expect(localizeDiffNote('# secret rules.sources.et_open.auth_key: cleared')).toContain(
			'将清除'
		);
		const namedKey = localizeDiffNote(
			'# secret rules.sources.abuse.ch/feodotracker.auth_key: updated (***)'
		);
		expect(namedKey).toContain('规则源访问密钥（僵尸网络 C2 规则（历史兼容））');
		expect(namedKey).not.toContain('abuse.ch');
		expect(namedKey).not.toContain('rules.sources');
		expect(namedKey).toContain('已更新（值脱敏为 ***）');
		const slashKey = localizeDiffNote('# secret rules.sources.et/open.auth_key: cleared');
		expect(slashKey).toContain('规则源访问密钥');
		expect(slashKey).toContain('将清除');
		expect(localizeDiffNote('# rollback restores non-secret configuration only; stored secret values are kept')).toBe(
			'回滚只恢复非敏感配置，已保存的密钥值保持不变'
		);
		const omitted = localizeDiffNote(
			'# diff omitted: input too large (old 1 bytes/1 lines, new 2 bytes/2 lines)'
		);
		expect(omitted).toContain('差异明细已省略');
		expect(omitted).toContain('原 1 字节 / 1 行');
		expect(omitted).not.toMatch(/diff omitted|input too large|bytes|lines/i);
		const unknownSource = localizeDiffNote('# remote abuse.ch/foo feed');
		expect(unknownSource).not.toContain('abuse.ch');
		expect(unknownSource).toContain('上游规则源');
		expect(localizeDiffNote('# diff truncated: output too large')).toBe('差异输出过长，已截断');
		expect(localizeDiffNote('#')).toBe('备注');
	});
});

describe('diffChangeSummary', () => {
	it('summarizes added/removed counts', () => {
		expect(diffChangeSummary(sampleDiff)).toBe('+3 / -2');
		expect(diffChangeSummary('# no configuration changes\n--- applied\n+++ desired\n')).toBe(
			'无内容变更'
		);
		expect(diffChangeSummary('')).toBe('无内容变更');
	});
});


describe('displayDiffLineText', () => {
	it('renders functional labels, source names and placeholders without leaking raw keys or URLs', () => {
		const summary = parseDiff(sampleDiff);
		const section = summary.lines.find((line) => line.text === '[rules.sources]');
		expect(displayDiffLineText(section!)).toBe('[规则源]');
		const url = summary.lines.find((line) => line.kind === 'add' && line.text.startsWith('url ='));
		const renderedUrl = displayDiffLineText(url!);
		expect(renderedUrl).toContain('规则源 URL');
		expect(renderedUrl).toContain('上游地址见关于与许可');
		expect(renderedUrl).not.toContain('https://');
		expect(renderedUrl).not.toContain('rules.sources');
		const rename = summary.lines.find((line) => line.text === 'name = "et_open"');
		expect(displayDiffLineText(rename!)).toBe('规则源名称 = "通用威胁检测规则"');
		const capture = summary.lines.find((line) => line.text === 'threads = 4');
		expect(displayDiffLineText(capture!)).toBe('采集线程数 = 4');
		expect(displayDiffLineText({ kind: 'note', text: '没有配置变更', key: undefined })).toBe(
			'没有配置变更'
		);
		expect(displayDiffLineText({ kind: 'empty', text: '', key: undefined })).toBe('');
	});

	it('hides unknown technical keys and folders', () => {
		const line = {
			kind: 'add' as const,
			text: 'custom_key = "v"',
			key: 'custom_key'
		};
		expect(displayDiffLineText(line)).toBe('配置项 = "v"');
		const sensitive = {
			kind: 'context' as const,
			text: '[suricata]',
			key: 'suricata'
		};
		expect(displayDiffLineText(sensitive)).toBe('[检测引擎（只读启动配置）]');
	});
});

describe('sanitizeConfigTomlForDisplay', () => {
	it('cleans sections, keys, values, secrets and paths for display', () => {
		const toml = [
			'[storage.clickhouse]',
			'url = "https://data.example.test:8123"',
			'password = "***"',
			'[rules.sources]',
			'name = "et/open"',
			'format = "tar.gz"',
			'url = "https://rules.emergingthreats.net/open/emerging.rules.tar.gz"',
			'[suricata]',
			'config_path = "/etc/suricata/suricata.yaml"'
		].join('\n');
		const display = sanitizeConfigTomlForDisplay(toml);
		expect(display).toContain('[数据存储]');
		expect(display).toContain('数据存储地址 = "上游地址见关于与许可"');
		expect(display).toContain('数据存储密码 = "***"');
		expect(display).toContain('[规则源]');
		expect(display).toContain('规则源名称 = "通用威胁检测规则"');
		expect(display).toContain('规则源格式 = "规则归档"');
		expect(display).toContain('[检测引擎（只读启动配置）]');
		expect(display).toContain('检测引擎配置文件路径（只读启动配置） = "本地路径"');
		for (const forbidden of [
			'storage.clickhouse',
			'rules.sources',
			'suricata',
			'emergingthreats',
			'https://',
			'/etc/'
		]) {
			expect(display).not.toContain(forbidden);
		}
		const unknownSource = sanitizeConfigTomlForDisplay(
			'# source abuse.ch/foo\n[rules.sources]\nname = "abuse.ch/foo"\nurl = "https://evil.example.test/x"'
		);
		expect(unknownSource).not.toContain('abuse.ch');
		expect(unknownSource).not.toContain('https://');
		expect(unknownSource).toContain('上游规则源');
		expect(sanitizeConfigTomlForDisplay(null)).toBe('');
	});
});
