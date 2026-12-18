import { describe, expect, it } from 'vitest';

import { diffChangeSummary, localizeDiffNote, parseDiff } from './diff';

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
		expect(lines[0]).toMatchObject({ kind: 'header', text: '已应用版本（applied）' });
		expect(lines[1]).toMatchObject({ kind: 'header', text: '目标/草稿版本（desired）' });
		expect(lines[2]).toMatchObject({
			kind: 'note',
			label: '备注',
			text: '密钥 ClickHouse 密码（storage.clickhouse.password）：已配置'
		});
		const section = lines.find((line) => line.text === '[capture]');
		expect(section).toMatchObject({
			kind: 'context',
			fieldLabel: '采集（capture）',
			key: 'capture'
		});
		const removed = lines.find((line) => line.kind === 'del' && line.text === 'threads = 2');
		expect(removed).toMatchObject({
			label: '删除',
			key: 'capture.threads',
			fieldLabel: '采集线程数（capture.threads）'
		});
		const added = lines.find((line) => line.kind === 'add' && line.text === 'threads = 4');
		expect(added).toMatchObject({
			label: '新增',
			key: 'capture.threads',
			fieldLabel: '采集线程数（capture.threads）'
		});
		const promisc = lines.find((line) => line.kind === 'add' && line.text === 'promisc = true');
		expect(promisc?.fieldLabel).toBe('混杂模式（capture.promisc）');
		const sourceUrl = lines.find((line) => line.text.startsWith('url ='));
		expect(sourceUrl?.fieldLabel).toBe('规则源 URL（rules.sources.url）');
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
			'规则源名称（rules.sources.name）'
		);
		expect(summary.lines.find((line) => line.text === 'enabled = true')?.fieldLabel).toBe(
			'规则源启用（rules.sources.enabled）'
		);
		expect(summary.lines[summary.lines.length - 1]).toMatchObject({
			kind: 'note',
			text: '已请求重新生成运行时文件（regenerate=true）'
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
		expect(namedKey).toContain('规则源 Auth-Key（密钥）');
		expect(namedKey).toContain('rules.sources.abuse.ch/feodotracker.auth_key');
		expect(namedKey).toContain('已更新（值脱敏为 ***）');
		const slashKey = localizeDiffNote('# secret rules.sources.et/open.auth_key: cleared');
		expect(slashKey).toContain('规则源 Auth-Key（密钥）');
		expect(slashKey).toContain('将清除');
		expect(localizeDiffNote('# rollback restores non-secret configuration only; stored secret values are kept')).toBe(
			'回滚只恢复非敏感配置，已保存的密钥值保持不变'
		);
		expect(localizeDiffNote('# diff omitted: input too large (old 1 bytes/1 lines, new 2 bytes/2 lines)')).toContain(
			'差异明细已省略'
		);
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
