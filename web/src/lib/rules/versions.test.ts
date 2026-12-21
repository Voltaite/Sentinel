import { describe, expect, it } from 'vitest';

import {
	RULE_DIFF_PAGE_SIZE,
	acceptedMeta,
	buildBaselineOptions,
	buildDiffQuery,
	changeMeta,
	describeRefreshFailure,
	diffBaselineValue,
	diffRangeLabel,
	overrideSummary,
	parseDiffBaseline,
	sourcesSummary,
	verifiedMeta,
	versionBaseline
} from './versions';

describe('rule version/diff helpers', () => {
	it('maps accepted/verified/change states to Chinese badges', () => {
		expect(acceptedMeta(true).label).toBe('已接受');
		expect(acceptedMeta(false).label).toBe('未接受');
		expect(verifiedMeta(true).label).toBe('已验证');
		expect(verifiedMeta(false).label).toBe('未验证');
		expect(changeMeta('added').label).toBe('新增');
		expect(changeMeta('removed').label).toBe('删除');
		expect(changeMeta('changed').label).toBe('变更');
		expect(changeMeta('weird').label).toBe('未知');
	});

	it('builds diff queries with a tight baseline type and optional change filter', () => {
		expect(buildDiffQuery('previous', '', 0)).toEqual({
			against: 'previous',
			limit: RULE_DIFF_PAGE_SIZE,
			offset: 0
		});
		expect(buildDiffQuery(versionBaseline('20260101T000000Z'), 'added', 50)).toEqual({
			against: '20260101T000000Z',
			change: 'added',
			limit: 50,
			offset: 50
		});
		expect(buildDiffQuery('current', '', 0, 10)).toEqual({
			against: 'current',
			limit: 10,
			offset: 0
		});
		expect(diffBaselineValue('previous')).toBe('previous');
		expect(diffBaselineValue(versionBaseline('20260102T000000Z'))).toBe('20260102T000000Z');
		expect(parseDiffBaseline('current')).toBe('current');
		expect(parseDiffBaseline('version:20260102T000000Z')).toBe(
			versionBaseline('20260102T000000Z')
		);
		expect(parseDiffBaseline('unexpected')).toBe('previous');
	});

	it('builds unique baseline options and excludes reserved/selected versions', () => {
		const versions = [
			{ version: '20260102T000000Z' },
			{ version: '20260101T000000Z' },
			{ version: 'current' },
			{ version: 'previous' }
		];
		const options = buildBaselineOptions(versions, '20260102T000000Z');
		const values = options.map((option) => option.value);
		expect(values).toEqual([
			'previous',
			'current',
			versionBaseline('20260101T000000Z')
		]);
		expect(new Set(values).size).toBe(values.length);
	});

	it('keeps data and reports inline errors when a refresh fails with data present', () => {
		expect(describeRefreshFailure(true, 'boom')).toEqual({
			keepData: true,
			inlineError: 'boom',
			fullError: null
		});
		expect(describeRefreshFailure(false, 'boom')).toEqual({
			keepData: false,
			inlineError: null,
			fullError: 'boom'
		});
	});

	it('formats range, overrides and source summaries', () => {
		expect(diffRangeLabel('20260101T000000Z', '20260102T000000Z')).toBe(
			'20260101T000000Z → 20260102T000000Z'
		);
		expect(diffRangeLabel(null, '20260102T000000Z')).toContain('无上一版本');
		expect(
			overrideSummary({ disabled: 2, enabled: 1, modified: 3, local: 4 })
		).toBe('禁用 2 · 恢复 1 · 修改 3 · 本地 4');
		expect(sourcesSummary([])).toBe('无来源记录');
		expect(
			sourcesSummary([
				{ name: 'et/open', url: 'https://example.test', rules: 10, status: 'success' }
			])
		).toBe('通用威胁检测规则：10 条（正常）');
		expect(
			sourcesSummary([
				{ name: 'custom-source', url: 'https://example.test', rules: 3, status: 'failed' }
			])
		).toBe('custom-source：3 条（失败）');
	});
});
