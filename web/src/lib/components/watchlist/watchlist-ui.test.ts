import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readWebFile(relativePath: string): string {
	for (const candidate of [
		resolve(process.cwd(), relativePath),
		resolve(process.cwd(), 'web', relativePath)
	]) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

const page = readWebFile('src/routes/tracking/+page.svelte');
const targetForm = readWebFile('src/lib/components/watchlist/TargetFormDialog.svelte');
const drawer = readWebFile('src/lib/components/watchlist/WatchTargetDrawer.svelte');
const groupManager = readWebFile('src/lib/components/watchlist/GroupManagerDialog.svelte');
const importExport = readWebFile('src/lib/components/watchlist/ImportExportDialog.svelte');
const model = readWebFile('src/lib/watchlist/model.ts');
const filters = readWebFile('src/lib/watchlist/filters.ts');

const uiFiles: Array<[string, string]> = [
	['tracking page', page],
	['TargetFormDialog', targetForm],
	['WatchTargetDrawer', drawer],
	['GroupManagerDialog', groupManager],
	['ImportExportDialog', importExport]
];

describe('tracking page contract', () => {
	it('wires URL state, filters, list states and permission controls', () => {
		for (const snippet of [
			'data-testid="tracking-page"',
			'追踪清单',
			'parseWatchlistSearch(search)',
			'serializeWatchlistQuery(next',
			'toApiParams(active)',
			'watchlistFiltersEqual(next, previous)',
			'goto(target, { replaceState: true, noScroll: true, keepFocus: true })',
			'withWatchlistTarget(query, \'\')',
			'function onSearchInput(',
			'}, 300)',
			'function handleSearchKeydown(',
			'data-testid="watchlist-filter-summary"',
			'data-testid="watchlist-stats-line"',
			'statsStatusLabel(statsStatus)',
			'formatStatTime(statsAt)',
			'data-testid="watchlist-param-error"',
			'data-testid="watchlist-loading"',
			'aria-busy="true"',
			'data-testid="watchlist-error"',
			'data-testid="watchlist-empty"',
			'没有符合筛选条件的追踪目标',
			'暂无追踪目标',
			'data-testid="watchlist-table"',
			'overflow-x-auto',
			'data-testid="watchlist-cards"',
			'data-testid="watchlist-load-more"',
			'role="alertdialog"',
			'use:dialogFocus',
			'canWriteWatchlist',
			'watchlistReadOnlyReason',
			'data-testid="watchlist-readonly"',
			'分组列表加载失败',
			'创建目标',
			'已创建目标',
			'已删除目标',
			'命中统计暂不可用，无法按命中条件筛选'
		]) {
			expect(page, `tracking page should contain ${snippet}`).toContain(snippet);
		}
		expect(page).toContain('TargetFormDialog');
		expect(page).toContain('WatchTargetDrawer');
		expect(page).toContain('GroupManagerDialog');
		expect(page).toContain('ImportExportDialog');
		expect(page).toContain('{#key query.target}');
		expect(page).toContain('{#key editor.key}');
		expect(page).toContain('WATCH_TARGET_TYPE_OPTIONS');
		expect(page).toContain('WATCH_PRIORITY_OPTIONS');
		expect(page).toContain('WATCH_MATCH_OPTIONS');
		expect(page).toContain('WATCHLIST_DAY_OPTIONS');
		expect(page).toContain('查看目标详情与命中');
	});

	it('does not render write actions for read-only accounts', () => {
		expect(page).toContain('{#if canWrite}');
		expect(page).toContain('disabled={!canWrite || saving || deleting}');
		expect(page).toContain('title={canWrite ? \'新建追踪目标\' : \'仅管理员或分析员可新建目标\'}');
	});
});

describe('watchlist dialogs contract', () => {
	it('TargetFormDialog is a modal form with validation and Chinese errors', () => {
		for (const snippet of [
			'role="dialog"',
			'aria-modal="true"',
			'use:modalFocus=',
			"import { modalFocus } from '$lib/ui/dialog'",
			'validateTargetForm(values, mode)',
			'新建追踪目标',
			'编辑追踪目标',
			'请修正表单标出的字段',
			'目标类型',
			'关注级别',
			'分组',
			'启用状态',
			'标签',
			'备注',
			'type="checkbox"',
			'未分组',
			'placeholder={typeMeta.placeholder}',
			'type="submit"',
			'保存修改',
			'创建目标',
			'typeMeta.hint'
		]) {
			expect(targetForm, `TargetFormDialog should contain ${snippet}`).toContain(snippet);
		}
	});

	it('WatchTargetDrawer is a URL-driven modal with hits, passive and quick links', () => {
		for (const snippet of [
			'role="dialog"',
			'aria-modal="true"',
			'use:modalFocus=',
			'data-testid="watch-target-drawer"',
			'getWatchTargetHits',
			'getPassiveHostProfile',
			'listPassiveDomains',
			'updateWatchTarget',
			'buildAlertsLink',
			'buildFlowsLink',
			'buildEventsLink',
			'buildPassiveLink',
			'buildTrafficSampleLink',
			'data-testid="watch-target-overview"',
			'data-testid="watch-target-stats"',
			'data-testid="watch-target-alerts"',
			'data-testid="watch-target-traffic"',
			'data-testid="watch-target-passive"',
			'命中概览',
			'最近告警',
			'最近流量',
			'被动资产摘要',
			'WATCH_DRAWER_DAY_OPTIONS',
			'域名目标不关联告警：告警数据不含域名字段',
			'告警命中暂不可用',
			'流量命中暂不可用',
			'被动资产摘要暂不可用',
			'hits.alerts.recent_truncated',
			'hits.traffic.recent_truncated',
			'查看事件（精确域名）',
			'打开资产画像',
			'在告警页打开',
			'WATCHLIST_FLOW_RETENTION_HINT',
			'WATCHLIST_PASSIVE_NOTE',
			'toggleEnabled',
			'onEdit(target)',
			'onDelete(target)',
			'readOnlyReason',
			'triageLabel(alert.triage_status)',
			'watchSeverityMeta'
		]) {
			expect(drawer, `WatchTargetDrawer should contain ${snippet}`).toContain(snippet);
		}
		expect(model).toContain('流量记录保留 14 天');
		expect(model).toContain('域名目标匹配自身及子域名');
	});

	it('GroupManagerDialog handles create, inline edit and inline delete confirmation', () => {
		for (const snippet of [
			'role="dialog"',
			'aria-modal="true"',
			'use:modalFocus=',
			'createWatchGroup',
			'updateWatchGroup',
			'deleteWatchGroup',
			'分组管理',
			'新建分组',
			'暂无分组',
			'role="alertdialog"',
			'删除分组后，该分组下的',
			'归为未分组',
			'确认删除',
			'reloadGroups',
			'describeWatchGroupError',
			'description: checked.description'
		]) {
			expect(groupManager, `GroupManagerDialog should contain ${snippet}`).toContain(snippet);
		}
	});

	it('ImportExportDialog supports export downloads, file reading, dry-run and issues table', () => {
		for (const snippet of [
			'role="dialog"',
			'aria-modal="true"',
			'use:modalFocus=',
			'exportWatchTargets',
			'importWatchTargets',
			'dry_run: dryRun',
			'accept=".csv,.json,text/csv,application/json"',
			'await file.text()',
			'URL.createObjectURL',
			'URL.revokeObjectURL',
			'setTimeout(() => URL.revokeObjectURL(url), 1000)',
			'导出 CSV',
			'导出 JSON',
			'导出当前筛选（不含命中筛选）',
			'导入内容超过 256 KiB 上限',
			'MAX_IMPORT_BYTES = 256 * 1024',
			'校验',
			'导入',
			'data-testid="watch-import-report"',
			'行号',
			'字段',
			'原因',
			'importIssueReason(issue)',
			'importIssueFieldLabel(issue.field)',
			'reloadGroups',
			'onReload',
			'toExportFilters(query)',
			'当前账号只读',
			'WATCHLIST_IMPORT_LIMIT_HINT',
			'WATCHLIST_IMPORT_FORMAT_HINT'
		]) {
			expect(importExport, `ImportExportDialog should contain ${snippet}`).toContain(snippet);
		}
		expect(model).toContain('256 KiB、500 行');
	});

	it('watchlist filters expose the URL model and Chinese validation errors', () => {
		for (const snippet of [
			'parseWatchlistSearch',
			'serializeWatchlistQuery',
			'toApiParams',
			'toExportFilters',
			'includeTarget',
			'统计窗口需为 7、14 或 30 天',
			'目标 ID 需为有效的 UUID',
			'分组筛选需为分组 UUID 或 ungrouped'
		]) {
			expect(filters, `filters should contain ${snippet}`).toContain(snippet);
		}
	});
});

describe('watchlist UI design and branding guardrails', () => {
	const hardcodedColor = /#[0-9a-fA-F]{3,8}\b|rgba?\(|oklch\(/;
	const forbiddenUpstream =
		/Suricata|ClickHouse|\bEVE\b|ET Open|Emerging Threats|abuse\.ch|SSLBL|ThreatFox|URLhaus|Feodo|IPsum|MaxMind|GeoLite|DB-IP/i;

	it('uses only semantic theme tokens and no hardcoded colors', () => {
		for (const [label, source] of uiFiles) {
			expect(source, `${label} should not hardcode colors`).not.toMatch(hardcodedColor);
			expect(source, `${label} should not use arbitrary bg colors`).not.toMatch(/bg-\[#/);
		}
		expect(page).toContain('panel');
		expect(page).toContain('border-line');
		expect(page).toContain('text-ink');
		expect(page).toContain('btn-primary');
		expect(targetForm).toContain('dialog-panel');
		expect(drawer).toContain('bg-overlay');
	});

	it('contains no upstream brand names or host paths', () => {
		for (const [label, source] of [...uiFiles, ['model', model], ['filters', filters] as const]) {
			expect(source, `${label} should not expose upstream names`).not.toMatch(forbiddenUpstream);
			expect(source, `${label} should not contain host paths`).not.toMatch(/\/home\//);
		}
	});

	it('keeps accessible dialog and status markers', () => {
		for (const [label, source] of uiFiles) {
			expect(source, `${label} should use Chinese copy`).toMatch(/[\u4e00-\u9fff]/);
		}
		expect(targetForm).toContain('tabindex="-1"');
		expect(drawer).toContain('aria-label="关闭追踪目标详情"');
		expect(groupManager).toContain('aria-label="分组管理"');
		expect(importExport).toContain('aria-label="导入与导出追踪目标"');
		expect(page).toContain('role="alert"');
		expect(page).toContain('role={actionError ? \'alert\' : \'status\'}');
	});
});
