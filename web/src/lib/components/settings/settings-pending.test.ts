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

const form = readWebFile('src/lib/components/settings/SettingsForm.svelte');
const ntp = readWebFile('src/lib/components/settings/NtpPanel.svelte');
const service = readWebFile('src/lib/components/settings/ServiceControlPanel.svelte');
const syslog = readWebFile('src/lib/components/settings/SettingsSyslogTestPanel.svelte');
const transfer = readWebFile('src/lib/components/settings/SettingsTransferPanel.svelte');
const page = readWebFile('src/routes/settings/+page.svelte');

const MIGRATED: Record<string, string> = {
	'SettingsForm.svelte': form,
	'NtpPanel.svelte': ntp,
	'ServiceControlPanel.svelte': service,
	'SettingsSyslogTestPanel.svelte': syslog,
	'SettingsTransferPanel.svelte': transfer,
	'settings/+page.svelte': page
};

const FORBIDDEN_WRITES = [
	'patchSettings',
	'applySettings',
	'rollbackSettings',
	'importSettings',
	'restartSentinel',
	'reloadSuricataRules',
	'probeHealth',
	'getServiceOperation',
	'applyNtpToHost',
	'resyncNtp',
	'testSyslog'
];

describe('settings pending migration', () => {
	it('removes direct write API calls from migrated components and page', () => {
		for (const [name, source] of Object.entries(MIGRATED)) {
			for (const api of FORBIDDEN_WRITES) {
				expect(source, `${name} must not reference ${api}`).not.toMatch(
					new RegExp(`\\b${api}\\b`)
				);
			}
		}
		expect(transfer).toContain('exportSettings');
		expect(transfer).not.toContain('importSettings');
		expect(ntp).toContain('getNtpStatus');
		expect(service).not.toContain('pollRestartHealth');
		expect(service).not.toContain('pollOperation');
		expect(service).not.toContain('onBusyChange');
		expect(service).not.toContain('onRefresh');
		expect(syslog).not.toContain('onBusyChange');
		expect(transfer).not.toContain('onImported');
		expect(transfer).not.toContain('onBusyChange');
		expect(ntp).not.toContain('onBusyChange');
		expect(ntp).not.toContain('onSaved');
		expect(form).not.toContain('onSave');
	});

	it('stages config and NTP fields with replace-conflict confirmation and locate handling', () => {
		for (const [name, source, group] of [
			['SettingsForm.svelte', form, 'config'],
			['NtpPanel.svelte', ntp, 'ntp']
		] as const) {
			expect(source, `${name} must not keep the save-draft button copy`).not.toContain('保存草稿');
			expect(source, `${name} should stage its field group`).toContain(
				`stageConfigFields('${group}'`
			);
			expect(source, `${name} should clear its field group`).toContain(
				`clearConfigFieldGroup('${group}')`
			);
			expect(source, `${name} should check staged replaces`).toContain(
				'hasStagedConfigReplace'
			);
			expect(source, `${name} should remove a staged replace after confirmation`).toContain(
				'removeConfigReplace'
			);
			expect(source, `${name} should use the shared conflict prompt`).toContain(
				'aria-label="确认替换整份替换项"'
			);
			expect(source, `${name} should explain the replace conflict`).toContain(
				'已暂存整份替换（导入/重新生成）'
			);
			expect(source, `${name} should observe locate requests`).toContain(
				'pendingState.locateRequest'
			);
			expect(source, `${name} should clear locate after handling`).toContain('clearLocate');
		}
		expect(form).toContain('buildPatch(');
		expect(form).toContain('data-testid="setting-storage-password"');
		expect(form).toContain("target: { tab: 'config' }");
		expect(ntp).toContain('buildNtpPatch(');
		expect(ntp).toContain("target: { tab: 'ntp' }");
		expect(ntp).toContain('validateNtpForm(');
		expect(ntp).toContain('resolveNtpDraftSync');
	});

	it('resets local drafts when the pending queue clears or replaces config items', () => {
		for (const [name, source, resetCall] of [
			['SettingsForm.svelte', form, 'resetDraftToInitial('],
			['NtpPanel.svelte', ntp, 'resetNtpDraftToLatest(']
		] as const) {
			expect(source, `${name} should observe configResetNonce`).toContain(
				'pendingState.configResetNonce'
			);
			expect(source, `${name} should reset its draft on queue reset`).toContain(resetCall);
			expect(source, `${name} should close replace conflict state on reset`).toContain(
				'replaceConflictOpen = false'
			);
		}
		expect(form).toContain('function resetDraftFromQueue');
		expect(ntp).toContain('function resetDraftFromQueue');
		expect(ntp).not.toContain('replaceConflictError');
		expect(ntp).toContain('data-testid="replace-conflict-dialog"');
		expect(form).toContain('lastConfigResetNonce = pendingState.configResetNonce');
		expect(ntp).toContain('lastConfigResetNonce = pendingState.configResetNonce');
	});

	it('enqueues NTP, service, and syslog actions instead of calling APIs', () => {
		expect(ntp).toContain("enqueueAction('ntp.push'");
		expect(ntp).toContain("enqueueAction('ntp.resync'");
		expect(ntp).toContain('确认后将加入待保存队列，点击顶栏保存后执行');
		expect(ntp).toContain('data-testid="ntp-control-notice"');
		expect(ntp).toContain('data-testid="ntp-push-dialog"');
		expect(ntp).toContain('data-testid="ntp-resync-dialog"');

		expect(service).toContain("enqueueAction('service.restart'");
		expect(service).toContain("enqueueAction('rules.reload'");
		expect(service).toContain('data-testid="service-control-notice"');
		expect(service).toContain('data-anchor="service-control-panel"');
		expect(service).toContain('aria-label="确认重启 Sentinel 服务"');
		expect(service).toContain('aria-label="确认重载检测规则"');
		expect(service).toContain('确认后将加入待保存队列');

		expect(syslog).toContain("enqueueAction('syslog.test'");
		expect(syslog).toContain('data-testid="syslog-test-panel"');
		expect(syslog).toContain('data-anchor="syslog-test-panel"');
		expect(syslog).toContain('data-testid="syslog-test-notice"');
		expect(syslog).toContain('发送测试消息');
	});

	it('stages import and regenerate full replacements with warnings', () => {
		expect(transfer).toContain('stageConfigReplace(');
		expect(transfer).toContain("kind: 'import'");
		expect(transfer).toContain('importRequest: request');
		expect(transfer).toContain('data-testid="transfer-queued-notice"');
		expect(transfer).toContain('当前存在暂存的字段更改');
		expect(transfer).toContain('hasStagedConfigReplace');
		expect(transfer).toContain('stagedReplace.summary');
		expect(transfer).toContain('{#if stagedFieldChanges || hasStagedReplace}');
		expect(transfer).toContain('将替换该整份替换项');
		expect(transfer).toContain('aria-label="确认导入并应用配置"');
		expect(transfer).toContain('secr\u0065tsText = \'\'');

		expect(page).toContain('stageConfigReplace(');
		expect(page).toContain("kind: 'regenerate'");
		expect(page).toContain('aria-label="确认重新生成配置文件"');
		expect(page).toContain('重新生成配置文件');
		expect(page).toContain('当前存在暂存的字段更改或整份替换项');
		expect(page).toContain('hasStagedConfigReplace');
		expect(page).toContain('stagedReplace.summary');
		expect(page).toContain('本次重新生成将替换该整份替换项');
		expect(page).toContain('data-anchor="settings-drift"');
		expect(page).toContain('data-testid="settings-page"');
		expect(page).not.toContain('runApply');
		expect(page).toContain('pendingState.dataRevision.settings');
		expect(page).toContain('pendingState.dataRevision.ntp');
		expect(page).toContain('pendingState.locateRequest');
		expect(page).toContain('clearLocate');
	});

	it('clears stale refresh errors and keeps refreshed snapshots stale with staged config', () => {
		expect(page).toMatch(
			/const result = await getSettings\(\);[\s\S]{0,160}settings = result;[\s\S]{0,120}actionError = null;/
		);
		expect(page).toContain('const configItemAtStart = pendingState.items.some');
		expect(page).toMatch(
			/if \(configItemAtStart\) \{[\s\S]{0,500}await loadAll\(false\);[\s\S]{0,400}formStale = true;/
		);
		expect(page).toContain('formStale = false;');
		expect(page).toContain('formKey += 1;');
		expect(page).toContain('actionNotice = null;');
	});

	it('waits for settings to load before consuming a cross-route locate request', () => {
		expect(page).toContain('const loaded = settings !== null;');
		expect(page).toMatch(
			/const request = pendingState\.locateRequest;[\s\S]{0,260}if \(!loaded \|\| !request\) return;/
		);
		expect(page).toContain('resolveAnchorElement');
		expect(page).toContain('waitForDomTurn');
		expect(page).toContain('scrollPanelTop');
	});

	it('locks settings controls while a restart check is in flight', () => {
		for (const [name, source] of Object.entries(MIGRATED)) {
			expect(source, `${name} should lock while restart check is in flight`).toContain(
				'restartCheckInFlight'
			);
		}
	});

	it('clears secret aliases and template text together when export is refreshed', () => {
		expect(transfer).toMatch(
			/exportData = await exportSettings\(\);\s*secretAliases = \{\};\s*secretsText = '';\s*resetPrepared\(\);/
		);
	});

	it('renders import secret templates with Chinese display labels and resolves aliases before import', () => {
		expect(transfer).toContain('secretsTemplateDisplay');
		expect(transfer).toContain('resolveSecretAliases');
		expect(transfer).not.toMatch(/\bsecretsTemplate\s*\(/);
		expect(transfer).toContain('secretsTemplateDisplay(exportData.secrets_configured)');
		expect(transfer).toContain('secretAliases = { ...template.aliases }');
		expect(transfer).toContain('resolveSecretAliases(result.request.secrets ?? {}, secretAliases)');
		expect(transfer).toContain('secretAliases = {}');
		const template = transfer.slice(transfer.indexOf('</script>'));
		expect(template).not.toMatch(/storage\.clickhouse|rules\.sources|auth_key|secretsTemplate/);
	});

	it('uses the shared control classes in migrated components and page', () => {
		for (const [name, source] of Object.entries(MIGRATED)) {
			expect(source, `${name} should not repeat field-label styling`).not.toContain(
				'field-label font-medium'
			);
			expect(source, `${name} should not keep compact select hacks`).not.toContain(
				'h-7 w-auto py-0 text-[12px]'
			);
			expect(source, `${name} should not keep compact select hacks`).not.toContain(
				'h-8 w-auto py-0 text-[12px]'
			);
			expect(source, `${name} should not use ad-hoc choice inputs`).not.toContain(
				'h-3.5 w-3.5 accent-primary'
			);
			expect(source, `${name} must not persist pending state`).not.toMatch(
				/localStorage|sessionStorage|indexedDB/
			);
		}
		expect(form).toContain('class="check-row');
		expect(form).toContain(
			'class="check-row check-row-field mt-1 {error ? \'border-danger\' : \'\'}"'
		);
		expect(form).toContain('class="checkbox"');
		expect(form).toContain('class="checkbox mt-0.5"');
		expect(form).toContain('class="radio mt-0.5"');
		expect(form).toContain('class="input mt-1 min-w-0');
		expect(ntp).toContain('class="check-row"');
		expect(ntp).toContain('class="checkbox mt-0.5"');
		expect(ntp).toContain('class="input num min-w-0 flex-1"');
		expect(transfer).toContain('class="input-area num mt-1 min-w-0');
		expect(transfer).toContain('term-block term-body num');
	});

	it('keeps existing test ids and InfoHint structures intact', () => {
		for (const marker of [
			'rule-source-row',
			'rule-source-credential-',
			'rule-source-clear-',
			'readonly-setting-',
			'setting-storage-password',
			'data-rule-source-description',
			'data-rule-credential-hint'
		]) {
			expect(form, `SettingsForm missing ${marker}`).toContain(marker);
		}
		expect(form).toContain('fieldTestId');
		expect(form).toContain("replace(/^storage_clickhouse_/, 'storage_db_')");

		for (const marker of [
			'ntp-panel',
			'ntp-status-card',
			'ntp-enabled-toggle',
			'ntp-enabled-label',
			'ntp-server-row-',
			'ntp-server-input-',
			'ntp-form-error',
			'ntp-stale-banner',
			'ntp-stale-reset-button',
			'ntp-reset-button',
			'ntp-push-button',
			'ntp-push-hint',
			'ntp-resync-button',
			'ntp-control-notice',
			'ntp-push-dialog',
			'ntp-resync-dialog',
			'ntp-dialog-cancel',
			'ntp-dialog-confirm',
			'ntp-add-server-button',
			'class="sr-only"',
			'InfoHint'
		]) {
			expect(ntp, `NtpPanel missing ${marker}`).toContain(marker);
		}
		expect(ntp).toContain('<InfoHint text={NTP_SERVER_HELP}');
		expect(ntp).toContain('aria-describedby={error ? errorId : helpId}');

		for (const marker of [
			'service-control-panel',
			'restart-sentinel-button',
			'reload-rules-button',
			'service-control-notice'
		]) {
			expect(service, `ServiceControlPanel missing ${marker}`).toContain(marker);
		}
		expect(syslog).toContain('syslog-test-panel');
		expect(syslog).toContain('syslog-test-notice');
		expect(transfer).toContain('transfer-queued-notice');
		expect(page).toContain('id={`settings-tab-${tab.id}`}');
		expect(page).toContain('系统设置');
	});

	it('removes version, draft and rollback concepts from settings UI and pending sources', () => {
		const pendingFiles = [
			'src/lib/pending/types.ts',
			'src/lib/pending/queue-core.ts',
			'src/lib/pending/executor.ts',
			'src/lib/pending/save.svelte.ts'
		];
		const sources: Record<string, string> = { ...MIGRATED };
		for (const file of pendingFiles) {
			sources[file] = readWebFile(file);
		}
		const forbiddenCopy = [
			'应用与版本',
			'配置版本历史',
			'草稿状态',
			'已应用版本',
			'草稿待应用',
			'版本历史',
			'版本差异',
			'回滚配置',
			'回滚到',
			'来源版本',
			'配置编辑（草稿）',
			'放弃草稿',
			'保存配置草稿'
		];
		for (const [name, source] of Object.entries(sources)) {
			const text = name.endsWith('.svelte')
				? source.slice(source.indexOf('<script'), source.indexOf('</script>') + 9) +
					source.slice(source.indexOf('</script>') + 9)
				: source;
			for (const phrase of forbiddenCopy) {
				expect(text, `${name} must not expose ${phrase}`).not.toContain(phrase);
			}
		}
		expect(page).toContain("label: '配置编辑'");
		expect(page).toContain("label: '时间同步'");
		expect(page).toContain("label: '导入导出'");
		expect(page).toContain("label: '用户'");
		expect(page).toContain("label: '审计日志'");
		expect(page).toContain("label: 'API 令牌'");
		expect(page).not.toContain("id: 'apply'");
		expect(page).not.toContain('SettingsVersionsPanel');
		expect(page).not.toContain('SettingsApplyResultPanel');
		expect(page).not.toContain('SettingsDiff');
		expect(page).not.toContain('applied_version');
		expect(page).not.toContain('last_apply');
		expect(page).not.toContain('draft_pending');

		const types = sources['src/lib/pending/types.ts'] ?? '';
		expect(types).not.toContain('rollback');
		expect(types).not.toContain('version?: number');
		expect(types).toContain("kind: 'import' | 'regenerate'");
		const queueCore = sources['src/lib/pending/queue-core.ts'] ?? '';
		expect(queueCore).not.toContain("kind === 'rollback'");
		expect(queueCore).not.toContain('回滚');
		const executor = sources['src/lib/pending/executor.ts'] ?? '';
		expect(executor).not.toContain('rollbackSettings');
		expect(executor).not.toContain('listSettingsVersions');
		expect(executor).not.toContain('SettingsVersion');
		expect(executor).not.toContain('已保留草稿');
		expect(executor).toContain('last_apply');
		expect(executor).toContain('baseline.latestVersion');
		expect(executor).toContain('baseline.appliedVersion');
		const save = sources['src/lib/pending/save.svelte.ts'] ?? '';
		expect(save).not.toContain('rollbackSettings');
		expect(save).not.toContain('listSettingsVersions');
	});

	it('keeps new visible copy and attributes free of upstream names and paths', () => {
		const caseSensitiveForbidden = /Suricata|ClickHouse|ET Open|abuse\.ch|\bEVE\b|\/api\//;
		const attrForbidden =
			/(suricata|clickhouse|\beve\b|et open|abuse\.ch|auth[-_]key|storage_clickhouse|ingest_eve|\/api\/)/i;
		for (const [name, source] of Object.entries(MIGRATED)) {
			const template = source.slice(source.indexOf('</script>'));
			expect(template, `${name} leaks an upstream name or API path`).not.toMatch(
				caseSensitiveForbidden
			);
			const attrPattern = /(?:data-testid|data-anchor|aria-label)="([^"]+)"/g;
			for (const match of template.matchAll(attrPattern)) {
				const value = match[1] ?? '';
				if (value.includes('{')) continue;
				expect(value, `${name} unsafe attribute value`).not.toMatch(attrForbidden);
			}
		}
	});
});
