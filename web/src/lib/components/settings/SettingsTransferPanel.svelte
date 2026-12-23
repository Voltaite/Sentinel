<script lang="ts">
	import {
		exportSettings,
		type SettingsExport,
		type SettingsImportRequest
	} from '$lib/api/client';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import {
		hasStagedConfigFields,
		hasStagedConfigReplace,
		pendingState,
		stageConfigReplace
	} from '$lib/pending/queue.svelte';
	import { sanitizeConfigTomlForDisplay } from '$lib/settings/diff';
	import {
		buildImportRequest,
		exportFilename,
		exportVersionLabel,
		resolveSecretAliases,
		secretsConfiguredLabel,
		secretsTemplateDisplay,
		secretActionLabel
	} from '$lib/settings/format';
	import { configKeyLabel } from '$lib/settings/labels';
	import { settingsErrorMessage, utf8ByteLength } from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		disabled?: boolean;
	}

	let { disabled = false }: Props = $props();

	let exportData = $state<SettingsExport | null>(null);
	let exportLoading = $state(false);
	let exportError = $state<string | null>(null);
	let exportNotice = $state<string | null>(null);

	let importToml = $state('');
	let secretsText = $state('');
	let secretAliases = $state<Record<string, string>>({});
	let configTomlError = $state<string | null>(null);
	let secretsError = $state<string | null>(null);
	let preparedRequest = $state<SettingsImportRequest | null>(null);
	let confirmOpen = $state(false);

	let saveBusy = $derived(
		disabled ||
			['saving', 'applying', 'restarting'].includes(pendingState.saveState) ||
			pendingState.restartCheckInFlight
	);
	let importLocked = $derived(saveBusy);
	let stagedFieldChanges = $derived(
		pendingState.items.some(
			(item) => item.key === 'settings:config' && item.op === 'settings.patch'
		) || hasStagedConfigFields()
	);
	let stagedReplace = $derived(
		pendingState.items.find(
			(item) => item.key === 'settings:config' && item.op === 'settings.replace'
		) ?? null
	);
	let hasStagedReplace = $derived(Boolean(stagedReplace) || hasStagedConfigReplace());
	let queuedImport = $derived(
		pendingState.items.some(
			(item) =>
				item.key === 'settings:config' &&
				item.op === 'settings.replace' &&
				item.payload?.kind === 'import'
		)
	);

	let preparedSecrets = $derived(
		preparedRequest?.secrets
			? Object.entries(preparedRequest.secrets).map(([key, value]) => ({ key, value }))
			: []
	);

	async function loadExport(): Promise<void> {
		if (exportLoading) return;
		exportLoading = true;
		exportError = null;
		exportNotice = null;
		try {
			exportData = await exportSettings();
			secretAliases = {};
			secretsText = '';
			resetPrepared();
		} catch (error) {
			exportError = settingsErrorMessage(error, 'export');
		} finally {
			exportLoading = false;
		}
	}

	async function copyExport(): Promise<void> {
		if (!exportData) return;
		exportError = null;
		exportNotice = null;
		try {
			if (!navigator.clipboard?.writeText) {
				throw new Error('clipboard unavailable');
			}
			await navigator.clipboard.writeText(exportData.config_toml);
			exportNotice = '已复制脱敏 TOML 到剪贴板。';
		} catch {
			exportError = '复制失败（浏览器未授权剪贴板），请手动选择文本复制。';
		}
	}

	function downloadExport(): void {
		if (!exportData) return;
		exportError = null;
		exportNotice = null;
		try {
			const blob = new Blob([exportData.config_toml], { type: 'application/toml;charset=utf-8' });
			const url = URL.createObjectURL(blob);
			const anchor = document.createElement('a');
			anchor.href = url;
			anchor.download = exportFilename(exportData);
			anchor.click();
			URL.revokeObjectURL(url);
			exportNotice = `已开始下载 ${exportFilename(exportData)}。`;
		} catch {
			exportError = '下载失败，请手动复制 TOML。';
		}
	}

	function fillSecretsFromExport(): void {
		if (!exportData || importLocked) return;
		const template = secretsTemplateDisplay(exportData.secrets_configured);
		secretsText = template.text;
		secretAliases = { ...template.aliases };
		resetPrepared();
	}

	function resetPrepared(): void {
		confirmOpen = false;
		preparedRequest = null;
	}

	function prepareImport(): void {
		if (importLocked) return;
		configTomlError = null;
		secretsError = null;
		const result = buildImportRequest(importToml, secretsText);
		if (!result.request) {
			configTomlError = result.errors.config_toml ?? null;
			secretsError = result.errors.secrets ?? null;
			confirmOpen = false;
			preparedRequest = null;
			return;
		}
		const resolvedSecrets = resolveSecretAliases(result.request.secrets ?? {}, secretAliases);
		preparedRequest = { ...result.request, secrets: resolvedSecrets };
		confirmOpen = true;
	}

	function cancelImport(): void {
		confirmOpen = false;
		preparedRequest = null;
	}

	function confirmImport(): void {
		if (!preparedRequest || importLocked) return;
		const request = preparedRequest;
		const secretsCount = request.secrets ? Object.keys(request.secrets).length : 0;
		const detail = `整份替换当前配置（导入配置 ${utf8ByteLength(request.config_toml)} 字节${
			secretsCount > 0 ? `，包含 ${secretsCount} 项密钥（仅保存在内存中）` : ''
		}）`;
		try {
			stageConfigReplace({
				kind: 'import',
				importRequest: request,
				target: { tab: 'transfer' },
				detail
			});
		} catch {
			return;
		}
		confirmOpen = false;
		preparedRequest = null;
		secretsText = '';
		secretAliases = {};
		configTomlError = null;
		secretsError = null;
	}
</script>

<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
	<section class="panel min-w-0 p-3">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">导出配置</h2>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
					导出脱敏配置（密钥值替换为 *** 或省略）与已配置密钥项。
				</p>
			</div>
			<button
				type="button"
				class="btn btn-md btn-primary"
				onclick={() => void loadExport()}
				disabled={exportLoading || disabled}
			>
				{exportLoading ? '加载中…' : exportData ? '重新获取导出' : '获取导出配置'}
			</button>
		</header>

		{#if exportError}
			<div class="mt-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger" role="alert">
				<p class="break-words">导出失败：{exportError}</p>
			</div>
		{/if}
		{#if exportNotice}
			<p class="mt-2 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok" role="status">
				{exportNotice}
			</p>
		{/if}

		{#if !exportData}
			<p class="panel-sunken mt-3 px-3 py-4 text-center text-[12px] text-ink-3">
				尚未加载导出内容；点击“获取导出配置”读取当前已应用版本的脱敏 TOML。
			</p>
		{:else}
			<dl class="panel-sunken mt-3 grid grid-cols-1 gap-x-4 gap-y-2 p-3 text-[12px] sm:grid-cols-2">
				<div class="min-w-0">
					<dt class="text-[11px] text-ink-3">格式 / 导出时间</dt>
					<dd class="num break-words text-ink-2">
						{exportData.format} · {formatTimestamp(exportData.exported_at)}
					</dd>
				</div>
				<div class="min-w-0">
					<dt class="text-[11px] text-ink-3">来源版本</dt>
					<dd class="text-ink-2">{exportVersionLabel(exportData.version)}</dd>
				</div>
				<div class="min-w-0 sm:col-span-2">
					<dt class="text-[11px] text-ink-3">已配置密钥项（值永不导出）</dt>
					<dd class="num break-all text-[11px] text-ink-2">
						{secretsConfiguredLabel(exportData.secrets_configured)}
					</dd>
				</div>
			</dl>

			<div class="mt-2 flex flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => void copyExport()}
					disabled={disabled}
				>
					复制 TOML
				</button>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={downloadExport}
					disabled={disabled}
				>
					下载文件
				</button>
				<span class="num text-[11px] text-ink-3">文件名：{exportFilename(exportData)}</span>
			</div>

			<div class="term-block mt-2 min-w-0">
				<div class="term-bar">
					TOML · 展示预览（已隐藏上游地址，复制/下载为可导入 TOML）
				</div>
				<pre
					class="term-body num max-h-96 min-w-0 overflow-auto whitespace-pre-wrap break-words"
					aria-label="脱敏配置 TOML 展示预览（已隐藏上游地址）">{sanitizeConfigTomlForDisplay(exportData.config_toml)}</pre>
			</div>
		{/if}
	</section>

	<section class="panel min-w-0 p-3">
		<header class="min-w-0">
			<div class="flex min-w-0 flex-wrap items-center gap-1">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">导入配置</h2>
				<InfoHint
					label="导入配置"
					text="导入的配置文本不包含密钥明文：*** 表示保持当前值，空值表示清除，其他值表示设置新值。导出的配置中启动期只读项必须与当前环境一致，不能通过导入修改。"
				/>
			</div>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				导入会校验配置并加入待保存队列，点击顶栏保存后应用并生成新版本（危险操作，需二次确认）。
			</p>
		</header>

		<div class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[11px] leading-snug text-warn">
			<p>
				启动期只读配置（路径、监听地址、本地存储、检测引擎、诊断等）必须与当前配置一致，修改会被拒绝。
			</p>
			<p class="mt-1">
				配置中的密钥以及密钥覆盖遵循相同语义：*** 保持原值、空值清除、其他值设置新值。密钥值不会回显。
			</p>
		</div>

		{#if queuedImport}
			<p
				class="mt-2 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok"
				role="status"
				data-testid="transfer-queued-notice"
			>
				已加入待保存队列，点击顶栏保存后应用；导入的密钥只保存在内存中，不会写入页面存储。
			</p>
		{/if}

		<label class="mt-3 block min-w-0">
			<span class="field-label">配置内容（TOML）</span>
			<textarea
				rows="10"
				class="term-block term-body num mt-1 block min-h-[200px] w-full min-w-0 resize-y whitespace-pre-wrap text-[12px] leading-relaxed placeholder:text-term-muted focus:border-term-accent focus-visible:outline-primary disabled:opacity-60 {configTomlError
					? 'border-danger'
					: ''}"
				placeholder="粘贴从“导出配置”得到的完整 TOML 快照…"
				bind:value={importToml}
				oninput={resetPrepared}
				disabled={importLocked}
				aria-invalid={configTomlError ? 'true' : undefined}
				aria-describedby={configTomlError ? 'import-config-error' : undefined}
			></textarea>
			{#if configTomlError}
				<span id="import-config-error" class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger" role="alert">
					{configTomlError}
				</span>
			{/if}
			<span class="num mt-1 block text-[11px] text-ink-3">
				当前 {importToml.length} 字符 / {utf8ByteLength(importToml)} 字节（上限 256 KiB）
			</span>
		</label>

		<label class="mt-3 block min-w-0">
			<span class="field-label">密钥覆盖（可选，每行“名称=值”）</span>
			<textarea
				rows="3"
				class="input-area num mt-1 min-w-0 {secretsError ? 'border-danger' : ''}"
				placeholder="可点击下方按钮带入当前已配置的密钥项（以中文名称显示），或粘贴导出时生成的密钥覆盖内容"
				bind:value={secretsText}
				oninput={resetPrepared}
				disabled={importLocked}
				aria-invalid={secretsError ? 'true' : undefined}
				aria-describedby={secretsError ? 'import-secrets-error' : undefined}
			></textarea>
			{#if secretsError}
				<span id="import-secrets-error" class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger" role="alert">
					{secretsError}
				</span>
			{/if}
			<span class="mt-1 block text-[11px] leading-snug text-ink-3">
				以 # 开头的行是注释；等号两侧空白会被忽略。*** 表示保持不变，空值表示清除，其他值为新密钥。
			</span>
		</label>

		{#if exportData && exportData.secrets_configured.length > 0}
			<button
				type="button"
				class="btn btn-sm btn-secondary mt-2"
				onclick={fillSecretsFromExport}
				disabled={importLocked}
			>
				带入已配置的密钥项（全部保持原值）
			</button>
		{/if}

		<div class="mt-3 flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="btn btn-md btn-danger"
				onclick={prepareImport}
				disabled={importLocked || !importToml.trim()}
			>
				校验并准备导入…
			</button>
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={() => {
					importToml = '';
					secretsText = '';
					secretAliases = {};
					configTomlError = null;
					secretsError = null;
					resetPrepared();
				}}
				disabled={importLocked || (!importToml && !secretsText)}
			>
				清空
			</button>
		</div>

		{#if confirmOpen && preparedRequest}
			<div
				class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
				role="alertdialog"
				aria-modal="true"
				aria-label="确认导入并应用配置"
				use:dialogFocus={{
					onCancel: () => {
						if (!importLocked) cancelImport();
					}
				}}
			>
				<div class="dialog-panel w-full max-w-[440px] p-4">
					<h3 class="text-[15px] leading-snug font-semibold text-ink">确认导入配置并加入待保存队列？</h3>
					<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
						确认后将加入待保存队列，点击顶栏保存后导入并应用，并生成新版本；将整份替换当前配置（若存在暂存字段更改也会被替换）。
					</p>
					{#if stagedFieldChanges || hasStagedReplace}
						<p
							class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] leading-snug text-warn"
							role="alert"
							data-testid="transfer-staged-warning"
						>
							{#if stagedFieldChanges}
								当前存在暂存的字段更改，本次导入会整份替换它们。
							{/if}
							{#if stagedReplace}
								当前已有暂存的整份替换项（{stagedReplace.summary}），本次导入将替换该整份替换项。
							{:else if hasStagedReplace}
								当前已有暂存的整份替换项，本次导入将替换该整份替换项。
							{/if}
						</p>
					{/if}
					<ul class="mt-2 list-disc space-y-1 pl-4 text-[13px] leading-relaxed text-ink-2">
						<li>配置大小：{utf8ByteLength(preparedRequest.config_toml)} 字节</li>
						<li>
							密钥覆盖项：{preparedSecrets.length} 个
							{#if preparedSecrets.length > 0}
								<span class="break-all text-[12px]">
									（{preparedSecrets.map((item) => `${configKeyLabel(item.key)}：${secretActionLabel(item.value)}`).join('；')}）
								</span>
							{/if}
						</li>
						<li>点击顶栏保存后导入并立即应用并生成新版本；失败则保留上一版本。</li>
						<li>密钥值只保存在内存中，不会显示在确认框中，也不会写入页面存储、版本快照与审计日志。</li>
					</ul>
					<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
						<button
							type="button"
							class="btn btn-md btn-secondary"
							onclick={cancelImport}
							disabled={importLocked}
						>
							取消
						</button>
						<button
							type="button"
							class="btn btn-md btn-danger-solid"
							onclick={confirmImport}
							disabled={importLocked}
						>
							确认导入并应用
						</button>
					</div>
				</div>
			</div>
		{/if}
	</section>
</div>
