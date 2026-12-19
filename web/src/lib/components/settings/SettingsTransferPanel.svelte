<script lang="ts">
	import {
		ApiError,
		exportSettings,
		importSettings,
		type SettingsApplyResult,
		type SettingsExport,
		type SettingsImportRequest
	} from '$lib/api/client';
	import {
		buildImportRequest,
		exportFilename,
		exportVersionLabel,
		secretsConfiguredLabel,
		secretActionLabel,
		secretsTemplate
	} from '$lib/settings/format';
	import {
		settingsErrorMessage,
		translateValidationDetail,
		utf8ByteLength
	} from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		disabled?: boolean;
		onImported: (result: SettingsApplyResult) => void;
		onRefresh: () => void;
		onBusyChange?: (busy: boolean) => void;
	}

	let { disabled = false, onImported, onRefresh, onBusyChange }: Props = $props();

	let exportData = $state<SettingsExport | null>(null);
	let exportLoading = $state(false);
	let exportError = $state<string | null>(null);
	let exportNotice = $state<string | null>(null);

	let importToml = $state('');
	let secretsText = $state('');
	let configTomlError = $state<string | null>(null);
	let secretsError = $state<string | null>(null);
	let importPageError = $state<string | null>(null);
	let importNotice = $state<string | null>(null);
	let preparedRequest = $state<SettingsImportRequest | null>(null);
	let confirmOpen = $state(false);
	let importBusy = $state(false);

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
		if (!exportData) return;
		secretsText = secretsTemplate(exportData.secrets_configured);
		resetPrepared();
	}

	function resetPrepared(): void {
		confirmOpen = false;
		preparedRequest = null;
		importPageError = null;
		importNotice = null;
	}

	function prepareImport(): void {
		configTomlError = null;
		secretsError = null;
		importPageError = null;
		importNotice = null;
		const result = buildImportRequest(importToml, secretsText);
		if (!result.request) {
			configTomlError = result.errors.config_toml ?? null;
			secretsError = result.errors.secrets ?? null;
			confirmOpen = false;
			preparedRequest = null;
			return;
		}
		preparedRequest = result.request;
		confirmOpen = true;
	}

	function cancelImport(): void {
		confirmOpen = false;
		preparedRequest = null;
	}

	async function confirmImport(): Promise<void> {
		if (!preparedRequest || importBusy) return;
		importBusy = true;
		onBusyChange?.(true);
		configTomlError = null;
		secretsError = null;
		importPageError = null;
		importNotice = null;
		try {
			const result = await importSettings(preparedRequest);
			importNotice = `导入并应用成功：已生成版本 v${result.version}。`;
			confirmOpen = false;
			preparedRequest = null;
			onImported(result);
		} catch (error) {
			confirmOpen = false;
			preparedRequest = null;
			if (error instanceof ApiError && error.status === 400) {
				const detail = translateValidationDetail(error.detail || error.message);
				if (error.field === 'config_toml') {
					configTomlError = detail;
				} else if (error.field === 'secrets') {
					secretsError = detail;
				} else {
					importPageError = settingsErrorMessage(error, 'import');
				}
			} else {
				importPageError = settingsErrorMessage(error, 'import');
			}
			void onRefresh();
		} finally {
			importBusy = false;
			onBusyChange?.(false);
		}
	}
</script>

<div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
	<section class="panel min-w-0 p-3">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">导出配置</h2>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
					GET /api/v1/settings/export · 返回脱敏 TOML（secret 值替换为 *** 或省略）与已配置密钥键名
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
					<dt class="text-[11px] text-ink-3">已配置密钥键名（值永不导出）</dt>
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
				<div class="term-bar">TOML · 脱敏导出</div>
				<pre
					class="term-body num max-h-96 min-w-0 overflow-auto whitespace-pre-wrap break-words"
					aria-label="脱敏配置 TOML">{exportData.config_toml}</pre>
			</div>
		{/if}
	</section>

	<section class="panel min-w-0 p-3">
		<header class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">导入配置</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				POST /api/v1/settings/import · 导入会校验配置并立即应用生成新版本（危险操作，需两步确认）
			</p>
		</header>

		<div class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[11px] leading-snug text-warn">
			<p>
				bootstrap 键（<code class="num">paths.*</code>、<code class="num">server.bind/web_root</code>、<code
					class="num">storage.sqlite.*</code
				>、<code class="num">suricata.*</code>、<code class="num">doctor.*</code>）必须与当前配置文件一致，修改会被
				400 拒绝。
			</p>
			<p class="mt-1">
				内联的 <code class="num">storage.clickhouse.password</code> 与
				<code class="num">rules.sources[].auth_key</code> 以及 secrets 覆盖遵循相同语义：<code
					class="num">***</code
				> 保持、空串清除、其他值设置新值。密钥值不会回显。
			</p>
		</div>

		{#if importPageError}
			<div class="mt-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger" role="alert">
				<p class="break-words">{importPageError}</p>
			</div>
		{/if}
		{#if importNotice}
			<p class="mt-2 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok" role="status">
				{importNotice}
			</p>
		{/if}

		<label class="mt-3 block min-w-0">
			<span class="field-label font-medium text-ink-2">配置 TOML（<span class="num text-[11px]">config_toml</span>）</span>
			<textarea
				rows="10"
				class="term-block term-body num mt-1 block min-h-[200px] w-full min-w-0 resize-y whitespace-pre-wrap text-[12px] leading-relaxed placeholder:text-term-muted focus:border-term-accent focus-visible:outline-term-accent disabled:opacity-60 {configTomlError
					? 'border-danger'
					: ''}"
				placeholder="粘贴从“导出配置”得到的完整 TOML 快照…"
				bind:value={importToml}
				oninput={resetPrepared}
				disabled={importBusy || disabled}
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
			<span class="field-label font-medium text-ink-2">secrets 覆盖（可选，每行 <span class="num text-[11px]">key=value</span>）</span>
			<textarea
				rows="3"
				class="input num mt-1 h-auto min-h-20 min-w-0 text-[12px] leading-relaxed {secretsError
					? 'border-danger'
					: ''}"
				placeholder="storage.clickhouse.password=***&#10;rules.sources.et_open.auth_key=***"
				bind:value={secretsText}
				oninput={resetPrepared}
				disabled={importBusy || disabled}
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
				disabled={importBusy || disabled}
			>
				带入导出中的密钥键名（全部填 *** 保持）
			</button>
		{/if}

		<div class="mt-3 flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="btn btn-md btn-danger"
				onclick={prepareImport}
				disabled={importBusy || disabled || !importToml.trim()}
			>
				校验并准备导入…
			</button>
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={() => {
					importToml = '';
					secretsText = '';
					configTomlError = null;
					secretsError = null;
					resetPrepared();
				}}
				disabled={importBusy || disabled || (!importToml && !secretsText)}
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
						if (!importBusy && !disabled) cancelImport();
					}
				}}
			>
				<div class="dialog-panel w-full max-w-[440px] p-4">
					<h3 class="text-[15px] leading-snug font-semibold text-ink">确认导入并立即应用配置？</h3>
					<ul class="mt-2 list-disc space-y-1 pl-4 text-[13px] leading-relaxed text-ink-2">
						<li>TOML 大小：{utf8ByteLength(preparedRequest.config_toml)} 字节</li>
						<li>
							secrets 条目：{preparedSecrets.length} 个
							{#if preparedSecrets.length > 0}
								<span class="num break-all text-[12px]">
									（{preparedSecrets.map((item) => `${item.key}: ${secretActionLabel(item.value)}`).join('；')}）
								</span>
							{/if}
						</li>
						<li>成功后生成新版本并立即生效；失败则保留上一版本。</li>
						<li>secret 值不会显示在确认框中，也不会写入版本快照与审计日志。</li>
					</ul>
					<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
						<button
							type="button"
							class="btn btn-md btn-secondary"
							onclick={cancelImport}
							disabled={importBusy || disabled}
						>
							取消
						</button>
						<button
							type="button"
							class="btn btn-md btn-danger-solid"
							onclick={() => void confirmImport()}
							disabled={importBusy || disabled}
						>
							{importBusy ? '导入并应用中…' : '确认导入并应用'}
						</button>
					</div>
				</div>
			</div>
		{/if}
	</section>
</div>
