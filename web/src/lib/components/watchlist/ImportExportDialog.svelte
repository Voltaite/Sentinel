<script lang="ts">
	import {
		describeApiError,
		exportWatchTargets,
		importWatchTargets,
		type WatchGroup,
		type WatchImportResult
	} from '$lib/api/client';
	import { modalFocus } from '$lib/ui/dialog';
	import {
		WATCHLIST_EXPORT_HINT,
		WATCHLIST_IMPORT_FORMAT_HINT,
		WATCHLIST_IMPORT_LIMIT_HINT,
		describeWatchImportError,
		importIssueFieldLabel,
		importIssueReason,
		importReportSummary
	} from '$lib/watchlist/model';
	import { toExportFilters, type WatchlistQuery } from '$lib/watchlist/filters';

	interface Props {
		canWrite: boolean;
		readOnlyReason: string;
		query: WatchlistQuery;
		reloadGroups: () => Promise<WatchGroup[]>;
		onReload: () => Promise<void>;
		onClose: () => void;
	}

	let { canWrite, readOnlyReason, query, reloadGroups, onReload, onClose }: Props = $props();

	const MAX_IMPORT_BYTES = 256 * 1024;

	let exporting = $state<'csv' | 'json' | null>(null);
	let exportError = $state<string | null>(null);
	let exportNotice = $state<string | null>(null);

	let format = $state<'csv' | 'json'>('csv');
	let content = $state('');
	let fileError = $state<string | null>(null);
	let importError = $state<string | null>(null);
	let importNotice = $state<string | null>(null);
	let report = $state<WatchImportResult | null>(null);
	let busyAction = $state<'dry' | 'write' | null>(null);

	let busy = $derived(exporting !== null || busyAction !== null);

	function handleClose(): void {
		if (busy) return;
		onClose();
	}

	function triggerDownload(filename: string, text: string, contentType: string): void {
		const blob = new Blob([text], { type: contentType });
		const url = URL.createObjectURL(blob);
		const anchor = document.createElement('a');
		anchor.href = url;
		anchor.download = filename;
		document.body.appendChild(anchor);
		anchor.click();
		anchor.remove();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	}

	async function runExport(targetFormat: 'csv' | 'json'): Promise<void> {
		if (exporting !== null) return;
		exportError = null;
		exportNotice = null;
		exporting = targetFormat;
		try {
			const result = await exportWatchTargets({
				format: targetFormat,
				...toExportFilters(query)
			});
			triggerDownload(result.filename, result.text, result.contentType);
			exportNotice = `已导出 ${result.filename}`;
		} catch (error) {
			exportError = describeApiError(error);
		} finally {
			exporting = null;
		}
	}

	async function handleFile(event: Event): Promise<void> {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;
		fileError = null;
		importError = null;
		try {
			content = await file.text();
			const lower = file.name.toLowerCase();
			if (lower.endsWith('.json')) format = 'json';
			else if (lower.endsWith('.csv')) format = 'csv';
		} catch {
			fileError = '读取文件失败，请检查文件后重试';
		} finally {
			input.value = '';
		}
	}

	function contentError(): string | null {
		if (!content.trim()) return '请粘贴内容或选择要导入的文件';
		const bytes = new TextEncoder().encode(content).length;
		if (bytes > MAX_IMPORT_BYTES) return '导入内容超过 256 KiB 上限';
		return null;
	}

	async function runImport(dryRun: boolean): Promise<void> {
		if (!canWrite || busyAction !== null) return;
		importError = null;
		importNotice = null;
		fileError = null;
		const invalid = contentError();
		if (invalid) {
			importError = invalid;
			return;
		}
		busyAction = dryRun ? 'dry' : 'write';
		report = null;
		try {
			const result = await importWatchTargets({
				format,
				content,
				dry_run: dryRun
			});
			report = result;
			if (dryRun) {
				importNotice = importReportSummary(result);
			} else {
				await reloadGroups();
				await onReload();
				importNotice = importReportSummary(result);
			}
		} catch (error) {
			importError = describeWatchImportError(error);
		} finally {
			busyAction = null;
		}
	}
</script>

<div
	class="dialog-backdrop flex items-start justify-center overflow-y-auto p-4 sm:items-center"
	role="dialog"
	aria-modal="true"
	aria-label="导入与导出追踪目标"
	data-testid="watch-import-export-dialog"
	use:modalFocus={{ onCancel: handleClose, initialFocus: '[data-import-export-title]' }}
>
	<div class="dialog-panel w-full max-w-[780px] min-w-0 p-4">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2
					data-import-export-title="true"
					tabindex="-1"
					class="text-[15px] leading-6 font-semibold text-ink"
				>
					导入 / 导出
				</h2>
				<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
					按当前筛选导出追踪目标，或从 CSV / JSON 校验并导入目标。
				</p>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-ghost shrink-0"
				onclick={handleClose}
				disabled={busy}
			>
				关闭
			</button>
		</header>

		<section class="panel-sunken mt-3 space-y-2 p-3" aria-label="导出追踪目标">
			<div class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h3 class="text-[13px] leading-[18px] font-semibold text-ink">导出</h3>
					<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
						{WATCHLIST_EXPORT_HINT}
					</p>
				</div>
				<div class="flex shrink-0 flex-wrap items-center gap-2">
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => void runExport('csv')}
						disabled={busy}
					>
						{exporting === 'csv' ? '导出中…' : '导出 CSV'}
					</button>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => void runExport('json')}
						disabled={busy}
					>
						{exporting === 'json' ? '导出中…' : '导出 JSON'}
					</button>
				</div>
			</div>
			<p class="break-words text-[11px] leading-snug text-ink-3">
				导出当前筛选（不含命中筛选）：搜索、类型、分组、关注级别与启用状态。
			</p>
			{#if exportError}
				<div
					class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
					role="alert"
				>
					<span class="break-words">导出失败：{exportError}</span>
				</div>
			{/if}
			{#if exportNotice}
				<p
					class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok"
					role="status"
				>
					{exportNotice}
				</p>
			{/if}
		</section>

		<section class="mt-3 space-y-2" aria-label="导入追踪目标">
			<h3 class="text-[13px] leading-[18px] font-semibold text-ink">导入</h3>
			{#if !canWrite}
				<p class="border border-line bg-sunken px-3 py-2 text-[12px] text-ink-2">
					{readOnlyReason || '当前账号只读，可导出但不能导入。'}
				</p>
			{:else}
				<p class="break-words text-[12px] leading-snug text-ink-3">
					{WATCHLIST_IMPORT_LIMIT_HINT} {WATCHLIST_IMPORT_FORMAT_HINT}
				</p>
				<div class="panel-sunken grid grid-cols-1 gap-2 p-3 sm:grid-cols-2">
					<label class="block min-w-0">
						<span class="field-label">格式</span>
						<select
							class="input mt-1 min-w-0"
							value={format}
							onchange={(event) => {
								format = event.currentTarget.value === 'json' ? 'json' : 'csv';
							}}
							disabled={busyAction !== null}
						>
							<option value="csv">CSV</option>
							<option value="json">JSON</option>
						</select>
					</label>
					<label class="block min-w-0">
						<span class="field-label">选择文件（CSV / JSON）</span>
						<input
							type="file"
							class="mt-1 block w-full min-w-0 max-w-full text-[12px] text-ink-2"
							accept=".csv,.json,text/csv,application/json"
							onchange={(event) => void handleFile(event)}
							disabled={busyAction !== null}
						/>
					</label>
					<label class="block min-w-0 sm:col-span-2">
						<span class="field-label">导入内容</span>
						<textarea
							rows="6"
							class="input-area mt-1 min-w-0 font-mono"
							placeholder="粘贴 CSV（需含 target_type,value 表头）或 JSON 数组 / 导出对象"
							bind:value={content}
							disabled={busyAction !== null}
						></textarea>
					</label>
				</div>
				{#if fileError}
					<p
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						{fileError}
					</p>
				{/if}
				<div class="flex flex-wrap items-center gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						onclick={() => void runImport(true)}
						disabled={busyAction !== null}
					>
						{busyAction === 'dry' ? '校验中…' : '校验'}
					</button>
					<button
						type="button"
						class="btn btn-md btn-primary"
						onclick={() => void runImport(false)}
						disabled={busyAction !== null}
					>
						{busyAction === 'write' ? '导入中…' : '导入'}
					</button>
					<span class="break-words text-[11px] leading-snug text-ink-3">
						校验只返回报告不写入；导入成功后会刷新列表与分组。
					</span>
				</div>
				{#if importError}
					<div
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						<span class="break-words">{importError}</span>
					</div>
				{/if}
				{#if importNotice}
					<p
						class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok"
						role="status"
					>
						{importNotice}
					</p>
				{/if}
				{#if report}
					<div class="panel-sunken min-w-0 space-y-2 p-3" data-testid="watch-import-report">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<h4 class="text-[12px] leading-[18px] font-semibold text-ink">
								{report.dry_run ? '校验报告' : '导入结果'}
							</h4>
							<span class="text-[11px] text-ink-3">
								格式：{report.format.toUpperCase()} · {report.dry_run ? '未写入' : '已写入'}
							</span>
						</div>
						<p class="break-words text-[12px] text-ink-2">{importReportSummary(report)}</p>
						{#if report.issues.length === 0}
							<p class="text-[12px] text-ink-3">没有失败或跳过的行。</p>
						{:else}
							<div class="min-w-0 overflow-x-auto">
								<table class="w-full min-w-[520px] border-collapse text-left text-[12px]">
									<thead>
										<tr class="border-b border-line text-[11px] text-ink-3">
											<th class="px-1.5 py-1 font-medium">行号</th>
											<th class="px-1.5 py-1 font-medium">字段</th>
											<th class="px-1.5 py-1 font-medium">值</th>
											<th class="px-1.5 py-1 font-medium">原因</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-line">
										{#each report.issues as issue, index (`${issue.row}:${issue.field}:${issue.code}:${index}`)}
											<tr>
												<td class="num px-1.5 py-1 align-top text-ink-2">{issue.row}</td>
												<td class="px-1.5 py-1 align-top text-ink-2">
													{importIssueFieldLabel(issue.field)}
												</td>
												<td class="break-all px-1.5 py-1 align-top font-mono text-[11px] text-ink-3">
													{issue.value || '—'}
												</td>
												<td class="break-words px-1.5 py-1 align-top text-ink-2">
													{importIssueReason(issue)}
												</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					</div>
				{/if}
			{/if}
		</section>
	</div>
</div>
