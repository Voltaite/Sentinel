<script lang="ts">
	import {
		getSettingsVersion,
		type SettingsVersionDetail,
		type SettingsVersionItem
	} from '$lib/api/client';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import SettingsDiff from '$lib/components/settings/SettingsDiff.svelte';
	import { diffChangeSummary, sanitizeConfigTomlForDisplay } from '$lib/settings/diff';
	import {
		generatedFileNameLabel,
		versionActorLabel,
		versionSourceLabel,
		versionStatusMessage,
		versionStatusMeta
	} from '$lib/settings/format';
	import { configKeyLabel } from '$lib/settings/labels';
	import { settingsErrorMessage } from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';
	import { formatTimestamp } from '$lib/utils/format';

	const LIMIT_OPTIONS = [50, 100, 200, 500] as const;

	interface Props {
		versions: SettingsVersionItem[];
		loading: boolean;
		error: string | null;
		canManage: boolean;
		limit?: number;
		busy?: boolean;
		onRefresh: () => void;
		onRollback: (version: number) => Promise<{ ok: boolean; error?: string }>;
		onLimitChange?: (limit: number) => void;
	}

	let {
		versions,
		loading,
		error,
		canManage,
		limit = 50,
		busy = false,
		onRefresh,
		onRollback,
		onLimitChange
	}: Props = $props();

	let detail = $state<SettingsVersionDetail | null>(null);
	let selectedVersion = $state<number | null>(null);
	let detailLoading = $state(false);
	let detailError = $state<string | null>(null);
	let detailRequestId = 0;

	let pendingRollback = $state<number | null>(null);
	let rollbackBusy = $state(false);
	let rollbackError = $state<string | null>(null);

	async function openDetail(version: number): Promise<void> {
		const current = ++detailRequestId;
		selectedVersion = version;
		detail = null;
		detailError = null;
		detailLoading = true;
		try {
			const record = await getSettingsVersion(version);
			if (current !== detailRequestId) return;
			detail = record;
		} catch (err) {
			if (current !== detailRequestId) return;
			selectedVersion = null;
			detailError = settingsErrorMessage(err, 'versions');
		} finally {
			if (current === detailRequestId) detailLoading = false;
		}
	}

	function closeDetail(): void {
		detailRequestId += 1;
		selectedVersion = null;
		detail = null;
		detailError = null;
		detailLoading = false;
	}

	function requestRollback(version: number): void {
		if (busy) return;
		pendingRollback = version;
		rollbackError = null;
	}

	async function confirmRollback(): Promise<void> {
		if (pendingRollback === null || rollbackBusy || busy || !canManage) return;
		const version = pendingRollback;
		rollbackBusy = true;
		rollbackError = null;
		try {
			const result = await onRollback(version);
			if (!result.ok) {
				rollbackError = result.error ?? '回滚失败';
				return;
			}
			pendingRollback = null;
		} finally {
			rollbackBusy = false;
		}
	}
</script>

<section class="panel min-w-0 space-y-3 p-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<div class="flex min-w-0 flex-wrap items-center gap-1">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">配置版本历史</h2>
				<InfoHint
					label="配置版本历史"
					text="每次应用、导入或回滚都会生成一个版本快照（已去除所有密钥值），最多显示 500 条，最新在前。回滚只恢复非敏感配置，已保存的密钥值保留当前，不随版本恢复。"
				/>
			</div>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				最多显示 500 条（当前显示 {limit} 条），最新在前；回滚会恢复非敏感配置并生成新版本，密钥值保持不变。
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if onLimitChange}
				<label class="inline-flex items-center gap-1.5 text-[12px] text-ink-3">
					<span>显示条数</span>
					<select
						class="input num h-8 w-auto py-0 text-[12px]"
						value={limit}
						onchange={(event) => onLimitChange(Number(event.currentTarget.value))}
						disabled={loading || busy}
						title="每次最多显示 500 条，默认 50 条"
					>
						{#each LIMIT_OPTIONS as option (option)}
							<option value={option}>{option} 条</option>
						{/each}
					</select>
				</label>
			{/if}
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={() => void onRefresh()}
				disabled={loading || busy}
			>
				{loading ? '刷新中…' : '刷新版本'}
			</button>
		</div>
	</header>

	{#if detailLoading}
		<div class="panel-sunken p-3 text-[12px] text-ink-3" aria-busy="true">
			正在加载版本详情…
		</div>
	{:else if detailError}
		<div class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-3 text-[12px] text-danger" role="alert">
			<p class="break-words">加载版本详情失败：{detailError}</p>
			<button
				type="button"
				class="btn btn-sm btn-danger mt-2"
				onclick={closeDetail}
			>
				关闭
			</button>
		</div>
	{:else if detail}
		{@const detailBadge = versionStatusMeta(detail.status)}
		<section class="panel-sunken min-w-0 space-y-3 p-3">
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h3 class="text-[13px] leading-[18px] font-semibold text-ink">版本 v{detail.version} 详情</h3>
					<p class="mt-0.5 break-words text-[12px] text-ink-3">
						<span class="num">{formatTimestamp(detail.created_at)}</span> · {versionActorLabel(detail)} ·
						{versionSourceLabel(detail.source_version)}
					</p>
				</div>
				<div class="flex flex-wrap items-center gap-2">
					<span class="badge {detailBadge.className}">
						{detailBadge.label}
					</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={closeDetail}
					>
						关闭详情
					</button>
				</div>
			</header>

			<dl class="grid grid-cols-1 gap-x-4 gap-y-2 text-[12px] sm:grid-cols-2 xl:grid-cols-3">
				<div class="min-w-0">
					<dt class="text-[11px] text-ink-3">摘要 / 结果说明</dt>
					<dd class="break-words text-ink-2">{versionStatusMessage(detail)}</dd>
				</div>
				<div class="min-w-0">
					<dt class="text-[11px] text-ink-3">已配置密钥项（不回显值）</dt>
					<dd class="break-all text-[11px] text-ink-2">
						{detail.secret_keys.length > 0
							? detail.secret_keys.map(configKeyLabel).join('、')
							: '无'}
					</dd>
				</div>
				<div class="min-w-0">
					<dt class="text-[11px] text-ink-3">记录时间</dt>
					<dd class="num text-[11px] text-ink-2">
						创建 {formatTimestamp(detail.created_at)} / 更新 {formatTimestamp(detail.updated_at)}
					</dd>
				</div>
				<div class="min-w-0 sm:col-span-2 xl:col-span-3">
					<dt class="text-[11px] text-ink-3">生成文件（{detail.files.length} 个）</dt>
					<dd>
						{#if detail.files.length === 0}
							<span class="text-[12px] text-ink-3">无记录</span>
						{:else}
							<ul class="mt-1.5 space-y-1">
								{#each detail.files as file (file.path)}
									<li class="num break-all text-[11px] text-ink-3">
										<span class="text-ink-2">{generatedFileNameLabel(file.path)}</span>
										<span class="ml-1 text-ink-3">校验值：{file.sha256}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</dd>
				</div>
			</dl>

			<SettingsDiff diff={detail.diff} title="版本差异（相对其上一已应用版本）" />

			{#if detail.config_toml}
				<details class="term-block min-w-0">
					<summary class="term-bar cursor-pointer text-[12px] font-medium">
						脱敏配置快照（已去除所有密钥值）
					</summary>
					<pre
						class="term-body num max-h-80 min-w-0 overflow-auto whitespace-pre-wrap break-words">{sanitizeConfigTomlForDisplay(
							detail.config_toml
						)}</pre>
				</details>
			{:else}
				<p class="text-[12px] text-ink-3">
					该版本没有配置快照（可能创建于配置管理接入之前），不可用于回滚。
				</p>
			{/if}
		</section>
	{/if}

	{#if loading && versions.length === 0}
		<div class="space-y-2" aria-busy="true">
			{#each [0, 1, 2] as slot (slot)}
				<div class="h-16 animate-pulse border border-line bg-sunken"></div>
			{/each}
			<p class="text-[12px] text-ink-3">正在加载配置版本…</p>
		</div>
	{:else if error && versions.length === 0}
		<div class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-3 text-[12px] text-danger" role="alert">
			<p class="break-words">版本历史加载失败：{error}</p>
			<button
				type="button"
				class="btn btn-sm btn-danger mt-2"
				onclick={() => void onRefresh()}
			>
				重试
			</button>
		</div>
	{:else if versions.length === 0}
		<p class="panel-sunken px-3 py-4 text-center text-[12px] text-ink-3">
			暂无配置版本记录；保存草稿并执行“应用”后会生成第一个版本。
		</p>
	{:else}
		{#if error}
			<p class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger" role="alert">
				{error}
			</p>
		{/if}
		<ul class="divide-y divide-line overflow-hidden border border-line">
			{#each versions as item (item.id)}
				{@const badge = versionStatusMeta(item.status)}
				{@const message = versionStatusMessage(item)}
				{@const rollbackable =
					(item.status === 'applied' || item.status === 'superseded') && canManage}
				<li
					class="min-w-0 px-3 py-2.5 transition-colors duration-150 {selectedVersion === item.version
						? 'bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]'
						: 'hover:bg-row-hover'}"
				>
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<div class="flex flex-wrap items-center gap-1.5">
								<span class="num text-[13px] leading-[18px] font-semibold text-ink">
									v{item.version}
								</span>
								<span class="badge {badge.className}">
									{badge.label}
								</span>
								{#if item.source_version != null}
									<span class="badge border-primary-line bg-primary-tint text-primary">
										回滚来源 v{item.source_version}
									</span>
								{/if}
							</div>
							<p class="num mt-1 break-words text-[11px] leading-snug text-ink-3">
								<span>{formatTimestamp(item.created_at)}</span> · {versionActorLabel(item)} · 差异
								{diffChangeSummary(item.diff)} · 文件 {item.files.length} 个
							</p>
							{#if item.status_message}
								<p
									class="mt-1 break-words text-[12px] {item.status === 'rejected'
										? 'text-danger'
										: 'text-ink-2'}"
								>
									{message}
								</p>
							{/if}
						</div>
						<div class="flex shrink-0 flex-wrap items-center gap-1.5">
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => void openDetail(item.version)}
							>
								查看详情
							</button>
							{#if rollbackable}
								<button
									type="button"
									class="btn btn-sm btn-danger"
									onclick={() => requestRollback(item.version)}
									disabled={rollbackBusy || busy}
								>
									回滚到此版本…
								</button>
							{:else}
								<span class="text-[11px] text-ink-3" title="仅已应用或已被取代的版本可回滚">
									不可回滚
								</span>
							{/if}
						</div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}

	{#if pendingRollback !== null}
		<div
			class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
			role="alertdialog"
			aria-modal="true"
			aria-label="确认回滚配置版本"
			use:dialogFocus={{
				onCancel: () => {
					if (!rollbackBusy && !busy) {
						pendingRollback = null;
						rollbackError = null;
					}
				}
			}}
		>
			<div class="dialog-panel w-full max-w-[440px] p-4">
				<h3 class="text-[15px] leading-snug font-semibold text-ink">确认回滚配置版本</h3>
				<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
					确认回滚到版本 v{pendingRollback}？会将该版本的非敏感配置恢复为草稿配置
					并立即应用生成新版本；已保存的密钥值保留当前，不随版本恢复。
				</p>
				{#if rollbackError}
					<p class="mt-3 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-2 text-[12px] text-danger" role="alert">
						{rollbackError}
					</p>
				{/if}
				<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						onclick={() => {
							pendingRollback = null;
							rollbackError = null;
						}}
						disabled={rollbackBusy || busy}
					>
						取消
					</button>
					<button
						type="button"
						class="btn btn-md btn-danger-solid"
						onclick={() => void confirmRollback()}
						disabled={rollbackBusy || busy || !canManage}
					>
						{rollbackBusy ? '回滚中…' : '确认回滚'}
					</button>
				</div>
			</div>
		</div>
	{/if}
</section>
