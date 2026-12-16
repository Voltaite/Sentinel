<script lang="ts">
	import {
		getSettingsVersion,
		type SettingsVersionDetail,
		type SettingsVersionItem
	} from '$lib/api/client';
	import SettingsDiff from '$lib/components/settings/SettingsDiff.svelte';
	import { diffChangeSummary } from '$lib/settings/diff';
	import {
		versionActorLabel,
		versionSourceLabel,
		versionStatusMessage,
		versionStatusMeta
	} from '$lib/settings/format';
	import { settingsErrorMessage } from '$lib/settings/model';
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
	let detailLoading = $state(false);
	let detailError = $state<string | null>(null);
	let detailRequestId = 0;

	let pendingRollback = $state<number | null>(null);
	let rollbackBusy = $state(false);
	let rollbackError = $state<string | null>(null);

	async function openDetail(version: number): Promise<void> {
		const current = ++detailRequestId;
		detail = null;
		detailError = null;
		detailLoading = true;
		try {
			const record = await getSettingsVersion(version);
			if (current !== detailRequestId) return;
			detail = record;
		} catch (err) {
			if (current !== detailRequestId) return;
			detailError = settingsErrorMessage(err, 'versions');
		} finally {
			if (current === detailRequestId) detailLoading = false;
		}
	}

	function closeDetail(): void {
		detailRequestId += 1;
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

<section class="min-w-0 space-y-3 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">配置版本历史</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				来源 GET /api/v1/settings/versions?limit={limit}（最新在前，后端上限 500，无更高分页）·
				回滚会恢复非敏感配置并生成新版本，secret 值保留当前不随版本恢复。
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if onLimitChange}
				<label class="inline-flex items-center gap-1.5 text-[11px] text-slate-500">
					<span>显示条数</span>
					<select
						class="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-700 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 disabled:opacity-60"
						value={limit}
						onchange={(event) => onLimitChange(Number(event.currentTarget.value))}
						disabled={loading || busy}
						title="GET /settings/versions?limit= 契约允许 1–500，默认 50"
					>
						{#each LIMIT_OPTIONS as option (option)}
							<option value={option}>{option} 条</option>
						{/each}
					</select>
				</label>
			{/if}
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={() => void onRefresh()}
				disabled={loading || busy}
			>
				{loading ? '刷新中…' : '刷新版本'}
			</button>
		</div>
	</header>

	{#if pendingRollback !== null}
		<div
			class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
			role="alertdialog"
			aria-label="确认回滚配置版本"
		>
			<span class="min-w-0 break-words">
				确认回滚到版本 v{pendingRollback}？会将该版本的非敏感配置恢复为 desired
				并立即应用生成新版本；已保存的 secret 值保留当前，不随版本恢复。
			</span>
			<span class="flex shrink-0 flex-wrap gap-2">
				<button
					type="button"
					class="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700 disabled:opacity-50"
					onclick={() => void confirmRollback()}
					disabled={rollbackBusy || busy || !canManage}
				>
					{rollbackBusy ? '回滚中…' : '确认回滚'}
				</button>
				<button
					type="button"
					class="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-100 disabled:opacity-50"
					onclick={() => {
						pendingRollback = null;
						rollbackError = null;
					}}
					disabled={rollbackBusy || busy}
				>
					取消
				</button>
			</span>
		</div>
		{#if rollbackError}
			<p class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
				{rollbackError}
			</p>
		{/if}
	{/if}

	{#if detailLoading}
		<div class="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-500" aria-busy="true">
			正在加载版本详情…
		</div>
	{:else if detailError}
		<div class="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800" role="alert">
			<p class="break-words">加载版本详情失败：{detailError}</p>
			<button
				type="button"
				class="mt-2 rounded-md border border-red-300 bg-white px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-100"
				onclick={closeDetail}
			>
				关闭
			</button>
		</div>
	{:else if detail}
		{@const detailBadge = versionStatusMeta(detail.status)}
		<section class="min-w-0 space-y-2 rounded-md border border-sky-200 bg-sky-50/40 p-3">
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h3 class="text-sm font-semibold text-slate-900">版本 v{detail.version} 详情</h3>
					<p class="mt-0.5 break-words text-[11px] text-slate-500">
						{formatTimestamp(detail.created_at)} · {versionActorLabel(detail)} ·
						{versionSourceLabel(detail.source_version)}
					</p>
				</div>
				<div class="flex flex-wrap items-center gap-2">
					<span
						class="rounded-full px-2 py-0.5 text-[10px] font-medium {detailBadge.className}"
					>
						{detailBadge.label}（{detail.status}）
					</span>
					<button
						type="button"
						class="rounded-md border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-600 hover:bg-slate-50"
						onclick={closeDetail}
					>
						关闭详情
					</button>
				</div>
			</header>

			<dl class="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2 xl:grid-cols-3">
				<div class="min-w-0">
					<dt class="text-[10px] text-slate-400">摘要 / 结果说明</dt>
					<dd class="break-words text-slate-700">{versionStatusMessage(detail)}</dd>
				</div>
				<div class="min-w-0">
					<dt class="text-[10px] text-slate-400">已配置密钥键名（不回显值）</dt>
					<dd class="break-all font-mono text-[11px] text-slate-700">
						{detail.secret_keys.length > 0 ? detail.secret_keys.join(', ') : '无'}
					</dd>
				</div>
				<div class="min-w-0">
					<dt class="text-[10px] text-slate-400">记录时间</dt>
					<dd class="font-mono text-[11px] text-slate-700">
						创建 {formatTimestamp(detail.created_at)} / 更新 {formatTimestamp(detail.updated_at)}
					</dd>
				</div>
				<div class="min-w-0 sm:col-span-2 xl:col-span-3">
					<dt class="text-[10px] text-slate-400">生成文件（{detail.files.length} 个）</dt>
					<dd>
						{#if detail.files.length === 0}
							<span class="text-[11px] text-slate-500">无记录</span>
						{:else}
							<ul class="mt-1 space-y-1">
								{#each detail.files as file (file.path)}
									<li class="break-all font-mono text-[10px] text-slate-600">
										<span class="text-slate-800">{file.path}</span>
										<span class="ml-1 text-slate-400">sha256={file.sha256}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</dd>
				</div>
			</dl>

			<SettingsDiff diff={detail.diff} title="版本差异（相对其上一已应用版本）" />

			{#if detail.config_toml}
				<details class="min-w-0 rounded-md border border-slate-200 bg-white p-2.5">
					<summary class="cursor-pointer text-xs font-medium text-slate-700">
						脱敏配置快照（config_toml，已去除所有 secret 值）
					</summary>
					<pre
						class="mt-2 max-h-80 min-w-0 overflow-auto whitespace-pre-wrap break-words rounded bg-slate-50 p-2 font-mono text-[11px] text-slate-700">{detail.config_toml}</pre>
				</details>
			{:else}
				<p class="text-[11px] text-slate-500">
					该版本没有配置快照（可能创建于配置管理接入之前），不可用于回滚。
				</p>
			{/if}
		</section>
	{/if}

	{#if loading && versions.length === 0}
		<div class="space-y-2" aria-busy="true">
			{#each [0, 1, 2] as slot (slot)}
				<div class="h-16 animate-pulse rounded-md border border-slate-200 bg-slate-50"></div>
			{/each}
			<p class="text-xs text-slate-500">正在加载配置版本…</p>
		</div>
	{:else if error && versions.length === 0}
		<div class="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800" role="alert">
			<p class="break-words">版本历史加载失败：{error}</p>
			<button
				type="button"
				class="mt-2 rounded-md border border-red-300 bg-white px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-100"
				onclick={() => void onRefresh()}
			>
				重试
			</button>
		</div>
	{:else if versions.length === 0}
		<p class="rounded-md border border-slate-200 bg-slate-50 px-3 py-4 text-center text-xs text-slate-500">
			暂无配置版本记录；保存草稿并执行“应用”后会生成第一个版本。
		</p>
	{:else}
		{#if error}
			<p class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
				{error}
			</p>
		{/if}
		<ul class="space-y-2">
			{#each versions as item (item.id)}
				{@const badge = versionStatusMeta(item.status)}
				{@const rollbackable =
					(item.status === 'applied' || item.status === 'superseded') && canManage}
				<li class="min-w-0 rounded-md border border-slate-200 p-2.5">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0">
							<div class="flex flex-wrap items-center gap-1.5">
								<span class="font-mono text-sm font-semibold text-slate-900">
									v{item.version}
								</span>
								<span
									class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {badge.className}"
									title={item.status}
								>
									{badge.label}（{item.status}）
								</span>
								{#if item.source_version != null}
									<span class="rounded-full bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 ring-1 ring-sky-200">
										回滚来源 v{item.source_version}
									</span>
								{/if}
							</div>
							<p class="mt-1 break-words text-[11px] text-slate-500">
								{formatTimestamp(item.created_at)} · {versionActorLabel(item)} · 差异
								{diffChangeSummary(item.diff)} · 文件 {item.files.length} 个
							</p>
							{#if item.status_message}
								<p
									class="mt-1 break-words text-[11px] {item.status === 'rejected'
										? 'text-red-700'
										: 'text-slate-600'}"
								>
									{item.status_message}
								</p>
							{/if}
						</div>
						<div class="flex shrink-0 flex-wrap items-center gap-1.5">
							<button
								type="button"
								class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 transition-colors hover:bg-slate-50"
								onclick={() => void openDetail(item.version)}
							>
								查看详情
							</button>
							{#if rollbackable}
								<button
									type="button"
									class="rounded-md border border-amber-300 bg-white px-2 py-1 text-[11px] font-medium text-amber-700 transition-colors hover:bg-amber-50 disabled:opacity-50"
									onclick={() => requestRollback(item.version)}
									disabled={rollbackBusy || busy}
								>
									回滚到此版本…
								</button>
							{:else}
								<span class="text-[10px] text-slate-400" title="仅 applied/superseded 版本可回滚">
									不可回滚
								</span>
							{/if}
						</div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</section>
