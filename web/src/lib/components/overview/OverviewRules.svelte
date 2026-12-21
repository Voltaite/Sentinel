<script lang="ts">
	import { resolve } from '$app/paths';

	import type { RulesStatus } from '$lib/api/client';
	import { formatDashboardTime } from '$lib/dashboard/format';
	import { displayRuleMessage, sourceDisplayName, sourceStatusMeta } from '$lib/rules/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		status: RulesStatus | null;
		loading: boolean;
		error: string | null;
		onRetry: () => void;
	}

	let { status, loading, error, onRetry }: Props = $props();

	const SOURCE_LED: Record<string, string> = {
		success: 'bg-ok',
		'not-modified': 'bg-primary',
		cached: 'bg-warn',
		needs_auth_key: 'bg-warn',
		failed: 'bg-danger',
		disabled: 'bg-line-strong',
		unknown: 'bg-line-strong'
	};

	function sourceDotClass(state: string): string {
		return SOURCE_LED[state] ?? 'bg-line-strong';
	}
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="规则与规则源">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">规则与规则源</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">当前规则版本、更新与各规则源状态</p>
		</div>
		<a href={resolve('/rules')} class="shrink-0 text-[12px] leading-snug text-link hover:text-link-hover hover:underline">
			规则页
		</a>
	</header>

	{#if error}
		<div
			class="mt-3 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-2.5 text-[12px] text-danger"
			role="alert"
		>
			<p class="font-medium">规则状态加载失败</p>
			<p class="mt-1 break-words">{error}</p>
			<button type="button" class="btn btn-sm btn-secondary mt-2" onclick={onRetry}>
				重试
			</button>
		</div>
	{:else if loading && !status}
		<div class="mt-3 space-y-2" aria-busy="true">
			<div class="h-4 w-2/3 animate-pulse bg-sunken"></div>
			<div class="h-4 w-1/2 animate-pulse bg-sunken"></div>
			<div class="h-4 w-3/4 animate-pulse bg-sunken"></div>
			<p class="text-[12px] text-ink-3">正在加载规则状态…</p>
		</div>
	{:else if status}
		<dl class="mt-3 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[12px] leading-snug">
			<div class="min-w-0">
				<dt class="text-[11px] text-ink-3">当前版本</dt>
				<dd class="num mt-0.5 break-all text-ink">
					{status.current_version?.trim() || '尚未加载规则'}
				</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[11px] text-ink-3">规则数</dt>
				<dd class="num mt-0.5 text-ink">{formatNumber(status.rules)}</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[11px] text-ink-3">最近更新</dt>
				<dd class="num mt-0.5 text-ink">
					{status.last_update?.at ? formatDashboardTime(status.last_update.at) : '—'}
				</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[11px] text-ink-3">连续失败</dt>
				<dd class="num mt-0.5 {status.consecutive_failures > 0 ? 'text-danger' : 'text-ink'}">
					{formatNumber(status.consecutive_failures)}
				</dd>
			</div>
			<div class="col-span-2 min-w-0">
				<dt class="text-[11px] text-ink-3">下次调度</dt>
				<dd class="num mt-0.5 text-ink">
					{#if status.next_scheduled}
						{formatDashboardTime(status.next_scheduled)}
					{:else if status.enabled}
						—
					{:else}
						未启用
					{/if}
					{#if status.next_retry}
						<span class="ml-2 text-warn">
							失败重试 {formatDashboardTime(status.next_retry)}
						</span>
					{/if}
				</dd>
			</div>
		</dl>

		{#if status.last_error}
			<p
				class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2 py-1 text-[11px] leading-snug text-warn"
				role="status"
			>
				最近错误：{displayRuleMessage(status.last_error)}
			</p>
		{/if}

		<div class="mt-3 border-t border-line pt-2">
			<p class="text-[11px] leading-snug text-ink-3">规则源</p>
			{#if status.sources.length === 0}
				<p class="mt-2 text-[12px] text-ink-3">尚未配置规则源</p>
			{:else}
				<ul class="mt-1.5 space-y-1.5">
					{#each status.sources as source (source.name)}
						{@const meta = sourceStatusMeta(source.status)}
						<li class="flex min-w-0 items-start gap-2 text-[12px] leading-snug">
							<span
								class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full {sourceDotClass(source.status)}"
								aria-hidden="true"
							></span>
							<span class="min-w-0 flex-1">
								<span class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
									<span class="num truncate text-ink">{sourceDisplayName(source.name)}</span>
									<span class="badge {meta.className}">{meta.label}</span>
								</span>
								<span class="mt-0.5 block text-[11px] text-ink-3">
									规则 {formatNumber(source.rules)}
									{#if source.last_success}
										· 最近成功 {formatDashboardTime(source.last_success)}
									{/if}
									{#if source.consecutive_failures > 0}
										· 连续失败 {formatNumber(source.consecutive_failures)}
									{/if}
								</span>
							</span>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{:else}
		<p class="mt-3 text-[12px] text-ink-3">尚未加载规则</p>
	{/if}
</section>
