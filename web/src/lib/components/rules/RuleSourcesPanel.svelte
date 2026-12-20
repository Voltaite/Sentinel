<script lang="ts">
	import type { RuleSource } from '$lib/api/client';
	import {
		sourceDescription,
		sourceFormatLabel,
		sourceLicenseLabel,
		sourceStatusMeta
	} from '$lib/rules/format';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	let { sources }: { sources: RuleSource[] } = $props();
</script>

<section class="panel min-w-0 overflow-hidden">
	<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">规则源状态</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				来源 GET /api/v1/rules/sources · 源类型取自 format 字段（rules / tar.gz / feodo-csv / ip-list）· 许可按源名标注（ET Open 混合、SSLBL cert 为 CC0-1.0、URLhaus/ThreatFox 按 abuse.ch Terms of Use、IPsum 为 Unlicense）
			</p>
		</div>
		<span class="shrink-0 text-[12px] text-ink-3">共 <span class="num text-ink-2">{formatNumber(sources.length)}</span> 个源</span>
	</header>

	{#if sources.length === 0}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			暂无配置的规则源
		</div>
	{:else}
		<div class="overflow-hidden border-t border-line">
			<div
				class="hidden h-8 border-b border-line bg-sunken px-3 text-[12px] font-medium text-ink-3 lg:grid lg:grid-cols-[minmax(0,1.35fr)_58px_78px_64px_140px_112px_minmax(0,1.1fr)] lg:items-center lg:gap-2"
				aria-hidden="true"
			>
				<span>源名 / URL</span>
				<span>启用</span>
				<span>状态</span>
				<span class="text-right">规则数</span>
				<span>最近成功</span>
				<span>连续失败 / 重试</span>
				<span>消息</span>
			</div>
			<ul class="divide-y divide-line">
				{#each sources as source (source.name)}
					{@const badge = sourceStatusMeta(source.status)}
					{@const description = sourceDescription(source.name)}
					<li
						class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-[12px] transition-colors duration-150 hover:bg-row-hover lg:min-h-10 lg:grid-cols-[minmax(0,1.35fr)_58px_78px_64px_140px_112px_minmax(0,1.1fr)] lg:items-start lg:gap-2"
					>
						<div class="col-span-2 min-w-0 lg:col-span-1">
							<span class="block text-[11px] text-ink-3 lg:hidden">源名 / URL</span>
							<span class="font-medium text-ink">{source.name}</span>
							{#if description}
								<span
									class="mt-0.5 block break-words text-[11px] leading-snug text-ink-3"
									data-rule-source-description
								>
									{description}
								</span>
							{/if}
							<span class="num mt-0.5 block break-all text-[11px] text-ink-3">{source.url}</span>
							<span class="mt-0.5 block break-words text-[11px] text-ink-3">
								源类型：{sourceFormatLabel(source.format)}
							</span>
							<span class="mt-0.5 block break-words text-[11px] text-ink-3">
								许可：{sourceLicenseLabel(source.name)}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 lg:hidden">启用</span>
							<span
								class="badge {source.enabled
									? 'border-ok-line bg-ok-bg text-ok'
									: 'border-line bg-sunken text-ink-3'}"
							>
								{source.enabled ? '已启用' : '已禁用'}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 lg:hidden">状态</span>
							<span
								class="badge {badge.className} {source.status === 'needs_auth_key'
									? 'h-auto min-h-[20px] max-w-full whitespace-normal py-0.5 text-center text-[11px] leading-[14px]'
									: ''}"
								title={source.status}
								data-source-status={source.status}
							>
								{badge.label}
							</span>
						</div>
						<div class="min-w-0 lg:text-right">
							<span class="block text-[11px] text-ink-3 lg:hidden">规则数</span>
							<span class="num text-ink-2">{formatNumber(source.rules)}</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 lg:hidden">最近成功</span>
							<span class="num break-words text-[11px] text-ink-2">
								{source.last_success ? formatTimestamp(source.last_success) : '—'}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[11px] text-ink-3 lg:hidden">连续失败 / 重试</span>
							<span
								class="num {source.consecutive_failures > 0 ? 'text-danger' : 'text-ink-2'}"
							>
								{source.consecutive_failures} 次
							</span>
							{#if source.next_retry}
								<span class="num mt-0.5 block text-[11px] text-ink-3">
									重试 {formatTimestamp(source.next_retry)}
								</span>
							{/if}
						</div>
						<div class="col-span-2 min-w-0 break-words text-[12px] text-ink-2 lg:col-span-1">
							<span class="block text-[11px] text-ink-3 lg:hidden">消息</span>
							{#if source.message}
								{source.message}
							{:else if source.status === 'needs_auth_key'}
								此源 URL 含 <code class="num">{'{auth_key}'}</code> 占位符：请在“设置 → 规则调度”
								的“规则源 Auth-Key”填写并应用，重启 sentinel serve 后生效。
							{:else}
								—
							{/if}
						</div>
					</li>
				{/each}
			</ul>
		</div>
	{/if}
</section>
