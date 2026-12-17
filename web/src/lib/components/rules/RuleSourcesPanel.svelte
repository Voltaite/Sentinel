<script lang="ts">
	import type { RuleSource } from '$lib/api/client';
	import { sourceLicenseLabel, sourceStatusMeta } from '$lib/rules/format';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	let { sources }: { sources: RuleSource[] } = $props();
</script>

<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">规则源状态</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				来源 GET /api/v1/rules/sources · 源类型：后端暂未提供（仅 name / url / enabled 等字段）· 许可按源名标注（ET Open 混合、URLhaus 按 abuse.ch Terms of Use）
			</p>
		</div>
		<span class="text-[11px] text-slate-400">共 {formatNumber(sources.length)} 个源</span>
	</header>

	{#if sources.length === 0}
		<div class="border-t border-slate-100 px-3 py-8 text-center text-xs text-slate-500">
			暂无配置的规则源
		</div>
	{:else}
		<div class="overflow-hidden border-t border-slate-200">
			<div
				class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 lg:grid lg:grid-cols-[minmax(0,1.35fr)_58px_78px_64px_140px_112px_minmax(0,1.1fr)] lg:items-center lg:gap-2"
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
			<ul class="divide-y divide-slate-100">
				{#each sources as source (source.name)}
					{@const badge = sourceStatusMeta(source.status)}
					<li
						class="grid min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-xs lg:grid-cols-[minmax(0,1.35fr)_58px_78px_64px_140px_112px_minmax(0,1.1fr)] lg:items-start lg:gap-2"
					>
						<div class="col-span-2 min-w-0 lg:col-span-1">
							<span class="block text-[10px] text-slate-400 lg:hidden">源名 / URL</span>
							<span class="font-medium text-slate-800">{source.name}</span>
							<span class="mt-0.5 block break-all text-[11px] text-slate-400">{source.url}</span>
							<span class="mt-0.5 block break-words text-[10px] text-slate-500">
								许可：{sourceLicenseLabel(source.name)}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">启用</span>
							<span
								class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium ring-1 {source.enabled
									? 'bg-emerald-50 text-emerald-700 ring-emerald-200'
									: 'bg-slate-100 text-slate-600 ring-slate-200'}"
							>
								{source.enabled ? '已启用' : '已禁用'}
							</span>
						</div>
						<div class="min-w-0">
							<span class="block text-[10px] text-slate-400 lg:hidden">状态</span>
							<span
								class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {badge.className}"
								title={source.status}
							>
								{badge.label}
							</span>
						</div>
						<div class="min-w-0 lg:text-right">
							<span class="block text-[10px] text-slate-400 lg:hidden">规则数</span>
							<span class="font-mono tabular-nums text-slate-700">
								{formatNumber(source.rules)}
							</span>
						</div>
						<div class="min-w-0 lg:text-[11px] lg:text-slate-600">
							<span class="block text-[10px] text-slate-400 lg:hidden">最近成功</span>
							<span class="font-mono break-words">
								{source.last_success ? formatTimestamp(source.last_success) : '—'}
							</span>
						</div>
						<div class="min-w-0 lg:text-[11px]">
							<span class="block text-[10px] text-slate-400 lg:hidden">连续失败 / 重试</span>
							<span
								class="font-mono tabular-nums {source.consecutive_failures > 0
									? 'text-red-600'
									: 'text-slate-600'}"
							>
								{source.consecutive_failures} 次
							</span>
							{#if source.next_retry}
								<span class="mt-0.5 block font-mono text-[10px] text-slate-400">
									重试 {formatTimestamp(source.next_retry)}
								</span>
							{/if}
						</div>
						<div class="col-span-2 min-w-0 break-words text-[11px] text-slate-600 lg:col-span-1">
							<span class="block text-[10px] text-slate-400 lg:hidden">消息</span>
							{source.message ?? '—'}
						</div>
					</li>
				{/each}
			</ul>
		</div>
	{/if}
</section>
