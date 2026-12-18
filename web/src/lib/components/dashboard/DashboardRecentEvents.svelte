<script lang="ts">
	import type { RecentEvent } from '$lib/api/client';
	import { eventTypeLabel, severityBadge, signatureLabel } from '$lib/alerts/format';
	import { formatDashboardTime, formatHostPort } from '$lib/dashboard/format';

	interface Props {
		events: RecentEvent[];
		onOpenAlert: (alertId: string) => void;
	}

	let { events, onOpenAlert }: Props = $props();
</script>

<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">最近事件</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				最新 20 条匹配告警 · 点击在 /alerts 打开详情（alert_id 深链）
			</p>
		</div>
		<span class="text-[11px] text-slate-400">共 {events.length} 条</span>
	</header>

	{#if events.length > 0}
		<div class="overflow-hidden border-t border-slate-200">
			<div
				class="hidden border-b border-slate-100 bg-slate-50 px-3 py-1.5 text-[10px] font-medium uppercase tracking-wide text-slate-500 lg:grid lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_88px_52px_148px_140px] lg:items-center lg:gap-2"
				aria-hidden="true"
			>
				<span>规则描述</span>
				<span>来源</span>
				<span>目标</span>
				<span>类型</span>
				<span>级别</span>
				<span>时间</span>
				<span>ID</span>
			</div>
			<ul class="divide-y divide-slate-100">
				{#each events as event (`${event.alert_id}:${event.ts}`)}
					<li>
						<button
							type="button"
							class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-2 text-left text-xs transition-colors hover:bg-slate-50 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_88px_52px_148px_140px] lg:items-center lg:gap-2"
							onclick={() => onOpenAlert(event.alert_id)}
						>
							<span class="col-span-2 min-w-0 lg:col-span-1">
								<span class="block text-[10px] text-slate-400 lg:hidden">规则描述</span>
								<span class="break-words text-slate-900">
									{signatureLabel(event.signature, event.signature_zh)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[10px] text-slate-400 lg:hidden">来源</span>
								<span class="break-all font-mono text-[11px] text-slate-600">
									{formatHostPort(event.src_ip, event.src_port)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[10px] text-slate-400 lg:hidden">目标</span>
								<span class="break-all font-mono text-[11px] text-slate-600">
									{formatHostPort(event.dst_ip, event.dst_port)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[10px] text-slate-400 lg:hidden">类型</span>
								<span class="block break-words text-[11px] text-slate-700">
									{eventTypeLabel(event.event_type)}
								</span>
							</span>
							<span>
								<span class="block text-[10px] text-slate-400 lg:hidden">级别</span>
								<span
									class="inline-block rounded-full px-1.5 py-0.5 text-[10px] font-medium {severityBadge(
										event.severity
									).className}"
								>
									{severityBadge(event.severity).label}
								</span>
							</span>
							<span class="font-mono text-[10px] text-slate-500">
								<span class="block text-slate-400 lg:hidden">时间</span>
								{formatDashboardTime(event.ts)}
							</span>
							<span class="col-span-2 min-w-0 lg:col-span-1">
								<span class="block text-[10px] text-slate-400 lg:hidden">ID</span>
								<span class="break-all font-mono text-[10px] text-slate-500">
									{event.alert_id}
								</span>
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<div class="border-t border-slate-100 px-3 py-8 text-center text-xs text-slate-500">
			当前窗口暂无最近事件
		</div>
	{/if}
</section>
