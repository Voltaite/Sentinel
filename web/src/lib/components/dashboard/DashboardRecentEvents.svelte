<script lang="ts">
	import type { RecentEvent } from '$lib/api/client';
	import {
		eventTypeLabel,
		severityBadge,
		signatureLabel,
		signatureTitle
	} from '$lib/alerts/format';
	import { formatDashboardTime, formatHostPort } from '$lib/dashboard/format';

	interface Props {
		events: RecentEvent[];
		onOpenAlert: (alertId: string) => void;
	}

	let { events, onOpenAlert }: Props = $props();
</script>

<section class="panel min-w-0 overflow-hidden">
	<header class="flex flex-wrap items-start justify-between gap-2 px-3 pb-2 pt-3">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">最近事件</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				最新 20 条匹配告警 · 点击打开告警详情
			</p>
		</div>
		<span class="shrink-0 text-[12px] leading-snug text-ink-3">
			共 <span class="num text-ink-2">{events.length}</span> 条
		</span>
	</header>

	{#if events.length > 0}
		<div class="overflow-hidden border-t border-line">
			<div
				class="hidden h-8 border-b border-line bg-sunken px-3 text-[12px] font-medium text-ink-3 lg:grid lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_88px_52px_148px_140px] lg:items-center lg:gap-2"
				aria-hidden="true"
			>
				<span>规则描述</span>
				<span>来源</span>
				<span>目标</span>
				<span>类型</span>
				<span>级别</span>
				<span>时间</span>
				<span>告警 ID</span>
			</div>
			<ul class="divide-y divide-line">
				{#each events as event (`${event.alert_id}:${event.ts}`)}
					<li>
						<button
							type="button"
							class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1.5 px-3 py-1.5 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover lg:min-h-[34px] lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_88px_52px_148px_140px] lg:items-center lg:gap-2 lg:py-0"
							onclick={() => onOpenAlert(event.alert_id)}
						>
							<span class="col-span-2 min-w-0 lg:col-span-1">
								<span class="block text-[11px] text-ink-3 lg:hidden">规则描述</span>
								<span
									class="block truncate text-ink"
									title={signatureTitle(event.signature, event.signature_zh)}
								>
									{signatureLabel(event.signature, event.signature_zh)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[11px] text-ink-3 lg:hidden">来源</span>
								<span
									class="num block truncate text-[12px] text-ink-2"
									title={formatHostPort(event.src_ip, event.src_port)}
								>
									{formatHostPort(event.src_ip, event.src_port)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[11px] text-ink-3 lg:hidden">目标</span>
								<span
									class="num block truncate text-[12px] text-ink-2"
									title={formatHostPort(event.dst_ip, event.dst_port)}
								>
									{formatHostPort(event.dst_ip, event.dst_port)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[11px] text-ink-3 lg:hidden">类型</span>
								<span class="block break-words text-[12px] text-ink-2">
									{eventTypeLabel(event.event_type)}
								</span>
							</span>
							<span>
								<span class="block text-[11px] text-ink-3 lg:hidden">级别</span>
								<span class="badge {severityBadge(event.severity).className}">
									{severityBadge(event.severity).label}
								</span>
							</span>
							<span class="num text-[12px] text-ink-3 lg:whitespace-nowrap">
								<span class="block font-sans text-[11px] lg:hidden">时间</span>
								{formatDashboardTime(event.ts)}
							</span>
							<span class="col-span-2 min-w-0 lg:col-span-1">
								<span class="block text-[11px] text-ink-3 lg:hidden">告警 ID</span>
								<span class="num break-all text-[11px] text-ink-3">
									{event.alert_id}
								</span>
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			当前窗口暂无最近事件
		</div>
	{/if}
</section>
