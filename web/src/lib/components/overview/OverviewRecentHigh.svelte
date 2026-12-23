<script lang="ts">
	import { resolve } from '$app/paths';

	import type { RecentEvent } from '$lib/api/client';
	import {
		eventTypeLabel,
		severityBadge,
		signatureLabel,
		signatureOriginal,
		signatureTitle,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { formatHostPort } from '$lib/dashboard/format';
	import { formatShanghaiClock } from '$lib/overview/format';
	import { formatNumber, formatShanghai } from '$lib/utils/format';

	interface Props {
		events: RecentEvent[];
		onOpenAlert: (alertId: string) => void;
	}

	let { events, onOpenAlert }: Props = $props();
	const alertsHref = resolve('/alerts');
	const XL_GRID =
		'xl:grid-cols-[92px_44px_minmax(0,1.6fr)_minmax(0,1.3fr)_86px_70px] xl:items-center xl:gap-2';
</script>

<section class="ov-panel flex h-full min-w-0 flex-col overflow-hidden" aria-label="最近告警">
	<header class="flex flex-wrap items-start justify-between gap-2 p-3 pb-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">最近告警</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				严重级别 · 最新 {formatNumber(events.length)} 条 · 北京时间（UTC+8）
			</p>
		</div>
		<a href={alertsHref} class="shrink-0 text-[12px] leading-snug text-link hover:text-link-hover hover:underline">
			查看告警处置
		</a>
	</header>

	{#if events.length === 0}
		<div
			class="flex flex-1 flex-col items-center justify-center gap-3 border-t border-line px-3 py-6 text-center text-[12px] text-ink-3"
		>
			<span>窗口内没有告警</span>
			<a href={alertsHref} class="btn btn-sm btn-secondary">前往告警页</a>
		</div>
	{:else}
		<div class="min-h-0 flex-1 overflow-x-auto border-t border-line">
			<div
				class="hidden h-8 border-b border-line bg-sunken px-3 text-[12px] font-medium text-ink-3 xl:grid {XL_GRID}"
				aria-hidden="true"
			>
				<span>时间</span>
				<span>级别</span>
				<span>规则签名</span>
				<span>源 → 目标:端口</span>
				<span>类型</span>
				<span>状态</span>
			</div>
			<ul class="divide-y divide-line">
				{#each events as event (`${event.alert_id}:${event.ts}`)}
					<li>
						<button
							type="button"
							class="grid w-full min-w-0 grid-cols-2 gap-x-3 gap-y-1 px-3 py-2 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover xl:min-h-[36px] {XL_GRID} xl:py-1"
							title="打开告警详情（{event.alert_id}）"
							onclick={() => onOpenAlert(event.alert_id)}
						>
							<span class="num text-[11px] text-ink-3 xl:whitespace-nowrap" title={formatShanghai(event.ts)}>
								<span class="block font-sans text-[11px] xl:hidden">时间</span>
								{formatShanghaiClock(event.ts)}
							</span>
							<span>
								<span class="block text-[11px] text-ink-3 xl:hidden">级别</span>
								<span class="badge {severityBadge(event.severity).className}">
									{severityBadge(event.severity).label}
								</span>
							</span>
							<span class="col-span-2 min-w-0 xl:col-span-1">
								<span class="block text-[11px] text-ink-3 xl:hidden">规则签名</span>
								<span
									class="block truncate text-ink"
									title={signatureTitle(event.signature, event.signature_zh)}
								>
									{signatureLabel(event.signature, event.signature_zh)}
								</span>
								{#if signatureOriginal(event.signature, event.signature_zh)}
									<span class="block truncate text-[11px] text-ink-3">
										{signatureOriginal(event.signature, event.signature_zh)}
									</span>
								{/if}
							</span>
							<span class="col-span-2 min-w-0 xl:col-span-1">
								<span class="block text-[11px] text-ink-3 xl:hidden">源 → 目标</span>
								<span
									class="num block truncate text-[11px] text-ink-2"
									title="{formatHostPort(event.src_ip, event.src_port)} → {formatHostPort(
										event.dst_ip,
										event.dst_port
									)}"
								>
									{formatHostPort(event.src_ip, event.src_port)} → {formatHostPort(
										event.dst_ip,
										event.dst_port
									)}
								</span>
							</span>
							<span class="min-w-0">
								<span class="block text-[11px] text-ink-3 xl:hidden">类型</span>
								<span class="block truncate text-ink-2">
									{eventTypeLabel(event.event_type)}
								</span>
							</span>
							<span class="inline-flex items-center gap-1.5 text-ink-2">
								<span
									class="h-1.5 w-1.5 shrink-0 rounded-full {triageStatusMeta(event.status).className}"
									aria-hidden="true"
								></span>
								<span class="block text-[11px] text-ink-3 xl:hidden">状态</span>
								{triageStatusMeta(event.status).label}
							</span>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{/if}
</section>
