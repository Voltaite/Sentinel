<script lang="ts">
	import { tick } from 'svelte';

	import type { AlertItem, AlertRelated } from '$lib/api/client';
	import {
		RELATED_GROUP_LIMIT,
		buildRelatedSummary,
		relatedExpandLabel,
		relatedSummaryNote,
		relatedVisibleCount,
		type RelatedGroupKey
	} from '$lib/alerts/related';
	import {
		severityBadge,
		signatureLabel,
		signatureTitle
	} from '$lib/alerts/format';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	interface Props {
		related: AlertRelated | null;
		loading: boolean;
		error: string | null;
		onOpenAlert: (alert: AlertItem) => void;
	}

	let { related, loading, error, onOpenAlert }: Props = $props();

	let relatedExpandedSteps = $state<Partial<Record<RelatedGroupKey, number>>>({});
	let relatedCollapsed = $state<Partial<Record<RelatedGroupKey, boolean>>>({});

	let relatedSummary = $derived(related ? buildRelatedSummary(related) : null);

	function severityBandClass(code: number): string {
		if (code === 1) return 'bg-sev1-signal';
		if (code === 2) return 'bg-sev2-signal';
		if (code === 3) return 'bg-sev3-signal';
		return 'bg-sev4-signal';
	}

	function toggleRelatedGroup(key: RelatedGroupKey): void {
		relatedCollapsed = { ...relatedCollapsed, [key]: !(relatedCollapsed[key] ?? false) };
	}

	async function expandRelatedGroup(key: RelatedGroupKey): Promise<void> {
		const group = relatedSummary?.groups.find((entry) => entry.key === key);
		const nextSteps = (relatedExpandedSteps[key] ?? 0) + 1;
		relatedExpandedSteps = {
			...relatedExpandedSteps,
			[key]: nextSteps
		};
		if (!group) return;
		const nextVisible = relatedVisibleCount(nextSteps, group.count);
		if (nextVisible >= group.count) {
			await tick();
			const rows = document
				.getElementById(`related-${group.domKey}-panel`)
				?.querySelectorAll<HTMLButtonElement>('ul li button');
			const last = rows?.[rows.length - 1];
			if (last) last.focus();
		}
	}
</script>

<!-- Related alerts -->
<section
	class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-related-section"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex items-center gap-1">
			<h3 class="text-[13px] leading-5 font-semibold text-ink">关联告警</h3>
			<InfoHint
				text={`关联按流、五元组、源地址、目标地址四组分别查询，同一告警可能同时属于多组，因此四组合计会大于去重后的条数；每组最多返回 ${RELATED_GROUP_LIMIT} 条，达到上限时标注结果已截断。默认每组展示前 3 条代表性记录，可逐批展开或收起分组。`}
				label="关联告警"
			/>
		</div>
		{#if relatedSummary}
			<span class="text-[11px] text-ink-3">
				窗口 ±{formatNumber(relatedSummary.windowSeconds)} 秒
				{#if relatedSummary.truncated}· 结果已截断{/if}
			</span>
		{/if}
	</div>
	{#if loading}
		<p class="text-[12px] text-ink-3">正在加载关联告警…</p>
	{:else if error}
		<p
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
		>
			{error}
		</p>
	{:else if relatedSummary}
		<div
			class="grid grid-cols-4 divide-x divide-line border border-line bg-sunken"
			data-testid="related-summary"
		>
			{#each relatedSummary.counts as entry (entry.key)}
				<div class="min-w-0 px-2 py-1.5" data-testid={`related-count-${entry.domKey}`}>
					<span class="block truncate text-[11px] leading-4 text-ink-3">{entry.shortLabel}</span>
					<span class="num block text-[15px] leading-5 font-semibold text-ink">
						{formatNumber(entry.count)}
					</span>
				</div>
			{/each}
		</div>
		{#if relatedSummary.total === 0}
			<p class="text-[12px] text-ink-3" data-testid="related-empty">窗口内未发现关联告警。</p>
		{:else}
			<p class="text-[11px] leading-4 text-ink-3" data-testid="related-summary-note">
				{relatedSummaryNote(relatedSummary)}
				{#if relatedSummary.truncated}
					· 结果已截断（每组最多 {RELATED_GROUP_LIMIT} 条）
				{/if}
			</p>
			<div class="space-y-2">
				{#each relatedSummary.groups as group (group.key)}
					{#if group.count > 0}
						{@const collapsed = relatedCollapsed[group.key] ?? false}
						{@const panelId = `related-${group.domKey}-panel`}
						{@const visible = relatedVisibleCount(
							relatedExpandedSteps[group.key] ?? 0,
							group.count
						)}
						{@const expandLabel = relatedExpandLabel(visible, group.count)}
						<div
							class="border border-line bg-surface"
							data-testid={`related-group-${group.domKey}`}
						>
							<button
								type="button"
								class="flex w-full min-w-0 items-start gap-2 px-2.5 py-2 text-left transition-colors duration-150 hover:bg-row-hover motion-reduce:transition-none"
								aria-expanded={!collapsed}
								aria-controls={panelId}
								onclick={() => toggleRelatedGroup(group.key)}
							>
								<span
									class="mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center text-ink-3"
									aria-hidden="true"
								>
									<svg
										viewBox="0 0 12 12"
										width="12"
										height="12"
										fill="none"
										stroke="currentColor"
										stroke-width="1.5"
										stroke-linecap="square"
										class={collapsed ? '' : 'rotate-90'}
									>
										<path d="M4 2l4 4-4 4" />
									</svg>
								</span>
								<span class="min-w-0 flex-1">
									<span class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
										<span class="text-[13px] leading-5 font-medium text-ink"
											>{group.label}</span
										>
										<span class="num text-[11px] leading-4 text-ink-3"
											>{formatNumber(group.count)} 条</span
										>
										{#if group.latestTs}
											<span class="num ml-auto text-[11px] leading-4 text-ink-3"
												>最近 {formatTimestamp(group.latestTs)}</span
											>
										{/if}
									</span>
									{#if group.primarySignature}
										<span class="mt-0.5 block truncate text-[11px] leading-4 text-ink-3">
											主要签名：{group.primarySignature.label}（{formatNumber(
												group.primarySignature.count
											)} 条）
										</span>
									{/if}
								</span>
							</button>
							<div id={panelId} hidden={collapsed}>
								{#if !collapsed}
									<ul class="divide-y divide-line border-t border-line">
										{#each group.items.slice(0, visible) as item, index (`${group.key}:${item.sensor_id}:${item.alert_id}:${item.ts}:${index}`)}
											<li class="relative">
												<span
													aria-hidden="true"
													class="absolute top-0 left-0 h-full w-[3px] {severityBandClass(
														item.severity
													)}"
												></span>
												<button
													type="button"
													class="flex w-full min-w-0 items-center gap-2 py-1.5 pr-2 pl-3 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover motion-reduce:transition-none"
													onclick={() => onOpenAlert(item)}
												>
													<span class="badge shrink-0 {severityBadge(item.severity).className}">
														{severityBadge(item.severity).label}
													</span>
													<span class="min-w-0 flex-1">
														<span
															class="block truncate text-ink"
															title={signatureTitle(item.signature, item.signature_zh)}
															>{signatureLabel(item.signature, item.signature_zh)}</span
														>
														<span
															class="num mt-0.5 block truncate text-[11px] text-ink-3 sm:hidden"
															>{formatTimestamp(item.ts)}</span
														>
													</span>
													<span class="num hidden shrink-0 text-[11px] text-ink-3 sm:inline"
														>{formatTimestamp(item.ts)}</span
													>
												</button>
											</li>
										{/each}
									</ul>
									{#if expandLabel}
										<div class="border-t border-line px-2.5 py-1.5">
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												onclick={() => expandRelatedGroup(group.key)}
											>
												{expandLabel}
											</button>
										</div>
									{/if}
								{/if}
							</div>
						</div>
					{/if}
				{/each}
			</div>
		{/if}
	{/if}
</section>
