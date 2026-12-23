<script lang="ts">
	import type { OverviewSignature } from '$lib/api/client';
	import { signatureLabel, signatureOriginal, signatureTitle } from '$lib/alerts/format';
	import { severityRowLabel } from '$lib/overview/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		items: OverviewSignature[];
		onSelect: (signatureId: number) => void;
	}

	let { items, onSelect }: Props = $props();

	const SEVERITY_DOT: Record<number, string> = {
		1: 'bg-sev1-signal',
		2: 'bg-sev2-signal',
		3: 'bg-sev3-signal',
		4: 'bg-sev4-signal'
	};

	function dotClass(severity: number): string {
		return SEVERITY_DOT[severity] ?? 'bg-sev4-signal';
	}
</script>

<section class="ov-panel h-full min-w-0 overflow-hidden" aria-label="高频规则签名">
	<header class="flex flex-wrap items-start justify-between gap-2 p-3 pb-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">高频规则签名</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				按命中次数 · 点击行按规则编号筛选
			</p>
		</div>
	</header>

	{#if items.length === 0}
		<div class="border-t border-line px-3 py-8 text-center text-[12px] text-ink-3">
			暂无签名命中
		</div>
	{:else}
		<ul class="divide-y divide-line border-t border-line">
			{#each items as item (item.signature_id)}
				<li>
					<button
						type="button"
						class="flex w-full min-w-0 items-start gap-2 px-3 py-2 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover"
						title="按规则编号 {item.signature_id} 筛选（所有模块同步刷新）"
						onclick={() => onSelect(item.signature_id)}
					>
						<span
							class="mt-1 h-1.5 w-1.5 shrink-0 rounded-full {dotClass(item.severity)}"
							aria-hidden="true"
						></span>
						<span class="sr-only">{severityRowLabel(item.severity)}级别</span>
						<span class="min-w-0 flex-1">
							<span
								class="block break-words text-ink"
								title={signatureTitle(item.signature, item.signature_zh)}
							>
								{signatureLabel(item.signature, item.signature_zh)}
							</span>
							{#if signatureOriginal(item.signature, item.signature_zh)}
								<span class="mt-0.5 block break-words text-[11px] leading-snug text-ink-3">
									{signatureOriginal(item.signature, item.signature_zh)}
								</span>
							{/if}
						</span>
						<span class="num shrink-0 text-ink">{formatNumber(item.count)}</span>
					</button>
				</li>
			{/each}
		</ul>
	{/if}
</section>
