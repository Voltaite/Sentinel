<script lang="ts">
	import type { ScreenAlert } from '$lib/screen/aggregate';
	import {
		formatBeijingShortTime,
		screenSignatureText,
		screenTypeLabel,
		severityText
	} from '$lib/screen/format';
	import { countryNameZh } from '$lib/geo/country';

	interface Props {
		alerts: ScreenAlert[];
		recentIds?: string[];
	}

	let { alerts, recentIds = [] }: Props = $props();

	function routeText(alert: ScreenAlert): { src: string; dst: string } {
		return {
			src: countryNameZh(alert.srcCountry),
			dst: countryNameZh(alert.dstCountry)
		};
	}
</script>

<section class="sc-panel sc-feed-panel" aria-label="实时攻击事件流">
	<div class="sc-panel-head">
		<h2 class="sc-panel-title">实时攻击事件流</h2>
		<span class="sc-panel-meta">最新 {alerts.length} 条</span>
	</div>
	{#if alerts.length === 0}
		<p class="sc-empty">暂无实时告警</p>
	{:else}
		<ul class="sc-feed-list">
			{#each alerts as alert (alert.id)}
				{@const route = routeText(alert)}
				<li
					class="sc-feed-row"
					class:sc-feed-row-new={recentIds.includes(alert.id)}
					title={screenSignatureText(alert)}
				>
					<span class="sc-feed-time">
						{alert.ts > 0 ? formatBeijingShortTime(alert.ts) : '--:--:--'}
					</span>
					<span class="sc-sev-tag" data-sev={alert.severity}>{severityText(alert.severity)}</span>
					<div class="sc-feed-main">
						<div class="sc-feed-route">
							{route.src}<i aria-hidden="true">→</i>{route.dst}
						</div>
						<div class="sc-feed-type">{screenTypeLabel(alert)}</div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</section>
