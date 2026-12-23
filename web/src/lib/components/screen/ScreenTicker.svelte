<script lang="ts">
	import type { ScreenAlert } from '$lib/screen/aggregate';
	import {
		formatBeijingClock,
		formatBeijingDate,
		formatBeijingShortTime,
		screenSignatureText,
		severityText
	} from '$lib/screen/format';
	import { countryNameZh } from '$lib/geo/country';

	interface Props {
		alerts: ScreenAlert[];
		nowMs: number;
		paused?: boolean;
		reducedMotion?: boolean;
	}

	let { alerts, nowMs, paused = false, reducedMotion = false }: Props = $props();

	let items = $derived(alerts.slice(0, 12));
	let durationSeconds = $derived(Math.max(28, items.length * 5));
	let dateText = $derived(nowMs > 0 ? formatBeijingDate(nowMs) : '----');
	let timeText = $derived(nowMs > 0 ? formatBeijingClock(nowMs) : '--:--:--');
</script>

{#snippet tickerGroup(hidden: boolean)}
	<div class="sc-ticker-group" aria-hidden={hidden ? 'true' : undefined}>
		{#each items as alert (alert.id)}
			<span class="sc-ticker-item" data-sev={alert.severity}>
				<span class="sc-ticker-sev">{severityText(alert.severity)}</span>
				<span class="sc-ticker-route">
					{countryNameZh(alert.srcCountry)}<i aria-hidden="true">→</i>{countryNameZh(
						alert.dstCountry
					)}
				</span>
				<span class="sc-ticker-sig">{screenSignatureText(alert)}</span>
				{#if alert.ts > 0}
					<span class="sc-ticker-time">{formatBeijingShortTime(alert.ts)}</span>
				{/if}
			</span>
		{/each}
	</div>
{/snippet}

<footer class="sc-footer">
	<span class="sc-ticker-tag">实时告警</span>
	<div class="sc-ticker">
		{#if items.length === 0}
			<div class="sc-ticker-track" data-static="true">
				<div class="sc-ticker-group">
					<span class="sc-ticker-item">暂无告警</span>
				</div>
			</div>
		{:else}
			<div
				class="sc-ticker-track"
				data-paused={paused ? 'true' : undefined}
				data-static={reducedMotion ? 'true' : undefined}
				style={`--sc-ticker-duration: ${durationSeconds}s`}
			>
				{@render tickerGroup(false)}
				{#if !reducedMotion}
					{@render tickerGroup(true)}
				{/if}
			</div>
		{/if}
	</div>
	<div class="sc-footer-clock" aria-label="北京时间">
		<span>北京时间</span>
		<span class="sc-num">{dateText}</span>
		<span class="sc-footer-clock-time">{timeText}</span>
	</div>
</footer>
