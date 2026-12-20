<script lang="ts">
	import { formatShanghaiShort, timelineTicks } from '$lib/overview/format';
	import type { OverviewWindowPreset } from '$lib/overview/window';

	interface Props {
		preset: OverviewWindowPreset;
		from?: string | null;
		to?: string | null;
	}

	let { preset, from = null, to = null }: Props = $props();

	let ticks = $derived(timelineTicks(preset));
</script>

<div class="mt-2 min-w-0" aria-hidden="true">
	<svg
		viewBox="0 0 1000 8"
		preserveAspectRatio="none"
		class="block h-2 w-full overflow-visible"
		focusable="false"
	>
		{#each ticks as tick, index (index)}
			<line
				x1={tick.position}
				x2={tick.position}
				y1={tick.major ? 0 : 4}
				y2={8}
				stroke={tick.major ? 'var(--color-line-strong)' : 'var(--color-line)'}
				stroke-width="1"
				vector-effect="non-scaling-stroke"
			/>
		{/each}
	</svg>
	<div class="mt-1 flex items-center justify-between gap-2 text-[11px] leading-snug text-ink-3">
		<span class="num">{from ? formatShanghaiShort(from) : '—'}</span>
		<span class="num">{to ? formatShanghaiShort(to) : '—'}</span>
	</div>
</div>
