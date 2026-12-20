<script lang="ts">
	import { formatShanghaiShort, timelineTicks } from '$lib/overview/format';
	import {
		buildTimelineBuckets,
		buildTimelineTicks,
		formatTimelineBucketAria,
		formatTimelineSummary,
		formatTimelineTooltip,
		timelineIsEmpty,
		TIMELINE_ALERT_BASELINE_Y,
		TIMELINE_TRAFFIC_BASELINE_Y,
		TIMELINE_VIEWBOX_HEIGHT,
		TIMELINE_VIEWBOX_WIDTH,
		type OverviewTimelineData,
		type TimelineBucket
	} from '$lib/overview/timeline';
	import type { OverviewWindowPreset } from '$lib/overview/window';

	interface Props {
		preset: OverviewWindowPreset;
		from?: string | null;
		to?: string | null;
		timeline?: OverviewTimelineData | null;
	}

	let { preset, from = null, to = null, timeline = null }: Props = $props();

	const SEVERITY_FILL: Record<1 | 2 | 3 | 4 | 'other', string> = {
		1: 'var(--color-sev1-signal)',
		2: 'var(--color-sev2-signal)',
		3: 'var(--color-sev3-signal)',
		4: 'var(--color-sev4-signal)',
		other: 'var(--color-ink-4)'
	};
	const TRAFFIC_FILL = 'var(--color-signal-cyan)';
	const LINE_FILL = 'var(--color-line)';
	const LINE_STRONG_FILL = 'var(--color-line-strong)';
	const PRESET_BUCKET_SECONDS: Record<OverviewWindowPreset, number> = {
		'1h': 300,
		'24h': 3600,
		'7d': 86400
	};

	let effectiveFrom = $derived(from ?? timeline?.from ?? null);
	let effectiveTo = $derived(to ?? timeline?.to ?? null);
	let bucketSeconds = $derived(
		typeof timeline?.bucketSeconds === 'number' ? timeline.bucketSeconds : PRESET_BUCKET_SECONDS[preset]
	);
	let buckets = $derived(
		buildTimelineBuckets(
			timeline?.alertsTrend ?? [],
			timeline?.trafficTrend ?? [],
			effectiveFrom,
			effectiveTo,
			bucketSeconds
		)
	);
	let isEmpty = $derived(timelineIsEmpty(buckets));
	let summary = $derived(formatTimelineSummary(buckets));
	let ticks = $derived.by(() => {
		const aligned = buildTimelineTicks(effectiveFrom, effectiveTo, bucketSeconds);
		return aligned.length > 0 ? aligned : timelineTicks(preset);
	});

	let activeIndex = $state<number | null>(null);
	let activeBucket = $derived(activeIndex !== null ? (buckets[activeIndex] ?? null) : null);
	let activeTooltip = $derived(activeBucket ? formatTimelineTooltip(activeBucket) : null);
	let activeCenterPct = $derived(
		activeBucket ? activeBucket.leftPct + activeBucket.widthPct / 2 : 0
	);

	$effect(() => {
		if (activeIndex !== null && activeIndex >= buckets.length) activeIndex = null;
	});

	function metric(value: number): string {
		return `${Math.round(value * 100) / 100}`;
	}

	function barGeometry(bucket: TimelineBucket): { x: number; width: number } {
		const rawX = (bucket.leftPct / 100) * TIMELINE_VIEWBOX_WIDTH;
		const rawWidth = (bucket.widthPct / 100) * TIMELINE_VIEWBOX_WIDTH;
		const inset = Math.min(0.4, rawWidth / 4);
		return {
			x: rawX + inset,
			width: Math.max(0.05, rawWidth - inset * 2)
		};
	}

	function activate(index: number): void {
		activeIndex = index;
	}

	function deactivate(index: number): void {
		if (activeIndex === index) activeIndex = null;
	}

	function handleBucketClick(index: number, target: HTMLButtonElement | null): void {
		activeIndex = index;
		if (target && typeof document !== 'undefined' && document.activeElement !== target) {
			target.focus({ preventScroll: true });
		}
	}

	function handleBucketMouseLeave(index: number, target: HTMLButtonElement | null): void {
		if (target && typeof document !== 'undefined' && document.activeElement === target) return;
		if (activeIndex === index) activeIndex = null;
	}

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape' && activeIndex !== null) {
			activeIndex = null;
		}
	}
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div
	class="relative mt-2 min-w-0"
	role="group"
	aria-label="时间分布"
	data-testid="overview-timeline"
	data-bucket-count={buckets.length}
	data-empty={isEmpty ? 'true' : 'false'}
>
	<div class="relative">
		<svg
			viewBox="0 0 {TIMELINE_VIEWBOX_WIDTH} {TIMELINE_VIEWBOX_HEIGHT}"
			preserveAspectRatio="none"
			class="pointer-events-none block h-10 w-full overflow-visible"
			focusable="false"
			aria-hidden="true"
		>
			{#if activeBucket}
				{@const activeBar = barGeometry(activeBucket)}
				<rect
					data-testid="overview-timeline-active-band"
					x={activeBar.x}
					y="0"
					width={activeBar.width}
					height={TIMELINE_VIEWBOX_HEIGHT}
					fill="var(--color-primary-tint)"
				/>
			{/if}

			<line
				data-testid="overview-timeline-alert-baseline"
				x1="0"
				x2={TIMELINE_VIEWBOX_WIDTH}
				y1={TIMELINE_ALERT_BASELINE_Y}
				y2={TIMELINE_ALERT_BASELINE_Y}
				stroke={LINE_FILL}
				stroke-width="1"
				vector-effect="non-scaling-stroke"
			/>
			<line
				data-testid="overview-timeline-traffic-baseline"
				x1="0"
				x2={TIMELINE_VIEWBOX_WIDTH}
				y1={TIMELINE_TRAFFIC_BASELINE_Y}
				y2={TIMELINE_TRAFFIC_BASELINE_Y}
				stroke={LINE_FILL}
				stroke-width="1"
				vector-effect="non-scaling-stroke"
			/>

			{#each ticks as tick (tick.position)}
				<line
					data-testid="overview-timeline-tick"
					data-major={tick.major ? 'true' : 'false'}
					x1={tick.position}
					x2={tick.position}
					y1={tick.major ? 32 : 36}
					y2={TIMELINE_VIEWBOX_HEIGHT}
					stroke={tick.major ? LINE_STRONG_FILL : LINE_FILL}
					stroke-width="1"
					vector-effect="non-scaling-stroke"
				/>
			{/each}

			{#each buckets as bucket (bucket.gridStartMs)}
				{@const bar = barGeometry(bucket)}
				<g
					data-testid="overview-timeline-alert-bar"
					data-bucket-index={bucket.index}
					data-total={bucket.alertTotal}
					data-height={metric(bucket.alertHeight)}
				>
					{#each bucket.alertSegments as segment (segment.severity)}
						<rect
							data-testid="overview-timeline-alert-segment"
							data-severity={segment.severity}
							data-height={metric(segment.height)}
							x={bar.x}
							y={segment.y}
							width={bar.width}
							height={segment.height}
							fill={SEVERITY_FILL[segment.severity]}
						/>
					{/each}
				</g>
			{/each}

			{#each buckets as bucket (bucket.gridStartMs)}
				{@const bar = barGeometry(bucket)}
				<rect
					data-testid="overview-timeline-traffic-bar"
					data-bucket-index={bucket.index}
					data-flows={bucket.flows}
					data-bytes={bucket.bytes}
					data-height={metric(bucket.trafficHeight)}
					x={bar.x}
					y={TIMELINE_TRAFFIC_BASELINE_Y - bucket.trafficHeight}
					width={bar.width}
					height={bucket.trafficHeight}
					fill={TRAFFIC_FILL}
				/>
			{/each}
		</svg>

		{#each buckets as bucket (bucket.gridStartMs)}
			<button
				type="button"
				class="absolute top-0 h-10 cursor-default border-0 bg-transparent p-0 transition-colors motion-reduce:transition-none focus-visible:-outline-offset-2 focus-visible:bg-primary-tint/30 focus-visible:outline-primary"
				style="left: {bucket.leftPct}%; width: {bucket.widthPct}%"
				data-testid="overview-timeline-bucket"
				data-bucket-index={bucket.index}
				aria-label={formatTimelineBucketAria(bucket)}
				aria-describedby={activeIndex === bucket.index
					? 'overview-timeline-tooltip'
					: undefined}
				onmouseenter={() => activate(bucket.index)}
				onmouseleave={(event) => handleBucketMouseLeave(bucket.index, event.currentTarget)}
				onclick={(event) => handleBucketClick(bucket.index, event.currentTarget)}
				onfocus={() => activate(bucket.index)}
				onblur={() => deactivate(bucket.index)}
			></button>
		{/each}

	</div>

	<div class="mt-1 flex items-center justify-between gap-2 text-[11px] leading-snug text-ink-3">
		<span class="num">{effectiveFrom ? formatShanghaiShort(effectiveFrom) : '—'}</span>
		<span class="num">{effectiveTo ? formatShanghaiShort(effectiveTo) : '—'}</span>
	</div>
	{#if activeBucket && activeTooltip}
		<div
			class="pointer-events-none absolute inset-x-0 top-full z-20 mt-1 print:hidden"
		>
			<div
				id="overview-timeline-tooltip"
				role="tooltip"
				data-testid="overview-timeline-tooltip"
				class="pointer-events-none absolute top-0 w-[min(18rem,100%)] max-w-full border border-line-strong bg-surface px-2 py-1.5 text-[11.5px] leading-snug break-words text-ink"
				style="left: clamp(0%, calc({activeCenterPct}% - 9rem), calc(100% - 18rem))"
			>
				<div class="num text-ink-3">{activeTooltip.range}</div>
				<div class="mt-1">
					告警总数：
					<strong class="num font-semibold text-ink">{activeTooltip.alertTotalLabel}</strong>
				</div>
				<ul class="mt-0.5 space-y-0.5">
					{#each activeTooltip.severities as row (row.severity)}
						<li class="flex items-center gap-1.5">
							<span
								class="h-1.5 w-1.5 shrink-0 rounded-full"
								style="background-color: {SEVERITY_FILL[row.severity]}"
								aria-hidden="true"
							></span>
							<span>{row.label} sev{row.severity}：</span>
							<span class="num font-medium text-ink">{row.countLabel}</span>
						</li>
					{/each}
					{#if activeTooltip.other}
						<li class="flex items-center gap-1.5">
							<span
								class="h-1.5 w-1.5 shrink-0 rounded-full"
								style="background-color: {SEVERITY_FILL.other}"
								aria-hidden="true"
							></span>
							<span>{activeTooltip.other.label}：</span>
							<span class="num font-medium text-ink">{activeTooltip.other.countLabel}</span>
						</li>
					{/if}
				</ul>
				<div class="mt-1">
					流量：
					<strong class="num font-semibold text-ink">{activeTooltip.bytesLabel}</strong>
					（<span class="num">{activeTooltip.flowsLabel}</span> 条流）
				</div>
			</div>
		</div>
	{/if}
	<span class="sr-only" data-testid="overview-timeline-summary">{summary}</span>
</div>
