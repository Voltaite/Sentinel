<script lang="ts">
	import { tick } from 'svelte';

	import type { AlertItem, AlertTimeline, TimelineEntry } from '$lib/api/client';
	import { formatFlowId, severityBadge } from '$lib/alerts/format';
	import { isFlowlessFlowId } from '$lib/alerts/flow';
	import { timelineExpandLabel, timelineVisibleCount } from '$lib/alerts/related';
	import {
		TIMELINE_NO_FLOW_NOTICE,
		TIMELINE_TRUNCATED_NOTICE,
		TIMELINE_WINDOW_OPTIONS,
		timelineEntryTimeLabel,
		timelineEntryTimeLines,
		timelineEntryView,
		timelineKindCounts,
		timelineMiniTicks,
		timelineWindowLabel,
		type TimelineMiniTick
	} from '$lib/alerts/timeline';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		detail: AlertItem;
		timeline: AlertTimeline | null;
		loading: boolean;
		error: string | null;
		windowSeconds: number;
		onWindowChange: (seconds: number) => void;
		onOpenAlert: (entry: TimelineEntry) => void;
		openingAlertId: string | null;
		openError: string | null;
	}

	let {
		detail,
		timeline,
		loading,
		error,
		windowSeconds,
		onWindowChange,
		onOpenAlert,
		openingAlertId,
		openError
	}: Props = $props();

	let expandedSteps = $state(0);
	let timelineListEl = $state<HTMLOListElement | null>(null);
	let lastTimeline: AlertTimeline | null = null;
	let visible = $derived(timeline ? timelineVisibleCount(expandedSteps, timeline.items.length) : 0);
	let kindCounts = $derived(timeline ? timelineKindCounts(timeline.items) : []);
	let miniTicks = $derived(
		timeline
			? timelineMiniTicks(timeline.items, detail.ts, windowSeconds, detail.alert_id)
			: []
	);

	$effect(() => {
		if (timeline && timeline !== lastTimeline) {
			lastTimeline = timeline;
			expandedSteps = 0;
		}
	});

	async function expandTimeline(): Promise<void> {
		expandedSteps += 1;
		if (!timeline) return;
		const nextVisible = timelineVisibleCount(expandedSteps, timeline.items.length);
		if (nextVisible >= timeline.items.length) {
			await tick();
			const entries = timelineListEl?.querySelectorAll<HTMLElement>('li');
			const last = entries?.[entries.length - 1];
			if (last) last.focus();
		}
	}

	function isCurrentAlert(entry: TimelineEntry): boolean {
		return entry.kind === 'alert' && entry.alert_id === detail.alert_id;
	}

	function miniTickClass(tick: TimelineMiniTick): string {
		if (tick.current) return 'top-[6px] h-[15px] w-[3px] bg-sev1-signal';
		if (tick.kind === 'http') return 'top-[9px] h-[9px] w-[2px] bg-ink-2';
		if (tick.kind === 'flow') return 'top-[9px] h-[9px] w-[2px] bg-ink-3';
		if (tick.kind === 'tls') return 'top-[9px] h-[9px] w-[2px] bg-ink-3';
		return 'top-[9px] h-[9px] w-[2px] bg-ink-4';
	}
</script>

<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-timeline-section"
>
	<div class="flex flex-wrap items-baseline justify-between gap-2">
		<div class="flex items-center gap-1">
			<h3 class="text-[13px] leading-5 font-semibold text-ink">时间线</h3>
		</div>
		<span class="num text-[11px] leading-4 text-ink-3">
			{#if isFlowlessFlowId(detail.flow_id)}
				无流记录
			{:else}
				流记录 {formatFlowId(detail.flow_id)} · 窗口 {timelineWindowLabel(windowSeconds)}
				{#if !loading && !error && timeline && timeline.truncated}· 结果已截断{/if}
			{/if}
		</span>
	</div>

	<div class="flex flex-wrap items-center justify-between gap-x-2 gap-y-1.5">
		{#if !isFlowlessFlowId(detail.flow_id)}
			<div class="flex flex-wrap items-center gap-1" role="group" aria-label="时间线窗口">
				{#each TIMELINE_WINDOW_OPTIONS as option (option.seconds)}
					<button
						type="button"
						class="btn btn-sm {windowSeconds === option.seconds
							? 'btn-primary'
							: 'btn-secondary'}"
						aria-pressed={windowSeconds === option.seconds}
						onclick={() => onWindowChange(option.seconds)}
					>
						{option.label}
					</button>
				{/each}
			</div>
		{/if}
		{#if !loading && !error && timeline && timeline.items.length > 0}
			<span class="num text-[11px] leading-[1.5] text-ink-3" data-testid="alert-timeline-counts">
				{kindCounts.map((item) => `${item.label} ${item.count}`).join(' · ')}
			</span>
		{/if}
	</div>

	{#if isFlowlessFlowId(detail.flow_id)}
		<p class="text-[12px] text-ink-3" data-testid="alert-timeline-no-flow">
			{TIMELINE_NO_FLOW_NOTICE}
		</p>
	{:else if loading}
		<p class="text-[12px] text-ink-3">正在加载时间线…</p>
	{:else if error}
		<p
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
		>
			{error}
		</p>
	{:else if timeline && timeline.items.length === 0}
		<p class="text-[12px] text-ink-3">该时间窗口内没有时间线事件。</p>
	{:else if timeline}
		{#if timeline.truncated}
			<p
				class="border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-1.5 text-[12px] text-warn"
				data-testid="alert-timeline-truncated"
			>
				{TIMELINE_TRUNCATED_NOTICE}
			</p>
		{/if}
		{#if openError}
			<p
				class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
				role="alert"
			>
				{openError}
			</p>
		{/if}
		<div class="mt-1" aria-hidden="true" data-testid="alert-timeline-mini">
			<div class="relative h-[26px]">
				<span class="absolute top-[13px] right-0 left-0 h-px bg-line-strong opacity-55"></span>
				{#each miniTicks as tick, index (`${tick.kind}:${index}`)}
					<span
						class="absolute {miniTickClass(tick)}"
						style={`left: ${tick.leftPercent}%`}
					></span>
				{/each}
			</div>
			{#if timeline.items.length > 0}
				<div
					class="num mt-0.5 flex justify-between gap-2 text-[10px] leading-[1.4] text-ink-4"
				>
					<span>{timelineEntryTimeLabel(timeline.items[0].ts, detail.ts)}</span>
					{#if timeline.items.length > 1}
						<span
							>{timelineEntryTimeLabel(
								timeline.items[timeline.items.length - 1].ts,
								detail.ts
							)}</span
						>
					{/if}
				</div>
			{/if}
		</div>
		<ol bind:this={timelineListEl} class="mt-2" data-testid="alert-timeline-list">
			{#each timeline.items.slice(0, visible) as entry, index (`${entry.ts}:${entry.kind}:${entry.flow_id}:${index}`)}
				{@const view = timelineEntryView(entry)}
				{@const current = isCurrentAlert(entry)}
				{@const clickable = entry.kind === 'alert' && Boolean(entry.alert_id)}
				{@const timeLines = timelineEntryTimeLines(entry.ts, detail.ts)}
				<li
					class="grid min-w-0 grid-cols-[minmax(46px,4.5rem)_14px_minmax(0,1fr)] items-start gap-x-1.5 py-1.5 {current
						? '-mx-2 border-l-2 border-sev1-signal bg-sunken px-2'
						: ''}"
					tabindex="-1"
					data-testid="alert-timeline-entry"
					data-kind={entry.kind}
					data-current={current ? 'true' : undefined}
				>
					<span
						class="num flex min-w-0 flex-col pt-0.5 text-[11px] leading-[1.45] text-ink-3"
						title={formatTimestamp(entry.ts)}
						data-testid="alert-timeline-time"
					>
						{#if timeLines.date}
							<span class="text-[10px] leading-[1.35] whitespace-nowrap">{timeLines.date}</span>
						{/if}
						<span class="whitespace-nowrap">{timeLines.time}</span>
					</span>
					<span class="relative flex min-h-full justify-center pt-1" aria-hidden="true">
						<span class="absolute top-[-6px] bottom-[-6px] left-1/2 w-px bg-line"></span>
						<span
							class="relative z-[1] h-[6px] w-[6px] border {current
								? 'border-sev1-signal bg-sev1-signal'
								: 'border-line-strong bg-surface'}"
						></span>
					</span>
					<div class="min-w-0" data-testid="alert-timeline-body">
						<div class="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
							<span
								class="badge h-[18px] border-line bg-surface px-1.5 font-mono text-[10px] tracking-[0.02em] text-ink-3"
							>
								{view.kindLabel}
							</span>
							{#if current}
								<span
									class="badge h-[18px] border-sev1-line bg-sev1-bg px-1.5 text-[11px] font-semibold text-sev1"
									>当前告警</span
								>
							{/if}
						</div>
						{#if clickable}
							<button
								type="button"
								class="mt-0.5 block w-full min-w-0 text-left transition-colors duration-150 hover:text-primary focus-visible:text-primary motion-reduce:transition-none disabled:opacity-60"
								disabled={openingAlertId === entry.alert_id}
								aria-current={current ? 'true' : undefined}
								onclick={() => onOpenAlert(entry)}
							>
								<span class="flex min-w-0 flex-wrap items-center gap-1.5">
									{#if view.severity !== undefined}
										<span class="badge shrink-0 {severityBadge(view.severity).className}">
											{severityBadge(view.severity).label}
										</span>
									{/if}
									<span
										class="min-w-0 break-words text-[13px] leading-[1.45] {current
											? 'font-semibold text-ink'
											: 'text-ink-2'}">{view.primary}</span
									>
									{#if openingAlertId === entry.alert_id}
										<span class="text-[11px] text-ink-3">打开中…</span>
									{/if}
								</span>
								{#if view.details.length > 0}
									<span
										class="mt-1 flex flex-wrap gap-x-2.5 gap-y-0.5 text-[11px] leading-[1.5] text-ink-3"
									>
										{#each view.details as detailText, detailIndex (detailIndex)}
											<span class="min-w-0 break-words">{detailText}</span>
										{/each}
									</span>
								{/if}
							</button>
						{:else}
							<div class="mt-0.5 min-w-0">
								<span class="flex min-w-0 flex-wrap items-center gap-1.5">
									{#if view.severity !== undefined}
										<span class="badge shrink-0 {severityBadge(view.severity).className}">
											{severityBadge(view.severity).label}
										</span>
									{/if}
									<span
										class="min-w-0 break-words text-[13px] leading-[1.45] {current
											? 'font-semibold text-ink'
											: 'text-ink-2'}">{view.primary}</span
									>
								</span>
								{#if view.details.length > 0}
									<span
										class="mt-1 flex flex-wrap gap-x-2.5 gap-y-0.5 text-[11px] leading-[1.5] text-ink-3"
									>
										{#each view.details as detailText, detailIndex (detailIndex)}
											<span class="min-w-0 break-words">{detailText}</span>
										{/each}
									</span>
								{/if}
							</div>
						{/if}
					</div>
				</li>
			{/each}
		</ol>
		{#if visible < timeline.items.length}
			<div class="mt-2.5 border-t border-line pt-2.5">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => void expandTimeline()}
				>
					{timelineExpandLabel(visible, timeline.items.length)}
				</button>
			</div>
		{/if}
	{/if}
</section>
