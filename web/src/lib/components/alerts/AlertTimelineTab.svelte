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
		timelineEntryView,
		timelineWindowLabel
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
</script>

<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-timeline-section"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex items-center gap-1">
			<h3 class="text-[13px] leading-5 font-semibold text-ink">时间线</h3>
		</div>
		<span class="num text-[11px] text-ink-3">
			{#if isFlowlessFlowId(detail.flow_id)}
				无流记录
			{:else}
				流记录 {formatFlowId(detail.flow_id)} · 窗口 {timelineWindowLabel(windowSeconds)}
				{#if timeline && timeline.truncated}· 结果已截断{/if}
			{/if}
		</span>
	</div>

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
		<ol
			bind:this={timelineListEl}
			class="border border-line bg-sunken px-2 py-1"
			data-testid="alert-timeline-list"
		>
			{#each timeline.items.slice(0, visible) as entry, index (`${entry.ts}:${entry.kind}:${entry.flow_id}:${index}`)}
				{@const view = timelineEntryView(entry)}
				{@const current = isCurrentAlert(entry)}
				{@const clickable = entry.kind === 'alert' && Boolean(entry.alert_id)}
				<li
					class="relative flex min-w-0 items-start gap-2 py-1 pl-4 text-[12px] {current
						? 'bg-primary-tint'
						: ''}"
					tabindex="-1"
					data-testid="alert-timeline-entry"
					data-kind={entry.kind}
					data-current={current ? 'true' : undefined}
				>
					<span
						aria-hidden="true"
						class="absolute top-0 left-[5px] h-full w-[2px] bg-line"
					></span>
					<span
						aria-hidden="true"
						class="absolute top-[7px] left-[3px] h-[6px] w-[6px] {current
							? 'bg-primary'
							: 'bg-ink-4'}"
					></span>
					<span
						class="num shrink-0 whitespace-nowrap text-[11px] text-ink-3"
						title={formatTimestamp(entry.ts)}
					>
						{timelineEntryTimeLabel(entry.ts, detail.ts)}
					</span>
					<span
						class="badge h-[18px] shrink-0 border-line bg-surface px-1.5 text-[11px] text-ink-3"
					>
						{view.kindLabel}
					</span>
					{#if clickable}
						<button
							type="button"
							class="min-w-0 flex-1 text-left transition-colors duration-150 hover:text-primary focus-visible:text-primary motion-reduce:transition-none disabled:opacity-60"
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
								<span class="min-w-0 break-words text-ink-2">{view.primary}</span>
								{#if openingAlertId === entry.alert_id}
									<span class="text-[11px] text-ink-3">打开中…</span>
								{/if}
							</span>
							{#if view.details.length > 0}
								<span class="mt-0.5 block break-words text-[11px] text-ink-3">
									{view.details.join(' · ')}
								</span>
							{/if}
						</button>
					{:else}
						<div class="min-w-0 flex-1">
							<span class="flex min-w-0 flex-wrap items-center gap-1.5">
								{#if view.severity !== undefined}
									<span class="badge shrink-0 {severityBadge(view.severity).className}">
										{severityBadge(view.severity).label}
									</span>
								{/if}
								<span class="min-w-0 break-words text-ink-2">{view.primary}</span>
							</span>
							{#if view.details.length > 0}
								<span class="mt-0.5 block break-words text-[11px] text-ink-3">
									{view.details.join(' · ')}
								</span>
							{/if}
						</div>
					{/if}
				</li>
			{/each}
		</ol>
		{#if visible < timeline.items.length}
			<div>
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
