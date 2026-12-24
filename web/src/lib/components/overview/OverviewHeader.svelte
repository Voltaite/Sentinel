<script lang="ts">
	import { resolve } from '$app/paths';

	import type { Sensor } from '$lib/api/client';
	import {
		captureStatus,
		formatOverviewEveLag,
		formatOverviewRange,
		formatShanghaiClock
	} from '$lib/overview/format';
	import {
		OVERVIEW_WINDOW_OPTIONS,
		type OverviewWindowPreset
	} from '$lib/overview/window';
	import { queueUsage } from '$lib/sensor/format';
	import { formatNumber, formatShanghai } from '$lib/utils/format';
	import type { OverviewTimelineData } from '$lib/overview/timeline';
	import OverviewTimeline from './OverviewTimeline.svelte';

	interface Props {
		preset: OverviewWindowPreset;
		windowRange: { from: string; to: string } | null;
		loading: boolean;
		refreshing: boolean;
		refreshDisabled?: boolean;
		customRange?: boolean;
		autoRefresh: boolean;
		sensor: Sensor | null;
		sensorLoading: boolean;
		sensorError: string | null;
		onPresetChange: (preset: OverviewWindowPreset) => void;
		onRefresh: () => void;
		onToggleAuto: () => void;
		timeline?: OverviewTimelineData | null;
	}

	let {
		preset,
		windowRange,
		loading,
		refreshing,
		refreshDisabled = false,
		customRange = false,
		autoRefresh,
		sensor,
		sensorLoading,
		sensorError,
		onPresetChange,
		onRefresh,
		onToggleAuto,
		timeline = null
	}: Props = $props();

	let capture = $derived(captureStatus(sensor));
	let captureTextClass = $derived(
		capture.tone === 'ok'
			? 'text-ok'
			: capture.tone === 'danger'
				? 'text-danger'
				: 'text-ink-3'
	);
	let captureDotClass = $derived(
		capture.tone === 'ok'
			? 'bg-ok'
			: capture.tone === 'danger'
				? 'bg-danger'
				: 'bg-line-strong'
	);
	let queue = $derived(sensor ? queueUsage(sensor.ingest) : null);
	let busy = $derived(loading || refreshing);
	let rangeText = $derived(
		windowRange
			? formatOverviewRange(windowRange.from, windowRange.to)
			: busy
				? '正在加载窗口范围…'
				: '窗口范围不可用'
	);
</script>

<header class="ov-panel p-3">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div class="min-w-0 flex-1">
			<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
				<h1 class="text-[20px] leading-7 font-semibold tracking-[-0.01em] text-ink">总览</h1>
				<span class="text-[12px] leading-snug text-ink-3">被动监听态势</span>
			</div>
			<p class="num mt-1 text-[12px] leading-snug text-ink-2">{rangeText}</p>
			<ul
				class="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] leading-snug text-ink-2"
				aria-label="监听状态摘要"
			>
				<li class="inline-flex items-center gap-1.5 whitespace-nowrap">
					<span class="h-1.5 w-1.5 shrink-0 rounded-full {captureDotClass}" aria-hidden="true"></span>
					采集
					<strong class="font-semibold {captureTextClass}">
						{sensorLoading && !sensor ? '…' : capture.label}
					</strong>
				</li>
				<li class="whitespace-nowrap">
					事件延迟
					<span class="num text-ink">
						{sensor
							? formatOverviewEveLag(sensor.eve_lag_ms)
							: sensorError
								? '—'
								: '…'}
					</span>
				</li>
				<li class="whitespace-nowrap">
					最新事件
					<span
						class="num text-ink"
						title={sensor?.last_event_at ? formatShanghai(sensor.last_event_at) : undefined}
					>
						{sensor ? formatShanghaiClock(sensor.last_event_at) : '…'}
					</span>
				</li>
				<li class="whitespace-nowrap">
					入库队列
					<span class="num text-ink">
						{#if queue}
							{formatNumber(queue.depth)}/{formatNumber(queue.capacity)}
						{:else}
							…
						{/if}
					</span>
				</li>
			</ul>
			{#if !customRange}
				<OverviewTimeline
					{preset}
					from={windowRange?.from ?? null}
					to={windowRange?.to ?? null}
					{timeline}
				/>
			{/if}
		</div>

		<div class="flex flex-wrap items-center gap-2">
			{#if customRange}
				<span
					class="badge border border-line-strong bg-sunken text-ink-2"
					title="当前筛选指定了 from/to 自定义时间范围；移除时间范围筛选后可按预设窗口查看"
				>
					自定义时间范围
				</span>
			{:else}
				<div class="inline-flex" role="group" aria-label="时间窗口">
					{#each OVERVIEW_WINDOW_OPTIONS as option (option.value)}
						<button
							type="button"
							class="btn btn-sm border -ml-px first:ml-0 focus-visible:outline-offset-[-2px] {preset === option.value
								? 'relative z-10 border-primary bg-primary-tint text-primary'
								: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
							aria-pressed={preset === option.value}
							onclick={() => onPresetChange(option.value)}
						>
							{option.label}
						</button>
					{/each}
				</div>
			{/if}
			<a
				class="btn btn-sm btn-secondary"
				href={resolve('/screen')}
				target="_blank"
				rel="noopener"
				title="在新标签页打开安全态势大屏"
			>
				大屏展示
			</a>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				aria-busy={busy}
				onclick={onRefresh}
				disabled={loading || refreshing || refreshDisabled}
			>
				<span class="inline-grid place-items-center">
					<span
						class="col-start-1 row-start-1 {busy ? 'invisible' : ''}"
						aria-hidden={busy}>刷新</span
					>
					<span
						class="col-start-1 row-start-1 {busy ? '' : 'invisible'}"
						aria-hidden={!busy}>刷新中…</span
					>
				</span>
			</button>
			<button
				type="button"
				class="btn btn-sm border gap-1.5 {autoRefresh
					? 'border-primary-line bg-primary-tint text-primary'
					: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
				aria-pressed={autoRefresh}
				title={autoRefresh ? '自动刷新已开启：每 60 秒刷新一次' : '自动刷新已关闭'}
				onclick={onToggleAuto}
			>
				<span
					class="h-1.5 w-1.5 shrink-0 rounded-full {autoRefresh
						? 'bg-primary'
						: 'bg-line-strong'}"
					aria-hidden="true"
				></span>
				自动 60s
			</button>
		</div>
	</div>
</header>
