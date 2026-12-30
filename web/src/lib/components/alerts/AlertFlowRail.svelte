<script lang="ts">
	import { onMount } from 'svelte';

	import type { AlertItem } from '$lib/api/client';
	import { flowRailView, isFlowlessFlowId } from '$lib/alerts/flow';

	interface Props {
		detail: AlertItem;
		loading: boolean;
	}

	let { detail, loading }: Props = $props();

	let view = $derived(flowRailView(detail));

	let stageEl = $state<HTMLDivElement | undefined>();
	let srcEl = $state<HTMLDivElement | undefined>();
	let dstEl = $state<HTMLDivElement | undefined>();
	let svgEl = $state<SVGSVGElement | undefined>();
	let baseEl = $state<SVGLineElement | undefined>();
	let dashEl = $state<SVGLineElement | undefined>();
	let arrowEl = $state<SVGPolygonElement | undefined>();
	let pulseEl = $state<SVGCircleElement | undefined>();

	// Timing constants mirror the CSS in app.css (`flow-dash` 1.15s) and the
	// pulse travel; keep both places in sync when tuning the motion.
	const FLOW_DRAW_MS = 600;
	const FLOW_DRAW_COMPLETE_MS = 620;
	const FLOW_PULSE_CYCLE_MS = 2600;
	const FLOW_PULSE_TRAVEL_RATIO = 0.82;
	const FLOW_REPLAY_DEBOUNCE_MS = 120;

	let reducedMotion = false;
	let flowLen = 0;
	let pulseRaf = 0;
	let drawTimer: ReturnType<typeof setTimeout> | null = null;
	let resizeTimer: ReturnType<typeof setTimeout> | null = null;
	let lastLayoutKey = '';

	$effect(() => {
		const key = [
			view.sourceIp,
			view.sourcePort,
			view.sourceMeta,
			view.targetIp,
			view.targetPort,
			view.targetAssetLine,
			view.targetLocationLine,
			view.eventTypeLabel,
			view.severityLabel,
			view.directionLabel
		].join('|');
		if (!lastLayoutKey) {
			lastLayoutKey = key;
			return;
		}
		if (key === lastLayoutKey) return;
		lastLayoutKey = key;
		schedulePlay();
	});

	function setLine(
		line: SVGLineElement | undefined,
		x1: number,
		y1: number,
		x2: number,
		y2: number
	): void {
		if (!line) return;
		line.setAttribute('x1', x1.toFixed(2));
		line.setAttribute('y1', y1.toFixed(2));
		line.setAttribute('x2', x2.toFixed(2));
		line.setAttribute('y2', y2.toFixed(2));
	}

	function layoutFlow(): number {
		if (!stageEl || !srcEl || !dstEl || !baseEl || !dashEl || !arrowEl || !pulseEl) return 0;
		const stageRect = stageEl.getBoundingClientRect();
		const srcRect = srcEl.getBoundingClientRect();
		const dstRect = dstEl.getBoundingClientRect();
		if (stageRect.width === 0 || stageRect.height === 0) return 0;

		const stacked = dstRect.top >= srcRect.bottom - 2;
		let x1: number;
		let y1: number;
		let x2: number;
		let y2: number;
		if (stacked) {
			x1 = stageRect.width / 2;
			y1 = srcRect.bottom - stageRect.top + 2;
			x2 = stageRect.width / 2;
			y2 = dstRect.top - stageRect.top - 2;
		} else {
			y1 = stageRect.height / 2;
			y2 = y1;
			x1 = srcRect.right - stageRect.left;
			x2 = dstRect.left - stageRect.left;
		}

		const dx = x2 - x1;
		const dy = y2 - y1;
		const distance = Math.max(Math.hypot(dx, dy), 1);
		const ux = dx / distance;
		const uy = dy / distance;
		const lx2 = x2 - ux * 5;
		const ly2 = y2 - uy * 5;
		setLine(baseEl, x1, y1, lx2, ly2);
		setLine(dashEl, x1, y1, lx2, ly2);

		const half = 3.4;
		const bx = x2 - ux * 7;
		const by = y2 - uy * 7;
		const px = -uy;
		const py = ux;
		arrowEl.setAttribute(
			'points',
			`${x2.toFixed(2)},${y2.toFixed(2)} ${(bx + px * half).toFixed(2)},${(
				by +
				py * half
			).toFixed(2)} ${(bx - px * half).toFixed(2)},${(by - py * half).toFixed(2)}`
		);
		pulseEl.setAttribute('cx', x1.toFixed(2));
		pulseEl.setAttribute('cy', y1.toFixed(2));
		return Math.max(Math.hypot(lx2 - x1, ly2 - y1), 1);
	}

	function cancelPulse(): void {
		if (pulseRaf) {
			cancelAnimationFrame(pulseRaf);
			pulseRaf = 0;
		}
	}

	function startPulse(): void {
		cancelPulse();
		if (!dashEl || !pulseEl || flowLen <= 0 || reducedMotion) return;
		const start = performance.now();
		const cycle = FLOW_PULSE_CYCLE_MS;
		const travel = cycle * FLOW_PULSE_TRAVEL_RATIO;
		const tick = (now: number): void => {
			if (reducedMotion) {
				if (pulseEl) pulseEl.style.opacity = '0';
				pulseRaf = 0;
				return;
			}
			const t = (now - start) % cycle;
			if (t > travel) {
				if (pulseEl) pulseEl.style.opacity = '0';
			} else if (dashEl && pulseEl) {
				const progress = Math.min(Math.max(t / travel, 0), 1);
				const point = dashEl.getPointAtLength(progress * flowLen);
				pulseEl.setAttribute('cx', point.x.toFixed(2));
				pulseEl.setAttribute('cy', point.y.toFixed(2));
				pulseEl.style.opacity = '1';
			}
			pulseRaf = requestAnimationFrame(tick);
		};
		pulseRaf = requestAnimationFrame(tick);
	}

	function playFlow(): void {
		if (!svgEl || !baseEl || !pulseEl) return;
		flowLen = layoutFlow();
		cancelPulse();
		if (drawTimer !== null) {
			clearTimeout(drawTimer);
			drawTimer = null;
		}
		pulseEl.style.opacity = '0';
		svgEl.classList.remove('drawn');
		if (flowLen <= 0) return;

		baseEl.style.transition = 'none';
		baseEl.style.strokeDasharray = `${flowLen} ${flowLen}`;
		baseEl.style.strokeDashoffset = String(flowLen);
		void baseEl.getBoundingClientRect();

		if (reducedMotion) {
			svgEl.classList.add('drawn');
			baseEl.style.strokeDasharray = 'none';
			baseEl.style.strokeDashoffset = '0';
			baseEl.style.transition = '';
			return;
		}

		baseEl.style.transition = `stroke-dashoffset ${FLOW_DRAW_MS}ms ease-out`;
		requestAnimationFrame(() => {
			requestAnimationFrame(() => {
				if (baseEl) baseEl.style.strokeDashoffset = '0';
			});
		});

		drawTimer = setTimeout(() => {
			drawTimer = null;
			if (!svgEl || !baseEl) return;
			svgEl.classList.add('drawn');
			baseEl.style.strokeDasharray = 'none';
			baseEl.style.strokeDashoffset = '0';
			baseEl.style.transition = '';
			startPulse();
		}, FLOW_DRAW_COMPLETE_MS);
	}

	function schedulePlay(): void {
		if (resizeTimer !== null) clearTimeout(resizeTimer);
		resizeTimer = setTimeout(() => {
			resizeTimer = null;
			playFlow();
		}, FLOW_REPLAY_DEBOUNCE_MS);
	}

	onMount(() => {
		const media = window.matchMedia('(prefers-reduced-motion: reduce)');
		reducedMotion = media.matches;
		const handleMediaChange = (event: MediaQueryListEvent): void => {
			reducedMotion = event.matches;
			playFlow();
		};
		const handleResize = (): void => schedulePlay();
		if (typeof media.addEventListener === 'function') {
			media.addEventListener('change', handleMediaChange);
		}
		window.addEventListener('resize', handleResize);

		let observerArmed = false;
		const observer =
			typeof ResizeObserver === 'function' && stageEl
				? new ResizeObserver(() => {
						// The first callback reports the size on observe(); onMount
						// already started the opening draw, so skip it to avoid a
						// double 600ms replay.
						if (!observerArmed) {
							observerArmed = true;
							return;
						}
						schedulePlay();
					})
				: null;
		if (observer && stageEl) observer.observe(stageEl);

		const boot = requestAnimationFrame(() => playFlow());
		return () => {
			cancelAnimationFrame(boot);
			if (drawTimer !== null) clearTimeout(drawTimer);
			if (resizeTimer !== null) clearTimeout(resizeTimer);
			cancelPulse();
			observer?.disconnect();
			window.removeEventListener('resize', handleResize);
			if (typeof media.removeEventListener === 'function') {
				media.removeEventListener('change', handleMediaChange);
			}
		};
	});
</script>

<section
	class="border-b border-line bg-surface px-3.5 py-3 sm:px-4"
	aria-labelledby="alert-flow-heading"
	data-testid="alert-flow-rail"
>
	<div class="mb-2.5 flex items-baseline justify-between gap-2">
		<h3
			id="alert-flow-heading"
			class="text-[13px] leading-5 font-semibold tracking-[0.01em] text-ink"
		>
			攻击流向
		</h3>
		<span class="num text-[11px] leading-4 text-ink-3">源 → 目标</span>
	</div>

	<div
		bind:this={stageEl}
		class="relative grid grid-cols-1 items-start gap-y-2.5 py-1 sm:grid-cols-[auto_minmax(0,1fr)_auto] sm:items-center sm:gap-x-2 sm:gap-y-0"
	>
		<svg
			bind:this={svgEl}
			class="flow-svg pointer-events-none absolute inset-0 h-full w-full overflow-visible"
			aria-hidden="true"
		>
			<line bind:this={baseEl} class="flow-base" x1="0" y1="0" x2="0" y2="0"></line>
			<line bind:this={dashEl} class="flow-dash" x1="0" y1="0" x2="0" y2="0"></line>
			<polygon bind:this={arrowEl} class="flow-arrowhead" points="0,0 0,0 0,0"></polygon>
			<circle bind:this={pulseEl} class="flow-pulse" cx="0" cy="0" r="3.2"></circle>
		</svg>

		<div bind:this={srcEl} class="relative z-[1] min-w-0 justify-self-start">
			<div
				class="inline-flex items-center gap-1.5 text-[11px] leading-4 font-semibold tracking-[0.02em] whitespace-nowrap text-sankey-source"
			>
				<span class="inline-block h-1.5 w-1.5 shrink-0 bg-sankey-source" aria-hidden="true"
				></span>
				威胁来源
			</div>
			<div class="num mt-1 break-all text-[18px] leading-[1.3] font-semibold text-ink">
				<span data-testid="alert-flow-src-ip">{view.sourceIp}</span
				>{#if view.sourcePort}<span
						class="text-[13px] font-medium text-ink-2"
						data-testid="alert-flow-src-port">:{view.sourcePort}</span
					>{/if}
			</div>
			{#if view.sourceMeta}
				<div
					class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-3"
					data-testid="alert-flow-src-meta"
				>
					{view.sourceMeta}
				</div>
			{/if}
		</div>

		<div
			class="relative z-[1] min-w-0 justify-self-center bg-surface px-1.5 py-0.5 text-center"
		>
			<span
				class="inline-flex h-[22px] items-center border border-sankey-event bg-surface px-1.5 text-[12px] leading-none font-semibold whitespace-nowrap text-ink"
				data-testid="alert-flow-event-badge"
			>
				<span class="mr-1.5 inline-block h-1.5 w-1.5 shrink-0 bg-sankey-event" aria-hidden="true"
				></span>{view.eventTypeLabel}
			</span>
			<div
				class="mt-1 max-w-[8.5rem] text-[11px] leading-[1.4] break-words text-ink-3"
				data-testid="alert-flow-kind-sub"
			>
				<span>{view.severityLabel}</span>
				{#if view.directionLabel}
					<span> · 告警方向 </span><span data-testid="alert-rule-direction"
						>{view.directionLabel}</span
					>
				{/if}
			</div>
		</div>

		<div bind:this={dstEl} class="relative z-[1] min-w-0 justify-self-start sm:justify-self-end">
			<div
				class="inline-flex items-center gap-1.5 text-[11px] leading-4 font-semibold tracking-[0.02em] whitespace-nowrap text-sankey-target"
			>
				<span class="inline-block h-1.5 w-1.5 shrink-0 bg-sankey-target" aria-hidden="true"
				></span>
				受害目标
			</div>
			<div class="num mt-1 break-all text-[18px] leading-[1.3] font-semibold text-ink">
				<span data-testid="alert-flow-dst-ip">{view.targetIp}</span
				>{#if view.targetPort}<span class="text-[13px] font-medium text-ink-2" data-testid="alert-flow-dst-port"
						>:{view.targetPort}</span
					>{/if}
			</div>
			{#if view.targetAssetLine}
				<div
					class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-3"
					data-testid="alert-flow-dst-asset"
				>
					{view.targetAssetLine}
				</div>
			{/if}
			{#if view.targetLocationLine}
				<div
					class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-3"
					data-testid="alert-flow-dst-location"
				>
					{view.targetLocationLine}
				</div>
			{/if}
		</div>
	</div>

	<div
		class="mt-2.5 border-t border-line pt-2.5"
		data-testid="alert-flow-summary"
		data-state={view.flowState}
	>
		{#if loading && !detail.flow_summary && !isFlowlessFlowId(detail.flow_id)}
			<p class="text-[11px] text-ink-3" data-testid="alert-flow-loading">正在加载流量统计…</p>
		{:else if view.flowState === 'ready'}
			<div
				class="flex h-1 w-full overflow-hidden bg-line"
				role="img"
				aria-label={view.ratioLabel}
				data-testid="alert-flow-ratio"
			>
				<span
					class="block h-full bg-sankey-source"
					style={`width: ${view.ratio.toserverPercent}%`}
					data-testid="alert-flow-toserver-bar"
				></span>
				<span
					class="block h-full bg-ink-4"
					style={`width: ${view.ratio.toclientPercent}%`}
					data-testid="alert-flow-toclient-bar"
				></span>
			</div>
			<div class="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
				<span
					class="num inline-flex items-center gap-1 text-[11px] leading-5 whitespace-nowrap text-ink-2"
				>
					<span class="inline-block h-[5px] w-[5px] shrink-0 bg-sankey-source" aria-hidden="true"
					></span>
					{view.toserverText}
				</span>
				<span
					class="num inline-flex items-center gap-1 text-[11px] leading-5 whitespace-nowrap text-ink-2"
				>
					<span class="inline-block h-[5px] w-[5px] shrink-0 bg-ink-4" aria-hidden="true"
					></span>
					{view.toclientText}
				</span>
				{#if view.flowMetaText}
					<span class="num text-[11px] leading-5 text-ink-2">{view.flowMetaText}</span>
				{/if}
			</div>
			<p
				class="mt-1 text-[11px] leading-[1.5] break-words text-ink-3"
				data-testid="alert-flow-provenance"
			>
				{view.provenanceText}
			</p>
		{:else}
			<p class="text-[11px] text-ink-3">{view.flowSummaryText}</p>
		{/if}
	</div>
</section>
