<script lang="ts">
	import { onMount } from 'svelte';

	import type { ChartClickParams, ChartOption } from '$lib/dashboard/charts';
	import { applyMotionPreference } from '$lib/theme/motion';

	type EChartsModule = typeof import('echarts');
	type EChartsInstance = ReturnType<EChartsModule['init']>;

	interface Props {
		option: ChartOption;
		ariaLabel: string;
		heightClass?: string;
		onClick?: (params: ChartClickParams) => void;
	}

	let { option, ariaLabel, heightClass = 'h-64', onClick }: Props = $props();

	let container: HTMLDivElement | undefined = $state();
	let ready = $state(false);
	let failed = $state(false);
	let chart: EChartsInstance | null = null;
	let observer: ResizeObserver | null = null;
	let reducedMotion = $state(false);
	let disposed = false;
	let loading = false;
	let attempt = 0;
	let resolvedOption = $derived(applyMotionPreference(option, reducedMotion));

	function cleanupInstance(): void {
		observer?.disconnect();
		observer = null;
		chart?.dispose();
		chart = null;
		ready = false;
	}

	async function loadChart(): Promise<void> {
		if (disposed || loading) return;
		loading = true;
		failed = false;
		const currentAttempt = ++attempt;
		try {
			const echarts: EChartsModule = await import('echarts');
			if (disposed || currentAttempt !== attempt || !container) return;
			cleanupInstance();
			const instance = echarts.init(container, undefined, { renderer: 'svg' });
			instance.setOption(
				resolvedOption as unknown as Parameters<EChartsInstance['setOption']>[0]
			);
			instance.on('click', (params: unknown) => {
				onClick?.(params as ChartClickParams);
			});
			observer = new ResizeObserver(() => {
				if (!disposed) instance.resize();
			});
			observer.observe(container);
			chart = instance;
			ready = true;
		} catch {
			if (!disposed && currentAttempt === attempt) failed = true;
		} finally {
			if (currentAttempt === attempt) loading = false;
		}
	}

	function retry(): void {
		if (loading || disposed) return;
		cleanupInstance();
		failed = false;
		void loadChart();
	}

	$effect(() => {
		const next = resolvedOption;
		if (!ready || !chart) return;
		chart.setOption(
			next as unknown as Parameters<EChartsInstance['setOption']>[0],
			{ notMerge: true }
		);
	});

	onMount(() => {
		disposed = false;
		let media: MediaQueryList | null = null;
		const onReducedMotionChange = (event: MediaQueryListEvent): void => {
			reducedMotion = event.matches;
		};
		if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
			media = window.matchMedia('(prefers-reduced-motion: reduce)');
			reducedMotion = media.matches;
			media.addEventListener?.('change', onReducedMotionChange);
		}
		void loadChart();

		return () => {
			media?.removeEventListener?.('change', onReducedMotionChange);
			disposed = true;
			attempt += 1;
			loading = false;
			cleanupInstance();
		};
	});
</script>

<div class="relative w-full {heightClass}">
	<div bind:this={container} class="h-full w-full" role="img" aria-label={ariaLabel}></div>
	{#if !ready && !failed}
		<div
			class="pointer-events-none absolute inset-0 animate-pulse border border-line bg-sunken"
			aria-hidden="true"
		></div>
	{/if}
	{#if failed}
		<div
			class="absolute inset-0 flex flex-col items-center justify-center gap-2 border border-line bg-sunken text-[12px] text-ink-3"
		>
			<span>图表加载失败</span>
			<button type="button" class="btn btn-sm btn-secondary" onclick={retry}>
				重试加载图表
			</button>
		</div>
	{/if}
</div>
