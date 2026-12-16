<script lang="ts">
	import { onMount } from 'svelte';

	import type { ChartClickParams, ChartOption } from '$lib/dashboard/charts';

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
	let disposed = false;
	let loading = false;
	let attempt = 0;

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
				option as unknown as Parameters<EChartsInstance['setOption']>[0]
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
		const next = option;
		if (!ready || !chart) return;
		chart.setOption(
			next as unknown as Parameters<EChartsInstance['setOption']>[0],
			{ notMerge: true }
		);
	});

	onMount(() => {
		disposed = false;
		void loadChart();

		return () => {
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
			class="pointer-events-none absolute inset-0 animate-pulse rounded bg-slate-50"
			aria-hidden="true"
		></div>
	{/if}
	{#if failed}
		<div
			class="absolute inset-0 flex flex-col items-center justify-center gap-2 rounded bg-slate-50 text-xs text-slate-500"
		>
			<span>图表加载失败</span>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50"
				onclick={retry}
			>
				重试加载图表
			</button>
		</div>
	{/if}
</div>
