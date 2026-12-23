<script lang="ts">
	import { onMount } from 'svelte';

	import type { Globe } from 'cobe';

	import type { ScreenArc, ScreenMarker } from '$lib/screen/aggregate';
	import {
		GLOBE_INITIAL_PHI,
		GLOBE_MARKER_ELEVATION,
		GLOBE_MAX_LABELS,
		GLOBE_PHI_SPEED,
		GLOBE_SCALE,
		GLOBE_THETA,
		buildGlobeArcs,
		buildGlobeMarkers,
		clampDpr,
		createGlobeOptions,
		createGlobeUpdate,
		projectGlobePoint
	} from '$lib/screen/globe';

	interface Props {
		markers: ScreenMarker[];
		arcs: ScreenArc[];
		reducedMotion?: boolean;
		paused?: boolean;
	}

	let { markers, arcs, reducedMotion = false, paused = false }: Props = $props();

	type WebglState = 'checking' | 'ready' | 'unsupported';

	let host = $state<HTMLDivElement | undefined>();
	let canvas = $state<HTMLCanvasElement | undefined>();
	let webglState = $state<WebglState>('checking');
	let webglReason = $state<'unsupported' | 'lost'>('unsupported');
	let ready = $state(false);

	let labelMarkers = $derived(markers.slice(0, GLOBE_MAX_LABELS));

	let globe: Globe | null = null;
	let resizeObserver: ResizeObserver | null = null;
	let disposed = false;
	let rafId = 0;
	let lastTimestamp = 0;
	let animMs = 0;
	let phi = GLOBE_INITIAL_PHI;
	let size = { width: 0, height: 0 };
	const labelEls: Record<string, HTMLElement> = {};

	function registerLabel(node: HTMLElement, code: string): { destroy: () => void } {
		labelEls[code] = node;
		return {
			destroy: () => {
				if (labelEls[code] === node) delete labelEls[code];
			}
		};
	}

	function updateLabels(): void {
		if (size.width <= 0 || size.height <= 0) return;
		const state = {
			phi,
			theta: GLOBE_THETA,
			aspect: size.width / size.height,
			scale: GLOBE_SCALE,
			markerElevation: GLOBE_MARKER_ELEVATION
		};
		for (const marker of markers) {
			const el = labelEls[marker.code];
			if (!el) continue;
			const { x, y, visible } = projectGlobePoint(marker.location, state);
			el.style.left = `${(x * 100).toFixed(3)}%`;
			el.style.top = `${(y * 100).toFixed(3)}%`;
			const next = visible ? 'true' : 'false';
			if (el.dataset.visible !== next) el.dataset.visible = next;
		}
	}

	function renderCurrent(ms: number, animate: boolean, updateSize = false): void {
		if (!globe || !ready || size.width <= 0 || size.height <= 0) return;
		const update = createGlobeUpdate({
			phi,
			markers: buildGlobeMarkers(markers, ms, animate),
			arcs: buildGlobeArcs(arcs, ms, animate),
			...(updateSize ? { width: size.width, height: size.height } : {})
		});
		globe.update(update);
		updateLabels();
	}

	function stopLoop(): void {
		if (rafId) {
			cancelAnimationFrame(rafId);
			rafId = 0;
		}
		lastTimestamp = 0;
	}

	function frame(timestamp: number): void {
		rafId = 0;
		if (disposed || !globe || !ready || paused || reducedMotion) return;
		const dt =
			lastTimestamp > 0
				? Math.min(Math.max((timestamp - lastTimestamp) / 1000, 0), 0.05)
				: 1 / 60;
		lastTimestamp = timestamp;
		phi += dt * GLOBE_PHI_SPEED;
		animMs += dt * 1000;
		renderCurrent(animMs, true);
		rafId = requestAnimationFrame(frame);
	}

	function startLoop(): void {
		if (disposed || rafId || !globe || paused || reducedMotion) return;
		lastTimestamp = 0;
		rafId = requestAnimationFrame(frame);
	}

	function measure(): { width: number; height: number } {
		if (!host) return { width: 0, height: 0 };
		const rect = host.getBoundingClientRect();
		return {
			width: Math.max(1, Math.round(rect.width)),
			height: Math.max(1, Math.round(rect.height))
		};
	}

	function webglAvailable(): boolean {
		try {
			const probe = document.createElement('canvas');
			const gl = probe.getContext('webgl2') || probe.getContext('webgl');
			if (!gl) return false;
			gl.getExtension('WEBGL_lose_context')?.loseContext();
			return true;
		} catch {
			return false;
		}
	}

	function detachCobeWrapper(): void {
		// cobe prepends a wrapper around the canvas and never removes it.
		const wrapper = canvas?.parentElement;
		if (wrapper && wrapper !== host) {
			if (canvas && host) {
				// eslint-disable-next-line svelte/no-dom-manipulating
				host.insertBefore(canvas, wrapper);
			}
			wrapper.remove();
		}
	}

	function teardown(): void {
		stopLoop();
		resizeObserver?.disconnect();
		resizeObserver = null;
		if (globe) {
			let gl: WebGLRenderingContext | WebGL2RenderingContext | null = null;
			if (canvas) {
				try {
					gl = canvas.getContext('webgl2') ?? canvas.getContext('webgl') ?? null;
				} catch {
					gl = null;
				}
			}
			try {
				globe.destroy();
			} catch {
				// Destroying a lost WebGL context is best-effort cleanup only.
			}
			globe = null;
			try {
				gl?.getExtension('WEBGL_lose_context')?.loseContext();
			} catch {
				// Context loss is best-effort cleanup only.
			}
		}
		detachCobeWrapper();
		for (const code of Object.keys(labelEls)) delete labelEls[code];
	}

	onMount(() => {
		disposed = false;
		const el = host;
		const cv = canvas;
		if (!el || !cv) return;

		const handleContextLost = (event: Event): void => {
			event.preventDefault();
			stopLoop();
			ready = false;
			if (!disposed) {
				webglReason = 'lost';
				webglState = 'unsupported';
			}
		};
		cv.addEventListener('webglcontextlost', handleContextLost);

		if (!webglAvailable()) {
			webglReason = 'unsupported';
			webglState = 'unsupported';
			return () => {
				disposed = true;
				ready = false;
				cv.removeEventListener('webglcontextlost', handleContextLost);
				teardown();
			};
		}

		const initial = measure();
		size = {
			width: initial.width || 1,
			height: initial.height || 1
		};

		let cancelled = false;
		void (async () => {
			try {
				const { default: createGlobe } = await import('cobe');
				if (disposed || cancelled) return;
				const instance = createGlobe(
					cv,
					createGlobeOptions({
						width: size.width,
						height: size.height,
						dpr: clampDpr(window.devicePixelRatio),
						phi
					})
				);
				const context = cv.getContext('webgl2') || cv.getContext('webgl');
				if (
					!context ||
					(typeof context.isContextLost === 'function' && context.isContextLost())
				) {
					try {
						instance.destroy();
					} catch {
						// No usable context; the wrapper is detached below.
					}
					detachCobeWrapper();
					if (!disposed && !cancelled) {
						webglReason = 'unsupported';
						webglState = 'unsupported';
						ready = false;
					}
					return;
				}
				globe = instance;
				webglReason = 'unsupported';
				webglState = 'ready';
				ready = true;
				resizeObserver = new ResizeObserver(() => {
					if (disposed || !globe || !ready) return;
					const next = measure();
					if (next.width === size.width && next.height === size.height) return;
					size = next;
					renderCurrent(animMs, !reducedMotion && !paused, true);
				});
				resizeObserver.observe(el);
				renderCurrent(animMs, !reducedMotion && !paused);
				if (!reducedMotion && !paused) startLoop();
			} catch {
				detachCobeWrapper();
				if (!disposed) {
					webglReason = 'unsupported';
					webglState = 'unsupported';
					ready = false;
				}
			}
		})();

		return () => {
			disposed = true;
			cancelled = true;
			ready = false;
			cv.removeEventListener('webglcontextlost', handleContextLost);
			teardown();
		};
	});

	$effect(() => {
		if (!ready) return;
		if (paused || reducedMotion) {
			stopLoop();
			renderCurrent(animMs, !reducedMotion);
		} else {
			startLoop();
		}
	});

	$effect(() => {
		if (!ready || !globe) return;
		renderCurrent(animMs, !reducedMotion && !paused);
	});
</script>

<div
	class="sc-globe-root"
	bind:this={host}
	data-globe-state={webglState === 'ready' ? 'ready' : webglState}
	data-webgl={webglState === 'unsupported' ? 'unsupported' : undefined}
	data-webgl-reason={webglState === 'unsupported' ? webglReason : undefined}
>
	<canvas bind:this={canvas} class="sc-globe-canvas" aria-hidden="true"></canvas>
	<div class="sc-globe-labels">
		{#each labelMarkers as marker (marker.code)}
			<div
				class="sc-globe-label"
				data-code={marker.code}
				data-role={marker.role}
				data-visible="false"
				use:registerLabel={marker.code}>{marker.nameZh}</div
			>
		{/each}
	</div>
	{#if webglState === 'unsupported'}
		<div class="sc-globe-fallback" role="status">
			<p class="sc-globe-fallback-title">当前环境无法渲染三维地球</p>
			<p class="sc-globe-fallback-text">
				{#if webglReason === 'lost'}
					WebGL 上下文已丢失，其余态势数据仍会正常更新。
				{:else}
					浏览器或设备未启用 WebGL，其余态势数据仍会正常更新。
				{/if}
			</p>
		</div>
	{/if}
</div>
