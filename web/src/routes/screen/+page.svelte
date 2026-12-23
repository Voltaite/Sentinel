<script lang="ts">
	import { onMount } from 'svelte';

	import {
		ApiError,
		describeApiError,
		getMe,
		listAlerts,
		type AlertItem
	} from '$lib/api/client';
	import {
		ALERT_STREAM_URL,
		createAlertStream,
		type AlertStreamHandle,
		type AlertStreamStatus,
		type AuthProbeResult
	} from '$lib/alerts/stream';
	import ScreenGlobe from '$lib/components/screen/ScreenGlobe.svelte';
	import ScreenHeader from '$lib/components/screen/ScreenHeader.svelte';
	import ScreenLiveFeed from '$lib/components/screen/ScreenLiveFeed.svelte';
	import ScreenStatsPanel from '$lib/components/screen/ScreenStatsPanel.svelte';
	import ScreenTicker from '$lib/components/screen/ScreenTicker.svelte';
	import ScreenTypePanel from '$lib/components/screen/ScreenTypePanel.svelte';
	import '$lib/components/screen/screen.css';
	import {
		buildScreenView,
		buildTrend,
		createDemoAlerts,
		isDemoRequest,
		mergeScreenAlerts,
		toScreenAlert,
		type ScreenAlert
	} from '$lib/screen';
	import { prefersReducedMotion } from '$lib/theme/motion';

	const INITIAL_LIMIT = 200;
	const HIGHLIGHT_MS = 6000;
	const CLOCK_MS = 1000;
	const TREND_TICK_MS = 30_000;

	let nowMs = $state(0);
	let trendNowMs = $state(0);
	let demo = $state(false);
	let alerts = $state<ScreenAlert[]>([]);
	let loading = $state(true);
	let apiError = $state<string | null>(null);
	let streamStatus = $state<AlertStreamStatus | 'idle'>('idle');
	let reducedMotion = $state(false);
	let hidden = $state(false);
	let recentIds = $state<string[]>([]);

	let stream: AlertStreamHandle | null = null;
	let clockTimer: ReturnType<typeof setInterval> | null = null;
	let loadTicket = 0;
	let disposed = false;
	let openedOnce = false;
	let resyncInFlight: Promise<void> | null = null;
	let resyncAgain = false;
	const highlightTimers: Record<string, ReturnType<typeof setTimeout>> = {};

	let view = $derived(buildScreenView(alerts));
	let trend = $derived(buildTrend(alerts, trendNowMs));
	let geoMissing = $derived(alerts.length > 0 && view.markers.length === 0);
	let empty = $derived(!loading && !apiError && alerts.length === 0);

	function tickClock(): void {
		if (!disposed && typeof document !== 'undefined' && !document.hidden) {
			const now = Date.now();
			nowMs = now;
			if (trendNowMs === 0 || now - trendNowMs >= TREND_TICK_MS) trendNowMs = now;
		}
	}

	function startClock(): void {
		if (clockTimer !== null) return;
		tickClock();
		clockTimer = setInterval(tickClock, CLOCK_MS);
	}

	function stopClock(): void {
		if (clockTimer !== null) {
			clearInterval(clockTimer);
			clockTimer = null;
		}
	}

	function markRecent(id: string): void {
		if (!recentIds.includes(id)) recentIds = [...recentIds, id];
		const existing = highlightTimers[id];
		if (existing) clearTimeout(existing);
		const timer = setTimeout(() => {
			delete highlightTimers[id];
			if (disposed) return;
			recentIds = recentIds.filter((item) => item !== id);
		}, HIGHLIGHT_MS);
		highlightTimers[id] = timer;
	}

	function clearHighlightTimers(): void {
		for (const timer of Object.values(highlightTimers)) clearTimeout(timer);
		for (const id of Object.keys(highlightTimers)) delete highlightTimers[id];
	}

	function stopStream(): void {
		if (stream) {
			stream.close();
			stream = null;
		}
		streamStatus = 'idle';
	}

	async function probeAuth(): Promise<AuthProbeResult> {
		try {
			await getMe();
			return 'ok';
		} catch (error) {
			if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
				return 'unauthorized';
			}
			return 'error';
		}
	}

	function resyncAlerts(): Promise<void> {
		if (disposed || demo) return Promise.resolve();
		if (resyncInFlight) {
			resyncAgain = true;
			return resyncInFlight;
		}
		const task = (async () => {
			try {
				do {
					resyncAgain = false;
					try {
						const list = await listAlerts({ limit: INITIAL_LIMIT });
						if (disposed || demo) return;
						alerts = mergeScreenAlerts(alerts, list.items.map(toScreenAlert));
					} catch {
						// Keep the current view; the reconnect status already reflects the gap.
					}
				} while (resyncAgain && !disposed && !demo);
			} finally {
				resyncInFlight = null;
			}
		})();
		resyncInFlight = task;
		return task;
	}

	function startStream(): void {
		if (disposed || demo || stream) return;
		const handle = createAlertStream({
			url: ALERT_STREAM_URL,
			onAlert: (raw: AlertItem) => {
				if (disposed) return;
				const alert = toScreenAlert(raw);
				const isNew = !alerts.some((item) => item.id === alert.id);
				alerts = mergeScreenAlerts(alerts, [alert]);
				if (isNew) markRecent(alert.id);
			},
			onLag: () => {
				void resyncAlerts();
			},
			onStatus: (status) => {
				if (!disposed) streamStatus = status;
				if (status === 'open' && !openedOnce) {
					openedOnce = true;
					void resyncAlerts();
				}
			},
			onReconnectGap: () => {
				void resyncAlerts();
			},
			probeAuth
		});
		stream = handle;
		handle.start();
	}

	async function loadReal(): Promise<void> {
		const ticket = ++loadTicket;
		loading = true;
		apiError = null;
		try {
			const list = await listAlerts({ limit: INITIAL_LIMIT });
			if (disposed || ticket !== loadTicket) return;
			alerts = mergeScreenAlerts(alerts, list.items.map(toScreenAlert));
			loading = false;
			startStream();
		} catch (error) {
			if (disposed || ticket !== loadTicket) return;
			loading = false;
			apiError = describeApiError(error) || '加载告警数据失败，请稍后重试';
		}
	}

	function retryLoad(): void {
		if (loading) return;
		void loadReal();
	}

	onMount(() => {
		disposed = false;
		nowMs = Date.now();
		trendNowMs = nowMs;
		hidden = typeof document !== 'undefined' && document.hidden;

		let media: MediaQueryList | null = null;
		const onMotionChange = (event: MediaQueryListEvent): void => {
			reducedMotion = event.matches;
		};
		reducedMotion = prefersReducedMotion();
		if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
			media = window.matchMedia('(prefers-reduced-motion: reduce)');
			reducedMotion = media.matches;
			media.addEventListener?.('change', onMotionChange);
		}

		const onVisibility = (): void => {
			hidden = document.hidden;
			if (hidden) stopClock();
			else startClock();
		};
		document.addEventListener('visibilitychange', onVisibility);
		if (!hidden) startClock();

		if (isDemoRequest(window.location.search)) {
			demo = true;
			loading = false;
			alerts = createDemoAlerts(Date.now());
		} else {
			void loadReal();
		}

		return () => {
			disposed = true;
			loadTicket += 1;
			media?.removeEventListener?.('change', onMotionChange);
			document.removeEventListener('visibilitychange', onVisibility);
			stopClock();
			stopStream();
			clearHighlightTimers();
		};
	});
</script>

<svelte:head>
	<title>安全态势大屏 · Sentinel</title>
</svelte:head>

<div class="sc-root" data-demo={demo ? 'true' : 'false'}>
	<ScreenHeader {nowMs} {demo} status={apiError ? 'closed' : streamStatus} />

	<main class="sc-main">
		<div class="sc-col sc-col-left">
			<ScreenStatsPanel
				stats={view.stats}
				{trend}
				topSources={view.topSources}
			/>
		</div>

		<section class="sc-center" aria-label="全球攻击态势">
			<div class="sc-center-head">
				<div>
					<h1 class="sc-center-title">全球攻击态势</h1>
					<p class="sc-center-sub">源目国家链路 · 实时攻击流向</p>
				</div>
				<div class="sc-legend" aria-label="图例">
					<span class="sc-legend-item"><i class="sc-legend-dot"></i>攻击源</span>
					<span class="sc-legend-item"><i class="sc-legend-dot" data-tone="target"></i>目标</span>
					<span class="sc-legend-item"><i class="sc-legend-line"></i>攻击链路</span>
				</div>
			</div>
			<div class="sc-center-body">
				<ScreenGlobe
					markers={view.markers}
					arcs={view.arcs}
					{reducedMotion}
					paused={hidden}
				/>
				{#if apiError}
					<div class="sc-center-notice" data-kind="error" role="alert">
						<div class="sc-notice-card">
							<p class="sc-notice-title">告警数据加载失败</p>
							<p class="sc-notice-text">{apiError}</p>
							<button type="button" class="sc-notice-btn" onclick={retryLoad}>重试</button>
						</div>
					</div>
				{:else if loading}
					<div class="sc-center-notice" data-kind="loading" role="status">
						<div class="sc-notice-card">
							<p class="sc-notice-title">正在加载告警数据…</p>
							<p class="sc-notice-text">加载完成后会自动接入实时告警流。</p>
						</div>
					</div>
				{:else if empty}
					<div class="sc-center-notice" data-kind="hint" role="status">
						<div class="sc-notice-card">
							<p class="sc-notice-title">暂无告警</p>
							<p class="sc-notice-text">当前没有可展示的真实告警数据，接入后将自动更新。</p>
						</div>
					</div>
				{:else if geoMissing}
					<div class="sc-center-notice" data-kind="hint" role="status">
						<div class="sc-notice-card">
							<p class="sc-notice-title">告警暂无地理位置信息</p>
							<p class="sc-notice-text">
								已加载的告警国家代码为空，暂无法标注地球链路；其余面板正常统计。
							</p>
						</div>
					</div>
				{/if}
			</div>
		</section>

		<div class="sc-col sc-col-right">
			<ScreenLiveFeed alerts={view.alerts} {recentIds} />
			<ScreenTypePanel
				items={view.typeDistribution}
				total={view.stats.total}
			/>
		</div>
	</main>

	<ScreenTicker alerts={view.alerts} {nowMs} paused={hidden} {reducedMotion} />
</div>
