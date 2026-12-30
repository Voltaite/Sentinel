<script lang="ts">
	import { onMount, untrack } from 'svelte';

	import {
		describeApiError,
		downloadAlertExport,
		downloadPcap,
		getAlert,
		getAlertPayload,
		getAlertRaw,
		getAlertTimeline,
		getRelatedAlerts,
		listPcap,
		type AlertItem,
		type AlertPayload,
		type AlertRelated,
		type AlertState,
		type AlertStateStatus,
		type AlertTimeline,
		type PcapItem,
		type TimelineEntry
	} from '$lib/api/client';
	import { alertExportFilename, pcapDownloadFilename } from '$lib/alerts/actions';
	import { parseBehaviorEvidence } from '$lib/alerts/behavior';
	import { needsRawEvidence, parseAnomalyEvidence } from '$lib/alerts/anomaly';
	import { hostCompromisedBannerText, resolveTriageStatus } from '$lib/alerts/format';
	import { isFlowlessFlowId } from '$lib/alerts/flow';
	import { DEFAULT_TIMELINE_WINDOW_SECONDS } from '$lib/alerts/timeline';
	import AlertDetailTab from '$lib/components/alerts/AlertDetailTab.svelte';
	import AlertDrawerHeader from '$lib/components/alerts/AlertDrawerHeader.svelte';
	import AlertInteractionTab from '$lib/components/alerts/AlertInteractionTab.svelte';
	import AlertRelatedTab from '$lib/components/alerts/AlertRelatedTab.svelte';
	import AlertTimelineTab from '$lib/components/alerts/AlertTimelineTab.svelte';
	import AlertTriageAiTab from '$lib/components/alerts/AlertTriageAiTab.svelte';
	import { modalFocus } from '$lib/ui/dialog';
	import { nextTabIndex } from '$lib/ui/tabs';

	interface Props {
		alert: AlertItem;
		triageState: AlertState | null;
		stateLoading: boolean;
		stateError: string | null;
		busy: boolean;
		actionError: string | null;
		actionNotice: string | null;
		canWrite: boolean;
		readOnlyReason: string;
		onClose: () => void;
		onOpenAlert: (alert: AlertItem) => void;
		onReloadState: () => void;
		onTriage: (alert: AlertItem, status: AlertStateStatus, note?: string) => Promise<boolean>;
	}

	let {
		alert,
		triageState,
		stateLoading,
		stateError,
		busy,
		actionError,
		actionNotice,
		canWrite,
		readOnlyReason,
		onClose,
		onOpenAlert,
		onReloadState,
		onTriage
	}: Props = $props();

	type DrawerTab = 'content' | 'timeline' | 'related' | 'triage' | 'detail';
	const DRAWER_TABS: readonly { key: DrawerTab; label: string }[] = [
		{ key: 'content', label: '交互内容' },
		{ key: 'timeline', label: '时间线' },
		{ key: 'related', label: '关联' },
		{ key: 'triage', label: '处置与 AI' },
		{ key: 'detail', label: '详情' }
	];

	let alive = false;
	let activeTab = $state<DrawerTab>('content');

	let detail = $state<AlertItem>(untrack(() => alert));
	let detailLoading = $state(true);
	let detailError = $state<string | null>(null);

	let related = $state<AlertRelated | null>(null);
	let relatedError = $state<string | null>(null);
	let relatedLoading = $state(true);

	let timeline = $state<AlertTimeline | null>(null);
	let timelineError = $state<string | null>(null);
	let timelineLoading = $state(true);
	let timelineWindow = $state(DEFAULT_TIMELINE_WINDOW_SECONDS);
	let timelineRequestToken = 0;
	let timelineOpeningId = $state<string | null>(null);
	let timelineOpenError = $state<string | null>(null);

	let pcapItems = $state<PcapItem[]>([]);
	let pcapLoading = $state(true);
	let pcapError = $state<string | null>(null);
	let pcapDownloadError = $state<string | null>(null);
	let pcapDownloading = $state<string | null>(null);

	let exportBusy = $state(false);
	let exportError = $state<string | null>(null);

	let rawEve = $state<string | null>(null);
	let rawEveLoading = $state(false);
	let rawEveError = $state<string | null>(null);
	let rawEveLoaded = $state(false);
	let rawEveRequest: Promise<void> | null = null;

	let payload = $state<AlertPayload | null>(null);
	let payloadLoading = $state(false);
	let payloadError = $state<string | null>(null);
	let payloadRequestToken = 0;

	let behaviorEvidence = $derived(
		detail.rule_source === 'behavior' ? parseBehaviorEvidence(rawEve) : null
	);
	let anomalyEvidence = $derived(
		detail.rule_source === 'protocol_anomaly' ? parseAnomalyEvidence(rawEve) : null
	);

	let stateStatus = $derived(resolveTriageStatus(triageState?.status, alert.triage_status));

	onMount(() => {
		alive = true;
		void loadDetail(alert);
		void loadRelated(alert);
		void loadTimeline(alert, timelineWindow);
		void loadPcap(alert);
		void loadPayload(alert);
		if (needsRawEvidence(alert.rule_source)) {
			void loadRawEve(alert);
		}
		return () => {
			alive = false;
			payloadRequestToken += 1;
			timelineRequestToken += 1;
		};
	});

	function selectTab(tab: DrawerTab): void {
		activeTab = tab;
		if (tab === 'content' && !payload && !payloadLoading && !payloadError) {
			void loadPayload(detail);
		}
	}

	function handleTabKeydown(event: KeyboardEvent): void {
		if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
		const current = DRAWER_TABS.findIndex((tab) => tab.key === activeTab);
		const next = nextTabIndex(current, DRAWER_TABS.length, event.key);
		if (next === null) return;
		event.preventDefault();
		const tab = DRAWER_TABS[next];
		selectTab(tab.key);
		document.getElementById(`alert-tab-${tab.key}`)?.focus();
	}

	async function loadDetail(target: AlertItem): Promise<void> {
		detailLoading = true;
		try {
			const fresh = await getAlert(target.alert_id, { sensor_id: target.sensor_id });
			if (!alive) return;
			detail = fresh;
			detailError = null;
			if (
				needsRawEvidence(fresh.rule_source) &&
				!rawEveLoaded &&
				!rawEveRequest &&
				!rawEveError
			) {
				void loadRawEve(fresh);
			}
		} catch (error) {
			if (!alive) return;
			detailError = `无法刷新告警详情，以下使用列表数据：${describeApiError(error)}`;
		} finally {
			if (alive) detailLoading = false;
		}
	}

	async function loadRelated(target: AlertItem): Promise<void> {
		relatedLoading = true;
		relatedError = null;
		try {
			const data = await getRelatedAlerts(target.alert_id, { sensor_id: target.sensor_id });
			if (!alive) return;
			related = data;
		} catch (error) {
			if (!alive) return;
			relatedError = describeApiError(error);
		} finally {
			if (alive) relatedLoading = false;
		}
	}

	async function loadTimeline(
		target: AlertItem,
		windowSeconds: number = timelineWindow
	): Promise<void> {
		if (isFlowlessFlowId(target.flow_id)) {
			timelineRequestToken += 1;
			timeline = null;
			timelineError = null;
			timelineLoading = false;
			return;
		}
		const token = ++timelineRequestToken;
		timelineLoading = true;
		timelineError = null;
		try {
			const data = await getAlertTimeline(target.alert_id, {
				sensor_id: target.sensor_id,
				window_seconds: windowSeconds
			});
			if (!alive || token !== timelineRequestToken || detail.alert_id !== target.alert_id) {
				return;
			}
			timeline = data;
		} catch (error) {
			if (!alive || token !== timelineRequestToken) return;
			timelineError = describeApiError(error);
		} finally {
			if (alive && token === timelineRequestToken) timelineLoading = false;
		}
	}

	function changeTimelineWindow(seconds: number): void {
		if (seconds === timelineWindow || isFlowlessFlowId(detail.flow_id)) return;
		timelineWindow = seconds;
		timelineOpenError = null;
		void loadTimeline(detail, seconds);
	}

	async function openTimelineAlert(entry: TimelineEntry): Promise<void> {
		if (!entry.alert_id || timelineOpeningId) return;
		if (entry.alert_id === detail.alert_id) return;
		timelineOpeningId = entry.alert_id;
		timelineOpenError = null;
		try {
			const fresh = await getAlert(entry.alert_id, { sensor_id: detail.sensor_id });
			if (!alive) return;
			onOpenAlert(fresh);
		} catch (error) {
			if (!alive) return;
			timelineOpenError = `无法打开告警 ${entry.alert_id}：${describeApiError(error)}`;
		} finally {
			if (alive) timelineOpeningId = null;
		}
	}

	async function loadPcap(target: AlertItem): Promise<void> {
		pcapLoading = true;
		pcapError = null;
		try {
			const data = await listPcap({
				alert_id: target.alert_id,
				sensor_id: target.sensor_id,
				limit: 50
			});
			if (!alive) return;
			pcapItems = data.items;
		} catch (error) {
			if (!alive) return;
			pcapError = describeApiError(error);
		} finally {
			if (alive) pcapLoading = false;
		}
	}

	async function loadPayload(target: AlertItem): Promise<void> {
		const token = ++payloadRequestToken;
		payloadLoading = true;
		payloadError = null;
		try {
			const data = await getAlertPayload(target.alert_id, {
				sensor_id: target.sensor_id
			});
			if (!alive || token !== payloadRequestToken || detail.alert_id !== target.alert_id) {
				return;
			}
			payload = data;
		} catch (error) {
			if (!alive || token !== payloadRequestToken) return;
			payloadError = describeApiError(error);
		} finally {
			if (alive && token === payloadRequestToken) payloadLoading = false;
		}
	}

	async function handleExport(): Promise<void> {
		if (exportBusy) return;
		exportBusy = true;
		exportError = null;
		try {
			const result = await downloadAlertExport(detail.alert_id, {
				sensor_id: detail.sensor_id
			});
			const filename = alertExportFilename(detail.alert_id, result.filename);
			const objectUrl = URL.createObjectURL(result.blob);
			const anchor = document.createElement('a');
			anchor.href = objectUrl;
			anchor.download = filename;
			document.body.appendChild(anchor);
			anchor.click();
			anchor.remove();
			setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
		} catch (error) {
			exportError = `导出失败：${describeApiError(error)}`;
		} finally {
			exportBusy = false;
		}
	}

	async function loadRawEve(target: AlertItem = detail): Promise<void> {
		if (rawEveLoaded && !rawEveError) return;
		if (rawEveRequest) return rawEveRequest;
		rawEveLoading = true;
		rawEveError = null;
		const request = (async () => {
			try {
				const data = await getAlertRaw(target.alert_id, { sensor_id: target.sensor_id });
				if (!alive) return;
				rawEve = data.raw || '';
				rawEveLoaded = true;
			} catch (error) {
				if (!alive) return;
				rawEveError = `原始告警记录加载失败：${describeApiError(error)}`;
			} finally {
				if (alive) rawEveLoading = false;
				rawEveRequest = null;
			}
		})();
		rawEveRequest = request;
		return request;
	}

	async function handleDownload(item: PcapItem): Promise<void> {
		if (pcapDownloading) return;
		pcapDownloadError = null;
		pcapDownloading = item.flow_id;
		try {
			const result = await downloadPcap(item.flow_id, {
				sensor_id: item.sensor_id || detail.sensor_id
			});
			const filename = pcapDownloadFilename(item.flow_id, result.filename);
			const objectUrl = URL.createObjectURL(result.blob);
			const anchor = document.createElement('a');
			anchor.href = objectUrl;
			anchor.download = filename;
			document.body.appendChild(anchor);
			anchor.click();
			anchor.remove();
			setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
		} catch (error) {
			pcapDownloadError = `下载失败：${describeApiError(error)}`;
		} finally {
			pcapDownloading = null;
		}
	}
</script>

<div class="fixed inset-0 z-40 flex justify-end">
	<button
		type="button"
		class="absolute inset-0 cursor-default bg-overlay"
		aria-label="关闭告警详情"
		onclick={onClose}
	></button>

	<div
		class="relative z-50 flex h-full w-full max-w-[min(94vw,680px)] min-w-0 flex-col border-l border-line bg-surface shadow-[var(--shadow-drawer)]"
		role="dialog"
		aria-modal="true"
		aria-label="告警详情"
		use:modalFocus={{ onCancel: onClose, initialFocus: '[data-drawer-title]' }}
	>
		<AlertDrawerHeader
			{detail}
			{stateStatus}
			loading={detailLoading}
			{exportBusy}
			onExport={() => void handleExport()}
			{onClose}
		/>

		{#if detail.host_compromised}
			<div
				class="shrink-0 break-words border-b border-l-[3px] border-danger-line border-l-danger bg-danger-bg px-4 py-2 text-[12px] text-danger"
				role="alert"
				data-testid="alert-host-compromised-banner"
			>
				{hostCompromisedBannerText(detail)}
			</div>
		{/if}
		{#if detailError}
			<div
				class="shrink-0 border-b border-l-[3px] border-warn-line border-l-warn bg-warn-bg px-4 py-2 text-[12px] text-warn"
			>
				{detailError}
			</div>
		{/if}
		{#if exportError}
			<div
				class="shrink-0 break-words border-b border-l-[3px] border-danger-line border-l-danger bg-danger-bg px-4 py-2 text-[12px] text-danger"
				role="alert"
			>
				{exportError}
			</div>
		{/if}

		<div
			class="flex shrink-0 items-stretch overflow-x-auto border-b border-line bg-surface px-1.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
			role="tablist"
			aria-label="告警详情页签"
			tabindex="-1"
			onkeydown={handleTabKeydown}
		>
			{#each DRAWER_TABS as tab (tab.key)}
				<button
					type="button"
					id={`alert-tab-${tab.key}`}
					role="tab"
					class="-mb-px inline-flex h-9 shrink-0 items-center border-b-2 px-2.5 text-[12px] leading-none whitespace-nowrap transition-colors duration-150 motion-reduce:transition-none {activeTab ===
					tab.key
						? 'border-primary font-semibold text-ink'
						: 'border-transparent text-ink-3 hover:text-ink'}"
					aria-selected={activeTab === tab.key}
					aria-controls={`alert-panel-${tab.key}`}
					tabindex={activeTab === tab.key ? 0 : -1}
					onclick={() => selectTab(tab.key)}
				>
					{tab.label}
				</button>
			{/each}
		</div>

		<div class="min-h-0 flex-1 overflow-y-auto" data-testid="alert-drawer-scroll">
			<div
				class="divide-y divide-line"
				id="alert-panel-content"
				role="tabpanel"
				aria-labelledby="alert-tab-content"
				hidden={activeTab !== 'content'}
			>
				<AlertInteractionTab
					{detail}
					{rawEveLoading}
					{rawEveError}
					{rawEveLoaded}
					{behaviorEvidence}
					{anomalyEvidence}
					onRetryRaw={() => void loadRawEve(detail)}
					{payload}
					{payloadLoading}
					{payloadError}
					onRetryPayload={() => void loadPayload(detail)}
					{pcapItems}
					{pcapLoading}
					{pcapError}
					{pcapDownloadError}
					{pcapDownloading}
					onDownloadPcap={(item) => void handleDownload(item)}
				/>
			</div>
			<div
				class="divide-y divide-line"
				id="alert-panel-timeline"
				role="tabpanel"
				aria-labelledby="alert-tab-timeline"
				hidden={activeTab !== 'timeline'}
			>
				<AlertTimelineTab
					{detail}
					{timeline}
					loading={timelineLoading}
					error={timelineError}
					windowSeconds={timelineWindow}
					onWindowChange={changeTimelineWindow}
					onOpenAlert={(entry) => void openTimelineAlert(entry)}
					openingAlertId={timelineOpeningId}
					openError={timelineOpenError}
				/>
			</div>
			<div
				class="divide-y divide-line"
				id="alert-panel-related"
				role="tabpanel"
				aria-labelledby="alert-tab-related"
				hidden={activeTab !== 'related'}
			>
				<AlertRelatedTab
					{related}
					loading={relatedLoading}
					error={relatedError}
					{onOpenAlert}
				/>
			</div>
			<div
				class="divide-y divide-line"
				id="alert-panel-triage"
				role="tabpanel"
				aria-labelledby="alert-tab-triage"
				hidden={activeTab !== 'triage'}
			>
				<AlertTriageAiTab
					{detail}
					{triageState}
					{stateLoading}
					{stateError}
					{busy}
					{actionError}
					{actionNotice}
					{canWrite}
					{readOnlyReason}
					{onReloadState}
					{onTriage}
				/>
			</div>
			<div
				class="divide-y divide-line"
				id="alert-panel-detail"
				role="tabpanel"
				aria-labelledby="alert-tab-detail"
				hidden={activeTab !== 'detail'}
			>
				<AlertDetailTab
					{detail}
					{rawEve}
					{rawEveLoading}
					{rawEveError}
					{rawEveLoaded}
					onLoadRaw={() => void loadRawEve(detail)}
				/>
			</div>
		</div>
	</div>
</div>
