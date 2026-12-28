<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { resolve } from '$app/paths';

	import {
		createSuppression,
		deleteSuppression,
		describeApiError,
		downloadAlertExport,
		downloadPcap,
		getAlert,
		getAlertRaw,
		getAlertTimeline,
		getRelatedAlerts,
		listPcap,
		listSuppressions,
		type AlertItem,
		type AlertRelated,
		type AlertState,
		type AlertStateStatus,
		type AlertTimeline,
		type PcapItem,
		type Suppression,
		type SuppressionMatchType
	} from '$lib/api/client';
	import {
		SUPPRESSION_STATUS_WEEKDAYS,
		WEEKDAY_LABELS,
		alertExportFilename,
		buildSuppressionRequest,
		isValidMatchType,
		pcapDownloadFilename,
		resolveSuppressionExpiry,
		suppressionErrorMessage,
		suppressionSuggestions,
		suppressionWindowLabel,
		validateNote,
		validateSuppressionForm
	} from '$lib/alerts/actions';
	import AlertAiPanel from '$lib/components/alerts/AlertAiPanel.svelte';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { sourceDisplayName } from '$lib/rules/format';
	import { modalFocus } from '$lib/ui/dialog';
	import {
		actionLabel,
		categoryLabel,
		eventTypeLabel,
		formatAlertEndpoints,
		formatBytes,
		formatFlowId,
		hostCompromisedBannerText,
		isUnspecifiedAddress,
		mitreTacticLabel,
		mitreTechniqueLabel,
		pcapRefStatusLabel,
		protocolLabel,
		redactUpstreamNames,
		sanitizeSignatureText,
		resolveTriageStatus,
		ruleDirectionLabel,
		severityBadge,
		signatureLabel,
		signatureOriginal,
		signatureTitle,
		statusActionLabel,
		timelineKindLabel,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { parseBehaviorEvidence } from '$lib/alerts/behavior';
	import { needsRawEvidence, parseAnomalyEvidence } from '$lib/alerts/anomaly';
	import { formatAsn, formatCountryLabel } from '$lib/alerts/geo';
	import { passiveHostProfileHref } from '$lib/assets/passive';
	import { criticalityMeta } from '$lib/assets/model';
	import {
		RELATED_GROUP_LIMIT,
		buildRelatedSummary,
		relatedExpandLabel,
		relatedSummaryNote,
		relatedVisibleCount,
		timelineExpandLabel,
		timelineVisibleCount,
		type RelatedGroupKey
	} from '$lib/alerts/related';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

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

	const assetsPath = resolve('/assets');
	let alive = false;

	// --- detail / related / timeline / pcap ---------------------------------
	// The drawer remounts for each selected alert, so capture the initial prop once.
	let detail = $state<AlertItem>(untrack(() => alert));
	let detailError = $state<string | null>(null);

	let related = $state<AlertRelated | null>(null);
	let relatedError = $state<string | null>(null);
	let relatedLoading = $state(true);

	let timeline = $state<AlertTimeline | null>(null);
	let timelineError = $state<string | null>(null);
	let timelineLoading = $state(true);

	let pcapItems = $state<PcapItem[]>([]);
	let pcapLoading = $state(true);
	let pcapError = $state<string | null>(null);
	let pcapDownloadError = $state<string | null>(null);
	let pcapDownloading = $state<string | null>(null);

	// --- export -------------------------------------------------------------
	let exportBusy = $state(false);
	let exportError = $state<string | null>(null);
	let rawEve = $state<string | null>(null);
	let rawEveLoading = $state(false);
	let rawEveError = $state<string | null>(null);
	let rawEveLoaded = $state(false);
	let rawEveRequest: Promise<void> | null = null;

	// --- suppressions -------------------------------------------------------
	let suppressions = $state<Suppression[]>([]);
	let suppressionsError = $state<string | null>(null);
	let suppressionsLoading = $state(true);
	let suppressionHasMore = $state(false);
	let suppressionBusy = $state(false);
	let suppressionDeleting = $state<string | null>(null);
	let suppressionError = $state<string | null>(null);
	let suppressionNotice = $state<string | null>(null);

	let suggestions = $derived(suppressionSuggestions(detail));
	let matchType = $state<SuppressionMatchType>('signature');
	let matchValue = $state(untrack(() => String(alert.signature_id)));
	let suppressionReason = $state('');
	let expiresLocal = $state('');
	let selectedWeekdays = $state<number[]>([...SUPPRESSION_STATUS_WEEKDAYS]);
	let startTime = $state('');
	let endTime = $state('');

	// --- note ---------------------------------------------------------------
	let noteDraft = $state('');
	let noteDirty = $state(false);
	let noteSyncedKey = $state('');
	let noteError = $state<string | null>(null);
	let noteBytes = $derived(new TextEncoder().encode(noteDraft).length);

	$effect(() => {
		const current = triageState;
		if (!current) return;
		const key = `${current.alert_id}:${current.updated_at ?? ''}`;
		if (key === noteSyncedKey) return;
		noteSyncedKey = key;
		// A status PATCH changes updated_at; keep an unsaved textarea draft.
		if (!noteDirty) {
			noteDraft = current.note ?? '';
			noteError = null;
		}
	});

	async function loadDetail(target: AlertItem): Promise<void> {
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

	async function loadTimeline(target: AlertItem): Promise<void> {
		timelineLoading = true;
		timelineError = null;
		try {
			const data = await getAlertTimeline(target.alert_id, { sensor_id: target.sensor_id });
			if (!alive) return;
			timeline = data;
		} catch (error) {
			if (!alive) return;
			timelineError = describeApiError(error);
		} finally {
			if (alive) timelineLoading = false;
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

	async function loadSuppressions(): Promise<void> {
		suppressionsLoading = true;
		suppressionsError = null;
		try {
			const data = await listSuppressions({ limit: 50 });
			if (!alive) return;
			suppressions = data.items;
			suppressionHasMore = Boolean(data.next_cursor);
		} catch (error) {
			if (!alive) return;
			suppressionsError = describeApiError(error);
		} finally {
			if (alive) suppressionsLoading = false;
		}
	}

	onMount(() => {
		alive = true;
		void loadDetail(alert);
		void loadRelated(alert);
		void loadTimeline(alert);
		void loadPcap(alert);
		void loadSuppressions();
		if (needsRawEvidence(alert.rule_source)) {
			void loadRawEve(alert);
		}
		return () => {
			alive = false;
		};
	});

	// --- triage actions -----------------------------------------------------
	async function triage(status: AlertStateStatus): Promise<void> {
		if (!canWrite || busy) return;
		noteError = null;
		await onTriage(detail, status);
	}

	async function saveNote(): Promise<void> {
		if (!canWrite || busy || !triageState) return;
		const validation = validateNote(noteDraft);
		if (validation) {
			noteError = validation;
			return;
		}
		noteError = null;
		const ok = await onTriage(
			detail,
			(triageState?.status as AlertStateStatus | undefined) ?? 'open',
			noteDraft
		);
		if (ok) noteDirty = false;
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

	// --- suppression actions ------------------------------------------------
	function handleMatchTypeChange(event: Event): void {
		const value = (event.currentTarget as HTMLSelectElement).value;
		if (!isValidMatchType(value)) return;
		matchType = value;
		matchValue = suggestions[value];
		suppressionError = null;
		suppressionNotice = null;
	}

	function toggleWeekday(day: number): void {
		if (selectedWeekdays.includes(day)) {
			selectedWeekdays = selectedWeekdays.filter((value) => value !== day);
		} else {
			selectedWeekdays = [...selectedWeekdays, day].sort((left, right) => left - right);
		}
	}

	async function submitSuppression(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canWrite || suppressionBusy) return;
		suppressionError = null;
		suppressionNotice = null;
		const expiry = resolveSuppressionExpiry(expiresLocal);
		if (expiry.error) {
			suppressionError = expiry.error;
			return;
		}
		const expiresIso = expiry.iso ?? '';
		const form = {
			match_type: matchType,
			match_value: matchValue,
			reason: suppressionReason,
			expires_at: expiresIso,
			weekdays: selectedWeekdays,
			start_time: startTime,
			end_time: endTime
		};
		const validation = validateSuppressionForm(form);
		if (validation) {
			suppressionError = validation;
			return;
		}
		suppressionBusy = true;
		try {
			const created = await createSuppression(buildSuppressionRequest(form, expiresIso));
			suppressionsError = null;
			suppressions = [created, ...suppressions].slice(0, 50);
			if (suppressions.length === 50) suppressionHasMore = true;
			suppressionNotice = '已创建抑制规则';
			suppressionReason = '';
			expiresLocal = '';
			selectedWeekdays = [...SUPPRESSION_STATUS_WEEKDAYS];
			startTime = '';
			endTime = '';
		} catch (error) {
			suppressionError = suppressionErrorMessage(error);
		} finally {
			suppressionBusy = false;
		}
	}

	async function removeSuppression(item: Suppression): Promise<void> {
		if (!canWrite || suppressionDeleting) return;
		if (typeof confirm === 'function' && !confirm('确定删除该抑制规则？')) return;
		suppressionError = null;
		suppressionNotice = null;
		suppressionDeleting = item.id;
		try {
			await deleteSuppression(item.id);
			suppressionsError = null;
			suppressions = suppressions.filter((row) => row.id !== item.id);
			suppressionNotice = '已删除抑制规则';
		} catch (error) {
			suppressionError = suppressionErrorMessage(error);
		} finally {
			suppressionDeleting = null;
		}
	}

	const matchTypeMeta: Record<
		SuppressionMatchType,
		{ label: string; placeholder: string; hint: string }
	> = {
		signature: {
			label: '规则（规则编号或规则签名）',
			placeholder: '如 2010935 或完整规则文本',
			hint: '数字优先按规则编号匹配，其余按规则签名文本精确匹配。'
		},
		category: {
			label: '分类',
			placeholder: '输入告警分类名称',
			hint: '精确匹配告警分类名称（去除首尾空白）。'
		},
		tag: {
			label: '标签',
			placeholder: '如 scan',
			hint: '命中告警任一标签即可。'
		},
		mitre_tactic: {
			label: 'MITRE 战术',
			placeholder: '如 TA0001 或 Initial Access',
			hint: '匹配 MITRE 战术编号或名称。'
		},
		src_ip: {
			label: '来源 IP',
			placeholder: '如 192.0.2.10 或 2001:db8::1',
			hint: 'IPv4/IPv6 精确匹配告警来源地址，自动规范化格式。'
		},
		dst_ip: {
			label: '目标 IP',
			placeholder: '如 198.51.100.20 或 2001:db8::2',
			hint: 'IPv4/IPv6 精确匹配告警目标地址，自动规范化格式。'
		},
		cidr: {
			label: 'CIDR 网段',
			placeholder: '如 10.0.0.0/8 或 2001:db8::/32',
			hint: '告警来源 IP 或目标 IP 落入任一网段即命中；主机位会被掩掉，支持裸 IP（按 /32 或 /128）。'
		},
		port: {
			label: '目的端口',
			placeholder: '0-65535，如 443',
			hint: '仅匹配告警目的端口；0 表示端口缺失时的默认值。'
		},
		domain: {
			label: '域名',
			placeholder: '如 example.com（不支持通配符）',
			hint: '精确匹配告警原始记录中的 DNS 查询、TLS SNI 或 HTTP Host；忽略大小写与末尾点，无域名不命中。'
		}
	};

	const matchTypeLabels: Record<string, string> = Object.fromEntries(
		Object.entries(matchTypeMeta).map(([type, meta]) => [type, meta.label])
	);

	let detailFields = $derived([
		{ label: '告警 ID', value: detail.alert_id, mono: true },
		{ label: '传感器', value: detail.sensor_id, mono: true },
		{ label: '流记录编号', value: formatFlowId(detail.flow_id), mono: true },
		{ label: '流关联标识', value: detail.community_id || '—', mono: true },
		{ label: '规则编号', value: String(detail.signature_id), mono: true },
		{ label: '事件类型', value: eventTypeLabel(detail.event_type), mono: false },
		{ label: '动作', value: detail.action ? actionLabel(detail.action) : '—', mono: false },
		{ label: '规则来源', value: detail.rule_source ? sourceDisplayName(detail.rule_source) : '—', mono: false },
		{
			label: '规则方向',
			value: detail.rule_direction ? ruleDirectionLabel(detail.rule_direction) : '—',
			mono: false
		},
		{
			label: 'MITRE 战术',
			value: mitreTacticLabel(detail.mitre_tactic_id, detail.mitre_tactic_name) || '—',
			mono: false
		},
		{
			label: 'MITRE 技术',
			value:
				mitreTechniqueLabel(detail.mitre_technique_id, detail.mitre_technique_name) || '—',
			mono: false
		},
		{ label: '标签', value: detail.tags.join(', ') || '—', mono: false },
		{ label: 'CVE', value: detail.cve.join(', ') || '—', mono: false },
		{ label: '源资产', value: detail.src_asset || '—', mono: false },
		{ label: '目标资产', value: detail.dst_asset || '—', mono: false },
		{ label: '资产组', value: detail.asset_group || '—', mono: false },
		{
			label: '关键级别',
			value: detail.criticality ? criticalityMeta(detail.criticality).label : '—',
			mono: false
		},
		{ label: '抓包文件', value: pcapRefStatusLabel(detail.pcap_ref), mono: false }
	]);

	let behaviorEvidence = $derived(
		detail.rule_source === 'behavior' ? parseBehaviorEvidence(rawEve) : null
	);
	let anomalyEvidence = $derived(
		detail.rule_source === 'protocol_anomaly' ? parseAnomalyEvidence(rawEve) : null
	);

	const relatedSummary = $derived(related ? buildRelatedSummary(related) : null);
	let relatedExpandedSteps = $state<Partial<Record<RelatedGroupKey, number>>>({});
	let relatedCollapsed = $state<Partial<Record<RelatedGroupKey, boolean>>>({});
	let timelineExpandedSteps = $state(0);
	let timelineListEl = $state<HTMLOListElement | null>(null);
	let timelineVisible = $derived(
		timeline ? timelineVisibleCount(timelineExpandedSteps, timeline.items.length) : 0
	);

	function toggleRelatedGroup(key: RelatedGroupKey): void {
		relatedCollapsed = { ...relatedCollapsed, [key]: !(relatedCollapsed[key] ?? false) };
	}

	async function expandRelatedGroup(key: RelatedGroupKey): Promise<void> {
		const group = relatedSummary?.groups.find((entry) => entry.key === key);
		const nextSteps = (relatedExpandedSteps[key] ?? 0) + 1;
		relatedExpandedSteps = {
			...relatedExpandedSteps,
			[key]: nextSteps
		};
		if (!group) return;
		const nextVisible = relatedVisibleCount(nextSteps, group.count);
		if (nextVisible >= group.count) {
			// The expand button disappears after the final batch; move focus to
			// the last newly revealed row so it never falls back to <body>.
			await tick();
			const rows = document
				.getElementById(`related-${group.domKey}-panel`)
				?.querySelectorAll<HTMLButtonElement>('ul li button');
			const last = rows?.[rows.length - 1];
			if (last) last.focus();
		}
	}

	async function expandTimeline(): Promise<void> {
		timelineExpandedSteps += 1;
		if (!timeline) return;
		const nextVisible = timelineVisibleCount(timelineExpandedSteps, timeline.items.length);
		if (nextVisible >= timeline.items.length) {
			await tick();
			const entries = timelineListEl?.querySelectorAll<HTMLElement>('li');
			const last = entries?.[entries.length - 1];
			if (last) last.focus();
		}
	}

	let stateStatus = $derived(resolveTriageStatus(triageState?.status, alert.triage_status));
	let stateMeta = $derived(triageStatusMeta(stateStatus));

	const statusDotClass: Record<AlertStateStatus, string> = {
		open: 'bg-st-open',
		acknowledged: 'bg-st-ack',
		closed: 'bg-st-closed',
		false_positive: 'bg-st-fp'
	};

	function severityBandClass(code: number): string {
		if (code === 1) return 'bg-sev1-signal';
		if (code === 2) return 'bg-sev2-signal';
		if (code === 3) return 'bg-sev3-signal';
		return 'bg-sev4-signal';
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
		class="relative z-50 flex h-full w-full max-w-[min(92vw,560px)] min-w-0 flex-col border-l border-line bg-surface shadow-[var(--shadow-drawer)]"
		role="dialog"
		aria-modal="true"
		aria-label="告警详情"
		use:modalFocus={{ onCancel: onClose, initialFocus: '[data-drawer-title]' }}
	>
		<span
			aria-hidden="true"
			class="h-[3px] w-full shrink-0 {severityBandClass(detail.severity)}"
		></span>
		<header
			class="sticky top-0 z-10 flex items-start gap-2 border-b border-line bg-surface px-3 py-2.5 sm:gap-3 sm:px-4 sm:py-3"
		>
			<div class="min-w-0 flex-1">
				<div class="flex flex-wrap items-center gap-1.5">
					<span class="badge {severityBadge(detail.severity).className}">
						{severityBadge(detail.severity).label}
					</span>
					<span class="inline-flex items-center gap-1.5 text-[12px] text-ink-2">
						<span
							class="h-1.5 w-1.5 shrink-0 rounded-full {statusDotClass[stateStatus]}"
						></span>
						{stateMeta.label}
					</span>
				</div>
				<h2
					data-drawer-title="true"
					tabindex="-1"
					class="mt-1 break-words text-[15px] leading-5 font-semibold text-ink"
				>
					{signatureLabel(detail.signature, detail.signature_zh)}
				</h2>
				{#if signatureOriginal(detail.signature, detail.signature_zh)}
					<p
						data-testid="alert-signature-original"
						class="mt-0.5 break-words text-[11px] leading-4 text-ink-3"
					>
						原文：{signatureOriginal(detail.signature, detail.signature_zh)}
					</p>
				{/if}
				<p class="num mt-0.5 break-all text-[12px] text-ink-3">
					{detail.sensor_id} · {detail.alert_id}
				</p>
				<p class="num mt-0.5 break-all text-[12px] text-ink-2">
					{formatAlertEndpoints(detail)} · {protocolLabel(detail)}
				</p>
			</div>
			<div class="flex shrink-0 items-center gap-1 sm:gap-1.5">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					disabled={exportBusy}
					onclick={() => void handleExport()}
				>
					{exportBusy ? '导出中…' : '导出 JSON'}
				</button>
				<button type="button" class="btn btn-sm btn-ghost" onclick={onClose}>关闭</button>
			</div>
		</header>

		<div class="min-h-0 flex-1 overflow-y-auto">
			{#if detail.host_compromised}
				<div
					class="break-words border-b border-l-[3px] border-danger-line border-l-danger bg-danger-bg px-4 py-2 text-[12px] text-danger"
					role="alert"
					data-testid="alert-host-compromised-banner"
				>
					{hostCompromisedBannerText(detail)}
				</div>
			{/if}
			{#if detailError}
				<div
					class="border-b border-l-[3px] border-warn-line border-l-warn bg-warn-bg px-4 py-2 text-[12px] text-warn"
				>
					{detailError}
				</div>
			{/if}
			{#if exportError}
				<div
					class="break-words border-b border-l-[3px] border-danger-line border-l-danger bg-danger-bg px-4 py-2 text-[12px] text-danger"
					role="alert"
				>
					{exportError}
				</div>
			{/if}

			<div class="divide-y divide-line">

			<!-- Triage -->
			<section class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-[13px] leading-5 font-semibold text-ink">处置</h3>
					<div class="text-[11px] text-ink-3">
						{#if stateLoading && !triageState}
							正在加载处置状态…
						{:else if triageState?.updated_at}
							最近更新：{formatTimestamp(triageState.updated_at ?? '')}
							{#if triageState.assignee_id}
								· 处理人 {triageState.assignee_id}
							{/if}
						{:else if triageState}
							尚未处置（默认待处理）
						{/if}
					</div>
				</div>

				{#if stateError}
					<div
						class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						<span class="break-words">状态加载失败：{stateError}</span>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={onReloadState}
						>
							重试
						</button>
					</div>
				{/if}

				{#if !canWrite}
					<div class="border border-line bg-sunken px-3 py-2 text-[12px] text-ink-3">
						{readOnlyReason}
					</div>
				{/if}

				<div class="flex flex-wrap gap-2">
					<button
						type="button"
						class="btn btn-md btn-primary"
						disabled={!canWrite || busy}
						onclick={() => void triage('acknowledged')}
					>
						{busy ? '处理中…' : statusActionLabel('acknowledged')}
					</button>
					<button
						type="button"
						class="btn btn-md btn-secondary"
						disabled={!canWrite || busy}
						onclick={() => void triage('closed')}
					>
						{statusActionLabel('closed')}
					</button>
					<button
						type="button"
						class="btn btn-md btn-danger"
						disabled={!canWrite || busy}
						onclick={() => void triage('false_positive')}
					>
						{statusActionLabel('false_positive')}
					</button>
					{#if stateStatus !== 'open'}
						<button
							type="button"
							class="btn btn-md btn-ghost"
							disabled={!canWrite || busy}
							onclick={() => void triage('open')}
						>
							{statusActionLabel('open')}
						</button>
					{/if}
				</div>

				{#if actionError}
					<p
						class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
						role="alert"
					>
						{actionError}
					</p>
				{/if}
				{#if actionNotice}
					<p
						class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-2.5 py-1.5 text-[12px] text-ok"
						role="status"
					>
						{actionNotice}
					</p>
				{/if}

				<div class="space-y-1.5">
					<label for="alert-note" class="block text-[12px] font-medium text-ink-2">备注</label>
					<textarea
						id="alert-note"
						rows="3"
						class="w-full border border-line-strong bg-surface px-2 py-1.5 text-[13px] text-ink placeholder:text-ink-4 focus:border-primary focus-visible:border-primary disabled:opacity-60"
						placeholder="记录处置结论、误报原因或后续动作"
						value={noteDraft}
						oninput={(event) => {
							noteDraft = (event.currentTarget as HTMLTextAreaElement).value;
							noteDirty = true;
							noteError = null;
						}}
						disabled={!canWrite || busy}
					></textarea>
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span
							class="text-[11px] {noteBytes > 4096 ? 'text-danger' : 'text-ink-3'}"
						>
							{noteBytes} / 4096 字节
						</span>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							disabled={!canWrite || busy || noteBytes > 4096 || !triageState}
							onclick={() => void saveNote()}
						>
							保存备注
						</button>
					</div>
					{#if noteError}
						<p class="text-[12px] text-danger" role="alert">{noteError}</p>
					{/if}
					{#if triageState?.note}
						<p class="break-words text-[12px] text-ink-3">
							已保存备注：{triageState?.note}
						</p>
					{/if}
				</div>
			</section>

			<!-- AI analysis -->
			<AlertAiPanel alert={detail} {canWrite} />

			<!-- Summary fields -->
			<section class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4">
				<h3 class="text-[13px] leading-5 font-semibold text-ink">基本信息</h3>
				<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
					<div class="min-w-0">
						<dt class="text-[12px] text-ink-3">时间</dt>
						<dd class="num break-words text-[13px] text-ink-2">
							{formatTimestamp(detail.ts)}
						</dd>
					</div>
					<div class="min-w-0">
						<dt class="text-[12px] text-ink-3">分类</dt>
						<dd class="break-words text-[13px] text-ink-2">
							{categoryLabel(detail.category, detail.category_zh) || '—'}
						</dd>
					</div>
					<div class="min-w-0">
						<dt class="text-[12px] text-ink-3">源 → 目的</dt>
						<dd class="num break-all text-[13px] text-ink-2">
							{formatAlertEndpoints(detail)}
						</dd>
					</div>
					<div class="min-w-0">
						<dt class="text-[12px] text-ink-3">协议</dt>
						<dd class="text-[13px] text-ink-2">{protocolLabel(detail)}</dd>
					</div>
				</dl>
			</section>

			<!-- Behavior evidence -->
			{#if detail.rule_source === 'behavior'}
				<section
					class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
					data-testid="alert-behavior-section"
					aria-labelledby="alert-behavior-heading"
				>
					<h3 id="alert-behavior-heading" class="text-[13px] leading-5 font-semibold text-ink">
						行为检测证据
					</h3>
					{#if rawEveLoading && !rawEveLoaded}
						<p class="text-[12px] text-ink-3">正在加载行为检测证据…</p>
					{:else if rawEveError && !rawEveLoaded}
						<div
							class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
							role="alert"
						>
							<span class="break-words">行为检测证据加载失败。</span>
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => void loadRawEve(detail)}
							>
								重试
							</button>
						</div>
					{:else if behaviorEvidence}
						<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
							<div class="min-w-0">
								<dt class="text-[12px] text-ink-3">模型</dt>
								<dd class="break-words text-[13px] text-ink-2">
									{behaviorEvidence.modelLabel}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[12px] text-ink-3">置信度</dt>
								<dd class="num break-words text-[13px] text-ink-2">
									{behaviorEvidence.confidenceLabel || '—'}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[12px] text-ink-3">评分</dt>
								<dd class="num break-words text-[13px] text-ink-2">
									{behaviorEvidence.scoreLabel || '—'}
								</dd>
							</div>
							{#if behaviorEvidence.windowLabel}
								<div class="min-w-0">
									<dt class="text-[12px] text-ink-3">分析窗口</dt>
									<dd class="num break-words text-[13px] text-ink-2">
										{behaviorEvidence.windowLabel}
									</dd>
								</div>
							{/if}
						</dl>
						{#if behaviorEvidence.summary}
							<p
								class="break-words border border-line bg-sunken px-2.5 py-1.5 text-[12px] text-ink-2"
							>
								{behaviorEvidence.summary}
							</p>
						{/if}
						{#if behaviorEvidence.entries.length > 0}
							<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
								{#each behaviorEvidence.entries as entry (entry.label)}
									<div class="min-w-0">
										<dt class="text-[12px] text-ink-3">{entry.label}</dt>
										<dd class="break-words text-[12px] text-ink-2">{entry.value}</dd>
									</div>
								{/each}
							</dl>
						{:else if !behaviorEvidence.summary}
							<p class="text-[12px] text-ink-3">该告警没有可展示的行为检测证据。</p>
						{/if}
					{:else if rawEveLoaded}
						<p class="text-[12px] text-ink-3">该告警没有可展示的行为检测证据。</p>
					{:else}
						<p class="text-[12px] text-ink-3">正在加载行为检测证据…</p>
					{/if}
				</section>
			{/if}

			<!-- Protocol anomaly evidence -->
			{#if detail.rule_source === 'protocol_anomaly'}
				<section
					class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
					data-testid="alert-anomaly-section"
					aria-labelledby="alert-anomaly-heading"
				>
					<h3 id="alert-anomaly-heading" class="text-[13px] leading-5 font-semibold text-ink">
						协议异常证据
					</h3>
					{#if rawEveLoading && !rawEveLoaded}
						<p class="text-[12px] text-ink-3">正在加载协议异常证据…</p>
					{:else if rawEveError && !rawEveLoaded}
						<div
							class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
							role="alert"
						>
							<span class="break-words">协议异常证据加载失败。</span>
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => void loadRawEve(detail)}
							>
								重试
							</button>
						</div>
					{:else if anomalyEvidence}
						<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
							<div class="min-w-0">
								<dt class="text-[12px] text-ink-3">异常类型</dt>
								<dd class="break-words text-[13px] text-ink-2">
									{anomalyEvidence.typeLabel || '未知'}
								</dd>
							</div>
							{#if anomalyEvidence.layerLabel}
								<div class="min-w-0">
									<dt class="text-[12px] text-ink-3">触发层级</dt>
									<dd class="break-words text-[13px] text-ink-2">
										{anomalyEvidence.layerLabel}
									</dd>
								</div>
							{/if}
							<div class="min-w-0">
								<dt class="text-[12px] text-ink-3">事件标识</dt>
								<dd class="break-words text-[13px] text-ink-2">
									{anomalyEvidence.event || '—'}
								</dd>
							</div>
							{#if anomalyEvidence.appProto}
								<div class="min-w-0">
									<dt class="text-[12px] text-ink-3">应用协议</dt>
									<dd class="break-words text-[13px] text-ink-2">
										{anomalyEvidence.appProto}
									</dd>
								</div>
							{/if}
							{#if anomalyEvidence.code}
								<div class="min-w-0">
									<dt class="text-[12px] text-ink-3">错误码</dt>
									<dd class="break-words text-[13px] text-ink-2">
										{anomalyEvidence.code}
									</dd>
								</div>
							{/if}
							{#if anomalyEvidence.description}
								<div class="min-w-0 sm:col-span-2">
									<dt class="text-[12px] text-ink-3">描述</dt>
									<dd class="break-words text-[13px] text-ink-2">
										{anomalyEvidence.description}
									</dd>
								</div>
							{/if}
						</dl>
					{:else if rawEveLoaded}
						<p class="text-[12px] text-ink-3">该告警没有可展示的协议异常证据。</p>
					{:else}
						<p class="text-[12px] text-ink-3">正在加载协议异常证据…</p>
					{/if}
				</section>
			{/if}

			<!-- Geo -->
			<section
				class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
				data-testid="alert-geo-section"
				aria-labelledby="alert-geo-heading"
			>
				<h3 id="alert-geo-heading" class="text-[13px] leading-5 font-semibold text-ink">
					地理信息
				</h3>
				<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
					<div class="min-w-0" data-testid="alert-geo-src">
						<dt class="text-[12px] text-ink-3">来源 IP</dt>
						<dd class="min-w-0 break-words text-[13px] text-ink-2">
							{#if isUnspecifiedAddress(detail.src_ip)}
								<span class="num break-all" data-testid="alert-geo-src-ip">—</span>
								<span
									class="mt-0.5 block text-[12px] text-ink-3"
									data-testid="alert-geo-src-unavailable"
								>
									无可用地理信息
								</span>
							{:else}
								<span class="num break-all" data-testid="alert-geo-src-ip">{detail.src_ip}</span>
								<span class="mt-0.5 block text-[12px] text-ink-3">
									国家/地区：
									<span data-testid="alert-geo-src-country">
										{formatCountryLabel(detail.src_country, detail.src_ip)}
									</span>
									<span aria-hidden="true"> · </span>
									ASN：
									<span class="num" data-testid="alert-geo-src-asn">
										{formatAsn(detail.src_asn)}
									</span>
								</span>
								<!-- eslint-disable svelte/no-navigation-without-resolve -->
								<a
									class="btn btn-sm btn-secondary mt-1.5"
									data-testid="alert-src-ip-profile"
									href={passiveHostProfileHref(detail.src_ip, 7, assetsPath)}
									title="在被动发现中查看来源 IP 的主机画像"
								>
									查看 IP 画像
								</a>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
							{/if}
						</dd>
					</div>
					<div class="min-w-0" data-testid="alert-geo-dst">
						<dt class="text-[12px] text-ink-3">目的 IP</dt>
						<dd class="min-w-0 break-words text-[13px] text-ink-2">
							{#if isUnspecifiedAddress(detail.dest_ip)}
								<span class="num break-all" data-testid="alert-geo-dst-ip">—</span>
								<span
									class="mt-0.5 block text-[12px] text-ink-3"
									data-testid="alert-geo-dst-unavailable"
								>
									无可用地理信息
								</span>
							{:else}
								<span class="num break-all" data-testid="alert-geo-dst-ip">{detail.dest_ip}</span>
								<span class="mt-0.5 block text-[12px] text-ink-3">
									国家/地区：
									<span data-testid="alert-geo-dst-country">
										{formatCountryLabel(detail.dst_country, detail.dest_ip)}
									</span>
									<span aria-hidden="true"> · </span>
									ASN：
									<span class="num" data-testid="alert-geo-dst-asn">
										{formatAsn(detail.dst_asn)}
									</span>
								</span>
								<!-- eslint-disable svelte/no-navigation-without-resolve -->
								<a
									class="btn btn-sm btn-secondary mt-1.5"
									data-testid="alert-dst-ip-profile"
									href={passiveHostProfileHref(detail.dest_ip, 7, assetsPath)}
									title="在被动发现中查看目的 IP 的主机画像"
								>
									查看 IP 画像
								</a>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
							{/if}
						</dd>
					</div>
				</dl>
			</section>

			<!-- Related alerts -->
			<section class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="flex items-center gap-1">
						<h3 class="text-[13px] leading-5 font-semibold text-ink">关联告警</h3>
						<InfoHint
							text={`关联按流、五元组、源地址、目标地址四组分别查询，同一告警可能同时属于多组，因此四组合计会大于去重后的条数；每组最多返回 ${RELATED_GROUP_LIMIT} 条，达到上限时标注结果已截断。默认每组展示前 3 条代表性记录，可逐批展开或收起分组。`}
							label="关联告警"
						/>
					</div>
					{#if relatedSummary}
						<span class="text-[11px] text-ink-3">
							窗口 ±{formatNumber(relatedSummary.windowSeconds)} 秒
							{#if relatedSummary.truncated}· 结果已截断{/if}
						</span>
					{/if}
				</div>
				{#if relatedLoading}
					<p class="text-[12px] text-ink-3">正在加载关联告警…</p>
				{:else if relatedError}
					<p
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						{relatedError}
					</p>
				{:else if relatedSummary}
					<div
						class="grid grid-cols-4 divide-x divide-line border border-line bg-sunken"
						data-testid="related-summary"
					>
						{#each relatedSummary.counts as entry (entry.key)}
							<div
								class="min-w-0 px-2 py-1.5"
								data-testid={`related-count-${entry.domKey}`}
							>
								<span class="block truncate text-[11px] leading-4 text-ink-3"
									>{entry.shortLabel}</span
								>
								<span class="num block text-[15px] leading-5 font-semibold text-ink"
									>{formatNumber(entry.count)}</span
								>
							</div>
						{/each}
					</div>
					{#if relatedSummary.total === 0}
						<p class="text-[12px] text-ink-3" data-testid="related-empty">
							窗口内未发现关联告警。
						</p>
					{:else}
						<p class="text-[11px] leading-4 text-ink-3" data-testid="related-summary-note">
							{relatedSummaryNote(relatedSummary)}
							{#if relatedSummary.truncated}
								· 结果已截断（每组最多 {RELATED_GROUP_LIMIT} 条）
							{/if}
						</p>
						<div class="space-y-2">
							{#each relatedSummary.groups as group (group.key)}
								{#if group.count > 0}
									{@const collapsed = relatedCollapsed[group.key] ?? false}
									{@const panelId = `related-${group.domKey}-panel`}
									{@const visible = relatedVisibleCount(
										relatedExpandedSteps[group.key] ?? 0,
										group.count
									)}
									{@const expandLabel = relatedExpandLabel(visible, group.count)}
									<div
										class="border border-line bg-surface"
										data-testid={`related-group-${group.domKey}`}
									>
										<button
											type="button"
											class="flex w-full min-w-0 items-start gap-2 px-2.5 py-2 text-left transition-colors duration-150 hover:bg-row-hover motion-reduce:transition-none"
											aria-expanded={!collapsed}
											aria-controls={panelId}
											onclick={() => toggleRelatedGroup(group.key)}
										>
											<span
												class="mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center text-ink-3"
												aria-hidden="true"
											>
												<svg
													viewBox="0 0 12 12"
													width="12"
													height="12"
													fill="none"
													stroke="currentColor"
													stroke-width="1.5"
													stroke-linecap="square"
													class={collapsed ? '' : 'rotate-90'}
												>
													<path d="M4 2l4 4-4 4" />
												</svg>
											</span>
											<span class="min-w-0 flex-1">
												<span
													class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5"
												>
													<span class="text-[13px] leading-5 font-medium text-ink"
														>{group.label}</span
													>
													<span class="num text-[11px] leading-4 text-ink-3"
														>{formatNumber(group.count)} 条</span
													>
													{#if group.latestTs}
														<span class="num ml-auto text-[11px] leading-4 text-ink-3"
															>最近 {formatTimestamp(group.latestTs)}</span
														>
													{/if}
												</span>
												{#if group.primarySignature}
													<span
														class="mt-0.5 block truncate text-[11px] leading-4 text-ink-3"
													>
														主要签名：{group.primarySignature.label}（{formatNumber(
															group.primarySignature.count
														)} 条）
													</span>
												{/if}
											</span>
										</button>
										<div id={panelId} hidden={collapsed}>
											{#if !collapsed}
												<ul class="divide-y divide-line border-t border-line">
													{#each group.items.slice(0, visible) as item, index (`${group.key}:${item.sensor_id}:${item.alert_id}:${item.ts}:${index}`)}
														<li class="relative">
															<span
																aria-hidden="true"
																class="absolute top-0 left-0 h-full w-[3px] {severityBandClass(
																	item.severity
																)}"
															></span>
															<button
																type="button"
																class="flex w-full min-w-0 items-center gap-2 py-1.5 pr-2 pl-3 text-left text-[12px] transition-colors duration-150 hover:bg-row-hover motion-reduce:transition-none"
																onclick={() => onOpenAlert(item)}
															>
																<span
																	class="badge shrink-0 {severityBadge(item.severity).className}"
																>
																	{severityBadge(item.severity).label}
																</span>
																<span class="min-w-0 flex-1">
																	<span
																		class="block truncate text-ink"
																		title={signatureTitle(item.signature, item.signature_zh)}
																		>{signatureLabel(item.signature, item.signature_zh)}</span
																	>
																	<span
																		class="num mt-0.5 block truncate text-[11px] text-ink-3 sm:hidden"
																		>{formatTimestamp(item.ts)}</span
																	>
																</span>
																<span
																	class="num hidden shrink-0 text-[11px] text-ink-3 sm:inline"
																	>{formatTimestamp(item.ts)}</span
																>
															</button>
														</li>
													{/each}
												</ul>
												{#if expandLabel}
													<div class="border-t border-line px-2.5 py-1.5">
														<button
															type="button"
															class="btn btn-sm btn-secondary"
															onclick={() => expandRelatedGroup(group.key)}
														>
															{expandLabel}
														</button>
													</div>
												{/if}
											{/if}
										</div>
									</div>
								{/if}
							{/each}
						</div>
					{/if}
				{/if}
			</section>

			<!-- Timeline -->
			<section class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-[13px] leading-5 font-semibold text-ink">时间线</h3>
					{#if timeline}
						<span class="num text-[11px] text-ink-3">
							流记录 {formatFlowId(timeline.flow_id)} · ±{formatNumber(timeline.window_seconds)} 秒
							{#if timeline.truncated}· 结果已截断{/if}
						</span>
					{/if}
				</div>
				{#if timelineLoading}
					<p class="text-[12px] text-ink-3">正在加载时间线…</p>
				{:else if timelineError}
					<p
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						{timelineError}
					</p>
				{:else if timeline && timeline.items.length === 0}
					<p class="text-[12px] text-ink-3">该时间窗口内没有时间线事件。</p>
				{:else if timeline}
					<ol
						bind:this={timelineListEl}
						class="max-h-64 overflow-y-auto border border-line bg-sunken px-2 py-1"
					>
						{#each timeline.items.slice(0, timelineVisible) as entry, index (`${entry.ts}:${entry.kind}:${entry.flow_id}:${index}`)}
							<li class="relative flex min-w-0 gap-2 py-1 pl-4 text-[12px]" tabindex="-1">
								<span
									aria-hidden="true"
									class="absolute top-0 left-[5px] h-full w-[2px] bg-line"
								></span>
								<span
									aria-hidden="true"
									class="absolute top-[7px] left-[3px] h-[6px] w-[6px] bg-ink-4"
								></span>
								<span class="num w-14 shrink-0 text-[11px] text-ink-3">
									{formatTimestamp(entry.ts).slice(11)}
								</span>
								<span
									class="badge h-[18px] shrink-0 border-line bg-surface px-1.5 text-[11px] text-ink-3"
								>
									{timelineKindLabel(entry.kind)}
								</span>
								<span class="min-w-0 flex-1 break-words text-ink-2">{entry.kind === 'alert' ? sanitizeSignatureText(entry.summary) : entry.summary}</span>
							</li>
						{/each}
					</ol>
					{#if timelineVisible < timeline.items.length}
						<div>
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => void expandTimeline()}
							>
								{timelineExpandLabel(timelineVisible, timeline.items.length)}
							</button>
						</div>
					{/if}
				{/if}
			</section>

			<!-- PCAP -->
			<section class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-[13px] leading-5 font-semibold text-ink">抓包取证</h3>
					<span class="text-[11px] text-ink-3">下载压缩包，解压后得到抓包文件</span>
				</div>
				{#if pcapLoading}
					<p class="text-[12px] text-ink-3">正在查询抓包文件…</p>
				{:else if pcapError}
					<p
						class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						{pcapError}
					</p>
				{:else if pcapItems.length === 0}
					<p class="text-[12px] text-ink-3">该告警没有可用的抓包文件。</p>
				{:else}
					<ul class="space-y-1.5">
						{#each pcapItems as item, index (`${item.sensor_id}:${item.flow_id}:${item.signature_id}:${item.ts}:${index}`)}
							<li class="panel-sunken px-3 py-2 text-[12px]">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<span class="min-w-0 break-words text-ink-2">抓包文件</span>
									<button
										type="button"
										class="btn btn-md btn-secondary shrink-0"
										disabled={pcapDownloading !== null}
										onclick={() => void handleDownload(item)}
									>
										{pcapDownloading === item.flow_id ? '下载中…' : '下载抓包文件'}
									</button>
								</div>
								<p class="mt-1 text-[11px] text-ink-3">
									{formatBytes(item.size)} · {formatNumber(item.packets)} 包 · 流 {formatFlowId(item.flow_id)}
									{#if item.truncated}· 已截断{/if}
								</p>
								<p class="num mt-0.5 break-all text-[11px] text-ink-3">
									SHA-256 {item.sha256}
								</p>
							</li>
						{/each}
					</ul>
				{/if}
				{#if pcapDownloadError}
					<p
						class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
						role="alert"
					>
						{pcapDownloadError}
					</p>
				{/if}
			</section>

			<!-- Suppression -->
			<section class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4">
				<div class="flex items-center gap-1">
					<h3 class="text-[13px] leading-5 font-semibold text-ink">抑制</h3>
					<InfoHint
						text="生效时间窗按服务端时区计算，不随浏览器本地时区；跨午夜时段按窗口开始日的星期归属。"
						label="抑制规则"
					/>
				</div>
				{#if !canWrite}
					<p class="text-[12px] text-ink-3">{readOnlyReason}</p>
				{/if}
				<form class="space-y-2" onsubmit={submitSuppression}>
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
						<label class="block min-w-0">
							<span class="field-label">匹配类型</span>
							<select
								class="input mt-1"
								value={matchType}
								onchange={handleMatchTypeChange}
								disabled={!canWrite || suppressionBusy}
							>
								{#each Object.entries(matchTypeMeta) as [value, meta] (value)}
									<option {value}>{meta.label}</option>
								{/each}
							</select>
						</label>
						<label class="block min-w-0">
							<span class="field-label">匹配值</span>
							<input
								type="text"
								class="input mt-1"
								bind:value={matchValue}
								disabled={!canWrite || suppressionBusy}
								placeholder={matchTypeMeta[matchType].placeholder}
							/>
						</label>
						<label class="block min-w-0">
							<span class="field-label">原因（可选）</span>
							<input
								type="text"
								class="input mt-1"
								bind:value={suppressionReason}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
						<label class="block min-w-0">
							<span class="field-label">过期时间（可选，留空永不过期，北京时间）</span>
							<input
								type="datetime-local"
								step="1"
								class="input mt-1"
								bind:value={expiresLocal}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
						<div class="min-w-0 sm:col-span-2">
							<span class="field-label">
								生效星期（1=周一…7=周日；全不选=每天）
							</span>
							<div class="mt-1 flex flex-wrap gap-1.5">
								{#each SUPPRESSION_STATUS_WEEKDAYS as day (day)}
									<label
										class="inline-flex items-center gap-1 border border-line bg-surface px-2 py-1 text-[11px] text-ink-2"
									>
										<input
											type="checkbox"
											checked={selectedWeekdays.includes(day)}
											onchange={() => toggleWeekday(day)}
											disabled={!canWrite || suppressionBusy}
										/>
										{WEEKDAY_LABELS[day]}
									</label>
								{/each}
							</div>
						</div>
						<label class="block min-w-0">
							<span class="field-label">生效开始时间（可选，HH:MM）</span>
							<input
								type="time"
								class="input mt-1"
								bind:value={startTime}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
						<label class="block min-w-0">
							<span class="field-label">生效结束时间（可选，早于开始时间表示跨午夜）</span>
							<input
								type="time"
								class="input mt-1"
								bind:value={endTime}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
					</div>
					<p class="text-[11px] text-ink-3">{matchTypeMeta[matchType].hint}</p>
					<p class="text-[11px] text-ink-3">
						起止时间需同时填写或同时留空；过期时间按本地输入自动转换。
					</p>
					<div class="flex flex-wrap items-center gap-2">
						<button
							type="submit"
							class="btn btn-md btn-primary"
							disabled={!canWrite || suppressionBusy}
						>
							{suppressionBusy ? '创建中…' : '创建抑制规则'}
						</button>
						<span class="text-[11px] text-ink-3">
							抑制仅用于告警外发过滤，不改变告警存储与展示。
						</span>
					</div>
				</form>
				{#if suppressionError}
					<p
						class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
						role="alert"
					>
						{suppressionError}
					</p>
				{/if}
				{#if suppressionNotice}
					<p
						class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-2.5 py-1.5 text-[12px] text-ok"
						role="status"
					>
						{suppressionNotice}
					</p>
				{/if}

				<div class="space-y-1.5">
					<h4 class="text-[12px] font-medium text-ink-2">现有抑制规则</h4>
					{#if suppressionsLoading}
						<p class="text-[12px] text-ink-3">正在加载抑制规则…</p>
					{:else if suppressionsError}
						<div
							class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
							role="alert"
						>
							<span class="break-words">抑制规则加载失败：{suppressionsError}</span>
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => void loadSuppressions()}
							>
								重试
							</button>
						</div>
					{:else if suppressions.length === 0}
						<p class="text-[12px] text-ink-3">暂无抑制规则。</p>
					{:else}
						<ul class="max-h-40 space-y-1 overflow-y-auto">
							{#each suppressions as item (item.id)}
								<li
									class="flex min-w-0 flex-wrap items-center gap-2 border border-line bg-surface px-2 py-1 text-[11px]"
								>
									<span class="shrink-0 border border-line bg-sunken px-1.5 py-0.5 text-ink-3">
										{Object.hasOwn(matchTypeLabels, item.match_type)
											? matchTypeLabels[item.match_type]
											: item.match_type}
									</span>
									<span class="num min-w-0 flex-1 break-all text-ink-2">{item.match_value}</span>
									<span
										class="shrink-0 border border-primary-line bg-primary-tint px-1.5 py-0.5 text-[11px] text-primary"
										title="时间窗按服务端时区计算"
									>
										{suppressionWindowLabel(item)}
									</span>
									{#if item.reason}
										<span class="hidden max-w-32 truncate text-ink-3 sm:inline" title={item.reason}>
											{item.reason}
										</span>
									{/if}
									<span
										class="num shrink-0 text-[11px] text-ink-3"
										title={item.expires_at ? formatTimestamp(item.expires_at) : '永不过期'}
									>
										{item.expires_at
											? `${formatTimestamp(item.expires_at).slice(0, 16)} 到期`
											: '永不过期'}
									</span>
									{#if canWrite}
										<button
											type="button"
											class="btn btn-sm btn-danger h-6 shrink-0 px-1.5"
											disabled={suppressionDeleting !== null}
											onclick={() => void removeSuppression(item)}
										>
											{suppressionDeleting === item.id ? '删除中…' : '删除'}
										</button>
									{/if}
								</li>
							{/each}
						</ul>
						{#if suppressionHasMore}
							<p class="text-[11px] text-ink-3">
								仅显示最近 50 条抑制规则，其余规则未在此列出。
							</p>
						{/if}
					{/if}
				</div>
			</section>

			<!-- Extended fields + raw JSON -->
			<section class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4">
				<details>
					<summary class="cursor-pointer text-[13px] leading-[18px] font-semibold text-ink">
						扩展信息与原始告警记录
					</summary>
					<dl class="mt-2 grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
						{#each detailFields as field (field.label)}
							<div class="min-w-0">
								<dt class="text-[12px] text-ink-3">{field.label}</dt>
								<dd class="break-words text-[12px] text-ink-2 {field.mono ? 'num' : ''}">
									{field.value}
								</dd>
							</div>
						{/each}
					</dl>
					<div class="mt-3 space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								disabled={rawEveLoading}
								onclick={() => void loadRawEve()}
							>
								{rawEveLoading ? '加载原始告警记录中…' : '查看原始告警记录'}
							</button>
							<span class="text-[11px] text-ink-3">
								按需加载；常见敏感字段、URL 凭据与上游品牌名已脱敏
							</span>
						</div>
						{#if rawEveError}
							<p
								class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
								role="alert"
							>
								{rawEveError}
							</p>
						{:else if rawEveLoaded}
							{#if rawEve}
								<div class="term-block">
									<div class="term-bar">原始告警记录</div>
									<pre
										class="term-body max-h-64 overflow-auto break-all whitespace-pre-wrap">{redactUpstreamNames(rawEve)}</pre>
								</div>
							{:else}
								<p class="text-[12px] text-ink-3">该告警没有可用的原始告警记录。</p>
							{/if}
						{/if}
					</div>
					<details class="mt-3">
						<summary class="cursor-pointer text-[12px] font-medium text-ink-3">
							原始数据
						</summary>
						<pre
							class="panel-sunken mt-2 max-h-64 overflow-auto p-2 font-mono text-[12px] text-ink-2">{redactUpstreamNames(JSON.stringify(detail, null, 2))}</pre>
					</details>
				</details>
			</section>
			</div>
		</div>
	</div>
</div>
