<script lang="ts">
	import { onMount } from 'svelte';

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
	import {
		actionLabel,
		categoryLabel,
		eventTypeLabel,
		formatBytes,
		formatFlowId,
		mitreTacticLabel,
		mitreTechniqueLabel,
		protocolLabel,
		resolveTriageStatus,
		ruleDirectionLabel,
		severityBadge,
		signatureLabel,
		statusActionLabel,
		timelineKindLabel,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { criticalityMeta } from '$lib/assets/model';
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

	let alive = false;

	// --- detail / related / timeline / pcap ---------------------------------
	let detail = $state<AlertItem>(alert);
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
	let matchValue = $state(String(alert.signature_id));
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

	async function loadRawEve(): Promise<void> {
		if (rawEveLoading) return;
		rawEveLoading = true;
		rawEveError = null;
		try {
			const data = await getAlertRaw(detail.alert_id, { sensor_id: detail.sensor_id });
			rawEve = data.raw || '';
			rawEveLoaded = true;
		} catch (error) {
			rawEveError = `原始 EVE 加载失败：${describeApiError(error)}`;
		} finally {
			rawEveLoading = false;
		}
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
			label: '规则（SID 或签名文本）',
			placeholder: '如 2010935 或完整签名文本',
			hint: '数字优先按 SID 匹配，其余按签名文本精确匹配。'
		},
		category: {
			label: '分类（category）',
			placeholder: '如 ET SCAN',
			hint: '精确匹配告警分类名称（去除首尾空白）。'
		},
		tag: {
			label: '标签（tag）',
			placeholder: '如 scan',
			hint: '命中告警任一标签即可。'
		},
		mitre_tactic: {
			label: 'MITRE 战术',
			placeholder: '如 TA0001 或 Initial_Access',
			hint: '匹配 MITRE 战术 ID 或名称。'
		},
		src_ip: {
			label: '源 IP（src_ip）',
			placeholder: '如 192.0.2.10 或 2001:db8::1',
			hint: 'IPv4/IPv6 精确匹配告警源地址，自动规范化（IPv4-mapped 折叠为 IPv4）。'
		},
		dst_ip: {
			label: '目标 IP（dst_ip）',
			placeholder: '如 198.51.100.20 或 2001:db8::2',
			hint: 'IPv4/IPv6 精确匹配告警目标地址，自动规范化。'
		},
		cidr: {
			label: 'CIDR 网段（cidr）',
			placeholder: '如 10.0.0.0/8 或 2001:db8::/32',
			hint: '告警源 IP 或目标 IP 落入任一网段即命中；主机位会被掩掉，支持裸 IP（按 /32 或 /128）。'
		},
		port: {
			label: '目标端口（port）',
			placeholder: '0-65535，如 443',
			hint: '仅匹配告警目标端口（dest_port）；0 表示 ingest 缺失端口的默认值。'
		},
		domain: {
			label: '域名（domain）',
			placeholder: '如 example.com（不支持通配符）',
			hint: '精确匹配告警 raw EVE 中的 DNS query / TLS SNI / HTTP Host；忽略大小写与末尾点，无域名不命中。'
		}
	};

	const matchTypeLabels: Record<string, string> = Object.fromEntries(
		Object.entries(matchTypeMeta).map(([type, meta]) => [type, meta.label])
	);

	let detailFields = $derived([
		{ label: '告警 ID', value: detail.alert_id, mono: true },
		{ label: '传感器', value: detail.sensor_id, mono: true },
		{ label: '流 ID', value: formatFlowId(detail.flow_id), mono: true },
		{ label: 'Community ID', value: detail.community_id || '—', mono: true },
		{ label: '签名 ID', value: String(detail.signature_id), mono: true },
		{ label: '事件类型', value: eventTypeLabel(detail.event_type), mono: false },
		{ label: '动作', value: detail.action ? actionLabel(detail.action) : '—', mono: false },
		{ label: '规则来源', value: detail.rule_source || '—', mono: false },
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
		{ label: '源国家 / ASN', value: `${detail.src_country || '—'} / ${detail.src_asn || '—'}`, mono: false },
		{ label: '目标国家 / ASN', value: `${detail.dst_country || '—'} / ${detail.dst_asn || '—'}`, mono: false },
		{ label: 'PCAP 引用', value: detail.pcap_ref || '—', mono: true }
	]);

	const relatedGroups = $derived(
		related
			? [
					{ label: '同流', items: related.same_flow },
					{ label: '同五元组', items: related.same_five_tuple },
					{ label: '同源地址', items: related.same_src },
					{ label: '同目标地址', items: related.same_dst }
				]
			: []
	);
	const relatedTotal = $derived(
		relatedGroups.reduce((sum, group) => sum + group.items.length, 0)
	);

	let stateStatus = $derived(resolveTriageStatus(triageState?.status, alert.triage_status));
	let stateMeta = $derived(triageStatusMeta(stateStatus));
</script>

<div class="fixed inset-0 z-40 flex justify-end">
	<button
		type="button"
		class="absolute inset-0 cursor-default bg-slate-900/30"
		aria-label="关闭告警详情"
		onclick={onClose}
	></button>

	<div
		class="relative z-50 flex h-full w-full max-w-2xl min-w-0 flex-col border-l border-slate-200 bg-white shadow-xl"
		role="dialog"
		aria-modal="true"
		aria-label="告警详情"
	>
		<header class="flex items-start gap-3 border-b border-slate-200 px-4 py-3">
			<div class="min-w-0 flex-1">
				<div class="flex flex-wrap items-center gap-1.5">
					<span
						class="rounded-full px-2 py-0.5 text-[11px] font-medium {severityBadge(
							detail.severity
						).className}"
					>
						{severityBadge(detail.severity).label}
					</span>
					<span class="rounded-full px-2 py-0.5 text-[11px] font-medium {stateMeta.className}">
						{stateMeta.label}
					</span>
					<span class="text-[11px] text-slate-400">{detail.sensor_id} · {detail.alert_id}</span>
				</div>
				<h2 class="mt-1 break-words text-base font-semibold text-slate-900">
					{signatureLabel(detail.signature, detail.signature_zh)}
				</h2>
				<p class="mt-0.5 break-all font-mono text-[11px] text-slate-500">
					{detail.src_ip}:{detail.src_port} → {detail.dest_ip}:{detail.dest_port} ·
					{protocolLabel(detail)}
				</p>
			</div>
			<div class="flex shrink-0 items-center gap-1.5">
				<button
					type="button"
					class="rounded-md border border-sky-300 bg-sky-50 px-2 py-1 text-xs font-medium text-sky-700 hover:bg-sky-100 disabled:cursor-not-allowed disabled:opacity-60"
					disabled={exportBusy}
					onclick={() => void handleExport()}
				>
					{exportBusy ? '导出中…' : '导出 JSON'}
				</button>
				<button
					type="button"
					class="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50"
					onclick={onClose}
				>
					关闭
				</button>
			</div>
		</header>

		<div class="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-4">
			{#if detailError}
				<div class="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
					{detailError}
				</div>
			{/if}
			{#if exportError}
				<div class="break-words rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
					{exportError}
				</div>
			{/if}

			<!-- Triage -->
			<section class="space-y-3 rounded-lg border border-slate-200 p-3">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-sm font-semibold text-slate-900">处置</h3>
					<div class="text-[11px] text-slate-500">
						{#if stateLoading && !triageState}
							正在加载处置状态…
						{:else if triageState?.updated_at}
							最近更新：{formatTimestamp(triageState.updated_at ?? '')}
							{#if triageState.assignee_id}
								· 处理人 {triageState.assignee_id}
							{/if}
						{:else if triageState}
							尚未处置（隐式 open）
						{/if}
					</div>
				</div>

				{#if stateError}
					<div
						class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
						role="alert"
					>
						<span class="break-words">状态加载失败：{stateError}</span>
						<button
							type="button"
							class="rounded-md border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100"
							onclick={onReloadState}
						>
							重试
						</button>
					</div>
				{/if}

				{#if !canWrite}
					<div class="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
						{readOnlyReason}
					</div>
				{/if}

				<div class="flex flex-wrap gap-2">
					<button
						type="button"
						class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
						disabled={!canWrite || busy}
						onclick={() => void triage('acknowledged')}
					>
						{busy ? '处理中…' : statusActionLabel('acknowledged')}
					</button>
					<button
						type="button"
						class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
						disabled={!canWrite || busy}
						onclick={() => void triage('closed')}
					>
						{statusActionLabel('closed')}
					</button>
					<button
						type="button"
						class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
						disabled={!canWrite || busy}
						onclick={() => void triage('false_positive')}
					>
						{statusActionLabel('false_positive')}
					</button>
					{#if stateStatus !== 'open'}
						<button
							type="button"
							class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-500 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
							disabled={!canWrite || busy}
							onclick={() => void triage('open')}
						>
							{statusActionLabel('open')}
						</button>
					{/if}
				</div>

				{#if actionError}
					<p class="break-words rounded-md bg-red-50 px-2.5 py-1.5 text-xs text-red-700" role="alert">
						{actionError}
					</p>
				{/if}
				{#if actionNotice}
					<p class="rounded-md bg-emerald-50 px-2.5 py-1.5 text-xs text-emerald-700" role="status">
						{actionNotice}
					</p>
				{/if}

				<div class="space-y-1.5">
					<label for="alert-note" class="block text-xs font-medium text-slate-600">备注</label>
					<textarea
						id="alert-note"
						rows="3"
						class="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 disabled:bg-slate-50"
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
						<span class="text-[11px] {noteBytes > 4096 ? 'text-red-600' : 'text-slate-400'}">
							{noteBytes} / 4096 字节
						</span>
						<button
							type="button"
							class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
							disabled={!canWrite || busy || noteBytes > 4096 || !triageState}
							onclick={() => void saveNote()}
						>
							保存备注
						</button>
					</div>
					{#if noteError}
						<p class="text-xs text-red-700" role="alert">{noteError}</p>
					{/if}
					{#if triageState?.note}
						<p class="break-words text-[11px] text-slate-500">
							已保存备注：{triageState?.note}
						</p>
					{/if}
				</div>
			</section>

			<!-- Summary fields -->
			<section class="space-y-2">
				<h3 class="text-sm font-semibold text-slate-900">基本字段</h3>
				<dl class="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
					<div>
						<dt class="text-slate-400">时间</dt>
						<dd class="break-words font-mono text-slate-700">{formatTimestamp(detail.ts)}</dd>
					</div>
					<div>
						<dt class="text-slate-400">分类</dt>
						<dd class="break-words text-slate-700">
							{categoryLabel(detail.category, detail.category_zh) || '—'}
						</dd>
					</div>
					<div>
						<dt class="text-slate-400">源 → 目的</dt>
						<dd class="break-all font-mono text-slate-700">
							{detail.src_ip}:{detail.src_port} → {detail.dest_ip}:{detail.dest_port}
						</dd>
					</div>
					<div>
						<dt class="text-slate-400">协议</dt>
						<dd class="text-slate-700">{protocolLabel(detail)}</dd>
					</div>
				</dl>
			</section>

			<!-- Related alerts -->
			<section class="space-y-2">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-sm font-semibold text-slate-900">关联告警</h3>
					{#if related}
						<span class="text-[11px] text-slate-400">
							窗口 ±{formatNumber(related.window_seconds)} 秒 · 共 {formatNumber(relatedTotal)} 条
							{#if related.truncated}· 结果已截断{/if}
						</span>
					{/if}
				</div>
				{#if relatedLoading}
					<p class="text-xs text-slate-500">正在加载关联告警…</p>
				{:else if relatedError}
					<p class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
						{relatedError}
					</p>
				{:else if related && relatedTotal === 0}
					<p class="text-xs text-slate-500">窗口内未发现关联告警。</p>
				{:else if related}
					<div class="space-y-2">
						{#each relatedGroups as group (group.label)}
							{#if group.items.length > 0}
								<div>
									<p class="mb-1 text-[11px] font-medium text-slate-500">
										{group.label}（{formatNumber(group.items.length)}）
									</p>
									<ul class="divide-y divide-slate-100 rounded-md border border-slate-200">
										{#each group.items.slice(0, 20) as item, index (`${group.label}:${item.sensor_id}:${item.alert_id}:${item.ts}:${index}`)}
											<li>
												<button
													type="button"
													class="flex w-full min-w-0 items-center gap-2 px-2 py-1.5 text-left text-xs hover:bg-slate-50"
													onclick={() => onOpenAlert(item)}
												>
													<span
														class="shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-medium {severityBadge(
															item.severity
														).className}"
													>
														{severityBadge(item.severity).label}
													</span>
													<span class="min-w-0 flex-1 truncate text-slate-700">
														{signatureLabel(item.signature, item.signature_zh)}
													</span>
													<span class="hidden shrink-0 font-mono text-[10px] text-slate-400 sm:inline">
														{formatTimestamp(item.ts)}
													</span>
												</button>
											</li>
										{/each}
									</ul>
									{#if group.items.length > 20}
										<p class="mt-1 text-[11px] text-slate-400">
											仅显示前 20 条，共 {formatNumber(group.items.length)} 条
										</p>
									{/if}
								</div>
							{/if}
						{/each}
					</div>
				{/if}
			</section>

			<!-- Timeline -->
			<section class="space-y-2">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-sm font-semibold text-slate-900">时间线</h3>
					{#if timeline}
						<span class="text-[11px] text-slate-400">
							流 {formatFlowId(timeline.flow_id)} · ±{formatNumber(timeline.window_seconds)} 秒
							{#if timeline.truncated}· 结果已截断{/if}
						</span>
					{/if}
				</div>
				{#if timelineLoading}
					<p class="text-xs text-slate-500">正在加载时间线…</p>
				{:else if timelineError}
					<p class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
						{timelineError}
					</p>
				{:else if timeline && timeline.items.length === 0}
					<p class="text-xs text-slate-500">该时间窗口内没有时间线事件。</p>
				{:else if timeline}
					<ol class="max-h-64 space-y-1 overflow-y-auto rounded-md border border-slate-200 p-2">
						{#each timeline.items as entry, index (`${entry.ts}:${entry.kind}:${entry.flow_id}:${index}`)}
							<li class="flex min-w-0 gap-2 text-xs">
								<span class="w-14 shrink-0 font-mono text-[10px] text-slate-400">
									{formatTimestamp(entry.ts).slice(11)}
								</span>
								<span
									class="h-fit shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600"
								>
									{timelineKindLabel(entry.kind)}
								</span>
								<span class="min-w-0 flex-1 break-words text-slate-700">{entry.summary}</span>
							</li>
						{/each}
					</ol>
				{/if}
			</section>

			<!-- PCAP -->
			<section class="space-y-2">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-sm font-semibold text-slate-900">PCAP 取证</h3>
					<span class="text-[11px] text-slate-400">zstd 压缩包，下载后解压得到 pcap</span>
				</div>
				{#if pcapLoading}
					<p class="text-xs text-slate-500">正在查询 PCAP…</p>
				{:else if pcapError}
					<p class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
						{pcapError}
					</p>
				{:else if pcapItems.length === 0}
					<p class="text-xs text-slate-500">该告警没有可用的 PCAP 捕获。</p>
				{:else}
					<ul class="space-y-1.5">
						{#each pcapItems as item, index (`${item.sensor_id}:${item.flow_id}:${item.signature_id}:${item.ts}:${index}`)}
							<li class="rounded-md border border-slate-200 px-2.5 py-2 text-xs">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<span class="min-w-0 break-all font-mono text-slate-700">{item.path}</span>
									<button
										type="button"
										class="shrink-0 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
										disabled={pcapDownloading !== null}
										onclick={() => void handleDownload(item)}
									>
										{pcapDownloading === item.flow_id ? '下载中…' : '下载 PCAP'}
									</button>
								</div>
								<p class="mt-1 text-[11px] text-slate-500">
									{formatBytes(item.size)} · {formatNumber(item.packets)} 包 · 流 {formatFlowId(item.flow_id)}
									{#if item.truncated}· 已截断{/if}
								</p>
								<p class="mt-0.5 break-all font-mono text-[10px] text-slate-400">
									SHA-256 {item.sha256}
								</p>
							</li>
						{/each}
					</ul>
				{/if}
				{#if pcapDownloadError}
					<p class="break-words rounded-md bg-red-50 px-2.5 py-1.5 text-xs text-red-700" role="alert">
						{pcapDownloadError}
					</p>
				{/if}
			</section>

			<!-- Suppression -->
			<section class="space-y-3 rounded-lg border border-slate-200 p-3">
				<h3 class="text-sm font-semibold text-slate-900">抑制</h3>
				{#if !canWrite}
					<p class="text-xs text-slate-500">{readOnlyReason}</p>
				{/if}
				<form class="space-y-2" onsubmit={submitSuppression}>
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
						<label class="block text-xs">
							<span class="text-slate-500">匹配类型</span>
							<select
								class="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 disabled:bg-slate-50"
								value={matchType}
								onchange={handleMatchTypeChange}
								disabled={!canWrite || suppressionBusy}
							>
								{#each Object.entries(matchTypeMeta) as [value, meta] (value)}
									<option {value}>{meta.label}</option>
								{/each}
							</select>
						</label>
						<label class="block text-xs">
							<span class="text-slate-500">匹配值</span>
							<input
								type="text"
								class="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 disabled:bg-slate-50"
								bind:value={matchValue}
								disabled={!canWrite || suppressionBusy}
								placeholder={matchTypeMeta[matchType].placeholder}
							/>
						</label>
						<label class="block text-xs">
							<span class="text-slate-500">原因（可选）</span>
							<input
								type="text"
								class="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 disabled:bg-slate-50"
								bind:value={suppressionReason}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
						<label class="block text-xs">
							<span class="text-slate-500">过期时间（可选，留空永不过期，北京时间（UTC+8））</span>
							<input
								type="datetime-local"
								step="1"
								class="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 disabled:bg-slate-50"
								bind:value={expiresLocal}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
						<div class="sm:col-span-2">
							<span class="text-xs text-slate-500">
								生效星期（1=周一…7=周日；全不选=每天）
							</span>
							<div class="mt-1 flex flex-wrap gap-1.5">
								{#each SUPPRESSION_STATUS_WEEKDAYS as day (day)}
									<label
										class="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-[11px] text-slate-700"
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
						<label class="block text-xs">
							<span class="text-slate-500">生效开始时间（可选，HH:MM）</span>
							<input
								type="time"
								class="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 disabled:bg-slate-50"
								bind:value={startTime}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
						<label class="block text-xs">
							<span class="text-slate-500">生效结束时间（可选，早于开始时间表示跨午夜）</span>
							<input
								type="time"
								class="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 disabled:bg-slate-50"
								bind:value={endTime}
								disabled={!canWrite || suppressionBusy}
							/>
						</label>
					</div>
					<p class="text-[11px] text-slate-400">{matchTypeMeta[matchType].hint}</p>
					<p class="text-[11px] text-slate-400">
						时间窗按后端配置的 rules.timezone 解释（默认 UTC，不随浏览器本地时区）；起止时间需同时填写或同时留空，跨午夜时段按窗口开始日的星期归属。过期时间按浏览器本地时间转换为 UTC 提交。
					</p>
					<div class="flex flex-wrap items-center gap-2">
						<button
							type="submit"
							class="rounded-md bg-sky-600 px-3 py-1 text-xs font-medium text-white hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
							disabled={!canWrite || suppressionBusy}
						>
							{suppressionBusy ? '创建中…' : '创建抑制规则'}
						</button>
						<span class="text-[11px] text-slate-400">
							抑制只作用于 syslog 外发过滤；不改变告警入库，不影响列表/驾驶舱/SSE，列表也不会标记已抑制。
						</span>
					</div>
				</form>
				{#if suppressionError}
					<p class="break-words rounded-md bg-red-50 px-2.5 py-1.5 text-xs text-red-700" role="alert">
						{suppressionError}
					</p>
				{/if}
				{#if suppressionNotice}
					<p class="rounded-md bg-emerald-50 px-2.5 py-1.5 text-xs text-emerald-700" role="status">
						{suppressionNotice}
					</p>
				{/if}

				<div class="space-y-1.5">
					<h4 class="text-xs font-medium text-slate-600">现有抑制规则</h4>
					{#if suppressionsLoading}
						<p class="text-xs text-slate-500">正在加载抑制规则…</p>
					{:else if suppressionsError}
						<div
							class="flex flex-wrap items-center justify-between gap-2 rounded-md bg-red-50 px-2.5 py-1.5 text-xs text-red-700"
							role="alert"
						>
							<span class="break-words">抑制规则加载失败：{suppressionsError}</span>
							<button
								type="button"
								class="rounded border border-red-300 bg-white px-2 py-0.5 text-[10px] font-medium text-red-700 hover:bg-red-100"
								onclick={() => void loadSuppressions()}
							>
								重试
							</button>
						</div>
					{:else if suppressions.length === 0}
						<p class="text-xs text-slate-500">暂无抑制规则。</p>
					{:else}
						<ul class="max-h-40 space-y-1 overflow-y-auto">
							{#each suppressions as item (item.id)}
								<li
									class="flex min-w-0 flex-wrap items-center gap-2 rounded border border-slate-100 px-2 py-1 text-[11px]"
								>
									<span class="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-slate-600">
										{Object.hasOwn(matchTypeLabels, item.match_type)
											? matchTypeLabels[item.match_type]
											: item.match_type}
									</span>
									<span class="min-w-0 flex-1 break-all text-slate-700">{item.match_value}</span>
									<span
										class="shrink-0 rounded bg-sky-50 px-1.5 py-0.5 text-[10px] text-sky-700"
										title="时间窗按后端 rules.timezone（默认 UTC）计算"
									>
										{suppressionWindowLabel(item)}
									</span>
									{#if item.reason}
										<span class="hidden max-w-32 truncate text-slate-400 sm:inline" title={item.reason}>
											{item.reason}
										</span>
									{/if}
									<span
										class="shrink-0 text-[10px] text-slate-400"
										title={item.expires_at ? formatTimestamp(item.expires_at) : '永不过期'}
									>
										{item.expires_at
											? `${formatTimestamp(item.expires_at).slice(0, 16)} 到期`
											: '永不过期'}
									</span>
									{#if canWrite}
										<button
											type="button"
											class="shrink-0 rounded border border-slate-200 px-1.5 py-0.5 text-[10px] text-red-600 hover:bg-red-50 disabled:opacity-50"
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
							<p class="text-[11px] text-slate-400">
								仅显示最近 50 条抑制规则，其余规则可通过 API 分页查看。
							</p>
						{/if}
					{/if}
				</div>
			</section>

			<!-- Extended fields + raw JSON -->
			<section class="space-y-2">
				<details>
					<summary class="cursor-pointer text-sm font-semibold text-slate-900">
						扩展字段与原始数据
					</summary>
					<dl class="mt-2 grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
						{#each detailFields as field (field.label)}
							<div class="min-w-0">
								<dt class="text-slate-400">{field.label}</dt>
								<dd class="break-words {field.mono ? 'font-mono' : ''} text-slate-700">
									{field.value}
								</dd>
							</div>
						{/each}
					</dl>
					<div class="mt-3 space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<button
								type="button"
								class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
								disabled={rawEveLoading}
								onclick={() => void loadRawEve()}
							>
								{rawEveLoading ? '加载原始 EVE 中…' : '查看原始 EVE'}
							</button>
							<span class="text-[11px] text-slate-400">
								来自轻量只读接口（审计 alert.raw），仅在点击后加载；常见敏感键与 URL 凭据已脱敏
							</span>
						</div>
						{#if rawEveError}
							<p class="break-words rounded-md bg-red-50 px-2.5 py-1.5 text-xs text-red-700" role="alert">
								{rawEveError}
							</p>
						{:else if rawEveLoaded}
							{#if rawEve}
								<pre
									class="max-h-64 overflow-auto rounded-md bg-slate-50 p-2 text-[10px] text-slate-700">{rawEve}</pre>
							{:else}
								<p class="text-[11px] text-slate-500">该告警没有可用的原始 EVE 行。</p>
							{/if}
						{/if}
					</div>
					<details class="mt-3">
						<summary class="cursor-pointer text-xs font-medium text-slate-600">
							原始 JSON（API 返回字段）
						</summary>
						<pre
							class="mt-2 max-h-64 overflow-auto rounded-md bg-slate-50 p-2 text-[10px] text-slate-700">{JSON.stringify(
								detail,
								null,
								2
							)}</pre>
					</details>
				</details>
			</section>
		</div>
	</div>
</div>
