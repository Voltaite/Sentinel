<script lang="ts">
	import type { AlertItem, AlertStateStatus } from '$lib/api/client';
	import {
		severityBadge,
		signatureLabel,
		signatureOriginal,
		triageStatusMeta
	} from '$lib/alerts/format';
	import AlertFlowRail from '$lib/components/alerts/AlertFlowRail.svelte';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		detail: AlertItem;
		stateStatus: AlertStateStatus;
		loading: boolean;
		exportBusy: boolean;
		onExport: () => void;
		onClose: () => void;
	}

	let { detail, stateStatus, loading, exportBusy, onExport, onClose }: Props = $props();

	const statusDotClass: Record<AlertStateStatus, string> = {
		open: 'bg-st-open',
		acknowledged: 'bg-st-ack',
		closed: 'bg-st-closed',
		false_positive: 'bg-st-fp'
	};

	let stateMeta = $derived(triageStatusMeta(stateStatus));

	function severityBandClass(code: number): string {
		if (code === 1) return 'bg-sev1-signal';
		if (code === 2) return 'bg-sev2-signal';
		if (code === 3) return 'bg-sev3-signal';
		return 'bg-sev4-signal';
	}
</script>

<span
	aria-hidden="true"
	class="block h-[3px] w-full shrink-0 {severityBandClass(detail.severity)}"
></span>
<header
	class="flex shrink-0 items-start gap-2 border-b border-line bg-surface px-3 py-2.5 sm:gap-3 sm:px-4 sm:py-3"
>
	<div class="min-w-0 flex-1">
		<div class="flex flex-wrap items-center gap-1.5">
			<span class="badge {severityBadge(detail.severity).className}">
				{severityBadge(detail.severity).label}
			</span>
			<span
				class="badge inline-flex items-center gap-1.5 border border-line bg-sunken px-1.5 text-[11px] text-ink-2"
				data-testid="alert-triage-badge"
			>
				<span class="h-1.5 w-1.5 shrink-0 rounded-full {statusDotClass[stateStatus]}"></span>
				{stateMeta.label}
			</span>
		</div>
		<h2
			data-drawer-title="true"
			tabindex="-1"
			class="mt-1.5 break-words text-[17px] leading-[1.4] font-semibold text-ink"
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
		<p class="num mt-1.5 break-words text-[12px] leading-[1.5] text-ink-3" data-testid="alert-time">
			{formatTimestamp(detail.ts)} · {detail.sensor_id} · {detail.alert_id}
		</p>
	</div>
	<div class="flex shrink-0 items-center gap-1 sm:gap-1.5">
		<button
			type="button"
			class="btn btn-sm btn-secondary"
			disabled={exportBusy}
			onclick={onExport}
		>
			{exportBusy ? '导出中…' : '导出 JSON'}
		</button>
		<button type="button" class="btn btn-sm btn-ghost" onclick={onClose}>关闭</button>
	</div>
</header>

<AlertFlowRail {detail} {loading} />
