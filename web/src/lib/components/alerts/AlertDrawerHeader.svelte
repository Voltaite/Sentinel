<script lang="ts">
	import type { AlertItem, AlertStateStatus } from '$lib/api/client';
	import {
		formatAlertEndpoints,
		protocolLabel,
		ruleDirectionLabel,
		severityBadge,
		signatureLabel,
		signatureOriginal,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { flowSummaryView, isFlowlessFlowId } from '$lib/alerts/flow';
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
	let flowView = $derived(flowSummaryView(detail));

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
		<p class="num mt-0.5 break-words text-[12px] text-ink-2" data-testid="alert-time">
			{formatTimestamp(detail.ts)}
		</p>
		<p class="num mt-0.5 break-all text-[12px] text-ink-2" data-testid="alert-five-tuple">
			{formatAlertEndpoints(detail)} · {protocolLabel(detail)}
		</p>
		{#if detail.rule_direction}
			<p class="mt-0.5 text-[11px] text-ink-3" data-testid="alert-rule-direction">
				规则方向：{ruleDirectionLabel(detail.rule_direction)}
			</p>
		{/if}

		<div class="mt-1.5" data-testid="alert-flow-summary" data-state={flowView.state}>
			{#if loading && !detail.flow_summary && !isFlowlessFlowId(detail.flow_id)}
				<p class="text-[11px] text-ink-3" data-testid="alert-flow-loading">正在加载流量统计…</p>
			{:else if flowView.state === 'ready'}
				<div class="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-ink-2">
					<span class="num break-all">{flowView.endpointsLabel}</span>
					<span class="text-ink-3">{flowView.note}</span>
					<span class="text-ink-3">{flowView.sourceLabel}</span>
				</div>
				<div
					class="mt-1 flex h-1.5 w-full overflow-hidden border border-line bg-sunken"
					role="img"
					aria-label={`${flowView.ratio.totalBytes > 0
						? '流字节比例'
						: flowView.ratio.totalPackets > 0
							? '流包数比例'
							: '流量比例'}：发往服务器 ${flowView.ratio.toserverPercent}%，发往客户端 ${flowView.ratio.toclientPercent}%`}
					data-testid="alert-flow-ratio"
				>
					<span
						class="block h-full bg-primary"
						style={`width: ${flowView.ratio.toserverPercent}%`}
						data-testid="alert-flow-toserver-bar"
					></span>
					<span
						class="block h-full bg-ink-4"
						style={`width: ${flowView.ratio.toclientPercent}%`}
						data-testid="alert-flow-toclient-bar"
					></span>
				</div>
				<div class="mt-1 flex flex-wrap justify-between gap-x-2 text-[11px] text-ink-3">
					<span class="num break-words">{flowView.toserverText}</span>
					<span class="num break-words">{flowView.toclientText}</span>
				</div>
			{:else}
				<p class="text-[11px] text-ink-3">{flowView.summaryText}</p>
			{/if}
		</div>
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
