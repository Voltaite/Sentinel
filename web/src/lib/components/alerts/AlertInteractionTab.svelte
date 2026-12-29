<script lang="ts">
	import type { AlertItem, AlertPayload, PcapItem } from '$lib/api/client';
	import type { AnomalyEvidenceView } from '$lib/alerts/anomaly';
	import type { BehaviorEvidenceView } from '$lib/alerts/behavior';
	import {
		PAYLOAD_SCOPE_NOTE,
		decodeBase64Bytes,
		hexDumpRows,
		payloadEmptyMessage,
		payloadHasBase64,
		payloadHasPrintable,
		payloadHexMessage,
		payloadLengthLabel,
		payloadText,
		RESPONSE_EMPTY_MESSAGE,
		RESPONSE_SCOPE_NOTE,
		RESPONSE_TRUNCATED_NOTICE,
		responseContentTypeLabel,
		responseHasPrintable,
		responseLengthLabel,
		responseStatusLabel,
		responseText,
		type PayloadViewMode
	} from '$lib/alerts/payload';
	import { formatBytes, formatFlowId } from '$lib/alerts/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		detail: AlertItem;
		rawEveLoading: boolean;
		rawEveError: string | null;
		rawEveLoaded: boolean;
		behaviorEvidence: BehaviorEvidenceView | null;
		anomalyEvidence: AnomalyEvidenceView | null;
		onRetryRaw: () => void;
		payload: AlertPayload | null;
		payloadLoading: boolean;
		payloadError: string | null;
		onRetryPayload: () => void;
		pcapItems: PcapItem[];
		pcapLoading: boolean;
		pcapError: string | null;
		pcapDownloadError: string | null;
		pcapDownloading: string | null;
		onDownloadPcap: (item: PcapItem) => void;
	}

	let {
		detail,
		rawEveLoading,
		rawEveError,
		rawEveLoaded,
		behaviorEvidence,
		anomalyEvidence,
		onRetryRaw,
		payload,
		payloadLoading,
		payloadError,
		onRetryPayload,
		pcapItems,
		pcapLoading,
		pcapError,
		pcapDownloadError,
		pcapDownloading,
		onDownloadPcap
	}: Props = $props();

	let viewMode = $state<PayloadViewMode>('text');
	let hasPrintable = $derived(payloadHasPrintable(payload));
	let hexMessage = $derived(payloadHexMessage(payload));
	let hasBase64 = $derived(payloadHasBase64(payload));
	let decodedBytes = $derived(
		payload?.has_payload && hasBase64 ? decodeBase64Bytes(payload.payload) : null
	);
	let hexRows = $derived(decodedBytes ? hexDumpRows(decodedBytes, 16) : []);
	let printable = $derived(payloadText(payload));
</script>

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
				<button type="button" class="btn btn-sm btn-secondary" onclick={onRetryRaw}>
					重试
				</button>
			</div>
		{:else if behaviorEvidence}
			<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
				<div class="min-w-0">
					<dt class="text-[12px] text-ink-3">模型</dt>
					<dd class="break-words text-[13px] text-ink-2">{behaviorEvidence.modelLabel}</dd>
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
				<p class="break-words border border-line bg-sunken px-2.5 py-1.5 text-[12px] text-ink-2">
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
				<button type="button" class="btn btn-sm btn-secondary" onclick={onRetryRaw}>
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
					<dd class="break-words text-[13px] text-ink-2">{anomalyEvidence.event || '—'}</dd>
				</div>
				{#if anomalyEvidence.appProto}
					<div class="min-w-0">
						<dt class="text-[12px] text-ink-3">应用协议</dt>
						<dd class="break-words text-[13px] text-ink-2">{anomalyEvidence.appProto}</dd>
					</div>
				{/if}
				{#if anomalyEvidence.code}
					<div class="min-w-0">
						<dt class="text-[12px] text-ink-3">错误码</dt>
						<dd class="break-words text-[13px] text-ink-2">{anomalyEvidence.code}</dd>
					</div>
				{/if}
				{#if anomalyEvidence.description}
					<div class="min-w-0 sm:col-span-2">
						<dt class="text-[12px] text-ink-3">描述</dt>
						<dd class="break-words text-[13px] text-ink-2">{anomalyEvidence.description}</dd>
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

<!-- Payload -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-payload-section"
	aria-labelledby="alert-payload-heading"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h3 id="alert-payload-heading" class="text-[13px] leading-5 font-semibold text-ink">
			触发报文载荷
		</h3>
		<span class="text-[11px] text-ink-3">{PAYLOAD_SCOPE_NOTE}</span>
	</div>
	{#if payloadLoading && !payload}
		<p class="text-[12px] text-ink-3">正在加载报文载荷…</p>
	{:else if payloadError}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
			role="alert"
		>
			<span class="break-words">报文载荷加载失败：{payloadError}</span>
			<button type="button" class="btn btn-sm btn-secondary" onclick={onRetryPayload}>
				重试
			</button>
		</div>
	{:else if payload && payload.has_payload}
		<div class="flex flex-wrap items-center justify-between gap-2">
			<p class="text-[11px] text-ink-3" data-testid="alert-payload-meta">
				载荷长度：{payloadLengthLabel(payload.payload_length)} ·
				{hasPrintable ? '可读文本已脱敏' : '无可读文本'}
			</p>
			<div role="group" aria-label="载荷显示方式" class="flex gap-1">
				<button
					type="button"
					class="btn btn-sm {viewMode === 'text' ? 'btn-primary' : 'btn-secondary'}"
					aria-pressed={viewMode === 'text'}
					onclick={() => (viewMode = 'text')}
				>
					可读文本
				</button>
				<button
					type="button"
					class="btn btn-sm {viewMode === 'hex' ? 'btn-primary' : 'btn-secondary'}"
					aria-pressed={viewMode === 'hex'}
					onclick={() => (viewMode = 'hex')}
				>
					Hex + ASCII
				</button>
			</div>
		</div>
		{#if viewMode === 'text'}
			{#if hasPrintable}
				<div class="term-block">
					<div class="term-bar">报文载荷（可读文本）</div>
					<pre
						class="p-2.5 break-all whitespace-pre-wrap"
						data-testid="alert-payload-text">{printable}</pre>
				</div>
			{:else}
				<p class="text-[12px] text-ink-3" data-testid="alert-payload-no-text">
					本次响应不含可读文本（Base64 不自动解码展示）。
				</p>
			{/if}
		{:else if hexMessage}
			<p class="text-[12px] text-ink-3" data-testid="alert-payload-hex-message">
				{hexMessage}
			</p>
		{:else if !decodedBytes || decodedBytes.length === 0}
			<p class="text-[12px] text-ink-3" data-testid="alert-payload-hex-message">
				载荷无法按 Base64 解码。
			</p>
		{:else}
			<div
				class="border border-line bg-sunken p-2 font-mono text-[11px] leading-4"
				data-testid="alert-payload-hex"
			>
				<div
					class="mb-1 flex gap-2 px-0.5 text-ink-3"
					aria-hidden="true"
				>
					<span class="shrink-0">OFFSET</span>
					<span class="min-w-0 flex-1">HEX · ASCII</span>
				</div>
				{#each hexRows as row, index (`${row.offset}:${index}`)}
					<div class="flex min-w-0 gap-2 py-0.5" data-testid="alert-payload-hex-row">
						<span class="shrink-0 text-ink-3">{row.offset}</span>
						<div class="min-w-0 flex-1">
							<div class="break-all whitespace-pre-wrap text-ink-2">{row.hex.trimEnd()}</div>
							<div class="break-all whitespace-pre-wrap text-ink-3">{row.ascii}</div>
						</div>
					</div>
				{/each}
			</div>
		{/if}
	{:else if payload}
		<p class="text-[12px] text-ink-3" data-testid="alert-payload-empty">
			{payloadEmptyMessage(detail.rule_source)}
		</p>
	{:else}
		<p class="text-[12px] text-ink-3">正在加载报文载荷…</p>
	{/if}
</section>

<!-- Response excerpt -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-response-section"
	aria-labelledby="alert-response-heading"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h3 id="alert-response-heading" class="text-[13px] leading-5 font-semibold text-ink">
			响应内容
		</h3>
		<span class="text-[11px] text-ink-3">{RESPONSE_SCOPE_NOTE}</span>
	</div>
	{#if payloadLoading && !payload}
		<p class="text-[12px] text-ink-3">正在加载响应内容…</p>
	{:else if payloadError}
		<p class="text-[12px] text-ink-3">报文载荷加载失败，无法读取响应内容。</p>
	{:else if payload && payload.has_response}
		<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">响应状态码</dt>
				<dd
					class="num break-words text-[13px] text-ink-2"
					data-testid="alert-response-status"
				>
					{responseStatusLabel(payload.response_status)}
				</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">Content-Type</dt>
				<dd
					class="break-words text-[13px] text-ink-2"
					data-testid="alert-response-content-type"
				>
					{responseContentTypeLabel(payload.response_content_type)}
				</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">响应长度</dt>
				<dd
					class="num break-words text-[13px] text-ink-2"
					data-testid="alert-response-length"
				>
					{responseLengthLabel(payload.response_length)}
				</dd>
			</div>
		</dl>
		{#if payload.response_truncated}
			<p
				class="border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-1.5 text-[12px] text-warn"
				role="status"
				data-testid="alert-response-truncated"
			>
				{RESPONSE_TRUNCATED_NOTICE}
			</p>
		{/if}
		{#if responseHasPrintable(payload)}
			<div class="term-block">
				<div class="term-bar">响应摘录（可读文本）</div>
				<pre
					class="p-2.5 break-all whitespace-pre-wrap"
					data-testid="alert-response-text">{responseText(payload)}</pre>
			</div>
		{:else}
			<p class="text-[12px] text-ink-3" data-testid="alert-response-no-text">
				本次响应不含可读文本。
			</p>
		{/if}
	{:else}
		<p class="text-[12px] text-ink-3" data-testid="alert-response-empty">
			{RESPONSE_EMPTY_MESSAGE}
		</p>
	{/if}
</section>

<!-- PCAP -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-pcap-section"
>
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
							onclick={() => onDownloadPcap(item)}
						>
							{pcapDownloading === item.flow_id ? '下载中…' : '下载抓包文件'}
						</button>
					</div>
					<p class="mt-1 text-[11px] text-ink-3">
						{formatBytes(item.size)} · {formatNumber(item.packets)} 包 · 流 {formatFlowId(
							item.flow_id
						)}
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
