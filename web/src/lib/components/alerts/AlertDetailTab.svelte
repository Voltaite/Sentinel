<script lang="ts">
	import { resolve } from '$app/paths';

	import type { AlertItem } from '$lib/api/client';
	import {
		actionLabel,
		categoryLabel,
		eventTypeLabel,
		formatFlowId,
		isUnspecifiedAddress,
		mitreTacticLabel,
		mitreTechniqueLabel,
		pcapRefStatusLabel,
		protocolLabel,
		redactUpstreamNames,
		ruleDirectionLabel,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { formatAsn, formatCountryLabel } from '$lib/alerts/geo';
	import { passiveHostProfileHref } from '$lib/assets/passive';
	import { criticalityMeta } from '$lib/assets/model';
	import { sourceDisplayName } from '$lib/rules/format';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		detail: AlertItem;
		rawEve: string | null;
		rawEveLoading: boolean;
		rawEveError: string | null;
		rawEveLoaded: boolean;
		onLoadRaw: () => void;
	}

	let { detail, rawEve, rawEveLoading, rawEveError, rawEveLoaded, onLoadRaw }: Props = $props();

	const assetsPath = resolve('/assets');

	let detailGroups = $derived([
		{
			title: '标识',
			fields: [
				{ label: '告警 ID', value: detail.alert_id, mono: true },
				{ label: '传感器', value: detail.sensor_id, mono: true },
				{ label: '流记录编号', value: formatFlowId(detail.flow_id), mono: true },
				{ label: '流关联标识', value: detail.community_id || '—', mono: true },
				{ label: '规则编号', value: String(detail.signature_id), mono: true },
				{
					label: '规则来源',
					value: detail.rule_source ? sourceDisplayName(detail.rule_source) : '—',
					mono: false
				}
			]
		},
		{
			title: '规则与 MITRE',
			fields: [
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
				{ label: 'CVE', value: detail.cve.join(', ') || '—', mono: false }
			]
		},
		{
			title: '资产',
			fields: [
				{ label: '源资产', value: detail.src_asset || '—', mono: false },
				{ label: '目标资产', value: detail.dst_asset || '—', mono: false },
				{ label: '资产组', value: detail.asset_group || '—', mono: false },
				{
					label: '关键级别',
					value: detail.criticality ? criticalityMeta(detail.criticality).label : '—',
					mono: false
				}
			]
		},
		{
			title: '处置',
			fields: [
				{
					label: '处置状态',
					value: triageStatusMeta(detail.triage_status ?? 'open').label,
					mono: false
				},
				{ label: '抓包文件', value: pcapRefStatusLabel(detail.pcap_ref), mono: false }
			]
		}
	]);
</script>

<!-- Summary fields -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-basic-section"
>
	<h3 class="text-[13px] leading-5 font-semibold text-ink">基本信息</h3>
	<dl class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
		<div class="min-w-0">
			<dt class="text-[11px] leading-4 text-ink-3">时间</dt>
			<dd class="num mt-0.5 break-words text-[12px] leading-[1.45] text-ink-2">
				{formatTimestamp(detail.ts)}
			</dd>
		</div>
		<div class="min-w-0">
			<dt class="text-[11px] leading-4 text-ink-3">事件类型</dt>
			<dd class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-2">
				{eventTypeLabel(detail.event_type)}
			</dd>
		</div>
		<div class="min-w-0">
			<dt class="text-[11px] leading-4 text-ink-3">分类</dt>
			<dd class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-2">
				{categoryLabel(detail.category, detail.category_zh) || '—'}
			</dd>
		</div>
		<div class="min-w-0">
			<dt class="text-[11px] leading-4 text-ink-3">动作</dt>
			<dd class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-2">
				{detail.action ? actionLabel(detail.action) : '—'}
			</dd>
		</div>
		<div class="min-w-0">
			<dt class="text-[11px] leading-4 text-ink-3">协议</dt>
			<dd class="num mt-0.5 break-words text-[12px] leading-[1.45] text-ink-2">
				{protocolLabel(detail)}
			</dd>
		</div>
	</dl>
</section>

<!-- Geo -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-geo-section"
	aria-labelledby="alert-geo-heading"
>
	<h3 id="alert-geo-heading" class="text-[13px] leading-5 font-semibold text-ink">地理信息</h3>
	<div class="grid grid-cols-1 border border-line bg-surface sm:grid-cols-2">
		<div
			class="min-w-0 px-2.5 py-2 sm:border-r sm:border-line"
			data-testid="alert-geo-src"
		>
			<div class="text-[11px] leading-4 text-ink-3">来源</div>
			<dl class="mt-1 space-y-1">
				<div class="flex items-baseline gap-2">
					<dt class="w-[4.6em] shrink-0 text-[11px] leading-[1.5] text-ink-3">IP</dt>
					<dd class="min-w-0 break-all">
						<span class="num text-[12px] leading-[1.45] text-ink" data-testid="alert-geo-src-ip">
							{isUnspecifiedAddress(detail.src_ip) ? '—' : detail.src_ip}
						</span>
					</dd>
				</div>
				{#if isUnspecifiedAddress(detail.src_ip)}
					<p
						class="pl-[calc(4.6em+0.5rem)] text-[11px] leading-[1.5] text-ink-3"
						data-testid="alert-geo-src-unavailable"
					>
						无可用地理信息
					</p>
				{:else}
					<div class="flex items-baseline gap-2">
						<dt class="w-[4.6em] shrink-0 text-[11px] leading-[1.5] text-ink-3">国家/地区</dt>
						<dd class="min-w-0 break-words">
							<span
								class="text-[12px] leading-[1.45] text-ink"
								data-testid="alert-geo-src-country"
							>
								{formatCountryLabel(detail.src_country, detail.src_ip)}
							</span>
						</dd>
					</div>
					<div class="flex items-baseline gap-2">
						<dt class="w-[4.6em] shrink-0 text-[11px] leading-[1.5] text-ink-3">ASN</dt>
						<dd class="min-w-0 break-words">
							<span
								class="num text-[12px] leading-[1.45] text-ink"
								data-testid="alert-geo-src-asn"
							>
								{formatAsn(detail.src_asn)}
							</span>
						</dd>
					</div>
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
			</dl>
		</div>
		<div
			class="min-w-0 border-t border-line px-2.5 py-2 sm:border-t-0"
			data-testid="alert-geo-dst"
		>
			<div class="text-[11px] leading-4 text-ink-3">目的</div>
			<dl class="mt-1 space-y-1">
				<div class="flex items-baseline gap-2">
					<dt class="w-[4.6em] shrink-0 text-[11px] leading-[1.5] text-ink-3">IP</dt>
					<dd class="min-w-0 break-all">
						<span class="num text-[12px] leading-[1.45] text-ink" data-testid="alert-geo-dst-ip">
							{isUnspecifiedAddress(detail.dest_ip) ? '—' : detail.dest_ip}
						</span>
					</dd>
				</div>
				{#if isUnspecifiedAddress(detail.dest_ip)}
					<p
						class="pl-[calc(4.6em+0.5rem)] text-[11px] leading-[1.5] text-ink-3"
						data-testid="alert-geo-dst-unavailable"
					>
						无可用地理信息
					</p>
				{:else}
					<div class="flex items-baseline gap-2">
						<dt class="w-[4.6em] shrink-0 text-[11px] leading-[1.5] text-ink-3">国家/地区</dt>
						<dd class="min-w-0 break-words">
							<span
								class="text-[12px] leading-[1.45] text-ink"
								data-testid="alert-geo-dst-country"
							>
								{formatCountryLabel(detail.dst_country, detail.dest_ip)}
							</span>
						</dd>
					</div>
					<div class="flex items-baseline gap-2">
						<dt class="w-[4.6em] shrink-0 text-[11px] leading-[1.5] text-ink-3">ASN</dt>
						<dd class="min-w-0 break-words">
							<span
								class="num text-[12px] leading-[1.45] text-ink"
								data-testid="alert-geo-dst-asn"
							>
								{formatAsn(detail.dst_asn)}
							</span>
						</dd>
					</div>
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
			</dl>
		</div>
	</div>
</section>

<!-- Extended fields -->
<section
	class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-extended-section"
>
	<h3 class="text-[13px] leading-5 font-semibold text-ink">扩展信息</h3>
	{#each detailGroups as group (group.title)}
		<div class="border-t border-line pt-2.5 first:border-t-0 first:pt-0">
			<h5 class="text-[11px] leading-[1.4] font-semibold tracking-[0.03em] text-ink-3">
				{group.title}
			</h5>
			<dl class="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
				{#each group.fields as field (field.label)}
					<div class="min-w-0">
						<dt class="text-[11px] leading-4 text-ink-3">{field.label}</dt>
						<dd class="mt-0.5 break-words text-[12px] leading-[1.45] text-ink-2 {field.mono
							? 'num'
							: ''}">
							{field.value}
						</dd>
					</div>
				{/each}
			</dl>
		</div>
	{/each}
</section>

<!-- Raw record -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-raw-section"
>
	<div class="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-1">
		<h3 class="text-[13px] leading-5 font-semibold text-ink">原始告警记录</h3>
		<span class="text-[11px] leading-4 text-ink-3">按需加载；常见敏感字段、URL 凭据与上游品牌名已脱敏</span>
	</div>
	<div class="flex flex-wrap items-center gap-2">
		<button
			type="button"
			class="btn btn-sm btn-secondary"
			disabled={rawEveLoading}
			onclick={onLoadRaw}
		>
			{rawEveLoading ? '加载原始告警记录中…' : '查看原始告警记录'}
		</button>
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
				<pre class="p-2.5 break-all whitespace-pre-wrap">{redactUpstreamNames(rawEve)}</pre>
			</div>
		{:else}
			<p class="text-[12px] text-ink-3">该告警没有可用的原始告警记录。</p>
		{/if}
	{/if}
</section>

<!-- Raw data -->
<section
	class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-raw-data-section"
>
	<details>
		<summary class="cursor-pointer text-[13px] leading-[1.5] font-semibold text-ink">
			原始数据
		</summary>
		<div class="term-block mt-2">
			<pre
				class="p-2.5 break-all whitespace-pre-wrap">{redactUpstreamNames(
					JSON.stringify(detail, null, 2)
				)}</pre>
		</div>
	</details>
</section>
