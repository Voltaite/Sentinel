<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';

	import {
		describeApiError,
		getAssetProfile,
		type Asset,
		type AssetProfile
	} from '$lib/api/client';
	import {
		ASSET_PROFILE_DAY_OPTIONS,
		ASSET_PROFILE_RECENT_LIMIT,
		DEFAULT_ASSET_PROFILE_DAYS,
		buildAssetAlertsHref,
		buildAssetGroupAlertsHref,
		buildAssetProfileView,
		buildProfileAlertHref
	} from '$lib/assets/profile';
	import { assetTypeLabel, criticalityMeta } from '$lib/assets/model';
	import { signatureLabel, signatureOriginal, signatureTitle } from '$lib/alerts/format';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	interface Props {
		asset: Asset;
		onClose: () => void;
	}

	let { asset, onClose }: Props = $props();

	const alertsBase = resolve('/alerts');
	const severityBarClass: Record<number, string> = {
		1: 'bg-sev1-signal',
		2: 'bg-sev2-signal',
		3: 'bg-sev3-signal',
		4: 'bg-sev4-signal'
	};

	let days = $state<number>(DEFAULT_ASSET_PROFILE_DAYS);
	let profile = $state<AssetProfile | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let requestId = 0;
	let alive = false;

	let view = $derived(profile ? buildAssetProfileView(profile) : null);
	let alertsHref = $derived(profile ? buildAssetAlertsHref(asset, profile.window, alertsBase) : null);
	let groupHref = $derived(
		profile ? buildAssetGroupAlertsHref(asset.group, profile.window, alertsBase) : null
	);
	let typeLabel = $derived(assetTypeLabel(asset.asset_type));
	let criticality = $derived(criticalityMeta(asset.criticality));

	async function load(): Promise<void> {
		const current = ++requestId;
		loading = true;
		error = null;
		profile = null;
		try {
			const result = await getAssetProfile(asset.id, { days });
			if (!alive || current !== requestId) return;
			profile = result;
		} catch (caught) {
			if (!alive || current !== requestId) return;
			error = describeApiError(caught);
		} finally {
			if (alive && current === requestId) loading = false;
		}
	}

	function changeDays(next: number): void {
		if (next === days) return;
		days = next;
		void load();
	}

	onMount(() => {
		alive = true;
		void load();
		return () => {
			alive = false;
			requestId += 1;
		};
	});
</script>

<section class="mt-3 min-w-0 border-t border-line pt-3" aria-label="资产画像">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h3 class="text-[13px] leading-[18px] font-semibold text-ink">资产画像</h3>
			<p class="mt-0.5 break-words text-[11px] leading-snug text-ink-3">
				{typeLabel} · 关键级别：{criticality.label}
				{#if asset.group}· 分组：{asset.group}{/if}
				{#if asset.owner}· 负责人：{asset.owner}{/if}
				· 网段 {asset.networks.length} 个
			</p>
		</div>
		<div class="flex shrink-0 flex-wrap items-center gap-1.5">
			<label class="flex items-center gap-1.5 text-[12px] text-ink-3">
				时间窗口
				<select
					class="input h-8 w-auto py-0 text-[12px]"
					value={days}
					onchange={(event) => changeDays(Number(event.currentTarget.value))}
					disabled={loading}
				>
					{#each ASSET_PROFILE_DAY_OPTIONS as option (option)}
						<option value={option}>最近 {option} 天</option>
					{/each}
				</select>
			</label>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				onclick={onClose}
			>
				收起
			</button>
		</div>
	</header>

	{#if loading}
		<div class="mt-3 space-y-2" aria-busy="true">
			<div class="h-16 animate-pulse border border-line bg-sunken"></div>
			<p class="text-[12px] text-ink-3">正在加载资产画像…</p>
		</div>
	{:else if error}
		<div
			class="mt-3 flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-3 text-[12px] text-danger"
			role="alert"
		>
			<p class="font-medium">资产画像加载失败</p>
			<p class="break-words">{error}</p>
			<button
				type="button"
				class="btn btn-sm btn-danger"
				onclick={() => void load()}
			>
				重试
			</button>
		</div>
	{:else if profile && view}
		<div class="mt-3 space-y-3">
			<div class="flex flex-wrap items-center justify-between gap-1.5 text-[11px] text-ink-3">
				<span class="break-words">
					时间窗口：<span class="num">{formatTimestamp(profile.window.from)}</span> ~ <span class="num">{formatTimestamp(profile.window.to)}</span>
					· 告警口径：按资产名称精确匹配（不混入同组其他资产）
				</span>
				<span class="flex flex-wrap items-center gap-x-2 gap-y-0.5">
					<!-- Dynamic query only; the /alerts base path is resolved via resolve('/alerts') in script. -->
					<!-- eslint-disable svelte/no-navigation-without-resolve -->
					{#if alertsHref}
						<a
							class="btn btn-sm btn-secondary"
							href={alertsHref}
							title="按精确资产名称筛选，资产名中的逗号不会被拆分"
						>查看该资产相关告警</a>
					{/if}
					{#if groupHref}
						<a
							class="btn btn-sm btn-secondary"
							href={groupHref}
							title="按目标资产所属分组筛选，可能包含同组其他资产"
						>查看该资产组告警</a>
					{/if}
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
				</span>
			</div>
			{#if groupHref}
				<p class="text-[11px] text-ink-3">
					资产组入口按目标资产所属分组筛选，可能包含同组其他资产；本页画像统计只含本资产名称的告警。
				</p>
			{/if}

			<div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
				<div class="panel-sunken px-2.5 py-2">
					<div class="flex items-start gap-1">
						<p class="text-[11px] leading-4 text-ink-3">告警总数</p>
						<InfoHint
							label="告警总数"
							text="“作为来源”与“作为目标”可以重叠：来源和目标均为该资产的告警会在两项中各计一次，因此两项之和可能大于告警总数。"
						/>
					</div>
					<p class="num mt-1 text-[15px] leading-5 font-semibold text-ink">
						{formatNumber(view.total)}
					</p>
				</div>
				<div class="panel-sunken px-2.5 py-2">
					<p class="text-[11px] leading-4 text-ink-3">作为来源</p>
					<p class="num mt-1 text-[15px] leading-5 font-semibold text-ink">
						{formatNumber(view.sourceCount)}
					</p>
				</div>
				<div class="panel-sunken px-2.5 py-2">
					<p class="text-[11px] leading-4 text-ink-3">作为目标</p>
					<p class="num mt-1 text-[15px] leading-5 font-semibold text-ink">
						{formatNumber(view.destinationCount)}
					</p>
				</div>
				<div class="panel-sunken px-2.5 py-2">
					<p class="text-[11px] leading-4 text-ink-3">严重</p>
					<p class="num mt-1 text-[15px] leading-5 font-semibold text-sev1">
						{formatNumber(view.highCount)}
					</p>
				</div>
			</div>
			{#if view.hasAlerts}
				<p class="text-[11px] text-ink-3">
					“作为来源”与“作为目标”可能重叠（当前重叠 <span class="num">{formatNumber(view.overlapCount)}</span> 条）。
				</p>
			{/if}

			{#if !view.hasAlerts}
				<p class="panel-sunken px-2.5 py-2.5 text-[12px] text-ink-3">
					该时间窗口内暂无此资产的告警记录。
				</p>
			{:else}
				<div class="grid grid-cols-1 gap-2 md:grid-cols-2">
					<div class="panel-sunken min-w-0 p-2.5">
						<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">按严重级别</h4>
						{#if view.severities.length === 0}
							<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
						{:else}
							<ul class="mt-1.5 space-y-1.5">
								{#each view.severities as row (row.code)}
									<li class="text-[12px]">
										<div class="flex items-center justify-between gap-2">
											<span class="badge {row.className}">
												{row.label}
											</span>
											<span class="num text-ink-2">{formatNumber(row.count)}</span>
										</div>
										<div class="mt-1 h-1 overflow-hidden bg-line">
											<div
												class="h-1 {severityBarClass[row.code] ?? 'bg-sev4-signal'}"
												style={`width: ${Math.round(row.share * 100)}%`}
											></div>
										</div>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="panel-sunken min-w-0 p-2.5">
						<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">按事件类型</h4>
						<ul class="mt-1.5 space-y-1">
							{#each view.eventTypes as row (row.eventType)}
								<li class="flex items-center justify-between gap-2 text-[12px]">
									<span class="min-w-0 break-words text-ink-2">
										{row.label}
										<span class="num ml-1 text-[11px] text-ink-3">{row.eventType}</span>
									</span>
									<span class="num shrink-0 text-ink-2">{formatNumber(row.count)}</span>
								</li>
							{/each}
						</ul>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-4">
					<div class="panel-sunken min-w-0 p-2.5 md:col-span-2">
						<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">高频规则签名</h4>
						{#if view.topSignatures.length === 0}
							<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
						{:else}
							<ul class="mt-1 divide-y divide-line">
								{#each view.topSignatures as row (row.signatureId)}
									<li class="flex flex-wrap items-start justify-between gap-1 py-1.5 text-[12px]">
										<div class="min-w-0 flex-1">
											<p
												class="break-words text-ink"
												title={signatureTitle(row.signature, row.signatureZh)}
											>
												{signatureLabel(row.signature, row.signatureZh) || '（无签名文本）'}
											</p>
											{#if signatureOriginal(row.signature, row.signatureZh)}
												<p class="break-words text-[11px] text-ink-3">
													原文：{signatureOriginal(row.signature, row.signatureZh)}
												</p>
											{/if}
											<p class="break-words text-[11px] text-ink-3">
												<span class="num">规则编号 {row.signatureId}</span>
												{#if row.category}· {row.category}{/if}
											</p>
										</div>
										<span class="flex shrink-0 items-center gap-1">
											<span class="badge {row.severityClass}">
												{row.severityLabel}
											</span>
											<span class="num text-ink-2">{formatNumber(row.count)}</span>
										</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="panel-sunken min-w-0 p-2.5">
						<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">高频端口</h4>
						{#if view.topPorts.length === 0}
							<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
						{:else}
							<ul class="mt-1.5 space-y-1 text-[12px]">
								{#each view.topPorts as row (row.port)}
									<li class="flex items-center justify-between gap-2">
										<span class="num text-ink-2">{row.port}</span>
										<span class="num text-ink-2">{formatNumber(row.count)}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="panel-sunken min-w-0 p-2.5">
						<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">高频目标</h4>
						{#if view.topTargets.length === 0}
							<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
						{:else}
							<ul class="mt-1.5 space-y-1 text-[12px]">
								{#each view.topTargets as row (row.ip)}
									<li class="flex items-center justify-between gap-2">
										<span class="num min-w-0 break-all text-ink-2">{row.ip}</span>
										<span class="num shrink-0 text-ink-2">{formatNumber(row.count)}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				</div>
			{/if}

			<div class="panel-sunken min-w-0 p-2.5">
				<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">流量 / DNS / TLS / HTTP 事件</h4>
				<p class="mt-1 break-words text-[11px] text-ink-3">{view.eventScopeLabel}</p>
				<p class="mt-0.5 break-words text-[11px] text-ink-3">{view.retentionLabel}</p>
				<div class="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
					{#each view.events as row (row.key)}
						<div class="border border-line bg-surface px-2 py-1.5 text-[12px]">
							<p class="text-[11px] text-ink-3">{row.label}</p>
							<p class="num mt-0.5 font-semibold text-ink">{formatNumber(row.total)}</p>
							<p class="mt-0.5 text-[11px] text-ink-3">
								源 <span class="num">{formatNumber(row.asSource)}</span> · 目标 <span class="num">{formatNumber(row.asDestination)}</span>
							</p>
						</div>
					{/each}
				</div>
				{#if !view.hasEvents && profile.events.scope !== 'no_asset_networks'}
					<p class="mt-1 text-[11px] text-ink-3">该时间窗口内暂无按资产网段匹配的事件记录。</p>
				{/if}
			</div>

			<div class="panel-sunken min-w-0 p-2.5">
				<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">
					最近告警（最多 {ASSET_PROFILE_RECENT_LIMIT} 条，当前
					{formatNumber(profile.alerts.recent.length)} 条）
				</h4>
				{#if view.recent.length === 0}
					<p class="mt-1 text-[11px] text-ink-3">该时间窗口内暂无告警。</p>
				{:else}
					<ul class="mt-1 divide-y divide-line">
						{#each view.recent as alert (`${alert.sensor_id}:${alert.alert_id}:${alert.ts}`)}
							<li class="-mx-1.5 flex flex-wrap items-start justify-between gap-2 px-1.5 py-2 text-[12px] transition-colors duration-150 hover:bg-row-hover">
								<div class="min-w-0 flex-1 space-y-1">
									<div class="flex flex-wrap items-center gap-1">
										<span class="badge {alert.severityClass}">
											{alert.severityLabel}
										</span>
										<span class="text-[11px] text-ink-3">{alert.eventTypeLabel}</span>
										<span class="num text-[11px] text-ink-3">
											{alert.sensor_id} · {formatTimestamp(alert.ts)}
										</span>
									</div>
									<p
										class="break-words text-ink"
										title={signatureTitle(alert.signature, alert.signatureZh)}
									>
										{signatureLabel(alert.signature, alert.signatureZh)}
									</p>
									{#if signatureOriginal(alert.signature, alert.signatureZh)}
										<p class="break-words text-[11px] text-ink-3">
											原文：{signatureOriginal(alert.signature, alert.signatureZh)}
										</p>
									{/if}
									<p class="num break-all text-[11px] text-ink-3">
										{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
										· {alert.protocolLabel} · {alert.action}
									</p>
									<p class="break-words text-[11px] text-ink-3">
										源资产：{alert.src_asset || '—'} · 目标资产：{alert.dst_asset || '—'}
										{#if alert.asset_group}· 资产组：{alert.asset_group}{/if}
									</p>
								</div>
								<!-- eslint-disable svelte/no-navigation-without-resolve -->
								<a
									class="shrink-0 text-[11px] text-link hover:text-link-hover hover:underline"
									href={buildProfileAlertHref(asset.name, alert, profile.window, alertsBase)}
								>
									在告警页打开
								</a>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</div>
	{/if}
</section>
