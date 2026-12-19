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
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	interface Props {
		asset: Asset;
		onClose: () => void;
	}

	let { asset, onClose }: Props = $props();

	const alertsBase = resolve('/alerts');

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

<section class="border-t border-slate-200 bg-slate-50/70 px-3 py-3" aria-label="资产画像">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h3 class="text-xs font-semibold text-slate-800">资产画像</h3>
			<p class="mt-0.5 break-words text-[10px] text-slate-500">
				{typeLabel}（{asset.asset_type}）· 关键级别：{criticality.label}
				{#if asset.group}· 分组：{asset.group}{/if}
				{#if asset.owner}· 负责人：{asset.owner}{/if}
				· 网段 {asset.networks.length} 个
			</p>
		</div>
		<div class="flex shrink-0 flex-wrap items-center gap-1.5">
			<label class="flex items-center gap-1 text-[10px] text-slate-500">
				时间窗口
				<select
					class="rounded-md border border-slate-300 bg-white px-1.5 py-0.5 text-[11px] text-slate-700 outline-none focus:border-sky-500"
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
				class="rounded border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-100"
				onclick={onClose}
			>
				收起
			</button>
		</div>
	</header>

	{#if loading}
		<div class="mt-2 space-y-2" aria-busy="true">
			<div class="h-16 animate-pulse rounded-md border border-slate-200 bg-white"></div>
			<p class="text-[11px] text-slate-500">正在加载资产画像…</p>
		</div>
	{:else if error}
		<div class="mt-2 rounded-md border border-red-200 bg-red-50 p-2 text-[11px] text-red-800" role="alert">
			<p class="font-medium">资产画像加载失败</p>
			<p class="mt-0.5 break-words text-red-700">{error}</p>
			<button
				type="button"
				class="mt-1.5 rounded border border-red-300 bg-white px-2 py-0.5 text-[10px] font-medium text-red-700 hover:bg-red-100"
				onclick={() => void load()}
			>
				重试
			</button>
		</div>
	{:else if profile && view}
		<div class="mt-2 space-y-2">
			<div class="flex flex-wrap items-center justify-between gap-1 text-[10px] text-slate-500">
				<span class="break-words">
					时间窗口：{formatTimestamp(profile.window.from)} ~ {formatTimestamp(profile.window.to)}
					· 告警口径：按资产名称精确匹配 <code class="font-mono">src_asset</code>/<code
						class="font-mono">dst_asset</code
					>（不混入同组其他资产）
				</span>
				<span class="flex flex-wrap items-center gap-x-2 gap-y-0.5">
					<!-- Dynamic query only; the /alerts base path is resolved via resolve('/alerts') in script. -->
					<!-- eslint-disable svelte/no-navigation-without-resolve -->
					{#if alertsHref}
						<a
							class="text-sky-600 hover:underline"
							href={alertsHref}
							title="按精确资产名（asset_name）筛选，资产名中的逗号不会被拆分"
						>查看该资产相关告警</a>
					{/if}
					{#if groupHref}
						<a
							class="text-sky-600 hover:underline"
							href={groupHref}
							title="按目标资产所属资产组（asset_group）筛选，可能包含同组其他资产"
						>查看该资产组告警</a>
					{/if}
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
				</span>
			</div>
			{#if groupHref}
				<p class="text-[10px] text-slate-500">
					资产组入口按目标资产所属分组（asset_group）筛选，可能包含同组其他资产；本页画像统计只含本资产名称的告警。
				</p>
			{/if}

			<div class="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
				<div class="rounded-md border border-slate-200 bg-white px-2 py-1.5">
					<p class="text-[10px] text-slate-500">告警总数</p>
					<p class="mt-0.5 text-base font-semibold text-slate-900">
						{formatNumber(view.total)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-white px-2 py-1.5">
					<p class="text-[10px] text-slate-500">作为源（src_asset）</p>
					<p class="mt-0.5 text-base font-semibold text-slate-900">
						{formatNumber(view.sourceCount)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-white px-2 py-1.5">
					<p class="text-[10px] text-slate-500">作为目标（dst_asset）</p>
					<p class="mt-0.5 text-base font-semibold text-slate-900">
						{formatNumber(view.destinationCount)}
					</p>
				</div>
				<div class="rounded-md border border-slate-200 bg-white px-2 py-1.5">
					<p class="text-[10px] text-slate-500">高危（severity 1）</p>
					<p class="mt-0.5 text-base font-semibold text-red-700">
						{formatNumber(view.highCount)}
					</p>
				</div>
			</div>
			{#if view.hasAlerts}
				<p class="text-[10px] text-slate-500">
					“作为源”与“作为目标”可重叠：源和目标均为该资产的告警在两项中各计一次（当前重叠
					{formatNumber(view.overlapCount)} 条，两者之和 − 告警总数）。
				</p>
			{/if}

			{#if !view.hasAlerts}
				<p class="rounded-md border border-slate-200 bg-white px-2 py-2 text-[11px] text-slate-500">
					该时间窗口内暂无此资产的告警记录。
				</p>
			{:else}
				<div class="grid grid-cols-1 gap-2 md:grid-cols-2">
					<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2">
						<h4 class="text-[11px] font-medium text-slate-700">按严重级别</h4>
						{#if view.severities.length === 0}
							<p class="mt-1 text-[10px] text-slate-400">暂无数据</p>
						{:else}
							<ul class="mt-1 space-y-1">
								{#each view.severities as row (row.code)}
									<li class="text-[11px]">
										<div class="flex items-center justify-between gap-2">
											<span class="inline-flex rounded-full px-1.5 py-0.5 text-[10px] font-medium {row.className}">
												{row.label}（severity {row.code}）
											</span>
											<span class="font-mono text-slate-700">{formatNumber(row.count)}</span>
										</div>
										<div class="mt-1 h-1 overflow-hidden rounded bg-slate-100">
											<div
												class="h-1 rounded bg-sky-500"
												style={`width: ${Math.round(row.share * 100)}%`}
											></div>
										</div>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2">
						<h4 class="text-[11px] font-medium text-slate-700">按事件类型</h4>
						<ul class="mt-1 space-y-1">
							{#each view.eventTypes as row (row.eventType)}
								<li class="flex items-center justify-between gap-2 text-[11px]">
									<span class="min-w-0 break-words text-slate-700">
										{row.label}
										<span class="ml-1 font-mono text-[9px] text-slate-400">{row.eventType}</span>
									</span>
									<span class="shrink-0 font-mono text-slate-700">{formatNumber(row.count)}</span>
								</li>
							{/each}
						</ul>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-4">
					<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2 md:col-span-2">
						<h4 class="text-[11px] font-medium text-slate-700">Top 签名</h4>
						{#if view.topSignatures.length === 0}
							<p class="mt-1 text-[10px] text-slate-400">暂无数据</p>
						{:else}
							<ul class="mt-1 divide-y divide-slate-100">
								{#each view.topSignatures as row (row.signatureId)}
									<li class="flex flex-wrap items-start justify-between gap-1 py-1 text-[11px]">
										<div class="min-w-0 flex-1">
											<p class="break-words text-slate-800">{row.signature || '（无签名文本）'}</p>
											<p class="break-words text-[10px] text-slate-400">
												<span class="font-mono">sid {row.signatureId}</span>
												{#if row.category}· {row.category}{/if}
											</p>
										</div>
										<span class="flex shrink-0 items-center gap-1">
											<span class="rounded-full px-1.5 py-0.5 text-[9px] font-medium {row.severityClass}">
												{row.severityLabel}
											</span>
											<span class="font-mono text-slate-700">{formatNumber(row.count)}</span>
										</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2">
						<h4 class="text-[11px] font-medium text-slate-700">Top 端口</h4>
						{#if view.topPorts.length === 0}
							<p class="mt-1 text-[10px] text-slate-400">暂无数据</p>
						{:else}
							<ul class="mt-1 space-y-1 text-[11px]">
								{#each view.topPorts as row (row.port)}
									<li class="flex items-center justify-between gap-2">
										<span class="font-mono text-slate-700">{row.port}</span>
										<span class="font-mono text-slate-700">{formatNumber(row.count)}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2">
						<h4 class="text-[11px] font-medium text-slate-700">Top 目标</h4>
						{#if view.topTargets.length === 0}
							<p class="mt-1 text-[10px] text-slate-400">暂无数据</p>
						{:else}
							<ul class="mt-1 space-y-1 text-[11px]">
								{#each view.topTargets as row (row.ip)}
									<li class="flex items-center justify-between gap-2">
										<span class="min-w-0 break-all font-mono text-slate-700">{row.ip}</span>
										<span class="shrink-0 font-mono text-slate-700">{formatNumber(row.count)}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				</div>
			{/if}

			<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2">
				<h4 class="text-[11px] font-medium text-slate-700">流量 / DNS / TLS / HTTP 事件</h4>
				<p class="mt-0.5 break-words text-[10px] text-slate-500">{view.eventScopeLabel}</p>
				<p class="mt-0.5 break-words text-[10px] text-slate-500">{view.retentionLabel}</p>
				<div class="mt-1.5 grid grid-cols-2 gap-1.5 sm:grid-cols-4">
					{#each view.events as row (row.key)}
						<div class="rounded border border-slate-100 bg-slate-50 px-1.5 py-1 text-[11px]">
							<p class="text-[10px] text-slate-500">{row.label}</p>
							<p class="mt-0.5 font-semibold text-slate-800">{formatNumber(row.total)}</p>
							<p class="text-[10px] text-slate-500">
								源 {formatNumber(row.asSource)} · 目标 {formatNumber(row.asDestination)}
							</p>
						</div>
					{/each}
				</div>
				{#if !view.hasEvents && profile.events.scope !== 'no_asset_networks'}
					<p class="mt-1 text-[10px] text-slate-400">该时间窗口内暂无按资产网段匹配的事件记录。</p>
				{/if}
			</div>

			<div class="min-w-0 rounded-md border border-slate-200 bg-white p-2">
				<h4 class="text-[11px] font-medium text-slate-700">
					最近告警（最多 {ASSET_PROFILE_RECENT_LIMIT} 条，当前
					{formatNumber(profile.alerts.recent.length)} 条）
				</h4>
				{#if view.recent.length === 0}
					<p class="mt-1 text-[10px] text-slate-400">该时间窗口内暂无告警。</p>
				{:else}
					<ul class="mt-1 divide-y divide-slate-100">
						{#each view.recent as alert (`${alert.sensor_id}:${alert.alert_id}:${alert.ts}`)}
							<li class="flex flex-wrap items-start justify-between gap-2 py-1.5 text-[11px]">
								<div class="min-w-0 flex-1 space-y-0.5">
									<div class="flex flex-wrap items-center gap-1">
										<span class="rounded-full px-1.5 py-0.5 text-[9px] font-medium {alert.severityClass}">
											{alert.severityLabel}
										</span>
										<span class="text-[10px] text-slate-500">{alert.eventTypeLabel}</span>
										<span class="font-mono text-[10px] text-slate-400">
											{alert.sensor_id} · {formatTimestamp(alert.ts)}
										</span>
									</div>
									<p class="break-words text-slate-800">{alert.signature}</p>
									<p class="break-all font-mono text-[10px] text-slate-500">
										{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
										· {alert.protocolLabel} · {alert.action}
									</p>
									<p class="break-words text-[10px] text-slate-400">
										源资产：{alert.src_asset || '—'} · 目标资产：{alert.dst_asset || '—'}
										{#if alert.asset_group}· 资产组：{alert.asset_group}{/if}
									</p>
								</div>
								<!-- eslint-disable svelte/no-navigation-without-resolve -->
								<a
									class="shrink-0 text-[10px] text-sky-600 hover:underline"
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
