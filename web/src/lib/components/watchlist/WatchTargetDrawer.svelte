<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { resolve } from '$app/paths';

	import {
		describeApiError,
		getPassiveHostProfile,
		getWatchTargetHits,
		listPassiveDomains,
		updateWatchTarget,
		type PassiveDomainList,
		type PassiveHostProfile,
		type WatchHits,
		type WatchHitsTarget,
		type WatchTrafficSample
	} from '$lib/api/client';
	import { signatureLabel, triageStatusMeta } from '$lib/alerts/format';
	import { modalFocus } from '$lib/ui/dialog';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';
	import {
		WATCH_DRAWER_DAY_OPTIONS,
		WATCHLIST_DOMAIN_SCOPE_HINT,
		WATCHLIST_FLOW_RETENTION_HINT,
		WATCHLIST_PASSIVE_NOTE,
		WATCHLIST_PORT_SCOPE_HINT,
		buildAlertSampleLink,
		buildAlertsLink,
		buildEventsLink,
		buildFlowsLink,
		buildPassiveLink,
		buildTrafficSampleLink,
		describeWatchTargetError,
		formatStatTime,
		formatWatchBytes,
		hitStateClass,
		hitStateLabel,
		priorityMeta,
		statsStatusLabel,
		targetTypeLabel,
		watchSeverityMeta,
		type WatchLinkBases
	} from '$lib/watchlist/model';

	interface Props {
		targetId: string;
		days: number;
		refreshKey: number;
		canWrite: boolean;
		readOnlyReason: string;
		onClose: () => void;
		onDaysChange: (days: number) => void;
		onEdit: (target: WatchHitsTarget) => void;
		onDelete: (target: WatchHitsTarget) => void;
		onChanged: () => void;
	}

	let {
		targetId,
		days,
		refreshKey,
		canWrite,
		readOnlyReason,
		onClose,
		onDaysChange,
		onEdit,
		onDelete,
		onChanged
	}: Props = $props();

	const bases: WatchLinkBases = {
		alerts: resolve('/alerts'),
		flows: resolve('/flows'),
		events: resolve('/events'),
		assets: resolve('/assets')
	};

	let hits = $state<WatchHits | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let hitsRequestId = 0;
	let alive = true;

	let toggleBusy = $state(false);
	let toggleError = $state<string | null>(null);

	let passiveLoading = $state(false);
	let passiveError = $state<string | null>(null);
	let hostProfile = $state<PassiveHostProfile | null>(null);
	let domainList = $state<PassiveDomainList | null>(null);
	let passiveRequestId = 0;

	let loadedKey = '';

	let target = $derived(hits?.target ?? null);
	let stats = $derived(hits?.stats ?? null);
	let priority = $derived(priorityMeta(target?.priority ?? 'normal'));
	let linkWindow = $derived(
		hits ? { from: hits.window.from, to: hits.window.to } : null
	);
	let alertsHref = $derived(target ? buildAlertsLink(target, linkWindow, bases) : null);
	let flowsHref = $derived(target ? buildFlowsLink(target, linkWindow, bases) : null);
	let eventsHref = $derived(target ? buildEventsLink(target, linkWindow, bases) : null);
	let passiveHref = $derived(target ? buildPassiveLink(target, bases) : null);
	let domainItems = $derived(domainList?.items ?? []);
	let domainFirstSeen = $derived(
		domainItems.length
			? formatTimestamp(
					domainItems.map((item) => item.first_seen).sort((a, b) => a.localeCompare(b))[0]
				)
			: '—'
	);
	let domainLastSeen = $derived(
		domainItems.length
			? formatTimestamp(
					domainItems
						.map((item) => item.last_seen)
						.sort((a, b) => b.localeCompare(a))[0]
				)
			: '—'
	);

	onMount(() => () => {
		alive = false;
		hitsRequestId += 1;
		passiveRequestId += 1;
	});

	$effect(() => {
		const key = `${targetId}|${days}|${refreshKey}`;
		if (key === loadedKey) return;
		loadedKey = key;
		untrack(() => {
			void loadHits();
		});
	});

	async function loadPassive(activeTarget: WatchHitsTarget): Promise<void> {
		const current = ++passiveRequestId;
		hostProfile = null;
		domainList = null;
		passiveError = null;
		if (activeTarget.target_type !== 'ip' && activeTarget.target_type !== 'domain') {
			passiveLoading = false;
			return;
		}
		passiveLoading = true;
		try {
			if (activeTarget.target_type === 'ip') {
				const result = await getPassiveHostProfile(activeTarget.value, {
					days: Math.min(Math.max(days, 1), 90)
				});
				if (!alive || current !== passiveRequestId) return;
				hostProfile = result;
			} else {
				const result = await listPassiveDomains({
					days: Math.min(Math.max(days, 1), 30),
					q: activeTarget.value,
					limit: 20
				});
				if (!alive || current !== passiveRequestId) return;
				domainList = result;
			}
			passiveError = null;
		} catch (caught) {
			if (!alive || current !== passiveRequestId) return;
			passiveError = describeApiError(caught);
		} finally {
			if (alive && current === passiveRequestId) passiveLoading = false;
		}
	}

	async function loadHits(): Promise<void> {
		const current = ++hitsRequestId;
		loading = true;
		error = null;
		toggleError = null;
		hits = null;
		passiveRequestId += 1;
		passiveLoading = false;
		passiveError = null;
		hostProfile = null;
		domainList = null;
		try {
			const result = await getWatchTargetHits(targetId, { days });
			if (!alive || current !== hitsRequestId) return;
			hits = result;
			void loadPassive(result.target);
		} catch (caught) {
			if (!alive || current !== hitsRequestId) return;
			error = describeApiError(caught);
		} finally {
			if (alive && current === hitsRequestId) loading = false;
		}
	}

	function retryPassive(): void {
		if (target) void loadPassive(target);
	}

	function changeDays(raw: string): void {
		const next = Number(raw);
		if (!WATCH_DRAWER_DAY_OPTIONS.includes(next as (typeof WATCH_DRAWER_DAY_OPTIONS)[number])) {
			return;
		}
		if (next !== days) onDaysChange(next);
	}

	async function toggleEnabled(): Promise<void> {
		if (!target || !canWrite || toggleBusy) return;
		toggleBusy = true;
		toggleError = null;
		try {
			await updateWatchTarget(target.id, {
				name: target.name,
				note: target.note,
				group_id: target.group_id ?? null,
				tags: [...target.tags],
				priority: target.priority,
				enabled: !target.enabled
			});
			onChanged();
		} catch (caught) {
			toggleError = describeWatchTargetError(caught).message;
		} finally {
			toggleBusy = false;
		}
	}

	function trafficSourceLabel(source: string): string {
		switch (source) {
			case 'flows':
				return '流量';
			case 'dns':
				return 'DNS';
			case 'tls':
				return 'TLS';
			case 'http':
				return 'HTTP';
			default:
				return source || '记录';
		}
	}

	function trafficProtocol(sample: WatchTrafficSample): string {
		const parts = [sample.proto, sample.app_proto].map((part) => (part ?? '').trim());
		const joined = parts.filter((part) => part.length > 0).join('/');
		return joined || '—';
	}

	function triageLabel(status: string | null | undefined): string {
		return triageStatusMeta(status ?? 'open').label;
	}
</script>

<div class="fixed inset-0 z-40 flex justify-end">
	<button
		type="button"
		class="absolute inset-0 cursor-default bg-overlay"
		aria-label="关闭追踪目标详情"
		onclick={onClose}
	></button>

	<div
		class="relative z-50 flex h-full w-full max-w-[min(96vw,760px)] min-w-0 flex-col border-l border-line bg-surface shadow-[var(--shadow-drawer)]"
		role="dialog"
		aria-modal="true"
		aria-label="追踪目标详情"
		data-testid="watch-target-drawer"
		use:modalFocus={{ onCancel: onClose, initialFocus: '[data-drawer-title]' }}
	>
		<span aria-hidden="true" class="h-[3px] w-full shrink-0 bg-primary"></span>
		<header
			class="sticky top-0 z-10 flex flex-wrap items-start gap-2 border-b border-line bg-surface px-3 py-2.5 sm:gap-3 sm:px-4 sm:py-3"
		>
			<div class="min-w-0 flex-1">
				{#if target}
					<div class="flex flex-wrap items-center gap-1.5">
						<span class="badge border-primary-line bg-primary-tint text-primary">
							{targetTypeLabel(target.target_type)}
						</span>
						<span class="badge {priority.className}">{priority.label}</span>
						<span
							class="badge {target.enabled
								? 'border-ok-line bg-ok-bg text-ok'
								: 'border-line bg-sunken text-ink-3'}"
						>
							{target.enabled ? '启用' : '停用'}
						</span>
						{#if target.group_name}
							<span class="badge border-line bg-sunken text-ink-2">{target.group_name}</span>
						{/if}
					</div>
				{/if}
				<h2
					data-drawer-title="true"
					tabindex="-1"
					class="mt-1 break-all text-[15px] leading-5 font-semibold text-ink"
				>
					{target?.name ?? '追踪目标详情'}
				</h2>
				<p class="num mt-0.5 break-all text-[12px] leading-5 text-ink-3">
					{target?.value ?? targetId}
				</p>
			</div>
			<div class="flex shrink-0 flex-wrap items-center gap-1.5">
				<label class="flex items-center gap-1.5 text-[12px] text-ink-3">
					时间窗口
					<select
						class="input h-8 w-auto py-0 text-[12px]"
						value={days}
						onchange={(event) => changeDays(event.currentTarget.value)}
						disabled={loading || toggleBusy}
					>
						{#each WATCH_DRAWER_DAY_OPTIONS as option (option)}
							<option value={option}>最近 {option} 天</option>
						{/each}
					</select>
				</label>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => void loadHits()}
					disabled={loading || toggleBusy}
				>
					{loading ? '刷新中…' : '刷新'}
				</button>
				<button type="button" class="btn btn-sm btn-ghost" onclick={onClose}>关闭</button>
			</div>
		</header>

		<div class="min-h-0 flex-1 overflow-y-auto">
			{#if loading}
				<div class="space-y-3 p-4" aria-busy="true">
					<div class="h-20 animate-pulse border border-line bg-sunken"></div>
					<div class="h-24 animate-pulse border border-line bg-sunken"></div>
					<p class="text-[12px] text-ink-3">正在加载命中统计…</p>
				</div>
			{:else if error}
				<div
					class="m-4 flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[12px] text-danger"
					role="alert"
					data-testid="watch-target-error"
				>
					<p class="font-medium">追踪目标详情加载失败</p>
					<p class="break-words">{error}</p>
					<button type="button" class="btn btn-sm btn-danger" onclick={() => void loadHits()}>
						重试
					</button>
				</div>
			{:else if hits && target}
				<div class="divide-y divide-line">
					<section
						class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="watch-target-overview"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">目标信息</h3>
						<dl class="grid grid-cols-1 gap-x-4 gap-y-2 text-[12px] sm:grid-cols-2">
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">名称</dt>
								<dd class="break-words text-ink-2">{target.name}</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">类型 / 值</dt>
								<dd class="break-all text-ink-2">
									{targetTypeLabel(target.target_type)} · <span class="num">{target.value}</span>
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">分组</dt>
								<dd class="break-words text-ink-2">{target.group_name || '未分组'}</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">关注级别 / 状态</dt>
								<dd class="break-words text-ink-2">
									{priority.label} · {target.enabled ? '启用' : '停用'}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">标签</dt>
								<dd class="flex flex-wrap gap-1">
									{#if target.tags.length === 0}
										<span class="text-ink-3">—</span>
									{:else}
										{#each target.tags as tag (tag)}
											<span class="badge border-line bg-sunken text-ink-2">{tag}</span>
										{/each}
									{/if}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">创建者</dt>
								<dd class="break-words text-ink-2">{target.created_by_name || '—'}</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">创建时间</dt>
								<dd class="num break-words text-ink-2">{formatTimestamp(target.created_at)}</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">更新时间</dt>
								<dd class="num break-words text-ink-2">{formatTimestamp(target.updated_at)}</dd>
							</div>
							<div class="min-w-0 sm:col-span-2">
								<dt class="text-[11px] text-ink-3">备注</dt>
								<dd class="break-words text-ink-2">{target.note || '—'}</dd>
							</div>
						</dl>

						{#if target.target_type === 'port'}
							<p class="break-words text-[11px] leading-snug text-ink-3">
								{WATCHLIST_PORT_SCOPE_HINT}
							</p>
						{:else if target.target_type === 'domain'}
							<p class="break-words text-[11px] leading-snug text-ink-3">
								{WATCHLIST_DOMAIN_SCOPE_HINT}
							</p>
						{/if}

						{#if alertsHref || flowsHref || eventsHref || passiveHref}
							<div class="flex flex-wrap items-center gap-1.5">
								<!-- Dynamic query only; base paths are resolved in script. -->
								<!-- eslint-disable svelte/no-navigation-without-resolve -->
								{#if alertsHref}
									<a
										class="btn btn-sm btn-secondary"
										href={alertsHref}
										title="按 CIDR 或目的端口筛选告警（含当前窗口）"
									>
										查看告警
									</a>
								{/if}
								{#if flowsHref}
									<a
										class="btn btn-sm btn-secondary"
										href={flowsHref}
										title="按 IP、CIDR 或目的端口筛选流量（含当前窗口）"
									>
										查看流量
									</a>
								{/if}
								{#if eventsHref}
									<a
										class="btn btn-sm btn-secondary"
										href={eventsHref}
										title="在事件页按精确域名查看 DNS 查询（TLS/HTTP 可在事件页切换类型）"
									>
										查看事件（精确域名）
									</a>
								{/if}
								{#if passiveHref}
									<a
										class="btn btn-sm btn-secondary"
										href={passiveHref}
										title="打开资产页被动发现"
									>
										打开资产画像
									</a>
								{/if}
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
							</div>
						{/if}

						{#if !canWrite}
							<p class="border border-line bg-sunken px-2.5 py-2 text-[12px] text-ink-2">
								{readOnlyReason}
							</p>
						{:else}
							<div class="flex flex-wrap items-center gap-1.5">
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => onEdit(target)}
									disabled={toggleBusy}
								>
									编辑
								</button>
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => void toggleEnabled()}
									disabled={toggleBusy}
								>
									{toggleBusy ? '处理中…' : target.enabled ? '停用' : '启用'}
								</button>
								<button
									type="button"
									class="btn btn-sm btn-danger"
									onclick={() => onDelete(target)}
									disabled={toggleBusy}
								>
									删除
								</button>
							</div>
							{#if toggleError}
								<p
									class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
									role="alert"
								>
									{toggleError}
								</p>
							{/if}
						{/if}
					</section>

					<section
						class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="watch-target-stats"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">命中概览</h3>
						<p class="break-words text-[11px] leading-snug text-ink-3">
							统计窗口：最近 {hits.window.days} 天（<span class="num"
								>{formatTimestamp(hits.window.from)}</span
							>
							~ <span class="num">{formatTimestamp(hits.window.to)}</span>）· 统计时间：<span
								class="num">{formatStatTime(stats?.computed_at)}</span
							>
							· 流量状态：{statsStatusLabel(stats?.traffic_status ?? 'unavailable')} · 告警状态：{stats?.alerts_status ===
							'unsupported'
								? '不适用'
								: statsStatusLabel(stats?.alerts_status ?? 'unavailable')}
						</p>
						<div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<p class="text-[11px] leading-4 text-ink-3">告警命中</p>
								<p class="num mt-1 break-words text-[15px] leading-5 font-semibold text-ink">
									{#if hits.alerts.status === 'unsupported'}
										不适用
									{:else if hits.alerts.status === 'ok'}
										{formatNumber(hits.alerts.count)}
									{:else}
										—
									{/if}
								</p>
								<p class="num mt-0.5 break-words text-[11px] text-ink-3">
									最近 {formatStatTime(hits.alerts.last_at)}
								</p>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<p class="text-[11px] leading-4 text-ink-3">流量命中</p>
								<p class="num mt-1 break-words text-[15px] leading-5 font-semibold text-ink">
									{#if hits.traffic.status === 'ok'}
										{formatNumber(hits.traffic.count)}
									{:else}
										—
									{/if}
								</p>
								<p class="num mt-0.5 break-words text-[11px] text-ink-3">
									最近 {formatStatTime(hits.traffic.last_at)}
								</p>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<p class="text-[11px] leading-4 text-ink-3">流量（字节 / 包）</p>
								{#if hits.traffic.status === 'ok' && hits.traffic.kind === 'flows'}
									<p class="num mt-1 break-words text-[13px] leading-5 font-semibold text-ink">
										{formatWatchBytes(hits.traffic.bytes)}
									</p>
									<p class="num mt-0.5 break-words text-[11px] text-ink-3">
										{formatNumber(hits.traffic.packets ?? 0)} 包
									</p>
								{:else}
									<p class="mt-1 text-[13px] leading-5 font-semibold text-ink-3">—</p>
								{/if}
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<p class="text-[11px] leading-4 text-ink-3">命中状态</p>
								<p class="mt-1">
									<span class="badge {hitStateClass(stats)}">{hitStateLabel(stats)}</span>
								</p>
							</div>
						</div>
						<p class="break-words text-[11px] leading-snug text-ink-3">
							流量首见 {formatStatTime(hits.traffic.first_at)} · 末见
							{formatStatTime(hits.traffic.last_at)} · {WATCHLIST_FLOW_RETENTION_HINT}
						</p>
					</section>

					<section
						class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="watch-target-alerts"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">最近告警</h3>
						{#if hits.alerts.status === 'unsupported'}
							<p
								class="panel-sunken break-words px-2.5 py-2 text-[12px] text-ink-2"
								role="status"
							>
								域名目标不关联告警：告警数据不含域名字段。
							</p>
						{:else if hits.alerts.status !== 'ok'}
							<div
								class="panel-sunken flex flex-wrap items-center justify-between gap-2 px-2.5 py-2 text-[12px] text-warn"
								role="status"
							>
								<span>告警命中暂不可用，请稍后重试。</span>
								<button
									type="button"
									class="btn btn-sm btn-secondary shrink-0"
									onclick={() => void loadHits()}
									disabled={loading}
								>
									重试
								</button>
							</div>
						{:else}
							<p class="break-words text-[12px] text-ink-2">
								告警总数
								<span class="num font-semibold text-ink">{formatNumber(hits.alerts.count)}</span>
								· 最早 <span class="num">{formatStatTime(hits.alerts.first_at)}</span>
								· 最近 <span class="num">{formatStatTime(hits.alerts.last_at)}</span>
							</p>
							<div class="grid grid-cols-1 gap-2 md:grid-cols-2">
								<div class="panel-sunken min-w-0 p-2.5" data-testid="watch-target-alert-severity">
									<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">严重级别分布</h4>
									{#if hits.alerts.by_severity.length === 0}
										<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
									{:else}
										<ul class="mt-1.5 space-y-1 text-[12px]">
											{#each hits.alerts.by_severity as row (row.severity)}
												{@const meta = watchSeverityMeta(row.severity)}
												<li class="flex items-center justify-between gap-2">
													<span class="badge {meta.className}">{meta.label}</span>
													<span class="num text-ink-2">{formatNumber(row.count)}</span>
												</li>
											{/each}
										</ul>
									{/if}
								</div>
								<div class="panel-sunken min-w-0 p-2.5" data-testid="watch-target-alert-triage">
									<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">处置状态分布</h4>
									{#if hits.alerts.by_status.length === 0}
										<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
									{:else}
										<ul class="mt-1.5 space-y-1 text-[12px]">
											{#each hits.alerts.by_status as row (row.status)}
												<li class="flex items-center justify-between gap-2">
													<span class="text-ink-2">{triageLabel(row.status)}</span>
													<span class="num text-ink-2">{formatNumber(row.count)}</span>
												</li>
											{/each}
										</ul>
									{/if}
									{#if hits.alerts.status_truncated}
										<p class="mt-1 text-[11px] text-ink-3">
											处置状态统计基于最近 5000 条告警，更早记录已省略。
										</p>
									{/if}
								</div>
							</div>
							{#if hits.alerts.recent_truncated}
								<p class="text-[11px] text-ink-3" data-testid="watch-target-alerts-truncated">
									仅显示最近 {hits.alerts.recent.length} 条，更多告警请前往告警页查看。
								</p>
							{/if}
							{#if hits.alerts.recent.length === 0}
								<p class="panel-sunken px-2.5 py-2.5 text-[12px] text-ink-3">
									该时间窗口内暂无匹配告警。
								</p>
							{:else}
								<ul class="divide-y divide-line">
									{#each hits.alerts.recent as alert, alertIndex (`${alert.alert_id}:${alert.ts}:${alertIndex}`)}
										{@const sev = watchSeverityMeta(alert.severity)}
										{@const alertHref = buildAlertSampleLink(alert.alert_id, bases)}
										<li
											class="flex flex-wrap items-start justify-between gap-2 py-2 text-[12px]"
											data-testid="watch-target-alert-sample"
										>
											<div class="min-w-0 flex-1 space-y-1">
												<div class="flex flex-wrap items-center gap-1">
													<span class="badge {sev.className}">{sev.label}</span>
													<span class="text-[11px] text-ink-3">
														{triageLabel(alert.triage_status)}
													</span>
													<span class="num text-[11px] text-ink-3">
														{formatTimestamp(alert.ts)}
													</span>
												</div>
												<p class="break-words text-ink">
													{signatureLabel(alert.signature, null) || '（无签名文本）'}
												</p>
												<p class="num break-all text-[11px] text-ink-3">
													{alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port}
													· {alert.proto || '—'}
												</p>
											</div>
											<!-- Dynamic query only; the /alerts base path is resolved in script. -->
											<!-- eslint-disable svelte/no-navigation-without-resolve -->
											<a
												class="shrink-0 text-[11px] text-link hover:text-link-hover hover:underline"
												href={alertHref}
											>
												在告警页打开
											</a>
											<!-- eslint-enable svelte/no-navigation-without-resolve -->
										</li>
									{/each}
								</ul>
							{/if}
						{/if}
					</section>

					<section
						class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="watch-target-traffic"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">
							{hits.traffic.kind === 'events' ? '最近事件' : '最近流量'}
						</h3>
						{#if hits.traffic.status !== 'ok'}
							<div
								class="panel-sunken flex flex-wrap items-center justify-between gap-2 px-2.5 py-2 text-[12px] text-warn"
								role="status"
							>
								<span>流量命中暂不可用，请稍后重试。</span>
								<button
									type="button"
									class="btn btn-sm btn-secondary shrink-0"
									onclick={() => void loadHits()}
									disabled={loading}
								>
									重试
								</button>
							</div>
						{:else}
							<p class="break-words text-[12px] text-ink-2">
								{hits.traffic.kind === 'events' ? '事件总数' : '流量会话数'}
								<span class="num font-semibold text-ink">{formatNumber(hits.traffic.count)}</span>
								{#if hits.traffic.kind === 'flows'}
									· 字节 <span class="num">{formatWatchBytes(hits.traffic.bytes)}</span>
									· 包 <span class="num">{formatNumber(hits.traffic.packets ?? 0)}</span>
								{/if}
								· 首见 <span class="num">{formatStatTime(hits.traffic.first_at)}</span>
								· 末见 <span class="num">{formatStatTime(hits.traffic.last_at)}</span>
							</p>
							{#if hits.traffic.recent_truncated}
								<p class="text-[11px] text-ink-3" data-testid="watch-target-traffic-truncated">
									仅显示最近 {hits.traffic.recent.length} 条，更多记录请前往对应页面查看。
								</p>
							{/if}
							{#if hits.traffic.recent.length === 0}
								<p class="panel-sunken px-2.5 py-2.5 text-[12px] text-ink-3">
									该时间窗口内暂无匹配{hits.traffic.kind === 'events' ? '事件' : '流量记录'}。
								</p>
							{:else}
								<ul class="divide-y divide-line">
									{#each hits.traffic.recent as sample, sampleIndex (`${sample.source}:${sample.ts}:${sample.src_ip}:${sample.dst_ip}:${sample.src_port}:${sample.dst_port}:${sampleIndex}`)}
										{@const sampleHref = buildTrafficSampleLink(sample, bases)}
										<li
											class="flex flex-wrap items-start justify-between gap-2 py-2 text-[12px]"
											data-testid="watch-target-traffic-sample"
										>
											<div class="min-w-0 flex-1 space-y-1">
												<div class="flex flex-wrap items-center gap-1">
													<span class="badge border-line bg-sunken text-ink-2">
														{trafficSourceLabel(sample.source)}
													</span>
													<span class="num text-[11px] text-ink-3">
														{formatTimestamp(sample.ts)}
													</span>
													<span class="text-[11px] text-ink-3">
														{trafficProtocol(sample)}
													</span>
												</div>
												{#if hits.traffic.kind === 'events'}
													{#if sample.domain}
														<p class="break-all text-ink">{sample.domain}</p>
													{/if}
													{#if sample.detail}
														<p class="break-words text-[11px] text-ink-3">{sample.detail}</p>
													{/if}
												{:else}
													<p class="num break-all text-[11px] text-ink-3">
														字节 {formatWatchBytes(sample.bytes)} · 包
														{formatNumber(sample.packets ?? 0)}
													</p>
												{/if}
												<p class="num break-all text-[11px] text-ink-3">
													{sample.src_ip}:{sample.src_port} → {sample.dst_ip}:{sample.dst_port}
												</p>
											</div>
											{#if sampleHref}
												<!-- Dynamic query only; target bases are resolved in script. -->
												<!-- eslint-disable svelte/no-navigation-without-resolve -->
												<a
													class="shrink-0 text-[11px] text-link hover:text-link-hover hover:underline"
													href={sampleHref}
												>
													查看详情
												</a>
												<!-- eslint-enable svelte/no-navigation-without-resolve -->
											{/if}
										</li>
									{/each}
								</ul>
							{/if}
						{/if}
					</section>

					{#if target.target_type === 'ip' || target.target_type === 'domain'}
						<section
							class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
							data-testid="watch-target-passive"
						>
							<h3 class="text-[13px] leading-5 font-semibold text-ink">被动资产摘要</h3>
							<p class="break-words text-[11px] leading-snug text-ink-3">
								{WATCHLIST_PASSIVE_NOTE}
							</p>
							{#if passiveLoading}
								<div class="space-y-2" aria-busy="true">
									<div class="h-16 animate-pulse border border-line bg-sunken"></div>
									<p class="text-[12px] text-ink-3">正在加载被动资产…</p>
								</div>
							{:else if passiveError}
								<div
									class="panel-sunken flex flex-wrap items-center justify-between gap-2 px-2.5 py-2 text-[12px] text-ink-2"
									role="status"
								>
									<span>被动资产摘要暂不可用。</span>
									<button
										type="button"
										class="btn btn-sm btn-secondary shrink-0"
										onclick={retryPassive}
									>
										重试
									</button>
								</div>
							{:else if target.target_type === 'ip' && hostProfile}
								<dl class="grid grid-cols-2 gap-2 sm:grid-cols-4">
									<div class="panel-sunken min-w-0 px-2.5 py-2">
										<dt class="text-[11px] leading-4 text-ink-3">往来会话</dt>
										<dd class="num mt-1 text-[14px] leading-5 font-semibold text-ink">
											{formatNumber(hostProfile.traffic.flows)}
										</dd>
									</div>
									<div class="panel-sunken min-w-0 px-2.5 py-2">
										<dt class="text-[11px] leading-4 text-ink-3">往来字节</dt>
										<dd class="num mt-1 break-words text-[14px] leading-5 font-semibold text-ink">
											{formatWatchBytes(hostProfile.traffic.bytes)}
										</dd>
									</div>
									<div class="panel-sunken min-w-0 px-2.5 py-2">
										<dt class="text-[11px] leading-4 text-ink-3">数据包</dt>
										<dd class="num mt-1 text-[14px] leading-5 font-semibold text-ink">
											{formatNumber(hostProfile.traffic.packets)}
										</dd>
									</div>
									<div class="panel-sunken min-w-0 px-2.5 py-2">
										<dt class="text-[11px] leading-4 text-ink-3">关联告警</dt>
										<dd class="num mt-1 text-[14px] leading-5 font-semibold text-ink">
											{formatNumber(hostProfile.alerts.total)}
										</dd>
									</div>
								</dl>
								<p class="break-words text-[12px] text-ink-3">
									首见 <span class="num">{formatStatTime(hostProfile.host.first_seen)}</span>
									· 末见 <span class="num">{formatStatTime(hostProfile.host.last_seen)}</span>
								</p>
								<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
									<div class="panel-sunken min-w-0 p-2.5">
										<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">
											服务 / 端口（前 3）
										</h4>
										{#if hostProfile.services.length === 0}
											<p class="mt-1 text-[11px] text-ink-3">暂无服务记录</p>
										{:else}
											<ul class="mt-1 space-y-1 text-[12px]">
												{#each hostProfile.services.slice(0, 3) as service (`${service.port}:${service.proto}:${service.app_proto}:${service.role}`)}
													<li class="flex flex-wrap items-center justify-between gap-2">
														<span class="num break-all text-ink-2">
															{service.port}/{service.proto || '—'}
															{#if service.app_proto}
																<span class="ml-1 text-ink-3">{service.app_proto}</span>
															{/if}
														</span>
														<span class="num text-[11px] text-ink-3">
															会话 {formatNumber(service.flows)}
														</span>
													</li>
												{/each}
											</ul>
										{/if}
									</div>
									<div class="panel-sunken min-w-0 p-2.5">
										<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">
											关联域名（前 3）
										</h4>
										{#if hostProfile.domains.length === 0}
											<p class="mt-1 text-[11px] text-ink-3">暂无关联域名</p>
										{:else}
											<ul class="mt-1 space-y-1 text-[12px]">
												{#each hostProfile.domains.slice(0, 3) as domain (domain.domain)}
													<li class="break-all text-ink-2">{domain.domain}</li>
												{/each}
											</ul>
										{/if}
									</div>
								</div>
							{:else if target.target_type === 'domain' && domainList}
								{#if domainItems.length === 0}
									<p class="panel-sunken px-2.5 py-2.5 text-[12px] text-ink-3">
										该时间窗口内暂无被动域名记录。
									</p>
								{:else}
									<p class="break-words text-[12px] text-ink-2">
										匹配域名 <span class="num font-semibold text-ink">{formatNumber(domainItems.length)}</span>
										{#if domainList.next_cursor}（仅显示前 {domainItems.length} 条）{/if}
										· 首见 <span class="num">{domainFirstSeen}</span>
										· 末见 <span class="num">{domainLastSeen}</span>
									</p>
									<ul class="space-y-1 text-[12px]">
										{#each domainItems.slice(0, 3) as domain (domain.name)}
											<li
												class="panel-sunken flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5"
											>
												<span class="break-all text-ink-2">{domain.name}</span>
												<span class="num text-[11px] text-ink-3">
													DNS {formatNumber(domain.dns_queries)} · HTTP
													{formatNumber(domain.http_requests)} · TLS
													{formatNumber(domain.tls_connections)}
												</span>
											</li>
										{/each}
									</ul>
								{/if}
								{#if passiveHref}
									<!-- Dynamic query only; the /assets base path is resolved in script. -->
									<!-- eslint-disable svelte/no-navigation-without-resolve -->
									<a class="btn btn-sm btn-secondary" href={passiveHref}>
										查看被动域名列表
									</a>
									<!-- eslint-enable svelte/no-navigation-without-resolve -->
								{/if}
							{:else}
								<p class="panel-sunken px-2.5 py-2.5 text-[12px] text-ink-3">
									该时间窗口内暂无被动资产记录。
								</p>
							{/if}
							{#if target.target_type === 'ip' && passiveHref}
								<!-- Dynamic query only; the /assets base path is resolved in script. -->
								<!-- eslint-disable svelte/no-navigation-without-resolve -->
								<a class="btn btn-sm btn-secondary" href={passiveHref}>打开资产画像</a>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
							{/if}
						</section>
					{/if}
				</div>
			{/if}
		</div>
	</div>
</div>
