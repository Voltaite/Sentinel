<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { resolve } from '$app/paths';

	import {
		describeApiError,
		getPassiveHostProfile,
		type PassiveHostProfile,
		type PassiveHostTls
	} from '$lib/api/client';
	import {
		PASSIVE_PROFILE_DAY_OPTIONS,
		PASSIVE_PROFILE_LIMITS,
		PASSIVE_RULE_SOURCE_NOTE,
		PASSIVE_WINDOW_LIMIT_NOTE,
		buildPassiveGeoView,
		buildPassiveSeverityRows,
		buildPassiveTriageRows,
		manualAssetLabel,
		passiveHostAlertHref,
		passiveRetentionLabel,
		passiveRuleSourceLabel,
		serviceRoleLabel,
		truncatedLabel
	} from '$lib/assets/passive';
	import {
		actionLabel,
		eventTypeLabel,
		formatBytes,
		protocolLabel,
		severityBadge,
		signatureLabel,
		signatureOriginal,
		signatureTitle,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { assetTypeLabel } from '$lib/assets/model';
	import { modalFocus } from '$lib/ui/dialog';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	interface Props {
		host: string;
		days: number;
		onClose: () => void;
		onDaysChange: (days: number) => void;
	}

	let { host, days, onClose, onDaysChange }: Props = $props();

	const alertsBase = resolve('/alerts');
	const severityBarClass: Record<number, string> = {
		1: 'bg-sev1-signal',
		2: 'bg-sev2-signal',
		3: 'bg-sev3-signal',
		4: 'bg-sev4-signal'
	};

	let profile = $state<PassiveHostProfile | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);
	let error = $state<string | null>(null);
	let inlineError = $state<string | null>(null);
	let lastDays = 0;
	let requestId = 0;
	let alive = true;

	onMount(() => () => {
		alive = false;
		requestId += 1;
	});

	let displayIp = $derived(profile?.host.ip ?? host);
	let internalHost = $derived(profile ? profile.host.is_internal : true);
	let geoView = $derived(profile ? buildPassiveGeoView(profile.geo, profile.host.ip) : null);
	let severityRows = $derived(
		profile ? buildPassiveSeverityRows(profile.alerts.by_severity, profile.alerts.total) : []
	);
	let triageRows = $derived(profile ? buildPassiveTriageRows(profile.alerts.by_status) : []);

	async function load(targetDays: number, keepData = false): Promise<void> {
		const current = ++requestId;
		error = null;
		inlineError = null;
		if (keepData && profile) {
			refreshing = true;
		} else {
			loading = true;
			refreshing = false;
			profile = null;
		}
		try {
			const result = await getPassiveHostProfile(host, { days: targetDays });
			if (!alive || current !== requestId) return;
			profile = result;
			error = null;
		} catch (caught) {
			if (!alive || current !== requestId) return;
			const message = describeApiError(caught);
			if (keepData && profile) {
				inlineError = `刷新主机画像失败：${message}`;
			} else {
				error = message;
			}
		} finally {
			if (alive && current === requestId) {
				loading = false;
				refreshing = false;
			}
		}
	}

	$effect(() => {
		const target = days;
		untrack(() => {
			if (target === lastDays) return;
			lastDays = target;
			void load(target);
		});
	});

	function changeDays(raw: string): void {
		const next = Number(raw);
		if (!PASSIVE_PROFILE_DAY_OPTIONS.includes(next as (typeof PASSIVE_PROFILE_DAY_OPTIONS)[number])) {
			return;
		}
		if (next !== days) onDaysChange(next);
	}

	function tlsKey(row: PassiveHostTls): string {
		return `${row.sni}:${row.fingerprint}:${row.ja3}:${row.ja4}`;
	}
</script>

<div class="fixed inset-0 z-40 flex justify-end">
	<button
		type="button"
		class="absolute inset-0 cursor-default bg-overlay"
		aria-label="关闭主机画像"
		onclick={onClose}
	></button>

	<div
		class="relative z-50 flex h-full w-full max-w-[min(96vw,760px)] min-w-0 flex-col border-l border-line bg-surface shadow-[var(--shadow-drawer)]"
		role="dialog"
		aria-modal="true"
		aria-label="主机画像"
		data-testid="host-profile-drawer"
		use:modalFocus={{ onCancel: onClose, initialFocus: '[data-drawer-title]' }}
	>
		<span aria-hidden="true" class="h-[3px] w-full shrink-0 bg-primary"></span>
		<header
			class="sticky top-0 z-10 flex flex-wrap items-start gap-2 border-b border-line bg-surface px-3 py-2.5 sm:gap-3 sm:px-4 sm:py-3"
		>
			<div class="min-w-0 flex-1">
				<div class="flex flex-wrap items-center gap-1.5">
					<span class="badge border-primary-line bg-primary-tint text-primary">
						{internalHost ? '内网' : '外部'}
					</span>
					{#if profile?.host.manual_asset}
						<span
							class="badge border-ok-line bg-ok-bg text-ok"
							title={`手工录入资产：${profile.host.manual_asset.name}（${assetTypeLabel(profile.host.manual_asset.asset_type)}）`}
							data-testid="host-profile-manual-asset"
						>
							{manualAssetLabel(profile.host.manual_asset)}
						</span>
					{/if}
				</div>
				<h2
					data-drawer-title="true"
					tabindex="-1"
					class="num mt-1 break-all text-[15px] leading-5 font-semibold text-ink"
				>
					{displayIp}
				</h2>
				<p class="mt-0.5 break-words text-[11px] leading-4 text-ink-3">
					主机画像 · 基于已入库事件实时聚合
				</p>
			</div>
			<div class="flex shrink-0 flex-wrap items-center gap-1.5">
				<label class="flex items-center gap-1.5 text-[12px] text-ink-3">
					时间窗口
					<select
						class="input h-8 w-auto py-0 text-[12px]"
						value={days}
						onchange={(event) => changeDays(event.currentTarget.value)}
						disabled={loading || refreshing}
					>
						{#each PASSIVE_PROFILE_DAY_OPTIONS as option (option)}
							<option value={option}>最近 {option} 天</option>
						{/each}
					</select>
				</label>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					data-testid="host-profile-refresh"
					onclick={() => void load(days, profile !== null)}
					disabled={loading || refreshing}
				>
					{refreshing ? '刷新中…' : '刷新'}
				</button>
				<button type="button" class="btn btn-sm btn-ghost" onclick={onClose}>关闭</button>
			</div>
		</header>

		<div class="min-h-0 flex-1 overflow-y-auto">
			{#if inlineError}
				<div
					class="flex flex-wrap items-start justify-between gap-2 border-b border-l-[3px] border-warn-line border-l-warn bg-warn-bg px-4 py-2 text-[12px] text-warn"
					role="alert"
				>
					<span class="min-w-0 break-words">{inlineError}</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary shrink-0"
						onclick={() => void load(days, true)}
					>
						重试
					</button>
				</div>
			{/if}

			{#if loading}
				<div class="space-y-3 p-4" aria-busy="true">
					<div class="h-20 animate-pulse border border-line bg-sunken"></div>
					<div class="h-24 animate-pulse border border-line bg-sunken"></div>
					<p class="text-[12px] text-ink-3">正在加载主机画像…</p>
				</div>
			{:else if error}
				<div
					class="m-4 flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[12px] text-danger"
					role="alert"
					data-testid="host-profile-error"
				>
					<p class="font-medium">主机画像加载失败</p>
					<p class="break-words">{error}</p>
					<button
						type="button"
						class="btn btn-sm btn-danger"
						onclick={() => void load(days)}
					>
						重试
					</button>
				</div>
			{:else if profile}
				<div class="divide-y divide-line">
					<!-- Overview -->
					<section
						class="space-y-2.5 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-overview"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">概况</h3>
						<p class="break-words text-[12px] leading-snug text-ink-2">
							时间窗口：<span class="num">{formatTimestamp(profile.window.from)}</span> ~
							<span class="num">{formatTimestamp(profile.window.to)}</span>
							{#if profile.host.manual_asset}
								· 手工资产：{profile.host.manual_asset.name}（{assetTypeLabel(
									profile.host.manual_asset.asset_type
								)}）
							{/if}
						</p>
						<dl class="grid grid-cols-2 gap-2 sm:grid-cols-3">
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<dt class="text-[11px] leading-4 text-ink-3">往来会话</dt>
								<dd class="num mt-1 text-[15px] leading-5 font-semibold text-ink">
									{formatNumber(profile.traffic.flows)}
								</dd>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<dt class="text-[11px] leading-4 text-ink-3">往来字节</dt>
								<dd class="num mt-1 text-[15px] leading-5 font-semibold text-ink">
									{formatBytes(profile.traffic.bytes)}
								</dd>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<dt class="text-[11px] leading-4 text-ink-3">数据包</dt>
								<dd class="num mt-1 text-[15px] leading-5 font-semibold text-ink">
									{formatNumber(profile.traffic.packets)}
								</dd>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<dt class="text-[11px] leading-4 text-ink-3">作为来源会话</dt>
								<dd class="num mt-1 text-[13px] leading-5 font-semibold text-ink">
									{formatNumber(profile.traffic.as_source_flows)}
								</dd>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<dt class="text-[11px] leading-4 text-ink-3">作为目标会话</dt>
								<dd class="num mt-1 text-[13px] leading-5 font-semibold text-ink">
									{formatNumber(profile.traffic.as_destination_flows)}
								</dd>
							</div>
							<div class="panel-sunken min-w-0 px-2.5 py-2">
								<dt class="text-[11px] leading-4 text-ink-3">源→目标字节</dt>
								<dd class="num mt-1 text-[13px] leading-5 font-semibold text-ink">
									{formatBytes(profile.traffic.bytes_toserver)}
								</dd>
							</div>
						</dl>
						<p class="break-words text-[12px] text-ink-3">
							首次发现：
							<span class="num">
								{profile.host.first_seen ? formatTimestamp(profile.host.first_seen) : '窗口内无记录'}
							</span>
							· 最近发现：
							<span class="num">
								{profile.host.last_seen ? formatTimestamp(profile.host.last_seen) : '窗口内无记录'}
							</span>
						</p>
					</section>

					<!-- Geo -->
					<section
						class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-geo"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">地理位置</h3>
						{#if geoView?.unavailableNotice}
							<p
								class="panel-sunken px-2.5 py-2 text-[12px] text-ink-2"
								role="status"
								data-testid="host-profile-geo-notice"
							>
								{geoView.unavailableNotice}
							</p>
						{/if}
						{#if geoView}
							<dl class="grid grid-cols-1 gap-x-4 gap-y-2 text-[12px] sm:grid-cols-2">
								<div class="min-w-0">
									<dt class="text-[11px] text-ink-3">国家/地区</dt>
									<dd class="break-words text-ink-2">{geoView.countryLabel}</dd>
								</div>
								<div class="min-w-0">
									<dt class="text-[11px] text-ink-3">城市</dt>
									<dd class="break-words text-ink-2">{geoView.cityLabel}</dd>
								</div>
								<div class="min-w-0">
									<dt class="text-[11px] text-ink-3">ASN</dt>
									<dd class="num break-words text-ink-2">{geoView.asnLabel}</dd>
								</div>
								<div class="min-w-0">
									<dt class="text-[11px] text-ink-3">组织</dt>
									<dd class="break-words text-ink-2">{geoView.orgLabel}</dd>
								</div>
								<div class="min-w-0">
									<dt class="text-[11px] text-ink-3">数据来源</dt>
									<dd class="break-words text-ink-2">{geoView.sourceLabel}</dd>
								</div>
							</dl>
						{/if}
					</section>

					<!-- Services -->
					<section
						class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-services"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">服务与端口</h3>
						{#if profile.services_truncated}
							<p class="text-[11px] text-ink-3" data-testid="host-profile-services-truncated">
								{truncatedLabel('services')}
							</p>
						{/if}
						{#if profile.services.length === 0}
							<p class="text-[12px] text-ink-3">该时间窗口内暂无服务与端口记录。</p>
						{:else}
							<ul class="space-y-1.5">
								{#each profile.services as service (`${service.port}:${service.proto}:${service.app_proto}:${service.role}`)}
									<li
										class="panel-sunken min-w-0 px-2.5 py-2 text-[12px]"
										data-testid="host-profile-service"
									>
										<div class="flex flex-wrap items-center justify-between gap-1.5">
											<span class="num min-w-0 break-all font-medium text-ink">
												{service.port}/{service.proto || '—'}
												{#if service.app_proto}
													<span class="ml-1 text-ink-3">{service.app_proto}</span>
												{/if}
											</span>
											<span class="badge border-line bg-sunken text-ink-2">
												{serviceRoleLabel(service.role)}
											</span>
										</div>
										<p class="mt-1 break-words text-[11px] text-ink-3">
											会话 <span class="num">{formatNumber(service.flows)}</span> · 字节
											<span class="num">{formatBytes(service.bytes)}</span> · 首见
											<span class="num">{formatTimestamp(service.first_seen)}</span> · 末见
											<span class="num">{formatTimestamp(service.last_seen)}</span>
										</p>
									</li>
								{/each}
							</ul>
						{/if}
					</section>

					<!-- Domains -->
					<section
						class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-domains"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">关联域名</h3>
						{#if profile.domains_truncated}
							<p class="text-[11px] text-ink-3" data-testid="host-profile-domains-truncated">
								{truncatedLabel('domains')}
							</p>
						{/if}
						{#if profile.domains.length === 0}
							<p class="text-[12px] text-ink-3">该时间窗口内暂无关联域名。</p>
						{:else}
							<ul class="space-y-1.5">
								{#each profile.domains as domain (domain.domain)}
									<li
										class="panel-sunken min-w-0 px-2.5 py-2 text-[12px]"
										data-testid="host-profile-domain"
									>
										<p class="break-all font-medium text-ink">{domain.domain}</p>
										<p class="mt-1 break-words text-[11px] text-ink-3">
											DNS 查询 <span class="num">{formatNumber(domain.dns_queries)}</span> · DNS 应答
											<span class="num">{formatNumber(domain.dns_answers)}</span> · HTTP 请求
											<span class="num">{formatNumber(domain.http_requests)}</span> · TLS 连接
											<span class="num">{formatNumber(domain.tls_connections)}</span>
										</p>
										<p class="mt-0.5 break-words text-[11px] text-ink-3">
											首见 <span class="num">{formatTimestamp(domain.first_seen)}</span> · 末见
											<span class="num">{formatTimestamp(domain.last_seen)}</span>
										</p>
									</li>
								{/each}
							</ul>
						{/if}
					</section>

					<!-- HTTP samples -->
					<section
						class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-http"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">HTTP 样本</h3>
						{#if profile.http_samples_truncated}
							<p class="text-[11px] text-ink-3" data-testid="host-profile-http-truncated">
								{truncatedLabel('http')}
							</p>
						{/if}
						{#if profile.http_samples.length === 0}
							<p class="text-[12px] text-ink-3">该时间窗口内暂无 HTTP 样本。</p>
						{:else}
							<ul class="space-y-1.5">
								{#each profile.http_samples as sample, sampleIndex (`${sample.ts}:${sample.hostname}:${sample.method}:${sample.src_ip}:${sample.dest_ip}:${sample.dest_port}:${sample.uri}:${sampleIndex}`)}
									<li
										class="panel-sunken min-w-0 px-2.5 py-2 text-[12px]"
										data-testid="host-profile-http-sample"
									>
										<div class="flex flex-wrap items-center gap-1.5">
											<span class="badge border-line bg-sunken text-ink-2">{sample.method || '—'}</span>
											<span class="num text-[11px] text-ink-2">状态 {sample.status}</span>
											<span class="num break-all text-[11px] text-ink-3">
												{formatTimestamp(sample.ts)}
											</span>
										</div>
										<p class="num mt-1 break-all text-ink">
											{sample.hostname}{sample.uri}
										</p>
										<p class="num mt-0.5 break-all text-[11px] text-ink-3">
											{sample.src_ip} → {sample.dest_ip}:{sample.dest_port}
										</p>
									</li>
								{/each}
							</ul>
						{/if}
					</section>

					<!-- TLS -->
					<section
						class="space-y-2 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-tls"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">TLS 证书与指纹</h3>
						{#if profile.tls_truncated}
							<p class="text-[11px] text-ink-3" data-testid="host-profile-tls-truncated">
								{truncatedLabel('tls')}
							</p>
						{/if}
						{#if profile.tls.length === 0}
							<p class="text-[12px] text-ink-3">该时间窗口内暂无 TLS 记录。</p>
						{:else}
							<ul class="space-y-1.5">
								{#each profile.tls as tls (tlsKey(tls))}
									<li
										class="panel-sunken min-w-0 px-2.5 py-2 text-[12px]"
										data-testid="host-profile-tls-group"
									>
										<p class="break-all font-medium text-ink">{tls.sni || '（无 SNI）'}</p>
										<dl class="mt-1 grid grid-cols-1 gap-x-3 gap-y-1 text-[11px] sm:grid-cols-2">
											<div class="min-w-0 sm:col-span-2">
												<dt class="text-ink-3">证书指纹</dt>
												<dd class="num break-all text-ink-2">{tls.fingerprint || '—'}</dd>
											</div>
											<div class="min-w-0">
												<dt class="text-ink-3">主题</dt>
												<dd class="break-all text-ink-2">{tls.subject || '—'}</dd>
											</div>
											<div class="min-w-0">
												<dt class="text-ink-3">颁发者</dt>
												<dd class="break-all text-ink-2">{tls.issuer || '—'}</dd>
											</div>
											<div class="min-w-0 sm:col-span-2">
												<dt class="text-ink-3">有效期</dt>
												<dd class="num break-all text-ink-2">
													{formatTimestamp(tls.not_before)} ~ {formatTimestamp(tls.not_after)}
												</dd>
											</div>
											<div class="min-w-0">
												<dt class="text-ink-3">版本</dt>
												<dd class="num break-all text-ink-2">{tls.tls_version || '—'}</dd>
											</div>
											<div class="min-w-0">
												<dt class="text-ink-3">连接数</dt>
												<dd class="num text-ink-2">{formatNumber(tls.connections)}</dd>
											</div>
											<div class="min-w-0">
												<dt class="text-ink-3">JA3</dt>
												<dd class="num break-all text-ink-2">{tls.ja3 || '—'}</dd>
											</div>
											<div class="min-w-0">
												<dt class="text-ink-3">JA4</dt>
												<dd class="num break-all text-ink-2">{tls.ja4 || '—'}</dd>
											</div>
										</dl>
										<p class="mt-1 break-words text-[11px] text-ink-3">
											首见 <span class="num">{formatTimestamp(tls.first_seen)}</span> · 末见
											<span class="num">{formatTimestamp(tls.last_seen)}</span>
										</p>
									</li>
								{/each}
							</ul>
						{/if}
					</section>

					<!-- Alerts -->
					<section
						class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-alerts"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">关联告警</h3>
						<p class="break-words text-[12px] text-ink-2">
							告警总数 <span class="num font-semibold text-ink">{formatNumber(profile.alerts.total)}</span>
							{#if profile.alerts.first_seen}
								· 最早 <span class="num">{formatTimestamp(profile.alerts.first_seen)}</span>
							{/if}
							{#if profile.alerts.last_seen}
								· 最近 <span class="num">{formatTimestamp(profile.alerts.last_seen)}</span>
							{/if}
						</p>
						{#if profile.alerts.behavior_total > 0}
							<p
								class="panel-sunken break-words px-2.5 py-2 text-[12px] text-ink-2"
								data-testid="host-profile-behavior"
							>
								行为检测告警 <span class="num font-semibold text-ink">{formatNumber(profile.alerts.behavior_total)}</span>
								条
								{#if profile.alerts.behavior_last_seen}
									· 最近 <span class="num">{formatTimestamp(profile.alerts.behavior_last_seen)}</span>
								{/if}
							</p>
						{/if}

						{#if profile.alerts.total === 0}
							<p class="panel-sunken px-2.5 py-2.5 text-[12px] text-ink-3">
								该时间窗口内暂无此主机的告警记录。
							</p>
						{:else}
							<div class="grid grid-cols-1 gap-2 md:grid-cols-2">
								<div class="panel-sunken min-w-0 p-2.5" data-testid="host-profile-severity">
									<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">按严重级别</h4>
									{#if severityRows.length === 0}
										<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
									{:else}
										<ul class="mt-1.5 space-y-1.5">
											{#each severityRows as row (row.code)}
												<li class="text-[12px]">
													<div class="flex items-center justify-between gap-2">
														<span class="badge {row.className}">{row.label}</span>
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
								<div class="panel-sunken min-w-0 p-2.5" data-testid="host-profile-triage">
									<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">处置状态</h4>
									<ul class="mt-1.5 space-y-1 text-[12px]">
										{#each triageRows as row (row.status)}
											<li class="flex items-center justify-between gap-2">
												<span class="inline-flex items-center gap-1.5 text-ink-2">
													<span
														class="h-1.5 w-1.5 shrink-0 rounded-full {row.className}"
													></span>
													{row.label}
												</span>
												<span class="num text-ink-2">{formatNumber(row.count)}</span>
											</li>
										{/each}
									</ul>
									{#if profile.alerts.triage_truncated}
										<p class="mt-1 text-[11px] text-ink-3" data-testid="host-profile-triage-truncated">
											{truncatedLabel('triage')}
										</p>
									{/if}
								</div>
							</div>

							<div class="panel-sunken min-w-0 p-2.5" data-testid="host-profile-rule-sources">
								<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">
									规则来源（最多 {PASSIVE_PROFILE_LIMITS.ruleSources} 条）
								</h4>
								<p class="mt-1 break-words text-[11px] text-ink-3">{PASSIVE_RULE_SOURCE_NOTE}</p>
								{#if profile.alerts.by_rule_source.length === 0}
									<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
								{:else}
									<ul class="mt-1.5 space-y-1 text-[12px]">
										{#each profile.alerts.by_rule_source as row (row.rule_source)}
											<li class="flex flex-wrap items-center justify-between gap-2">
												<span class="min-w-0 break-words text-ink-2">
													{passiveRuleSourceLabel(row.rule_source)}
												</span>
												<span class="shrink-0 text-[11px] text-ink-3">
													<span class="num text-ink-2">{formatNumber(row.count)}</span> 条 ·
													<span class="num">{formatTimestamp(row.last_seen)}</span>
												</span>
											</li>
										{/each}
									</ul>
								{/if}
							</div>

							<div class="panel-sunken min-w-0 p-2.5" data-testid="host-profile-signatures">
								<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">
									高频规则签名（最多 {PASSIVE_PROFILE_LIMITS.signatures} 条）
								</h4>
								{#if profile.alerts.top_signatures.length === 0}
									<p class="mt-1 text-[11px] text-ink-3">暂无数据</p>
								{:else}
									<ul class="mt-1 divide-y divide-line">
										{#each profile.alerts.top_signatures as row (`${row.signature_id}:${row.signature}:${row.rule_source}`)}
											{@const zh = row.signature_zh ?? null}
											<li class="flex flex-wrap items-start justify-between gap-1 py-1.5 text-[12px]">
												<div class="min-w-0 flex-1">
													<p
														class="break-words text-ink"
														title={signatureTitle(row.signature, zh)}
													>
														{signatureLabel(row.signature, zh) || '（无签名文本）'}
													</p>
													{#if signatureOriginal(row.signature, zh)}
														<p class="break-words text-[11px] text-ink-3">
															原文：{signatureOriginal(row.signature, zh)}
														</p>
													{/if}
													<p class="break-words text-[11px] text-ink-3">
														<span class="num">规则编号 {row.signature_id}</span>
														· {passiveRuleSourceLabel(row.rule_source)}
													</p>
												</div>
												<span class="shrink-0 text-right">
													<span class="num block text-ink-2">{formatNumber(row.count)}</span>
													<span class="num block text-[11px] text-ink-3">
														{formatTimestamp(row.last_seen)}
													</span>
												</span>
											</li>
										{/each}
									</ul>
								{/if}
							</div>

							<div class="panel-sunken min-w-0 p-2.5" data-testid="host-profile-recent-alerts">
								<h4 class="text-[12px] leading-[17px] font-medium text-ink-2">
									最近告警（最多 {PASSIVE_PROFILE_LIMITS.recent} 条，当前
									{formatNumber(profile.alerts.recent.length)} 条）
								</h4>
								{#if profile.alerts.recent_truncated}
									<p class="mt-1 text-[11px] text-ink-3" data-testid="host-profile-recent-truncated">
										{truncatedLabel('recent')}
									</p>
								{/if}
								{#if profile.alerts.recent.length === 0}
									<p class="mt-1 text-[11px] text-ink-3">该时间窗口内暂无告警。</p>
								{:else}
									<ul class="mt-1 divide-y divide-line">
										{#each profile.alerts.recent as alert, alertIndex (`${alert.sensor_id}:${alert.alert_id}:${alert.ts}:${alertIndex}`)}
											{@const alertZh = alert.signature_zh ?? null}
											<li
												class="flex flex-wrap items-start justify-between gap-2 py-2 text-[12px]"
												data-testid="host-profile-recent-alert"
											>
												<div class="min-w-0 flex-1 space-y-1">
													<div class="flex flex-wrap items-center gap-1">
														<span class="badge {severityBadge(alert.severity).className}">
															{severityBadge(alert.severity).label}
														</span>
														<span class="text-[11px] text-ink-3">
															{triageStatusMeta(alert.triage_status).label}
														</span>
														<span class="text-[11px] text-ink-3">
															{eventTypeLabel(alert.event_type)}
														</span>
														<span class="num text-[11px] text-ink-3">
															{alert.sensor_id} · {formatTimestamp(alert.ts)}
														</span>
													</div>
													<p
														class="break-words text-ink"
														title={signatureTitle(alert.signature, alertZh)}
													>
														{signatureLabel(alert.signature, alertZh) || '（无签名文本）'}
													</p>
													{#if signatureOriginal(alert.signature, alertZh)}
														<p class="break-words text-[11px] text-ink-3">
															原文：{signatureOriginal(alert.signature, alertZh)}
														</p>
													{/if}
													<p class="num break-all text-[11px] text-ink-3">
														{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
														· {protocolLabel({ proto: alert.proto, app_proto: alert.app_proto })} ·
														{actionLabel(alert.action)}
													</p>
													<p class="break-words text-[11px] text-ink-3">
														规则来源：{passiveRuleSourceLabel(alert.rule_source)}
													</p>
												</div>
												<!-- eslint-disable svelte/no-navigation-without-resolve -->
												<a
													class="shrink-0 text-[11px] text-link hover:text-link-hover hover:underline"
													data-testid="host-profile-open-alert"
													href={passiveHostAlertHref(alert, profile.window, alertsBase)}
												>
													在告警页打开
												</a>
												<!-- eslint-enable svelte/no-navigation-without-resolve -->
											</li>
										{/each}
									</ul>
								{/if}
							</div>
						{/if}
					</section>

					<!-- Retention -->
					<section
						class="space-y-1.5 px-3 py-3.5 sm:px-4 sm:py-4"
						data-testid="host-profile-retention"
					>
						<h3 class="text-[13px] leading-5 font-semibold text-ink">窗口与保留期</h3>
						<p class="break-words text-[12px] leading-snug text-ink-2">
							{PASSIVE_WINDOW_LIMIT_NOTE}
						</p>
						<p class="break-words text-[12px] leading-snug text-ink-3">
							{passiveRetentionLabel(profile.retention)}
						</p>
					</section>
				</div>
			{/if}
		</div>
	</div>
</div>
