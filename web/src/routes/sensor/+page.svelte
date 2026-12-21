<script lang="ts">
	import { onMount } from 'svelte';

	import { getSensor, type Sensor } from '$lib/api/client';
	import { formatBytes } from '$lib/alerts/format';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { displayRuleApiError } from '$lib/rules/format';
	import SensorStat from '$lib/components/sensor/SensorStat.svelte';
	import {
		averagePacketRate,
		formatPercentOf,
		formatRate,
		formatRatioPercent,
		formatUptime,
		okBadge,
		pcapModeLabel,
		pcapRestartLabel,
		pcapUsage,
		queueUsage,
		sensorBlockIssues,
		sensorHealth,
		shouldPollSensorTick,
		spoolUsage,
		yesNoBadge
	} from '$lib/sensor/format';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const AUTO_REFRESH_OPTIONS = [
		{ value: 0, label: '关闭自动刷新' },
		{ value: 3000, label: '每 3 秒' },
		{ value: 5000, label: '每 5 秒' },
		{ value: 10000, label: '每 10 秒' }
	];

	let sensor = $state<Sensor | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);
	let loadError = $state<string | null>(null);
	let refreshError = $state<string | null>(null);
	let structureError = $state<string | null>(null);
	let autoRefreshMs = $state(0);
	let loadedAt = $state<string | null>(null);
	let requestId = 0;
	let alive = false;

	async function load(initial = false): Promise<void> {
		const current = ++requestId;
		if (initial) {
			loading = true;
			loadError = null;
		} else {
			refreshing = true;
		}
		try {
			const next = await getSensor();
			if (!alive || current !== requestId) return;
			const issues = sensorBlockIssues(next);
			if (issues.length > 0) {
				const message = `传感器响应结构异常：${issues.join('；')}`;
				if (!sensor || initial) {
					sensor = null;
					structureError = message;
					loadError = null;
					refreshError = null;
				} else {
					refreshError = `刷新响应结构异常（保留上次有效数据）：${issues.join('；')}`;
				}
				return;
			}
			sensor = next;
			loadedAt = new Date().toISOString();
			loadError = null;
			refreshError = null;
			structureError = null;
		} catch (error) {
			if (!alive || current !== requestId) return;
			const message = displayRuleApiError(
				error,
				'传感器状态加载失败，请检查服务状态或联系管理员'
			);
			if (!sensor || initial) {
				sensor = null;
				structureError = null;
				loadError = message;
			} else {
				refreshError = `刷新传感器状态失败：${message}`;
			}
		} finally {
			if (current === requestId) {
				loading = false;
				refreshing = false;
			}
		}
	}

	function manualRefresh(): void {
		if (refreshing || loading) return;
		void load(sensor === null);
	}

	function setAutoRefresh(value: number): void {
		autoRefreshMs = value;
	}

	// Polling timer lives in an effect so it is cleared on destroy and whenever
	// the interval changes. It skips a tick while a request is already running.
	$effect(() => {
		const ms = autoRefreshMs;
		if (ms <= 0) return;
		const timer = setInterval(() => {
			if (!shouldPollSensorTick(alive, loading, refreshing)) return;
			void load(false);
		}, ms);
		return () => clearInterval(timer);
	});

	onMount(() => {
		alive = true;
		void load(true);
		return () => {
			alive = false;
			requestId += 1;
		};
	});

	let health = $derived(sensor ? sensorHealth(sensor) : null);
	let captureRate = $derived(
		sensor ? averagePacketRate(sensor.capture.kernel_packets, sensor.capture.uptime_seconds) : null
	);
	let queue = $derived(sensor ? queueUsage(sensor.ingest) : null);
	let spool = $derived(sensor ? spoolUsage(sensor.spool) : null);
	let pcap = $derived(sensor && sensor.pcap_policy ? pcapUsage(sensor.pcap_policy) : null);
	let storageBadge = $derived(
		sensor ? okBadge(sensor.storage.clickhouse === 'ok', '数据存储正常', '数据存储降级') : null
	);
	let schemaBadge = $derived(
		sensor ? okBadge(sensor.storage.schema_ready, '数据结构已就绪', '数据结构未初始化') : null
	);
	let eveBadge = $derived(
		sensor ? yesNoBadge(sensor.capture.eve_connected, '事件接收正常', '事件接收异常') : null
	);
	let healthyBadge = $derived(
		sensor ? okBadge(sensor.ingest.clickhouse_healthy, '最后写入成功', '最后写入失败') : null
	);
</script>

<svelte:head>
	<title>传感器 · Sentinel</title>
</svelte:head>

<div class="space-y-4">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<div class="flex items-center gap-1">
				<h1 class="text-xl leading-7 font-semibold text-ink">传感器状态</h1>
				<InfoHint
					text="平均包速率由累计抓包数与运行时长推算，并非瞬时速率；空或无效时间戳显示为“—”。"
					label="传感器状态"
				/>
			</div>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				采集、事件采集与存储管线、待写入缓存与数据存储状态
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if health}
				<span class="badge {health.badge.className}">
					总体：{health.badge.label}
				</span>
			{/if}
			{#if loadedAt}
				<span class="hidden text-[11px] text-ink-3 sm:inline">
					更新于 <span class="num">{formatTimestamp(loadedAt)}</span>
				</span>
			{/if}
			<label class="inline-flex items-center gap-1.5 text-[12px] text-ink-3">
				<span class="sr-only">自动刷新间隔</span>
				<select
					class="input h-8 w-auto py-0 text-[12px]"
					value={String(autoRefreshMs)}
					onchange={(event) => setAutoRefresh(Number(event.currentTarget.value))}
				>
					{#each AUTO_REFRESH_OPTIONS as option (option.value)}
						<option value={String(option.value)}>{option.label}</option>
					{/each}
				</select>
			</label>
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={manualRefresh}
				disabled={loading || refreshing}
			>
				{refreshing ? '刷新中…' : '刷新'}
			</button>
		</div>
	</header>

	{#if refreshError}
		<div
			class="flex flex-wrap items-start justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
		>
			<span class="min-w-0 break-words">{refreshError}</span>
			<button
				type="button"
				class="btn btn-sm btn-secondary shrink-0"
				onclick={() => (refreshError = null)}
			>
				关闭
			</button>
		</div>
	{/if}

	{#if loading}
		<div class="space-y-3" aria-busy="true">
			<div class="h-24 animate-pulse border border-line bg-sunken"></div>
			<div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
				{#each [0, 1, 2, 3] as slot (slot)}
					<div class="h-40 animate-pulse border border-line bg-sunken"></div>
				{/each}
			</div>
			<p class="text-[12px] text-ink-3">正在加载传感器状态…</p>
		</div>
	{:else if loadError && !sensor}
		<div
			class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">传感器状态加载失败</p>
			<p class="break-words text-[12px]">{loadError}</p>
			<button type="button" class="btn btn-sm btn-danger" onclick={() => void load(true)}>
				重试
			</button>
		</div>
	{:else if structureError && !sensor}
		<div class="space-y-3">
			<div
				class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
				role="alert"
			>
				<p class="font-medium">传感器响应结构异常</p>
				<p class="break-words text-[12px]">{structureError}</p>
				<button type="button" class="btn btn-sm btn-danger" onclick={() => void load(true)}>
					重试
				</button>
			</div>
		</div>
	{:else if sensor && health && queue && spool}
		<!-- Identity -->
		<section class="panel min-w-0 p-3">
			<header class="flex flex-wrap items-center justify-between gap-2">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">传感器身份</h2>
				<div class="flex flex-wrap items-center gap-1.5">
					<span class="badge {health.badge.className}">
						{health.badge.label}
					</span>
					{#if storageBadge}
						<span class="badge {storageBadge.className}">
							{storageBadge.label}
						</span>
					{/if}
					{#if schemaBadge}
						<span class="badge {schemaBadge.className}">
							{schemaBadge.label}
						</span>
					{/if}
					{#if eveBadge}
						<span class="badge {eveBadge.className}">
							{eveBadge.label}
						</span>
					{/if}
				</div>
			</header>
			<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<SensorStat label="传感器 ID" value={sensor.id} />
				<SensorStat label="抓包网卡" value={sensor.interface || '—'} />
				<SensorStat label="版本" value={sensor.version} />
				<SensorStat label="数据存储名称" value={sensor.clickhouse_database || '—'} />
			</div>
		</section>

		<!-- Capture -->
		<section class="panel min-w-0 p-3">
			<header class="flex flex-wrap items-center justify-between gap-2">
				<div class="min-w-0">
					<h2 class="text-[13px] leading-[18px] font-semibold text-ink">采集引擎与检测引擎计数</h2>
					<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
						网卡 {sensor.capture.interface || '—'} · 模式 {sensor.capture.mode || '—'} ·
						{#if sensor.capture.stats_at}
							最近统计：<span class="num">{formatTimestamp(sensor.capture.stats_at)}</span>
						{:else}
							尚未收到统计记录
						{/if}
					</p>
				</div>
				{#if eveBadge}
					<span class="badge {eveBadge.className}">
						{eveBadge.label}
					</span>
				{/if}
			</header>
			<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<SensorStat
					label="检测引擎运行时长"
					value={formatUptime(sensor.capture.uptime_seconds)}
					hint="{formatNumber(sensor.capture.uptime_seconds)} 秒"
				/>
				<SensorStat
					label="平均包速率"
					value={formatRate(captureRate, ' 包/秒')}
					hint="由累计抓包数与运行时长推算，非瞬时速率"
				/>
				<SensorStat
					label="内核抓包数"
					value={formatNumber(sensor.capture.kernel_packets)}
				/>
				<SensorStat
					label="内核丢包"
					value={formatNumber(sensor.capture.kernel_drops)}
					hint="占抓包 {formatPercentOf(
						sensor.capture.kernel_drops,
						sensor.capture.kernel_packets
					)}"
					tone={sensor.capture.kernel_drops > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="网卡丢包"
					value={formatNumber(sensor.capture.kernel_ifdrops)}
					tone={sensor.capture.kernel_ifdrops > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="解码错误"
					value={formatNumber(sensor.capture.decode_errors)}
					tone={sensor.capture.decode_errors > 0 ? 'warn' : 'default'}
				/>
			</div>
		</section>

		<!-- Ingest -->
		<section class="panel min-w-0 p-3">
			<header class="flex flex-wrap items-center justify-between gap-2">
				<div class="min-w-0">
					<h2 class="text-[13px] leading-[18px] font-semibold text-ink">事件采集与存储管线</h2>
					<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
						累计计数（自服务启动）· 队列与待写入缓存状态
					</p>
				</div>
				{#if healthyBadge}
					<span class="badge {healthyBadge.className}">
						{healthyBadge.label}
					</span>
				{/if}
			</header>

			<div class="panel-sunken mt-3 p-2.5 text-[12px]">
				<div class="flex flex-wrap items-center justify-between gap-1 text-ink-3">
					<span>队列深度</span>
					<span class="num text-ink">
						{formatNumber(queue.depth)} / {formatNumber(queue.capacity)} · {formatRatioPercent(
							queue.ratio
						)}
					</span>
				</div>
				<div class="mt-1.5 h-1.5 w-full overflow-hidden bg-line">
					<div
						class="h-full {queue.ratio !== null && queue.ratio >= 0.8
							? 'bg-danger'
							: queue.ratio !== null && queue.ratio >= 0.5
								? 'bg-warn'
								: 'bg-primary'}"
						style="width: {Math.min(100, Math.max(0, (queue.ratio ?? 0) * 100))}%"
					></div>
				</div>
			</div>

			<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<SensorStat label="事件总数" value={formatNumber(sensor.ingest.events_total)} />
				<SensorStat label="告警事件" value={formatNumber(sensor.ingest.alerts_total)} />
				<SensorStat label="流记录事件" value={formatNumber(sensor.ingest.flows_total)} />
				<SensorStat label="统计记录" value={formatNumber(sensor.ingest.stats_total)} />
				<SensorStat
					label="解析失败"
					value={formatNumber(sensor.ingest.parse_errors)}
					tone={sensor.ingest.parse_errors > 0 ? 'warn' : 'default'}
				/>
				<SensorStat
					label="超长行截断"
					value={formatNumber(sensor.ingest.truncated_lines)}
					tone={sensor.ingest.truncated_lines > 0 ? 'warn' : 'default'}
				/>
				<SensorStat
					label="队列压力丢弃"
					value={formatNumber(sensor.ingest.dropped_under_pressure)}
					tone={sensor.ingest.dropped_under_pressure > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="拒绝的对端"
					value={formatNumber(sensor.ingest.rejected_peers)}
					tone={sensor.ingest.rejected_peers > 0 ? 'warn' : 'default'}
				/>
				<SensorStat label="待写入缓存批次数" value={formatNumber(sensor.ingest.spooled_batches)} />
				<SensorStat label="重放批次数" value={formatNumber(sensor.ingest.replayed_batches)} />
				<SensorStat
					label="syslog 已发送"
					value={formatNumber(sensor.ingest.syslog_sent)}
				/>
				<SensorStat
					label="syslog 队列满丢弃"
					value={formatNumber(sensor.ingest.syslog_dropped)}
					tone={sensor.ingest.syslog_dropped > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="syslog 关闭丢弃"
					value={formatNumber(sensor.ingest.syslog_closed)}
					tone={sensor.ingest.syslog_closed > 0 ? 'warn' : 'default'}
				/>
				<SensorStat
					label="syslog 重试失败"
					value={formatNumber(sensor.ingest.syslog_send_failures)}
					tone={sensor.ingest.syslog_send_failures > 0 ? 'danger' : 'default'}
				/>
			</div>
		</section>

		<!-- Spool & storage -->
		<div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
			<section class="panel min-w-0 p-3">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">待写入缓存占用</h2>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">本地待写入缓存使用量与丢弃/失败计数</p>

				<div class="mt-3 space-y-2.5 text-[12px]">
					<div>
						<div class="flex flex-wrap items-center justify-between gap-1 text-ink-3">
							<span>空间占用</span>
							<span class="num text-ink">
								{formatBytes(sensor.spool.bytes)} / {formatBytes(sensor.spool.max_bytes)} ·
								{formatRatioPercent(spool.byteRatio)}
							</span>
						</div>
						<div class="mt-1.5 h-1.5 w-full overflow-hidden bg-line">
							<div
								class="h-full {spool.byteRatio !== null && spool.byteRatio >= 0.8
									? 'bg-danger'
									: 'bg-primary'}"
								style="width: {Math.min(100, Math.max(0, (spool.byteRatio ?? 0) * 100))}%"
							></div>
						</div>
					</div>
					<div>
						<div class="flex flex-wrap items-center justify-between gap-1 text-ink-3">
							<span>文件数</span>
							<span class="num text-ink">
								{formatNumber(sensor.spool.files)} / {formatNumber(sensor.spool.max_files)} ·
								{formatRatioPercent(spool.fileRatio)}
							</span>
						</div>
						<div class="mt-1.5 h-1.5 w-full overflow-hidden bg-line">
							<div
								class="h-full {spool.fileRatio !== null && spool.fileRatio >= 0.8
									? 'bg-danger'
									: 'bg-primary'}"
								style="width: {Math.min(100, Math.max(0, (spool.fileRatio ?? 0) * 100))}%"
							></div>
						</div>
					</div>
				</div>

				<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
					<SensorStat
						label="损坏文件"
						value={formatNumber(sensor.spool.corrupt_files)}
						tone={sensor.spool.corrupt_files > 0 ? 'danger' : 'default'}
					/>
					<SensorStat
						label="满盘丢弃非告警行"
						value={formatNumber(sensor.spool.dropped_non_alert)}
						tone={sensor.spool.dropped_non_alert > 0 ? 'danger' : 'default'}
					/>
					<SensorStat
						label="背压次数"
						value={formatNumber(sensor.spool.backpressure_count)}
						tone={sensor.spool.backpressure_count > 0 ? 'warn' : 'default'}
					/>
					<SensorStat
						label="写盘失败"
						value={formatNumber(sensor.spool.write_failures)}
						tone={sensor.spool.write_failures > 0 ? 'danger' : 'default'}
					/>
				</div>
			</section>

			<section class="panel min-w-0 p-3">
				<h2 class="text-[13px] leading-[18px] font-semibold text-ink">存储与抓包提取</h2>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">数据存储连通性与可选抓包服务计数</p>

				<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
					<SensorStat
						label="数据存储状态"
						value={sensor.storage.clickhouse === 'ok' ? '正常' : '降级'}
						tone={sensor.storage.clickhouse === 'ok' ? 'good' : 'danger'}
					/>
					<SensorStat
						label="数据结构"
						value={sensor.storage.schema_ready ? '已就绪' : '未初始化'}
						tone={sensor.storage.schema_ready ? 'good' : 'danger'}
					/>
					<SensorStat
						label="查询超时"
						value="{sensor.storage.operation_timeout_ms} ms"
					/>
					<SensorStat
						label="抓包服务"
						value={sensor.pcap ? '运行中 / 已启用' : '未启用或未运行'}
						hint={sensor.pcap ? undefined : '当前未启用抓包服务'}
					/>
				</div>

				{#if sensor.pcap}
					<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
						<SensorStat label="入队" value={formatNumber(sensor.pcap.queued)} />
						<SensorStat
							label="队列满跳过"
							value={formatNumber(sensor.pcap.queue_full_drops)}
							tone={sensor.pcap.queue_full_drops > 0 ? 'warn' : 'default'}
						/>
						<SensorStat label="写入文件" value={formatNumber(sensor.pcap.written_files)} />
						<SensorStat label="复用文件" value={formatNumber(sensor.pcap.reused_files)} />
						<SensorStat label="写入行" value={formatNumber(sensor.pcap.rows_written)} />
						<SensorStat label="写入数据包" value={formatNumber(sensor.pcap.packets)} />
						<SensorStat
							label="截断抓包"
							value={formatNumber(sensor.pcap.truncated)}
							tone={sensor.pcap.truncated > 0 ? 'warn' : 'default'}
						/>
						<SensorStat
							label="无匹配数据包"
							value={formatNumber(sensor.pcap.no_packets)}
						/>
						<SensorStat
							label="提取失败"
							value={formatNumber(sensor.pcap.extraction_failures)}
							tone={sensor.pcap.extraction_failures > 0 ? 'danger' : 'default'}
						/>
						<SensorStat
							label="保留期删除文件"
							value={formatNumber(sensor.pcap.retention_deleted_files)}
						/>
						<SensorStat
							label="保留期删除字节"
							value={formatBytes(sensor.pcap.retention_deleted_bytes)}
						/>
						<SensorStat
							label="保留期失败"
							value={formatNumber(sensor.pcap.retention_failures)}
							tone={sensor.pcap.retention_failures > 0 ? 'danger' : 'default'}
						/>
					</div>
				{/if}
			</section>
		</div>

		<section class="panel min-w-0 p-3">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">抓包模式、预算与目录占用</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				有效模式、留存策略、抓包缓存与流记录占用及预算
			</p>
			{#if sensor.pcap_policy}
				<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					<SensorStat
						label="运行中模式"
						value={pcapModeLabel(sensor.pcap_policy.mode)}
						tone={sensor.pcap_policy.mode === 'off' ? 'warn' : 'default'}
					/>
					<SensorStat
						label="已配置模式"
						value={pcapModeLabel(sensor.pcap_policy.configured_mode)}
						tone={sensor.pcap_policy.restart_required ? 'warn' : 'default'}
					/>
					<SensorStat
						label="待重启"
						value={pcapRestartLabel(sensor.pcap_policy.restart_required)}
						tone={sensor.pcap_policy.restart_required ? 'warn' : 'default'}
					/>
					<SensorStat
						label="抓包缓存清理"
						value={sensor.pcap_policy.ring_cleanup_enabled ? '开启（仅全量抓包模式）' : '关闭'}
					/>
				</div>
				{#if sensor.pcap_policy.restart_required}
					<p class="mt-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] text-warn">
						运行中的抓包策略与已应用配置不一致（模式、目录或缓存文件参数需重启生效），请重启服务后再刷新；当前占用与缓存清理仍按运行中的模式统计。
					</p>
				{/if}
				<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					<SensorStat
						label="留存天数"
						value="{sensor.pcap_policy.retention_days} 天"
					/>
					<SensorStat
						label="磁盘高水位"
						value={`${(sensor.pcap_policy.disk_high_watermark * 100).toFixed(0)}%`}
					/>
				</div>

				<div class="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
					<div class="panel-sunken p-2.5 text-[12px]">
						<div class="flex flex-wrap items-center justify-between gap-1 text-ink-3">
							<span>流记录空间占用</span>
							<span class="num text-ink">
								{formatBytes(sensor.pcap_policy.flows_bytes)} / {formatBytes(sensor.pcap_policy.flows_max_bytes)} ·
								{formatRatioPercent(pcap?.flowsByteRatio ?? null)}
							</span>
						</div>
						<div class="mt-1.5 h-1.5 w-full overflow-hidden bg-line">
							<div
								class="h-full {pcap?.flowsByteRatio !== null && (pcap?.flowsByteRatio ?? 0) >= 0.8
									? 'bg-danger'
									: 'bg-primary'}"
								style="width: {Math.min(100, Math.max(0, (pcap?.flowsByteRatio ?? 0) * 100))}%"
							></div>
						</div>
						<div class="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-ink-3">
							<span>文件数：<span class="num">{formatNumber(sensor.pcap_policy.flows_files)}</span></span>
						</div>
					</div>

					<div class="panel-sunken p-2.5 text-[12px]">
						<div class="flex flex-wrap items-center justify-between gap-1 text-ink-3">
							<span>抓包缓存空间占用</span>
							<span class="num text-ink">
								{formatBytes(sensor.pcap_policy.ring_bytes)} / {formatBytes(sensor.pcap_policy.ring_budget_bytes)} ·
								{formatRatioPercent(pcap?.ringByteRatio ?? null)}
							</span>
						</div>
						<div class="mt-1.5 h-1.5 w-full overflow-hidden bg-line">
							<div
								class="h-full {pcap?.ringByteRatio !== null && (pcap?.ringByteRatio ?? 0) >= 0.8
									? 'bg-danger'
									: 'bg-primary'}"
								style="width: {Math.min(100, Math.max(0, (pcap?.ringByteRatio ?? 0) * 100))}%"
							></div>
						</div>
						<div class="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-ink-3">
							<span>文件数：<span class="num">{formatNumber(sensor.pcap_policy.ring_files)}</span></span>
							<span>单文件上限：<span class="num">{formatBytes(sensor.pcap_policy.ring_file_bytes)}</span></span>
							<span>每工作进程文件数：<span class="num">{formatNumber(sensor.pcap_policy.ring_max_files)}</span></span>
						</div>
					</div>
				</div>

				<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					<SensorStat
						label="单条流记录上限"
						value={formatBytes(sensor.pcap_policy.per_flow_max_bytes)}
					/>
					<SensorStat
						label="触发前/后窗口（秒）"
						value="{sensor.pcap_policy.extract_before_sec} / {sensor.pcap_policy.extract_after_sec}"
					/>
					<SensorStat
						label="抓包缓存删除文件"
						value={formatNumber(sensor.pcap?.retention_ring_deleted_files ?? 0)}
					/>
					<SensorStat
						label="抓包缓存删除字节"
						value={formatBytes(sensor.pcap?.retention_ring_deleted_bytes ?? 0)}
					/>
				</div>
			{:else}
				<p class="mt-2 text-[12px] text-ink-3">当前未提供抓包策略信息。</p>
			{/if}
		</section>

	{:else}
		<div class="panel p-8 text-center text-[12px] text-ink-3">
			暂无传感器状态，请点击刷新重试
		</div>
	{/if}
</div>
