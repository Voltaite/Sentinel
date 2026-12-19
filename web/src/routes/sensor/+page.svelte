<script lang="ts">
	import { onMount } from 'svelte';

	import { describeApiError, getSensor, type Sensor } from '$lib/api/client';
	import { formatBytes } from '$lib/alerts/format';
	import SensorStat from '$lib/components/sensor/SensorStat.svelte';
	import {
		averagePacketRate,
		formatPercentOf,
		formatRate,
		formatRatioPercent,
		formatSensorJson,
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
	let malformedResponse = $state<unknown>(undefined);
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
					malformedResponse = next;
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
			malformedResponse = undefined;
		} catch (error) {
			if (!alive || current !== requestId) return;
			const message = describeApiError(error);
			if (!sensor || initial) {
				sensor = null;
				structureError = null;
				malformedResponse = undefined;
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
		sensor ? okBadge(sensor.storage.clickhouse === 'ok', 'ClickHouse 正常', 'ClickHouse 降级') : null
	);
	let schemaBadge = $derived(
		sensor ? okBadge(sensor.storage.schema_ready, '表结构已就绪', '表结构未迁移') : null
	);
	let eveBadge = $derived(
		sensor ? yesNoBadge(sensor.capture.eve_connected, 'EVE 已连接', 'EVE 未连接') : null
	);
	let healthyBadge = $derived(
		sensor ? okBadge(sensor.ingest.clickhouse_healthy, '最后写入成功', '最后写入失败') : null
	);
</script>

<svelte:head>
	<title>传感器 · Sentinel</title>
</svelte:head>

<div class="space-y-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl font-semibold text-slate-900">传感器状态</h1>
			<p class="mt-0.5 text-xs text-slate-500">
				采集、EVE 管线、spool 与 ClickHouse 依赖状态 · 数据源 GET /api/v1/sensor
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if health}
				<span
					class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {health.badge.className}"
				>
					总体：{health.badge.label}
				</span>
			{/if}
			{#if loadedAt}
				<span class="hidden text-[11px] text-slate-400 sm:inline">
					更新于 <span class="font-mono">{formatTimestamp(loadedAt)}</span>
				</span>
			{/if}
			<label class="inline-flex items-center gap-1 text-[11px] text-slate-500">
				<span class="sr-only">自动刷新间隔</span>
				<select
					class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-600 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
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
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={manualRefresh}
				disabled={loading || refreshing}
			>
				{refreshing ? '刷新中…' : '刷新'}
			</button>
		</div>
	</header>

	{#if refreshError}
		<div
			class="flex flex-wrap items-start justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
			role="alert"
		>
			<span class="min-w-0 break-words">{refreshError}</span>
			<button
				type="button"
				class="shrink-0 rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
				onclick={() => (refreshError = null)}
			>
				关闭
			</button>
		</div>
	{/if}

	{#if loading}
		<div class="space-y-3" aria-busy="true">
			<div class="h-24 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
				{#each [0, 1, 2, 3] as slot (slot)}
					<div class="h-40 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
				{/each}
			</div>
			<p class="text-xs text-slate-500">正在加载传感器状态…</p>
		</div>
	{:else if loadError && !sensor}
		<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
			<p class="font-medium">传感器状态加载失败</p>
			<p class="mt-1 break-words text-xs text-red-700">{loadError}</p>
			<button
				type="button"
				class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
				onclick={() => void load(true)}
			>
				重试
			</button>
		</div>
	{:else if structureError && !sensor}
		<div class="space-y-3">
			<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
				<p class="font-medium">传感器响应结构异常</p>
				<p class="mt-1 break-words text-xs text-red-700">{structureError}</p>
				<button
					type="button"
					class="mt-3 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 transition-colors hover:bg-red-100"
					onclick={() => void load(true)}
				>
					重试
				</button>
			</div>
			{#if malformedResponse !== undefined}
				<details class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
					<summary class="cursor-pointer text-xs font-medium text-slate-700">
						原始响应 JSON（结构异常）
					</summary>
					<pre class="mt-2 max-h-96 overflow-y-auto whitespace-pre-wrap break-words rounded-md bg-slate-50 p-2 font-mono text-[10px] leading-relaxed text-slate-600">{formatSensorJson(
							malformedResponse
						)}</pre>
				</details>
			{/if}
		</div>
	{:else if sensor && health && queue && spool}
		<!-- Identity -->
		<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<header class="flex flex-wrap items-center justify-between gap-2">
				<h2 class="text-sm font-semibold text-slate-900">传感器身份</h2>
				<div class="flex flex-wrap items-center gap-1.5">
					<span
						class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {health.badge.className}"
					>
						{health.badge.label}
					</span>
					{#if storageBadge}
						<span
							class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {storageBadge.className}"
						>
							{storageBadge.label}
						</span>
					{/if}
					{#if schemaBadge}
						<span
							class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {schemaBadge.className}"
						>
							{schemaBadge.label}
						</span>
					{/if}
					{#if eveBadge}
						<span
							class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {eveBadge.className}"
						>
							{eveBadge.label}
						</span>
					{/if}
				</div>
			</header>
			<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<SensorStat label="传感器 ID（sensor.id）" value={sensor.id} />
				<SensorStat label="抓包网卡（interface）" value={sensor.interface || '—'} />
				<SensorStat label="版本（version）" value={sensor.version} />
				<SensorStat label="ClickHouse 数据库" value={sensor.clickhouse_database || '—'} />
			</div>
		</section>

		<!-- Capture -->
		<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<header class="flex flex-wrap items-center justify-between gap-2">
				<div class="min-w-0">
					<h2 class="text-sm font-semibold text-slate-900">采集引擎与 Suricata 计数</h2>
					<p class="mt-0.5 text-[11px] text-slate-500">
						接口 {sensor.capture.interface || '—'} · 模式 {sensor.capture.mode || '—'} ·
						{#if sensor.capture.stats_at}
							最近 stats：<span class="font-mono">{formatTimestamp(sensor.capture.stats_at)}</span>
						{:else}
							尚未收到 stats 记录
						{/if}
					</p>
				</div>
				{#if eveBadge}
					<span
						class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {eveBadge.className}"
					>
						{eveBadge.label}
					</span>
				{/if}
			</header>
			<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<SensorStat
					label="Suricata 运行时长（uptime_seconds）"
					value={formatUptime(sensor.capture.uptime_seconds)}
					hint="{formatNumber(sensor.capture.uptime_seconds)} 秒"
				/>
				<SensorStat
					label="平均包速率（kernel_packets / uptime）"
					value={formatRate(captureRate, ' 包/秒')}
					hint="由累计计数器与运行时长推算，非瞬时 pps"
				/>
				<SensorStat
					label="内核抓包数（kernel_packets）"
					value={formatNumber(sensor.capture.kernel_packets)}
				/>
				<SensorStat
					label="内核丢包（kernel_drops）"
					value={formatNumber(sensor.capture.kernel_drops)}
					hint="占抓包 {formatPercentOf(
						sensor.capture.kernel_drops,
						sensor.capture.kernel_packets
					)}"
					tone={sensor.capture.kernel_drops > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="网卡丢包（kernel_ifdrops）"
					value={formatNumber(sensor.capture.kernel_ifdrops)}
					tone={sensor.capture.kernel_ifdrops > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="解码错误（decode_errors）"
					value={formatNumber(sensor.capture.decode_errors)}
					tone={sensor.capture.decode_errors > 0 ? 'warn' : 'default'}
				/>
			</div>
		</section>

		<!-- Ingest -->
		<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<header class="flex flex-wrap items-center justify-between gap-2">
				<div class="min-w-0">
					<h2 class="text-sm font-semibold text-slate-900">EVE → ClickHouse 管线</h2>
					<p class="mt-0.5 text-[11px] text-slate-500">
						常驻管线累计计数（自进程启动）· 队列与写盘状态
					</p>
				</div>
				{#if healthyBadge}
					<span
						class="inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium {healthyBadge.className}"
					>
						{healthyBadge.label}
					</span>
				{/if}
			</header>

			<div class="mt-2 rounded-md border border-slate-200 bg-slate-50 p-2 text-[11px]">
				<div class="flex flex-wrap items-center justify-between gap-1 text-slate-600">
					<span>队列深度（queue_depth / queue_capacity）</span>
					<span class="font-mono tabular-nums text-slate-800">
						{formatNumber(queue.depth)} / {formatNumber(queue.capacity)} · {formatRatioPercent(
							queue.ratio
						)}
					</span>
				</div>
				<div class="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
					<div
						class="h-full rounded-full {queue.ratio !== null && queue.ratio >= 0.8
							? 'bg-red-500'
							: queue.ratio !== null && queue.ratio >= 0.5
								? 'bg-amber-500'
								: 'bg-sky-500'}"
						style="width: {Math.min(100, Math.max(0, (queue.ratio ?? 0) * 100))}%"
					></div>
				</div>
			</div>

			<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
				<SensorStat label="EVE 事件总数（events_total）" value={formatNumber(sensor.ingest.events_total)} />
				<SensorStat label="告警事件（alerts_total）" value={formatNumber(sensor.ingest.alerts_total)} />
				<SensorStat label="流事件（flows_total）" value={formatNumber(sensor.ingest.flows_total)} />
				<SensorStat label="stats 记录（stats_total）" value={formatNumber(sensor.ingest.stats_total)} />
				<SensorStat
					label="解析失败（parse_errors）"
					value={formatNumber(sensor.ingest.parse_errors)}
					tone={sensor.ingest.parse_errors > 0 ? 'warn' : 'default'}
				/>
				<SensorStat
					label="超长行截断（truncated_lines）"
					value={formatNumber(sensor.ingest.truncated_lines)}
					tone={sensor.ingest.truncated_lines > 0 ? 'warn' : 'default'}
				/>
				<SensorStat
					label="队列压力丢弃（dropped_under_pressure）"
					value={formatNumber(sensor.ingest.dropped_under_pressure)}
					tone={sensor.ingest.dropped_under_pressure > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="拒绝的对端（rejected_peers）"
					value={formatNumber(sensor.ingest.rejected_peers)}
					tone={sensor.ingest.rejected_peers > 0 ? 'warn' : 'default'}
				/>
				<SensorStat label="落盘批次数（spooled_batches）" value={formatNumber(sensor.ingest.spooled_batches)} />
				<SensorStat label="重放批次数（replayed_batches）" value={formatNumber(sensor.ingest.replayed_batches)} />
				<SensorStat
					label="syslog 已发送（syslog_sent）"
					value={formatNumber(sensor.ingest.syslog_sent)}
				/>
				<SensorStat
					label="syslog 队列满丢弃（syslog_dropped）"
					value={formatNumber(sensor.ingest.syslog_dropped)}
					tone={sensor.ingest.syslog_dropped > 0 ? 'danger' : 'default'}
				/>
				<SensorStat
					label="syslog 关闭丢弃（syslog_closed）"
					value={formatNumber(sensor.ingest.syslog_closed)}
					tone={sensor.ingest.syslog_closed > 0 ? 'warn' : 'default'}
				/>
				<SensorStat
					label="syslog 重试失败（syslog_send_failures）"
					value={formatNumber(sensor.ingest.syslog_send_failures)}
					tone={sensor.ingest.syslog_send_failures > 0 ? 'danger' : 'default'}
				/>
			</div>
		</section>

		<!-- Spool & storage -->
		<div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
			<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<h2 class="text-sm font-semibold text-slate-900">Spool 目录压力</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">本地 spool 使用量与丢弃/失败计数</p>

				<div class="mt-2 space-y-2 text-[11px]">
					<div>
						<div class="flex flex-wrap items-center justify-between gap-1 text-slate-600">
							<span>空间占用（bytes / max_bytes）</span>
							<span class="font-mono tabular-nums text-slate-800">
								{formatBytes(sensor.spool.bytes)} / {formatBytes(sensor.spool.max_bytes)} ·
								{formatRatioPercent(spool.byteRatio)}
							</span>
						</div>
						<div class="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
							<div
								class="h-full rounded-full {spool.byteRatio !== null && spool.byteRatio >= 0.8
									? 'bg-red-500'
									: 'bg-sky-500'}"
								style="width: {Math.min(100, Math.max(0, (spool.byteRatio ?? 0) * 100))}%"
							></div>
						</div>
					</div>
					<div>
						<div class="flex flex-wrap items-center justify-between gap-1 text-slate-600">
							<span>文件数（files / max_files）</span>
							<span class="font-mono tabular-nums text-slate-800">
								{formatNumber(sensor.spool.files)} / {formatNumber(sensor.spool.max_files)} ·
								{formatRatioPercent(spool.fileRatio)}
							</span>
						</div>
						<div class="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
							<div
								class="h-full rounded-full {spool.fileRatio !== null && spool.fileRatio >= 0.8
									? 'bg-red-500'
									: 'bg-sky-500'}"
								style="width: {Math.min(100, Math.max(0, (spool.fileRatio ?? 0) * 100))}%"
							></div>
						</div>
					</div>
				</div>

				<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
					<SensorStat
						label="损坏文件（corrupt_files）"
						value={formatNumber(sensor.spool.corrupt_files)}
						tone={sensor.spool.corrupt_files > 0 ? 'danger' : 'default'}
					/>
					<SensorStat
						label="满盘丢弃非告警行（dropped_non_alert）"
						value={formatNumber(sensor.spool.dropped_non_alert)}
						tone={sensor.spool.dropped_non_alert > 0 ? 'danger' : 'default'}
					/>
					<SensorStat
						label="背压次数（backpressure_count）"
						value={formatNumber(sensor.spool.backpressure_count)}
						tone={sensor.spool.backpressure_count > 0 ? 'warn' : 'default'}
					/>
					<SensorStat
						label="写盘失败（write_failures）"
						value={formatNumber(sensor.spool.write_failures)}
						tone={sensor.spool.write_failures > 0 ? 'danger' : 'default'}
					/>
				</div>
			</section>

			<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
				<h2 class="text-sm font-semibold text-slate-900">存储与 PCAP 提取</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">ClickHouse 连通性与可选 PCAP 服务计数</p>

				<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
					<SensorStat
						label="ClickHouse（storage.clickhouse）"
						value={sensor.storage.clickhouse}
						tone={sensor.storage.clickhouse === 'ok' ? 'good' : 'danger'}
					/>
					<SensorStat
						label="表结构（schema_ready）"
						value={sensor.storage.schema_ready ? '已就绪' : '未迁移'}
						tone={sensor.storage.schema_ready ? 'good' : 'danger'}
					/>
					<SensorStat
						label="查询超时（operation_timeout_ms）"
						value="{sensor.storage.operation_timeout_ms} ms"
					/>
					<SensorStat
						label="pcap 服务（pcap）"
						value={sensor.pcap ? '运行中 / 已启用' : '未启用或未运行'}
						hint={sensor.pcap ? undefined : '响应字段 pcap=null'}
					/>
				</div>

				{#if sensor.pcap}
					<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
						<SensorStat label="入队（queued）" value={formatNumber(sensor.pcap.queued)} />
						<SensorStat
							label="队列满跳过（queue_full_drops）"
							value={formatNumber(sensor.pcap.queue_full_drops)}
							tone={sensor.pcap.queue_full_drops > 0 ? 'warn' : 'default'}
						/>
						<SensorStat label="写入文件（written_files）" value={formatNumber(sensor.pcap.written_files)} />
						<SensorStat label="复用文件（reused_files）" value={formatNumber(sensor.pcap.reused_files)} />
						<SensorStat label="写入行（rows_written）" value={formatNumber(sensor.pcap.rows_written)} />
						<SensorStat label="写入包数（packets）" value={formatNumber(sensor.pcap.packets)} />
						<SensorStat
							label="截断抓包（truncated）"
							value={formatNumber(sensor.pcap.truncated)}
							tone={sensor.pcap.truncated > 0 ? 'warn' : 'default'}
						/>
						<SensorStat
							label="无匹配包（no_packets）"
							value={formatNumber(sensor.pcap.no_packets)}
						/>
						<SensorStat
							label="提取失败（extraction_failures）"
							value={formatNumber(sensor.pcap.extraction_failures)}
							tone={sensor.pcap.extraction_failures > 0 ? 'danger' : 'default'}
						/>
						<SensorStat
							label="保留期删除文件（retention_deleted_files）"
							value={formatNumber(sensor.pcap.retention_deleted_files)}
						/>
						<SensorStat
							label="保留期删除字节（retention_deleted_bytes）"
							value={formatBytes(sensor.pcap.retention_deleted_bytes)}
						/>
						<SensorStat
							label="保留期失败（retention_failures）"
							value={formatNumber(sensor.pcap.retention_failures)}
							tone={sensor.pcap.retention_failures > 0 ? 'danger' : 'default'}
						/>
					</div>
				{/if}
			</section>
		</div>

		<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<h2 class="text-sm font-semibold text-slate-900">PCAP 模式、预算与目录占用</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				来自 GET /api/v1/sensor 的 pcap_policy：有效模式、留存策略、ring/flows 占用与预算
			</p>
			{#if sensor.pcap_policy}
				<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					<SensorStat
						label="运行中模式（mode）"
						value={pcapModeLabel(sensor.pcap_policy.mode)}
						tone={sensor.pcap_policy.mode === 'off' ? 'warn' : 'default'}
					/>
					<SensorStat
						label="已配置模式（configured_mode）"
						value={pcapModeLabel(sensor.pcap_policy.configured_mode)}
						tone={sensor.pcap_policy.restart_required ? 'warn' : 'default'}
					/>
					<SensorStat
						label="待重启（restart_required）"
						value={pcapRestartLabel(sensor.pcap_policy.restart_required)}
						tone={sensor.pcap_policy.restart_required ? 'warn' : 'default'}
					/>
					<SensorStat
						label="ring 清理（ring_cleanup_enabled）"
						value={sensor.pcap_policy.ring_cleanup_enabled ? '开启（仅 all 模式）' : '关闭'}
					/>
				</div>
				{#if sensor.pcap_policy.restart_required}
					<p class="mt-2 rounded-md border border-amber-200 bg-amber-50 px-2 py-1.5 text-[11px] text-amber-800">
						运行中 PCAP 策略与已应用配置不一致（mode/目录/ring 文件参数为非热生效项），请重启 sentinel serve 后再刷新；当前占用与 ring 清理仍按运行中 mode 统计。
					</p>
				{/if}
				<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					<SensorStat
						label="留存天数（retention_days）"
						value="{sensor.pcap_policy.retention_days} 天"
					/>
					<SensorStat
						label="磁盘高水位（disk_high_watermark）"
						value={`${(sensor.pcap_policy.disk_high_watermark * 100).toFixed(0)}%`}
					/>
				</div>

				<div class="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
					<div class="text-[11px]">
						<div class="flex flex-wrap items-center justify-between gap-1 text-slate-600">
							<span>flows 空间占用（flows_bytes / flows_max_bytes）</span>
							<span class="font-mono tabular-nums text-slate-800">
								{formatBytes(sensor.pcap_policy.flows_bytes)} / {formatBytes(sensor.pcap_policy.flows_max_bytes)} ·
								{formatRatioPercent(pcap?.flowsByteRatio ?? null)}
							</span>
						</div>
						<div class="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
							<div
								class="h-full rounded-full {pcap?.flowsByteRatio !== null && (pcap?.flowsByteRatio ?? 0) >= 0.8
									? 'bg-red-500'
									: 'bg-sky-500'}"
								style="width: {Math.min(100, Math.max(0, (pcap?.flowsByteRatio ?? 0) * 100))}%"
							></div>
						</div>
						<div class="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-slate-500">
							<span>文件数：{formatNumber(sensor.pcap_policy.flows_files)}</span>
							<span class="font-mono break-all">{sensor.pcap_policy.flows_dir}</span>
						</div>
					</div>

					<div class="text-[11px]">
						<div class="flex flex-wrap items-center justify-between gap-1 text-slate-600">
							<span>ring 空间占用（ring_bytes / ring_budget_bytes）</span>
							<span class="font-mono tabular-nums text-slate-800">
								{formatBytes(sensor.pcap_policy.ring_bytes)} / {formatBytes(sensor.pcap_policy.ring_budget_bytes)} ·
								{formatRatioPercent(pcap?.ringByteRatio ?? null)}
							</span>
						</div>
						<div class="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
							<div
								class="h-full rounded-full {pcap?.ringByteRatio !== null && (pcap?.ringByteRatio ?? 0) >= 0.8
									? 'bg-red-500'
									: 'bg-sky-500'}"
								style="width: {Math.min(100, Math.max(0, (pcap?.ringByteRatio ?? 0) * 100))}%"
							></div>
						</div>
						<div class="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-slate-500">
							<span>文件数：{formatNumber(sensor.pcap_policy.ring_files)}</span>
							<span>单文件上限：{formatBytes(sensor.pcap_policy.ring_file_bytes)}</span>
							<span>每 worker 文件数：{formatNumber(sensor.pcap_policy.ring_max_files)}</span>
							<span class="font-mono break-all">{sensor.pcap_policy.ring_dir}</span>
						</div>
					</div>
				</div>

				<div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
					<SensorStat
						label="单流上限（per_flow_max_bytes）"
						value={formatBytes(sensor.pcap_policy.per_flow_max_bytes)}
					/>
					<SensorStat
						label="触发前/后窗口（秒）"
						value="{sensor.pcap_policy.extract_before_sec} / {sensor.pcap_policy.extract_after_sec}"
					/>
					<SensorStat
						label="ring 删除文件（retention_ring_deleted_files）"
						value={formatNumber(sensor.pcap?.retention_ring_deleted_files ?? 0)}
					/>
					<SensorStat
						label="ring 删除字节（retention_ring_deleted_bytes）"
						value={formatBytes(sensor.pcap?.retention_ring_deleted_bytes ?? 0)}
					/>
				</div>
			{:else}
				<p class="mt-2 text-xs text-slate-500">后端响应未包含 pcap_policy 字段。</p>
			{/if}
		</section>

		<section class="min-w-0 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
			<h2 class="text-sm font-semibold text-slate-900">指标说明与契约缺口</h2>
			<ul class="mt-2 space-y-1">
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">没有瞬时 pps / 带宽 / 丢包率 / EVE 延迟 / 磁盘剩余字段：</strong>
						后端暂未提供这些指标；页面上的“平均包速率”由累计 kernel_packets ÷ capture.uptime_seconds 推算，
						kernel_drops 与 kernel_packets 的比值也基于累计计数器。
					</span>
				</li>
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">EVE 延迟：</strong>后端暂未提供延迟字段，仅返回 eve_connected 与统计时间 stats_at。
					</span>
				</li>
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">磁盘：</strong>后端暂未提供磁盘剩余空间，仅返回 spool 的 bytes / max_bytes 与 files / max_files 预算占用。
					</span>
				</li>
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">u64 精度与时间显示：</strong>
						后端 u64 计数器以 JSON number 传输，超过 2^53 时会损失精度（已知技术债，当前计数器通常远低于该值）；
						无效或空时间戳显示为“—”。
					</span>
				</li>
				<li class="flex gap-2">
					<span class="text-slate-400">·</span>
					<span>
						<strong class="font-medium text-slate-700">原始响应：</strong>以下 JSON 折叠展示 GET /api/v1/sensor 的完整返回，便于核对未知字段。
					</span>
				</li>
			</ul>
		</section>

		<details class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
			<summary class="cursor-pointer text-xs font-medium text-slate-700">
				原始响应 JSON（GET /api/v1/sensor）
			</summary>
			<pre class="mt-2 max-h-96 overflow-y-auto whitespace-pre-wrap break-words rounded-md bg-slate-50 p-2 font-mono text-[10px] leading-relaxed text-slate-600">{formatSensorJson(sensor)}</pre>
		</details>
	{:else}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			暂无传感器状态，请点击刷新重试
		</div>
	{/if}
</div>
