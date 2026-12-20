<script lang="ts">
	import type { Sensor } from '$lib/api/client';
	import { formatBytes } from '$lib/alerts/format';
	import SensorStat from '$lib/components/sensor/SensorStat.svelte';
	import { formatOverviewEveLag } from '$lib/overview/format';
	import {
		averagePacketRate,
		formatRate,
		formatRatioPercent,
		queueUsage,
		sensorHealth
	} from '$lib/sensor/format';
	import { formatNumber, formatShanghai } from '$lib/utils/format';

	interface Props {
		sensor: Sensor | null;
		loading: boolean;
		error: string | null;
		onRetry: () => void;
	}

	let { sensor, loading, error, onRetry }: Props = $props();

	let health = $derived(sensor ? sensorHealth(sensor) : null);
	let pps = $derived(
		sensor
			? (sensor.capture_pps ??
				averagePacketRate(sensor.capture.kernel_packets, sensor.capture.uptime_seconds))
			: null
	);
	let queue = $derived(sensor ? queueUsage(sensor.ingest) : null);
	let diskStat = $derived.by(() => {
		if (!sensor) return null;
		if (sensor.disk) {
			return {
				value: `${sensor.disk.used_percent.toFixed(1)}%`,
				hint: `${formatBytes(sensor.disk.used_bytes)} / ${formatBytes(sensor.disk.total_bytes)} · ${sensor.disk.path}`,
				tone: sensor.disk.used_percent >= sensor.disk.alert_threshold_percent ? ('warn' as const) : ('default' as const)
			};
		}
		const parts = sensor.clickhouse_storage?.parts_bytes;
		if (parts !== null && parts !== undefined) {
			return {
				value: formatBytes(parts),
				hint: `ClickHouse 活跃分片 · ${sensor.clickhouse_database || '—'}`,
				tone: 'default' as const
			};
		}
		return {
			value: sensor.storage.clickhouse === 'ok' ? 'ClickHouse 正常' : 'ClickHouse 降级',
			hint: sensor.storage.schema_ready ? '表结构已就绪' : '表结构未迁移',
			tone: sensor.storage.clickhouse === 'ok' && sensor.storage.schema_ready ? ('good' as const) : ('danger' as const)
		};
	});
	let kernelDrops = $derived(
		sensor ? sensor.capture.kernel_drops + sensor.capture.kernel_ifdrops : 0
	);
	let interfaceTone = $derived(
		sensor?.interface_up === false ? ('danger' as const) : ('default' as const)
	);
	let interfaceText = $derived.by(() => {
		if (!sensor) return '—';
		const state =
			sensor.interface_up === true ? 'up' : sensor.interface_up === false ? 'down' : '未知';
		return `${sensor.interface || '—'} · ${state}`;
	});
</script>

<section class="ov-panel h-full min-w-0 p-3" aria-label="传感器与摄取健康">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">传感器与摄取健康</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				来自 /api/v1/sensor · 实时健康读数（与告警计数无关）
			</p>
		</div>
		{#if sensor && health}
			<span class="badge {health.badge.className}">{health.badge.label}</span>
		{/if}
	</header>

	{#if error}
		<div
			class="mt-3 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-2.5 text-[12px] text-danger"
			role="alert"
		>
			<p class="font-medium">传感器状态加载失败</p>
			<p class="mt-1 break-words">{error}</p>
			<button type="button" class="btn btn-sm btn-secondary mt-2" onclick={onRetry}>
				重试
			</button>
		</div>
	{:else if loading && !sensor}
		<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4" aria-busy="true">
			{#each [0, 1, 2, 3, 4, 5, 6, 7] as slot (slot)}
				<div class="h-16 animate-pulse border border-line bg-sunken"></div>
			{/each}
		</div>
	{:else if sensor}
		<div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
			<SensorStat
				label="接口状态"
				value={interfaceText}
				hint="采集引擎 {sensor.capture.mode || '—'}"
				tone={interfaceTone}
			/>
			<SensorStat
				label="捕获 pps"
				value={formatRate(pps)}
				hint="Suricata 平均包速率"
			/>
			<SensorStat
				label="内核丢包（drops / ifdrops）"
				value="{formatNumber(sensor.capture.kernel_drops)} / {formatNumber(
					sensor.capture.kernel_ifdrops
				)}"
				hint="累计丢包 {formatNumber(kernelDrops)}"
				tone={kernelDrops > 0 ? 'warn' : 'default'}
			/>
			<SensorStat
				label="EVE 延迟"
				value={formatOverviewEveLag(sensor.eve_lag_ms)}
				hint={sensor.capture.eve_connected ? 'EVE 已连接' : 'EVE 未连接'}
				tone={!sensor.capture.eve_connected ? 'danger' : 'default'}
			/>
			<SensorStat
				label="入库队列"
				value={queue
					? `${formatNumber(queue.depth)} / ${formatNumber(queue.capacity)}`
					: '—'}
				hint={queue?.ratio !== null && queue?.ratio !== undefined
					? `占用 ${formatRatioPercent(queue.ratio)}`
					: '队列容量未知'}
				tone={(queue?.ratio ?? 0) >= 0.8 ? 'warn' : 'default'}
			/>
			<SensorStat
				label="最新事件时间（北京时间）"
				value={formatShanghai(sensor.last_event_at)}
				hint={sensor.last_event_at ? 'EVE 最近接收事件' : '尚未收到事件'}
			/>
			<SensorStat
				label="磁盘 / 存储"
				value={diskStat?.value ?? '—'}
				hint={diskStat?.hint ?? ''}
				tone={diskStat?.tone ?? 'default'}
			/>
			<SensorStat
				label="传感器"
				value={sensor.id}
				hint="版本 {sensor.version}"
			/>
		</div>
		<p class="mt-2 text-[11px] leading-snug text-ink-4">
			sensor 接口没有 CPU / 内存 / 带宽字段，因此不展示这些指标。
		</p>
	{:else}
		<p class="mt-3 text-[12px] text-ink-3">暂无传感器状态</p>
	{/if}
</section>
