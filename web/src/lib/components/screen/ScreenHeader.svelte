<script lang="ts">
	import { resolve } from '$app/paths';

	import type { AlertStreamStatus } from '$lib/alerts/stream';
	import { DEMO_NOTICE_ZH, formatBeijingClock, formatBeijingDate } from '$lib/screen';

	interface Props {
		nowMs: number;
		demo: boolean;
		status: AlertStreamStatus | 'idle';
	}

	let { nowMs, demo, status }: Props = $props();

	const dashboardHref = resolve('/dashboard');

	const STATUS_COPY: Record<AlertStreamStatus | 'idle', { label: string; tone: string }> = {
		idle: { label: '正在连接…', tone: 'warn' },
		connecting: { label: '正在连接…', tone: 'warn' },
		open: { label: '实时连接', tone: 'live' },
		reconnecting: { label: '连接重连中…', tone: 'warn' },
		closed: { label: '连接已断开', tone: 'danger' }
	};

	let dateText = $derived(nowMs > 0 ? formatBeijingDate(nowMs) : '----');
	let timeText = $derived(nowMs > 0 ? formatBeijingClock(nowMs) : '--:--:--');
	let connection = $derived(
		demo ? { label: '演示模式', tone: 'warn' } : STATUS_COPY[status] ?? STATUS_COPY.idle
	);
</script>

<header class="sc-header">
	<div class="sc-brand">
		<span class="sc-brand-mark" aria-hidden="true"></span>
		<div class="sc-brand-text">
			<span class="sc-brand-name">Sentinel</span>
			<span class="sc-brand-sub">安全态势大屏</span>
		</div>
	</div>

	<div class="sc-header-clock" aria-label="北京时间">
		<div class="sc-header-clock-meta">
			<span class="sc-header-zone">北京时间</span>
			<span class="sc-header-date sc-num">{dateText}</span>
		</div>
		<span class="sc-header-time sc-num">{timeText}</span>
	</div>

	<div class="sc-header-right">
		{#if demo}
			<span class="sc-demo-badge">{DEMO_NOTICE_ZH}</span>
			<span class="sc-demo-note">非真实告警</span>
		{/if}
		<span class="sc-status" data-tone={connection.tone}>
			<span class="sc-status-dot" aria-hidden="true"></span>
			{connection.label}
		</span>
		<a class="sc-back" href={dashboardHref}>返回总览</a>
	</div>
</header>
