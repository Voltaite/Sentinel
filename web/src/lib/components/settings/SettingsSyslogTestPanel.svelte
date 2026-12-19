<script lang="ts">
	import { onDestroy } from 'svelte';

	import { testSyslog, type SyslogTestResult } from '$lib/api/client';
	import { settingsErrorMessage } from '$lib/settings/model';

	interface Props {
		disabled?: boolean;
		onBusyChange?: (busy: boolean) => void;
	}

	let { disabled = false, onBusyChange }: Props = $props();

	let busy = $state(false);
	let result = $state<SyslogTestResult | null>(null);
	let error = $state<string | null>(null);

	onDestroy(() => {
		onBusyChange?.(false);
	});

	async function sendTest(): Promise<void> {
		if (busy || disabled) return;
		busy = true;
		onBusyChange?.(true);
		result = null;
		error = null;
		try {
			result = await testSyslog();
		} catch (err) {
			error = settingsErrorMessage(err, 'syslogTest');
		} finally {
			busy = false;
			onBusyChange?.(false);
		}
	}
</script>

<section class="panel min-w-0 p-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">syslog 测试发送</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				POST /api/v1/settings/syslog/test · 使用当前已应用配置的 syslog 参数向收集端发送一条测试消息（不依赖草稿）
			</p>
		</div>
		<button
			type="button"
			class="btn btn-md btn-primary"
			onclick={() => void sendTest()}
			disabled={busy || disabled}
		>
			{busy ? '发送中…' : '发送测试消息'}
		</button>
	</header>
	<p class="mt-1 text-[11px] leading-snug text-ink-3">
		若 syslog 未启用会返回 409；收集端不可达返回 503。修改 syslog 配置后需先应用（热生效）再测试。
	</p>
	{#if error}
		<div class="mt-2 rounded-sm border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger" role="alert">
			<p class="break-words">{error}</p>
		</div>
	{:else if result}
		<p class="mt-2 rounded-sm border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok" role="status">
			测试消息已发送到 {result.host}:{result.port}（{result.protocol}）。
		</p>
	{/if}
</section>
