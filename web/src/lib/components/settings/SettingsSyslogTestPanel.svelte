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

<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">syslog 测试发送</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				POST /api/v1/settings/syslog/test · 使用当前已应用配置的 syslog 参数向收集端发送一条测试消息（不依赖草稿）
			</p>
		</div>
		<button
			type="button"
			class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
			onclick={() => void sendTest()}
			disabled={busy || disabled}
		>
			{busy ? '发送中…' : '发送测试消息'}
		</button>
	</header>
	<p class="mt-1 text-[10px] text-slate-400">
		若 syslog 未启用会返回 409；收集端不可达返回 503。修改 syslog 配置后需先应用（热生效）再测试。
	</p>
	{#if error}
		<div class="mt-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800" role="alert">
			<p class="break-words">{error}</p>
		</div>
	{:else if result}
		<p class="mt-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800" role="status">
			测试消息已发送到 {result.host}:{result.port}（{result.protocol}）。
		</p>
	{/if}
</section>
