<script lang="ts">
	import { enqueueAction, pendingState } from '$lib/pending/queue.svelte';

	interface Props {
		disabled?: boolean;
	}

	let { disabled = false }: Props = $props();

	let saveBusy = $derived(
		disabled ||
			['saving', 'applying', 'restarting'].includes(pendingState.saveState) ||
			pendingState.restartCheckInFlight
	);
	let queuedTest = $derived(pendingState.items.some((item) => item.key === 'syslog:test'));

	function sendTest(): void {
		if (saveBusy) return;
		try {
			enqueueAction('syslog.test', undefined, {
				target: { tab: 'config', anchor: 'syslog-test-panel' }
			});
		} catch {
			// The store rejects enqueueing while saving; the button is disabled then.
		}
	}
</script>

<section
	class="panel min-w-0 p-3"
	data-testid="syslog-test-panel"
	data-anchor="syslog-test-panel"
>
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">syslog 测试发送</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				使用当前生效的 syslog 配置参数向收集端发送一条测试消息（不受未保存修改影响）。
			</p>
		</div>
		<button
			type="button"
			class="btn btn-md btn-primary"
			onclick={sendTest}
			disabled={saveBusy}
		>
			发送测试消息
		</button>
	</header>
	<p class="mt-1 text-[11px] leading-snug text-ink-3">
		若 syslog 未启用或收集端不可达，测试会失败并显示原因。修改 syslog 配置后需先通过顶栏保存应用（热生效）再测试。
	</p>
	{#if queuedTest}
		<p
			class="mt-2 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] text-ok"
			role="status"
			data-testid="syslog-test-notice"
		>
			已加入待保存队列，点击顶栏保存后执行，结果将在保存面板显示。
		</p>
	{/if}
</section>
