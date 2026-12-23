<script lang="ts">
	import { sessionStore } from '$lib/auth/session';
	import { enqueueAction, pendingState } from '$lib/pending/queue.svelte';
	import { canAccessSettings } from '$lib/settings/model';
	import { dialogFocus } from '$lib/ui/dialog';

	interface Props {
		disabled?: boolean;
	}

	let { disabled = false }: Props = $props();

	type DialogKind = 'restart' | 'reload';

	let dialog = $state<DialogKind | null>(null);

	// Open mode's anonymous identity reports effective_role='admin'; keep the
	// same canAccessSettings gate as the settings page rather than special-casing it.
	let canManage = $derived(canAccessSettings($sessionStore.user));
	let saveBusy = $derived(
		disabled ||
			['saving', 'applying', 'restarting'].includes(pendingState.saveState) ||
			pendingState.restartCheckInFlight
	);
	let controlsDisabled = $derived(!canManage || saveBusy);
	let queuedControl = $derived(
		pendingState.items.some(
			(item) => item.key === 'service:restart' || item.key === 'rules:reload'
		)
	);

	function openDialog(kind: DialogKind): void {
		if (controlsDisabled) return;
		dialog = kind;
	}

	function closeDialog(): void {
		dialog = null;
	}

	function confirmRestart(): void {
		if (controlsDisabled) return;
		try {
			enqueueAction('service.restart', undefined, {
				target: { tab: 'config', anchor: 'service-control-panel' }
			});
		} catch {
			return;
		}
		dialog = null;
	}

	function confirmReload(): void {
		if (controlsDisabled) return;
		try {
			enqueueAction('rules.reload', undefined, {
				target: { tab: 'config', anchor: 'service-control-panel' }
			});
		} catch {
			return;
		}
		dialog = null;
	}
</script>

{#if canManage}
	<section
		class="panel min-w-0 p-3"
		data-testid="service-control-panel"
		data-anchor="service-control-panel"
		aria-labelledby="service-control-title"
		aria-busy={saveBusy}
	>
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 id="service-control-title" class="text-[13px] leading-[18px] font-semibold text-ink">
					服务控制
				</h2>
				<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
					重启 Sentinel 服务，或让检测引擎重新加载当前规则集（仅管理员可操作）。
				</p>
			</div>
			<div class="flex min-w-0 flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-md btn-danger"
					data-testid="restart-sentinel-button"
					onclick={() => openDialog('restart')}
					disabled={controlsDisabled}
				>
					重启 Sentinel 服务
				</button>
				<button
					type="button"
					class="btn btn-md btn-secondary"
					data-testid="reload-rules-button"
					onclick={() => openDialog('reload')}
					disabled={controlsDisabled}
				>
					重载检测规则
				</button>
			</div>
		</header>

		{#if queuedControl}
			<p
				class="mt-2 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] leading-snug break-words text-ok [overflow-wrap:anywhere]"
				role="status"
				data-testid="service-control-notice"
			>
				已加入待保存队列，点击顶栏保存后执行。
			</p>
		{/if}
	</section>
{/if}

{#if canManage && dialog === 'restart'}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认重启 Sentinel 服务"
		use:dialogFocus={{ onCancel: closeDialog }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重启 Sentinel 服务</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				确认后将加入待保存队列；点击顶栏保存后，服务会在配置应用需要时或手动重启时只自动重启一次，期间页面与接口可能短暂不可用（最长约 90 秒），请勿关闭页面。
			</p>
			<ul class="mt-2 list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-ink-2">
				<li>检测引擎继续抓包；配置、规则与数据不变。</li>
				<li>已应用并标记「待重启」的设置会在服务恢复后生效。</li>
				<li>不会重新加载检测引擎主配置（如需重读主配置仍需重启检测引擎）。</li>
			</ul>
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button type="button" class="btn btn-md btn-secondary" onclick={closeDialog}>
					取消
				</button>
				<button
					type="button"
					class="btn btn-md btn-danger-solid"
					onclick={confirmRestart}
					disabled={controlsDisabled}
				>
					确认重启
				</button>
			</div>
		</div>
	</div>
{/if}

{#if canManage && dialog === 'reload'}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认重载检测规则"
		use:dialogFocus={{ onCancel: closeDialog }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重载检测规则</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				确认后将加入待保存队列；点击顶栏保存后，让检测引擎重新加载当前规则集：
			</p>
			<ul class="mt-2 list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-ink-2">
				<li>不中断抓包，也不重启 Sentinel 服务。</li>
				<li>不会重新读取检测引擎主配置（修改主配置仍需重启检测引擎）。</li>
				<li>若与重启或其他操作存在依赖冲突，保存面板会如实提示。</li>
			</ul>
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button type="button" class="btn btn-md btn-secondary" onclick={closeDialog}>
					取消
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					onclick={confirmReload}
					disabled={controlsDisabled}
				>
					确认重载
				</button>
			</div>
		</div>
	</div>
{/if}
