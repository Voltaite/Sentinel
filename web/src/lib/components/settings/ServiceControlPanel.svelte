<script lang="ts">
	import { onDestroy } from 'svelte';

	import {
		api,
		getServiceOperation,
		probeHealth,
		reloadSuricataRules,
		restartSentinel
	} from '$lib/api/client';
	import { sessionStore } from '$lib/auth/session';
	import { canAccessSettings } from '$lib/settings/model';
	import {
		SERVICE_POST_TIMEOUT_MS,
		degradedRestartMessage,
		describeServiceControlError,
		describeServiceControlPostError,
		formatOperationReason,
		pollOperation,
		pollRestartHealth,
		restartSuccessMessage,
		restartTimeoutMessage,
		serviceControlCancelledMessage
	} from '$lib/system/control';
	import { dialogFocus } from '$lib/ui/dialog';

	interface Props {
		disabled?: boolean;
		onBusyChange?: (busy: boolean) => void;
		onRefresh?: () => unknown;
	}

	let { disabled = false, onBusyChange, onRefresh }: Props = $props();

	type DialogKind = 'restart' | 'reload';
	type RestartPhase =
		| { kind: 'idle' }
		| { kind: 'running' }
		| { kind: 'succeeded'; refreshed: boolean }
		| { kind: 'cancelled'; message: string }
		| { kind: 'degraded'; message: string }
		| { kind: 'failed'; message: string };
	type ReloadPhase =
		| { kind: 'idle' }
		| { kind: 'running' }
		| { kind: 'succeeded' }
		| { kind: 'cancelled'; message: string }
		| { kind: 'failed'; message: string };

	interface ActivePost {
		controller: AbortController;
		timedOut: boolean;
		cancelled: boolean;
	}

	let dialog = $state<DialogKind | null>(null);
	let dialogError = $state<string | null>(null);
	let submitting = $state(false);
	let restartPhase = $state<RestartPhase>({ kind: 'idle' });
	let reloadPhase = $state<ReloadPhase>({ kind: 'idle' });

	// Open mode's anonymous identity reports effective_role='admin'; keep the
	// same canAccessSettings gate as the settings page rather than special-casing it.
	let canManage = $derived(canAccessSettings($sessionStore.user));
	let actionBusy = $derived(
		submitting || restartPhase.kind === 'running' || reloadPhase.kind === 'running'
	);
	let controlsDisabled = $derived(!canManage || disabled || actionBusy);

	let alive = true;
	let runToken = 0;
	const controllers: AbortController[] = [];
	let activePost: ActivePost | null = null;
	let activePollController: AbortController | null = null;

	$effect(() => {
		onBusyChange?.(actionBusy);
	});

	function trackController(controller: AbortController): void {
		controllers.push(controller);
	}

	function releaseController(controller: AbortController): void {
		const index = controllers.indexOf(controller);
		if (index !== -1) controllers.splice(index, 1);
	}

	onDestroy(() => {
		alive = false;
		runToken += 1;
		if (activePost) {
			activePost.cancelled = true;
			activePost.controller.abort();
			activePost = null;
		}
		activePollController = null;
		for (const controller of controllers) controller.abort();
		controllers.length = 0;
		onBusyChange?.(false);
	});

	function abortActivePoll(): void {
		if (activePollController) {
			activePollController.abort();
			activePollController = null;
		}
	}

	function openDialog(kind: DialogKind): void {
		if (controlsDisabled) return;
		dialogError = null;
		dialog = kind;
	}

	function closeDialog(): void {
		if (submitting && activePost) {
			// The POST is still pending: abort it instead of pretending it was accepted.
			activePost.cancelled = true;
			activePost.controller.abort();
			return;
		}
		if (submitting) return;
		dialog = null;
		dialogError = null;
	}

	async function refreshPage(): Promise<boolean> {
		try {
			const result = await onRefresh?.();
			return result !== false;
		} catch {
			return false;
		}
	}

	async function postWithTimeout<T>(
		post: ActivePost,
		request: (signal: AbortSignal) => Promise<T>
	): Promise<T> {
		const timer = setTimeout(() => {
			post.timedOut = true;
			post.controller.abort();
		}, SERVICE_POST_TIMEOUT_MS);
		try {
			return await request(post.controller.signal);
		} finally {
			clearTimeout(timer);
		}
	}

	async function confirmRestart(): Promise<void> {
		if (controlsDisabled) return;
		const token = ++runToken;
		abortActivePoll();
		const post: ActivePost = { controller: new AbortController(), timedOut: false, cancelled: false };
		activePost = post;
		trackController(post.controller);
		submitting = true;
		dialogError = null;
		let accepted = false;
		try {
			const operation = await postWithTimeout(post, (signal) =>
				restartSentinel(api, { signal })
			);
			if (!alive || token !== runToken) return;
			if (post.cancelled) {
				dialog = null;
				dialogError = null;
				restartPhase = {
					kind: 'cancelled',
					message: serviceControlCancelledMessage('restart')
				};
				return;
			}
			accepted = true;
			if (activePost === post) activePost = null;
			releaseController(post.controller);
			submitting = false;
			dialog = null;
			restartPhase = { kind: 'running' };
			const controller = new AbortController();
			trackController(controller);
			activePollController = controller;
			const result = await pollRestartHealth({
				previousUptimeSeconds: operation.previous_uptime_seconds ?? 0,
				probe: (probeSignal) => probeHealth(api, { signal: probeSignal }),
				signal: controller.signal
			});
			releaseController(controller);
			if (activePollController === controller) activePollController = null;
			if (!alive || token !== runToken || result.outcome === 'cancelled') return;
			if (result.outcome === 'restarted') {
				const refreshed = await refreshPage();
				if (!alive || token !== runToken) return;
				restartPhase = { kind: 'succeeded', refreshed };
			} else if (result.outcome === 'degraded') {
				const refreshed = await refreshPage();
				if (!alive || token !== runToken) return;
				const message = degradedRestartMessage(result.health);
				restartPhase = {
					kind: 'degraded',
					message: refreshed ? message : `${message} 刷新设置数据也失败，请稍后手动刷新。`
				};
			} else {
				restartPhase = { kind: 'failed', message: restartTimeoutMessage(result.elapsedSeconds) };
			}
		} catch (error) {
			if (!alive || token !== runToken) return;
			if (!accepted) {
				if (post.cancelled) {
					dialog = null;
					dialogError = null;
					restartPhase = {
						kind: 'cancelled',
						message: serviceControlCancelledMessage('restart')
					};
				} else {
					const message = describeServiceControlPostError(error, {
						timedOut: post.timedOut,
						cancelled: post.cancelled
					});
					if (dialog) {
						dialogError = message;
					} else {
						restartPhase = { kind: 'failed', message: `重启操作未完成：${message}` };
					}
				}
			} else {
				const message = describeServiceControlError(error);
				if (dialog) {
					dialogError = message;
				} else {
					restartPhase = { kind: 'failed', message: `重启操作未完成：${message}` };
				}
			}
		} finally {
			if (activePost === post) activePost = null;
			releaseController(post.controller);
			if (alive && token === runToken) submitting = false;
		}
	}

	async function confirmReload(): Promise<void> {
		if (controlsDisabled) return;
		const token = ++runToken;
		abortActivePoll();
		const post: ActivePost = { controller: new AbortController(), timedOut: false, cancelled: false };
		activePost = post;
		trackController(post.controller);
		submitting = true;
		dialogError = null;
		let accepted = false;
		try {
			const operation = await postWithTimeout(post, (signal) =>
				reloadSuricataRules(api, { signal })
			);
			if (!alive || token !== runToken) return;
			if (post.cancelled) {
				dialog = null;
				dialogError = null;
				reloadPhase = {
					kind: 'cancelled',
					message: serviceControlCancelledMessage('reload')
				};
				return;
			}
			accepted = true;
			if (activePost === post) activePost = null;
			releaseController(post.controller);
			submitting = false;
			dialog = null;
			if (operation.status === 'succeeded') {
				reloadPhase = { kind: 'succeeded' };
				return;
			}
			if (operation.status === 'failed') {
				reloadPhase = {
					kind: 'failed',
					message: `Suricata 规则重载失败：${formatOperationReason(operation.message)}`
				};
				return;
			}
			reloadPhase = { kind: 'running' };
			const controller = new AbortController();
			trackController(controller);
			activePollController = controller;
			const result = await pollOperation({
				id: operation.id,
				fetchOperation: (id, signal) => getServiceOperation(id, api, { signal }),
				signal: controller.signal
			});
			releaseController(controller);
			if (activePollController === controller) activePollController = null;
			if (!alive || token !== runToken || result.outcome === 'cancelled') return;
			switch (result.outcome) {
				case 'succeeded':
					reloadPhase = { kind: 'succeeded' };
					break;
				case 'failed':
					reloadPhase = {
						kind: 'failed',
						message: `Suricata 规则重载失败：${formatOperationReason(result.message)}`
					};
					break;
				case 'not_found':
					reloadPhase = {
						kind: 'failed',
						message:
							'操作记录不存在（服务可能已重启或记录已过期）。请稍后通过规则状态确认 Suricata 是否已重载。'
					};
					break;
				case 'error':
					reloadPhase = { kind: 'failed', message: describeServiceControlError(result.error) };
					break;
				case 'timeout':
					reloadPhase = {
						kind: 'failed',
						message: `等待 Suricata 规则重载结果超时（约 ${Math.max(1, Math.round(result.elapsedSeconds))} 秒）。请稍后查看规则状态或日志确认，必要时重新操作。`
					};
					break;
				default:
					return;
			}
		} catch (error) {
			if (!alive || token !== runToken) return;
			if (!accepted) {
				if (post.cancelled) {
					dialog = null;
					dialogError = null;
					reloadPhase = {
						kind: 'cancelled',
						message: serviceControlCancelledMessage('reload')
					};
				} else {
					const message = describeServiceControlPostError(error, {
						timedOut: post.timedOut,
						cancelled: post.cancelled
					});
					if (dialog) {
						dialogError = message;
					} else {
						reloadPhase = { kind: 'failed', message: `重载操作未完成：${message}` };
					}
				}
			} else {
				const message = describeServiceControlError(error);
				if (dialog) {
					dialogError = message;
				} else {
					reloadPhase = { kind: 'failed', message: `重载操作未完成：${message}` };
				}
			}
		} finally {
			if (activePost === post) activePost = null;
			releaseController(post.controller);
			if (alive && token === runToken) submitting = false;
		}
	}
</script>

{#if canManage}
	<section
		class="panel min-w-0 p-3"
		data-testid="service-control-panel"
		aria-labelledby="service-control-title"
		aria-busy={actionBusy}
	>
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 id="service-control-title" class="text-[13px] leading-[18px] font-semibold text-ink">
					服务控制
				</h2>
				<p class="mt-0.5 break-words text-[12px] leading-snug text-ink-3">
					重启 Sentinel 服务，或让 Suricata 重新加载当前规则集（仅管理员可操作）。
				</p>
			</div>
			<div class="flex min-w-0 flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-md bg-danger text-on-primary hover:bg-sev1"
					data-testid="restart-sentinel-button"
					onclick={() => openDialog('restart')}
					disabled={controlsDisabled}
				>
					重启 Sentinel 服务
				</button>
				<button
					type="button"
					class="btn btn-md btn-secondary"
					data-testid="reload-suricata-button"
					onclick={() => openDialog('reload')}
					disabled={controlsDisabled}
				>
					重载 Suricata 规则
				</button>
			</div>
		</header>

		{#if restartPhase.kind !== 'idle'}
			<div class="mt-2 min-w-0">
				{#if restartPhase.kind === 'running'}
					<p
						class="rounded-sm border border-line border-l-[3px] border-l-primary bg-sunken px-3 py-2 text-[12px] leading-snug break-words text-ink-2 [overflow-wrap:anywhere]"
						role="status"
					>
						正在重启 Sentinel 服务并等待服务恢复…（通常数秒，最长可能接近 90 秒或更久；期间 WebUI/API 请求可能失败）
					</p>
				{:else if restartPhase.kind === 'succeeded'}
					<p
						class="rounded-sm border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] leading-snug break-words text-ok [overflow-wrap:anywhere]"
						role="status"
					>
						{restartSuccessMessage(restartPhase.refreshed)}
					</p>
				{:else if restartPhase.kind === 'cancelled'}
					<p
						class="rounded-sm border border-line border-l-[3px] border-l-line-strong bg-sunken px-3 py-2 text-[12px] leading-snug break-words text-ink-2 [overflow-wrap:anywhere]"
						role="status"
					>
						{restartPhase.message}
					</p>
				{:else if restartPhase.kind === 'degraded'}
					<p
						class="rounded-sm border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-2 text-[12px] leading-snug break-words text-warn [overflow-wrap:anywhere]"
						role="alert"
					>
						{restartPhase.message}
					</p>
				{:else}
					<p
						class="rounded-sm border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] leading-snug break-words text-danger [overflow-wrap:anywhere]"
						role="alert"
					>
						{restartPhase.message}
					</p>
				{/if}
			</div>
		{/if}

		{#if reloadPhase.kind !== 'idle'}
			<div class="mt-2 min-w-0">
				{#if reloadPhase.kind === 'running'}
					<p
						class="rounded-sm border border-line border-l-[3px] border-l-primary bg-sunken px-3 py-2 text-[12px] leading-snug break-words text-ink-2 [overflow-wrap:anywhere]"
						role="status"
					>
						正在重载 Suricata 规则，等待结果…（抓包不会中断）
					</p>
				{:else if reloadPhase.kind === 'succeeded'}
					<p
						class="rounded-sm border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-3 py-2 text-[12px] leading-snug break-words text-ok [overflow-wrap:anywhere]"
						role="status"
					>
						Suricata 规则已重载。
					</p>
				{:else if reloadPhase.kind === 'cancelled'}
					<p
						class="rounded-sm border border-line border-l-[3px] border-l-line-strong bg-sunken px-3 py-2 text-[12px] leading-snug break-words text-ink-2 [overflow-wrap:anywhere]"
						role="status"
					>
						{reloadPhase.message}
					</p>
				{:else}
					<p
						class="rounded-sm border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] leading-snug break-words text-danger [overflow-wrap:anywhere]"
						role="alert"
					>
						{reloadPhase.message}
					</p>
				{/if}
			</div>
		{/if}
	</section>
{/if}

{#if canManage && dialog === 'restart'}
	<div
		class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
		role="alertdialog"
		aria-modal="true"
		aria-label="确认重启 Sentinel 服务"
		use:dialogFocus={{ onCancel: () => closeDialog() }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重启 Sentinel 服务</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				重启期间 WebUI 与 API 会短暂中断（通常数秒，最长可能接近 90 秒或更久），当前页面操作可能失败。
			</p>
			<ul class="mt-2 list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-ink-2">
				<li>Suricata 继续抓包；配置、规则与数据不变。</li>
				<li>已应用并标记「待重启」的设置会在服务恢复后生效。</li>
				<li>不会重新加载 Suricata 主配置（如需重读主配置仍需重启 Suricata）。</li>
			</ul>
			{#if dialogError}
				<p
					class="mt-3 break-words rounded-sm border border-danger-line bg-danger-bg px-2.5 py-2 text-[12px] text-danger [overflow-wrap:anywhere]"
					role="alert"
				>
					{dialogError}
				</p>
			{/if}
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button type="button" class="btn btn-md btn-secondary" onclick={closeDialog}>
					{submitting ? '取消等待' : '取消'}
				</button>
				<button
					type="button"
					class="btn btn-md bg-danger text-on-primary hover:bg-sev1"
					onclick={() => void confirmRestart()}
					disabled={submitting}
				>
					{submitting ? '提交中…' : '确认重启'}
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
		aria-label="确认重载 Suricata 规则"
		use:dialogFocus={{ onCancel: () => closeDialog() }}
	>
		<div class="dialog-panel w-full max-w-[480px] min-w-0 p-4">
			<h3 class="text-[15px] leading-snug font-semibold text-ink">确认重载 Suricata 规则</h3>
			<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
				让 Suricata 重新加载当前规则集：
			</p>
			<ul class="mt-2 list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-ink-2">
				<li>不中断抓包，也不重启 Sentinel 服务。</li>
				<li>不会重新读取 Suricata 主配置（修改主配置仍需重启 Suricata）。</li>
			</ul>
			{#if dialogError}
				<p
					class="mt-3 break-words rounded-sm border border-danger-line bg-danger-bg px-2.5 py-2 text-[12px] text-danger [overflow-wrap:anywhere]"
					role="alert"
				>
					{dialogError}
				</p>
			{/if}
			<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
				<button type="button" class="btn btn-md btn-secondary" onclick={closeDialog}>
					{submitting ? '取消等待' : '取消'}
				</button>
				<button
					type="button"
					class="btn btn-md btn-primary"
					onclick={() => void confirmReload()}
					disabled={submitting}
				>
					{submitting ? '提交中…' : '确认重载'}
				</button>
			</div>
		</div>
	</div>
{/if}
