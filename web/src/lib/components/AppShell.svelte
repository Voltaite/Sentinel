<script lang="ts">
	import { onDestroy, onMount, tick, untrack } from 'svelte';
	import { afterNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import type { Role } from '$lib/api/client';
	import { authErrorMessage } from '$lib/auth/login';
	import { logoutSession, sessionStore } from '$lib/auth/session';
	import { isNavActive, navItems, type NavHref } from '$lib/nav';
	import {
		pendingCount,
		pendingState,
		resetForLogout,
		setOwner,
		setPanelOpen,
		startPendingRuntime
	} from '$lib/pending/queue.svelte';
	import { parseSearchQuery } from '$lib/traffic/search';
	import { dialogFocus } from '$lib/ui/dialog';
	import AppFooter from './AppFooter.svelte';
	import SaveButton from './save/SaveButton.svelte';
	import SavePanel from './save/SavePanel.svelte';
	import ThemeToggle from './ThemeToggle.svelte';

	let { children } = $props();

	let loggingOut = $state(false);
	let logoutError = $state<string | null>(null);
	let logoutErrorDetail = $state<string | null>(null);
	let logoutConfirmOpen = $state(false);
	let logoutBusyOpen = $state(false);
	let stopPendingRuntime: (() => void) | null = null;

	onMount(() => {
		stopPendingRuntime = startPendingRuntime();
	});

	onDestroy(() => {
		stopPendingRuntime?.();
		stopPendingRuntime = null;
	});

	$effect(() => {
		const user = $sessionStore.user;
		if (!user || !user.username) return;
		const owner = user.username;
		untrack(() => {
			if (pendingState.owner !== owner) setOwner(owner);
		});
	});
	let searchInput = $state('');
	let searchError = $state<string | null>(null);
	let searching = $state(false);
	let searchOpen = $state(false);
	let searchTrigger: HTMLButtonElement | undefined = $state();
	let searchPanel: HTMLDivElement | undefined = $state();
	let searchInputEl: HTMLInputElement | undefined = $state();
	// Single-row sticky header: measure it live so the skip-link scroll margin
	// always clears the real header height.
	let headerHeight = $state(0);

	const navIcons: Record<NavHref, string> = {
		'/alerts': 'M1.5 8h3l1.8-4.5L9 12.5 10.8 8h3.7',
		'/dashboard': 'M2 14V2M2 14h12M5 12V8M8 12V4M11 12V6.5M14 12V3',
		'/flows': 'M2 5h9M8.5 2.5 11 5 8.5 7.5M14 11H5M7.5 8.5 5 11l2.5 2.5',
		'/events': 'M5 4h9M5 8h9M5 12h9M2 4h1M2 8h1M2 12h1',
		'/rules':
			'M5.5 2.5C4 2.5 4.2 4 4.2 5c0 1.2-.6 2.2-2.2 3 1.6.8 2.2 1.8 2.2 3 0 1-.2 2.5 1.3 2.5M10.5 2.5C12 2.5 11.8 4 11.8 5c0 1.2.6 2.2 2.2 3-1.6.8-2.2 1.8-2.2 3 0 1 .2 2.5-1.3 2.5',
		'/assets': 'M2 4.8 8 2l6 2.8v6.8L8 14.5 2 11.6zM2 4.8 8 7.6l6-2.8M8 7.6v6.9',
		'/tracking':
			'M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0M5.5 8a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M8 1v2.5M8 12.5V15M1 8h2.5M12.5 8H15',
		'/sensor': 'M1 8h2l1.5-4 2.5 8 2-6 1.5 2h4.5',
		'/settings': 'M2 5h12M2 11h12M5.5 3v4M10.5 9v4'
	};

	function handleSearchSubmit(event: SubmitEvent): void {
		event.preventDefault();
		const parsed = parseSearchQuery(searchInput);
		if (!parsed.ok) {
			searchError = parsed.error;
			return;
		}
		searchError = null;
		searching = true;
		const base = parsed.destination.page === 'flows' ? resolve('/flows') : resolve('/events');
		const query = parsed.destination.params.toString();
		const target = `${base}${query ? `?${query}` : ''}`;
		// The route path is resolved above; only the query string is dynamic.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target)
			.then(() => {
				searchOpen = false;
				searchTrigger?.focus();
			})
			.catch(() => {
				if (searchOpen) searchError = '页面跳转失败，请重试';
			})
			.finally(() => {
				searching = false;
			});
	}

	async function toggleSearch(): Promise<void> {
		if (searchOpen) {
			closeSearch(true);
			return;
		}
		setPanelOpen(false);
		searchOpen = true;
		searchError = null;
		await tick();
		searchInputEl?.focus();
		searchInputEl?.select();
	}

	function closeSearch(returnFocus: boolean): void {
		searchOpen = false;
		searchError = null;
		if (returnFocus) searchTrigger?.focus();
	}

	afterNavigate(() => {
		if (searchOpen) closeSearch(false);
	});

	function handleSearchPointerDown(event: PointerEvent): void {
		const target = event.target;
		if (!(target instanceof Node)) return;
		if (searchPanel?.contains(target)) return;
		if (searchTrigger?.contains(target)) return;
		closeSearch(false);
	}

	function handleSearchKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Escape' || !searchOpen) return;
		if (event.isComposing || event.defaultPrevented) return;
		const active = document.activeElement;
		const focusInsidePanel = active instanceof Node && (searchPanel?.contains(active) ?? false);
		const focusOnTrigger = active === searchTrigger;
		if (focusInsidePanel || focusOnTrigger) {
			event.preventDefault();
			event.stopPropagation();
			closeSearch(true);
			return;
		}
		// Focus is elsewhere: collapse the overlay without claiming Escape, so
		// alerts/drawers/dialogs on the page still handle it.
		closeSearch(false);
	}

	$effect(() => {
		if (!searchOpen) return;
		document.addEventListener('pointerdown', handleSearchPointerDown, true);
		window.addEventListener('keydown', handleSearchKeydown, true);
		return () => {
			document.removeEventListener('pointerdown', handleSearchPointerDown, true);
			window.removeEventListener('keydown', handleSearchKeydown, true);
		};
	});

	const roleLabels: Record<Role, string> = {
		admin: '管理员',
		analyst: '分析员',
		viewer: '只读'
	};

	function saveBusy(): boolean {
		return (
			pendingState.saveState === 'saving' ||
			pendingState.saveState === 'applying' ||
			pendingState.saveState === 'restarting'
		);
	}

	function requestLogout(): void {
		if (loggingOut) return;
		if (saveBusy() || pendingState.restartCheckInFlight) {
			logoutBusyOpen = true;
			return;
		}
		if (pendingCount() > 0) {
			logoutConfirmOpen = true;
			return;
		}
		resetForLogout();
		void handleLogout();
	}

	function closeLogoutBusy(): void {
		logoutBusyOpen = false;
	}

	function cancelLogoutDiscard(): void {
		logoutConfirmOpen = false;
	}

	function confirmLogoutDiscard(): void {
		logoutConfirmOpen = false;
		resetForLogout();
		void handleLogout();
	}

	async function handleLogout(): Promise<void> {
		if (loggingOut) return;
		loggingOut = true;
		logoutError = null;
		logoutErrorDetail = null;
		try {
			await logoutSession();
			// On success the session store becomes anonymous and the root
			// layout guard navigates to /login, except on the public /about
			// route where the anonymous frame stays in place.
		} catch (error) {
			logoutError = '退出失败，请重试';
			logoutErrorDetail = authErrorMessage(error, '退出失败，请稍后重试');
		} finally {
			loggingOut = false;
		}
	}
</script>

<div class="flex min-h-screen flex-col bg-canvas text-ink">
	<a
		href="#main-content"
		class="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-2 focus:z-50 focus:rounded-none focus:border focus:border-topbar-field-line focus:bg-topbar-field focus:px-3 focus:py-1.5 focus:text-[13px] focus:font-medium focus:text-topbar-ink focus-visible:outline-topbar-accent"
	>
		跳到主要内容
	</a>

	<header
		class="sticky top-0 z-30 border-b border-topbar-line bg-topbar"
		bind:clientHeight={headerHeight}
	>
		<div class="flex min-h-14 items-center gap-1.5 px-2 sm:gap-3 sm:px-4">
			<a
				href={resolve('/dashboard')}
				aria-label="SENTINEL 总览"
				class="hidden shrink-0 items-center gap-2 rounded-none text-topbar-ink focus-visible:outline-topbar-accent sm:flex"
			>
				<svg
					viewBox="0 0 30 30"
					width="30"
					height="30"
					aria-hidden="true"
					focusable="false"
					class="shrink-0"
				>
					<rect width="30" height="30" fill="var(--color-brand)" />
					<path
						d="M21 8H9v5h12v4H9v5h12"
						fill="none"
						stroke="var(--color-brand-ink)"
						stroke-width="2.5"
					/>
				</svg>
				<span class="hidden flex-col leading-tight md:flex">
					<span class="text-[13px] font-semibold tracking-[0.08em] text-topbar-ink">SENTINEL</span>
					<span class="hidden text-[11px] text-topbar-muted wide:block">被动网络安全监测 · 监听台</span>
				</span>
			</a>

			<nav
				class="flex h-14 min-w-0 flex-1 items-stretch gap-1 overflow-x-auto"
				aria-label="主导航"
			>
				{#each navItems as item (item.href)}
					{@const active = isNavActive(page.url.pathname, item.href)}
					<a
						href={resolve(item.href)}
						aria-current={active ? 'page' : undefined}
						class="flex shrink-0 items-center gap-1.5 border-b-2 px-2 text-[13px] whitespace-nowrap transition-colors focus-visible:outline-topbar-accent focus-visible:-outline-offset-2 sm:px-2.5 {active
							? 'border-topbar-accent bg-topbar-line/40 font-semibold text-topbar-ink'
							: 'border-transparent text-topbar-muted hover:bg-topbar-line/30 hover:text-topbar-ink'}"
					>
						<svg
							width="16"
							height="16"
							viewBox="0 0 16 16"
							fill="none"
							stroke="currentColor"
							stroke-width="1.5"
							stroke-linecap="square"
							stroke-linejoin="miter"
							aria-hidden="true"
							focusable="false"
							class="hidden h-4 w-4 shrink-0 wide:block"
						>
							<path d={navIcons[item.href]} />
						</svg>
						<span>{item.label}</span>
						{#if item.pending}
							<span
								class="rounded-none border border-topbar-line bg-topbar-field px-1.5 py-0.5 text-[11px] leading-none text-topbar-muted"
							>
								建设中
							</span>
						{/if}
					</a>
				{/each}
			</nav>

			<div class="flex shrink-0 items-center gap-1 sm:gap-2">
				<button
					type="button"
					bind:this={searchTrigger}
					class="inline-flex h-8 w-8 shrink-0 items-center justify-center border bg-topbar-field text-topbar-ink hover:border-topbar-accent hover:bg-topbar-line/40 focus-visible:outline-topbar-accent {searchOpen
						? 'border-topbar-accent bg-topbar-line/40'
						: 'border-topbar-field-line'}"
					aria-label="统一检索"
					title="统一检索"
					aria-expanded={searchOpen}
					aria-controls={searchOpen ? 'global-search-panel' : undefined}
					onclick={() => void toggleSearch()}
				>
					<svg
						width="16"
						height="16"
						viewBox="0 0 16 16"
						fill="none"
						stroke="currentColor"
						stroke-width="1.5"
						stroke-linecap="square"
						stroke-linejoin="miter"
						aria-hidden="true"
						focusable="false"
						class="h-4 w-4 shrink-0"
					>
						<circle cx="7" cy="7" r="4.5" />
						<path d="m10.5 10.5 4 4" />
					</svg>
				</button>
				<ThemeToggle variant="topbar" />
				<SaveButton />
				{#if $sessionStore.user}
					{#if $sessionStore.user.auth === 'anonymous'}
						<span class="badge border-topbar-line bg-transparent text-topbar-muted">
							开放模式 · 匿名
						</span>
					{:else}
						<span
							class="hidden max-w-24 truncate text-xs font-medium text-topbar-ink sm:inline xl:max-w-32"
						>
							{$sessionStore.user.username}
						</span>
						<span class="badge border-topbar-line bg-topbar-line/40 text-topbar-ink">
							{roleLabels[$sessionStore.user.effective_role]}
						</span>
						{#if $sessionStore.user.effective_role !== $sessionStore.user.role}
							<span class="hidden text-[11px] text-topbar-muted wide:inline">
								账号角色 {roleLabels[$sessionStore.user.role]}
							</span>
						{/if}
						<button
							type="button"
							class="btn btn-ghost btn-sm px-2 text-topbar-muted hover:bg-topbar-line/40 hover:text-topbar-ink focus-visible:outline-topbar-accent"
							onclick={requestLogout}
							disabled={loggingOut}
						>
							{loggingOut ? '退出中…' : '退出登录'}
						</button>
					{/if}
				{/if}
			</div>
		</div>

		{#if searchOpen}
			<div
				class="absolute inset-x-2 top-full z-40 mt-1 border border-topbar-field-line bg-topbar p-2 sm:inset-x-auto sm:right-4 sm:w-[28rem] sm:p-2.5"
				bind:this={searchPanel}
			>
				<form
					id="global-search-panel"
					role="search"
					aria-label="统一检索"
					class="flex flex-col gap-2"
					onsubmit={handleSearchSubmit}
				>
					<div class="flex items-center gap-1.5">
						<label class="sr-only" for="global-search">统一检索</label>
						<input
							bind:this={searchInputEl}
							id="global-search"
							type="search"
							class="h-9 min-w-0 flex-1 rounded-none border border-topbar-field-line bg-topbar-field px-2 text-[13px] text-topbar-ink placeholder:text-topbar-muted focus:border-topbar-accent focus-visible:border-topbar-accent focus-visible:outline-topbar-accent"
							placeholder="统一检索：IP / 端口 / 域名 / IP 端口 / IP>端口 / IP:端口"
							title="支持 IP、端口、域名、IP 端口、IP>端口（如 10.0.0.1>443）、IP:端口（如 10.0.0.1:443）"
							autocomplete="off"
							value={searchInput}
							oninput={(event) => {
								searchInput = event.currentTarget.value;
								if (searchError) searchError = null;
							}}
						/>
						<button
							type="submit"
							class="btn btn-primary btn-md shrink-0 focus-visible:outline-topbar-accent"
							disabled={searching}
						>
							{searching ? '跳转中…' : '检索'}
						</button>
						<button
							type="button"
							class="inline-flex h-8 w-8 shrink-0 items-center justify-center border border-topbar-field-line bg-topbar-field text-topbar-ink hover:border-topbar-accent hover:bg-topbar-line/40 focus-visible:outline-topbar-accent"
							aria-label="关闭检索"
							title="关闭检索"
							onclick={() => closeSearch(true)}
						>
							<svg
								width="14"
								height="14"
								viewBox="0 0 16 16"
								fill="none"
								stroke="currentColor"
								stroke-width="1.5"
								stroke-linecap="square"
								aria-hidden="true"
								focusable="false"
								class="h-3.5 w-3.5 shrink-0"
							>
								<path d="m3.5 3.5 9 9M12.5 3.5l-9 9" />
							</svg>
						</button>
					</div>
					{#if searchError}
						<div
							class="flex flex-wrap items-center justify-between gap-2 border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-1.5 text-[12px] text-warn"
							role="alert"
						>
							<span class="min-w-0 break-words">{searchError}</span>
							<button
								type="button"
								class="btn btn-sm btn-ghost shrink-0"
								onclick={() => (searchError = null)}
							>
								关闭
							</button>
						</div>
					{/if}
				</form>
			</div>
		{/if}
		<SavePanel />
	</header>

	{#if logoutConfirmOpen}
		<div
			class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
			role="alertdialog"
			aria-modal="true"
			aria-label="确认退出登录"
			data-testid="logout-discard-dialog"
			use:dialogFocus={{ onCancel: cancelLogoutDiscard }}
		>
			<div class="dialog-panel w-full max-w-[440px] min-w-0 p-4">
				<h3 class="text-[15px] leading-snug font-semibold text-ink">确认退出登录</h3>
				<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
					有 {pendingCount()} 项未保存更改，退出登录后将丢弃这些更改。
				</p>
				<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						data-testid="logout-cancel"
						onclick={cancelLogoutDiscard}
					>
						取消
					</button>
					<button
						type="button"
						class="btn btn-md btn-danger-solid"
						data-testid="logout-confirm"
						onclick={confirmLogoutDiscard}
					>
						确认退出并丢弃
					</button>
				</div>
			</div>
		</div>
	{/if}

	{#if logoutBusyOpen}
		<div
			class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
			role="alertdialog"
			aria-modal="true"
			aria-label="保存进行中"
			data-testid="logout-busy-dialog"
			use:dialogFocus={{ onCancel: closeLogoutBusy }}
		>
			<div class="dialog-panel w-full max-w-[440px] min-w-0 p-4">
				<h3 class="text-[15px] leading-snug font-semibold text-ink">保存进行中</h3>
				<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
					保存进行中，请等待保存完成后再退出登录。关闭页面可能中断保存。
				</p>
				{#if pendingState.restartCheckInFlight}
					<p class="mt-1 break-words text-[13px] leading-relaxed text-ink-2">
						正在检查服务恢复，请稍候。
					</p>
				{/if}
				<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						data-testid="logout-busy-close"
						onclick={closeLogoutBusy}
					>
						知道了
					</button>
				</div>
			</div>
		</div>
	{/if}

	{#if logoutError}
		<div
			class="border-b border-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-1.5 text-[12px] text-danger sm:px-4"
			role="alert"
		>
			<span class="font-medium">{logoutError}</span>
			{#if logoutErrorDetail}
				<span class="ml-1 text-danger">· {logoutErrorDetail}</span>
			{/if}
		</div>
	{/if}

	<main
		id="main-content"
		tabindex="-1"
		class="mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-20 p-3 sm:p-4 lg:p-6"
		style={headerHeight > 0
			? `scroll-margin-top: ${Math.ceil(headerHeight) + 16}px`
			: undefined}
	>
		{@render children()}
	</main>
	<AppFooter />
</div>
