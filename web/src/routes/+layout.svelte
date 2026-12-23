<script lang="ts">
	import { onMount } from 'svelte';
	import { afterNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import '../app.css';
	import { sanitizeRedirect } from '$lib/auth/login';
	import { restoreSession, sessionStore } from '$lib/auth/session';
	import AppFooter from '$lib/components/AppFooter.svelte';
	import AppShell from '$lib/components/AppShell.svelte';
	import ThemeToggle from '$lib/components/ThemeToggle.svelte';
	import {
		initPrintTheme,
		initTheme,
		syncThemeFromStorage,
		THEME_STORAGE_KEY
	} from '$lib/theme/theme';

	let { children } = $props();

	let pathname = $derived(page.url.pathname);
	let status = $derived($sessionStore.status);
	// Reading query parameters during prerender throws in SvelteKit; resolve
	// redirectTo in a client-only effect so static /about output stays valid.
	let redirectTarget = $state('');
	$effect(() => {
		const raw = page.url.searchParams.get('redirectTo');
		redirectTarget = raw ? sanitizeRedirect(raw, '') : '';
	});


	onMount(() => {
		initTheme();
		const cleanupPrint = initPrintTheme();
		const handleStorage = (event: StorageEvent) => {
			if (event.key === THEME_STORAGE_KEY) syncThemeFromStorage(event.newValue);
		};
		window.addEventListener('storage', handleStorage);
		void restoreSession();
		return () => {
			cleanupPrint();
			window.removeEventListener('storage', handleStorage);
		};
	});

	// Revalidate the session when the route path changes (not on the initial
	// mount, which onMount already handles, and not on query-only filter
	// updates that use goto with replaceState on /alerts or /dashboard).
	afterNavigate(({ from, to }) => {
		if (from && to && from.url.pathname !== to.url.pathname) void restoreSession();
	});

	function navigate(target: string): void {
		const href = resolve(target as '/alerts');
		void goto(href, { replaceState: true }).catch(() => {
			// A failed client-side navigation is not an authentication failure.
		});
	}

	$effect(() => {
		if (pathname === '/') {
			navigate('/dashboard');
			return;
		}
		if (pathname === '/login') {
			if (status === 'authenticated') {
				navigate(sanitizeRedirect(page.url.searchParams.get('redirectTo')));
			}
			return;
		}
		if (pathname === '/about') return;
		if (status === 'anonymous') {
			const target = pathname + page.url.search;
			navigate(`/login?redirectTo=${encodeURIComponent(target)}`);
		}
	});
</script>

{#if pathname === '/login'}
	{#if status === 'authenticated'}
		<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
			已登录，正在进入系统…
		</div>
	{:else if status === 'loading'}
		<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
			正在检查登录状态…
		</div>
	{:else}
		{@render children()}
	{/if}
{:else if pathname === '/about'}
	{#if status === 'authenticated'}
		<AppShell>
			{@render children()}
		</AppShell>
	{:else}
		<div class="flex min-h-screen flex-col bg-canvas text-ink">
			<a
				href="#main-content"
				class="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-2 focus:z-50 focus:rounded-none focus:border focus:border-topbar-field-line focus:bg-topbar-field focus:px-3 focus:py-1.5 focus:text-[13px] focus:font-medium focus:text-topbar-ink focus-visible:outline-topbar-accent"
			>
				跳到主要内容
			</a>
			<header class="border-b border-line bg-surface px-3 py-2 sm:px-4">
				<div class="flex min-h-10 flex-wrap items-center justify-between gap-2">
					<!-- eslint-disable svelte/no-navigation-without-resolve -->
					<a
						href={redirectTarget
							? `${resolve('/login')}?redirectTo=${encodeURIComponent(redirectTarget)}`
							: resolve('/login')}
						class="min-w-0 text-[13px] font-semibold tracking-[0.08em] text-ink"
					>
						Sentinel
					</a>
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
					<div class="flex shrink-0 items-center gap-2">
						<ThemeToggle />
						{#if status !== 'loading'}
							<!-- eslint-disable svelte/no-navigation-without-resolve -->
							<a
								class="btn btn-secondary btn-sm"
								href={redirectTarget
									? `${resolve('/login')}?redirectTo=${encodeURIComponent(redirectTarget)}`
									: resolve('/login')}>登录</a
							>
							<!-- eslint-enable svelte/no-navigation-without-resolve -->
						{/if}
					</div>
				</div>
			</header>
			<main
				id="main-content"
				tabindex="-1"
				class="mx-auto w-full min-w-0 max-w-[1600px] flex-1 p-3 sm:p-4 lg:p-6"
			>
				{@render children()}
			</main>
			<AppFooter />
		</div>
	{/if}
{:else if pathname === '/screen'}
	{#if status === 'authenticated'}
		{@render children()}
	{:else if status === 'loading'}
		<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
			正在检查登录状态…
		</div>
	{:else if status === 'anonymous'}
		<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
			未登录，正在跳转到登录页…
		</div>
	{:else}
		<div class="flex min-h-screen items-center justify-center bg-canvas px-4">
			<div class="panel w-full max-w-md p-5">
				<p class="text-sm font-medium text-ink">无法连接服务</p>
				<p class="mt-1 break-words text-xs text-ink-3">
					{$sessionStore.error ?? '请确认服务已启动，或联系管理员。'}
				</p>
				<button
					type="button"
					class="btn btn-primary btn-md mt-4"
					onclick={() => void restoreSession()}
				>
					重试
				</button>
			</div>
		</div>
	{/if}
{:else if status === 'loading'}
	<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
		正在检查登录状态…
	</div>
{:else if status === 'authenticated'}
	<AppShell>
		{@render children()}
	</AppShell>
{:else if status === 'anonymous'}
	<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
		未登录，正在跳转到登录页…
	</div>
{:else}
	<div class="flex min-h-screen items-center justify-center bg-canvas px-4">
		<div class="panel w-full max-w-md p-5">
			<p class="text-sm font-medium text-ink">无法连接服务</p>
			<p class="mt-1 break-words text-xs text-ink-3">
				{$sessionStore.error ?? '请确认服务已启动，或联系管理员。'}
			</p>
			<button
				type="button"
				class="btn btn-primary btn-md mt-4"
				onclick={() => void restoreSession()}
			>
				重试
			</button>
		</div>
	</div>
{/if}
