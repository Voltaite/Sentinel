<script lang="ts">
	import { onMount } from 'svelte';
	import { afterNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import '../app.css';
	import { sanitizeRedirect } from '$lib/auth/login';
	import { restoreSession, sessionStore } from '$lib/auth/session';
	import AppShell from '$lib/components/AppShell.svelte';
	import {
		initPrintTheme,
		initTheme,
		syncThemeFromStorage,
		THEME_STORAGE_KEY
	} from '$lib/theme/theme';

	let { children } = $props();

	let pathname = $derived(page.url.pathname);
	let status = $derived($sessionStore.status);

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
			<p class="text-sm font-medium text-ink">无法连接后端</p>
			<p class="mt-1 break-words text-xs text-ink-3">
				{$sessionStore.error ?? '请检查 sentinel serve 是否在运行。'}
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
