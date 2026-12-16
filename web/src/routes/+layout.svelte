<script lang="ts">
	import { onMount } from 'svelte';
	import { afterNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import '../app.css';
	import { sanitizeRedirect } from '$lib/auth/login';
	import { restoreSession, sessionStore } from '$lib/auth/session';
	import AppShell from '$lib/components/AppShell.svelte';

	let { children } = $props();

	let pathname = $derived(page.url.pathname);
	let status = $derived($sessionStore.status);

	onMount(() => {
		void restoreSession();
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
			navigate('/alerts');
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
		<div class="flex min-h-screen items-center justify-center bg-slate-100 px-4 text-sm text-slate-500">
			已登录，正在进入系统…
		</div>
	{:else if status === 'loading'}
		<div class="flex min-h-screen items-center justify-center bg-slate-100 px-4 text-sm text-slate-500">
			正在检查登录状态…
		</div>
	{:else}
		{@render children()}
	{/if}
{:else if status === 'loading'}
	<div class="flex min-h-screen items-center justify-center bg-slate-100 px-4 text-sm text-slate-500">
		正在检查登录状态…
	</div>
{:else if status === 'authenticated'}
	<AppShell>
		{@render children()}
	</AppShell>
{:else if status === 'anonymous'}
	<div class="flex min-h-screen items-center justify-center bg-slate-100 px-4 text-sm text-slate-500">
		未登录，正在跳转到登录页…
	</div>
{:else}
	<div class="flex min-h-screen items-center justify-center bg-slate-100 px-4">
		<div class="w-full max-w-md rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
			<p class="text-sm font-medium text-slate-800">无法连接后端</p>
			<p class="mt-1 break-words text-xs text-slate-500">
				{$sessionStore.error ?? '请检查 sentinel serve 是否在运行。'}
			</p>
			<button
				type="button"
				class="mt-4 rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-700"
				onclick={() => void restoreSession()}
			>
				重试
			</button>
		</div>
	</div>
{/if}
