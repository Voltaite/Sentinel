<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import { describeApiError, type Role } from '$lib/api/client';
	import { logoutSession, sessionStore } from '$lib/auth/session';
	import { navItems, type NavHref } from '$lib/nav';
	import { parseSearchQuery } from '$lib/traffic/search';

	let { children } = $props();

	let loggingOut = $state(false);
	let logoutError = $state<string | null>(null);
	let logoutErrorDetail = $state<string | null>(null);
	let searchInput = $state('');
	let searchError = $state<string | null>(null);
	let searching = $state(false);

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
			.catch(() => {
				searchError = '页面跳转失败，请重试';
			})
			.finally(() => {
				searching = false;
			});
	}

	const roleLabels: Record<Role, string> = {
		admin: '管理员',
		analyst: '分析员',
		viewer: '只读'
	};

	function isActive(href: NavHref): boolean {
		const pathname = page.url.pathname;
		return pathname === href || pathname.startsWith(`${href}/`);
	}

	async function handleLogout(): Promise<void> {
		if (loggingOut) return;
		loggingOut = true;
		logoutError = null;
		logoutErrorDetail = null;
		try {
			await logoutSession();
			// On success the session store becomes anonymous and the root
			// layout guard navigates to /login.
		} catch (error) {
			logoutError = '退出失败，请重试';
			logoutErrorDetail = describeApiError(error);
		} finally {
			loggingOut = false;
		}
	}
</script>

<div class="flex min-h-screen flex-col bg-slate-100 text-slate-900">
	<header class="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
		<div class="flex h-auto min-h-12 flex-wrap items-center gap-2 px-3 py-1.5 sm:gap-3 sm:px-4">
			<a href={resolve('/alerts')} class="flex shrink-0 items-center gap-2">
				<span
					class="inline-flex h-6 w-6 items-center justify-center rounded bg-sky-600 text-[11px] font-bold text-white"
					> S</span
				>
				<span class="text-sm font-semibold tracking-tight text-slate-900">Sentinel</span>
				<span class="hidden text-[11px] text-slate-400 xl:inline">安全驾驶舱</span>
			</a>

			<form
				class="order-3 flex min-w-0 basis-full items-center gap-1.5 sm:order-none sm:flex-1 sm:basis-auto lg:mx-auto lg:max-w-xl"
				role="search"
				onsubmit={handleSearchSubmit}
			>
				<label class="sr-only" for="global-search">统一检索</label>
				<input
					id="global-search"
					type="search"
					class="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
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
					class="shrink-0 rounded-md bg-sky-600 px-2.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:opacity-60"
					disabled={searching}
				>
					{searching ? '跳转中…' : '检索'}
				</button>
			</form>

			<div class="ml-auto flex min-w-0 items-center gap-2">
				{#if $sessionStore.user}
					{#if $sessionStore.user.auth === 'anonymous'}
						<span
							class="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 ring-1 ring-slate-200"
						>
							开放模式 · 匿名
						</span>
					{:else}
						<span class="hidden max-w-32 truncate text-xs font-medium text-slate-700 sm:inline">
							{$sessionStore.user.username}
						</span>
						<span
							class="rounded-full bg-sky-50 px-2 py-0.5 text-[11px] font-medium text-sky-700 ring-1 ring-sky-200"
						>
							{roleLabels[$sessionStore.user.effective_role]}
						</span>
						{#if $sessionStore.user.effective_role !== $sessionStore.user.role}
							<span class="hidden text-[11px] text-slate-400 md:inline">
								账号角色 {roleLabels[$sessionStore.user.role]}
							</span>
						{/if}
						<button
							type="button"
							class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
							onclick={() => void handleLogout()}
							disabled={loggingOut}
						>
							{loggingOut ? '退出中…' : '退出登录'}
						</button>
					{/if}
				{/if}
			</div>
		</div>
	</header>

	{#if searchError}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border-b border-amber-200 bg-amber-50 px-3 py-1.5 text-[11px] text-amber-800 sm:px-4"
			role="alert"
		>
			<span class="min-w-0 break-words">{searchError}</span>
			<button
				type="button"
				class="shrink-0 rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
				onclick={() => (searchError = null)}
			>
				关闭
			</button>
		</div>
	{/if}

	{#if logoutError}
		<div
			class="border-b border-red-200 bg-red-50 px-3 py-1.5 text-[11px] text-red-700 sm:px-4"
			role="alert"
		>
			<span class="font-medium">{logoutError}</span>
			{#if logoutErrorDetail}
				<span class="ml-1 text-red-600">· {logoutErrorDetail}</span>
			{/if}
		</div>
	{/if}

	<div class="flex min-w-0 flex-1">
		<aside class="hidden w-48 shrink-0 border-r border-slate-200 bg-white lg:block xl:w-52">
			<div class="flex h-full flex-col">
				<nav class="flex flex-col gap-0.5 p-2" aria-label="主导航">
					<p class="px-2 pb-1 pt-1 text-[10px] font-medium uppercase tracking-widest text-slate-400">
						导航
					</p>
					{#each navItems as item (item.href)}
						<a
							href={resolve(item.href)}
							aria-current={isActive(item.href) ? 'page' : undefined}
							class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors {isActive(
								item.href
							)
								? 'bg-sky-50 font-medium text-sky-700'
								: 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'}"
						>
							<span class="truncate">{item.label}</span>
							{#if item.pending}
								<span class="ml-auto rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-400">
									建设中
								</span>
							{/if}
						</a>
					{/each}
				</nav>
				<div class="mt-auto border-t border-slate-100 px-3 py-2 text-[11px] text-slate-400">
					Sentinel P3 · WebUI
				</div>
			</div>
		</aside>

		<div class="flex min-w-0 flex-1 flex-col">
			<div class="border-b border-slate-200 bg-white lg:hidden">
				<nav class="flex flex-wrap gap-1 px-2 py-1.5" aria-label="主导航">
					{#each navItems as item (item.href)}
						<a
							href={resolve(item.href)}
							aria-current={isActive(item.href) ? 'page' : undefined}
							class="rounded-md px-2 py-1 text-xs transition-colors {isActive(item.href)
								? 'bg-sky-50 font-medium text-sky-700'
								: 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'}"
						>
							{item.label}
						</a>
					{/each}
				</nav>
			</div>

			<main class="mx-auto w-full min-w-0 max-w-[1600px] flex-1 p-3 sm:p-4 lg:p-5">
				{@render children()}
			</main>
			<footer class="break-words border-t border-slate-200 bg-white px-3 py-2 text-[10px] leading-relaxed text-slate-400 sm:px-4">
				GeoIP 数据署名（按部署所选数据库）：MaxMind GeoLite2 需账号并遵守 GeoLite2 EULA，署名
				“This product includes GeoLite Data created by MaxMind, available from
				https://www.maxmind.com”；DB-IP Lite 为 CC BY 4.0，需展示
				<a class="underline hover:text-slate-600" href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>。
				规则源许可：ET Open 为 BSD/GPLv2 混合；abuse.ch Feodo Tracker/SSLBL 为 CC0-1.0，
				URLhaus 按 abuse.ch Terms of Use（公平使用，商业使用可能需订阅）。
			</footer>
		</div>
	</div>
</div>
