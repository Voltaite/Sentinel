<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import { describeApiError, type Role } from '$lib/api/client';
	import { logoutSession, sessionStore } from '$lib/auth/session';
	import { navItems, type NavHref } from '$lib/nav';
	import { parseSearchQuery } from '$lib/traffic/search';
	import ThemeToggle from './ThemeToggle.svelte';

	let { children } = $props();

	let loggingOut = $state(false);
	let logoutError = $state<string | null>(null);
	let logoutErrorDetail = $state<string | null>(null);
	let searchInput = $state('');
	let searchError = $state<string | null>(null);
	let searching = $state(false);

	const navIcons: Record<NavHref, string> = {
		'/alerts': 'M1.5 8h3l1.8-4.5L9 12.5 10.8 8h3.7',
		'/dashboard': 'M2 14V2M2 14h12M5 12V8M8 12V4M11 12V6.5M14 12V3',
		'/flows': 'M2 5h9M8.5 2.5 11 5 8.5 7.5M14 11H5M7.5 8.5 5 11l2.5 2.5',
		'/events': 'M5 4h9M5 8h9M5 12h9M2 4h1M2 8h1M2 12h1',
		'/rules':
			'M5.5 2.5C4 2.5 4.2 4 4.2 5c0 1.2-.6 2.2-2.2 3 1.6.8 2.2 1.8 2.2 3 0 1-.2 2.5 1.3 2.5M10.5 2.5C12 2.5 11.8 4 11.8 5c0 1.2.6 2.2 2.2 3-1.6.8-2.2 1.8-2.2 3 0 1 .2 2.5-1.3 2.5',
		'/assets': 'M2 4.8 8 2l6 2.8v6.8L8 14.5 2 11.6zM2 4.8 8 7.6l6-2.8M8 7.6v6.9',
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

<div class="flex min-h-screen flex-col bg-canvas text-ink">
	<header class="sticky top-0 z-30 border-b border-topbar-line bg-topbar">
		<div class="flex min-h-14 flex-wrap items-center gap-2 px-3 py-2 sm:gap-3 sm:px-4">
			<a
				href={resolve('/dashboard')}
				class="flex shrink-0 items-center gap-2 rounded-none text-topbar-ink focus-visible:outline-topbar-accent"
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
				<span class="flex flex-col leading-tight">
					<span class="text-[13px] font-semibold tracking-[0.08em] text-topbar-ink">SENTINEL</span>
					<span class="hidden text-[11px] text-topbar-muted lg:block">被动网络 IDS · 监听台</span>
				</span>
			</a>

			<form
				class="order-3 flex min-w-0 basis-full items-center gap-1.5 sm:order-none sm:flex-1 sm:basis-auto lg:mx-auto lg:max-w-md"
				role="search"
				onsubmit={handleSearchSubmit}
			>
				<label class="sr-only" for="global-search">统一检索</label>
				<input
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
			</form>

			<div class="ml-auto flex min-w-0 items-center gap-2">
				<ThemeToggle variant="topbar" />
				{#if $sessionStore.user}
					{#if $sessionStore.user.auth === 'anonymous'}
						<span class="badge border-topbar-line bg-transparent text-topbar-muted">
							开放模式 · 匿名
						</span>
					{:else}
						<span class="hidden max-w-32 truncate text-xs font-medium text-topbar-ink sm:inline">
							{$sessionStore.user.username}
						</span>
						<span class="badge border-topbar-line bg-topbar-line/40 text-topbar-ink">
							{roleLabels[$sessionStore.user.effective_role]}
						</span>
						{#if $sessionStore.user.effective_role !== $sessionStore.user.role}
							<span class="hidden text-[11px] text-topbar-muted md:inline">
								账号角色 {roleLabels[$sessionStore.user.role]}
							</span>
						{/if}
						<button
							type="button"
							class="btn btn-ghost btn-sm text-topbar-muted hover:bg-topbar-line/40 hover:text-topbar-ink focus-visible:outline-topbar-accent"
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
			class="flex flex-wrap items-center justify-between gap-2 border-b border-line border-l-[3px] border-l-warn bg-warn-bg px-3 py-1.5 text-[12px] text-warn sm:px-4"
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

	<div class="flex min-w-0 flex-1">
		<aside class="hidden w-48 shrink-0 border-r border-line bg-surface lg:block">
			<div class="flex h-full flex-col">
				<nav class="flex flex-col gap-0.5 p-2" aria-label="主导航">
					<p class="px-2 pb-1 pt-1 text-[11px] font-medium text-ink-4">
						导航
					</p>
					{#each navItems as item (item.href)}
						<a
							href={resolve(item.href)}
							aria-current={isActive(item.href) ? 'page' : undefined}
							class="flex h-9 items-center gap-2 rounded-none px-2 text-[13px] transition-colors {isActive(
								item.href
							)
								? 'bg-primary-tint font-medium text-primary shadow-[inset_2px_0_0_var(--color-primary)]'
								: 'text-ink-2 hover:bg-sunken hover:text-ink'}"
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
								<path d={navIcons[item.href]} />
							</svg>
							<span class="truncate">{item.label}</span>
							{#if item.pending}
								<span class="ml-auto rounded-none bg-sunken px-1.5 py-0.5 text-[11px] text-ink-3">
									建设中
								</span>
							{/if}
						</a>
					{/each}
				</nav>
				<div class="mt-auto border-t border-line px-3 py-2 text-[11px] text-ink-4">
					SENTINEL P3 · WebUI
				</div>
			</div>
		</aside>

		<div class="flex min-w-0 flex-1 flex-col">
			<div class="border-b border-line bg-surface lg:hidden">
				<nav class="flex flex-wrap gap-1 px-2 py-1.5" aria-label="主导航">
					{#each navItems as item (item.href)}
						<a
							href={resolve(item.href)}
							aria-current={isActive(item.href) ? 'page' : undefined}
							class="inline-flex h-8 items-center rounded-none border-b-2 px-2.5 text-[13px] transition-colors {isActive(
								item.href
							)
								? 'border-primary bg-primary-tint font-medium text-primary'
								: 'border-transparent text-ink-2 hover:bg-sunken hover:text-ink'}"
						>
							{item.label}
						</a>
					{/each}
				</nav>
			</div>

			<main class="mx-auto w-full min-w-0 max-w-[1600px] flex-1 p-3 sm:p-4 lg:p-6">
				{@render children()}
			</main>
			<footer
				class="break-words border-t border-line bg-surface px-3 py-2 text-[11px] leading-relaxed text-ink-4 sm:px-4"
			>
				GeoIP 数据署名（按部署所选数据库）：MaxMind GeoLite2 需账号并遵守 GeoLite2 EULA，署名
				“This product includes GeoLite Data created by MaxMind, available from
				https://www.maxmind.com”；DB-IP Lite 为 CC BY 4.0，需展示
				<a class="underline hover:text-ink-2" href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>。
				规则源许可：ET Open 为 BSD/GPLv2 混合；abuse.ch SSLBL cert 为 CC0-1.0，
				URLhaus/ThreatFox 按 abuse.ch Terms of Use（公平使用，商业使用可能需订阅）。
			</footer>
		</div>
	</div>
</div>
