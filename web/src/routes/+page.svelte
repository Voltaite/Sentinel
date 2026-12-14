<script lang="ts">
	import { onMount } from 'svelte';

	import pkg from '../../package.json';
	import { getHealth, type Health } from '$lib/api/client';

	const stats = [
		{ label: '传感器', value: '0', hint: 'P2 接入 Suricata' },
		{ label: '今日告警', value: '0', hint: 'P2 接入 ClickHouse' },
		{ label: '规则集', value: '0', hint: 'P2 四源规则管理' }
	];

	let health = $state<Health | null>(null);
	let connection = $state<'pending' | 'online' | 'offline'>('pending');

	onMount(() => {
		getHealth()
			.then((value) => {
				health = value;
				connection = 'online';
			})
			.catch(() => {
				// The static page stays usable without a backend; the API is
				// optional until P2 wires the real data sources.
				connection = 'offline';
			});
	});
</script>

<svelte:head>
	<title>Dashboard · Sentinel</title>
</svelte:head>

<div class="space-y-8">
	<section class="rounded-xl border border-neutral-800 bg-neutral-900/50 p-6">
		<p class="text-xs font-medium uppercase tracking-widest text-emerald-400">P1 骨架</p>
		<h1 class="mt-2 text-2xl font-semibold">Sentinel WebUI</h1>
		<p class="mt-2 max-w-2xl text-sm text-neutral-400">
			SvelteKit 静态 SPA 骨架，构建产物由 Rust 二进制嵌入。当前版本
			<span class="font-mono text-neutral-200">{pkg.version}</span>。
		</p>
	</section>

	<section class="rounded-xl border border-neutral-800 bg-neutral-900/50 p-6">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<h2 class="text-sm font-medium text-neutral-200">后端连接</h2>
			{#if connection === 'online'}
				<span class="rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-medium text-emerald-300">
					online
				</span>
			{:else if connection === 'offline'}
				<span class="rounded-full bg-amber-500/15 px-3 py-1 text-xs font-medium text-amber-300">
					offline
				</span>
			{:else}
				<span class="rounded-full bg-neutral-700/40 px-3 py-1 text-xs font-medium text-neutral-300">
					连接中…
				</span>
			{/if}
		</div>

		{#if health}
			<dl class="mt-4 grid gap-4 text-sm sm:grid-cols-3">
				<div>
					<dt class="text-xs uppercase tracking-wide text-neutral-500">API 版本</dt>
					<dd class="mt-1 font-mono text-neutral-200">{health.version}</dd>
				</div>
				<div>
					<dt class="text-xs uppercase tracking-wide text-neutral-500">ClickHouse</dt>
					<dd class="mt-1 font-mono text-neutral-200">{health.clickhouse}</dd>
				</div>
				<div>
					<dt class="text-xs uppercase tracking-wide text-neutral-500">运行时长</dt>
					<dd class="mt-1 font-mono text-neutral-200">{health.uptime_seconds}s</dd>
				</div>
			</dl>
		{:else if connection === 'offline'}
			<p class="mt-4 text-sm text-neutral-400">
				<code class="font-mono text-neutral-200">/api/v1/health</code>
				不可达，当前显示的是静态页面；启动 <code class="font-mono">sentinel serve</code>
				后刷新即可。
			</p>
		{:else}
			<p class="mt-4 text-sm text-neutral-500">正在请求 /api/v1/health…</p>
		{/if}
	</section>

	<section class="grid gap-4 sm:grid-cols-3">
		{#each stats as stat (stat.label)}
			<div class="rounded-xl border border-neutral-800 bg-neutral-900/50 p-5">
				<p class="text-sm text-neutral-400">{stat.label}</p>
				<p class="mt-2 text-3xl font-semibold text-neutral-100">{stat.value}</p>
				<p class="mt-1 text-xs text-neutral-500">{stat.hint}</p>
			</div>
		{/each}
	</section>
</div>
