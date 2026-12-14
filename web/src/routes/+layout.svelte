<script lang="ts">
	import { resolve } from '$app/paths';
	import '../app.css';

	let { children } = $props();
</script>

<div class="flex min-h-screen flex-col bg-neutral-950 text-neutral-100">
	<header class="border-b border-neutral-800 bg-neutral-900/60">
		<div class="mx-auto flex w-full max-w-6xl items-center gap-6 px-6 py-4">
			<a href={resolve('/')} class="text-lg font-semibold tracking-tight text-emerald-400"
				>Sentinel</a
			>
			<nav class="flex gap-4 text-sm text-neutral-400">
				<a href={resolve('/')} class="transition-colors hover:text-neutral-100">Dashboard</a>
				<a href={resolve('/alerts')} class="transition-colors hover:text-neutral-100">Alerts</a>
			</nav>
			<span class="ml-auto text-xs text-neutral-500">P1 骨架</span>
		</div>
	</header>

	<main class="mx-auto w-full max-w-6xl flex-1 px-6 py-8">
		{@render children()}
	</main>

	<footer class="mx-auto w-full max-w-6xl px-6 py-6 text-xs text-neutral-600">
		Sentinel 被动网络 IDS · WebUI P1
	</footer>
</div>
