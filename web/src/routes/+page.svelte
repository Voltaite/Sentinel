<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	onMount(() => {
		void goto(resolve('/dashboard'), { replaceState: true });
	});
</script>

<svelte:head>
	<title>Sentinel</title>
</svelte:head>

<div class="flex min-h-screen items-center justify-center bg-canvas px-4 text-sm text-ink-3">
	正在跳转到总览…
</div>
