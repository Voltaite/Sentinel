<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	onMount(() => {
		void goto(resolve('/alerts'), { replaceState: true });
	});
</script>

<svelte:head>
	<title>Sentinel</title>
</svelte:head>

<div class="flex min-h-screen items-center justify-center bg-slate-100 px-4 text-sm text-slate-500">
	正在跳转到告警页…
</div>
