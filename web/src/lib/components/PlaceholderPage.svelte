<script lang="ts">
	let {
		title,
		description,
		details = []
	}: { title: string; description: string; details?: string[] } = $props();
</script>

<svelte:head>
	<title>{title} · Sentinel</title>
</svelte:head>

<div class="space-y-4">
	<header class="flex flex-wrap items-end justify-between gap-2">
		<div>
			<h1 class="text-xl font-semibold text-slate-900">{title}</h1>
			<p class="mt-0.5 text-xs text-slate-500">{description}</p>
		</div>
		<span
			class="rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-700 ring-1 ring-amber-200"
		>
			建设中
		</span>
	</header>

	<section class="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
		<p class="text-sm text-slate-600">此页面为占位，后续切片接入真实数据与操作。</p>
		{#if details.length > 0}
			<ul class="mt-3 space-y-1 text-xs text-slate-500">
				{#each details as detail (detail)}
					<li class="flex gap-2">
						<span class="text-slate-300">·</span>
						<span>{detail}</span>
					</li>
				{/each}
			</ul>
		{/if}
	</section>
</div>
