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
			<h1 class="text-xl leading-7 font-semibold text-ink">{title}</h1>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">{description}</p>
		</div>
		<span class="badge border-warn-line bg-warn-bg text-warn">
			建设中
		</span>
	</header>

	<section class="panel p-5">
		<p class="text-[13px] text-ink-2">此页面为占位，后续切片接入真实数据与操作。</p>
		{#if details.length > 0}
			<ul class="mt-3 space-y-1 text-[12px] text-ink-3">
				{#each details as detail (detail)}
					<li class="flex gap-2">
						<span class="text-ink-4">·</span>
						<span>{detail}</span>
					</li>
				{/each}
			</ul>
		{/if}
	</section>
</div>
