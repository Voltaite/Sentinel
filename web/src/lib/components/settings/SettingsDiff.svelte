<script lang="ts">
	import { parseDiff } from '$lib/settings/diff';

	interface Props {
		diff: string;
		/** Optional heading; omit for an unlabeled diff block. */
		title?: string;
		emptyText?: string;
	}

	let {
		diff,
		title = '配置差异（diff）',
		emptyText = '暂无配置差异。'
	}: Props = $props();

	let parsed = $derived(parseDiff(diff));

	function lineClass(kind: string): string {
		switch (kind) {
			case 'add':
				return 'border-l-2 border-emerald-400 bg-emerald-50 text-emerald-900';
			case 'del':
				return 'border-l-2 border-red-400 bg-red-50 text-red-900';
			case 'note':
				return 'border-l-2 border-amber-300 bg-amber-50/70 text-amber-900';
			case 'header':
				return 'bg-slate-100 font-semibold text-slate-600';
			default:
				return 'text-slate-600';
		}
	}

	function badgeClass(kind: string): string {
		switch (kind) {
			case 'add':
				return 'bg-emerald-100 text-emerald-800';
			case 'del':
				return 'bg-red-100 text-red-800';
			case 'note':
				return 'bg-amber-100 text-amber-800';
			case 'header':
				return 'bg-slate-200 text-slate-600';
			default:
				return 'bg-slate-100 text-slate-500';
		}
	}
</script>

<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-center justify-between gap-2">
		<h3 class="text-xs font-semibold text-slate-800">{title}</h3>
		<div class="flex flex-wrap items-center gap-1.5 text-[10px] font-medium">
			<span class="rounded-full bg-emerald-50 px-2 py-0.5 text-emerald-700 ring-1 ring-emerald-200">
				新增 +{parsed.added}
			</span>
			<span class="rounded-full bg-red-50 px-2 py-0.5 text-red-700 ring-1 ring-red-200">
				删除 -{parsed.removed}
			</span>
			<span class="rounded-full bg-slate-100 px-2 py-0.5 text-slate-500 ring-1 ring-slate-200">
				未变 {parsed.context}
			</span>
		</div>
	</header>

	{#if parsed.lines.length === 0}
		<p class="mt-2 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs text-slate-500">
			{emptyText}
		</p>
	{:else}
		<div
			class="mt-2 max-h-96 min-w-0 overflow-y-auto overflow-x-hidden rounded-md border border-slate-200 bg-slate-50/60 font-mono text-[11px] leading-relaxed"
			role="region"
			aria-label={title}
		>
			{#each parsed.lines as line, index (`${index}-${line.kind}`)}
				{#if line.kind === 'empty'}
					<div class="h-2" aria-hidden="true"></div>
				{:else}
					<div class="flex min-w-0 items-start gap-2 px-2 py-0.5 {lineClass(line.kind)}">
						<span
							class="mt-0.5 w-10 shrink-0 rounded px-1 text-center text-[10px] font-sans font-medium {badgeClass(
								line.kind
							)}"
						>
							{line.label}
						</span>
						<div class="min-w-0 flex-1">
							{#if line.fieldLabel}
								<span class="block text-[10px] font-sans text-slate-500">{line.fieldLabel}</span>
							{/if}
							<span class="block whitespace-pre-wrap break-words">{line.text}</span>
						</div>
					</div>
				{/if}
			{/each}
		</div>
	{/if}
</section>
