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
				return 'border-l-2 border-ok-line bg-ok-bg text-ok';
			case 'del':
				return 'border-l-2 border-danger-line bg-danger-bg text-sev1';
			case 'note':
				return 'border-l-2 border-warn-line bg-warn-bg text-warn';
			case 'header':
				return 'bg-sunken font-semibold text-ink-2';
			default:
				return 'text-ink-2';
		}
	}

	function badgeClass(kind: string): string {
		switch (kind) {
			case 'add':
				return 'border border-ok-line bg-ok-bg text-ok';
			case 'del':
				return 'border border-danger-line bg-danger-bg text-sev1';
			case 'note':
				return 'border border-warn-line bg-warn-bg text-warn';
			case 'header':
				return 'border border-line bg-line text-ink-2';
			default:
				return 'border border-line bg-sunken text-ink-3';
		}
	}
</script>

<section class="panel min-w-0 p-3">
	<header class="flex flex-wrap items-center justify-between gap-2">
		<h3 class="text-[13px] leading-[18px] font-semibold text-ink">{title}</h3>
		<div class="flex flex-wrap items-center gap-1.5">
			<span class="badge border-ok-line bg-ok-bg text-ok">
				新增 +{parsed.added}
			</span>
			<span class="badge border-danger-line bg-danger-bg text-sev1">
				删除 -{parsed.removed}
			</span>
			<span class="badge border-line bg-sunken text-ink-3">
				未变 {parsed.context}
			</span>
		</div>
	</header>

	{#if parsed.lines.length === 0}
		<p class="panel-sunken mt-2 px-2.5 py-2 text-[12px] text-ink-3">
			{emptyText}
		</p>
	{:else}
		<div
			class="panel-sunken num mt-2 max-h-96 min-w-0 overflow-x-hidden overflow-y-auto text-[12px] leading-relaxed"
			role="region"
			aria-label={title}
		>
			{#each parsed.lines as line, index (`${index}-${line.kind}`)}
				{#if line.kind === 'empty'}
					<div class="h-2" aria-hidden="true"></div>
				{:else}
					<div class="flex min-w-0 items-start gap-2 px-2 py-0.5 {lineClass(line.kind)}">
						<span
							class="mt-0.5 w-11 shrink-0 rounded-sm px-1 text-center font-sans text-[11px] leading-4 font-medium {badgeClass(
								line.kind
							)}"
						>
							{line.label}
						</span>
						<div class="min-w-0 flex-1">
							{#if line.fieldLabel}
								<span class="block font-sans text-[11px] text-ink-3">{line.fieldLabel}</span>
							{/if}
							<span class="block whitespace-pre-wrap break-words">{line.text}</span>
						</div>
					</div>
				{/if}
			{/each}
		</div>
	{/if}
</section>
