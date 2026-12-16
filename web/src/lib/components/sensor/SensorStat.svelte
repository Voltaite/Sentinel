<script lang="ts">
	interface Props {
		label: string;
		value: string;
		hint?: string;
		tone?: 'default' | 'danger' | 'warn' | 'good';
	}

	let { label, value, hint = '', tone = 'default' }: Props = $props();

	const toneClass: Record<NonNullable<Props['tone']>, string> = {
		default: 'text-slate-900',
		danger: 'text-red-600',
		warn: 'text-amber-700',
		good: 'text-emerald-700'
	};
</script>

<div class="min-w-0 rounded-md border border-slate-200 bg-white px-2.5 py-2">
	<p class="text-[10px] font-medium text-slate-500">{label}</p>
	<p class="mt-0.5 break-words font-mono text-sm font-semibold tabular-nums {toneClass[tone]}">
		{value}
	</p>
	{#if hint}
		<p class="mt-0.5 break-words text-[10px] text-slate-400">{hint}</p>
	{/if}
</div>
