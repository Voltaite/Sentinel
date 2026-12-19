<script lang="ts">
	interface Props {
		label: string;
		value: string;
		hint?: string;
		tone?: 'default' | 'danger' | 'warn' | 'good';
	}

	let { label, value, hint = '', tone = 'default' }: Props = $props();

	const toneClass: Record<NonNullable<Props['tone']>, string> = {
		default: 'text-ink',
		danger: 'text-danger',
		warn: 'text-warn',
		good: 'text-ok'
	};
</script>

<div class="panel-sunken min-w-0 px-2.5 py-2">
	<p class="text-[11px] leading-4 font-medium text-ink-3">{label}</p>
	<p class="num mt-1 break-words text-[15px] leading-5 font-semibold {toneClass[tone]}">
		{value}
	</p>
	{#if hint}
		<p class="mt-1 break-words text-[11px] leading-4 text-ink-3">{hint}</p>
	{/if}
</div>
