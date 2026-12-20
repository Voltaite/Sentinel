<script lang="ts">
	import { themeStore, toggleTheme } from '$lib/theme/theme';

	interface Props {
		variant?: 'topbar' | 'page';
	}

	let { variant = 'page' }: Props = $props();

	let isDark = $derived($themeStore === 'dark');
	let currentLabel = $derived(isDark ? '深色' : '浅色');
	let actionLabel = $derived(
		isDark ? '当前为深色主题，切换到浅色主题' : '当前为浅色主题，切换到深色主题'
	);
	let variantClass = $derived(
		variant === 'topbar'
			? 'border-topbar-field-line bg-topbar-field text-topbar-ink hover:border-topbar-accent hover:bg-topbar-line/40 focus-visible:outline-topbar-accent'
			: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken hover:text-ink focus-visible:outline-primary'
	);
	let labelClass = $derived(
		variant === 'topbar'
			? 'hidden text-[12px] leading-none sm:inline'
			: 'text-[12px] leading-none'
	);
</script>

<button
	type="button"
	class="btn btn-sm shrink-0 gap-1.5 border px-2 {variantClass}"
	aria-pressed={isDark}
	aria-label={actionLabel}
	title={actionLabel}
	onclick={() => toggleTheme()}
>
	{#if isDark}
		<svg
			viewBox="0 0 16 16"
			width="14"
			height="14"
			fill="none"
			stroke="currentColor"
			stroke-width="1.5"
			stroke-linecap="round"
			stroke-linejoin="round"
			aria-hidden="true"
			focusable="false"
			class="h-3.5 w-3.5 shrink-0"
		>
			<path d="M13 9.4A5.2 5.2 0 0 1 6.6 3a5.5 5.5 0 1 0 6.4 6.4Z" />
		</svg>
	{:else}
		<svg
			viewBox="0 0 16 16"
			width="14"
			height="14"
			fill="none"
			stroke="currentColor"
			stroke-width="1.5"
			stroke-linecap="round"
			aria-hidden="true"
			focusable="false"
			class="h-3.5 w-3.5 shrink-0"
		>
			<circle cx="8" cy="8" r="3" />
			<path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M12.6 3.4l-1 1M4.4 11.6l-1 1" />
		</svg>
	{/if}
	<span class={labelClass}>{currentLabel}</span>
</button>
