<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import { loginErrorMessage, sanitizeRedirect, validateLoginForm } from '$lib/auth/login';
	import { loginSession } from '$lib/auth/session';
	import ThemeToggle from '$lib/components/ThemeToggle.svelte';

	let username = $state('');
	let password = $state('');
	let errorMessage = $state<string | null>(null);
	let submitting = $state(false);
	// Reading query parameters during prerender throws in SvelteKit; resolve
	// redirectTo in a client-only effect so the static login output stays valid.
	let redirectTarget = $state('');
	$effect(() => {
		const raw = page.url.searchParams.get('redirectTo');
		redirectTarget = raw ? sanitizeRedirect(raw, '') : '';
	});


	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (submitting) return;

		const validation = validateLoginForm(username, password);
		if (validation) {
			errorMessage = validation;
			return;
		}

		submitting = true;
		errorMessage = null;
		try {
			// The root layout guard performs the single post-login navigation
			// (honouring redirectTo), so a navigation failure cannot be mistaken
			// for a failed login here.
			await loginSession(username, password);
		} catch (error) {
			errorMessage = loginErrorMessage(error);
			password = '';
		} finally {
			submitting = false;
		}
	}
</script>

<svelte:head>
	<title>登录 · Sentinel</title>
</svelte:head>

<div class="relative flex min-h-screen flex-col items-center justify-center overflow-hidden bg-canvas px-4 py-8">
	<div class="absolute top-3 right-3 z-10">
		<ThemeToggle variant="page" />
	</div>
	<svg
		class="pointer-events-none absolute inset-0 h-full w-full opacity-[0.35]"
		aria-hidden="true"
		focusable="false"
	>
		<defs>
			<pattern id="login-grid" width="24" height="24" patternUnits="userSpaceOnUse">
				<path d="M 24 0 L 0 0 0 24" fill="none" stroke="var(--color-grid)" stroke-width="1" />
			</pattern>
		</defs>
		<rect width="100%" height="100%" fill="url(#login-grid)" />
	</svg>

	<div class="relative w-full max-w-[360px]">
		<div class="mb-5 flex items-center justify-center gap-2.5">
			<svg
				viewBox="0 0 30 30"
				width="32"
				height="32"
				aria-hidden="true"
				focusable="false"
				class="shrink-0"
			>
				<rect width="30" height="30" fill="var(--color-brand)" />
				<path
					d="M21 8H9v5h12v4H9v5h12"
					fill="none"
					stroke="var(--color-brand-ink)"
					stroke-width="2.5"
				/>
			</svg>
			<div class="flex flex-col leading-tight">
				<p class="text-[13px] font-semibold tracking-[0.08em] text-ink">SENTINEL</p>
				<p class="text-[11px] text-ink-3">被动网络 IDS · 监听台</p>
			</div>
		</div>

		<form method="post" class="panel space-y-4 border-t-2 border-t-primary p-5" onsubmit={handleSubmit}>
			<div>
				<h1 class="text-xl leading-7 font-semibold text-ink">登录</h1>
				<p class="mt-0.5 text-xs text-ink-3">使用本地账号登录，进入监听总览。</p>
			</div>

			{#if errorMessage}
				<div
					class="rounded-none border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-xs text-danger"
					role="alert"
				>
					{errorMessage}
				</div>
			{/if}

			<div class="space-y-1">
				<label for="username" class="field-label font-medium">用户名</label>
				<input
					id="username"
					name="username"
					type="text"
					autocomplete="username"
					autocapitalize="none"
					spellcheck={false}
					required
					bind:value={username}
					disabled={submitting}
					class="input h-9"
				/>
			</div>

			<div class="space-y-1">
				<label for="password" class="field-label font-medium">密码</label>
				<input
					id="password"
					name="password"
					type="password"
					autocomplete="current-password"
					required
					bind:value={password}
					disabled={submitting}
					class="input h-9"
				/>
			</div>

			<button type="submit" disabled={submitting} class="btn btn-primary btn-md h-9 w-full">
				{submitting ? '登录中…' : '登录'}
			</button>

			<p class="text-center text-[11px] text-ink-3">本地会话认证 · Cookie + CSRF</p>
		</form>

		<p class="mt-4 text-center text-[12px] text-ink-3">
			<!-- eslint-disable svelte/no-navigation-without-resolve -->
			<a
				class="underline hover:text-ink-2"
				href={redirectTarget
					? `${resolve('/about')}?redirectTo=${encodeURIComponent(redirectTarget)}`
					: resolve('/about')}>关于与许可</a
			>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
		</p>
	</div>
</div>
