<script lang="ts">
	import { loginErrorMessage, validateLoginForm } from '$lib/auth/login';
	import { loginSession } from '$lib/auth/session';

	let username = $state('');
	let password = $state('');
	let errorMessage = $state<string | null>(null);
	let submitting = $state(false);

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

<div class="flex min-h-screen flex-col items-center justify-center bg-slate-100 px-4 py-8">
	<div class="w-full max-w-sm">
		<div class="mb-5 flex items-center justify-center gap-2">
			<span
				class="inline-flex h-8 w-8 items-center justify-center rounded-md bg-sky-600 text-sm font-bold text-white"
			>
				S
			</span>
			<div>
				<p class="text-base font-semibold tracking-tight text-slate-900">Sentinel</p>
				<p class="text-[11px] text-slate-500">被动网络 IDS · 安全驾驶舱</p>
			</div>
		</div>

		<form
			method="post"
			class="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
			onsubmit={handleSubmit}
		>
			<div>
				<h1 class="text-lg font-semibold text-slate-900">登录</h1>
				<p class="mt-0.5 text-xs text-slate-500">使用本地账号进入告警 triage。</p>
			</div>

			{#if errorMessage}
				<div
					class="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
					role="alert"
				>
					{errorMessage}
				</div>
			{/if}

			<div class="space-y-1">
				<label for="username" class="block text-xs font-medium text-slate-600">用户名</label>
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
					class="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-100 disabled:bg-slate-50"
				/>
			</div>

			<div class="space-y-1">
				<label for="password" class="block text-xs font-medium text-slate-600">密码</label>
				<input
					id="password"
					name="password"
					type="password"
					autocomplete="current-password"
					required
					bind:value={password}
					disabled={submitting}
					class="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-100 disabled:bg-slate-50"
				/>
			</div>

			<button
				type="submit"
				disabled={submitting}
				class="w-full rounded-md bg-sky-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-60"
			>
				{submitting ? '登录中…' : '登录'}
			</button>

			<p class="text-center text-[11px] text-slate-400">本地会话认证 · Cookie + CSRF</p>
		</form>
	</div>
</div>
