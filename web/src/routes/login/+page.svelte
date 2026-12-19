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

<div class="flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-8">
	<div class="w-full max-w-[360px]">
		<div class="mb-5 flex items-center justify-center gap-2">
			<span
				class="inline-flex h-8 w-8 items-center justify-center rounded-sm bg-primary text-sm font-bold text-on-primary"
			>
				S
			</span>
			<div>
				<p class="text-base font-semibold tracking-tight text-ink">Sentinel</p>
				<p class="text-[11px] text-ink-3">被动网络 IDS · 安全驾驶舱</p>
			</div>
		</div>

		<form method="post" class="panel space-y-4 p-5" onsubmit={handleSubmit}>
			<div>
				<h1 class="text-xl font-semibold text-ink">登录</h1>
				<p class="mt-0.5 text-xs text-ink-3">使用本地账号进入告警 triage。</p>
			</div>

			{#if errorMessage}
				<div
					class="rounded-sm border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger"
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
	</div>
</div>
