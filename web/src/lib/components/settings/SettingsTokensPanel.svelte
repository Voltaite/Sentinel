<script lang="ts">
	import { onDestroy, onMount } from 'svelte';

	import {
		ApiError,
		createToken,
		deleteToken,
		listTokens,
		type Me,
		type TokenCreated,
		type TokenSummary
	} from '$lib/api/client';
	import {
		buildTokenCreateInput,
		emptyTokenCreateForm,
		tokenCreatedNotice,
		tokenExpiryLabel,
		tokenLastUsedLabel,
		tokenScopeMeta,
		type TokenCreateFormValues
	} from '$lib/settings/format';
	import {
		settingsErrorMessage,
		tokensUnavailableReason,
		translateValidationDetail
	} from '$lib/settings/model';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		user: Pick<Me, 'auth' | 'effective_role'> | null;
		disabled?: boolean;
		onBusyChange?: (busy: boolean) => void;
	}

	let { user, disabled = false, onBusyChange }: Props = $props();

	let tokens = $state<TokenSummary[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	let form = $state<TokenCreateFormValues>(emptyTokenCreateForm());
	let createErrors = $state<Record<string, string>>({});
	let createBusy = $state(false);
	let created = $state<TokenCreated | null>(null);
	let copiedNotice = $state<string | null>(null);

	let pendingRevoke = $state<TokenSummary | null>(null);
	let revokingId = $state<string | null>(null);

	let alive = false;
	let listRequestId = 0;
	let unavailableReason = $derived(tokensUnavailableReason(user));
	let canCreate = $derived(!unavailableReason);
	let tokenBusy = $derived(createBusy || revokingId !== null);
	let controlsDisabled = $derived(disabled || tokenBusy);

	$effect(() => {
		onBusyChange?.(tokenBusy);
	});

	onDestroy(() => {
		onBusyChange?.(false);
	});

	async function loadTokens(initial = false): Promise<void> {
		const current = ++listRequestId;
		if (initial) loading = true;
		try {
			const result = await listTokens();
			if (!alive || current !== listRequestId) return;
			tokens = result.items;
			error = null;
		} catch (err) {
			if (!alive || current !== listRequestId) return;
			error = settingsErrorMessage(err, 'tokens');
		} finally {
			if (alive && current === listRequestId) loading = false;
		}
	}

	async function submitCreate(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (createBusy || revokingId !== null || disabled || !canCreate) return;
		createErrors = {};
		actionError = null;
		actionNotice = null;
		const parsed = buildTokenCreateInput(form);
		if (!parsed.input) {
			createErrors = parsed.errors;
			return;
		}
		createBusy = true;
		try {
			const result = await createToken(parsed.input);
			if (!alive) return;
			created = result;
			copiedNotice = null;
			form = emptyTokenCreateForm();
			actionNotice = tokenCreatedNotice(result.name);
			await loadTokens(false);
		} catch (err) {
			if (!alive) return;
			if (err instanceof ApiError && err.status === 400 && err.field) {
				const detail = translateValidationDetail(err.detail || err.message);
				if (err.field === 'ttl_days' || err.field === 'scope' || err.field === 'name') {
					createErrors = { ...createErrors, [err.field]: detail };
					return;
				}
			}
			actionError = settingsErrorMessage(err, 'tokens');
		} finally {
			if (alive) createBusy = false;
		}
	}

	async function copyCreated(): Promise<void> {
		if (!created) return;
		copiedNotice = null;
		try {
			if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
			await navigator.clipboard.writeText(created.token);
			copiedNotice = '已复制令牌明文到剪贴板。';
		} catch {
			actionError = '复制失败（浏览器未授权剪贴板），请手动选择明文复制。';
		}
	}

	function dismissCreated(): void {
		created = null;
		copiedNotice = null;
	}

	async function confirmRevoke(): Promise<void> {
		if (!pendingRevoke || revokingId || createBusy || disabled) return;
		const token = pendingRevoke;
		revokingId = token.id;
		actionError = null;
		actionNotice = null;
		try {
			await deleteToken(token.id);
			if (!alive) return;
			actionNotice = `已吊销令牌「${token.name}」。`;
			pendingRevoke = null;
			if (created?.id === token.id) {
				// A revoked token's one-time secret is no longer useful.
				created = null;
			}
			await loadTokens(false);
		} catch (err) {
			if (!alive) return;
			actionError = settingsErrorMessage(err, 'tokens');
			if (err instanceof ApiError && err.status === 404) {
				pendingRevoke = null;
				await loadTokens(false);
			}
		} finally {
			if (alive) revokingId = null;
		}
	}

	onMount(() => {
		alive = true;
		void loadTokens(true);
		return () => {
			alive = false;
		};
	});
</script>

<div class="space-y-3">
	<section class="min-w-0 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
		<h2 class="text-sm font-semibold text-slate-900">关于令牌与用户管理</h2>
		<ul class="mt-1.5 space-y-1 text-[11px]">
			<li>
				· GET/POST <code class="font-mono">/api/v1/auth/tokens</code>、DELETE
				<code class="font-mono">/api/v1/auth/tokens/{'{id}'}</code>：创建令牌需要管理员；列表只返回当前登录账号名下的令牌（管理员可吊销任意令牌但不列出他人令牌）。
			</li>
			<li>
				· 令牌明文只在创建响应中出现一次，数据库只保存哈希；关闭提示或离开页面后无法再次查看。
			</li>
			<li>
				· 用户管理见“用户”标签页（<code class="font-mono">/api/v1/users</code>，仅管理员）；本机 CLI 仍可用
				<code class="font-mono">sentinel user add/reset/...</code> 做初始化与应急。
			</li>
			<li>
				· read scope 令牌即使属于 admin 也按 viewer 处理；write scope 仍受账号角色限制。
			</li>
		</ul>
	</section>

	{#if unavailableReason}
		<p class="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
			{unavailableReason}
		</p>
	{/if}

	{#if actionError || actionNotice}
		<div
			class="flex flex-wrap items-start justify-between gap-2 rounded-md border px-3 py-2 text-xs {actionError
				? 'border-red-200 bg-red-50 text-red-700'
				: 'border-emerald-200 bg-emerald-50 text-emerald-700'}"
			role={actionError ? 'alert' : 'status'}
		>
			<span class="min-w-0 break-words">{actionError ?? actionNotice}</span>
			<button
				type="button"
				class="shrink-0 rounded border border-current px-1.5 py-0.5 text-[10px] opacity-80 hover:opacity-100"
				onclick={() => {
					actionError = null;
					actionNotice = null;
				}}
			>
				关闭
			</button>
		</div>
	{/if}

	{#if created}
		<section class="min-w-0 rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-xs text-emerald-900" role="status">
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h3 class="text-sm font-semibold">令牌已创建：{created.name}</h3>
					<p class="mt-0.5 text-[11px]">
						明文只显示这一次，请立即复制并妥善保存；关闭此提示后将无法再次查看。
					</p>
				</div>
				<button
					type="button"
					class="rounded-md border border-emerald-300 bg-white px-2 py-0.5 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100"
					onclick={dismissCreated}
				>
					我已保存，关闭
				</button>
			</header>
			<div class="mt-2 flex flex-wrap items-center gap-2">
				<code
					class="min-w-0 flex-1 basis-64 break-all rounded-md border border-emerald-300 bg-white px-2.5 py-1.5 font-mono text-[11px] select-all">{created.token}</code>
				<button
					type="button"
					class="rounded-md bg-emerald-600 px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-emerald-700"
					onclick={() => void copyCreated()}
				>
					复制明文
				</button>
			</div>
			<p class="mt-1.5 break-words text-[10px] text-emerald-800">
				范围：{tokenScopeMeta(created.scope).label} · 创建：{formatTimestamp(created.created_at)} · 过期：{tokenExpiryLabel(created.expires_at)}
				{#if copiedNotice}
					· {copiedNotice}
				{/if}
			</p>
		</section>
	{/if}

	<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">创建 API 令牌</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					POST /api/v1/auth/tokens · name 留空由后端生成 token-&lt;UTC 时间&gt;；scope 默认 read
				</p>
			</div>
		</header>

		<form class="mt-3 grid grid-cols-1 items-end gap-3 sm:grid-cols-2 xl:grid-cols-4" onsubmit={(event) => void submitCreate(event)} novalidate>
			<label class="block min-w-0 text-xs">
				<span class="font-medium text-slate-700">标签名称（name，可选）</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {createErrors.name
						? 'border-red-300'
						: 'border-slate-300'}"
					placeholder="例如 自动化只读脚本"
					bind:value={form.name}
					oninput={() => (createErrors = { ...createErrors, name: '' })}
					disabled={controlsDisabled || !canCreate}
					aria-invalid={createErrors.name ? 'true' : undefined}
				/>
				{#if createErrors.name}
					<span class="mt-0.5 block text-[11px] text-red-600" role="alert">{createErrors.name}</span>
				{/if}
			</label>
			<label class="block min-w-0 text-xs">
				<span class="font-medium text-slate-700">权限范围（scope）</span>
				<select
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					bind:value={form.scope}
					disabled={controlsDisabled || !canCreate}
				>
					<option value="read">只读（read，按 viewer 处理）</option>
					<option value="write">读写（write，受账号角色限制）</option>
				</select>
				{#if createErrors.scope}
					<span class="mt-0.5 block text-[11px] text-red-600" role="alert">{createErrors.scope}</span>
				{/if}
			</label>
			<label class="block min-w-0 text-xs">
				<span class="font-medium text-slate-700">有效期（天，可选）</span>
				<input
					type="text"
					inputmode="numeric"
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {createErrors.ttl_days
						? 'border-red-300'
						: 'border-slate-300'}"
					placeholder="留空使用 auth.token_ttl_days"
					bind:value={form.ttl_days}
					oninput={() => (createErrors = { ...createErrors, ttl_days: '' })}
					disabled={controlsDisabled || !canCreate}
					aria-invalid={createErrors.ttl_days ? 'true' : undefined}
				/>
				<span class="mt-0.5 block text-[10px] text-slate-400">范围 1–3650 天；0 会被后端拒绝。</span>
				{#if createErrors.ttl_days}
					<span class="mt-0.5 block text-[11px] text-red-600" role="alert">{createErrors.ttl_days}</span>
				{/if}
			</label>
			<button
				type="submit"
				class="h-fit rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
				disabled={controlsDisabled || !canCreate}
			>
				{createBusy ? '创建中…' : '创建令牌'}
			</button>
		</form>
	</section>

	<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">我的 API 令牌</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					GET /api/v1/auth/tokens · 仅显示当前账号名下令牌；吊销需两步确认
				</p>
			</div>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-60"
				onclick={() => void loadTokens(false)}
				disabled={loading || controlsDisabled}
			>
				{loading ? '刷新中…' : '刷新'}
			</button>
		</header>

		{#if pendingRevoke}
			<div
				class="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
				role="alertdialog"
				aria-label="确认吊销令牌"
			>
				<span class="min-w-0 break-words">
					确认吊销令牌「{pendingRevoke.name}」（{pendingRevoke.id}）？使用该令牌的客户端将立即无法认证，操作不可撤销。
				</span>
				<span class="flex shrink-0 flex-wrap gap-2">
					<button
						type="button"
						class="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700 disabled:opacity-50"
						onclick={() => void confirmRevoke()}
						disabled={controlsDisabled}
					>
						{revokingId ? '吊销中…' : '确认吊销'}
					</button>
					<button
						type="button"
						class="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-100 disabled:opacity-50"
						onclick={() => (pendingRevoke = null)}
						disabled={controlsDisabled}
					>
						取消
					</button>
				</span>
			</div>
		{/if}

		{#if loading && tokens.length === 0}
			<div class="mt-3 space-y-2" aria-busy="true">
				{#each [0, 1] as slot (slot)}
					<div class="h-14 animate-pulse rounded-md border border-slate-200 bg-slate-50"></div>
				{/each}
				<p class="text-xs text-slate-500">正在加载令牌列表…</p>
			</div>
		{:else if error && tokens.length === 0}
			<div class="mt-3 rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800" role="alert">
				<p class="break-words">令牌列表加载失败：{error}</p>
				<button
					type="button"
					class="mt-2 rounded-md border border-red-300 bg-white px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-100"
					onclick={() => void loadTokens(true)}
				>
					重试
				</button>
			</div>
		{:else if tokens.length === 0}
			<p class="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-4 text-center text-xs text-slate-500">
				当前账号还没有 API 令牌。
			</p>
		{:else}
			{#if error}
				<p class="mt-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
					{error}
				</p>
			{/if}
			<ul class="mt-3 space-y-2">
				{#each tokens as token (token.id)}
					{@const scopeMeta = tokenScopeMeta(token.scope)}
					<li class="min-w-0 rounded-md border border-slate-200 p-2.5 text-xs">
						<div class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-medium text-slate-900">{token.name}</span>
									<span
										class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {scopeMeta.className}"
									>
										{scopeMeta.label}
									</span>
								</div>
								<p class="mt-1 break-all font-mono text-[10px] text-slate-400">ID {token.id}</p>
								<dl class="mt-1 grid grid-cols-1 gap-x-4 gap-y-0.5 text-[11px] sm:grid-cols-3">
									<div class="min-w-0">
										<dt class="inline text-slate-400">创建：</dt>
										<dd class="inline font-mono break-words text-slate-600">
											{formatTimestamp(token.created_at)}
										</dd>
									</div>
									<div class="min-w-0">
										<dt class="inline text-slate-400">过期：</dt>
										<dd class="inline font-mono break-words text-slate-600">
											{tokenExpiryLabel(token.expires_at)}
										</dd>
									</div>
									<div class="min-w-0">
										<dt class="inline text-slate-400">最近使用：</dt>
										<dd class="inline font-mono break-words text-slate-600">
											{tokenLastUsedLabel(token)}
										</dd>
									</div>
								</dl>
							</div>
							<button
								type="button"
								class="shrink-0 rounded-md border border-red-300 bg-white px-2 py-1 text-[11px] font-medium text-red-700 transition-colors hover:bg-red-50 disabled:opacity-50"
								onclick={() => {
									pendingRevoke = token;
									actionError = null;
								}}
								disabled={controlsDisabled}
							>
								吊销…
							</button>
						</div>
					</li>
				{/each}
			</ul>
		{/if}
	</section>
</div>
