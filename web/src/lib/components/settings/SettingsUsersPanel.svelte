<script lang="ts">
	import { onDestroy, onMount } from 'svelte';

	import {
		ApiError,
		createUser,
		listUsers,
		resetUserPassword,
		updateUser,
		type Me,
		type UserView
	} from '$lib/api/client';
	import {
		USER_ROLE_OPTIONS,
		buildResetPasswordInput,
		buildUserCreateInput,
		buildUserUpdateInput,
		createdWithPasswordNotice,
		describeUserError,
		emptyResetPasswordForm,
		emptyUserCreateForm,
		enabledAdminCount,
		isSelfUser,
		mergeRoleDrafts,
		oneTimePasswordNotice,
		resetWithPasswordNotice,
		resetWithTemporaryNotice,
		userRestrictionReason,
		userRoleMeta,
		type OneTimeSecret,
		type ResetPasswordFormValues,
		type UserCreateFormValues,
		type UserRole
	} from '$lib/settings/users';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		user: Pick<Me, 'id' | 'auth' | 'effective_role'> | null;
		disabled?: boolean;
		onBusyChange?: (busy: boolean) => void;
	}

	let { user, disabled = false, onBusyChange }: Props = $props();

	let users = $state<UserView[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);
	let error = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	let createForm = $state<UserCreateFormValues>(emptyUserCreateForm());
	let createErrors = $state<Record<string, string>>({});
	let createBusy = $state(false);

	let roleDrafts = $state<Record<string, UserRole>>({});
	let savingRoleId = $state<string | null>(null);

	let pendingDisable = $state<UserView | null>(null);
	let togglingId = $state<string | null>(null);

	let pendingResetUser = $state<UserView | null>(null);
	let resetForm = $state<ResetPasswordFormValues>(emptyResetPasswordForm());
	let resetErrors = $state<Record<string, string>>({});
	let resettingId = $state<string | null>(null);

	let oneTimeSecret = $state<OneTimeSecret | null>(null);
	let copiedNotice = $state<string | null>(null);

	let alive = false;
	let requestId = 0;

	let panelBusy = $derived(
		createBusy ||
			savingRoleId !== null ||
			togglingId !== null ||
			resettingId !== null
	);
	let controlsDisabled = $derived(disabled || panelBusy);
	let enabledAdmins = $derived(enabledAdminCount(users));

	$effect(() => {
		onBusyChange?.(panelBusy);
	});

	onDestroy(() => {
		onBusyChange?.(false);
	});

	async function loadUsers(initial = false): Promise<void> {
		const current = ++requestId;
		if (initial) {
			loading = true;
			error = null;
		} else {
			refreshing = true;
		}
		try {
			const result = await listUsers();
			if (!alive || current !== requestId) return;
			users = result.items;
			roleDrafts = mergeRoleDrafts(result.items, roleDrafts);
			error = null;
		} catch (err) {
			if (!alive || current !== requestId) return;
			error = describeUserError(err, 'load');
		} finally {
			if (alive && current === requestId) {
				loading = false;
				refreshing = false;
			}
		}
	}

	async function submitCreate(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (createBusy || panelBusy || disabled) return;
		createErrors = {};
		actionError = null;
		actionNotice = null;
		const parsed = buildUserCreateInput(createForm);
		if (!parsed.input) {
			createErrors = parsed.errors;
			return;
		}
		createBusy = true;
		try {
			const result = await createUser(parsed.input);
			if (!alive) return;
			createForm = emptyUserCreateForm();
			if (result.temporary_password) {
				oneTimeSecret = {
					username: result.username,
					password: result.temporary_password,
					kind: 'create'
				};
				copiedNotice = null;
			} else {
				actionNotice = createdWithPasswordNotice(result.username);
			}
			await loadUsers(false);
		} catch (err) {
			if (!alive) return;
			if (err instanceof ApiError && err.status === 400 && err.field) {
				const message = describeUserError(err, 'create');
				if (err.field === 'username' || err.field === 'password' || err.field === 'role') {
					createErrors = { ...createErrors, [err.field]: message };
					return;
				}
			}
			actionError = describeUserError(err, 'create');
		} finally {
			if (alive) createBusy = false;
		}
	}

	async function saveRole(target: UserView): Promise<void> {
		const draft = roleDrafts[target.id] ?? (target.role as UserRole);
		if (draft === target.role || panelBusy || disabled) return;
		savingRoleId = target.id;
		actionError = null;
		actionNotice = null;
		try {
			const updated = await updateUser(target.id, buildUserUpdateInput({ role: draft }));
			if (!alive) return;
			actionNotice = `已更新用户 ${updated.username} 的角色为 ${userRoleMeta(updated.role).label}。`;
			await loadUsers(false);
		} catch (err) {
			if (!alive) return;
			actionError = describeUserError(err, 'update');
			roleDrafts = { ...roleDrafts, [target.id]: target.role as UserRole };
		} finally {
			if (alive) savingRoleId = null;
		}
	}

	async function confirmDisable(): Promise<void> {
		if (!pendingDisable || togglingId !== null || panelBusy || disabled) return;
		const target = pendingDisable;
		togglingId = target.id;
		actionError = null;
		actionNotice = null;
		try {
			const updated = await updateUser(target.id, buildUserUpdateInput({ disabled: true }));
			if (!alive) return;
			pendingDisable = null;
			actionNotice = `已禁用用户 ${updated.username}，其会话与 API 令牌已撤销。`;
			await loadUsers(false);
		} catch (err) {
			if (!alive) return;
			actionError = describeUserError(err, 'update');
			if (err instanceof ApiError && err.status === 404) {
				pendingDisable = null;
				await loadUsers(false);
			}
		} finally {
			if (alive) togglingId = null;
		}
	}

	async function enableUser(target: UserView): Promise<void> {
		if (togglingId !== null || panelBusy || disabled) return;
		togglingId = target.id;
		actionError = null;
		actionNotice = null;
		try {
			const updated = await updateUser(target.id, buildUserUpdateInput({ disabled: false }));
			if (!alive) return;
			actionNotice = `已启用用户 ${updated.username}。`;
			await loadUsers(false);
		} catch (err) {
			if (!alive) return;
			actionError = describeUserError(err, 'update');
			if (err instanceof ApiError && err.status === 404) {
				await loadUsers(false);
			}
		} finally {
			if (alive) togglingId = null;
		}
	}

	function beginReset(target: UserView): void {
		pendingDisable = null;
		pendingResetUser = target;
		resetForm = emptyResetPasswordForm();
		resetErrors = {};
		actionError = null;
		actionNotice = null;
	}

	async function confirmReset(): Promise<void> {
		if (!pendingResetUser || resettingId !== null || panelBusy || disabled) return;
		resetErrors = {};
		const parsed = buildResetPasswordInput(resetForm);
		if (!parsed.input) {
			resetErrors = parsed.errors;
			return;
		}
		const target = pendingResetUser;
		resettingId = target.id;
		actionError = null;
		actionNotice = null;
		try {
			const result = await resetUserPassword(target.id, parsed.input);
			if (!alive) return;
			pendingResetUser = null;
			resetForm = emptyResetPasswordForm();
			if (result.temporary_password) {
				oneTimeSecret = {
					username: result.username,
					password: result.temporary_password,
					kind: 'reset',
					sessionsRevoked: result.sessions_revoked,
					tokensRevoked: result.tokens_revoked
				};
				copiedNotice = null;
				actionNotice = resetWithTemporaryNotice(result);
			} else {
				actionNotice = resetWithPasswordNotice(result.username);
			}
			await loadUsers(false);
		} catch (err) {
			if (!alive) return;
			if (err instanceof ApiError && err.status === 400 && err.field === 'password') {
				resetErrors = { password: describeUserError(err, 'reset') };
				return;
			}
			actionError = describeUserError(err, 'reset');
			if (err instanceof ApiError && err.status === 404) {
				pendingResetUser = null;
				await loadUsers(false);
			}
		} finally {
			if (alive) resettingId = null;
		}
	}

	async function copySecret(): Promise<void> {
		if (!oneTimeSecret) return;
		copiedNotice = null;
		try {
			if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
			await navigator.clipboard.writeText(oneTimeSecret.password);
			copiedNotice = '已复制临时口令到剪贴板。';
		} catch {
			actionError = '复制失败（浏览器未授权剪贴板），请手动选择临时口令复制。';
		}
	}

	function dismissSecret(): void {
		oneTimeSecret = null;
		copiedNotice = null;
	}

	onMount(() => {
		alive = true;
		void loadUsers(true);
		return () => {
			alive = false;
			requestId += 1;
		};
	});
</script>

<div class="space-y-3">
	<section class="min-w-0 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
		<h2 class="text-sm font-semibold text-slate-900">关于 HTTP 用户管理</h2>
		<ul class="mt-1.5 space-y-1 text-[11px]">
			<li>
				· <code class="font-mono">GET/POST /api/v1/users</code>、<code class="font-mono">PATCH /api/v1/users/{'{id}'}</code>、<code class="font-mono">POST /api/v1/users/{'{id}'}/reset-password</code> 仅管理员可用；viewer/analyst 返回 403，未认证返回 401。
			</li>
			<li>
				· 临时口令仅在创建或重置响应中出现一次，数据库只保存 Argon2id 哈希；关闭提示后无法再次查看。
			</li>
			<li>
				· 禁用账号或变更角色会撤销该用户的全部会话与 API 令牌；不能禁用/降级自己，也不能移除最后一个启用的管理员。
			</li>
			<li>
				· 本机 CLI <code class="font-mono">sentinel user add/reset/...</code> 仍可用于初始化与应急。
			</li>
		</ul>
	</section>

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

	{#if oneTimeSecret}
		<section class="min-w-0 rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-xs text-emerald-900" role="status">
			<header class="flex flex-wrap items-start justify-between gap-2">
				<div class="min-w-0">
					<h3 class="text-sm font-semibold">
						临时口令（{oneTimeSecret.kind === 'create' ? '创建用户' : '重置口令'}）：{oneTimeSecret.username}
					</h3>
					<p class="mt-0.5 text-[11px]">{oneTimePasswordNotice(oneTimeSecret)}</p>
				</div>
				<button
					type="button"
					class="rounded-md border border-emerald-300 bg-white px-2 py-0.5 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100"
					onclick={dismissSecret}
				>
					我已保存，关闭
				</button>
			</header>
			<div class="mt-2 flex flex-wrap items-center gap-2">
				<code
					class="min-w-0 flex-1 basis-64 break-all rounded-md border border-emerald-300 bg-white px-2.5 py-1.5 font-mono text-[11px] select-all">{oneTimeSecret.password}</code>
				<button
					type="button"
					class="rounded-md bg-emerald-600 px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-emerald-700"
					onclick={() => void copySecret()}
				>
					复制临时口令
				</button>
			</div>
			{#if copiedNotice}
				<p class="mt-1.5 text-[10px] text-emerald-800">{copiedNotice}</p>
			{/if}
			{#if oneTimeSecret.kind === 'reset' && oneTimeSecret.sessionsRevoked !== undefined}
				<p class="mt-1 text-[10px] text-emerald-800">
					已撤销 {oneTimeSecret.sessionsRevoked} 个会话与 {oneTimeSecret.tokensRevoked ?? 0} 个 API 令牌。
				</p>
			{/if}
		</section>
	{/if}

	<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">创建用户</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					POST /api/v1/users · 控制字符任何位置拒绝；首尾空白会 trim，trim 后 1–64 字节且不含内部空白/控制字符 · 口令留空或勾选“生成临时口令”时由后端生成一次性临时口令（留空等同于省略）
				</p>
			</div>
		</header>
		<form
			class="mt-3 grid grid-cols-1 items-end gap-3 sm:grid-cols-2 xl:grid-cols-4"
			onsubmit={(event) => void submitCreate(event)}
			novalidate
		>
			<label class="block min-w-0 text-xs">
				<span class="font-medium text-slate-700">用户名</span>
				<input
					type="text"
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {createErrors.username
						? 'border-red-300'
						: 'border-slate-300'}"
					placeholder="1–64 字节，例如 analyst2"
					bind:value={createForm.username}
					oninput={() => (createErrors = { ...createErrors, username: '' })}
					disabled={controlsDisabled}
					aria-invalid={createErrors.username ? 'true' : undefined}
				/>
				{#if createErrors.username}
					<span class="mt-0.5 block text-[11px] text-red-600" role="alert">{createErrors.username}</span>
				{/if}
			</label>
			<label class="block min-w-0 text-xs">
				<span class="font-medium text-slate-700">角色</span>
				<select
					class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
					bind:value={createForm.role}
					disabled={controlsDisabled}
				>
					{#each USER_ROLE_OPTIONS as option (option.value)}
						<option value={option.value}>{option.label}</option>
					{/each}
				</select>
				{#if createErrors.role}
					<span class="mt-0.5 block text-[11px] text-red-600" role="alert">{createErrors.role}</span>
				{/if}
			</label>
			<label class="block min-w-0 text-xs">
				<span class="flex flex-wrap items-center gap-2 font-medium text-slate-700">
					<span>口令（可选）</span>
					<span class="flex items-center gap-1 text-[11px] font-normal text-slate-500">
						<input
							type="checkbox"
							class="h-3.5 w-3.5 rounded border-slate-300"
							bind:checked={createForm.generateTemporary}
							onchange={() => (createErrors = { ...createErrors, password: '' })}
							disabled={controlsDisabled}
						/>
						生成临时口令（留空等同省略）
					</span>
				</span>
				<input
					type="password"
					class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 disabled:bg-slate-50 {createErrors.password
						? 'border-red-300'
						: 'border-slate-300'}"
					placeholder={createForm.generateTemporary
						? '将生成一次性临时口令'
						: '输入自定义口令（留空仍生成临时口令）'}
					bind:value={createForm.password}
					oninput={() => (createErrors = { ...createErrors, password: '' })}
					disabled={controlsDisabled || createForm.generateTemporary}
					autocomplete="new-password"
					aria-invalid={createErrors.password ? 'true' : undefined}
				/>
				{#if createErrors.password}
					<span class="mt-0.5 block text-[11px] text-red-600" role="alert">{createErrors.password}</span>
				{/if}
			</label>
			<button
				type="submit"
				class="h-fit rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
				disabled={controlsDisabled}
			>
				{createBusy ? '创建中…' : '创建用户'}
			</button>
		</form>
	</section>

	<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">用户列表</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					GET /api/v1/users（仅管理员）· 共 {enabledAdmins} 个启用中的管理员 · 不返回口令哈希
				</p>
			</div>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={() => void loadUsers(false)}
				disabled={loading || controlsDisabled}
			>
				{refreshing ? '刷新中…' : '刷新'}
			</button>
		</header>

		{#if pendingDisable}
			<div
				class="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
				role="alertdialog"
				aria-label="确认禁用用户"
			>
				<span class="min-w-0 break-words">
					确认禁用用户「{pendingDisable.username}」？禁用后其全部会话与 API 令牌立即撤销，且无法再登录。
				</span>
				<span class="flex shrink-0 flex-wrap gap-2">
					<button
						type="button"
						class="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700 disabled:opacity-50"
						onclick={() => void confirmDisable()}
						disabled={controlsDisabled}
					>
						{togglingId ? '禁用中…' : '确认禁用'}
					</button>
					<button
						type="button"
						class="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-100 disabled:opacity-50"
						onclick={() => (pendingDisable = null)}
						disabled={controlsDisabled}
					>
						取消
					</button>
				</span>
			</div>
		{/if}

		{#if pendingResetUser}
			<div
				class="mt-2 space-y-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
				role="alertdialog"
				aria-label="确认重置用户口令"
			>
				<p class="break-words">
					确认重置用户「{pendingResetUser.username}」的口令？将撤销其全部会话与 API 令牌。
				</p>
				<div class="flex flex-wrap items-end gap-2">
					<label class="flex items-center gap-1 text-[11px] font-medium">
						<input
							type="checkbox"
							class="h-3.5 w-3.5 rounded border-amber-300"
							bind:checked={resetForm.generateTemporary}
							onchange={() => {
								resetErrors = {};
							}}
							disabled={controlsDisabled}
						/>
						生成一次性临时口令（留空等同省略）
					</label>
					{#if !resetForm.generateTemporary}
						<label class="block min-w-0 flex-1 basis-48 text-[11px]">
							<span class="text-amber-800">新口令</span>
							<input
								type="password"
								class="mt-0.5 w-full min-w-0 rounded-md border border-amber-300 bg-white px-2 py-1 text-xs text-slate-900 outline-none focus:border-amber-500 focus:ring-2 focus:ring-amber-100"
								bind:value={resetForm.password}
								oninput={() => (resetErrors = { ...resetErrors, password: '' })}
								disabled={controlsDisabled}
								autocomplete="new-password"
							/>
							{#if resetErrors.password}
								<span class="mt-0.5 block text-[11px] text-red-600" role="alert">
									{resetErrors.password}
								</span>
							{/if}
						</label>
					{/if}
					<span class="flex shrink-0 flex-wrap gap-2">
						<button
							type="button"
							class="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700 disabled:opacity-50"
							onclick={() => void confirmReset()}
							disabled={controlsDisabled}
						>
							{resettingId ? '重置中…' : '确认重置'}
						</button>
						<button
							type="button"
							class="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-100 disabled:opacity-50"
							onclick={() => {
								pendingResetUser = null;
								resetErrors = {};
							}}
							disabled={controlsDisabled}
						>
							取消
						</button>
					</span>
				</div>
			</div>
		{/if}

		{#if loading && users.length === 0}
			<div class="mt-3 space-y-2" aria-busy="true">
				{#each [0, 1, 2] as slot (slot)}
					<div class="h-16 animate-pulse rounded-md border border-slate-200 bg-slate-50"></div>
				{/each}
				<p class="text-xs text-slate-500">正在加载用户列表…</p>
			</div>
		{:else if error && users.length === 0}
			<div class="mt-3 rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800" role="alert">
				<p class="break-words">用户列表加载失败：{error}</p>
				<button
					type="button"
					class="mt-2 rounded-md border border-red-300 bg-white px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-100"
					onclick={() => void loadUsers(true)}
				>
					重试
				</button>
			</div>
		{:else if users.length === 0}
			<p class="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-4 text-center text-xs text-slate-500">
				暂无用户记录。
			</p>
		{:else}
			{#if error}
				<p class="mt-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
					{error}
				</p>
			{/if}
			<ul class="mt-3 space-y-2">
				{#each users as target (target.id)}
					{@const badge = userRoleMeta(target.role)}
					{@const draftRole = roleDrafts[target.id] ?? (target.role as UserRole)}
					{@const restriction = userRestrictionReason(users, user, target)}
					<li class="min-w-0 rounded-md border border-slate-200 p-2.5 text-xs">
						<div class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-medium text-slate-900">{target.username}</span>
									<span class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {badge.className}">
										{badge.label}
									</span>
									{#if target.disabled}
										<span class="rounded-full bg-red-50 px-1.5 py-0.5 text-[10px] font-medium text-red-700 ring-1 ring-red-200">
											已禁用
										</span>
									{:else}
										<span class="rounded-full bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 ring-1 ring-emerald-200">
											启用中
										</span>
									{/if}
									{#if isSelfUser(user, target.id)}
										<span class="rounded-full bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 ring-1 ring-sky-200">
											当前账号
										</span>
									{/if}
								</div>
								<p class="mt-1 break-all font-mono text-[10px] text-slate-400">ID {target.id}</p>
								<dl class="mt-1 grid grid-cols-1 gap-x-4 gap-y-0.5 text-[11px] sm:grid-cols-2">
									<div class="min-w-0">
										<dt class="inline text-slate-400">创建：</dt>
										<dd class="inline font-mono break-words text-slate-600">
											{formatTimestamp(target.created_at)}
										</dd>
									</div>
									<div class="min-w-0">
										<dt class="inline text-slate-400">更新：</dt>
										<dd class="inline font-mono break-words text-slate-600">
											{formatTimestamp(target.updated_at)}
										</dd>
									</div>
								</dl>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<select
									class="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 disabled:bg-slate-50"
									value={draftRole}
									onchange={(event) => {
										roleDrafts = {
											...roleDrafts,
											[target.id]: (event.currentTarget as HTMLSelectElement).value as UserRole
										};
									}}
									disabled={controlsDisabled || restriction !== null || savingRoleId === target.id}
									title={restriction ?? '选择新角色后点击“保存角色”'}
								>
									{#each USER_ROLE_OPTIONS as option (option.value)}
										<option value={option.value}>{option.label}</option>
									{/each}
								</select>
								<button
									type="button"
									class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50"
									onclick={() => void saveRole(target)}
									disabled={controlsDisabled || restriction !== null || draftRole === target.role}
								>
									{savingRoleId === target.id ? '保存中…' : '保存角色'}
								</button>
								{#if target.disabled}
									<button
										type="button"
										class="rounded-md border border-emerald-300 bg-white px-2 py-1 text-[11px] font-medium text-emerald-700 transition-colors hover:bg-emerald-50 disabled:opacity-50"
										onclick={() => void enableUser(target)}
										disabled={controlsDisabled || restriction !== null}
									>
										{togglingId === target.id ? '启用中…' : '启用'}
									</button>
								{:else}
									<button
										type="button"
										class="rounded-md border border-amber-300 bg-white px-2 py-1 text-[11px] font-medium text-amber-700 transition-colors hover:bg-amber-50 disabled:opacity-50"
										onclick={() => {
											pendingDisable = target;
											pendingResetUser = null;
											actionError = null;
										}}
										disabled={controlsDisabled || restriction !== null}
										title={restriction ?? undefined}
									>
										禁用…
									</button>
								{/if}
								<button
									type="button"
									class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50"
									onclick={() => beginReset(target)}
									disabled={controlsDisabled || resettingId === target.id}
								>
									重置口令…
								</button>
							</div>
						</div>
						{#if restriction}
							<p class="mt-1.5 text-[11px] text-amber-700">{restriction}</p>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</section>
</div>
