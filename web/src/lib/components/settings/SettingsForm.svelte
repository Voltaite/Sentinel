<script lang="ts">
	import { onDestroy, untrack } from 'svelte';

	import type { SettingsPatch, SettingsSummary } from '$lib/api/client';
	import {
		BOOTSTRAP_READONLY_KEYS
	} from '$lib/settings/labels';
	import {
		PASSWORD_FIELD_KEY,
		RULE_AUTH_KEY_INTENT_LABELS,
		SETTINGS_FIELDS,
		SETTINGS_GROUPS,
		buildPatch,
		dirtyFieldsByGroup,
		fieldsForGroup,
		resetDraftToInitial,
		ruleAuthKeyClearChecked,
		ruleAuthKeyFieldKey,
		ruleAuthKeyIntent,
		ruleAuthKeySlot,
		ruleAuthKeyValue,
		settingsToDraft,
		type FieldValue,
		type FormFieldKey,
		type SettingsDraft,
		type SettingsGroupId
	} from '$lib/settings/model';

	interface Props {
		settings: SettingsSummary;
		disabled?: boolean;
		saving?: boolean;
		serverFieldErrors?: Record<string, string>;
		onSave: (patch: SettingsPatch) => Promise<boolean>;
		onClearFieldError?: (key: string) => void;
		onDirtyChange?: (dirty: boolean) => void;
		stale?: boolean;
		onResetToLatest?: () => void;
	}

	let {
		settings,
		disabled = false,
		saving = false,
		serverFieldErrors = {},
		onSave,
		onClearFieldError,
		onDirtyChange,
		stale = false,
		onResetToLatest
	}: Props = $props();

	const initial: SettingsDraft = untrack(() => settingsToDraft(settings));
	let draft = $state<SettingsDraft>(untrack(() => settingsToDraft(settings)));
	let activeGroup = $state<SettingsGroupId>('capture');
	let submitAttempted = $state(false);

	let preview = $derived(
		buildPatch(initial, draft, {
			passwordConfigured: settings.storage_clickhouse_password_configured,
			ruleSources: settings.rule_sources
		})
	);
	let dirtyCount = $derived(preview.changed.length);
	let dirtyByGroup = $derived(dirtyFieldsByGroup(initial, draft));
	let activeFields = $derived(fieldsForGroup(activeGroup));
	let validationErrorCount = $derived(Object.keys(preview.errors).length);

	$effect(() => {
		onDirtyChange?.(dirtyCount > 0);
	});

	onDestroy(() => {
		onDirtyChange?.(false);
	});

	function setField(key: FormFieldKey, value: FieldValue): void {
		draft.fields[key] = value;
		onClearFieldError?.(key);
	}

	function setPasswordMode(mode: SettingsDraft['passwordMode']): void {
		draft.passwordMode = mode;
		if (mode !== 'set') draft.passwordValue = '';
		onClearFieldError?.(PASSWORD_FIELD_KEY);
	}

	function setPasswordValue(value: string): void {
		draft.passwordValue = value;
		onClearFieldError?.(PASSWORD_FIELD_KEY);
	}

	function setRuleAuthKeyValue(sourceName: string, value: string): void {
		draft.ruleAuthKeyValues[ruleAuthKeySlot(sourceName)] = value;
		onClearFieldError?.(ruleAuthKeyFieldKey(sourceName));
	}

	function setRuleAuthKeyClear(sourceName: string, clear: boolean): void {
		const slot = ruleAuthKeySlot(sourceName);
		draft.ruleAuthKeyClear[slot] = clear;
		if (clear) draft.ruleAuthKeyValues[slot] = '';
		onClearFieldError?.(ruleAuthKeyFieldKey(sourceName));
	}

	function resetDraft(): void {
		if (stale && onResetToLatest) {
			onResetToLatest();
			return;
		}
		draft = resetDraftToInitial(initial);
		submitAttempted = false;
		for (const field of SETTINGS_FIELDS) onClearFieldError?.(field.key);
		onClearFieldError?.(PASSWORD_FIELD_KEY);
		for (const source of settings.rule_sources) {
			onClearFieldError?.(ruleAuthKeyFieldKey(source.name));
		}
	}

	function fieldError(key: string): string | undefined {
		if (serverFieldErrors[key]) return serverFieldErrors[key];
		if (submitAttempted && preview.errors[key]) return preview.errors[key];
		return undefined;
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		submitAttempted = true;
		if (disabled || saving) return;
		if (preview.changed.length === 0) return;
		if (Object.keys(preview.errors).length > 0) return;
		await onSave(preview.patch);
	}

	function fieldIdPart(key: string): string {
		if (/^[A-Za-z0-9_-]+$/.test(key)) return key;
		let encoded = '';
		for (const char of key) {
			const code = char.codePointAt(0) ?? 0;
			encoded += /^[A-Za-z0-9-]$/.test(char) ? char : `_${code.toString(16)}_`;
		}
		return `enc-${encoded}`;
	}

	const fieldHelpId = (key: string): string => `field-${fieldIdPart(key)}-help`;
	const fieldErrorId = (key: string): string => `field-${fieldIdPart(key)}-error`;
</script>

<form class="min-w-0 space-y-3" onsubmit={(event) => void handleSubmit(event)} novalidate>
	<div class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-sm font-semibold text-slate-900">配置编辑（desired 草稿）</h2>
			<p class="mt-0.5 text-[11px] text-slate-500">
				编辑后调用 PATCH /api/v1/settings 保存 desired 草稿，不会立即生效；需再到“应用与版本”执行应用。
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2 text-[11px]">
			<span
				class="rounded-full px-2 py-0.5 font-medium ring-1 {dirtyCount > 0
					? 'bg-amber-50 text-amber-700 ring-amber-200'
					: 'bg-slate-100 text-slate-600 ring-slate-200'}"
			>
				{dirtyCount > 0 ? `未保存更改 ${dirtyCount} 项` : '没有未保存更改'}
			</span>
			{#if settings.editable}
				<span class="text-slate-400">后端标记配置可编辑</span>
			{:else}
				<span class="text-amber-700">后端标记配置不可编辑</span>
			{/if}
		</div>
	</div>

	<div
		class="flex flex-wrap gap-1.5 rounded-lg border border-slate-200 bg-slate-50 p-1.5"
		role="tablist"
		aria-label="配置分组"
	>
		{#each SETTINGS_GROUPS as group (group.id)}
			{@const dirty = dirtyByGroup[group.id]}
			<button
				type="button"
				role="tab"
				aria-selected={activeGroup === group.id}
				aria-controls={`settings-group-${group.id}`}
				class="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors {activeGroup ===
				group.id
					? 'bg-white text-sky-700 shadow-sm ring-1 ring-slate-200'
					: 'text-slate-600 hover:bg-white/70'}"
				onclick={() => (activeGroup = group.id)}
			>
				<span>{group.label}</span>
				{#if dirty > 0}
					<span
						class="rounded-full bg-amber-100 px-1.5 text-[10px] font-semibold text-amber-800"
						title={`${dirty} 项未保存更改`}
					>
						{dirty}
					</span>
				{/if}
			</button>
		{/each}
	</div>

	{#each SETTINGS_GROUPS as group (group.id)}
		{#if activeGroup === group.id}
			<div
				id={`settings-group-${group.id}`}
				role="tabpanel"
				aria-label={group.label}
				class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm"
			>
				<header class="mb-3">
					<h3 class="text-sm font-semibold text-slate-900">{group.label}</h3>
					<p class="mt-0.5 text-[11px] text-slate-500">{group.description}</p>
				</header>

				<div class="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
					{#each activeFields as field (field.key)}
						{@const error = fieldError(field.key)}
						{@const disabledControl = disabled || saving}
						{#if field.kind === 'boolean'}
							<label
								class="flex min-w-0 items-start gap-2 rounded-md border p-2 text-xs {error
									? 'border-red-300 bg-red-50/40'
									: 'border-slate-200 bg-slate-50/60'}"
							>
								<input
									type="checkbox"
									class="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-300 text-sky-600"
									checked={draft.fields[field.key] === true}
									onchange={(event) => setField(field.key, event.currentTarget.checked)}
									disabled={disabledControl}
									aria-invalid={error ? 'true' : undefined}
									aria-describedby={error ? fieldErrorId(field.key) : undefined}
								/>
								<span class="min-w-0">
									<span class="block font-medium text-slate-800">{field.label}</span>
									<span class="block break-all font-mono text-[10px] text-slate-400">
										{field.configKey}
									</span>
									{#if field.help}
										<span
											id={fieldHelpId(field.key)}
											class="mt-0.5 block text-[10px] leading-snug text-slate-500"
										>
											{field.help}
										</span>
									{/if}
									{#if error}
										<span
											id={fieldErrorId(field.key)}
											class="mt-1 block text-[11px] text-red-600"
											role="alert"
										>
											{error}
										</span>
									{/if}
								</span>
							</label>
						{:else}
							<label class="block min-w-0 text-xs">
								<span class="block font-medium text-slate-700">
									{field.label}
									<span class="ml-1 break-all font-mono text-[10px] font-normal text-slate-400">
										{field.configKey}
									</span>
								</span>
								{#if field.kind === 'select'}
									<select
										class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {error
											? 'border-red-300'
											: 'border-slate-300'}"
										value={String(draft.fields[field.key] ?? '')}
										onchange={(event) => setField(field.key, event.currentTarget.value)}
										disabled={disabledControl}
										aria-invalid={error ? 'true' : undefined}
										aria-describedby={
											error
												? fieldErrorId(field.key)
												: field.help
													? fieldHelpId(field.key)
													: undefined
										}
									>
										{#each field.options ?? [] as option (option.value)}
											<option value={option.value}>{option.label}</option>
										{/each}
									</select>
								{:else}
									<input
										type="text"
										inputmode={field.kind === 'number'
											? 'numeric'
											: field.kind === 'float'
												? 'decimal'
												: undefined}
										class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {error
											? 'border-red-300'
											: 'border-slate-300'}"
										placeholder={field.placeholder}
										value={String(draft.fields[field.key] ?? '')}
										oninput={(event) => setField(field.key, event.currentTarget.value)}
										disabled={disabledControl}
										aria-invalid={error ? 'true' : undefined}
										aria-describedby={
											error
												? fieldErrorId(field.key)
												: field.help
													? fieldHelpId(field.key)
													: undefined
										}
									/>
								{/if}
								{#if field.help}
									<span
										id={fieldHelpId(field.key)}
										class="mt-0.5 block text-[10px] leading-snug text-slate-500"
									>
										{field.help}
									</span>
								{/if}
								{#if error}
									<span
										id={fieldErrorId(field.key)}
										class="mt-1 block text-[11px] text-red-600"
										role="alert"
									>
										{error}
									</span>
								{/if}
							</label>
						{/if}
					{/each}

					{#if group.id === 'storage'}
						{@const passwordError = fieldError(PASSWORD_FIELD_KEY)}
						<fieldset
							class="min-w-0 rounded-md border p-2 text-xs md:col-span-2 xl:col-span-3 {passwordError
								? 'border-red-300 bg-red-50/40'
								: 'border-slate-200 bg-slate-50/60'}"
						>
							<legend class="px-1 font-medium text-slate-700">
								ClickHouse 密码
								<span class="ml-1 font-mono text-[10px] font-normal text-slate-400">
									storage.clickhouse.password
								</span>
							</legend>
							<div class="flex flex-wrap items-center gap-2">
								<span
									class="inline-flex rounded-full px-2 py-0.5 text-[10px] font-medium ring-1 {settings.storage_clickhouse_password_configured
										? 'bg-emerald-50 text-emerald-700 ring-emerald-200'
										: 'bg-slate-100 text-slate-600 ring-slate-200'}"
								>
									{settings.storage_clickhouse_password_configured ? '已配置密码' : '未配置密码'}
								</span>
								<span class="text-[11px] text-slate-500">
									已保存的密码不会回显；GET 只返回 *** 或已配置标记。
								</span>
							</div>
							<div class="mt-2 flex flex-wrap gap-x-4 gap-y-1.5">
								<label class="inline-flex items-center gap-1.5">
									<input
										type="radio"
										name="clickhouse-password-mode"
										class="h-3.5 w-3.5 border-slate-300 text-sky-600"
										checked={draft.passwordMode === 'keep'}
										onchange={() => setPasswordMode('keep')}
										disabled={disabled || saving}
									/>
									<span>保持不变（不发送该字段）</span>
								</label>
								<label class="inline-flex items-center gap-1.5">
									<input
										type="radio"
										name="clickhouse-password-mode"
										class="h-3.5 w-3.5 border-slate-300 text-sky-600"
										checked={draft.passwordMode === 'set'}
										onchange={() => setPasswordMode('set')}
										disabled={disabled || saving}
									/>
									<span>设置新密码</span>
								</label>
								<label
									class="inline-flex items-center gap-1.5 {settings.storage_clickhouse_password_configured
										? ''
										: 'opacity-50'}"
								>
									<input
										type="radio"
										name="clickhouse-password-mode"
										class="h-3.5 w-3.5 border-slate-300 text-sky-600"
										checked={draft.passwordMode === 'clear'}
										onchange={() => setPasswordMode('clear')}
										disabled={disabled || saving || !settings.storage_clickhouse_password_configured}
									/>
									<span>清除已配置密码（发送空串）</span>
								</label>
							</div>
							{#if draft.passwordMode === 'set'}
								<label class="mt-2 block min-w-0">
									<span class="text-[11px] text-slate-600">新密码（提交后仅回显为 ***）</span>
									<input
										type="password"
										autocomplete="new-password"
										class="mt-1 w-full max-w-md min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {passwordError
											? 'border-red-300'
											: 'border-slate-300'}"
										placeholder="输入新密码；不会预填已有密码"
										value={draft.passwordValue}
										oninput={(event) => setPasswordValue(event.currentTarget.value)}
										disabled={disabled || saving}
										aria-invalid={passwordError ? 'true' : undefined}
										aria-describedby={passwordError ? fieldErrorId(PASSWORD_FIELD_KEY) : undefined}
									/>
								</label>
							{:else if draft.passwordMode === 'clear'}
								<p class="mt-2 text-[11px] text-amber-700">
									将发送 <code class="font-mono">""</code>（空串）以清除已保存的 ClickHouse 密码；应用后生效。
								</p>
							{/if}
							<p class="mt-2 text-[10px] leading-snug text-slate-500">
								语义：保持不变 = 省略该字段；*** = 保持；""（空串）= 清除；其他值 = 设置新密码。新密码不能输入
								***。
							</p>
							{#if passwordError}
								<span
									id={fieldErrorId(PASSWORD_FIELD_KEY)}
									class="mt-1 block text-[11px] text-red-600"
									role="alert"
								>
									{passwordError}
								</span>
							{/if}
						</fieldset>
					{/if}

					{#if group.id === 'rules'}
						<div class="min-w-0 rounded-md border border-slate-200 bg-slate-50/60 p-3 text-xs md:col-span-2 xl:col-span-3">
							<h4 class="font-medium text-slate-800">规则源</h4>
							<p class="mt-0.5 text-[11px] text-slate-500">
								规则源 URL 与启停为只读，增删改规则源需通过导入配置 TOML 完成。Auth-Key 为
								write-only：已保存值不会回显，留空保持不变；填写新值表示设置/覆盖（不能输入
								***），勾选清除会发送 ""（空串）。
							</p>
							{#if settings.rule_sources.length === 0}
								<p class="mt-2 text-[11px] text-slate-500">暂无配置的规则源。</p>
							{:else}
								<ul
									aria-label="规则源列表"
									class="mt-2 divide-y divide-slate-200 rounded-md border border-slate-200 bg-white"
								>
									{#each settings.rule_sources as source (source.name)}
										{@const fieldKey = ruleAuthKeyFieldKey(source.name)}
										{@const error = fieldError(fieldKey)}
										{@const intent = ruleAuthKeyIntent(source, draft)}
										{@const clearChecked = ruleAuthKeyClearChecked(draft, source.name)}
										<li class="min-w-0 px-2.5 py-2">
											<div class="flex min-w-0 flex-wrap items-start justify-between gap-2">
												<div class="min-w-0">
													<p class="font-medium text-slate-800">{source.name}</p>
													<p class="break-all font-mono text-[10px] text-slate-400">{source.url}</p>
												</div>
												<div class="flex shrink-0 flex-wrap items-center gap-1.5">
													<span
														class="rounded-full px-1.5 py-0.5 text-[10px] font-medium ring-1 {source.enabled
															? 'bg-emerald-50 text-emerald-700 ring-emerald-200'
															: 'bg-slate-100 text-slate-600 ring-slate-200'}"
													>
														{source.enabled ? '已启用' : '已禁用'}
													</span>
													<span
														class="rounded-full px-1.5 py-0.5 text-[10px] font-medium ring-1 {source.auth_key_configured
															? 'bg-sky-50 text-sky-700 ring-sky-200'
															: 'bg-slate-100 text-slate-600 ring-slate-200'}"
														aria-label={`Auth-Key 状态：${source.auth_key_configured ? '已配置' : '未配置'}`}
													>
														{source.auth_key_configured ? '已配置' : '未配置'}
													</span>
													<span
														class="rounded-full px-1.5 py-0.5 text-[10px] font-medium ring-1 {intent === 'set'
															? 'bg-sky-50 text-sky-700 ring-sky-200'
															: intent === 'clear'
																? 'bg-amber-50 text-amber-700 ring-amber-200'
																: 'bg-slate-100 text-slate-600 ring-slate-200'}"
														data-rule-auth-key-intent={intent}
													>
														{RULE_AUTH_KEY_INTENT_LABELS[intent]}
													</span>
												</div>
											</div>
											<div class="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
												<div class="min-w-0">
													<label class="block min-w-0">
														<span class="block text-[11px] font-medium text-slate-700">
															Auth-Key（write-only，留空保持不变）
														</span>
														<input
															type="password"
															autocomplete="new-password"
															class="mt-1 w-full min-w-0 rounded-md border bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100 {error
																? 'border-red-300'
																: 'border-slate-300'}"
															aria-label={`规则源 ${source.name} Auth-Key`}
															placeholder={clearChecked
																? '已勾选清除，输入已禁用'
																: source.auth_key_configured
																	? '留空保持不变；输入新值设置或覆盖'
																	: '输入 Auth-Key 以设置'}
															value={ruleAuthKeyValue(draft, source.name)}
															oninput={(event) =>
																setRuleAuthKeyValue(source.name, event.currentTarget.value)}
															disabled={disabled || saving || clearChecked}
															aria-invalid={error ? 'true' : undefined}
															aria-describedby={error ? fieldErrorId(fieldKey) : undefined}
														/>
													</label>
													{#if error}
														<span
															id={fieldErrorId(fieldKey)}
															class="mt-1 block text-[11px] text-red-600"
															role="alert"
														>
															{error}
														</span>
													{/if}
												</div>
												<div class="min-w-0">
													<label
														class="inline-flex items-start gap-1.5 {source.auth_key_configured
															? ''
															: 'opacity-60'}"
													>
														<input
															type="checkbox"
															class="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-slate-300 text-sky-600"
															aria-label={`清除规则源 ${source.name} 的 Auth-Key`}
															checked={clearChecked}
															onchange={(event) =>
																setRuleAuthKeyClear(source.name, event.currentTarget.checked)}
															disabled={disabled || saving || !source.auth_key_configured}
														/>
														<span class="min-w-0">
															<span class="block font-medium text-slate-700">清除该源 Auth-Key</span>
															<span class="mt-0.5 block text-[10px] leading-snug text-slate-500">
																{#if !source.auth_key_configured}
																	当前未配置 Auth-Key，无可清除的值；填写新值可设置。
																{:else if clearChecked}
																	将发送 <code class="font-mono">""</code>（空串）清除已保存的 Auth-Key；应用后生效。
																{:else}
																	已配置；勾选后本次发送 <code class="font-mono">""</code>（空串）清除，取消勾选可改为输入新值。
																{/if}
															</span>
														</span>
													</label>
												</div>
											</div>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					{/if}
				</div>
			</div>
		{/if}
	{/each}

	<section class="min-w-0 rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600">
		<h3 class="text-xs font-semibold text-slate-800">只读 bootstrap 字段（不可经设置或导入修改）</h3>
		<p class="mt-1 leading-snug">
			GET /api/v1/settings 不返回这些进程启动期字段；PATCH/导入如尝试修改会返回 400
			bootstrap 只读键错误。需要修改时请编辑配置文件并重启 sentinel serve。
		</p>
		<ul class="mt-1.5 flex flex-wrap gap-1.5">
			{#each BOOTSTRAP_READONLY_KEYS as item (item.key)}
				<li class="rounded border border-slate-200 bg-white px-1.5 py-0.5">
					<span class="text-slate-700">{item.label}</span>
					<span class="ml-1 font-mono text-[10px] text-slate-400">{item.key}</span>
				</li>
			{/each}
		</ul>
	</section>

	<div class="sticky bottom-0 z-10 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white/95 px-3 py-2 shadow-sm backdrop-blur">
		<div class="min-w-0 text-[11px] text-slate-500">
			{#if submitAttempted && validationErrorCount > 0}
				<span class="text-red-600" role="alert">请修正标出的 {validationErrorCount} 处字段错误。</span>
			{:else if dirtyCount > 0}
				<span>已修改 {dirtyCount} 项；保存草稿不会自动应用。</span>
			{:else}
				<span>修改字段后可保存草稿；保存成功后页面会刷新并显示 diff。</span>
			{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
				onclick={resetDraft}
				disabled={disabled || saving || (dirtyCount === 0 && !stale)}
			>
				{stale ? '放弃草稿并加载最新配置' : '重置更改'}
			</button>
			<button
				type="submit"
				class="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-50"
				disabled={disabled || saving || dirtyCount === 0 || !settings.editable}
			>
				{saving ? '保存中…' : '保存草稿（PATCH）'}
			</button>
		</div>
	</div>
</form>
