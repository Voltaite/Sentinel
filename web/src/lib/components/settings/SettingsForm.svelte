<script lang="ts">
	import { resolve } from '$app/paths';
	import { onDestroy, untrack } from 'svelte';

	import type { SettingsPatch, SettingsSummary } from '$lib/api/client';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { sourceDescription, sourceDisplayName, sourceFormatLabel } from '$lib/rules/format';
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
		ruleSourceAuthKeyHint,
		ruleSourceNeedsAuthKey,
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

	const FIELD_ID_INDEX: Record<string, number> = Object.fromEntries(
		SETTINGS_FIELDS.map((field, index) => [field.key, index])
	);

	function fieldIdPart(key: string): string {
		if (key === PASSWORD_FIELD_KEY) return 'password';
		const index = FIELD_ID_INDEX[key];
		return index === undefined ? 'other' : String(index);
	}

	const fieldHelpId = (key: string): string => `field-${fieldIdPart(key)}-help`;
	const fieldErrorId = (key: string): string => `field-${fieldIdPart(key)}-error`;
	const ruleAuthKeyErrorId = (index: number): string => `rule-source-credential-${index}-error`;
	function fieldTestId(key: string): string {
		const slug = key
			.replace(/^storage_clickhouse_/, 'storage_db_')
			.replace(/^ingest_eve_/, 'ingest_event_')
			.replace(/^capture_ring_dir$/, 'capture_cache_dir')
			.replace(/^pcap_ring_/, 'pcap_cache_')
			.replace(/^geoip_/, 'geo_')
			.replaceAll('_', '-');
		return `setting-${slug}`;
	}
</script>

<form class="min-w-0 space-y-4" onsubmit={(event) => void handleSubmit(event)} novalidate>
	<div class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">配置编辑（草稿）</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				编辑后保存为草稿，不会立即生效；需再到“应用与版本”执行应用。
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2 text-[11px]">
			<span
				class="badge {dirtyCount > 0
					? 'border-warn-line bg-warn-bg text-warn'
					: 'border-line bg-sunken text-ink-3'}"
			>
				{dirtyCount > 0 ? `未保存更改 ${dirtyCount} 项` : '没有未保存更改'}
			</span>
			{#if settings.editable}
				<span class="text-ink-3">当前配置可编辑</span>
			{:else}
				<span class="text-warn">当前配置不可编辑</span>
			{/if}
		</div>
	</div>

	<div
		class="flex flex-wrap items-center gap-1 border-b border-line"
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
				class="tab gap-1.5 {activeGroup === group.id ? 'tab-active' : ''}"
				onclick={() => (activeGroup = group.id)}
			>
				<span>{group.label}</span>
				{#if dirty > 0}
					<span
						class="num inline-flex h-4 items-center border border-warn-line bg-warn-bg px-1 text-[11px] leading-none font-semibold text-warn"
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
				class="panel-sunken min-w-0 p-3"
			>
				<header class="mb-3">
					<h3 class="text-[13px] leading-[18px] font-semibold text-ink">{group.label}</h3>
					<p class="mt-0.5 text-[12px] leading-snug text-ink-3">{group.description}</p>
				</header>

				<div class="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
					{#each activeFields as field (field.key)}
						{@const error = fieldError(field.key)}
						{@const disabledControl = disabled || saving}
						{#if field.kind === 'boolean'}
							<label
								class="flex min-w-0 items-start gap-2 border p-2.5 text-[12px] {error
									? 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg'
									: 'border-line bg-surface'}"
								data-testid={fieldTestId(field.key)}
							>
								<input
									type="checkbox"
									class="mt-0.5 h-3.5 w-3.5 shrink-0 accent-primary"
									checked={draft.fields[field.key] === true}
									onchange={(event) => setField(field.key, event.currentTarget.checked)}
									disabled={disabledControl}
									aria-invalid={error ? 'true' : undefined}
									aria-describedby={error ? fieldErrorId(field.key) : undefined}
								/>
								<span class="min-w-0">
									<span class="block font-medium text-ink">{field.label}</span>
									{#if field.help}
										<span
											id={fieldHelpId(field.key)}
											class="mt-1 block text-[11px] leading-snug text-ink-3"
										>
											{field.help}
										</span>
									{/if}
									{#if error}
										<span
											id={fieldErrorId(field.key)}
											class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
											role="alert"
										>
											{error}
										</span>
									{/if}
								</span>
							</label>
						{:else}
							<label class="block min-w-0" data-testid={fieldTestId(field.key)}>
								<span class="field-label font-medium text-ink-2">
									{field.label}
								</span>
								{#if field.kind === 'select'}
									<select
										class="input mt-1 min-w-0 {error ? 'border-danger' : ''}"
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
										class="input mt-1 min-w-0 {field.kind === 'number' || field.kind === 'float'
											? 'num'
											: ''} {error ? 'border-danger' : ''}"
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
										class="mt-1 block text-[11px] leading-snug text-ink-3"
									>
										{field.help}
									</span>
								{/if}
								{#if error}
									<span
										id={fieldErrorId(field.key)}
										class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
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
							class="min-w-0 border p-3 text-[12px] md:col-span-2 xl:col-span-3 {passwordError
								? 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg'
								: 'border-line bg-surface'}"
							aria-labelledby="storage-password-title"
						>
							<legend class="sr-only">数据存储密码</legend>
							<div class="flex items-center gap-1 px-1">
								<span id="storage-password-title" class="font-medium text-ink-2">数据存储密码</span>
								<InfoHint
									label="数据存储密码"
									text="保持不变不会改动现有密码；设置新密码会覆盖现有密码；清除会删除现有密码。已保存的密码不会回显，导入配置时 *** 表示保持原值、空串表示清除。"
								/>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<span
									class="badge {settings.storage_clickhouse_password_configured
										? 'border-ok-line bg-ok-bg text-ok'
										: 'border-line bg-sunken text-ink-3'}"
								>
									{settings.storage_clickhouse_password_configured ? '已配置密码' : '未配置密码'}
								</span>
								<span class="text-[11px] text-ink-3">
									已保存的密码不会回显，仅显示是否已配置。
								</span>
							</div>
							<div class="mt-2.5 flex flex-wrap gap-x-4 gap-y-1.5">
								<label class="inline-flex items-center gap-1.5">
									<input
										type="radio"
										name="storage-password-mode"
										class="h-3.5 w-3.5 accent-primary"
										checked={draft.passwordMode === 'keep'}
										onchange={() => setPasswordMode('keep')}
										disabled={disabled || saving}
									/>
									<span>保持不变</span>
								</label>
								<label class="inline-flex items-center gap-1.5">
									<input
										type="radio"
										name="storage-password-mode"
										class="h-3.5 w-3.5 accent-primary"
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
										name="storage-password-mode"
										class="h-3.5 w-3.5 accent-primary"
										checked={draft.passwordMode === 'clear'}
										onchange={() => setPasswordMode('clear')}
										disabled={disabled || saving || !settings.storage_clickhouse_password_configured}
									/>
									<span>清除已配置密码</span>
								</label>
							</div>
							{#if draft.passwordMode === 'set'}
								<label class="mt-2.5 block min-w-0">
									<span class="field-label">新密码（保存后不会回显）</span>
									<input
										type="password"
										autocomplete="new-password"
										class="input mt-1 max-w-md min-w-0 {passwordError ? 'border-danger' : ''}"
										placeholder="输入新密码；不会预填已有密码"
										value={draft.passwordValue}
										oninput={(event) => setPasswordValue(event.currentTarget.value)}
										disabled={disabled || saving}
										aria-invalid={passwordError ? 'true' : undefined}
										aria-describedby={passwordError ? fieldErrorId(PASSWORD_FIELD_KEY) : undefined}
									/>
								</label>
							{:else if draft.passwordMode === 'clear'}
								<p class="mt-2 text-[11px] text-warn">
									将清除已保存的数据存储密码；应用后生效。
								</p>
							{/if}
							<p class="mt-2 text-[11px] leading-snug text-ink-3">
								新密码不能输入 ***；如需保留现有密码请选择“保持不变”。
							</p>
							{#if passwordError}
								<span
									id={fieldErrorId(PASSWORD_FIELD_KEY)}
									class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
									role="alert"
								>
									{passwordError}
								</span>
							{/if}
						</fieldset>
					{/if}

					{#if group.id === 'rules'}
						<div class="min-w-0 border border-line bg-surface p-3 text-[12px] md:col-span-2 xl:col-span-3">
							<div class="flex min-w-0 flex-wrap items-center gap-1">
								<h4 class="text-[12px] leading-[17px] font-semibold text-ink">规则源</h4>
								<InfoHint
									label="规则源"
									text="规则源按功能名称展示，具体来源地址与许可署名信息见「关于与许可」页。"
								/>
							</div>
							<p class="mt-1 text-[11px] leading-snug text-ink-3">
								规则源地址与启停为只读；增删改规则源需通过导入配置完成。访问密钥留空保持不变，填写新值将覆盖，勾选清除会移除已保存的密钥。许可与署名见
								<a
									href={resolve('/about')}
									class="font-medium text-link hover:text-link-hover hover:underline">关于与许可</a>。
							</p>
							{#if settings.rule_sources.length === 0}
								<p class="mt-2 text-[12px] text-ink-3">暂无配置的规则源。</p>
							{:else}
								<ul
									role="list"
									aria-label="规则源列表"
									class="mt-2.5 divide-y divide-line overflow-hidden border border-line bg-surface"
								>
									{#each settings.rule_sources as source, sourceIndex (source.name)}
										{@const displayName = sourceDisplayName(source.name)}
										{@const credentialConfigured = source.auth_key_configured}
										{@const fieldKey = ruleAuthKeyFieldKey(source.name)}
										{@const error = fieldError(fieldKey)}
										{@const intent = ruleAuthKeyIntent(source, draft)}
										{@const clearChecked = ruleAuthKeyClearChecked(draft, source.name)}
										{@const needsAuthKey = ruleSourceNeedsAuthKey(
											source.url,
											source.auth_key_configured,
											source.enabled
										)}
										{@const authKeyHint = ruleSourceAuthKeyHint(source, draft)}
										{@const description = sourceDescription(source.name)}
										<li
											class="min-w-0 px-3 py-2.5"
											data-testid="rule-source-row"
											data-source-index={sourceIndex}
										>
											<div class="flex min-w-0 flex-wrap items-start justify-between gap-2">
												<div class="min-w-0">
													<p class="font-medium text-ink">{displayName}</p>
													{#if description}
														<p
															class="mt-0.5 break-words text-[11px] leading-snug text-ink-3"
															data-rule-source-description
														>
															{description}
														</p>
													{/if}
													<p class="text-[11px] text-ink-3">
														源类型：{sourceFormatLabel(source.format)}
													</p>
													{#if authKeyHint}
														<p
															class="mt-1 min-w-0 break-words text-[11px] leading-snug text-warn"
															data-rule-credential-hint
														>
															{authKeyHint}
														</p>
													{/if}
												</div>
												<div class="flex shrink-0 flex-wrap items-center gap-1.5">
													<span
														class="badge {source.enabled
															? 'border-ok-line bg-ok-bg text-ok'
															: 'border-line bg-sunken text-ink-3'}"
													>
														{source.enabled ? '已启用' : '已禁用'}
													</span>
													<span
														class="badge {source.auth_key_configured
															? 'border-primary-line bg-primary-tint text-primary'
															: 'border-line bg-sunken text-ink-3'}"
														aria-label={`访问密钥状态：${credentialConfigured ? '已配置' : '未配置'}`}
													>
														{source.auth_key_configured ? '已配置' : '未配置'}
													</span>
													{#if needsAuthKey}
														<span
															class="badge border-warn-line bg-warn-bg text-warn"
															data-rule-credential-needed
														>
															需要访问密钥
														</span>
													{/if}
													<span
														class="badge {intent === 'set'
															? 'border-primary-line bg-primary-tint text-primary'
															: intent === 'clear'
																? 'border-warn-line bg-warn-bg text-warn'
																: 'border-line bg-sunken text-ink-3'}"
														data-rule-credential-intent={intent}
													>
														{RULE_AUTH_KEY_INTENT_LABELS[intent]}
													</span>
												</div>
											</div>
											<div class="mt-2.5 grid grid-cols-1 gap-2.5 md:grid-cols-2">
												<div class="min-w-0">
													<label class="block min-w-0">
														<span class="field-label">
															访问密钥（留空保持不变）
														</span>
														<input
															type="password"
															autocomplete="new-password"
															class="input mt-1 min-w-0 {error ? 'border-danger' : ''}"
															aria-label={`规则源 ${displayName} 访问密钥`}
															data-testid={`rule-source-credential-${sourceIndex}`}
															placeholder={clearChecked
																? '已勾选清除，输入已禁用'
																: source.auth_key_configured
																	? '留空保持不变；输入新值设置或覆盖'
																	: '输入访问密钥以设置'}
															value={ruleAuthKeyValue(draft, source.name)}
															oninput={(event) =>
																setRuleAuthKeyValue(source.name, event.currentTarget.value)}
															disabled={disabled || saving || clearChecked}
															aria-invalid={error ? 'true' : undefined}
															aria-describedby={error ? ruleAuthKeyErrorId(sourceIndex) : undefined}
														/>
													</label>
													{#if error}
														<span
															id={ruleAuthKeyErrorId(sourceIndex)}
															class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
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
															class="mt-0.5 h-3.5 w-3.5 shrink-0 accent-primary"
															aria-label={`清除规则源 ${displayName} 的访问密钥`}
															data-testid={`rule-source-clear-${sourceIndex}`}
															checked={clearChecked}
															onchange={(event) =>
																setRuleAuthKeyClear(source.name, event.currentTarget.checked)}
															disabled={disabled || saving || !source.auth_key_configured}
														/>
														<span class="min-w-0">
															<span class="block font-medium text-ink-2">清除该源访问密钥</span>
															<span class="mt-1 block text-[11px] leading-snug text-ink-3">
																{#if !source.auth_key_configured}
																	当前未配置访问密钥，无可清除的值；填写新值可设置。
																{:else if clearChecked}
																	将清除已保存的访问密钥；应用后生效。
																{:else}
																	已配置；勾选后会清除已保存的访问密钥，取消勾选可改为输入新值。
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

	<section class="panel-sunken min-w-0 p-3 text-[12px] text-ink-2">
		<h3 class="text-[13px] leading-[18px] font-semibold text-ink">只读启动配置（不可经设置或导入修改）</h3>
		<p class="mt-1 leading-snug">
			这些字段在服务启动时读取，设置页面与导入配置均不会返回或修改；尝试修改会被拒绝。需要修改时请编辑配置文件并重启 Sentinel 服务。
		</p>
		<ul class="mt-2 flex flex-wrap gap-1.5">
			{#each BOOTSTRAP_READONLY_KEYS as item, itemIndex (item.key)}
				<li
					class="border border-line bg-surface px-1.5 py-0.5"
					data-testid={`readonly-setting-${itemIndex}`}
				>
					<span class="text-ink-2">{item.label}</span>
				</li>
			{/each}
		</ul>
	</section>

	<div class="sticky bottom-0 z-10 flex flex-wrap items-center justify-between gap-2 border-t border-line bg-surface px-3 py-2">
		<div class="min-w-0 text-[12px] text-ink-3">
			{#if submitAttempted && validationErrorCount > 0}
				<span class="text-danger" role="alert">请修正标出的 {validationErrorCount} 处字段错误。</span>
			{:else if dirtyCount > 0}
				<span>已修改 {dirtyCount} 项；保存草稿不会自动应用。</span>
			{:else}
				<span>修改字段后可保存草稿；保存成功后页面会刷新并显示差异。</span>
			{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={resetDraft}
				disabled={disabled || saving || (dirtyCount === 0 && !stale)}
			>
				{stale ? '放弃草稿并加载最新配置' : '重置更改'}
			</button>
			<button
				type="submit"
				class="btn btn-md btn-primary"
				disabled={disabled || saving || dirtyCount === 0 || !settings.editable}
			>
				{saving ? '保存中…' : '保存草稿'}
			</button>
		</div>
	</div>
</form>
