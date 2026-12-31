<script lang="ts">
	import { resolve } from '$app/paths';
	import { onDestroy, tick, untrack } from 'svelte';

	import type { SettingsSummary } from '$lib/api/client';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import {
		clearConfigFieldGroup,
		clearLocate,
		hasStagedConfigReplace,
		pendingState,
		removeConfigReplace,
		stageConfigFields
	} from '$lib/pending/queue.svelte';
	import type {
		LocateTarget,
		StageConfigFieldsInput,
		ValidationIssue
	} from '$lib/pending/types';
	import {
		groupRuleSources,
		sourceDescription,
		sourceDisplayName,
		sourceFormatLabel
	} from '$lib/rules/format';
	import { BOOTSTRAP_READONLY_KEYS } from '$lib/settings/labels';
	import {
		AI_API_KEY_FIELD_KEY,
		PASSWORD_FIELD_KEY,
		RULE_AUTH_KEY_INTENT_LABELS,
		RULE_AUTH_KEY_PREFIX,
		SETTINGS_FIELDS,
		SETTINGS_FIELD_BY_KEY,
		SETTINGS_GROUPS,
		buildPatch,
		canonicalFieldValue,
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
	import { dialogFocus } from '$lib/ui/dialog';

	interface Props {
		settings: SettingsSummary;
		disabled?: boolean;
		saving?: boolean;
		onDirtyChange?: (dirty: boolean) => void;
		stale?: boolean;
		onResetToLatest?: () => void;
	}

	let {
		settings,
		disabled = false,
		saving = false,
		onDirtyChange,
		stale = false,
		onResetToLatest
	}: Props = $props();

	const initial: SettingsDraft = untrack(() => settingsToDraft(settings));

	function hydrateDraftFromQueue(baseDraft: SettingsDraft): {
		draft: SettingsDraft;
		hadContribution: boolean;
	} {
		const item = pendingState.items.find(
			(entry) => entry.key === 'settings:config' && entry.op === 'settings.patch'
		);
		const contribution = item?.contributions?.config;
		if (!contribution) return { draft: baseDraft, hadContribution: false };
		const patch = contribution.patch as Record<string, unknown>;
		for (const field of SETTINGS_FIELDS) {
			if (!(field.key in patch)) continue;
			const value = patch[field.key];
			if (field.kind === 'boolean') {
				baseDraft.fields[field.key] = Boolean(value);
			} else if (field.kind === 'uids' || field.kind === 'list') {
				baseDraft.fields[field.key] = Array.isArray(value)
					? value.map(String).join(', ')
					: String(value ?? '');
			} else {
				baseDraft.fields[field.key] =
					value === null || value === undefined ? '' : String(value);
			}
		}
		if ('storage_clickhouse_password' in patch) {
			const password = patch.storage_clickhouse_password;
			if (password === '') {
				baseDraft.passwordMode = 'clear';
				baseDraft.passwordValue = '';
			} else {
				baseDraft.passwordMode = 'set';
				baseDraft.passwordValue = String(password ?? '');
			}
		}
		if ('ai_api_key' in patch) {
			const aiApiKey = patch.ai_api_key;
			if (aiApiKey === '') {
				baseDraft.aiApiKeyMode = 'clear';
				baseDraft.aiApiKeyValue = '';
			} else {
				baseDraft.aiApiKeyMode = 'set';
				baseDraft.aiApiKeyValue = String(aiApiKey ?? '');
			}
		}
		const ruleKeys = patch.rule_source_auth_keys;
		if (ruleKeys && typeof ruleKeys === 'object') {
			for (const [name, value] of Object.entries(ruleKeys as Record<string, unknown>)) {
				const slot = ruleAuthKeySlot(name);
				if (value === '') {
					baseDraft.ruleAuthKeyClear[slot] = true;
					baseDraft.ruleAuthKeyValues[slot] = '';
				} else {
					baseDraft.ruleAuthKeyClear[slot] = false;
					baseDraft.ruleAuthKeyValues[slot] = String(value ?? '');
				}
			}
		}
		return { draft: baseDraft, hadContribution: true };
	}

	const hydrated = untrack(() => hydrateDraftFromQueue(settingsToDraft(settings)));
	let draft = $state<SettingsDraft>(hydrated.draft);
	let activeGroup = $state<SettingsGroupId>('capture');
	let formEl: HTMLFormElement | undefined = $state();
	let replaceConflictOpen = $state(false);
	let lastConfigResetNonce = untrack(() => pendingState.configResetNonce);

	let preview = $derived(
		buildPatch(initial, draft, {
			passwordConfigured: settings.storage_clickhouse_password_configured,
			aiApiKeyConfigured: settings.ai_api_key_configured,
			ruleSources: settings.rule_sources
		})
	);
	let dirtyCount = $derived(preview.changed.length);
	let dirtyByGroup = $derived(dirtyFieldsByGroup(initial, draft));
	let activeFields = $derived(fieldsForGroup(activeGroup));
	let validationErrorCount = $derived(Object.keys(preview.errors).length);
	let saveBusy = $derived(
		saving ||
			['saving', 'applying', 'restarting'].includes(pendingState.saveState) ||
			pendingState.restartCheckInFlight
	);
	let controlsDisabled = $derived(disabled || saveBusy);
	let stagedContribution = $derived(
		pendingState.items.some(
			(item) =>
				item.key === 'settings:config' &&
				item.op === 'settings.patch' &&
				Boolean(item.contributions?.config)
		)
	);

	let skipFirstSync = hydrated.hadContribution;

	$effect(() => {
		onDirtyChange?.(dirtyCount > 0);
	});

	onDestroy(() => {
		onDirtyChange?.(false);
	});

	$effect(() => {
		const nonce = pendingState.configResetNonce;
		if (nonce === lastConfigResetNonce) return;
		lastConfigResetNonce = nonce;
		resetDraftFromQueue();
	});

	function resetDraftFromQueue(): void {
		draft = resetDraftToInitial(initial);
		replaceConflictOpen = false;
		skipFirstSync = false;
	}

	$effect(() => {
		// Track edits through the derived preview; queue reads/writes stay untracked
		// so store mutations never feed back into this effect.
		void preview.changed;
		untrack(() => {
			if (skipFirstSync) {
				skipFirstSync = false;
				return;
			}
			syncDraftToQueue();
		});
	});

	function configContributionExists(): boolean {
		return pendingState.items.some(
			(item) =>
				item.key === 'settings:config' &&
				item.op === 'settings.patch' &&
				Boolean(item.contributions?.config)
		);
	}

	function buildContribution(): StageConfigFieldsInput {
		const validation: ValidationIssue[] = [];
		for (const field of Object.keys(preview.errors)) {
			const message = preview.errors[field];
			if (!message) continue;
			validation.push({ message, field, target: { tab: 'config', field } });
		}
		const base: Record<string, unknown> = {};
		for (const key of preview.changed) {
			if (
				key === PASSWORD_FIELD_KEY ||
				key === AI_API_KEY_FIELD_KEY ||
				key.startsWith(RULE_AUTH_KEY_PREFIX)
			) {
				base[key] = '';
				continue;
			}
			const field = SETTINGS_FIELD_BY_KEY[key];
			if (field) base[key] = canonicalFieldValue(field, initial.fields[field.key as FormFieldKey]);
		}
		return {
			patch: preview.patch,
			dirtyFields: [...preview.changed],
			base,
			validation,
			target: { tab: 'config' }
		};
	}

	function syncDraftToQueue(): void {
		if (saveBusy || replaceConflictOpen) return;
		if (preview.changed.length === 0) {
			if (!hasStagedConfigReplace() && configContributionExists()) {
				try {
					clearConfigFieldGroup('config');
				} catch {
					// A concurrent save may have made the queue busy.
				}
			}
			return;
		}
		if (hasStagedConfigReplace()) {
			replaceConflictOpen = true;
			return;
		}
		try {
			stageConfigFields('config', buildContribution());
		} catch {
			// The store rejects staging while saving; inputs are disabled then.
		}
	}

	function setField(key: FormFieldKey, value: FieldValue): void {
		draft.fields[key] = value;
	}

	function setPasswordMode(mode: SettingsDraft['passwordMode']): void {
		draft.passwordMode = mode;
		if (mode !== 'set') draft.passwordValue = '';
	}

	function setPasswordValue(value: string): void {
		draft.passwordValue = value;
	}

	function setAiApiKeyMode(mode: SettingsDraft['aiApiKeyMode']): void {
		draft.aiApiKeyMode = mode;
		if (mode !== 'set') draft.aiApiKeyValue = '';
	}

	function setAiApiKeyValue(value: string): void {
		draft.aiApiKeyValue = value;
	}

	function setRuleAuthKeyValue(sourceName: string, value: string): void {
		draft.ruleAuthKeyValues[ruleAuthKeySlot(sourceName)] = value;
	}

	function setRuleAuthKeyClear(sourceName: string, clear: boolean): void {
		const slot = ruleAuthKeySlot(sourceName);
		draft.ruleAuthKeyClear[slot] = clear;
		if (clear) draft.ruleAuthKeyValues[slot] = '';
	}

	function resetDraft(): void {
		if (controlsDisabled) return;
		if (!hasStagedConfigReplace() && configContributionExists()) {
			try {
				clearConfigFieldGroup('config');
			} catch {
				// Ignore a queue that became busy.
			}
		}
		draft = resetDraftToInitial(initial);
		replaceConflictOpen = false;
		skipFirstSync = false;
		if (stale && onResetToLatest) {
			onResetToLatest();
		}
	}

	function cancelReplaceConflict(): void {
		replaceConflictOpen = false;
		draft = resetDraftToInitial(initial);
	}

	function confirmReplaceConflict(): void {
		if (saveBusy) return;
		replaceConflictOpen = false;
		try {
			removeConfigReplace();
		} catch {
			return;
		}
		// Removing the replace item bumps configResetNonce; this edit intentionally
		// replaces it, so keep the local draft instead of resetting to initial.
		lastConfigResetNonce = pendingState.configResetNonce;
		if (preview.changed.length === 0) return;
		try {
			stageConfigFields('config', buildContribution());
		} catch {
			// Ignore a queue that became busy.
		}
	}

	function fieldError(key: string): string | undefined {
		return preview.errors[key];
	}

	const FIELD_ID_INDEX: Record<string, number> = Object.fromEntries(
		SETTINGS_FIELDS.map((field, index) => [field.key, index])
	);

	function fieldIdPart(key: string): string {
		if (key === PASSWORD_FIELD_KEY) return 'password';
		if (key === AI_API_KEY_FIELD_KEY) return 'ai-api-key';
		const index = FIELD_ID_INDEX[key];
		return index === undefined ? 'other' : String(index);
	}

	const fieldInputId = (key: string): string => `field-${fieldIdPart(key)}-input`;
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

	function isRuleAuthFieldKey(key: string): boolean {
		return key.startsWith(RULE_AUTH_KEY_PREFIX);
	}

	function isLocatableFieldKey(key: string): boolean {
		return (
			key === PASSWORD_FIELD_KEY ||
			key === AI_API_KEY_FIELD_KEY ||
			isRuleAuthFieldKey(key) ||
			Boolean(SETTINGS_FIELD_BY_KEY[key])
		);
	}

	function groupForFieldKey(key: string): SettingsGroupId | null {
		if (key === PASSWORD_FIELD_KEY) return 'storage';
		if (key === AI_API_KEY_FIELD_KEY) return 'ai';
		if (isRuleAuthFieldKey(key)) return 'rules';
		return SETTINGS_FIELD_BY_KEY[key]?.group ?? null;
	}

	function fieldElementFor(key: string): HTMLElement | null {
		const root = formEl;
		if (!root) return null;
		if (key === PASSWORD_FIELD_KEY) {
			return root.querySelector<HTMLElement>('[data-testid="setting-storage-password"]');
		}
		if (key === AI_API_KEY_FIELD_KEY) {
			return root.querySelector<HTMLElement>('[data-testid="setting-ai-api-key"]');
		}
		if (isRuleAuthFieldKey(key)) {
			const name = key.slice(RULE_AUTH_KEY_PREFIX.length);
			const index = settings.rule_sources.findIndex((source) => source.name === name);
			if (index < 0) return null;
			return root.querySelector<HTMLElement>(`[data-testid="rule-source-credential-${index}"]`);
		}
		if (!SETTINGS_FIELD_BY_KEY[key]) return null;
		return root.querySelector<HTMLElement>(`[data-testid="${fieldTestId(key)}"]`);
	}

	function focusFieldElement(key: string): boolean {
		const wrapper = fieldElementFor(key);
		if (!wrapper) return false;
		wrapper.scrollIntoView({ block: 'center' });
		let target: HTMLElement | null;
		if (key === PASSWORD_FIELD_KEY || key === AI_API_KEY_FIELD_KEY) {
			target =
				wrapper.querySelector<HTMLElement>('input[type="password"]') ??
				wrapper.querySelector<HTMLElement>('input[type="radio"]:checked') ??
				wrapper.querySelector<HTMLElement>('input[type="radio"]');
		} else if (isRuleAuthFieldKey(key)) {
			const name = key.slice(RULE_AUTH_KEY_PREFIX.length);
			const index = settings.rule_sources.findIndex((source) => source.name === name);
			if (wrapper instanceof HTMLInputElement && wrapper.disabled && index >= 0) {
				target =
					formEl?.querySelector<HTMLElement>(`[data-testid="rule-source-clear-${index}"]`) ??
					wrapper;
			} else {
				target = wrapper;
			}
		} else if (wrapper.matches('input,select,textarea,button')) {
			target = wrapper;
		} else {
			target = wrapper.querySelector<HTMLElement>('input,select,textarea,button');
		}
		const element = target ?? wrapper;
		element.focus();
		return true;
	}

	let handledLocateNonce = 0;
	$effect(() => {
		const request = pendingState.locateRequest;
		if (!request || request.target.tab !== 'config') return;
		if (request.target.anchor && !request.target.field) return;
		if (request.nonce === handledLocateNonce) return;
		handledLocateNonce = request.nonce;
		void locateField(request.target);
	});

	async function locateField(target: LocateTarget): Promise<void> {
		const errorKeys = Object.keys(preview.errors);
		let key: string | undefined = errorKeys[0] ?? target.field;
		if (!key || !isLocatableFieldKey(key)) key = undefined;
		if (key) {
			const group = groupForFieldKey(key);
			if (group && group !== activeGroup) {
				activeGroup = group;
				await tick();
			}
		}
		await tick();
		const focused = key ? focusFieldElement(key) : false;
		if (!focused) formEl?.scrollIntoView({ block: 'start' });
		clearLocate();
	}
</script>

<form
	bind:this={formEl}
	class="min-w-0 space-y-4"
	onsubmit={(event) => event.preventDefault()}
	novalidate
>
	<div class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">配置编辑</h2>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				编辑后更改会加入待保存队列，不会立即生效；点击顶栏保存后统一应用。
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2 text-[11px]">
			<span
				class="badge {dirtyCount > 0
					? 'border-warn-line bg-warn-bg text-warn'
					: 'border-line bg-sunken text-ink-3'}"
			>
				{dirtyCount > 0 ? `待保存更改 ${dirtyCount} 项` : '没有待保存更改'}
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
				class="tab gap-1.5 disabled:cursor-not-allowed disabled:opacity-50 {activeGroup === group.id
					? 'tab-active'
					: ''}"
				onclick={() => (activeGroup = group.id)}
				disabled={controlsDisabled}
			>
				<span>{group.label}</span>
				{#if dirty > 0}
					<span
						class="num inline-flex h-4 items-center border border-warn-line bg-warn-bg px-1 text-[11px] leading-none font-semibold text-warn"
						title={`${dirty} 项待保存更改`}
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
						{#if field.kind === 'boolean'}
							<div class="min-w-0" data-testid={fieldTestId(field.key)}>
								<label class="field-label" for={fieldInputId(field.key)}>
									{field.label}
								</label>
								<label
									class="check-row check-row-field mt-1 {error ? 'border-danger' : ''}"
								>
									<input
										type="checkbox"
										id={fieldInputId(field.key)}
										class="checkbox"
										checked={draft.fields[field.key] === true}
										onchange={(event) => setField(field.key, event.currentTarget.checked)}
										disabled={controlsDisabled}
										aria-invalid={error ? 'true' : undefined}
										aria-describedby={
											error
												? fieldErrorId(field.key)
												: field.help
													? fieldHelpId(field.key)
													: undefined
										}
									/>
									<span class="min-w-0">
										{draft.fields[field.key] === true ? '已启用' : '未启用'}
									</span>
								</label>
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
							</div>
						{:else}
							<label class="block min-w-0" data-testid={fieldTestId(field.key)}>
								<span class="field-label">
									{field.label}
								</span>
								{#if field.kind === 'select'}
									<select
										class="input mt-1 min-w-0 {error ? 'border-danger' : ''}"
										value={String(draft.fields[field.key] ?? '')}
										onchange={(event) => setField(field.key, event.currentTarget.value)}
										disabled={controlsDisabled}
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
										disabled={controlsDisabled}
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
							data-testid="setting-storage-password"
						>
							<legend class="sr-only">数据存储密码</legend>
							<div class="flex items-center gap-1 px-1">
								<span id="storage-password-title" class="field-label">数据存储密码</span>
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
								<label class="check-row">
									<input
										type="radio"
										name="storage-password-mode"
										class="radio mt-0.5"
										checked={draft.passwordMode === 'keep'}
										onchange={() => setPasswordMode('keep')}
										disabled={controlsDisabled}
									/>
									<span>保持不变</span>
								</label>
								<label class="check-row">
									<input
										type="radio"
										name="storage-password-mode"
										class="radio mt-0.5"
										checked={draft.passwordMode === 'set'}
										onchange={() => setPasswordMode('set')}
										disabled={controlsDisabled}
									/>
									<span>设置新密码</span>
								</label>
								<label class="check-row">
									<input
										type="radio"
										name="storage-password-mode"
										class="radio mt-0.5"
										checked={draft.passwordMode === 'clear'}
										onchange={() => setPasswordMode('clear')}
										disabled={controlsDisabled || !settings.storage_clickhouse_password_configured}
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
										disabled={controlsDisabled}
										aria-invalid={passwordError ? 'true' : undefined}
										aria-describedby={passwordError ? fieldErrorId(PASSWORD_FIELD_KEY) : undefined}
									/>
								</label>
							{:else if draft.passwordMode === 'clear'}
								<p class="mt-2 text-[11px] text-warn">
									将清除已保存的数据存储密码；点击顶栏保存应用后生效。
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

					{#if group.id === 'ai'}
						{@const aiApiKeyError = fieldError(AI_API_KEY_FIELD_KEY)}
						<fieldset
							class="min-w-0 border p-3 text-[12px] md:col-span-2 xl:col-span-3 {aiApiKeyError
								? 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg'
								: 'border-line bg-surface'}"
							aria-labelledby="ai-api-key-title"
							data-testid="setting-ai-api-key"
						>
							<legend class="sr-only">AI API 密钥</legend>
							<div class="flex items-center gap-1 px-1">
								<span id="ai-api-key-title" class="field-label">AI API 密钥</span>
								<InfoHint
									label="AI API 密钥"
									text="只写不读：已保存的密钥不会回显，页面仅显示是否已配置。保持不变不会改动现有密钥；设置新密钥会覆盖现有密钥；清除会删除现有密钥。调用会按模型服务计费。"
								/>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<span
									class="badge {settings.ai_api_key_configured
										? 'border-ok-line bg-ok-bg text-ok'
										: 'border-line bg-sunken text-ink-3'}"
								>
									{settings.ai_api_key_configured ? '已配置 API 密钥' : '未配置 API 密钥'}
								</span>
								<span class="text-[11px] text-ink-3">
									已保存的密钥不会回显，仅显示是否已配置；配置状态由服务端提供。
								</span>
							</div>
							<div class="mt-2.5 flex flex-wrap gap-x-4 gap-y-1.5">
								<label class="check-row">
									<input
										type="radio"
										name="ai-api-key-mode"
										class="radio mt-0.5"
										checked={draft.aiApiKeyMode === 'keep'}
										onchange={() => setAiApiKeyMode('keep')}
										disabled={controlsDisabled}
									/>
									<span>保持不变</span>
								</label>
								<label class="check-row">
									<input
										type="radio"
										name="ai-api-key-mode"
										class="radio mt-0.5"
										checked={draft.aiApiKeyMode === 'set'}
										onchange={() => setAiApiKeyMode('set')}
										disabled={controlsDisabled}
									/>
									<span>设置新密钥</span>
								</label>
								<label class="check-row">
									<input
										type="radio"
										name="ai-api-key-mode"
										class="radio mt-0.5"
										checked={draft.aiApiKeyMode === 'clear'}
										onchange={() => setAiApiKeyMode('clear')}
										disabled={controlsDisabled || !settings.ai_api_key_configured}
									/>
									<span>清除已配置密钥</span>
								</label>
							</div>
							{#if draft.aiApiKeyMode === 'set'}
								<label class="mt-2.5 block min-w-0">
									<span class="field-label">新 API 密钥（保存后不会回显）</span>
									<input
										type="password"
										autocomplete="new-password"
										class="input mt-1 max-w-md min-w-0 {aiApiKeyError
											? 'border-danger'
											: ''}"
										placeholder="输入新的 API 密钥；不会预填已有密钥"
										value={draft.aiApiKeyValue ?? ''}
										oninput={(event) => setAiApiKeyValue(event.currentTarget.value)}
										disabled={controlsDisabled}
										aria-invalid={aiApiKeyError ? 'true' : undefined}
										aria-describedby={aiApiKeyError
											? fieldErrorId(AI_API_KEY_FIELD_KEY)
											: undefined}
									/>
								</label>
							{:else if draft.aiApiKeyMode === 'clear'}
								<p class="mt-2 text-[11px] text-warn">
									将清除已保存的 AI API 密钥；点击顶栏保存应用后生效。
								</p>
							{/if}
							<p class="mt-2 text-[11px] leading-snug text-ink-3">
								新 API 密钥不能输入 ***；如需保留现有密钥请选择“保持不变”。模型调用会按模型服务计费。
							</p>
							{#if aiApiKeyError}
								<span
									id={fieldErrorId(AI_API_KEY_FIELD_KEY)}
									class="mt-1 block border-l-[3px] border-l-danger pl-1.5 text-[11px] text-danger"
									role="alert"
								>
									{aiApiKeyError}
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
									{#each groupRuleSources(settings.rule_sources) as group (group.category)}
										<li
											class="bg-sunken px-3 py-1.5 text-[11px] leading-[16px] font-semibold text-ink-2"
											data-rule-source-group={group.category}
										>
											{group.label}
										</li>
										{#each group.entries as entry (entry.source.name)}
											{@const source = entry.source}
											{@const sourceIndex = entry.index}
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
															disabled={controlsDisabled || clearChecked}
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
													<label class="check-row">
														<input
															type="checkbox"
															class="checkbox mt-0.5"
															aria-label={`清除规则源 ${displayName} 的访问密钥`}
															data-testid={`rule-source-clear-${sourceIndex}`}
															checked={clearChecked}
															onchange={(event) =>
																setRuleAuthKeyClear(source.name, event.currentTarget.checked)}
															disabled={controlsDisabled || !source.auth_key_configured}
														/>
														<span class="min-w-0">
															<span class="field-label">清除该源访问密钥</span>
															<span class="mt-1 block text-[11px] leading-snug text-ink-3">
																{#if !source.auth_key_configured}
																	当前未配置访问密钥，无可清除的值；填写新值可设置。
																{:else if clearChecked}
																	将清除已保存的访问密钥；点击顶栏保存应用后生效。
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
			{#if validationErrorCount > 0}
				<span class="text-danger" role="alert">请修正标出的 {validationErrorCount} 处字段错误。</span>
			{:else if dirtyCount > 0}
				<span>已修改 {dirtyCount} 项；更改已加入待保存队列，点击顶栏保存后生效。</span>
			{:else}
				<span>修改字段后会加入待保存队列，点击顶栏保存后生效。</span>
			{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={resetDraft}
				disabled={controlsDisabled || (dirtyCount === 0 && !stale && !stagedContribution)}
			>
				{stale ? '放弃更改并加载最新配置' : '重置更改'}
			</button>
		</div>
	</div>

	{#if replaceConflictOpen}
		<div
			class="dialog-backdrop flex items-start justify-center p-4 sm:items-center"
			role="alertdialog"
			aria-modal="true"
			aria-label="确认替换整份替换项"
			data-testid="replace-conflict-dialog"
			use:dialogFocus={{ onCancel: cancelReplaceConflict }}
		>
			<div class="dialog-panel w-full max-w-[440px] p-4">
				<h3 class="text-[15px] leading-snug font-semibold text-ink">确认替换整份替换项</h3>
				<p class="mt-2 break-words text-[13px] leading-relaxed text-ink-2">
					已暂存整份替换（导入/重新生成），继续修改字段将替换该整份替换项，是否继续？
				</p>
				<div class="mt-4 flex flex-wrap items-center justify-end gap-2">
					<button
						type="button"
						class="btn btn-md btn-secondary"
						onclick={cancelReplaceConflict}
						disabled={saveBusy}
					>
						取消
					</button>
					<button
						type="button"
						class="btn btn-md btn-danger-solid"
						onclick={confirmReplaceConflict}
						disabled={saveBusy}
					>
						确认替换
					</button>
				</div>
			</div>
		</div>
	{/if}
</form>
