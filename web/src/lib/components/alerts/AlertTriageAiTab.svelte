<script lang="ts">
	import { onMount, untrack } from 'svelte';

	import {
		createSuppression,
		deleteSuppression,
		describeApiError,
		listSuppressions,
		type AlertItem,
		type AlertState,
		type AlertStateStatus,
		type Suppression,
		type SuppressionMatchType
	} from '$lib/api/client';
	import {
		SUPPRESSION_STATUS_WEEKDAYS,
		WEEKDAY_LABELS,
		buildSuppressionRequest,
		isValidMatchType,
		resolveSuppressionExpiry,
		suppressionErrorMessage,
		suppressionSuggestions,
		suppressionWindowLabel,
		validateNote,
		validateSuppressionForm
	} from '$lib/alerts/actions';
	import { resolveTriageStatus, statusActionLabel, triageStatusMeta } from '$lib/alerts/format';
	import AlertAiPanel from '$lib/components/alerts/AlertAiPanel.svelte';
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { formatTimestamp } from '$lib/utils/format';

	interface Props {
		detail: AlertItem;
		triageState: AlertState | null;
		stateLoading: boolean;
		stateError: string | null;
		busy: boolean;
		actionError: string | null;
		actionNotice: string | null;
		canWrite: boolean;
		readOnlyReason: string;
		onReloadState: () => void;
		onTriage: (alert: AlertItem, status: AlertStateStatus, note?: string) => Promise<boolean>;
	}

	let {
		detail,
		triageState,
		stateLoading,
		stateError,
		busy,
		actionError,
		actionNotice,
		canWrite,
		readOnlyReason,
		onReloadState,
		onTriage
	}: Props = $props();

	let suppressions = $state<Suppression[]>([]);
	let suppressionsError = $state<string | null>(null);
	let suppressionsLoading = $state(true);
	let suppressionHasMore = $state(false);
	let suppressionBusy = $state(false);
	let suppressionDeleting = $state<string | null>(null);
	let suppressionError = $state<string | null>(null);
	let suppressionNotice = $state<string | null>(null);

	let suggestions = $derived(suppressionSuggestions(detail));
	let matchType = $state<SuppressionMatchType>('signature');
	let matchValue = $state(untrack(() => String(detail.signature_id)));
	let suppressionReason = $state('');
	let expiresLocal = $state('');
	let selectedWeekdays = $state<number[]>([...SUPPRESSION_STATUS_WEEKDAYS]);
	let startTime = $state('');
	let endTime = $state('');

	let noteDraft = $state('');
	let noteDirty = $state(false);
	let noteSyncedKey = $state('');
	let noteError = $state<string | null>(null);
	let noteBytes = $derived(new TextEncoder().encode(noteDraft).length);

	let stateStatus = $derived(resolveTriageStatus(triageState?.status, detail.triage_status));

	$effect(() => {
		const current = triageState;
		if (!current) return;
		const key = `${current.alert_id}:${current.updated_at ?? ''}`;
		if (key === noteSyncedKey) return;
		noteSyncedKey = key;
		if (!noteDirty) {
			noteDraft = current.note ?? '';
			noteError = null;
		}
	});

	let alive = false;
	onMount(() => {
		alive = true;
		void loadSuppressions();
		return () => {
			alive = false;
		};
	});

	async function loadSuppressions(): Promise<void> {
		suppressionsLoading = true;
		suppressionsError = null;
		try {
			const data = await listSuppressions({ limit: 50 });
			if (!alive) return;
			suppressions = data.items;
			suppressionHasMore = Boolean(data.next_cursor);
		} catch (error) {
			if (!alive) return;
			suppressionsError = describeApiError(error);
		} finally {
			if (alive) suppressionsLoading = false;
		}
	}

	async function triage(status: AlertStateStatus): Promise<void> {
		if (!canWrite || busy) return;
		noteError = null;
		await onTriage(detail, status);
	}

	async function saveNote(): Promise<void> {
		if (!canWrite || busy || !triageState) return;
		const validation = validateNote(noteDraft);
		if (validation) {
			noteError = validation;
			return;
		}
		noteError = null;
		const ok = await onTriage(
			detail,
			(triageState?.status as AlertStateStatus | undefined) ?? 'open',
			noteDraft
		);
		if (ok) noteDirty = false;
	}

	function handleMatchTypeChange(event: Event): void {
		const value = (event.currentTarget as HTMLSelectElement).value;
		if (!isValidMatchType(value)) return;
		matchType = value;
		matchValue = suggestions[value];
		suppressionError = null;
		suppressionNotice = null;
	}

	function toggleWeekday(day: number): void {
		if (selectedWeekdays.includes(day)) {
			selectedWeekdays = selectedWeekdays.filter((value) => value !== day);
		} else {
			selectedWeekdays = [...selectedWeekdays, day].sort((left, right) => left - right);
		}
	}

	async function submitSuppression(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!canWrite || suppressionBusy) return;
		suppressionError = null;
		suppressionNotice = null;
		const expiry = resolveSuppressionExpiry(expiresLocal);
		if (expiry.error) {
			suppressionError = expiry.error;
			return;
		}
		const expiresIso = expiry.iso ?? '';
		const form = {
			match_type: matchType,
			match_value: matchValue,
			reason: suppressionReason,
			expires_at: expiresIso,
			weekdays: selectedWeekdays,
			start_time: startTime,
			end_time: endTime
		};
		const validation = validateSuppressionForm(form);
		if (validation) {
			suppressionError = validation;
			return;
		}
		suppressionBusy = true;
		try {
			const created = await createSuppression(buildSuppressionRequest(form, expiresIso));
			suppressionsError = null;
			suppressions = [created, ...suppressions].slice(0, 50);
			if (suppressions.length === 50) suppressionHasMore = true;
			suppressionNotice = '已创建抑制规则';
			suppressionReason = '';
			expiresLocal = '';
			selectedWeekdays = [...SUPPRESSION_STATUS_WEEKDAYS];
			startTime = '';
			endTime = '';
		} catch (error) {
			suppressionError = suppressionErrorMessage(error);
		} finally {
			suppressionBusy = false;
		}
	}

	async function removeSuppression(item: Suppression): Promise<void> {
		if (!canWrite || suppressionDeleting) return;
		if (typeof confirm === 'function' && !confirm('确定删除该抑制规则？')) return;
		suppressionError = null;
		suppressionNotice = null;
		suppressionDeleting = item.id;
		try {
			await deleteSuppression(item.id);
			suppressionsError = null;
			suppressions = suppressions.filter((row) => row.id !== item.id);
			suppressionNotice = '已删除抑制规则';
		} catch (error) {
			suppressionError = suppressionErrorMessage(error);
		} finally {
			suppressionDeleting = null;
		}
	}

	const matchTypeMeta: Record<
		SuppressionMatchType,
		{ label: string; placeholder: string; hint: string }
	> = {
		signature: {
			label: '规则（规则编号或规则签名）',
			placeholder: '如 2010935 或完整规则文本',
			hint: '数字优先按规则编号匹配，其余按规则签名文本精确匹配。'
		},
		category: {
			label: '分类',
			placeholder: '输入告警分类名称',
			hint: '精确匹配告警分类名称（去除首尾空白）。'
		},
		tag: {
			label: '标签',
			placeholder: '如 scan',
			hint: '命中告警任一标签即可。'
		},
		mitre_tactic: {
			label: 'MITRE 战术',
			placeholder: '如 TA0001 或 Initial Access',
			hint: '匹配 MITRE 战术编号或名称。'
		},
		src_ip: {
			label: '来源 IP',
			placeholder: '如 192.0.2.10 或 2001:db8::1',
			hint: 'IPv4/IPv6 精确匹配告警来源地址，自动规范化格式。'
		},
		dst_ip: {
			label: '目标 IP',
			placeholder: '如 198.51.100.20 或 2001:db8::2',
			hint: 'IPv4/IPv6 精确匹配告警目标地址，自动规范化格式。'
		},
		cidr: {
			label: 'CIDR 网段',
			placeholder: '如 10.0.0.0/8 或 2001:db8::/32',
			hint: '告警来源 IP 或目标 IP 落入任一网段即命中；主机位会被掩掉，支持裸 IP（按 /32 或 /128）。'
		},
		port: {
			label: '目的端口',
			placeholder: '0-65535，如 443',
			hint: '仅匹配告警目的端口；0 表示端口缺失时的默认值。'
		},
		domain: {
			label: '域名',
			placeholder: '如 example.com（不支持通配符）',
			hint: '精确匹配告警原始记录中的 DNS 查询、TLS SNI 或 HTTP Host；忽略大小写与末尾点，无域名不命中。'
		}
	};

	const matchTypeLabels: Record<string, string> = Object.fromEntries(
		Object.entries(matchTypeMeta).map(([type, meta]) => [type, meta.label])
	);

	const matchTypeShortLabels: Record<string, string> = {
		signature: '签名',
		category: '分类',
		tag: '标签',
		mitre_tactic: 'MITRE 战术',
		src_ip: '来源 IP',
		dst_ip: '目标 IP',
		cidr: 'CIDR',
		port: '目的端口',
		domain: '域名'
	};
</script>

<!-- Triage -->
<section
	class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-triage-section"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h3 class="text-[13px] leading-5 font-semibold text-ink">处置</h3>
		<div class="text-[11px] text-ink-3">
			{#if stateLoading && !triageState}
				正在加载处置状态…
			{:else if triageState?.updated_at}
				最近更新：{formatTimestamp(triageState.updated_at ?? '')}
				{#if triageState.assignee_id}
					· 处理人 {triageState.assignee_id}
				{/if}
			{:else if triageState}
				尚未处置（默认待处理）
			{/if}
		</div>
	</div>

	{#if stateError}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
		>
			<span class="break-words">状态加载失败：{stateError}</span>
			<button type="button" class="btn btn-sm btn-secondary" onclick={onReloadState}>
				重试
			</button>
		</div>
	{/if}

	{#if !canWrite}
		<div class="border border-line bg-sunken px-3 py-2 text-[12px] text-ink-3">
			{readOnlyReason}
		</div>
	{/if}

	<div class="space-y-2">
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-[11px] leading-[1.5] text-ink-3">当前状态</span>
			<span
				class="badge inline-flex items-center gap-1.5 border border-line bg-sunken px-1.5 text-[11px] text-ink-2"
				data-testid="alert-triage-current"
			>
				<span class="h-1.5 w-1.5 shrink-0 rounded-full {triageStatusMeta(stateStatus).className}"
				></span>
				{triageStatusMeta(stateStatus).label}
			</span>
			<span class="ml-auto text-[11px] leading-[1.5] text-ink-4">点击动作后切换处置状态</span>
		</div>
		<div class="flex flex-wrap gap-1.5">
			<button
				type="button"
				class="btn btn-md {stateStatus === 'acknowledged' ? 'btn-primary' : 'btn-secondary'}"
				aria-pressed={stateStatus === 'acknowledged'}
				disabled={!canWrite || busy}
				onclick={() => void triage('acknowledged')}
			>
				{busy ? '处理中…' : statusActionLabel('acknowledged')}
			</button>
			<button
				type="button"
				class="btn btn-md {stateStatus === 'closed' ? 'btn-primary' : 'btn-secondary'}"
				aria-pressed={stateStatus === 'closed'}
				disabled={!canWrite || busy}
				onclick={() => void triage('closed')}
			>
				{statusActionLabel('closed')}
			</button>
			<button
				type="button"
				class="btn btn-md {stateStatus === 'false_positive' ? 'btn-danger-solid' : 'btn-danger'}"
				aria-pressed={stateStatus === 'false_positive'}
				disabled={!canWrite || busy}
				onclick={() => void triage('false_positive')}
			>
				{statusActionLabel('false_positive')}
			</button>
			{#if stateStatus !== 'open'}
				<button
					type="button"
					class="btn btn-md btn-ghost"
					disabled={!canWrite || busy}
					onclick={() => void triage('open')}
				>
					{statusActionLabel('open')}
				</button>
			{/if}
		</div>
	</div>

	{#if actionError}
		<p
			class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
			role="alert"
		>
			{actionError}
		</p>
	{/if}
	{#if actionNotice}
		<p
			class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-2.5 py-1.5 text-[12px] text-ok"
			role="status"
		>
			{actionNotice}
		</p>
	{/if}

	<div class="space-y-1.5">
		<label for="alert-note" class="block text-[11px] leading-[1.4] text-ink-3">处置备注</label>
		<textarea
			id="alert-note"
			rows="3"
			class="block min-h-[62px] w-full resize-y border border-line-strong bg-surface px-2 py-1.5 text-[12px] leading-relaxed text-ink placeholder:text-ink-4 focus:border-primary focus-visible:border-primary disabled:opacity-60"
			placeholder="记录处置结论、误报原因或后续动作"
			value={noteDraft}
			oninput={(event) => {
				noteDraft = (event.currentTarget as HTMLTextAreaElement).value;
				noteDirty = true;
				noteError = null;
			}}
			disabled={!canWrite || busy}
		></textarea>
		<div class="flex flex-wrap items-center justify-between gap-2">
			<span class="num text-[11px] {noteBytes > 4096 ? 'text-danger' : 'text-ink-3'}">
				{noteBytes} / 4096 字节
			</span>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={!canWrite || busy || noteBytes > 4096 || !triageState}
				onclick={() => void saveNote()}
			>
				保存备注
			</button>
		</div>
		{#if noteError}
			<p class="text-[12px] text-danger" role="alert">{noteError}</p>
		{/if}
		{#if triageState?.note}
			<p class="break-words text-[12px] text-ink-3">
				已保存备注：{triageState?.note}
			</p>
		{/if}
	</div>
</section>

<!-- AI analysis -->
<AlertAiPanel alert={detail} {canWrite} />

<!-- Suppression -->
<section
	class="space-y-3 px-3 py-3.5 sm:px-4 sm:py-4"
	data-testid="alert-suppression-section"
>
	<div class="flex items-center gap-1">
		<h3 class="text-[13px] leading-5 font-semibold text-ink">抑制</h3>
		<InfoHint
			text="生效时间窗按服务端时区计算，不随浏览器本地时区；跨午夜时段按窗口开始日的星期归属。"
			label="抑制规则"
		/>
	</div>
	{#if !canWrite}
		<p class="text-[12px] text-ink-3">{readOnlyReason}</p>
	{/if}
	<details class="border border-line bg-sunken">
		<summary class="cursor-pointer px-2.5 py-1.5 text-[12px] leading-5 text-ink-2">
			新建抑制规则
		</summary>
		<form
			class="grid grid-cols-1 gap-2.5 border-t border-line px-2.5 py-2.5 sm:grid-cols-2"
			onsubmit={submitSuppression}
		>
			<label class="block min-w-0">
				<span class="text-[11px] leading-[1.4] text-ink-3">匹配类型</span>
				<select
					class="input mt-1"
					value={matchType}
					onchange={handleMatchTypeChange}
					disabled={!canWrite || suppressionBusy}
				>
					{#each Object.entries(matchTypeMeta) as [value, meta] (value)}
						<option {value}>{meta.label}</option>
					{/each}
				</select>
			</label>
			<label class="block min-w-0">
				<span class="text-[11px] leading-[1.4] text-ink-3">匹配值</span>
				<input
					type="text"
					class="input mt-1"
					bind:value={matchValue}
					disabled={!canWrite || suppressionBusy}
					placeholder={matchTypeMeta[matchType].placeholder}
				/>
			</label>
			<label class="block min-w-0">
				<span class="text-[11px] leading-[1.4] text-ink-3">原因（可选）</span>
				<input
					type="text"
					class="input mt-1"
					bind:value={suppressionReason}
					disabled={!canWrite || suppressionBusy}
				/>
			</label>
			<label class="block min-w-0">
				<span class="text-[11px] leading-[1.4] text-ink-3"
					>过期时间（可选，留空永不过期，北京时间）</span
				>
				<input
					type="datetime-local"
					step="1"
					class="input mt-1"
					bind:value={expiresLocal}
					disabled={!canWrite || suppressionBusy}
				/>
			</label>
			<div class="min-w-0 sm:col-span-2">
				<span class="text-[11px] leading-[1.4] text-ink-3"
					>生效星期（1=周一…7=周日；全不选=每天）</span
				>
				<div class="mt-1 flex flex-wrap gap-1.5">
					{#each SUPPRESSION_STATUS_WEEKDAYS as day (day)}
						<label
							class="inline-flex items-center gap-1 border border-line bg-surface px-2 py-1 text-[11px] text-ink-2"
						>
							<input
								type="checkbox"
								checked={selectedWeekdays.includes(day)}
								onchange={() => toggleWeekday(day)}
								disabled={!canWrite || suppressionBusy}
							/>
							{WEEKDAY_LABELS[day]}
						</label>
					{/each}
				</div>
			</div>
			<label class="block min-w-0">
				<span class="text-[11px] leading-[1.4] text-ink-3">生效开始时间（可选，HH:MM）</span>
				<input
					type="time"
					class="input mt-1"
					bind:value={startTime}
					disabled={!canWrite || suppressionBusy}
				/>
			</label>
			<label class="block min-w-0">
				<span class="text-[11px] leading-[1.4] text-ink-3"
					>生效结束时间（可选，早于开始时间表示跨午夜）</span
				>
				<input
					type="time"
					class="input mt-1"
					bind:value={endTime}
					disabled={!canWrite || suppressionBusy}
				/>
			</label>
			<div class="min-w-0 sm:col-span-2">
				<p class="text-[11px] leading-[1.5] text-ink-3">{matchTypeMeta[matchType].hint}</p>
				<p class="text-[11px] leading-[1.5] text-ink-3">
					起止时间需同时填写或同时留空；过期时间按本地输入自动转换。
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2 sm:col-span-2">
				<button
					type="submit"
					class="btn btn-md btn-primary"
					disabled={!canWrite || suppressionBusy}
				>
					{suppressionBusy ? '创建中…' : '创建抑制规则'}
				</button>
				<span class="text-[11px] text-ink-3">抑制仅用于告警外发过滤，不改变告警存储与展示。</span>
			</div>
		</form>
	</details>
	{#if suppressionError}
		<p
			class="break-words border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
			role="alert"
		>
			{suppressionError}
		</p>
	{/if}
	{#if suppressionNotice}
		<p
			class="border border-ok-line border-l-[3px] border-l-ok bg-ok-bg px-2.5 py-1.5 text-[12px] text-ok"
			role="status"
		>
			{suppressionNotice}
		</p>
	{/if}

	<div class="space-y-1.5">
		<h4 class="text-[12px] leading-[1.5] font-semibold text-ink-2">现有抑制规则</h4>
		{#if suppressionsLoading}
			<p class="text-[12px] text-ink-3">正在加载抑制规则…</p>
		{:else if suppressionsError}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
				role="alert"
			>
				<span class="break-words">抑制规则加载失败：{suppressionsError}</span>
				<button type="button" class="btn btn-sm btn-secondary" onclick={() => void loadSuppressions()}>
					重试
				</button>
			</div>
		{:else if suppressions.length === 0}
			<p class="text-[12px] text-ink-3">暂无抑制规则。</p>
		{:else}
			<ul class="divide-y divide-line border-t border-line">
				{#each suppressions as item (item.id)}
					<li class="min-w-0 py-2">
						<div class="flex flex-wrap items-start gap-x-1.5 gap-y-1">
							<span
								class="inline-flex h-[18px] shrink-0 items-center border border-line-strong bg-surface px-1.5 text-[11px] leading-none text-ink-2"
							>
								{Object.hasOwn(matchTypeShortLabels, item.match_type)
									? matchTypeShortLabels[item.match_type]
									: Object.hasOwn(matchTypeLabels, item.match_type)
										? matchTypeLabels[item.match_type]
										: item.match_type}
							</span>
							<span class="num min-w-0 flex-1 break-all text-[12px] leading-[1.5] text-ink"
								>{item.match_value}</span
							>
							{#if canWrite}
								<button
									type="button"
									class="btn btn-sm btn-danger h-6 shrink-0 px-1.5"
									disabled={suppressionDeleting !== null}
									onclick={() => void removeSuppression(item)}
								>
									{suppressionDeleting === item.id ? '删除中…' : '删除'}
								</button>
							{/if}
						</div>
						<p class="mt-1 break-words text-[11px] leading-[1.5] text-ink-3">
							<span title="时间窗按服务端时区计算">时间窗：{suppressionWindowLabel(item)}</span>
							{#if item.reason}
								<span> · 原因：{item.reason}</span>
							{/if}
							<span
								class="num"
								title={item.expires_at ? formatTimestamp(item.expires_at) : '永不过期'}
							>
								· {item.expires_at
									? `${formatTimestamp(item.expires_at).slice(0, 16)} 到期`
									: '永不过期'}
							</span>
						</p>
					</li>
				{/each}
			</ul>
			{#if suppressionHasMore}
				<p class="text-[11px] text-ink-3">仅显示最近 50 条抑制规则，其余规则未在此列出。</p>
			{/if}
		{/if}
	</div>
</section>
