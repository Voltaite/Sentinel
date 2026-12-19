<script lang="ts">
	import {
		activeFilterCount,
		hasActiveFilters,
		localInputToRfc3339,
		rfc3339ToLocalInput
	} from '$lib/alerts/filters';
	import { EVENT_TYPE_LABELS, severityBadge } from '$lib/alerts/format';
	import { derivePresetHours } from '$lib/alerts/triage';
	import {
		DASHBOARD_TIME_PRESETS,
		presetFrom,
		type AlertFilters
	} from '$lib/dashboard/params';

	interface Props {
		draft: AlertFilters;
		filterError: string | null;
		onApply: () => void;
		onScheduleApply: () => void;
		onReset: () => void;
	}

	let { draft = $bindable(), filterError, onApply, onScheduleApply, onReset }: Props = $props();

	type TextFilterField =
		| 'q'
		| 'sensor_id'
		| 'signature_id'
		| 'event_type'
		| 'asset'
		| 'src_ip'
		| 'dst_ip'
		| 'dst_port'
		| 'asset_group';

	let activeCount = $derived(activeFilterCount(draft));
	let activePresetHours = $derived(derivePresetHours(draft.from, draft.to));

	function onTextInput(field: TextFilterField, event: Event): void {
		draft[field] = (event.currentTarget as HTMLInputElement).value;
		onScheduleApply();
	}

	function handleKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Enter') return;
		event.preventDefault();
		onApply();
	}

	function onDateChange(field: 'from' | 'to', event: Event): void {
		const raw = (event.currentTarget as HTMLInputElement).value;
		draft[field] = localInputToRfc3339(raw);
		onApply();
	}

	function setTimePreset(hours: number): void {
		draft.from = presetFrom(hours);
		draft.to = '';
		onApply();
	}

	function clearTimeRange(): void {
		draft.from = '';
		draft.to = '';
		onApply();
	}

	function toggleSeverity(code: number): void {
		const next = [...draft.severity];
		const index = next.indexOf(code);
		if (index >= 0) next.splice(index, 1);
		else next.push(code);
		draft.severity = next.sort((a, b) => a - b);
		onApply();
	}

	function severityFilterClass(code: number, active: boolean): string {
		if (!active) return 'border-line-strong bg-surface text-ink-2 hover:bg-sunken';
		if (code === 1) return 'border-sev1-line bg-sev1-bg text-sev1';
		if (code === 2) return 'border-sev2-line bg-sev2-bg text-sev2';
		if (code === 3) return 'border-sev3-line bg-sev3-bg text-sev3';
		return 'border-sev4-line bg-sev4-bg text-sev4';
	}
</script>

<section class="panel-sunken space-y-3 p-3">
	<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
		<label class="block min-w-0 sm:col-span-2 lg:col-span-1">
			<span class="field-label">搜索（q，后端暂未实现）</span>
			<input
				type="search"
				class="input mt-1 min-w-0"
				placeholder="q 透传但后端忽略"
				value={draft.q}
				oninput={(event) => onTextInput('q', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<div class="block min-w-0">
			<span class="field-label">严重级别</span>
			<div class="mt-1 flex flex-wrap gap-1">
				{#each [1, 2, 3, 4] as code (code)}
					{@const badge = severityBadge(code)}
					<button
						type="button"
						class="btn btn-sm border {severityFilterClass(code, draft.severity.includes(code))}"
						aria-pressed={draft.severity.includes(code)}
						onclick={() => toggleSeverity(code)}
					>
						{badge.label}
					</button>
				{/each}
			</div>
		</div>

		<label class="block min-w-0">
			<span class="field-label">事件类型</span>
			<input
				type="text"
				list="dashboard-event-types"
				class="input mt-1 min-w-0"
				placeholder="全部（可逗号分隔）"
				value={draft.event_type}
				oninput={(event) => onTextInput('event_type', event)}
				onkeydown={handleKeydown}
			/>
			<datalist id="dashboard-event-types">
				{#each Object.entries(EVENT_TYPE_LABELS) as [value, label] (value)}
					<option {value}>{label}</option>
				{/each}
			</datalist>
		</label>

		<label class="block min-w-0">
			<span class="field-label">传感器</span>
			<input
				type="text"
				class="input mt-1 min-w-0"
				placeholder="sensor_id"
				value={draft.sensor_id}
				oninput={(event) => onTextInput('sensor_id', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">资产（源或目标）</span>
			<input
				type="text"
				class="input mt-1 min-w-0"
				placeholder="asset（可逗号分隔）"
				value={draft.asset}
				oninput={(event) => onTextInput('asset', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">签名 ID</span>
			<input
				type="text"
				class="input mt-1 min-w-0"
				placeholder="signature_id（可逗号分隔）"
				value={draft.signature_id}
				oninput={(event) => onTextInput('signature_id', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">源 IP（src_ip）</span>
			<input
				type="text"
				class="input num mt-1 min-w-0"
				placeholder="如 10.0.0.5 或 2001:db8::1"
				value={draft.src_ip}
				oninput={(event) => onTextInput('src_ip', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">目标 IP（dst_ip）</span>
			<input
				type="text"
				class="input num mt-1 min-w-0"
				placeholder="如 10.0.0.10 或 2001:db8::10"
				value={draft.dst_ip}
				oninput={(event) => onTextInput('dst_ip', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">目标端口（dst_port）</span>
			<input
				type="text"
				inputmode="numeric"
				class="input num mt-1 min-w-0"
				placeholder="0-65535"
				value={draft.dst_port}
				oninput={(event) => onTextInput('dst_port', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">资产组（asset_group）</span>
			<input
				type="text"
				class="input mt-1 min-w-0"
				placeholder="目标资产所属分组"
				value={draft.asset_group}
				oninput={(event) => onTextInput('asset_group', event)}
				onkeydown={handleKeydown}
			/>
		</label>
	</div>

	<div class="grid grid-cols-1 gap-2 border-t border-line pt-3 sm:grid-cols-2 xl:grid-cols-4">
		<div class="flex min-w-0 flex-col gap-1 sm:col-span-2">
			<span class="field-label">时间范围预设（输入均为北京时间 UTC+8）</span>
			<div class="flex flex-wrap gap-1">
				{#each DASHBOARD_TIME_PRESETS as preset (preset.hours)}
					<button
						type="button"
						class="btn btn-sm border {activePresetHours === preset.hours
							? 'border-primary-line bg-primary-tint text-primary'
							: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
						aria-pressed={activePresetHours === preset.hours}
						onclick={() => setTimePreset(preset.hours)}
					>
						{preset.label}
					</button>
				{/each}
				<button
					type="button"
					class="btn btn-sm border border-line-strong bg-surface text-ink-2 hover:bg-sunken"
					onclick={clearTimeRange}
				>
					清除时间
				</button>
			</div>
		</div>

		<label class="block min-w-0">
			<span class="field-label">开始时间（from，北京时间（UTC+8））</span>
			<input
				type="datetime-local"
				step="1"
				class="input num mt-1 min-w-0"
				value={rfc3339ToLocalInput(draft.from)}
				onchange={(event) => onDateChange('from', event)}
			/>
		</label>

		<label class="block min-w-0">
			<span class="field-label">结束时间（to，留空 = 当前）</span>
			<input
				type="datetime-local"
				step="1"
				class="input num mt-1 min-w-0"
				value={rfc3339ToLocalInput(draft.to)}
				onchange={(event) => onDateChange('to', event)}
			/>
		</label>

		<div class="flex flex-wrap items-center justify-end gap-2 sm:col-span-2 xl:col-span-4">
			<span class="text-[12px] text-ink-3">已启用 {activeCount} 项筛选（q 不计入）</span>
			<button
				type="button"
				class="btn btn-sm btn-ghost"
				disabled={!hasActiveFilters(draft)}
				onclick={onReset}
			>
				重置筛选
			</button>
		</div>
	</div>

	{#if filterError}
		<p
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
			role="alert"
		>
			{filterError}
		</p>
	{/if}
</section>
