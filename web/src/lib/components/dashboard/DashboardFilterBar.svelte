<script lang="ts">
	import {
		activeFilterCount,
		hasActiveFilters,
		localInputToRfc3339,
		rfc3339ToLocalInput
	} from '$lib/alerts/filters';
	import { EVENT_TYPE_LABELS, severityBadge } from '$lib/alerts/format';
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
</script>

<section class="space-y-2 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
	<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
		<label class="block min-w-0 text-xs sm:col-span-2 lg:col-span-1">
			<span class="text-slate-500">搜索（q，后端暂未实现）</span>
			<input
				type="search"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="q 透传但后端忽略"
				value={draft.q}
				oninput={(event) => onTextInput('q', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<div class="block min-w-0 text-xs">
			<span class="text-slate-500">严重级别</span>
			<div class="mt-1 flex flex-wrap gap-1">
				{#each [1, 2, 3, 4] as code (code)}
					{@const badge = severityBadge(code)}
					<button
						type="button"
						class="rounded-full px-2 py-1 text-[11px] font-medium transition-colors {draft.severity.includes(
							code
						)
							? badge.className
							: 'bg-slate-50 text-slate-500 ring-1 ring-slate-200 hover:bg-slate-100'}"
						aria-pressed={draft.severity.includes(code)}
						onclick={() => toggleSeverity(code)}
					>
						{badge.label}
					</button>
				{/each}
			</div>
		</div>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">事件类型</span>
			<input
				type="text"
				list="dashboard-event-types"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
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

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">传感器</span>
			<input
				type="text"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="sensor_id"
				value={draft.sensor_id}
				oninput={(event) => onTextInput('sensor_id', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">资产（源或目标）</span>
			<input
				type="text"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="asset（可逗号分隔）"
				value={draft.asset}
				oninput={(event) => onTextInput('asset', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">签名 ID</span>
			<input
				type="text"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="signature_id（可逗号分隔）"
				value={draft.signature_id}
				oninput={(event) => onTextInput('signature_id', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">源 IP（src_ip）</span>
			<input
				type="text"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="如 10.0.0.5 或 2001:db8::1"
				value={draft.src_ip}
				oninput={(event) => onTextInput('src_ip', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">目标 IP（dst_ip）</span>
			<input
				type="text"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="如 10.0.0.10 或 2001:db8::10"
				value={draft.dst_ip}
				oninput={(event) => onTextInput('dst_ip', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">目标端口（dst_port）</span>
			<input
				type="text"
				inputmode="numeric"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="0-65535"
				value={draft.dst_port}
				oninput={(event) => onTextInput('dst_port', event)}
				onkeydown={handleKeydown}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">资产组（asset_group）</span>
			<input
				type="text"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				placeholder="目标资产所属分组"
				value={draft.asset_group}
				oninput={(event) => onTextInput('asset_group', event)}
				onkeydown={handleKeydown}
			/>
		</label>
	</div>

	<div class="grid grid-cols-1 gap-2 border-t border-slate-100 pt-2 sm:grid-cols-2 xl:grid-cols-4">
		<div class="flex min-w-0 flex-col gap-1 xl:col-span-2">
			<span class="text-[11px] text-slate-500">时间范围预设（输入均为北京时间 UTC+8）</span>
			<div class="flex flex-wrap gap-1">
				{#each DASHBOARD_TIME_PRESETS as preset (preset.hours)}
					<button
						type="button"
						class="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-600 hover:bg-slate-50"
						onclick={() => setTimePreset(preset.hours)}
					>
						{preset.label}
					</button>
				{/each}
				<button
					type="button"
					class="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] text-slate-500 hover:bg-slate-100"
					onclick={clearTimeRange}
				>
					清除时间
				</button>
			</div>
		</div>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">开始时间（from，北京时间（UTC+8））</span>
			<input
				type="datetime-local"
				step="1"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				value={rfc3339ToLocalInput(draft.from)}
				onchange={(event) => onDateChange('from', event)}
			/>
		</label>

		<label class="block min-w-0 text-xs">
			<span class="text-slate-500">结束时间（to，留空 = 当前）</span>
			<input
				type="datetime-local"
				step="1"
				class="mt-1 w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-100"
				value={rfc3339ToLocalInput(draft.to)}
				onchange={(event) => onDateChange('to', event)}
			/>
		</label>

		<div class="flex flex-wrap items-center justify-end gap-2 sm:col-span-2 xl:col-span-4">
			<span class="text-[11px] text-slate-400">已启用 {activeCount} 项筛选（q 不计入）</span>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-50"
				disabled={!hasActiveFilters(draft)}
				onclick={onReset}
			>
				重置筛选
			</button>
		</div>
	</div>

	{#if filterError}
		<p class="rounded-md border border-red-200 bg-red-50 px-2.5 py-1.5 text-xs text-red-700" role="alert">
			{filterError}
		</p>
	{/if}
</section>
