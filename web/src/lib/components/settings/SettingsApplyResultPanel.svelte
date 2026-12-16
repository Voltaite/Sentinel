<script lang="ts">
	import type { SettingsApplyResult } from '$lib/api/client';
	import SettingsDiff from '$lib/components/settings/SettingsDiff.svelte';
	import { settingKeyLabel } from '$lib/settings/labels';

	interface Props {
		result: SettingsApplyResult;
		title?: string;
		rollbackNotice?: string | null;
	}

	let { result, title = '应用结果', rollbackNotice = null }: Props = $props();
</script>

<section class="min-w-0 space-y-2 rounded-lg border border-emerald-200 bg-white p-3 shadow-sm">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h3 class="text-sm font-semibold text-slate-900">{title}</h3>
			<p class="mt-0.5 break-words text-[11px] text-slate-500">
				{result.message || '配置已应用'}
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-1.5 text-[11px]">
			<span class="rounded-full bg-emerald-50 px-2 py-0.5 font-medium text-emerald-700 ring-1 ring-emerald-200">
				版本 v{result.version} · {result.status}
			</span>
			{#if result.source_version != null}
				<span class="rounded-full bg-sky-50 px-2 py-0.5 font-medium text-sky-700 ring-1 ring-sky-200">
					回滚来源 v{result.source_version}
				</span>
			{/if}
			{#if result.draft_pending}
				<span class="rounded-full bg-amber-50 px-2 py-0.5 font-medium text-amber-700 ring-1 ring-amber-200">
					仍有未应用草稿
				</span>
			{/if}
		</div>
	</header>

	{#if rollbackNotice}
		<p class="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-2 text-[11px] text-amber-800">
			{rollbackNotice}
		</p>
	{/if}

	<div class="grid grid-cols-1 gap-2 lg:grid-cols-2">
		<div class="min-w-0 rounded-md border border-emerald-200 bg-emerald-50/50 p-2.5">
			<h4 class="text-xs font-semibold text-emerald-900">已热生效（applied_runtime）</h4>
			{#if result.applied_runtime.length === 0}
				<p class="mt-1 text-[11px] text-slate-500">本次没有可热生效的变更项。</p>
			{:else}
				<ul class="mt-1.5 flex flex-wrap gap-1.5">
					{#each result.applied_runtime as key (key)}
						<li
							class="rounded border border-emerald-200 bg-white px-1.5 py-0.5 text-[11px] text-emerald-800"
							title={key}
						>
							{settingKeyLabel(key)}
							<span class="ml-1 font-mono text-[10px] text-slate-400">{key}</span>
						</li>
					{/each}
				</ul>
			{/if}
		</div>

		<div class="min-w-0 rounded-md border border-amber-200 bg-amber-50/50 p-2.5">
			<h4 class="text-xs font-semibold text-amber-900">需要重启 serve（needs_restart）</h4>
			{#if result.needs_restart.length === 0}
				<p class="mt-1 text-[11px] text-slate-500">没有需要重启才能生效的配置项。</p>
			{:else}
				<ul class="mt-1.5 flex flex-wrap gap-1.5">
					{#each result.needs_restart as key (key)}
						<li
							class="rounded border border-amber-200 bg-white px-1.5 py-0.5 text-[11px] text-amber-800"
							title={key}
						>
							{settingKeyLabel(key)}
							<span class="ml-1 font-mono text-[10px] text-slate-400">{key}</span>
						</li>
					{/each}
				</ul>
				<p class="mt-1.5 text-[10px] text-amber-700">
					这些配置已写入文件/版本，但需重启 sentinel serve 才会在运行时生效。
				</p>
			{/if}
		</div>
	</div>

	{#if result.drift}
		<div class="rounded-md border border-red-200 bg-red-50 p-2.5 text-[11px] text-red-800" role="alert">
			<p class="font-medium">应用后仍检测到生成文件 drift：</p>
			<ul class="mt-1 space-y-1">
				{#each result.drift_files.filter((file) => file.drift) as file (file.path)}
					<li class="break-all font-mono text-[10px]">
						{file.path}（{file.exists ? '内容与记录哈希不一致' : '文件缺失'}）
					</li>
				{/each}
			</ul>
		</div>
	{/if}

	{#if result.files.length > 0}
		<details class="min-w-0 rounded-md border border-slate-200 bg-slate-50 p-2.5 text-xs">
			<summary class="cursor-pointer font-medium text-slate-700">
				本次生成的运行时文件（{result.files.length} 个）
			</summary>
			<ul class="mt-2 space-y-1">
				{#each result.files as file (file.path)}
					<li class="min-w-0 break-all font-mono text-[10px] text-slate-600">
						<span class="text-slate-800">{file.path}</span>
						<span class="ml-1 text-slate-400">sha256={file.sha256}</span>
					</li>
				{/each}
			</ul>
		</details>
	{/if}

	<SettingsDiff diff={result.diff} title="本次应用差异（相对上一已应用版本）" />
</section>
