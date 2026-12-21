<script lang="ts">
	import type { SettingsApplyResult } from '$lib/api/client';
	import SettingsDiff from '$lib/components/settings/SettingsDiff.svelte';
	import { settingKeyLabel } from '$lib/settings/labels';
	import {
		generatedFileNameLabel,
		versionStatusMessage,
		versionStatusMeta
	} from '$lib/settings/format';

	interface Props {
		result: SettingsApplyResult;
		title?: string;
		rollbackNotice?: string | null;
	}

	let { result, title = '应用结果', rollbackNotice = null }: Props = $props();

	let resultMessage = $derived(
		result.message ? versionStatusMessage({ status_message: result.message }) : '配置已应用'
	);
</script>

<section class="panel min-w-0 space-y-3 p-3">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h3 class="text-[13px] leading-[18px] font-semibold text-ink">{title}</h3>
			<p class="mt-0.5 break-words text-[12px] text-ink-3">
				{resultMessage}
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-1.5">
			<span class="badge border-ok-line bg-ok-bg text-ok">
				版本 v{result.version} · {versionStatusMeta(result.status).label}
			</span>
			{#if result.source_version != null}
				<span class="badge border-primary-line bg-primary-tint text-primary">
					回滚来源 v{result.source_version}
				</span>
			{/if}
			{#if result.draft_pending}
				<span class="badge border-warn-line bg-warn-bg text-warn">
					仍有未应用草稿
				</span>
			{/if}
		</div>
	</header>

	{#if rollbackNotice}
		<p class="border border-warn-line border-l-[3px] border-l-warn bg-warn-bg px-2.5 py-2 text-[12px] text-warn">
			{rollbackNotice}
		</p>
	{/if}

	<div class="grid grid-cols-1 gap-2 lg:grid-cols-2">
		<div class="panel-sunken min-w-0 p-2.5">
			<h4 class="text-[12px] leading-[17px] font-semibold text-ok">已即时生效</h4>
			{#if result.applied_runtime.length === 0}
				<p class="mt-1 text-[12px] text-ink-3">本次没有可热生效的变更项。</p>
			{:else}
				<ul class="mt-2 flex flex-wrap gap-1.5">
					{#each result.applied_runtime as key, index (key)}
						<li
							class="border border-line bg-surface px-1.5 py-1 text-[12px] text-ink-2"
							data-testid={`applied-runtime-setting-${index}`}
						>
							{settingKeyLabel(key)}
						</li>
					{/each}
				</ul>
			{/if}
		</div>

		<div class="panel-sunken min-w-0 p-2.5">
			<h4 class="text-[12px] leading-[17px] font-semibold text-warn">需要重启服务</h4>
			{#if result.needs_restart.length === 0}
				<p class="mt-1 text-[12px] text-ink-3">没有需要重启才能生效的配置项。</p>
			{:else}
				<ul class="mt-2 flex flex-wrap gap-1.5">
					{#each result.needs_restart as key, index (key)}
						<li
							class="border border-line bg-surface px-1.5 py-1 text-[12px] text-ink-2"
							data-testid={`needs-restart-setting-${index}`}
						>
							{settingKeyLabel(key)}
						</li>
					{/each}
				</ul>
				<p class="mt-1.5 text-[11px] leading-snug text-warn">
					这些配置已写入文件与版本记录，但需重启 Sentinel 服务才会生效。
				</p>
			{/if}
		</div>
	</div>

	{#if result.drift}
		<div class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-2.5 text-[12px] text-danger" role="alert">
			<p class="font-medium">应用后仍检测到生成文件不一致：</p>
			<ul class="mt-1.5 space-y-1">
				{#each result.drift_files.filter((file) => file.drift) as file (file.path)}
					<li class="num break-all text-[11px]">
						{generatedFileNameLabel(file.path)}（{file.exists ? '内容与版本记录不一致' : '文件缺失'}）
					</li>
				{/each}
			</ul>
		</div>
	{/if}

	{#if result.files.length > 0}
		<details class="panel-sunken min-w-0 p-2.5 text-[12px]">
			<summary class="cursor-pointer font-medium text-ink-2">
				本次生成的文件（{result.files.length} 个）
			</summary>
			<ul class="mt-2 space-y-1">
				{#each result.files as file (file.path)}
					<li class="num min-w-0 break-all text-[11px] text-ink-3">
						<span class="text-ink-2">{generatedFileNameLabel(file.path)}</span>
						<span class="ml-1 text-ink-3">校验值：{file.sha256}</span>
					</li>
				{/each}
			</ul>
		</details>
	{/if}

	<SettingsDiff diff={result.diff} title="本次应用差异（相对上一已应用版本）" />
</section>
