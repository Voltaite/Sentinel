<script lang="ts">
	import { onMount } from 'svelte';

	import {
		describeApiError,
		getRuleVersion,
		getRuleVersionDiff,
		listRuleVersions,
		type RuleDiff,
		type RuleDiffItem,
		type RuleDiffSide,
		type RuleVersionDetail,
		type RuleVersionItem,
		type RuleVersionList
	} from '$lib/api/client';
	import {
		DIFF_CHANGE_FILTERS,
		RULE_DIFF_PAGE_SIZE,
		RULE_VERSION_PAGE_SIZE,
		acceptedMeta,
		buildBaselineOptions,
		buildDiffQuery,
		changeMeta,
		describeRefreshFailure,
		diffRangeLabel,
		overrideSummary,
		parseDiffBaseline,
		sourcesSummary,
		verifiedMeta,
		type DiffBaseline,
		type DiffChangeFilter
	} from '$lib/rules/versions';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	let versionMeta = $state<RuleVersionList | null>(null);
	let versions = $state<RuleVersionItem[]>([]);
	let versionsLoading = $state(true);
	let versionsLoadingMore = $state(false);
	let versionsError = $state<string | null>(null);
	let versionsMoreError = $state<string | null>(null);
	let versionsRequestId = 0;

	let selectedVersion = $state<string | null>(null);
	let detail = $state<RuleVersionDetail | null>(null);
	let detailLoading = $state(false);
	let detailError = $state<string | null>(null);
	let detailRequestId = 0;

	let against = $state<DiffBaseline>('previous');
	let changeFilter = $state<DiffChangeFilter>('');
	let diff = $state<RuleDiff | null>(null);
	let diffItems = $state<RuleDiffItem[]>([]);
	let diffLoading = $state(false);
	let diffLoadingMore = $state(false);
	let diffError = $state<string | null>(null);
	let diffMoreError = $state<string | null>(null);
	let diffRequestId = 0;

	let alive = false;
	let hasMoreVersions = $derived(Boolean(versionMeta && versions.length < versionMeta.total));
	let moreVersions = $derived(versionMeta ? Math.max(0, versionMeta.total - versions.length) : 0);
	let hasMoreDiff = $derived(Boolean(diff?.has_more));
	let moreDiff = $derived(diff ? Math.max(0, diff.total - diffItems.length) : 0);
	let baselineOptions = $derived(buildBaselineOptions(versions, selectedVersion));

	function clearSelection(): void {
		detailRequestId += 1;
		diffRequestId += 1;
		selectedVersion = null;
		detail = null;
		detailLoading = false;
		detailError = null;
		diff = null;
		diffItems = [];
		diffLoading = false;
		diffLoadingMore = false;
		diffError = null;
		diffMoreError = null;
	}

	async function loadVersions(initial = true): Promise<void> {
		const current = ++versionsRequestId;
		if (initial) {
			versionsLoading = true;
			versionsLoadingMore = false;
			versionsError = null;
			versionsMoreError = null;
		} else {
			versionsLoadingMore = true;
			versionsMoreError = null;
		}
		try {
			const response = await listRuleVersions({
				limit: RULE_VERSION_PAGE_SIZE,
				offset: initial ? 0 : versions.length
			});
			if (!alive || current !== versionsRequestId) return;
			versionMeta = response;
			if (initial) {
				versions = response.items;
				versionsError = null;
				const preferred =
					versions.find((item) => item.current)?.version ?? versions[0]?.version ?? null;
				if (preferred) {
					selectVersion(preferred, true);
				} else {
					clearSelection();
				}
			} else {
				versions = [...versions, ...response.items];
			}
		} catch (err) {
			if (!alive || current !== versionsRequestId) return;
			const message = describeApiError(err);
			if (initial) {
				const failure = describeRefreshFailure(versionMeta !== null, message);
				versionsError = failure.fullError ?? failure.inlineError;
				if (!failure.keepData) {
					versions = [];
					versionMeta = null;
					clearSelection();
				}
			} else {
				versionsMoreError = message;
			}
		} finally {
			if (current === versionsRequestId) {
				versionsLoading = false;
				versionsLoadingMore = false;
			}
		}
	}

	function selectVersion(version: string, reload = false): void {
		if (!reload && selectedVersion === version && detail) return;
		selectedVersion = version;
		against = 'previous';
		changeFilter = '';
		detail = null;
		detailError = null;
		detailLoading = true;
		diff = null;
		diffItems = [];
		diffLoading = true;
		diffLoadingMore = false;
		diffError = null;
		diffMoreError = null;
		void loadDetail(version);
		void loadDiffFirst(version);
	}

	async function loadDetail(version: string): Promise<void> {
		const current = ++detailRequestId;
		detailLoading = true;
		detailError = null;
		try {
			const response = await getRuleVersion(version);
			if (!alive || current !== detailRequestId) return;
			detail = response;
		} catch (err) {
			if (!alive || current !== detailRequestId) return;
			detail = null;
			detailError = describeApiError(err);
		} finally {
			if (current === detailRequestId) detailLoading = false;
		}
	}

	async function loadDiffFirst(version: string | null = selectedVersion): Promise<void> {
		if (!version) return;
		const current = ++diffRequestId;
		const hadDiff = diff !== null;
		diffLoading = true;
		diffLoadingMore = false;
		diffError = null;
		diffMoreError = null;
		try {
			const response = await getRuleVersionDiff(
				version,
				buildDiffQuery(against, changeFilter, 0)
			);
			if (!alive || current !== diffRequestId) return;
			diff = response;
			diffItems = response.items;
		} catch (err) {
			if (!alive || current !== diffRequestId) return;
			const message = describeApiError(err);
			const failure = describeRefreshFailure(hadDiff, message);
			if (failure.keepData) {
				diffError = failure.inlineError;
			} else {
				diff = null;
				diffItems = [];
				diffError = failure.fullError;
			}
		} finally {
			if (current === diffRequestId) diffLoading = false;
		}
	}

	async function loadDiffMore(): Promise<void> {
		if (!alive || !selectedVersion || diffLoading || diffLoadingMore || !hasMoreDiff) return;
		const current = diffRequestId;
		const version = selectedVersion;
		diffLoadingMore = true;
		diffMoreError = null;
		try {
			const response = await getRuleVersionDiff(
				version,
				buildDiffQuery(against, changeFilter, diffItems.length)
			);
			if (!alive || current !== diffRequestId) return;
			diff = { ...response, items: [...diffItems, ...response.items] };
			diffItems = diff.items;
		} catch (err) {
			if (!alive || current !== diffRequestId) return;
			diffMoreError = describeApiError(err);
		} finally {
			if (current === diffRequestId) diffLoadingMore = false;
		}
	}

	function onAgainstChange(value: DiffBaseline): void {
		against = value;
		diff = null;
		diffItems = [];
		diffError = null;
		diffMoreError = null;
		void loadDiffFirst();
	}

	function onChangeFilterChange(value: DiffChangeFilter): void {
		changeFilter = value;
		diff = null;
		diffItems = [];
		diffError = null;
		diffMoreError = null;
		void loadDiffFirst();
	}

	function sideSummary(side: RuleDiffSide | null | undefined): string {
		if (!side) return '—';
		const parts = [side.source || '未知来源'];
		if (side.rev !== null && side.rev !== undefined) parts.push(`rev ${side.rev}`);
		if (side.direction) parts.push(side.direction);
		return parts.join(' · ');
	}

	onMount(() => {
		alive = true;
		void loadVersions(true);
		return () => {
			alive = false;
			versionsRequestId += 1;
			detailRequestId += 1;
			diffRequestId += 1;
		};
	});
</script>

<section class="min-w-0 space-y-3">
	<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<h2 class="text-sm font-semibold text-slate-900">版本历史与逐条差异</h2>
				<p class="mt-0.5 text-[11px] text-slate-500">
					只读：GET /api/v1/rules/versions、/versions/&lt;version&gt; 与 /versions/&lt;version&gt;/diff ·
					默认与该版本的上一版本对比（against=previous）；此页不提供任何写覆盖操作
				</p>
			</div>
			<button
				type="button"
				class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
				onclick={() => void loadVersions(true)}
				disabled={versionsLoading}
			>
				{versionsLoading ? '刷新中…' : '刷新版本'}
			</button>
		</header>
	</section>

	{#if versionMeta && versionsError}
		<div
			class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
			role="alert"
		>
			<span class="min-w-0 break-words">刷新版本列表失败，当前展示上次结果：{versionsError}</span>
			<button
				type="button"
				class="shrink-0 rounded border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100 disabled:opacity-60"
				onclick={() => void loadVersions(true)}
				disabled={versionsLoading}
			>
				重试
			</button>
		</div>
	{/if}

	{#if versionsLoading && !versionMeta}
		<div class="space-y-2" aria-busy="true">
			<div class="h-48 animate-pulse rounded-lg border border-slate-200 bg-white"></div>
			<p class="text-xs text-slate-500">正在加载规则版本历史…</p>
		</div>
	{:else if versionsError && !versionMeta}
		<div
			class="flex flex-col items-start gap-2 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800"
			role="alert"
		>
			<p class="font-medium">版本历史加载失败</p>
			<p class="break-words text-xs text-red-700">{versionsError}</p>
			<button
				type="button"
				class="rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 hover:bg-red-100"
				onclick={() => void loadVersions(true)}
			>
				重试
			</button>
		</div>
	{:else if versions.length === 0}
		<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
			暂无版本历史。规则更新成功后会在这里出现完整版本目录。
		</div>
	{:else}
		<div class="grid min-w-0 grid-cols-1 gap-3 xl:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
			<section class="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
				<header class="flex flex-wrap items-center justify-between gap-2 px-3 pb-2 pt-3">
					<div class="min-w-0">
						<h2 class="text-sm font-semibold text-slate-900">版本列表</h2>
						<p class="mt-0.5 text-[11px] text-slate-500">
							共 {formatNumber(versionMeta?.total ?? versions.length)} 个版本 · 当前：
							<span class="font-mono">{versionMeta?.current_version ?? '无'}</span>
						</p>
					</div>
				</header>
				<ul class="divide-y divide-slate-100 border-t border-slate-200">
					{#each versions as item (item.version)}
						{@const accepted = acceptedMeta(item.accepted)}
						{@const verified = verifiedMeta(item.verified)}
						<li>
							<button
								type="button"
								class="w-full px-3 py-2 text-left text-xs transition-colors {selectedVersion ===
								item.version
									? 'bg-sky-50'
									: 'bg-white hover:bg-slate-50'}"
								onclick={() => selectVersion(item.version)}
								aria-pressed={selectedVersion === item.version}
							>
								<span class="flex flex-wrap items-center gap-1.5">
									<span class="break-all font-mono text-[12px] font-semibold text-slate-900">
										{item.version}
									</span>
									{#if item.current}
										<span class="rounded-full bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 ring-1 ring-sky-200">
											当前版本
										</span>
									{/if}
									<span class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {accepted.className}">
										{accepted.label}
									</span>
									<span class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {verified.className}">
										{verified.label}
									</span>
								</span>
								<span class="mt-1 block font-mono text-[11px] text-slate-500">
									{item.created_at ? formatTimestamp(item.created_at) : '创建时间未知'} ·
									{formatNumber(item.rules_total)} 条规则
								</span>
								<span class="mt-0.5 block break-words text-[11px] text-slate-500">
									{sourcesSummary(item.sources)}
								</span>
							</button>
						</li>
					{/each}
				</ul>
				{#if versionsMoreError}
					<div class="border-t border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
						加载更多版本失败：{versionsMoreError}
						<button
							type="button"
							class="ml-2 rounded border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100"
							onclick={() => void loadVersions(false)}
						>
							重试
						</button>
					</div>
				{/if}
				{#if hasMoreVersions}
					<div class="border-t border-slate-100 px-3 py-2 text-right">
						<button
							type="button"
							class="rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60"
							onclick={() => void loadVersions(false)}
							disabled={versionsLoadingMore}
						>
							{versionsLoadingMore ? '加载中…' : `加载更多版本（剩余 ${formatNumber(moreVersions)}）`}
						</button>
					</div>
				{/if}
			</section>

			<div class="min-w-0 space-y-3">
				{#if !selectedVersion}
					<div class="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
						请选择一个版本查看 manifest 摘要与逐条 diff。
					</div>
				{/if}

				{#if selectedVersion && detailLoading && !detail}
					<div class="h-32 animate-pulse rounded-lg border border-slate-200 bg-white" aria-busy="true"></div>
				{:else if detailError && !detail}
					<div class="rounded-lg border border-red-200 bg-red-50 p-4 text-xs text-red-800" role="alert">
						版本摘要加载失败：{detailError}
						<button
							type="button"
							class="ml-2 rounded-md border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-100"
							onclick={() => selectedVersion && void loadDetail(selectedVersion)}
						>
							重试
						</button>
					</div>
				{:else if detail}
					{@const accepted = acceptedMeta(detail.accepted)}
					{@const verified = verifiedMeta(detail.verified)}
					<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
						<header class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<h2 class="break-all font-mono text-sm font-semibold text-slate-900">
									版本 {detail.version}
								</h2>
								<p class="mt-0.5 text-[11px] text-slate-500">
									Manifest 摘要 · 只读 · 上一版本：
									<span class="font-mono">{detail.previous_version ?? '无'}</span>
								</p>
							</div>
							<span class="flex flex-wrap gap-1.5">
								{#if detail.current}
									<span class="rounded-full bg-sky-50 px-2 py-0.5 text-[10px] font-medium text-sky-700 ring-1 ring-sky-200">
										当前版本
									</span>
								{/if}
								<span class="rounded-full px-2 py-0.5 text-[10px] font-medium {accepted.className}">
									{accepted.label}
								</span>
								<span class="rounded-full px-2 py-0.5 text-[10px] font-medium {verified.className}">
									{verified.label}
								</span>
							</span>
						</header>
						<dl class="mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-4">
							<div class="min-w-0">
								<dt class="text-[10px] text-slate-400">创建时间</dt>
								<dd class="font-mono break-words text-slate-700">
									{detail.created_at ? formatTimestamp(detail.created_at) : '—'}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[10px] text-slate-400">规则总数</dt>
								<dd class="font-mono tabular-nums text-slate-700">
									{formatNumber(detail.rules_total)}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[10px] text-slate-400">传感器 ID</dt>
								<dd class="break-words text-slate-700">{detail.sensor_id || '—'}</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[10px] text-slate-400">失败规则阈值</dt>
								<dd class="font-mono tabular-nums text-slate-700">
									{detail.max_failed_rules}
								</dd>
							</div>
							<div class="col-span-2 min-w-0 sm:col-span-4">
								<dt class="text-[10px] text-slate-400">本地覆盖（disable / enable / modify / local）</dt>
								<dd class="break-words text-slate-700">{overrideSummary(detail.overrides)}</dd>
							</div>
						</dl>
						<div class="mt-3 border-t border-slate-100 pt-2">
							<h3 class="text-xs font-semibold text-slate-800">来源摘要</h3>
							{#if detail.sources.length === 0}
								<p class="mt-1 text-[11px] text-slate-500">无来源记录</p>
							{:else}
								<ul class="mt-1 space-y-1">
									{#each detail.sources as source (source.name)}
										<li class="rounded-md border border-slate-100 bg-slate-50 px-2 py-1 text-[11px]">
											<span class="font-medium text-slate-800">{source.name}</span>
											<span class="ml-1 font-mono text-slate-600">
												{formatNumber(source.rules)} 条 · {source.status}
											</span>
											<span class="mt-0.5 block break-all text-slate-500">{source.url}</span>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					</section>
				{/if}

				{#if selectedVersion}
					<section class="min-w-0 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
						<header class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<h2 class="text-sm font-semibold text-slate-900">逐条规则 diff</h2>
								<p class="mt-0.5 text-[11px] text-slate-500">
									added = 仅目标版本有；removed = 仅基线版本有；changed = 双方都有但 rev/source/规则文本不同 · 规则文本已转义并截断到 2048 字节 · 分页每页 50 条，仅作用于差异列表
								</p>
							</div>
							{#if diff}
								<p class="font-mono text-[11px] text-slate-500">
									{diffRangeLabel(diff.from_version, diff.to_version)}
								</p>
							{/if}
						</header>

						<div class="mt-3 flex flex-wrap items-end gap-2 border-t border-slate-100 pt-3 text-xs">
							<label class="flex min-w-0 flex-col gap-1">
								<span class="text-[11px] text-slate-500">对比基线（against）</span>
								<select
									class="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
									value={against}
									onchange={(event) =>
										onAgainstChange(
											parseDiffBaseline((event.currentTarget as HTMLSelectElement).value)
										)}
								>
									{#each baselineOptions as option (option.value)}
										<option value={option.value}>{option.label}</option>
									{/each}
								</select>
							</label>
							<div class="flex min-w-0 flex-col gap-1">
								<span class="text-[11px] text-slate-500">变更类型</span>
								<div class="flex flex-wrap gap-1">
									{#each DIFF_CHANGE_FILTERS as item (item.value)}
										<button
											type="button"
											class="rounded-md border px-2 py-1 text-[11px] font-medium transition-colors {changeFilter ===
											item.value
												? 'border-sky-300 bg-sky-50 text-sky-700'
												: 'border-slate-300 bg-white text-slate-600 hover:bg-slate-50'}"
											aria-pressed={changeFilter === item.value}
											onclick={() => onChangeFilterChange(item.value)}
										>
											{item.label}
										</button>
									{/each}
								</div>
							</div>
							<button
								type="button"
								class="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-50 disabled:opacity-60"
								onclick={() => void loadDiffFirst()}
								disabled={diffLoading}
							>
								{diffLoading ? '加载中…' : '重新加载 diff'}
							</button>
						</div>

						{#if diffLoading && !diff}
							<div class="mt-3 flex h-32 items-center justify-center rounded-md border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-500">
								正在计算差异…
							</div>
						{:else if diffError && !diff}
							<div class="mt-3 rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-700" role="alert">
								规则差异加载失败：{diffError}
								<button
									type="button"
									class="ml-2 rounded border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100"
									onclick={() => void loadDiffFirst()}
								>
									重试
								</button>
							</div>
						{:else if diff}
							{#if diffError}
								<div class="mt-3 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
									刷新失败，当前展示上次结果：{diffError}
								</div>
							{/if}
							<div class="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
								<div class="rounded-md border border-emerald-200 bg-emerald-50 p-2">
									<p class="text-[10px] text-emerald-700">新增（added）</p>
									<p class="mt-0.5 text-lg font-semibold tabular-nums text-emerald-700">
										{formatNumber(diff.counts.added)}
									</p>
								</div>
								<div class="rounded-md border border-red-200 bg-red-50 p-2">
									<p class="text-[10px] text-red-700">删除（removed）</p>
									<p class="mt-0.5 text-lg font-semibold tabular-nums text-red-700">
										{formatNumber(diff.counts.removed)}
									</p>
								</div>
								<div class="rounded-md border border-amber-200 bg-amber-50 p-2">
									<p class="text-[10px] text-amber-700">变更（changed）</p>
									<p class="mt-0.5 text-lg font-semibold tabular-nums text-amber-700">
										{formatNumber(diff.counts.changed)}
									</p>
								</div>
								<div class="rounded-md border border-slate-200 bg-slate-50 p-2">
									<p class="text-[10px] text-slate-500">总计 / 当前筛选</p>
									<p class="mt-0.5 text-lg font-semibold tabular-nums text-slate-900">
										{formatNumber(diff.counts.total)} / {formatNumber(diff.total)}
									</p>
								</div>
							</div>
							{#if diffItems.length === 0}
								<div class="mt-3 rounded-md border border-dashed border-slate-200 bg-slate-50 px-3 py-8 text-center text-xs text-slate-500">
									该版本与所选基线在当前筛选下没有规则差异。
								</div>
							{:else}
								<ul class="mt-3 divide-y divide-slate-100 border-t border-slate-200">
									{#each diffItems as item (item.signature_id)}
										{@const badge = changeMeta(item.change)}
										<li class="min-w-0 px-1 py-2 text-xs">
											<div class="flex flex-wrap items-center gap-1.5">
												<span class="font-mono font-semibold text-slate-800">
													#{item.signature_id}
												</span>
												<span class="rounded-full px-1.5 py-0.5 text-[10px] font-medium {badge.className}">
													{badge.label}
												</span>
												<span class="font-mono text-[10px] text-slate-400">{item.change}</span>
											</div>
											<div class="mt-1 grid grid-cols-1 gap-1.5 md:grid-cols-2">
												{#if item.before}
													<div class="min-w-0 rounded-md border border-slate-200 bg-red-50/40 p-2">
														<p class="text-[10px] font-medium text-slate-500">变更前（基线）</p>
														<p class="mt-0.5 break-words font-mono text-[10px] text-slate-600">
															{sideSummary(item.before)}
														</p>
														<p class="mt-1 break-all whitespace-pre-wrap font-mono text-[11px] text-slate-800">
															{item.before.signature ?? '（无规则文本）'}
														</p>
														{#if item.before.signature_truncated}
															<p class="mt-0.5 text-[10px] text-amber-700">规则文本已截断</p>
														{/if}
													</div>
												{:else}
													<div class="hidden rounded-md border border-dashed border-slate-200 bg-slate-50 p-2 text-[10px] text-slate-400 md:block">
														变更前：无（新增规则）
													</div>
												{/if}
												{#if item.after}
													<div class="min-w-0 rounded-md border border-slate-200 bg-emerald-50/40 p-2">
														<p class="text-[10px] font-medium text-slate-500">变更后（目标版本）</p>
														<p class="mt-0.5 break-words font-mono text-[10px] text-slate-600">
															{sideSummary(item.after)}
														</p>
														<p class="mt-1 break-all whitespace-pre-wrap font-mono text-[11px] text-slate-800">
															{item.after.signature ?? '（无规则文本）'}
														</p>
														{#if item.after.signature_truncated}
															<p class="mt-0.5 text-[10px] text-amber-700">规则文本已截断</p>
														{/if}
													</div>
												{:else}
													<div class="hidden rounded-md border border-dashed border-slate-200 bg-slate-50 p-2 text-[10px] text-slate-400 md:block">
														变更后：无（已删除规则）
													</div>
												{/if}
											</div>
										</li>
									{/each}
								</ul>
							{/if}
							{#if diffMoreError}
								<div class="mt-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700" role="alert">
									加载更多 diff 失败：{diffMoreError}
									<button
										type="button"
										class="ml-2 rounded border border-red-300 bg-white px-2 py-0.5 text-[11px] font-medium text-red-700 hover:bg-red-100"
										onclick={() => void loadDiffMore()}
									>
										重试加载更多
									</button>
								</div>
							{/if}
							{#if hasMoreDiff}
								<div class="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2">
									<span class="text-[11px] text-slate-500">
										已加载 {formatNumber(diffItems.length)} / {formatNumber(diff.total)} 条（每页 {diff.limit}，剩余 {formatNumber(moreDiff)}）
									</span>
									<button
										type="button"
										class="rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60"
										onclick={() => void loadDiffMore()}
										disabled={diffLoadingMore}
									>
										{diffLoadingMore ? '加载中…' : '加载更多 diff'}
									</button>
								</div>
							{:else if diffItems.length > 0}
								<p class="mt-2 text-[11px] text-slate-400">
									已加载全部 {formatNumber(diff.total)} 条匹配差异（每页 {RULE_DIFF_PAGE_SIZE}）
								</p>
							{/if}
						{/if}
					</section>
				{/if}
			</div>
		</div>
	{/if}
</section>
