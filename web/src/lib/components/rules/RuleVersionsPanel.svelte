<script lang="ts">
	import { onMount } from 'svelte';

	import {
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
	import InfoHint from '$lib/components/InfoHint.svelte';
	import { ruleDirectionLabel } from '$lib/alerts/format';
	import { displayRuleApiError, sourceDisplayName, sourceStatusMeta } from '$lib/rules/format';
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
			const message = displayRuleApiError(
				err,
				'规则版本加载失败，请检查服务状态或联系管理员'
			);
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
			detailError = displayRuleApiError(
				err,
				'规则版本摘要加载失败，请检查服务状态或联系管理员'
			);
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
			const message = displayRuleApiError(
				err,
				'规则版本加载失败，请检查服务状态或联系管理员'
			);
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
			diffMoreError = displayRuleApiError(
				err,
				'规则差异加载失败，请检查服务状态或联系管理员'
			);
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
		const parts = [side.source ? sourceDisplayName(side.source) : '未知来源'];
		if (side.rev !== null && side.rev !== undefined) parts.push(`修订 ${side.rev}`);
		if (side.direction) parts.push(ruleDirectionLabel(side.direction));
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

<section class="min-w-0 space-y-4">
	<section class="panel min-w-0 p-3">
		<header class="flex flex-wrap items-start justify-between gap-2">
			<div class="min-w-0">
				<div class="flex items-center gap-1">
					<h2 class="text-[13px] leading-[18px] font-semibold text-ink">版本历史与逐条差异</h2>
					<InfoHint
						text="版本历史为只读视图，默认与该版本的上一版本对比，可按上一版本、当前版本或指定版本作为基线查看新增、删除与变更规则；本页不提供任何写覆盖操作。"
						label="版本历史与逐条差异"
					/>
				</div>
				<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
					查看规则版本历史与逐条差异 · 默认与上一版本对比 · 只读
				</p>
			</div>
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={() => void loadVersions(true)}
				disabled={versionsLoading}
			>
				{versionsLoading ? '刷新中…' : '刷新版本'}
			</button>
		</header>
	</section>

	{#if versionMeta && versionsError}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
			role="alert"
		>
			<span class="min-w-0 break-words">刷新版本列表失败，当前展示上次结果：{versionsError}</span>
			<button
				type="button"
				class="btn btn-sm btn-danger shrink-0"
				onclick={() => void loadVersions(true)}
				disabled={versionsLoading}
			>
				重试
			</button>
		</div>
	{/if}

	{#if versionsLoading && !versionMeta}
		<div class="space-y-2" aria-busy="true">
			<div class="h-48 animate-pulse border border-line bg-sunken"></div>
			<p class="text-[12px] text-ink-3">正在加载规则版本历史…</p>
		</div>
	{:else if versionsError && !versionMeta}
		<div
			class="flex flex-col items-start gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">版本历史加载失败</p>
			<p class="break-words text-[12px]">{versionsError}</p>
			<button type="button" class="btn btn-sm btn-danger" onclick={() => void loadVersions(true)}>
				重试
			</button>
		</div>
	{:else if versions.length === 0}
		<div class="panel p-8 text-center text-[12px] text-ink-3">
			暂无版本历史。规则更新成功后会在这里出现完整版本目录。
		</div>
	{:else}
		<div class="grid min-w-0 grid-cols-1 gap-3 xl:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
			<section class="panel min-w-0 overflow-hidden">
				<header class="flex flex-wrap items-center justify-between gap-2 px-3 pb-2 pt-3">
					<div class="min-w-0">
						<h2 class="text-[13px] leading-[18px] font-semibold text-ink">版本列表</h2>
						<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
							共 <span class="num text-ink-2">{formatNumber(versionMeta?.total ?? versions.length)}</span> 个版本 · 当前：
							<span class="num">{versionMeta?.current_version ?? '无'}</span>
						</p>
					</div>
				</header>
				<ul class="divide-y divide-line border-t border-line">
					{#each versions as item (item.version)}
						{@const accepted = acceptedMeta(item.accepted)}
						{@const verified = verifiedMeta(item.verified)}
						<li>
							<button
								type="button"
								class="w-full px-3 py-2 text-left text-[12px] transition-colors duration-150 {selectedVersion ===
								item.version
									? 'bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]'
									: 'hover:bg-row-hover'}"
								onclick={() => selectVersion(item.version)}
								aria-pressed={selectedVersion === item.version}
							>
								<span class="flex flex-wrap items-center gap-1.5">
									<span class="num break-all text-[12px] font-semibold text-ink">
										{item.version}
									</span>
									{#if item.current}
										<span class="badge border-primary-line bg-primary-tint text-primary">
											当前版本
										</span>
									{/if}
									<span class="badge {accepted.className}">
										{accepted.label}
									</span>
									<span class="badge {verified.className}">
										{verified.label}
									</span>
								</span>
								<span class="num mt-1 block text-[11px] text-ink-3">
									{item.created_at ? formatTimestamp(item.created_at) : '创建时间未知'} ·
									{formatNumber(item.rules_total)} 条规则
								</span>
								<span class="mt-0.5 block break-words text-[11px] text-ink-3">
									{sourcesSummary(item.sources)}
								</span>
							</button>
						</li>
					{/each}
				</ul>
				{#if versionsMoreError}
					<div
						class="flex flex-wrap items-center gap-2 border-t border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
						role="alert"
					>
						加载更多版本失败：{versionsMoreError}
						<button
							type="button"
							class="btn btn-sm btn-danger"
							onclick={() => void loadVersions(false)}
						>
							重试
						</button>
					</div>
				{/if}
				{#if hasMoreVersions}
					<div class="border-t border-line px-3 py-2 text-right">
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => void loadVersions(false)}
							disabled={versionsLoadingMore}
						>
							{versionsLoadingMore ? '加载中…' : `加载更多版本（剩余 ${formatNumber(moreVersions)}）`}
						</button>
					</div>
				{/if}
			</section>

			<div class="min-w-0 space-y-4">
				{#if !selectedVersion}
					<div class="panel p-8 text-center text-[12px] text-ink-3">
						请选择一个版本查看版本摘要与逐条差异。
					</div>
				{/if}

				{#if selectedVersion && detailLoading && !detail}
					<div
						class="h-32 animate-pulse border border-line bg-sunken"
						aria-busy="true"
					></div>
				{:else if detailError && !detail}
					<div
						class="flex flex-wrap items-center gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[12px] text-danger"
						role="alert"
					>
						版本摘要加载失败：{detailError}
						<button
							type="button"
							class="btn btn-sm btn-danger"
							onclick={() => selectedVersion && void loadDetail(selectedVersion)}
						>
							重试
						</button>
					</div>
				{:else if detail}
					{@const accepted = acceptedMeta(detail.accepted)}
					{@const verified = verifiedMeta(detail.verified)}
					<section class="panel min-w-0 p-3">
						<header class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<h2 class="num break-all text-[13px] leading-[18px] font-semibold text-ink">
									版本 {detail.version}
								</h2>
								<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
									版本摘要 · 只读 · 上一版本：
									<span class="num">{detail.previous_version ?? '无'}</span>
								</p>
							</div>
							<span class="flex flex-wrap gap-1.5">
								{#if detail.current}
									<span class="badge border-primary-line bg-primary-tint text-primary">
										当前版本
									</span>
								{/if}
								<span class="badge {accepted.className}">
									{accepted.label}
								</span>
								<span class="badge {verified.className}">
									{verified.label}
								</span>
							</span>
						</header>
						<dl class="mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[12px] sm:grid-cols-4">
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">创建时间</dt>
								<dd class="num break-words text-ink-2">
									{detail.created_at ? formatTimestamp(detail.created_at) : '—'}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">规则总数</dt>
								<dd class="num text-ink-2">
									{formatNumber(detail.rules_total)}
								</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">传感器 ID</dt>
								<dd class="break-words text-ink-2">{detail.sensor_id || '—'}</dd>
							</div>
							<div class="min-w-0">
								<dt class="text-[11px] text-ink-3">失败规则阈值</dt>
								<dd class="num text-ink-2">
									{detail.max_failed_rules}
								</dd>
							</div>
							<div class="col-span-2 min-w-0 sm:col-span-4">
								<dt class="text-[11px] text-ink-3">本地覆盖</dt>
								<dd class="break-words text-ink-2">{overrideSummary(detail.overrides)}</dd>
							</div>
						</dl>
						<div class="mt-3 border-t border-line pt-2">
							<h3 class="text-[12px] font-semibold text-ink">来源摘要</h3>
							{#if detail.sources.length === 0}
								<p class="mt-1 text-[11px] text-ink-3">无来源记录</p>
							{:else}
								<ul class="mt-1 space-y-1">
									{#each detail.sources as source (source.name)}
										{@const meta = sourceStatusMeta(source.status)}
										<li class="border border-line bg-sunken px-2 py-1 text-[11px]">
											<span class="font-medium text-ink">{sourceDisplayName(source.name)}</span>
											<span class="num ml-1 text-ink-2">
												{formatNumber(source.rules)} 条 · {meta.label}
											</span>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					</section>
				{/if}

				{#if selectedVersion}
					<section class="panel min-w-0 p-3">
						<header class="flex flex-wrap items-start justify-between gap-2">
							<div class="min-w-0">
								<div class="flex items-center gap-1">
									<h2 class="text-[13px] leading-[18px] font-semibold text-ink">逐条规则差异</h2>
									<InfoHint
										text="新增：仅目标版本有的规则；删除：仅基线版本有的规则；变更：双方都有但修订号、来源或规则文本不同。规则文本会转义并截断显示，分页仅作用于差异列表。"
										label="逐条规则差异"
									/>
								</div>
								<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
									按新增、删除、变更查看版本之间的规则差异
								</p>
							</div>
							{#if diff}
								<p class="num text-[11px] text-ink-3">
									{diffRangeLabel(diff.from_version, diff.to_version)}
								</p>
							{/if}
						</header>

						<div class="mt-3 flex flex-wrap items-end gap-2 border-t border-line pt-3">
							<label class="flex min-w-0 flex-col gap-1">
								<span class="field-label">对比基线</span>
								<select
									class="input h-8 w-auto max-w-full"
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
								<span class="field-label">变更类型</span>
								<div class="flex flex-wrap gap-1">
									{#each DIFF_CHANGE_FILTERS as item (item.value)}
										<button
											type="button"
											class="btn btn-sm border {changeFilter === item.value
												? 'border-primary-line bg-primary-tint text-primary'
												: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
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
								class="btn btn-sm btn-secondary"
								onclick={() => void loadDiffFirst()}
								disabled={diffLoading}
							>
								{diffLoading ? '加载中…' : '重新加载差异'}
							</button>
						</div>

						{#if diffLoading && !diff}
							<div
								class="mt-3 flex h-32 items-center justify-center border border-dashed border-line bg-sunken text-[12px] text-ink-3"
							>
								正在计算差异…
							</div>
						{:else if diffError && !diff}
							<div
								class="mt-3 flex flex-wrap items-center gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-3 text-[12px] text-danger"
								role="alert"
							>
								规则差异加载失败：{diffError}
								<button
									type="button"
									class="btn btn-sm btn-danger"
									onclick={() => void loadDiffFirst()}
								>
									重试
								</button>
							</div>
						{:else if diff}
							{#if diffError}
								<div
									class="mt-3 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
									role="alert"
								>
									刷新失败，当前展示上次结果：{diffError}
								</div>
							{/if}
							<div class="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
								<div class="panel-sunken p-2">
									<p class="text-[11px] leading-snug text-ink-3">新增</p>
									<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ok">
										{formatNumber(diff.counts.added)}
									</p>
								</div>
								<div class="panel-sunken p-2">
									<p class="text-[11px] leading-snug text-ink-3">删除</p>
									<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-danger">
										{formatNumber(diff.counts.removed)}
									</p>
								</div>
								<div class="panel-sunken p-2">
									<p class="text-[11px] leading-snug text-ink-3">变更</p>
									<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-warn">
										{formatNumber(diff.counts.changed)}
									</p>
								</div>
								<div class="panel-sunken p-2">
									<p class="text-[11px] leading-snug text-ink-3">总计 / 当前筛选</p>
									<p class="num mt-0.5 text-[20px] leading-7 font-semibold text-ink">
										{formatNumber(diff.counts.total)} / {formatNumber(diff.total)}
									</p>
								</div>
							</div>
							{#if diffItems.length === 0}
								<div
									class="mt-3 border border-dashed border-line bg-sunken px-3 py-8 text-center text-[12px] text-ink-3"
								>
									该版本与所选基线在当前筛选下没有规则差异。
								</div>
							{:else}
								<ul class="mt-3 divide-y divide-line border-t border-line">
									{#each diffItems as item (item.signature_id)}
										{@const badge = changeMeta(item.change)}
										<li class="min-w-0 px-1 py-2 text-[12px]">
											<div class="flex flex-wrap items-center gap-1.5 bg-sunken px-2 py-1 font-semibold">
												<span class="num font-semibold text-ink">
													#{item.signature_id}
												</span>
												<span class="badge {badge.className}">
													{badge.label}
												</span>
											</div>
											<div class="mt-1 grid grid-cols-1 gap-1.5 md:grid-cols-2">
												{#if item.before}
													<div
														class="min-w-0 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-2"
													>
														<p class="text-[11px] font-medium text-danger">变更前（基线）</p>
														<p class="num mt-0.5 break-words text-[11px] text-danger">
															{sideSummary(item.before)}
														</p>
														<p
															class="mt-1 break-all whitespace-pre-wrap font-mono text-[12px] text-danger"
														>
															{item.before.signature ?? '（无规则文本）'}
														</p>
														{#if item.before.signature_truncated}
															<p class="mt-0.5 text-[11px] text-danger">规则文本已截断</p>
														{/if}
													</div>
												{:else}
													<div
														class="hidden border border-dashed border-line bg-sunken p-2 text-[11px] text-ink-3 md:block"
													>
														变更前：无（新增规则）
													</div>
												{/if}
												{#if item.after}
													<div
														class="min-w-0 border border-ok-line border-l-[3px] border-l-ok bg-ok-bg p-2"
													>
														<p class="text-[11px] font-medium text-ok">变更后（目标版本）</p>
														<p class="num mt-0.5 break-words text-[11px] text-ok">
															{sideSummary(item.after)}
														</p>
														<p
															class="mt-1 break-all whitespace-pre-wrap font-mono text-[12px] text-ok"
														>
															{item.after.signature ?? '（无规则文本）'}
														</p>
														{#if item.after.signature_truncated}
															<p class="mt-0.5 text-[11px] text-ok">规则文本已截断</p>
														{/if}
													</div>
												{:else}
													<div
														class="hidden border border-dashed border-line bg-sunken p-2 text-[11px] text-ink-3 md:block"
													>
														变更后：无（已删除规则）
													</div>
												{/if}
											</div>
										</li>
									{/each}
								</ul>
							{/if}
							{#if diffMoreError}
								<div
									class="mt-2 flex flex-wrap items-center gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
									role="alert"
								>
									加载更多差异失败：{diffMoreError}
									<button
										type="button"
										class="btn btn-sm btn-danger"
										onclick={() => void loadDiffMore()}
									>
										重试加载更多
									</button>
								</div>
							{/if}
							{#if hasMoreDiff}
								<div class="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2">
									<span class="num text-[11px] text-ink-3">
										已加载 {formatNumber(diffItems.length)} / {formatNumber(diff.total)} 条（每页 {diff.limit}，剩余 {formatNumber(moreDiff)}）
									</span>
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										onclick={() => void loadDiffMore()}
										disabled={diffLoadingMore}
									>
										{diffLoadingMore ? '加载中…' : '加载更多差异'}
									</button>
								</div>
							{:else if diffItems.length > 0}
								<p class="mt-2 text-[11px] text-ink-3">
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
