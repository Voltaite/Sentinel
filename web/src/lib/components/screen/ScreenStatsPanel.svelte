<script lang="ts">
	import type {
		ScreenStats,
		TopSource,
		TrendBucket
	} from '$lib/screen/aggregate';
	import { formatBeijingShortTime } from '$lib/screen/format';
	import { formatNumber } from '$lib/utils/format';

	interface Props {
		stats: ScreenStats;
		trend: TrendBucket[];
		topSources: TopSource[];
	}

	let { stats, trend, topSources }: Props = $props();

	let trendMax = $derived(Math.max(1, ...trend.map((bucket) => bucket.count)));
	let maxSourceCount = $derived(
		Math.max(1, ...topSources.map((source) => source.count))
	);
	let trendSummary = $derived(
		trend.map((bucket) => `${formatBeijingShortTime(bucket.startMs)} ${bucket.count}`).join('，')
	);

	function trendHeight(count: number, max: number): string {
		if (count <= 0) return '0%';
		return `${Math.max(3, (count / max) * 100)}%`;
	}

	function sourceWidth(count: number): string {
		if (count <= 0) return '0%';
		return `${Math.max(4, (count / maxSourceCount) * 100)}%`;
	}
</script>

<section class="sc-panel" aria-label="态势总览">
	<div class="sc-panel-head">
		<h2 class="sc-panel-title">态势总览</h2>
		<span class="sc-panel-meta">最近告警</span>
	</div>
	<div class="sc-stats-grid">
		<div class="sc-stat" data-accent="total">
			<span class="sc-stat-label">告警总数</span>
			<span class="sc-stat-value sc-num">{formatNumber(stats.total)}</span>
		</div>
		<div class="sc-stat" data-accent="high">
			<span class="sc-stat-label">高危告警</span>
			<span class="sc-stat-value sc-num">{formatNumber(stats.high)}</span>
		</div>
		<div class="sc-stat" data-accent="source">
			<span class="sc-stat-label">攻击源国家</span>
			<span class="sc-stat-value sc-num">{formatNumber(stats.sourceCountries)}</span>
		</div>
		<div class="sc-stat" data-accent="target">
			<span class="sc-stat-label">目标国家</span>
			<span class="sc-stat-value sc-num">{formatNumber(stats.targetCountries)}</span>
		</div>
	</div>
</section>

<section class="sc-panel" aria-label="攻击趋势">
	<div class="sc-panel-head">
		<h2 class="sc-panel-title">攻击趋势</h2>
		<span class="sc-panel-meta">近 60 分钟</span>
	</div>
	<div class="sc-trend-bars" role="img" aria-label={`攻击趋势：${trendSummary}`}>
		{#each trend as bucket (bucket.startMs)}
			<div
				class="sc-trend-col"
				data-empty={bucket.count === 0 ? 'true' : 'false'}
				title={`${formatBeijingShortTime(bucket.startMs)}–${formatBeijingShortTime(bucket.endMs)}：${bucket.count} 条（高危 ${bucket.high}）`}
			>
				{#if bucket.high > 0}
					<div
						class="sc-trend-high"
						style={`height: ${trendHeight(bucket.high, trendMax)}`}
					></div>
				{/if}
				<div
					class="sc-trend-normal"
					style={`height: ${trendHeight(bucket.count - bucket.high, trendMax)}`}
				></div>
			</div>
		{/each}
	</div>
	<div class="sc-trend-axis" aria-hidden="true">
		<span>60 分钟前</span>
		<span>30 分钟前</span>
		<span>现在</span>
	</div>
</section>

<section class="sc-panel sc-top-panel" aria-label="攻击来源">
	<div class="sc-panel-head">
		<h2 class="sc-panel-title">攻击来源 TOP5</h2>
		<span class="sc-panel-meta">按告警数</span>
	</div>
	{#if topSources.length === 0}
		<p class="sc-empty">暂无来源数据</p>
	{:else}
		<div class="sc-rank-list">
			{#each topSources as source, index (source.code)}
				<div class="sc-rank-row" data-top={index === 0 ? 'true' : undefined}>
					<span class="sc-rank-idx sc-num">{String(index + 1).padStart(2, '0')}</span>
					<div class="sc-rank-body">
						<div class="sc-rank-line">
							<span class="sc-rank-name" title={source.nameZh}>{source.nameZh}</span>
							<span class="sc-rank-count">{formatNumber(source.count)}</span>
						</div>
						<div class="sc-rank-track">
							<div
								class="sc-rank-fill"
								style={`width: ${sourceWidth(source.count)}`}
							></div>
						</div>
					</div>
				</div>
			{/each}
		</div>
	{/if}
</section>
