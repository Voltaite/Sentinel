<script lang="ts">
	import { onMount } from 'svelte';

	import { api, probeHealth } from '$lib/api/client';

	const webComponents = [
		{ name: 'SvelteKit', license: 'MIT' },
		{ name: 'Svelte', license: 'MIT' },
		{ name: 'Tailwind CSS', license: 'MIT' },
		{ name: 'ECharts', license: 'Apache-2.0' },
		{ name: '@tanstack/svelte-query（TanStack Query）', license: 'MIT' },
		{ name: '@tanstack/svelte-table（TanStack Table）', license: 'MIT' },
		{ name: 'openapi-fetch', license: 'MIT' },
		{ name: 'cobe', license: 'MIT' },
		{ name: 'Vite', license: 'MIT' }
	];

	const rustComponents = [
		{ name: 'axum', license: 'MIT' },
		{ name: 'Tokio', license: 'MIT' },
		{ name: 'clickhouse（clickhouse crate）', license: 'MIT OR Apache-2.0' },
		{ name: 'maxminddb', license: 'ISC' },
		{ name: 'reqwest', license: 'MIT OR Apache-2.0' },
		{ name: 'sqlx', license: 'MIT OR Apache-2.0' },
		{ name: 'rustls', license: 'Apache-2.0 OR ISC OR MIT' }
	];

	let version = $state<string | null>(null);
	let versionStatus = $state<'loading' | 'ready' | 'degraded' | 'unavailable'>('loading');

	onMount(() => {
		let active = true;
		const controller = new AbortController();
		const timeoutId = window.setTimeout(() => controller.abort(), 5000);
		void probeHealth(api, { signal: controller.signal }).then((probe) => {
			if (!active) return;
			if (probe.data?.version) {
				version = probe.data.version;
				versionStatus = probe.ok ? 'ready' : 'degraded';
			} else {
				version = null;
				versionStatus = 'unavailable';
			}
		});
		return () => {
			active = false;
			window.clearTimeout(timeoutId);
			controller.abort();
		};
	});
</script>

<svelte:head>
	<title>关于与许可 · Sentinel</title>
</svelte:head>

<div class="min-w-0 space-y-4">
	<header class="flex flex-wrap items-start justify-between gap-2">
		<div class="min-w-0">
			<h1 class="text-xl leading-7 font-semibold text-ink">关于与许可</h1>
			<p class="mt-0.5 text-[12px] text-ink-3">
				产品信息、第三方组件许可、威胁情报规则源与 GeoIP 数据署名。
			</p>
		</div>
	</header>

	<section class="panel min-w-0 p-4">
		<h2 class="text-base font-semibold text-ink">产品信息</h2>
		<dl class="mt-3 grid gap-3 sm:grid-cols-2">
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">产品名称</dt>
				<dd class="mt-0.5 text-sm text-ink">Sentinel</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">版本</dt>
				<dd class="mt-0.5 text-sm text-ink">
					{#if versionStatus === 'loading'}
						<span class="text-ink-3">正在获取…</span>
					{:else if versionStatus === 'ready'}
						<span class="font-mono">{version}</span>
					{:else if versionStatus === 'degraded'}
						<span class="font-mono">{version}</span>
						<span class="mt-0.5 block text-[12px] text-warn">服务降级（部分依赖不可用）</span>
					{:else}
						<span class="text-ink-3">暂时无法获取（后端不可达）</span>
					{/if}
				</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">自身许可</dt>
				<dd class="mt-0.5 break-words text-sm text-ink">
					Apache License 2.0（见发行包与仓库根目录 <code class="font-mono text-[12px]">LICENSE</code>）
				</dd>
			</div>
			<div class="min-w-0">
				<dt class="text-[12px] text-ink-3">源代码仓库</dt>
				<dd class="mt-0.5 text-sm">
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://github.com/GloamingCN/Sentinel"
						target="_blank"
						rel="noreferrer">https://github.com/GloamingCN/Sentinel</a>
				</dd>
			</div>
		</dl>
	</section>

	<section class="panel min-w-0 p-4">
		<h2 class="text-base font-semibold text-ink">开源组件与第三方许可</h2>
		<p class="mt-1 break-words text-[12px] text-ink-3">
			完整组件清单、版本与许可元数据见仓库中的
			<code class="break-words font-mono">docs/THIRD_PARTY.md</code> 与
			<code class="break-words font-mono">docs/sbom/sentinel-sbom.cdx.json</code>（SBOM）；安装包内位于
			<code class="break-words font-mono">/usr/share/doc/sentinel/THIRD_PARTY.md</code> 与
			<code class="break-words font-mono">/usr/share/doc/sentinel/sbom/sentinel-sbom.cdx.json</code>。
		</p>

		<div class="mt-4 space-y-4">
			<div class="min-w-0">
				<h3 class="text-sm font-semibold text-ink">WebUI</h3>
				<ul class="mt-2 space-y-1.5 text-[13px]">
					{#each webComponents as item (item.name)}
						<li class="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
							<span class="min-w-0 break-words text-ink-2">{item.name}</span>
							<span class="shrink-0 font-mono text-[12px] text-ink-3">{item.license}</span>
						</li>
					{/each}
				</ul>
				<p class="mt-2 break-words text-[12px] text-ink-3">
					以上为主要依赖；其余构建期与传递依赖的许可见 SBOM。安全态势大屏的三维地球由
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://github.com/shuding/cobe"
						target="_blank"
						rel="noreferrer">cobe</a
					>（MIT，shuding/cobe）渲染；地球点阵使用的地图纹理来自
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://de.wikipedia.org/wiki/Datei:World_map_blank_without_borders.svg"
						target="_blank"
						rel="noreferrer">World map blank without borders</a
					>（Wikimedia，作者 Crates，
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://creativecommons.org/licenses/by-sa/4.0/"
						target="_blank"
						rel="noreferrer">CC BY-SA 4.0</a
					>）。
				</p>
			</div>

			<div class="min-w-0 border-t border-line pt-4">
				<h3 class="text-sm font-semibold text-ink">后端 Rust</h3>
				<ul class="mt-2 space-y-1.5 text-[13px]">
					{#each rustComponents as item (item.name)}
						<li class="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
							<span class="min-w-0 break-words text-ink-2">{item.name}</span>
							<span class="shrink-0 font-mono text-[12px] text-ink-3">{item.license}</span>
						</li>
					{/each}
				</ul>
				<p class="mt-2 text-[12px] text-ink-3">
					以上许可已按当前 Cargo SBOM 与仓库文档核实；其余 Rust 依赖见 SBOM 的
					<code class="break-words font-mono">components[].licenses</code>。清单中未逐项列出的条目以 SBOM
					与法务确认为准。
				</p>
			</div>

			<div class="min-w-0 border-t border-line pt-4">
				<h3 class="text-sm font-semibold text-ink">运行组件</h3>
				<ul class="mt-2 space-y-2 text-[13px]">
					<li class="min-w-0 break-words">
						<span class="font-medium text-ink">Suricata</span>
						<span class="text-ink-2">— GPLv2+。</span>
						<span class="text-ink-3">
							独立进程，经 EVE socket 与命令套接字交互，不链接也不内嵌。若随包分发 Suricata
							二进制或源码，随附 GPLv2 许可证与源码获取方式等义务待法务确认。
						</span>
					</li>
					<li class="min-w-0 break-words">
						<span class="font-medium text-ink">ClickHouse</span>
						<span class="text-ink-2">— Apache-2.0。</span>
						<span class="text-ink-3">
							独立服务，通过 HTTP 接口访问，不链接也不内嵌其代码；镜像是否随包分发及相应声明义务待法务确认。
						</span>
					</li>
					<li class="min-w-0 break-words">
						<span class="font-medium text-ink">Debian trixie-slim</span>
						<span class="text-ink-2">— 容器基础镜像。</span>
						<span class="text-ink-3">镜像分发与署名义务待法务确认。</span>
					</li>
				</ul>
			</div>
		</div>
	</section>

	<section class="panel min-w-0 p-4">
		<h2 class="text-base font-semibold text-ink">威胁情报与规则源</h2>
		<p class="mt-1 text-[12px] text-ink-3">
			规则由部署方运行时下载，仓库不包含规则本体；分发已下载规则集时需按上游要求附带许可与归属说明。
		</p>
		<ul class="mt-3 space-y-2.5 text-[13px]">
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">ET Open（et/open）</span>
				<span class="text-ink-2">— BSD/GPLv2 混合许可，逐条以规则文件头部为准。</span>
				<span class="text-ink-3">
					规则源：<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://rules.emergingthreats.net/open/"
						target="_blank"
						rel="noreferrer">Emerging Threats Open</a>；许可说明：<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://community.emergingthreats.net/t/frequently-asked-questions/56"
						target="_blank"
						rel="noreferrer">ET 官方 FAQ</a>。分发已下载规则集时需附带上游许可与归属原文。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">abuse.ch SSLBL 证书黑名单</span>
				<span class="text-ink-2">
					— CC0-1.0（<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://abuse.ch/terms-of-use/"
					target="_blank"
					rel="noreferrer">abuse.ch Terms of Use</a> §3.4）。
				</span>
				<span class="text-ink-3">
					规则源：<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules"
					target="_blank"
					rel="noreferrer">SSLBL 证书黑名单规则</a>；保留 abuse.ch / SSLBL 来源说明。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">abuse.ch URLhaus</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://abuse.ch/terms-of-use/"
					target="_blank"
					rel="noreferrer">abuse.ch Terms of Use</a>；源页 <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://urlhaus.abuse.ch/"
					target="_blank"
					rel="noreferrer">urlhaus.abuse.ch</a>。
				</span>
				<span class="text-ink-3">
					公平使用与用量限制；§4.1 商业或营利使用可能需要 <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://www.spamhaus.com/data-access/abusech-api/"
					target="_blank"
					rel="noreferrer">Spamhaus 付费订阅</a>（待法务确认）；需注明 abuse.ch / Spamhaus 来源。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">abuse.ch ThreatFox</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://abuse.ch/terms-of-use/"
					target="_blank"
					rel="noreferrer">abuse.ch Terms of Use</a>；源页 <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://threatfox.abuse.ch/"
					target="_blank"
					rel="noreferrer">threatfox.abuse.ch</a>。
				</span>
				<span class="text-ink-3">
					公平使用与用量限制；§4.1 商业或营利使用可能需要 <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://www.spamhaus.com/data-access/abusech-api/"
					target="_blank"
					rel="noreferrer">Spamhaus 付费订阅</a>（待法务确认）；需注明 abuse.ch / Spamhaus 来源，未经许可不得用数据训练 AI 模型。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">PAW Patrules（pawpatrules）</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://creativecommons.org/licenses/by-nc-sa/4.0/"
					target="_blank"
					rel="noreferrer">CC BY-NC-SA 4.0</a>（站点原文；OISF 索引标 CC-BY-SA-4.0 不一致，以站点为准；含非商用限制）。
				</span>
				<span class="text-ink-3">
					规则源：<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz"
					target="_blank"
					rel="noreferrer">rules.pawpatrules.fr</a>。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">The Hunters Ledger（the-hunters-ledger/open）</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://creativecommons.org/licenses/by/4.0/"
					target="_blank"
					rel="noreferrer">CC-BY-4.0</a>（需要 Suricata ≥8.0.0）。
				</span>
				<span class="text-ink-3">
					规则源：<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules"
					target="_blank"
					rel="noreferrer">the-hunters-ledger.com</a>。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">OFFSEQ Mirage（offseq/mirage）</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://creativecommons.org/licenses/by/4.0/"
					target="_blank"
					rel="noreferrer">CC-BY-4.0</a>（需要 Suricata ≥8.0.0）。
				</span>
				<span class="text-ink-3">
					规则源：<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz"
					target="_blank"
					rel="noreferrer">feeds.offseq.com</a>。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">IPFire DBL（ipfire/dbl）</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://creativecommons.org/licenses/by-sa/4.0/"
					target="_blank"
					rel="noreferrer">CC-BY-SA-4.0</a>。
				</span>
				<span class="text-ink-3">
					规则源：<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://dbl.ipfire.org/lists/suricata.tar.gz"
					target="_blank"
					rel="noreferrer">dbl.ipfire.org</a>。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">AntiPhishing（julioliraup/antiphishing）</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://www.gnu.org/licenses/gpl-3.0.html"
					target="_blank"
					rel="noreferrer">GPL-3.0</a>。
				</span>
				<span class="text-ink-3">
					规则源：<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz"
					target="_blank"
					rel="noreferrer">julioliraup/Antiphishing</a>。
				</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">IPsum（ipsum）</span>
				<span class="text-ink-2">
					— <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://unlicense.org/"
					target="_blank"
					rel="noreferrer">The Unlicense</a>；源页 <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://github.com/stamparm/ipsum"
					target="_blank"
					rel="noreferrer">github.com/stamparm/ipsum</a>。
				</span>
				<span class="text-ink-3">可选示例源，默认不启用。</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">本地自定义规则（local）</span>
				<span class="text-ink-2">— 由部署方自行确定。</span>
				<span class="text-ink-3">仓库占位规则文件按 Apache-2.0 提供。</span>
			</li>
			<li class="min-w-0 break-words">
				<span class="font-medium text-ink">abuse.ch Feodo Tracker</span>
				<span class="text-ink-2">
					— 历史兼容源，已退出默认规则源列表；源页 <a
					class="break-words text-link underline hover:text-link-hover"
					href="https://feodotracker.abuse.ch/"
					target="_blank"
					rel="noreferrer">feodotracker.abuse.ch</a>。
				</span>
				<span class="text-ink-3">
					历史许可注记为 CC0-1.0（<a
					class="break-words text-link underline hover:text-link-hover"
					href="https://abuse.ch/terms-of-use/"
					target="_blank"
					rel="noreferrer">abuse.ch Terms of Use</a> §3.4），当前适用条款待法务确认。
				</span>
			</li>
		</ul>
		<p class="mt-3 break-words text-[12px] text-ink-3">
			使用 abuse.ch（含 SSLBL / URLhaus / ThreatFox / Feodo）数据时需按条款注明 abuse.ch / Spamhaus 来源，并遵守
			<a
				class="break-words text-link underline hover:text-link-hover"
				href="https://abuse.ch/terms-of-use/"
				target="_blank"
				rel="noreferrer">abuse.ch Terms of Use</a>；商业部署是否需 <a
				class="break-words text-link underline hover:text-link-hover"
				href="https://www.spamhaus.com/data-access/abusech-api/"
				target="_blank"
				rel="noreferrer">Spamhaus 付费订阅</a> 以条款与法务意见为准。
		</p>
	</section>

	<section class="panel min-w-0 p-4">
		<h2 class="text-base font-semibold text-ink">GeoIP 数据</h2>
		<p class="mt-1 text-[12px] text-ink-3">
			仓库不附带任何 GeoIP 数据库；部署方需自行从来源下载并遵守对应条款。
		</p>
		<div class="mt-3 space-y-3 text-[13px]">
			<div class="min-w-0 break-words">
				<h3 class="text-sm font-semibold text-ink">MaxMind GeoLite2</h3>
				<p class="mt-1 text-ink-2">
					需 MaxMind 账号与许可密钥下载，并遵守
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://www.maxmind.com/en/geolite/eula"
						target="_blank"
						rel="noreferrer">GeoLite2 EULA</a>。署名要求：
				</p>
				<p class="mt-1 break-words text-ink-3">
					“This product includes GeoLite Data created by MaxMind, available from
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://www.maxmind.com"
						target="_blank"
						rel="noreferrer">https://www.maxmind.com</a>”。
				</p>
			</div>
			<div class="min-w-0 border-t border-line pt-3 break-words">
				<h3 class="text-sm font-semibold text-ink">DB-IP Lite</h3>
				<p class="mt-1 text-ink-2">
					许可为
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://creativecommons.org/licenses/by/4.0/"
						target="_blank"
						rel="noreferrer">CC BY 4.0</a>，要求在展示或使用结果的页面提供指向 DB-IP 的链接：
					<a
						class="break-words text-link underline hover:text-link-hover"
						href="https://db-ip.com"
						target="_blank"
						rel="noreferrer">IP Geolocation by DB-IP</a>。
				</p>
			</div>
		</div>
	</section>

	<section class="panel min-w-0 p-4 text-[12px] leading-relaxed text-ink-3">
		<p class="break-words">
			完整许可与署名要求以仓库对应文档及安装包内
			<code class="break-words font-mono">/usr/share/doc/sentinel/</code>（<code class="font-mono">LICENSE</code>、<code class="font-mono">THIRD_PARTY.md</code>、SBOM）与
			<code class="break-words font-mono">/usr/share/sentinel/rules/LICENSES.md</code> 为准；本文标注「待法务确认」的条目最终以法务意见为准。
		</p>
		<p class="mt-2 text-ink-4">最后更新：2026-12-31（北京时间）</p>
	</section>
</div>
