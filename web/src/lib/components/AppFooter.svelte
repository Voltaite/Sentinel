<script lang="ts">
	import { resolve } from '$app/paths';
</script>

<footer
	class="break-words border-t border-line bg-surface px-3 py-2 text-[11px] leading-relaxed text-ink-4 sm:px-4"
>
	<p class="flex flex-wrap items-center gap-x-2 gap-y-1 font-medium text-ink-3">
		<span>Sentinel</span>
		<span aria-hidden="true">·</span>
		<a class="underline hover:text-ink-2" href={resolve('/about')}>关于与许可</a>
	</p>
	<p class="mt-1">
		GeoIP 数据署名（按部署所选数据库）：MaxMind GeoLite2 署名 “This product includes GeoLite Data created by MaxMind, available from
		<a
			class="break-words underline hover:text-ink-2"
			href="https://www.maxmind.com"
			target="_blank"
			rel="noreferrer">https://www.maxmind.com</a>”；DB-IP Lite 为 CC BY 4.0，需展示
		<a
			class="underline hover:text-ink-2"
			href="https://db-ip.com"
			target="_blank"
			rel="noreferrer">IP Geolocation by DB-IP</a>。完整第三方许可与规则源署名见「关于与许可」。
	</p>
</footer>
