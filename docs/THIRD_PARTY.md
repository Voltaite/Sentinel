# 第三方组件、规则源与数据许可

本文汇总 Sentinel 自身、Rust/WebUI 依赖、规则源、GeoIP 数据和分发资产的
许可与署名要求（PLAN.md §9、§12.6）。机器可读的完整组件清单见
`docs/sbom/sentinel-sbom.cdx.json`；扫描与清单生成命令见
`docs/SUPPLY_CHAIN.md`。

> 本仓库只收录 Sentinel 自身的 Apache-2.0 全文（根目录 `LICENSE`）。其余
> 第三方许可全文不在此处转抄，按下方官方链接获取；分发时按要求附带原文。

## 1. Sentinel 自身

| 组件 | 许可 | 说明 |
|---|---|---|
| Sentinel（`crates/sentinel`、`crates/sentinel-eve`、WebUI 与 `deploy/` 模板/脚本） | Apache-2.0 | 根 `LICENSE` 为标准 Apache License 2.0 全文，与 `Cargo.toml` 的 `license = "Apache-2.0"` 一致。PLAN.md §9/§16 标注“待定，默认建议 Apache-2.0”，本仓库按默认值落地；若项目方后续改许可，需要替换根 `LICENSE`、`Cargo.toml` 元数据并同步本文与 SBOM。 |

## 2. Rust 依赖

- 来源：`Cargo.lock`（373 个依赖包，SBOM 中 372 个组件，另有根组件
  `sentinel@1.0.0`）。
- 许可策略：`deny.toml` 的 `[licenses]` 允许列表为窄集合（Apache-2.0、
  MIT、BSD-2/3-Clause、ISC、Unicode-3.0、Zlib、MPL-2.0、BSL-1.0、
  CDLA-Permissive-2.0、CC0-1.0、Unlicense、0BSD、MIT-0 等实际出现项）；
  `cargo deny check licenses` 通过。新增许可需先确认与 Apache-2.0 兼容并更新
  `deny.toml`。
- 许可分布（取自 2026-12-16 的 SBOM，共 372 个 crate）：以
  `MIT OR Apache-2.0`（205）、`MIT`（62）、`Apache-2.0 OR MIT`（21）为
  主，另有 `Apache-2.0`、`MIT/Apache-2.0`、`Unicode-3.0`、`ISC`、
  `BSD-2/3-Clause`、`Zlib`、`Unlicense`、`BSL-1.0`、`0BSD`、
  `CDLA-Permissive-2.0` 等。
- 主要直接依赖（2026-12-21 按 SBOM 许可字段复核）：`axum`、`tokio` 为
  `MIT`；`clickhouse`、`reqwest`、`sqlx` 为 `MIT OR Apache-2.0`；
  `maxminddb` 为 `ISC`；`rustls` 为 `Apache-2.0 OR ISC OR MIT`。其余依赖
  与完整版本信息以 SBOM 与下方命令为准。
- 需要留意的条目：
  - `option-ext` 为 `MPL-2.0`（文件级 copyleft，与 Apache-2.0 兼容，已在
    `deny.toml` 允许列表）。
  - `r-efi` 为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`，实际可按
    MIT/Apache-2.0 使用。
  - `webpki-roots` / `webpki-root-certs` 为 `CDLA-Permissive-2.0`。
  - 未维护公告（无可用修复版本，`deny.toml` 按 ID 显式忽略，见
    `docs/SUPPLY_CHAIN.md`）：`chrono 0.4.46`、`chrono-tz 0.10.4`、
    `rustls-pemfile 2.2.0`。

完整列表：`python3 scripts/sbom.py --update --output
target/supply-chain/sbom-licenses-check.cdx.json --licenses-report
target/supply-chain/licenses.tsv`（或 `scripts/supply-chain.sh licenses`；不会改写
仓库内 `docs/sbom/sentinel-sbom.cdx.json`），也可直接查看
`docs/sbom/sentinel-sbom.cdx.json` 的 `components[].licenses`。

## 3. WebUI 依赖

- 来源：`web/pnpm-lock.yaml` 与 `web/package.json`。SBOM 收录
  `linux-x64` 部署目标相关的 234 个 npm 组件；其他 OS/CPU 的可选平台二进制
  不在已安装树中、没有本地许可元数据，未纳入 SBOM（`metadata.properties`
  记录 `sentinel:web-target=linux-x64`）。
- 许可分布（2026-12-23，新增 `cobe@2.2.1` 后）：`MIT`（183）、`Apache-2.0`（23）、`ISC`（9）、
  `BSD-2/3-Clause`（11）、`BlueOak-1.0.0`（3）、`MPL-2.0`（2，
  `lightningcss`）、`0BSD`（1）、`Python-2.0`（1，构建期工具链的
  `argparse`）、`(MIT OR CC0-1.0)`（1）。没有 GPL/AGPL 依赖；`MPL-2.0`
  仅用于构建期依赖 `lightningcss`。
- 主要直接依赖（2026-12-21 按 SBOM 许可字段复核）：`@sveltejs/kit`、
  `svelte`、`tailwindcss`、`@tailwindcss/vite`、`@tanstack/svelte-query`、
  `@tanstack/svelte-table`、`openapi-fetch`、`vite`、
  `@sveltejs/adapter-static` 与 `cobe`（2.2.1，安全态势大屏三维地球）均为 `MIT`；
  `echarts` 为 `Apache-2.0`。
- 生产依赖（`dependencies`：`@tanstack/svelte-query`、`@tanstack/svelte-table`、
  `cobe`、`echarts`、`openapi-fetch`）经 `pnpm -C web audit --prod` 扫描为
  0 漏洞；其余为构建/开发工具链（开发依赖中 `@sveltejs/kit` 存在高危/中危
  公告，评估与处置见 `docs/SUPPLY_CHAIN.md`）。
- 前端构建产物（`web/build`）由 `@sveltejs/adapter-static` 生成静态文件并
  嵌入二进制；SvelteKit 本身不随生产产物运行。
- 大屏三维地球（`/screen`）：`cobe@2.2.1`（`shuding/cobe`，MIT，<https://github.com/shuding/cobe>，
  许可全文见上游仓库 `LICENSE`，版权声明 `Copyright (c) 2021 Shu Ding`）。
  `cobe` README 标注世界地图素材来自 Wikimedia 文件
  <https://de.wikipedia.org/wiki/Datei:World_map_blank_without_borders.svg>（`World map blank without borders`）；
  该文件页标注作者 `Crates`、许可 CC BY-SA 4.0（<https://creativecommons.org/licenses/by-sa/4.0/>），按此署名；
  `/about` 的 WebUI 组件区同步展示 `cobe`（MIT）与该地图来源链接（作者 Crates，CC BY-SA 4.0 许可链接）。
  国家坐标中文名表来自 Natural Earth（public domain，无需署名），位于共享模块
  `web/src/lib/geo/countries.ts`（说明见 `web/src/lib/geo/README.md`；
  `web/src/lib/screen/geo.ts` 仅做转发导出以兼容大屏既有 import）。
  除 `/about` 外的客户页面不得出现库名；`/screen` 可见文本与 DOM 属性亦不显示 `cobe` 等库名。

## 4. 规则源、检测引擎与运行组件

| 来源/组件 | 许可 | 归属与分发要求 |
|---|---|---|
| ET Open（`et/open`，<https://rules.emergingthreats.net/open/>） | **混合许可**：部分规则 GPLv2、部分 BSD，逐条以规则文件头部为准（参见 ET 官方 FAQ <https://community.emergingthreats.net/t/frequently-asked-questions/56>） | 规则由部署方运行时下载，仓库不包含规则本体（每日更新，已含 `emerging-ja3.rules`、`threatview_CS_c2.rules` 等，不含 URLhaus/ThreatFox 规则文件）。客户主界面规则页与设置页规则源区块以功能化中文名展示本来源并提供到 `/about` 的许可与署名入口，不展示上游 URL 与许可摘要；真实上游来源与许可见本页。后端 `rules::source::license_for` 写入 `rule_sources.license = "mixed GPLv2/BSD"`。Sentinel 解包时忽略上游归档内的许可文件，**分发已下载规则集时必须从最新上游归档附带许可文件/说明原文与归属**。 |
| abuse.ch SSLBL 证书黑名单（`abuse.ch/sslbl-cert`，<https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules>） | CC0-1.0（abuse.ch Terms of Use §3.4，<https://abuse.ch/terms-of-use/>；<https://creativecommons.org/publicdomain/zero/1.0/>） | 运行时下载；仓库不包含规则内容。客户主界面规则页与设置页规则源区块以功能化中文名展示本来源并提供到 `/about` 的许可与署名入口，不展示上游 URL 与许可摘要；真实上游来源与许可见本页。后端 `license_for` 返回 `CC0-1.0`。无 Auth-Key；Suricata ≥4.1.0 语法 `tls_cert_fingerprint`，不要与旧语法 `sslblacklist.rules` 同时加载。 |
| abuse.ch ThreatFox（`abuse.ch/threatfox`，<https://threatfox.abuse.ch/>） | **abuse.ch Terms of Use**（<https://abuse.ch/terms-of-use/>，2025-11-04 生效、2026-10-21 更新；**不是 CC0-1.0**）：平台免费但受公平使用/用量限制，非营利/非商用可访问，超出限额可能限流（账号可被临时限制最长 72 小时）；§4.1 公司/商业用途可能需要 Spamhaus 付费订阅（<https://www.spamhaus.com/data-access/abusech-api/>）；社区主机导出（threatfox-api）有每日下载字节限额，超限 HTTP 429（带 `Retry-After`，重置 00:00 UTC；同一文件每日上限约为文件大小 4 倍，含部分下载） | 运行时通过 v2 URL 路径 Auth-Key 下载（URL 模板 `{auth_key}`）；仓库不包含规则内容。客户主界面规则页与设置页规则源区块以功能化中文名展示本来源并提供到 `/about` 的许可与署名入口，不展示上游 URL 与许可摘要；真实上游来源与许可见本页。后端 `license_for` 返回 `abuse.ch Terms of Use (commercial use may require subscription)`；需注明来源（abuse.ch/Spamhaus 署名；具体署名文案与商业使用是否需 Spamhaus 付费订阅待法务确认），未经许可不得用数据训练 AI 模型；商业部署按 abuse.ch 条款自行确认订阅要求。 |
| abuse.ch URLhaus（`abuse.ch/urlhaus`，<https://urlhaus.abuse.ch/>） | **abuse.ch Terms of Use**（<https://abuse.ch/terms-of-use/>，2025-11-04 生效、2026-10-21 更新；**不是 CC0-1.0**）：§3 为公平使用/非商业原则，§4.1 规定商业或营利使用可能需要付费订阅（由 Spamhaus 管理）；社区主机导出（urlhaus-api）有每日下载字节限额，超限 HTTP 429（带 `Retry-After`，重置 00:00 UTC；同一文件每日上限约为文件大小 4 倍，含部分下载） | 运行时通过 v2 URL 路径 Auth-Key 下载（URL 模板 `{auth_key}`）；仓库不包含规则内容。客户主界面规则页与设置页规则源区块以功能化中文名展示本来源并提供到 `/about` 的许可与署名入口，不展示上游 URL 与许可摘要；真实上游来源与许可见本页。后端 `license_for` 返回 `abuse.ch Terms of Use (commercial use may require subscription)`；需注明来源（abuse.ch/Spamhaus 署名；具体署名文案与商业使用是否需 Spamhaus 付费订阅待法务确认），未经许可不得用数据训练 AI 模型；商业部署按 abuse.ch 条款自行确认订阅要求。 |
| PAW Patrules（`pawpatrules`，示例配置启用的额外源；<https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz>） | **CC BY-NC-SA 4.0**（<https://creativecommons.org/licenses/by-nc-sa/4.0/>；站点原文；OISF 索引标 CC-BY-SA-4.0 不一致，以站点为准；含非商用限制） | 运行时下载，仓库不包含规则内容；`default_rule_sources()` 不含此源，仅 `config/sentinel.example.toml` 显式列出。客户主界面规则页与设置页以功能化中文名“扩展检测规则”展示并提供到 `/about` 的许可与署名入口；真实上游来源与许可见本页与 `deploy/rules/LICENSES.md`。后端 `license_for` 返回 `CC BY-NC-SA 4.0`。商业部署需自行确认非商用限制。 |
| The Hunters Ledger（`the-hunters-ledger/open`，示例配置启用的额外源；<https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules>） | **CC-BY-4.0**（<https://creativecommons.org/licenses/by/4.0/>）；需要 Suricata ≥8.0.0 | 运行时下载，仓库不包含规则内容；不在 `default_rule_sources()` 默认四源内，仅示例配置显式列出。界面功能名“威胁活动检测规则”。后端 `license_for` 返回 `CC-BY-4.0`。需要支持 Suricata 8 语法的引擎版本。 |
| OFFSEQ Mirage（`offseq/mirage`，示例配置启用的额外源；<https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz>） | **CC-BY-4.0**（<https://creativecommons.org/licenses/by/4.0/>）；需要 Suricata ≥8.0.0 | 运行时下载，仓库不包含规则内容；不在 `default_rule_sources()` 默认四源内，仅示例配置显式列出。界面功能名“攻击者情报规则”。后端 `license_for` 返回 `CC-BY-4.0`。需要支持 Suricata 8 语法的引擎版本。 |
| IPFire DBL（`ipfire/dbl`，示例配置启用的额外源；<https://dbl.ipfire.org/lists/suricata.tar.gz>） | **CC-BY-SA-4.0**（<https://creativecommons.org/licenses/by-sa/4.0/>） | 运行时下载，仓库不包含规则内容；不在 `default_rule_sources()` 默认四源内，仅示例配置显式列出。界面功能名“恶意域名拦截规则”。后端 `license_for` 返回 `CC-BY-SA-4.0`。分发衍生/修改内容按相同许可共享。 |
| AntiPhishing（`julioliraup/antiphishing`，示例配置启用的额外源；<https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz>） | **GPL-3.0**（<https://www.gnu.org/licenses/gpl-3.0.html>） | 运行时下载，仓库不包含规则内容；不在 `default_rule_sources()` 默认四源内，仅示例配置显式列出。界面功能名“钓鱼站点拦截规则”。后端 `license_for` 返回 `GPL-3.0`。分发已下载规则集时按 GPL-3.0 的源码/许可获取义务自行确认。 |
| abuse.ch Feodo Tracker（`abuse.ch/feodotracker`，历史/自定义源，**默认不启用**；<https://feodotracker.abuse.ch/>） | 历史许可注记 CC0-1.0（abuse.ch Terms of Use §3.4，<https://abuse.ch/terms-of-use/>）；**当前适用条款待法务确认** | 仓库规则源定义 `rules::source::license_for` 仍映射为 `CC0-1.0`；因数据集为空（CSV 头 2026-03-04 仅 5 条）已从默认列表移除，仅作为自定义源兼容保留（`feodo-csv` 格式解析器保留），仓库不包含规则内容。 |
| IPsum（`ipsum`，可选示例源，**默认不启用**；<https://github.com/stamparm/ipsum>） | **The Unlicense**（公共领域，<https://unlicense.org/>） | 仅在部署方显式配置 `format = "ip-list"` 并启用后运行时下载（示例 `levels/3.txt`）；仓库不包含规则内容。客户主界面规则页与设置页规则源区块以功能化中文名展示本来源并提供到 `/about` 的许可与署名入口，不展示上游 URL 与许可摘要；真实上游来源与许可见本页。后端 `license_for` 映射为 `Unlicense`，ClickHouse `rule_sources.license = "Unlicense"`；含大量扫描器，噪声偏高。 |
| 本地自定义规则（`local`） | 由部署方自行确定；仓库内可选本地规则文件按 Apache-2.0 提供 | 放在 `rules.overrides_dir` 的 `*.rules`；仓库含占位 `deploy/suricata/rules/sentinel.rules` 和可选评估规则 `deploy/rules/local/sentinel-local.rules`（SID 9001001–9001014，Apache-2.0）。可选规则文件仅在源码仓库，不随安装包/发布包分发、不被默认安装；内容含 HTTP/FTP/SSH/Web 工具或 Ares-2017/CICIDS 样本风格指纹（如 `/api/pop`、`/api/upload`、`/api/report` + `python-requests` UA），启用后由部署方自行评估误报与许可责任。 |
| Suricata（外部进程） | GPLv2+（<https://suricata.io/>） | Sentinel 不链接也不内嵌 Suricata，通过 EVE socket / command socket 与其交互；仓库不含 Suricata 源码或二进制。若交付介质同时打包 Suricata，需按 GPLv2 附带许可证与源码获取方式（PLAN.md §15 风险表；随发行形态附带时的 GPLv2+ 分发义务待法务确认）。`deploy/suricata/*.yaml.tmpl` 与 `deploy/systemd/*` 为 Sentinel 配置模板，随 Sentinel 以 Apache-2.0 发布。 |
| ClickHouse 服务端（独立服务，外部部署） | Apache-2.0（<https://github.com/ClickHouse/ClickHouse>） | Sentinel 通过 HTTP 接口连接外部 ClickHouse，不链接也不内嵌其代码；仓库不包含 ClickHouse 源码或二进制。若以镜像/二进制形式随发行介质附带，其分发声明与附带义务待法务确认。 |
| Debian `trixie-slim` 基础镜像（可选 Docker 镜像） | 许可/归属待法务确认（镜像内各组件的许可与署名义务需按最终镜像逐项核对） | `packaging/Dockerfile` 的 builder 与最终阶段均使用 digest 固定的 `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`；仅用于可选的 Sentinel 容器镜像构建，主交付路径仍为 systemd + `scripts/install.sh`。镜像随交付介质分发时的许可/署名/源码提供义务待法务确认。 |

规则目录的部署说明另见 `deploy/rules/LICENSES.md` 与 `deploy/rules/README.md`。

> 注：`docs/PLAN.md` §6.3/§9 中“abuse.ch 为 CC0-1.0”是旧表述。自 abuse.ch
> Terms of Use 更新后，URLhaus 与 ThreatFox 不适用 CC0-1.0，须按上方表格的
> abuse.ch Terms of Use（公平使用/用量限制，商业/营利使用可能需 Spamhaus 付费
> 订阅，社区主机导出有每日下载字节限额）处理；SSLBL 证书与 SSLBL JA3 当前
> 条款仍为 CC0-1.0，Feodo Tracker 历史许可注记为 CC0-1.0（Feodo/SSLBL/YARAify
> 此前按 CC0 原则商用与非商用均免费无限制），其历史兼容源当前适用条款待法务
> 确认。默认规则源已改为 `et/open`、`abuse.ch/sslbl-cert`、
> `abuse.ch/threatfox`、`abuse.ch/urlhaus`；旧的 `abuse.ch/feodotracker`
> （数据集为空，CSV 头 2026-03-04 仅 5 条）与 `abuse.ch/sslbl-ja3`（头停在
> 2021-08-03，97 条）已从默认列表移除，如作为自定义源使用其历史许可注记仍为
> CC0-1.0（Feodo 当前适用条款待法务确认），`feodo-csv` 格式解析器保留兼容。
> 可选示例源 IPsum（`ipsum`，
> `format = "ip-list"`，The Unlicense）默认不启用，不属于默认四源；启用需手工
> 加入配置并重启。`config/sentinel.example.toml` 额外列出 5 个持续更新源
> （`pawpatrules`、`the-hunters-ledger/open`、`offseq/mirage`、`ipfire/dbl`、
> `julioliraup/antiphishing`），`default_rule_sources()` 默认四源保持不变；新源
> 许可以本表与 `deploy/rules/LICENSES.md` 为准，`rules::source::license_for` 已为
> 其提供固定映射（写入 ClickHouse `rule_sources.license`）。PLAN 原文保留不改，以本文、
> `deploy/rules/LICENSES.md` 与 `docs/SUPPLY_CHAIN.md` 的现行评估为准。

> 界面展示例外：设置导入/导出预览默认经展示清洗（上游地址显示「上游地址见关于与许可」；设置页只保留导入/导出脱敏预览，不提供版本快照或差异展示）；设置导出/复制/下载的脱敏 TOML 与 API 导出契约仍保留原始上游地址（仅密钥脱敏），不改变本表许可与署名要求。

## 5. GeoIP 数据

仓库不附带任何 `.mmdb` 数据库；部署方需自行从来源下载并遵守对应条款：

| 数据库 | 许可/条款 | 获取与署名要求 |
|---|---|---|
| MaxMind GeoLite2（City / ASN，`.mmdb`） | GeoLite EULA（<https://www.maxmind.com/en/geolite/eula>，2026-02-12 版并入 CC BY-SA 4.0） | 需要 MaxMind 账号和 license key 下载。署名示例（EULA §3）：`This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com`。 |
| DB-IP Lite（IP to City Lite / ASN Lite，`.mmdb`） | CC BY 4.0（<https://db-ip.com/db/download/ip-to-city-lite>） | 要求在展示或使用结果的页面提供指向 DB-IP 的链接，官方片段：`<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>`。 |

Sentinel 的处理：

- `config/sentinel.example.toml` 的 `[geoip]` 注释写明了两种来源的账号/
  署名要求，并提示只使用已获授权的数据库。
- WebUI 全局页脚组件（`web/src/lib/components/AppFooter.svelte`，由
  `AppShell.svelte` 与 `/about` 匿名独立框架两处渲染）保留 MaxMind 完整署名句与
  DB-IP 链接（锚文本「IP Geolocation by DB-IP」，指向 <https://db-ip.com>，CC BY 4.0），
  并提供「关于与许可」(`/about`) 入口；登录页底部同样提供 `/about` 链接。
  规则源许可长摘要不再放在页脚，统一收拢到只读 `/about` 页面；页脚按实际部署的
  数据库保留对应署名。
- 只读 `/about` 页面同时展示完整 MaxMind 署名句与 DB-IP 链接，并汇总产品
  版本/自身许可、开源组件、历史规则源与运行组件（含标注为待法务确认的条目）；
  在匿名、登录、开放模式及后端不可达时均可访问，确保署名与许可入口始终可达。
- 不自动下载数据库、不在代码/仓库中打包未授权数据库；过期只做告警
  （`geoip.warning_days`，默认 45 天）。

## 6. 分发清单

对外交付安装包/镜像或规则集时，随介质附带：

1. 根 `LICENSE`（Apache-2.0）与 `docs/THIRD_PARTY.md`；
2. `docs/sbom/sentinel-sbom.cdx.json`；
3. `deploy/rules/LICENSES.md`（若附带规则包，另加上游 ET Open 归档内的
   许可文件原文与 abuse.ch/Spamhaus 来源说明，并保留 abuse.ch Terms of Use
   的商业使用/限额与署名条款说明）；
4. 若附带 Suricata 二进制/源码：其 GPLv2+ 许可证与源码获取说明（随发行
   形态附带时的分发义务待法务确认）；
5. 若附带 GeoIP 数据库：对应来源的许可文本/链接；WebUI 页脚与只读 `/about`
   页均保留 DB-IP 链接与 MaxMind 署名（MaxMind 完整署名句与 DB-IP 链接必须
   可达）；
6. 若随交付介质附带 ClickHouse 服务端镜像/二进制或基于 `debian:trixie-slim`
   的 Sentinel 容器镜像：对应许可/归属声明与分发义务说明，具体声明待法务确认。

> `deploy/rules/local/sentinel-local.rules` 是可选评估用本地规则，仅存在于源码
> 仓库，不随安装包/发布包分发；若部署方自行复制到目标机，其许可与误报责任由
> 部署方确定（仓库内文件按 Apache-2.0 提供）。

## 7. 已核对记录

- 2026-12-16：核对 `Cargo.toml`（`license = "Apache-2.0"`）、
  `crates/sentinel/src/rules/source.rs`（`license_for`：`et/open` →
  `mixed GPLv2/BSD`，`abuse.ch/feodotracker` 与 `abuse.ch/sslbl-ja3` →
  `CC0-1.0`，`abuse.ch/urlhaus` → `abuse.ch Terms of Use (commercial use may
  require subscription)`，依据 abuse.ch Terms of Use §3.4/§4.1）、
  `config/sentinel.example.toml` 默认规则源与 GeoIP 注释、WebUI 规则源页
  与全局页脚；`cargo deny check licenses`、`pnpm audit --prod` 结果见
  `docs/SUPPLY_CHAIN.md`。
- 2026-12-19：默认规则源调整为 `et/open`、`abuse.ch/sslbl-cert`、
  `abuse.ch/threatfox`、`abuse.ch/urlhaus`（后两者为 v2 URL 路径 Auth-Key，
  `{auth_key}` 模板）；`rule_sources.license` 写入固定字符串：`et/open` →
  `mixed GPLv2/BSD`，SSLBL 证书源（及旧 `abuse.ch/feodotracker`/`abuse.ch/sslbl-ja3`）
  → `CC0-1.0`，ThreatFox/URLhaus → `abuse.ch Terms of Use (commercial use may
  require subscription)`（公平使用/每日导出字节限额，商业用途可能需要
  Spamhaus 付费订阅），可选示例源 `ipsum`（默认不启用）→ `Unlicense`，旧源退出
  默认列表但 `feodo-csv` 解析器保留；详见
  `deploy/rules/LICENSES.md`、
  `deploy/rules/README.md` 与 `config/sentinel.example.toml`。
- 2026-12-23：国家坐标中文名表从 `web/src/lib/screen/countries.ts` 迁移到共享模块
  `web/src/lib/geo/countries.ts`（`web/src/lib/geo/country.ts` 提供查询函数），供大屏与
  告警详情复用；许可仍为 Natural Earth public domain，说明见 `web/src/lib/geo/README.md`。
- 2026-12-23：新增 WebUI `/screen` 安全态势大屏使用 `cobe@2.2.1`（MIT）渲染三维地球；
  在 `/about` WebUI 组件区与本文 §3 补入 `cobe` 许可与 Wikimedia 地图纹理（作者 Crates，CC BY-SA 4.0）
  署名，SBOM 更新为 606 个 `components`（372 cargo + 234 npm linux-x64，含根组件 607；
  `cobe` MIT），`pnpm -C web audit --prod` 对 5 个生产依赖仍为 0 漏洞。
- 2026-12-21：新增 WebUI 只读 `/about`「关于与许可」页（产品版本由
  `/api/v1/health` 动态获取、失败降级；展示自身 Apache-2.0 与仓库链接、开源
  组件、历史规则源与运行组件、规则源与 GeoIP 署名/链接；匿名、登录、开放模式
  与后端不可达时均可访问，登录页底部与全局页脚提供入口）。页脚由
  `SENTINEL P3 · WebUI` + 规则源/GeoIP 长摘要精简为产品名、`/about` 链接与
  MaxMind/DB-IP 简要署名；MaxMind 完整署名句与 DB-IP 链接仍保留在页脚且
  `/about` 同样可达。补录 ClickHouse 服务端与 `debian:trixie-slim` 基础镜像
  条目，复核 Rust 主要 crate 与 WebUI 主要直接依赖许可（取自 SBOM），
  Suricata 行补充随发行形态附带的 GPLv2+ 义务提示，`abuse.ch/feodotracker`
  按 `rules::source::license_for` 可核实结果补为历史/自定义源条目（默认不
  启用）。**待法务确认**：ClickHouse 服务端镜像/二进制随包分发声明；
  `debian:trixie-slim` 基础镜像许可/归属与镜像分发义务；Suricata 随发行形态
  附带时的 GPLv2+ 分发义务；ThreatFox/URLhaus（abuse.ch Terms of Use §4.1）
  商业使用是否需 Spamhaus 付费订阅与署名文案；历史 `abuse.ch/feodotracker`
  源的当前适用条款。
- 2026-12-31：`config/sentinel.example.toml` 新增 5 个持续更新规则源
  （`pawpatrules` CC BY-NC-SA 4.0 站点原文/非商用、`the-hunters-ledger/open`
  与 `offseq/mirage` CC-BY-4.0 且需 Suricata ≥8.0.0、`ipfire/dbl`
  CC-BY-SA-4.0、`julioliraup/antiphishing` GPL-3.0），默认四源
  `default_rule_sources()` 保持不变；同步 `/about`、`deploy/rules/LICENSES.md`、
  `deploy/rules/README.md` 与 `docs/{ADMIN,USER,ARCHITECTURE}.md`。前端规则源按
  IPS 规则 / URL / 恶意工具 / 其他分组展示，更新流程新增规则级去重。
- 2026-12-29：新增可选本地评估规则文件 `deploy/rules/local/sentinel-local.rules`
  （SID `9001001-9001014`，Apache-2.0），仅存在于源码仓库，不随安装包/发布包
  分发、不被默认安装；内容含 HTTP/FTP/SSH/Web 工具或 Ares-2017/CICIDS 样本风格
  指纹，部署方复制到 `rules.overrides_dir` 后自行承担许可与误报评估责任。同步
  `deploy/rules/LICENSES.md` 与 `deploy/rules/README.md`；固定快照中
  `sslbl-cert` 实际 SID 区间为 `903200000-903210956`，本地规则段避开该区间。
