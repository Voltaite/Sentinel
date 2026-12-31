# 规则源许可与归属

本目录只包含 Sentinel 自带的模板、占位文件与可选本地评估规则
（`deploy/rules/overrides/*.conf`、`deploy/suricata/rules/sentinel.rules`、
`deploy/rules/local/sentinel-local.rules` 等，随 Sentinel 以 Apache-2.0 发布；
其中 `deploy/rules/local/sentinel-local.rules` 仅存在于源码仓库，不随安装/发布包
分发，也不被默认安装）。运行时下载的规则由各上游按其自身许可提供，不随源码
仓库分发。

| 源名 | 来源 | 许可 | 分发要求 |
|---|---|---|---|
| `et/open` | Emerging Threats Open Rules（<https://rules.emergingthreats.net/open/>，FAQ：<https://community.emergingthreats.net/t/frequently-asked-questions/56>） | 混合许可：部分规则 GPLv2，部分 BSD，逐条以规则文件头部为准 | 上游归档解包时 Sentinel 只读取 `*.rules`，忽略许可文件；如分发已下载的规则集，必须附带上游归档内的许可文件/说明原文与归属 |
| `abuse.ch/sslbl-cert` | abuse.ch SSLBL 证书黑名单（<https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules>） | CC0-1.0（abuse.ch Terms of Use §3.4，<https://abuse.ch/terms-of-use/>） | 保留 abuse.ch/SSLBL 来源说明；不使用 `sslblacklist.rules` 与 `sslblacklist_tls_cert.rules` 混载 |
| `abuse.ch/threatfox` | abuse.ch ThreatFox（<https://threatfox.abuse.ch/>，v2 导出需 URL 路径 Auth-Key） | **abuse.ch Terms of Use**（<https://abuse.ch/terms-of-use/>；公平使用/用量限制，社区主机导出有每日下载字节限额，商业或营利使用可能需要 Spamhaus 付费订阅；**不是 CC0-1.0**） | 注明来源（abuse.ch/Spamhaus 署名）；商业部署自行确认 Spamhaus 订阅要求；未经许可不得用数据训练 AI 模型 |
| `abuse.ch/urlhaus` | abuse.ch URLhaus（<https://urlhaus.abuse.ch/>，v2 导出需 URL 路径 Auth-Key） | **abuse.ch Terms of Use**（<https://abuse.ch/terms-of-use/>；§3 公平使用 / 非商业，§4.1 商业或营利使用可能需要付费订阅；社区主机导出的每日字节限额与 HTTP 429；**不是 CC0-1.0**） | 同上 |
| `pawpatrules` | PAW Patrules（<https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz>） | **CC BY-NC-SA 4.0**（站点原文；OISF 索引标 CC-BY-SA-4.0 不一致，以站点为准；含非商用限制，商业部署需自行确认适用性） | 注明来源与许可；不得用于商业用途，分发已下载规则集需附带许可与归属说明 |
| `the-hunters-ledger/open` | The Hunters Ledger（<https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules>） | **CC-BY-4.0**（需要 Suricata ≥8.0.0） | 注明来源与许可；需要在支持 Suricata 8 语法（≥8.0.0）的引擎上加载 |
| `offseq/mirage` | OFFSEQ Mirage（<https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz>） | **CC-BY-4.0**（需要 Suricata ≥8.0.0） | 注明来源与许可；需要在支持 Suricata 8 语法（≥8.0.0）的引擎上加载 |
| `ipfire/dbl` | IPFire DBL（<https://dbl.ipfire.org/lists/suricata.tar.gz>） | **CC-BY-SA-4.0** | 注明来源与许可；分发衍生/修改内容按相同许可共享 |
| `julioliraup/antiphishing` | AntiPhishing（<https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz>） | **GPL-3.0** | 注明来源与许可；分发已下载规则集时按 GPL-3.0 附带源代码/许可获取方式等义务自行确认 |
| `ipsum`（可选示例源，默认不启用） | IPsum（<https://github.com/stamparm/ipsum>，示例取 `levels/3.txt`） | **The Unlicense**（公共领域，<https://unlicense.org/>） | 注明来源即可；上游许可为 The Unlicense，不随默认源分发 |
| `local` | 部署方本地 `*.rules` | 由部署方自行确定 | 部署方负责 |

说明：

- 默认规则源列表已调整为上表四个源（`et/open`、`abuse.ch/sslbl-cert`、
  `abuse.ch/threatfox`、`abuse.ch/urlhaus`）；`config/sentinel.example.toml`
  额外显式列出 5 个持续更新的示例/运维源（`pawpatrules`、
  `the-hunters-ledger/open`、`offseq/mirage`、`ipfire/dbl`、
  `julioliraup/antiphishing`，均 `enabled = true`），而
  `default_rule_sources()` 仍保持上述四源不变（仅在未写 `[[rules.sources]]`
  时生效）；`ipsum` 只是可选示例源，默认不启用，
  需手工加入配置并重启后生效。`rules::source::license_for` 已为 5 个新源提供
  固定字符串映射（写入 ClickHouse `rule_sources.license`，与本表一致）；许可与
  归属仍以本表与 `/about` 为准。旧的 `abuse.ch/feodotracker` 与
  `abuse.ch/sslbl-ja3` 已从默认列表移除（数据集为空/长期未更新）；若作为自定义
  源使用，其历史许可注记仍为 CC0-1.0（abuse.ch Terms of Use §3.4；Feodo 历史
  兼容源当前适用条款待法务确认），`feodo-csv` 格式解析器保留兼容。
  Feodo/SSLBL/YARAify 此前按 CC0 原则商用与非商用均免费无限制。
- abuse.ch Terms of Use 于 2025-11-04 生效、2026-10-21 更新：平台免费但受公平
  使用/用量限制；非营利/非商用可访问，超出限额可能限流（账号可被临时限制最长
  72 小时）；公司/商业用途（URLhaus/ThreatFox/MalwareBazaar 等）可能需要
  Spamhaus 付费订阅（<https://www.spamhaus.com/data-access/abusech-api/>）。
  `urlhaus-api`/`threatfox-api` 的每日下载字节限额超限返回 HTTP 429（带
  `Retry-After`，重置 00:00 UTC；同一文件每日上限约为文件大小 4 倍，含部分
  下载）。需注明来源（abuse.ch/Spamhaus 署名）；未经许可不得用数据训练 AI 模型。
- 后端写入 ClickHouse `rule_sources.license` 的固定字符串按源名映射：`et/open`
  → `mixed GPLv2/BSD`；`abuse.ch/sslbl-cert`（含作为自定义源使用的旧
  `abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3`）→ `CC0-1.0`；`abuse.ch/urlhaus`
  与 `abuse.ch/threatfox` → `abuse.ch Terms of Use (commercial use may require
  subscription)`；`pawpatrules` → `CC BY-NC-SA 4.0`；`the-hunters-ledger/open`
  与 `offseq/mirage` → `CC-BY-4.0`；`ipfire/dbl` → `CC-BY-SA-4.0`；
  `julioliraup/antiphishing` → `GPL-3.0`；`ipsum` → `Unlicense`；其他
  `abuse.ch/*` 源 → `abuse.ch Terms of Use`；其他名字为空串。客户主界面规则页与设置页规则源区块以功能化中文名展示本来源并提供到 `/about` 的许可与署名入口，不展示上游 URL 与品牌许可长摘要；真实上游来源与许可见本文与 `docs/THIRD_PARTY.md`。
- `deploy/rules/local/sentinel-local.rules`（SID `9001001-9001014`）是源码
  仓库提供的可选本地规则原型/示例，按仓库 Apache-2.0 提供；不随安装包/发布包
  分发，不被默认安装。部署方复制到 `rules.overrides_dir` 后其来源名为 `local`
  并纳入现有本地规则许可归属（由部署方自行确定其使用与许可责任）；规则内容
  含工具/家族指纹和部分样本风格路径，启用前需自行评估误报与适用范围。
- 本仓库不包含 ET Open 或 abuse.ch 的许可全文；ET Open 许可文本以上游归档
  内的文件及其官网说明为准，abuse.ch 条款见 <https://abuse.ch/terms-of-use/>，
  请勿凭猜测填写。分发规则包时从最新上游归档或官方页面获取并原样附带。
- 客户主界面 `/rules` 规则页与设置页规则源区块以功能化中文名与说明展示各源，
  并提供到 `/about`（「关于与许可」）的许可与署名入口，不展示上游 URL 与品牌许可长摘要；
  设置差异与版本快照默认展示清洗后内容（上游地址显示「上游地址见关于与许可」），
  导出/复制/下载的脱敏 TOML 契约仍保留原始上游地址（仅密钥脱敏），不改变本文许可要求；
  真实上游来源与许可仍以本文与 `docs/THIRD_PARTY.md` 为准：`et/open` 为
  BSD/GPLv2 混合（按规则文件头部），`abuse.ch/sslbl-cert` 为 `CC0-1.0`，
  `abuse.ch/threatfox` 与 `abuse.ch/urlhaus` 为 abuse.ch Terms of Use（公平
  使用；商业使用可能需订阅），可选示例源 `ipsum`（默认不启用）为
  `The Unlicense`（公共领域）。
- 更完整的第三方组件、GeoIP 数据库与 Suricata 许可见仓库根目录
  `docs/THIRD_PARTY.md`。
- WebUI 只读 `/about`（关于与许可）页面汇总展示规则源许可与署名、GeoIP
  署名及许可入口（匿名/登录/开放模式均可访问，登录页底部与页脚提供入口）；
  规则源完整许可与分发要求仍以本文与 `docs/THIRD_PARTY.md` 为准。
