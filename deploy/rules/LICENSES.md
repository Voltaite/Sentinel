# 规则源许可与归属

本目录只包含 Sentinel 自带的模板与占位文件（`deploy/rules/overrides/*.conf`、
`deploy/suricata/rules/sentinel.rules` 等，随 Sentinel 以 Apache-2.0 发布）。
运行时下载的规则由各上游按其自身许可提供，不随源码仓库分发。

| 源名 | 来源 | 许可 | 分发要求 |
|---|---|---|---|
| `et/open` | Emerging Threats Open Rules（<https://rules.emergingthreats.net/open/>，FAQ：<https://community.emergingthreats.net/t/frequently-asked-questions/56>） | 混合许可：部分规则 GPLv2，部分 BSD，逐条以规则文件头部为准 | 上游归档解包时 Sentinel 只读取 `*.rules`，忽略许可文件；如分发已下载的规则集，必须附带上游归档内的许可文件/说明原文与归属 |
| `abuse.ch/feodotracker` | abuse.ch Feodo Tracker（<https://feodotracker.abuse.ch/>） | CC0-1.0（abuse.ch Terms of Use §3.4，<https://abuse.ch/terms-of-use/>） | 无额外署名要求，保留来源说明 |
| `abuse.ch/sslbl-ja3` | abuse.ch SSLBL JA3（<https://sslbl.abuse.ch/>） | CC0-1.0（abuse.ch Terms of Use §3.4） | 同上 |
| `abuse.ch/urlhaus` | abuse.ch URLhaus（<https://urlhaus.abuse.ch/>） | **abuse.ch Terms of Use**（<https://abuse.ch/terms-of-use/>；§3 公平使用 / 非商业，§4.1 商业或营利使用可能需要付费订阅；**不是 CC0-1.0**） | 按 abuse.ch Terms of Use 使用；商业部署需自行确认订阅要求 |
| `local` | 部署方本地 `*.rules` | 由部署方自行确定 | 部署方负责 |

说明：

- 本仓库不包含 ET Open 或 abuse.ch 的许可全文；ET Open 许可文本以上游归档
  内的文件及其官网说明为准，abuse.ch 条款见 <https://abuse.ch/terms-of-use/>，
  请勿凭猜测填写。分发规则包时从最新上游归档或官方页面获取并原样附带。
- UI 的 `/rules` 规则源列表按源名显示真实许可：`et/open` 显示
  “BSD/GPLv2 混合（按规则文件头部）”，`abuse.ch/feodotracker` 与
  `abuse.ch/sslbl-ja3` 显示 `CC0-1.0`，`abuse.ch/urlhaus` 显示 abuse.ch
  Terms of Use（公平使用；商业使用可能需订阅）。
- 更完整的第三方组件、GeoIP 数据库与 Suricata 许可见仓库根目录
  `docs/THIRD_PARTY.md`。
