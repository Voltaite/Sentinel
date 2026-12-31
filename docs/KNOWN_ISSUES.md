# 已知问题、延期项与未验证项（P1–P5 / v1.0.0）

本文汇总 Sentinel v1.0.0（P1–P5）为止的已知缺口、已接受的偏离、正式豁免与未验证
项，逐项给出现状、影响、规避和后续阶段。详细背景与取舍见仓库内 `CONTEXT.md`、
`docs/FAULT_DRILLS.md`、`docs/STABILITY.md`、`docs/SUPPLY_CHAIN.md`、
`docs/UPGRADE.md`（其中 `FAULT_DRILLS`/`STABILITY` 为验收证据，不进入发布包）；
P5 交付的 UAT 执行包 `docs/UAT.md`（含真实环境 M1–M9 步骤与判定表）和
`docs/UAT_EVIDENCE.md` 也不随发布包分发，运维在目标环境执行真实环境项时可参考
仓库 UAT 文档与本仓库 `RUNBOOK.md` §9。未验证项在 UAT 签字前不得视为通过。
状态标记：**豁免**（已评估接受）、**延期**（明确推到后续阶段）、**未验证**（缺环境
或未执行）、**限制**（当前设计边界）。

## 1. 供应链、依赖与许可

### 1.1 WebUI 开发依赖 `@sveltejs/kit 2.70.4` 高危/中危公告（豁免 G4-DEV-SVELTEKIT-2.70.4）

- **现状**：`pnpm -C web audit`（含 devDependencies）报告 `@sveltejs/kit
  2.70.4` 1 high + 1 moderate + 2 low 及传递依赖 `cookie 0.6.0` low；修复线为
  `>=3.1.1`，进一步升级目标为 `>=3.4.1`。`pnpm -C web audit --prod` 为 0 漏洞。
  已按 `docs/SUPPLY_CHAIN.md` §6 记录正式豁免 `G4-DEV-SVELTEKIT-2.70.4`
  （评审日期 2026-12-16）。
- **影响**：仅构建/开发工具链（devDependency），不进入 5 个生产
  `dependencies`；静态产物由 `@sveltejs/adapter-static` 生成，生产不运行
  SvelteKit 服务端，未启用 experimental remote functions/`query.batch`/服务端
  form action，公告路径在交付静态产物不可达；`pnpm dev` 仅本地开发。
- **规避**：`pnpm audit --prod` 作为阻塞门禁保持 0 漏洞；`supply-chain.sh
  --strict` 会因 dev high 失败保持可见；开发服务器不暴露到不可信网络；每个
  release/P4 收口复查。
- **后续阶段**：升级到 `@sveltejs/kit >=3.4.1`（需同时升级 Vite 8、
  `@vitejs/plugin-svelte` 7、TypeScript 6/7、`adapter-static` 4，并处理
  SvelteKit 3 移除 `svelte.config.js` 与 `openapi-typescript` TS peer 的冲突）。
  若启用 remote functions/`query.batch`/服务端 form action、取消
  `prerender=true` 或暴露 dev server，必须立即重新评估。
- **P5 复查（2026-12-17）**：`supply-chain.sh` 复跑确认 `pnpm -C web audit --prod`
  仍为 0 漏洞，全 lockfile 仍为 1 条 dev high（另 1 moderate/2 low +
  `cookie` low，均在同一 dev 工具链豁免范围；无新增未豁免高危/严重公告）；
  未在 P5 升级 SvelteKit，维持正式豁免 `G4-DEV-SVELTEKIT-2.70.4`，`--strict`
  按预期仅因该豁免失败。详见 `docs/SUPPLY_CHAIN.md` §7。

### 1.2 Rust 3 个 unmaintained 依赖（已接受）

- **现状**：`cargo audit` 0 漏洞、3 条 unmaintained warning：
  `RUSTSEC-2026-0543 chrono 0.4.46`、`RUSTSEC-2026-0555 chrono-tz 0.10.4`、
  `RUSTSEC-2025-0134 rustls-pemfile 2.2.0`（上游归档）；`deny.toml`
  `[advisories]` 按精确 ID 忽略，未忽略 vulnerability/unsound；`cargo deny check
  advisories bans licenses sources` 四项 ok。
- **影响**：暂无已知可利用漏洞；`chrono` 被 `clickhouse`/`sqlx` 等传递依赖使用；
  `rustls-pemfile` 上游已归档，后续大版本可能需要迁移到 `rustls-pki-types`。
- **规避**：锁定 `Cargo.lock` 与工具链 1.99.1；每次发布复查 advisory-db；不引入
  新的忽略项，无法升级项需写明理由。
- **后续阶段**：随上游 `clickhouse`/`sqlx`/`rustls` 升级或替换 `chrono`（jiff/
  time）时清理 `deny.toml` ignore；2026-12-17 P5 复查仍为上述 3 条 unmaintained、
  0 漏洞，无新增忽略项（见 `docs/SUPPLY_CHAIN.md` §7）。

### 1.3 SBOM 依赖图不完整（限制）

- **现状**：`docs/sbom/sentinel-sbom.cdx.json` 为 CycloneDX 1.5，`components`
  606 个组件（372 cargo + 234 npm linux-x64；另加 `metadata.component` 根组件共
  607），`dependencies` 只列根组件到工作区
  直接依赖（cargo 工作区成员 + WebUI 直接依赖）的边，未枚举传递依赖边；npm
  其他 OS/CPU 可选二进制不在已安装树/未纳入 SBOM（`metadata.properties` 记录
  `sentinel:web-target=linux-x64`）。
- **影响**：SBOM 组件清单完整可查许可/版本，但不能直接作为完整传递依赖图做漏洞
  影响分析；跨平台 npm 可选包不在清单内。
- **规避**：漏洞扫描以 `cargo audit`/`cargo deny`/`pnpm audit` 的锁文件解析为准；
  传递依赖以 `Cargo.lock`/`pnpm-lock.yaml` 为准；分发按 `THIRD_PARTY.md` §6 附带
  清单与许可。
- **后续阶段**：如需要完整 CycloneDX 依赖图，可引入 `cargo-cyclonedx`/
  `cyclonedx-npm` 或扩展 `scripts/sbom.py` 输出传递边（P5/后续增强）。

### 1.4 规则源许可、abuse.ch 导出与默认源调整（限制）

- **现状**：`docs/PLAN.md` §6.3/§9 仍写 abuse.ch 为 CC0-1.0（PLAN 原文保留不改）；
  实际 `abuse.ch/urlhaus` 与 `abuse.ch/threatfox` 按 abuse.ch Terms of Use
  （2025-11-04 生效、2026-10-21 更新；公平使用/用量限制，商业使用可能需 Spamhaus
  付费订阅，不是 CC0-1.0），`abuse.ch/sslbl-cert`（以及 Feodo/SSLBL/YARAify）
  为 CC0-1.0；ClickHouse `rule_sources.license` 写入固定字符串：`et/open` →
  `mixed GPLv2/BSD`，`abuse.ch/sslbl-cert`（及旧 `abuse.ch/feodotracker`/
  `abuse.ch/sslbl-ja3`）→ `CC0-1.0`，`abuse.ch/urlhaus` 与
  `abuse.ch/threatfox` → `abuse.ch Terms of Use (commercial use may require
  subscription)`。旧 URLhaus 导出
  `https://urlhaus.abuse.ch/downloads/rules/`、`/downloads/suricata/` 自
  2026-10-21 起返回 HTTP 410，旧 ThreatFox `/downloads/` 也 410；abuse.ch 所有
  v2 文件导出要求 Auth-Key 放在 URL 路径中（`/v2/files/exports/{auth_key}/{file}`），
  默认规则源改用 `{auth_key}` 模板，并在“设置 → 规则调度”的“规则源访问密钥”中 write-only 配置。
  默认列表已调整为 `et/open`、`abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、
  `abuse.ch/urlhaus`（均 enabled）；`abuse.ch/feodotracker` 数据集为空（官方 FAQ
  说明已空，CSV 头 2026-03-04 仅 5 条）与 `abuse.ch/sslbl-ja3`（ja3_fingerprints
  头停在 2021-08-03，97 条）已移除默认地位，`feodo-csv` 解析器保留供旧配置兼容。
  可选示例源 IPsum（`ipsum`，`format = "ip-list"`，The Unlicense，默认不启用）
  不在默认四源内；源许可映射为 `Unlicense`，示例 `levels/3.txt`（score ≥ 3）约
  2.1 万行/IP、`levels/4.txt` 约 1 万条、`levels/2.txt` 约 4.4 万条。IPsum 汇总
  多个公共黑名单，含大量扫描器（Censys/Shodan 等），噪声、误报与告警/日志量
  偏高；配置校验最多允许 1 个 `ip-list` 源（避免多个 ip-list 源共用同一 SID
  段），SID 段 `908000000..=908999999`（上限 1,000,000 条）并未禁止其他格式源
  或本地规则占用相同 SID；一旦 SID 重复，更新流程先按候选顺序去重（`rules.sources`
  配置顺序、源内文件顺序），保留先出现者，内容不同时记 warning（不再 fatal
  拒绝整轮候选；`find_sid_conflicts` 仅作兜底）；`ip-list` 缓存扩展名 `.list`，
  CIDR 前缀只接受纯十进制 `/1`..`/32`
  （拒绝 `/024`、`/+24`、`/032`、`/0`、`/33`），非 `/32` 主机位不归一，
  IPv6/畸形行宽松跳过并汇总 warn，0 条有效条目按空 payload 失败并回退 last good，
  启用需在配置中加入条目、apply 后重启 `sentinel serve` 再 `rules update`。
- **已知疑点**：`abuse.ch/sslbl-cert` 的 `sslblacklist_tls_cert.rules` 文件头
  `Last updated: 2026-10-21`，而 `sslblacklist.csv` 头更新到 2026-12-02
  （11,413 条），rules 可能滞后约 6 周、原因未核实；旧语法 `sslblacklist.rules`
  （`tls.fingerprint`）与新文件不要同时加载。
- **影响**：商业部署使用 ThreatFox/URLhaus 需自行确认 Spamhaus/abuse.ch 订阅
  要求；社区主机导出（urlhaus-api/threatfox-api）有每日下载字节限额，超限返回
  HTTP 429（带 `Retry-After`，重置 00:00 UTC；同一文件每日上限约为文件大小 4 倍，
  含部分下载）。ThreatFox 规则约 29–38 MB、URLhaus 约 58–60 MB（第三方报告，未用
  有效 key 实测），单源响应上限 256 MiB（归档解压 512 MiB、单成员 64 MiB、
  单归档数据文件总量 128 MiB、跨源聚合总量 256 MiB）；2026-12-31 实测 URLhaus
  导出 206 MiB，距上限余量约 50 MiB，再增长需上调 `MAX_SOURCE_BYTES`（内存中
  会多保留一份完整响应）。下载不设单请求总超时，改为连接超时 30 秒 + 读取/空闲
  超时 180 秒（每次成功读取后重置），仅瞬时错误（超时、非 TLS 的 connect/DNS、
  明确 body 流中断）fetch 内重试 3 次（2s/5s/10s）；TLS 证书/Builder/非法 header/
  HTTP 非 2xx 不重试；body 中途失败重试是整份重下，不是断点续传（206 MiB 慢链路
  会从头重传）；更新预算
  `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`（默认 8 小时；
  含更新内自动回滚，多源共享预算）、手动回滚预算
  `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`，
  `rules.check_timeout_ms` 默认 900000（15 分钟，上限 3600000）、
  `rules.reload_timeout_ms` 默认 180000、`rules.min_rules_ratio` 默认 0.5
  （以配置/代码为准）。2026-12-31 实测 206 MiB URLhaus 在 44.160 约 15.5 KiB/s，
  约需 3.8 小时（8 小时预算覆盖）。
  2026-12-19 实测：到 abuse.ch/ET Open 约 15–36 KiB/s，合成 142.6 MB 候选
  `suricata -T` 537s；60 MB 合成规则解析约 0.8s、整轮峰值内存约 1–2 GiB（含
  `suricata -T` 最大约 2.5 GiB）。归档规则源附带的数据文件（`.lst`/`.txt`）随
  版本落盘：保留归档相对路径并剥离一层 `rules/` 前缀（`ipfire/dbl` 无 `rules/`
  前缀、`pawpatrules`/`mirage` 有），拒绝绝对路径/`..`/非普通文件/非 UTF-8/
  任意路径组件保留名/父子路径冲突；同归档重复路径先出现保留并计数，内容不同
  warning（总大小保守计入）；跨源同路径或父子冲突保留先出现源、同内容去重、
  不同内容 warning，单归档 128 MiB、跨源聚合 256 MiB（超限本轮失败），聚合峰值
  内存约 2 倍，且比较当前版本 aux（`aux_diff_against_current`）会把旧版本数据
  文件全部读入内存，与聚合峰值叠加（当前约 27 MB 级可接受，后续可改哈希/流式
  比较）；额外占用磁盘（如 `ipfire/dbl` 约 27 MB/版本，5 版本约 135 MB）；
  Sentinel 不校验数据集内容类型（`.lst` 是否 base64 由运行期 Suricata 校验），
  本地 `overrides_dir` 不加载 `.lst`；`--check` 的 message 在数据文件变化时附
  `data files +A -R ~C` 计数（当前版本 aux 目录不可读时保守按有变化/重建处理并
  标注 unreadable）且仍零写入；规则不变只改数据文件也会生成新版本并 reload；
  被拒候选（含聚合超限）仍保留 `last_download` 缓存，`last_good`/`current` 不变。
  下载源（`rules` 与 `tar.gz` 内 `.rules`）逐行宽松
  解析：畸形行跳过并在日志 warning 计数（最多保留前 3 条行错误，日志展示首条
  并脱敏），header 含非 ASCII 视为畸形行，`|xx|` 转义/CRLF/空行注释正常处理，
  有效规则保留；本地 `overrides_dir` 仍严格解析。ThreatFox/URLhaus 在 429 或失败
  时因 `rules.min_rules_ratio`（默认 0.5）可能整轮保留 last good，不承诺自动部分
  更新，空 payload 或全部行畸形仍视为失败并回退 last good。带 `{auth_key}` 的源
  未配置 Auth-Key 时合法：单个源更新时跳过（状态 `needs_auth_key`，不发请求，
  不计该源连续失败、不触发该源失败告警，不用 last good 回退），需在“设置 →
  规则调度”的“规则源访问密钥”配置后 apply 并重启 Sentinel 服务
  （`rules.sources` 非热更新）。迁移注意项：旧显式配置若写了
  `rules.check_timeout_ms = 120000`，需改为 `900000` 或删键取新默认（15 分钟）；
  若配置中只有占位符源且都未配置 Auth-Key（无 key 源被移除/禁用），整轮更新会
  明确失败（`no source produced rules: enabled sources require an Auth-Key...`）并
  保留 last good，全局失败计数与第三次失败告警照常记录；默认含 ET Open/SSLBL
  证书源时不会触发该边界。
  - 风险补充：规则源真实下载受慢链路/abuse.ch 429 影响；`rules.max_failed_rules`
    默认 0 时，若真实 ThreatFox/URLhaus 含被 `suricata -T` 拒绝的规则会令整轮
    失败（可按需调高）；ThreatFox/URLhaus 真实 38 MB/58 MB 文件无有效 key 未实测；
    SSLBL rules 滞后疑点保持“未核实”。
  - 大规则集 reload 限制：合并后数十万条规则（如 ~53.7 万条）的 `suricata -T` 可
    长达十几分钟，运行期 `ruleset-reload-rules` 也可能超过旧单命令 180 秒；此时
    sentinel 的 reload 超时会按失败回滚旧版本。`rules.reload_timeout_ms` 是一次
    reload 周期（reload 命令等待 + `reload_settle_ms` 内 `ruleset-stats` 轮询；
    stats 匹配后的 `ruleset-failed-rules` 读取共用 settle 剩余时间并受总预算截断）
    的总预算，默认 180000 ms，上限 3600000 ms；旧行为是 180 秒单命令超时加之后
    `reload_settle_ms`（默认 5s）的 settle 窗口，普通快 reload 行为不变，贴近
    180 秒的 reload 或显式调大 settle 的旧配置会稍严格。大规则集可调到
    1800000~2400000，同时需要给 Suricata 足够内存（如 12G 级别）并配合
    `rules.check_timeout_ms`（管 `suricata -T`，独立调参，上限 3600000）；
    `rules.reload_settle_ms`
    （默认 5000 ms）是 reload 命令返回后轮询 stats 的 settle 上限，受总预算剩余
    时间约束。手动回滚 `sentinel rules rollback` 预算 =
    `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`；规则更新（含更新失败时的自动
    回滚 `rollback_to`）预算 =
    `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`
    （默认 8 小时；下载无单请求总超时，多源共享预算）。手动重载 API 的
    command socket 路径用 `reload_timeout_ms` 整体超时，socket 不可用回退 helper
    仍用 180 秒 `COMMAND_TIMEOUT`。
- **规避**：在 <https://auth.abuse.ch/> 免费注册 Auth-Key 并在“设置 → 规则调度”
  的“规则源访问密钥”配置；旧 URLhaus 410 地址必须替换；旧配置若把 key 直接写进
  URL（无 `{auth_key}` 占位符），展示/清洗会在 URL 的 path/query 内把已配置 key
  字面值替换为 `***`（带 `{auth_key}` 模板的 URL 原样保留，不做字面遮盖），应
  迁移到 `{auth_key}` 模板。显式
  `[[rules.sources]]` 配置不会自动变更，需按 `UPGRADE.md` 迁移；当前生效配置
  （SQLite `config_versions` 快照覆盖启动时 TOML）需在设置页导入 TOML 后保存应用
  或修改字段后保存应用，再重启 `sentinel serve`。
  商用评估后确认订阅或替换/禁用对应源；分发已下载规则集时附带 ET Open 上游许可
  与 abuse.ch/Spamhaus 来源说明（`THIRD_PARTY.md` §4/§6）；未经许可不得用数据
  训练 AI 模型。IPsum 默认不启用：如误报/日志量偏高，先观察或改用更严格的
  `levels/4.txt`（或保持在默认四源之外）；不要通过绕过配置校验添加第二个
  `ip-list` 源（配置校验会拒绝；也不要让其他格式源或本地规则占用
  `908000000..=908999999`，否则更新时会按候选顺序去重并保留先出现者，内容不同
  记 warning）。
- **后续阶段**：默认源、许可、`needs_auth_key` 行为与 v2 URL 模板已在代码/配置/
  `THIRD_PARTY.md`/`deploy/rules/LICENSES.md` 记录；客户主界面规则源行以功能化中文名展示并链接 `/about` 许可与署名入口，不展示上游 URL 与品牌许可长摘要，真实上游与许可事实保留在 `/about` 与许可文档；商业使用/订阅策略与
  SSLBL rules 滞后原因仍待用户/上游确认，必要时更新 PLAN 决策记录（P5 不改
  `docs/PLAN.md`）。

### 1.5 许可证与发布签名（限制）

- **现状**：根 `LICENSE` 按 PLAN 默认落地 Apache-2.0；发布包提供 `.sha256`
  sidecar、包内 `SHA256SUMS` 与 `manifest` 哈希，不提供代码签名/公证；备份不
  加密、不签名；`leak_scan.py` 是有限启发式字符串扫描，不是通用 secret 扫描。
- **影响**：完整性与来源依赖 sidecar/哈希分发渠道可信；备份包含明文 active
  secret，需介质访问控制；扫描未命中不代表不存在其他敏感信息。
- **规避**：从可信渠道获取发布包并核对 sidecar/gpg 等外部签名（如组织要求）；
  备份放受控/加密存储；安装/升级在维护窗口执行。
- **后续阶段**：P5 交付仍不提供代码签名/公证与备份加密（发布包以 sidecar/
  `SHA256SUMS` 校验，备份靠受控存储/权限）；如交付要求代码签名/备份加密，留
  后续安全加固或用户明确需求排期。

## 2. 安全与认证

### 2.1 首次登录不强制改密（偏离）

- **现状**：应用没有“首次登录强制改密”字段/流程；安装脚本生成随机一次性口令
  打印到 stdout 一次并提示立即 `sentinel user passwd <name>`；`user add` 不会
  自动标记强制改密。
- **影响**：若运维未立即改密或安装输出被持久化为日志，临时口令可能暴露。
- **规避**：在交互终端运行安装，不重定向 stdout 到持久日志；安装后立即改密；
  `user reset` 同样只打印一次并撤销旧会话/token。
- **后续阶段**：后续版本可增加 `users.must_change_password` 字段与改密流程；
  当前作为已知偏离记录。

### 2.2 CSP `'unsafe-inline'` 尚未收紧（延期）

- **现状**：安全头层统一添加 CSP，但 `script-src 'self' 'unsafe-inline'` 与
  `style-src 'self' 'unsafe-inline'` 保留，以兼容 SvelteKit 内联引导脚本和组件/
  ECharts 内联样式；2026-12-20 起 `web/src/app.html` 另有一段首屏前主题预绘内联
  脚本（读取 `localStorage['sentinel.theme.v1']` 设置 `html[data-theme]` 并同步
  `meta[name="theme-color"]`），同样依赖 `script-src` 的 `'unsafe-inline'`；其余
  指令限制同源、禁用 object/frame/media/frame-ancestors。
- **影响**：若出现 HTML/脚本注入，内联脚本不受 CSP 阻止；API 为 JSON-only 且
  `nosniff`/HTML 转义降低风险，但纵深防御未到最强。
- **规避**：保持 API JSON-only、输出转义、`nosniff`、`X-Frame-Options: DENY`；
  默认只监听回环；不把不可信 HTML 注入页面。
- **后续阶段**：评估 hash/nonce 或把内联脚本/样式外置后收紧 CSP（后续安全加固）；
  收紧时必须同时处理 `app.html` 主题预绘脚本（移入外置静态脚本或用构建时 hash/
  nonce），否则浅色用户首屏会闪深色或 `data-theme` 不同步。

### 2.5 secret 非系统 keyring（延期/设计限制）

- **现状**：active secret 存 `<data_dir>/secrets/active/`（目录 `0700`/文件
  `0600`，`SENTINEL_SECRET_DIR` 可重定位），pending 在 `secrets/pending/`；只读
  回退可读 `$CREDENTIALS_DIRECTORY`。不实现系统 keyring/Secret Service 或可写
  `LoadCredential=` 主存储。
- **影响**：secret 以文件方式保存在本机磁盘，需依赖文件权限、目录属主与磁盘/
  备份介质访问控制；运行用户被攻陷可读 active 文件。
- **规避**：`paths.data_dir`/`secrets` 权限固定 `0700`/`0600`，不落入 SQLite/
  内部应用快照/日志/导出；备份目录受限；`sentinel.service` 以非 root 用户、
  `ProtectSystem=strict`、空 capability 运行。
- **后续阶段**：P5 未改密钥存储方式，后续评估 systemd `LoadCredential=` 只读挂载或 keyring；理由见
  `CONTEXT.md` P3 S8 与仓库内 `deploy/systemd/README.md`（不随发布包分发；headless 无 session bus，只读
  credential 不能作为现有可写路径）。

### 2.4 登录限速/审计的内存或字段限制（限制）

- **现状**：登录限速计数在进程内存，重启清零；单源/异地分布式爆破依赖客户端 IP
  与反向代理 `trusted_proxies` 配置。审计行已增加可空 `details`（SQLite 迁移
  0006），但只记录小型非敏感 JSON：键名按 camelCase/分隔符归一化后移除
  password/token/secret/hash/credential 等敏感键及 `*_key`/`*_password`/`*_token`/
  `*_secret`/`*_hash` 后缀键，字符串值脱敏 `$argon2*`、bcrypt
  （`$2a$`/`$2b$`/`$2x$`/`$2y$`/`$2$`）、`snl_` 与 `Bearer `，递归覆盖嵌套对象与
  数组；超过 2048 字节写成 `{"truncated":true}`；多数既有写接口仍不填 details。
- **影响**：重启后失败计数重置；代理未进 `trusted_proxies` 时审计来源 IP 为代理
  地址；details 不足以还原复杂对象变更（内部 `config_versions` 记录配置快照，事件
  记录只存摘要），被截断的大 details 只能看到截断标记。
- **规避**：`trusted_proxies` 配代理地址/CIDR；反向代理层做额外限速/访问控制；
  排障结合审计、日志与内部 `config_versions`（无用户可见版本 API）。
- **后续阶段**：如有需要再加共享限速存储、为更多写接口补 details，或提高 details
  上限（需同步重新评估脱敏/存储成本）。

### 2.5 其他已接受的安全边界（限制）

- PCAP `flows_dir` 及 `YYYY/MM/DD`/`tmp` 为 `0700`、文件 `0600`，`sentinel-capture`
  组不能读取提取的 PCAP；离线取证需用 `sentinel` 用户或 root。PCAP 下载仍走
  RBAC 与路径守卫（canonical 前缀 + inode/dev 复核）。
- `pcap.flows_dir` 仍允许相对路径（为兼容旧配置）；提取器按进程 CWD 绝对化，
  新 `pcap.path` 为绝对路径，历史相对行在下载/恢复时按 CWD/备份前缀映射处理。
- 规则回滚/切换的 `current` 目录使用本地 `flock`，要求本地文件系统（NFS 上不可靠）。
- 单源第三次失败告警去重集合在进程内存，`serve` 重启后同一 failure streak 会再
  发一次（跨重启去重可放 `status.json`，未做）。
- `/api/v1/alerts?q=` 接受但忽略（OpenAPI 标注 not implemented；前端提示）。
- SSE `/stream/alerts` 使用水位 + 30s 宽限期，更老的延迟/spool 告警不补发，需走
  `/alerts` 查询；每连接每 30s 复查会话有效性。

### 2.6 测试与 CI 凭据说明

- `.github/workflows/ci.yml` 的 E2E job 使用临时 ClickHouse service container
  口令 `sentinel-ci-e2e`（仅 GitHub Actions 临时容器、非生产凭据），并保留为
  测试配置；它不应被复用到任何生产或共享主机服务。
- 本仓库文档/脚本中的测试口令统一用占位符（如 `<test-ch-password>`、
  `<ch-dev-password>`）或环境变量传递，不写真实开发/测试服务器口令。历史提交或
  旧开发环境曾出现过的本地测试口令不应视为生产凭据；若曾用于可被非受信方访问
  的实例，建议运维轮换测试服务器 ClickHouse 口令（P4 收口只移除工作树字面值，
  不修改服务器口令）。

## 3. 安装、打包与部署

### 3.1 真实 root live systemd 安装未实测（未验证）

- **现状**：自动化覆盖 `--destdir` staging、tarball 校验/负向测试、live-root 路径
  helper 虚拟 live root 与测试专用 `SENTINEL_INSTALL_TEST_LIVE_ROOT`；真实 root
  在 systemd 主机上的安装、`systemctl enable/start`、宿主用户/组创建、`chown`
  未在测试服务器实测（测试服务器无 root/不碰系统服务）。
- **影响**：目标机首次安装可能遇到宿主差异（已存在用户/组、SELinux/AppArmor、
  systemd 版本、`systemctl` 权限）需人工确认。
- **规避**：按 `INSTALL.md` §2/§3 在目标机先 `--destdir` 检查布局，再在维护窗口
  live 安装；安装后用 `systemd-analyze verify`、`systemctl status`、
  `journalctl`、`sentinel doctor`/`sensor status` 逐项核对。
- **后续阶段**：P5 已交付 UAT 执行包中 M4 安装/卸载/重装步骤与自动 staging/
  打包校验（`docs/UAT.md` §7.1、§8.4）；真实 root live systemd 安装仍未在目标
  主机实测，属 UAT M4 待执行项，完成前不得视为通过。

### 3.2 升级/回滚 systemd 模式未真机实测（未验证）

- **现状**：`scripts/upgrade-drill.sh` 真实演练走 pidfile 模式；systemd 路径
  （`systemctl start/stop/is-active`、`show -p MainPID/ExecStart`、`/proc/<pid>/exe`
  校验）只有实现与代码检查；升级后 syslog 实际投递/告警与规则流未自动化端到端
  验证；`--no-auto-rollback`/`--allow-doctor-fail`/`--skip-doctor` 分支未全部纳入
  演练断言；信号中断时序未单独自动化。
- **影响**：真实 systemd 环境的服务控制/进程身份校验需人工确认；`doctor` 失败
  策略需按现场选择。
- **规避**：首次 systemd 升级前按 `UPGRADE.md` §4.1 准备并保留 `--no-auto-rollback`
  逃生路径；升级后人工核对 `systemctl status`、`doctor`、告警/规则/PCAP/syslog；
  先在测试 systemd 主机演练。
- **后续阶段**：P5 已交付 M4 真实 systemd 升级/回滚步骤（`docs/UAT.md` §7.1 C、
  §8.4）与既有 P4 pidfile 演练证据；真实 systemd 主机完整升级/回滚仍未实测，
  属 UAT M4 待执行项，完成前不得视为通过。

### 3.3 live-root 路径 check-then-use 残余竞态（限制）

- **现状**：`install.sh` 的 `checked_system_path` 在写入/`chmod`/`chown` 前检查
  组件非 symlink，但后续操作没有用 `dirfd`/`openat` 做 fd 级绑定校验。
- **影响**：若 `/var/lib/sentinel` 等目录属主可被服务用户改写，理论上存在并发
  替换 symlink 的残余竞态窗口。
- **规避**：在受控维护窗口执行安装/升级；目录属主设为 `root`/`sentinel`、权限
  `0750`，不允许不可信本地用户写上层目录。
- **后续阶段**：后续评估 `openat2`/`RESOLVE_BENEATH` 或 fd 级写入进一步硬化。

### 3.4 Docker 仅验证有限链路（未验证/限制）

- **现状**：`packaging/Dockerfile` 为固定 digest 的两阶段构建，已验证镜像 build/
  inspect、最终镜像不含 tarball/sidecar/构建源码、非 root 用户、`--version`、
  `config check` 与健康检查命令；未验证完整 ClickHouse/Suricata 服务链路；
  `docker-compose.yml` 只映射 `127.0.0.1:8080`，不包含 CH/Suricata。
- **影响**：Docker 只是可选交付路径，不是主交付（主交付是 systemd +
  `install.sh`）；容器内需要自备配置/服务。
- **规避**：生产/主交付使用 systemd 安装；容器使用自定义 `/etc/sentinel/
  sentinel.toml` 挂载覆盖并自行连接外部 CH/Suricata；初始管理员在容器内手工
  `sentinel user add`。
- **后续阶段**：P5 仍把 Docker 作为可选交付路径，未补完整服务链路验证；UAT
  M8（`docs/UAT.md` §8.8）确认由用户明确选择后补验，或签字确认不采用 Docker。

### 3.5 安装/打包的其他限制（限制）

- 发布二进制动态链接 glibc，仅当前架构（x86_64；aarch64 脚本可识别但未 CI
  验证），不提供静态 musl。
- 发布包不包含 Suricata/ClickHouse/GeoIP 数据库/已下载规则；`--init-admin` 与
  tarball 校验、systemd 单元改写需要 `python3`；从解包目录/仓库安装时无 sidecar，
  直接校验必需文件非 symlink。
- `scripts/package.sh` 在没有 `.git` 的同步树中 `build_commit` 为 `unknown`、未显式
  设 `SOURCE_DATE_EPOCH` 时回退 `Cargo.toml` mtime 并警告；正式发布必须显式传
  `SOURCE_DATE_EPOCH`/`SENTINEL_BUILD_COMMIT`。
- 可复现验证只证明同一主机/工具链/源码两次构建一致，未声称跨编译器/glibc/gzip/
  跨机器 bit-for-bit 可复现。
- 演练脚本/测试脚本/仓库证据文档（`PLAN.md`、`FAULT_DRILLS.md`、`STABILITY.md`、
  UAT/验收/移交文档与证据）不进入发布包；包内只带运行/管理文档与许可/SBOM。

### 3.6 WebUI 服务控制 helper 的部署与边界（限制/未验证）

- **现状**：WebUI 管理员「重启 Sentinel」「重载检测规则」按钮与 NTP 状态/
  下发/重新同步（设置页“时间同步”标签页与 `/api/v1/system/ntp/*`）依赖
  `sentinel-control.socket`（`/run/sentinel-control/control.sock`，
  `sentinel:sentinel-capture 0600`，仅 `sentinel` 可连）、
  `sentinel-control@.service`（独立 root 单元，不在 `sentinel.service` cgroup 内）
  与 `/usr/lib/sentinel/scripts/service-control-helper.py`（Python 3）；helper 只接受
  六个固定请求：`guard-upgrade`/`restart-sentinel`/`reload-suricata` 与
  `ntp-status`/`apply-ntp`/`ntp-resync`（`guard-upgrade` 等待 `release` 或 EOF，
  `restart-sentinel` 收到 `commit` 立即回第二个 `ok` 再延迟 2 秒重启，EOF/超时
  兜底无第二个 `ok`）。不安装 sudoers，也不放宽 `sentinel.service` 的
  `NoNewPrivileges=yes`、空 `CapabilityBoundingSet`、`ProtectSystem=strict`。
  helper 与 `upgrade.sh`/`rollback.sh` 共用
  `/var/lib/sentinel/upgrade/.upgrade-rollback.lock` 的非阻塞 `flock`（状态目录与锁
  通过 openat/O_NOFOLLOW 逐级打开并 fstat 校验：拒绝 symlink 组件；状态目录属主须
  为当前 euid（live helper 为 root），拒绝 group/other 写位（`0o022`），不强制
  必须恰好 0700——root 属主且组/其他不可写的 0750/0755 可接受；不按路径 chmod；
  锁文件属主==euid 且必要时通过 fd `fchmod` 收紧到 0600）。NTP 动作不取升级锁：
  `ntp-status` 只读不加锁；`apply-ntp`/`ntp-resync` 获取独立 NTP 控制锁
  `/var/lib/sentinel/upgrade/.ntp-control.lock`（同目录安全校验、非阻塞 `flock`，
  被占用回 `busy` 并退出 0，Rust 系统 API 映射 409、settings apply 映射 503
  `host_control_failed`）。Rust 侧 `ntp_gate`（tokio Mutex）串行化 settings apply
  与系统 NTP 接口：系统接口 `try_lock` 占用立即 409 `conflict`（审计 reason
  `ntp_busy`），settings apply 等待 gate 并持有到 SQLite 提交/runtime commit
  完成；5 秒冷却只做限流，仅实际调用 helper 的尝试写入冷却（含 helper 失败/
  `busy`），`/system/ntp/apply` 存在尚未保存生效的配置更改 409/读取配置失败 500 不写冷却，`resync` 无
  配置读取；gate 占用 409 与已有冷却 429 也不写新冷却。`POST
  /api/v1/system/restart` 不检查 NTP gate。
- **超时边界**：既有 `guard-upgrade`/`restart-sentinel`/`reload-suricata` 的
  subprocess 调用不设超时（行为不变，受单元 `TimeoutStartSec=1800` 约束）；NTP
  新动作在 helper 内对 `systemctl show` 与 `timedatectl`/`chronyc` 读取设 3 秒
  超时、对 NTP `systemctl` 变更（enable/disable/restart/reload-or-restart/
  start/stop 等）设 15 秒超时（helper `apply-ntp` 成功路径最坏约 36 秒、失败
  回滚路径最坏约 69 秒，`ntp-resync` 最坏约 21 秒）；Rust 客户端 `ntp-status`
  30 秒、`apply-ntp`/`ntp-resync` 90 秒单 deadline 覆盖连接/写/读，超时映射
  503 `unavailable`。
- **NTP 写入沙箱与边界**：`sentinel-control@.service` 的 `ReadWritePaths` 扩展为
  `-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d`（`-`
  表示目录不存在时忽略），helper 在 `ProtectSystem=strict` 下只被允许写这两处
  NTP drop-in 目录（以及 `/var/lib/sentinel` 的升级锁/状态与 NTP 控制锁）；不会
  修改 `/etc/systemd/timesyncd.conf`、`/etc/chrony/chrony.conf` 或创建 `/etc`
  下目录。固定写入文件仅为 `/etc/systemd/timesyncd.conf.d/sentinel.conf` 与
  `/etc/chrony/sources.d/sentinel.sources`，不执行任意命令、路径或服务名。helper
  文件系统 `OSError` 统一转 `ntp_write_failed` 单行错误（`ntp-resync` 转
  `ntp_service_failed`）或状态 JSON 降级，不冒泡 traceback。
- **未安装/旧 helper 时的行为**：`upgrade.sh`/`rollback.sh` 只替换二进制，
  **不会自动安装**新 unit、helper 或创建 NTP 目录；旧交付包升级后若未补齐，WebUI
  服务控制接口明确返回 503（`service control channel is not installed`），不会假装
  成功；NTP `GET /api/v1/system/ntp/status` 仍返回 HTTP 200 但降级为
  `available=false` 并带净化后的 `message`，`apply`/`resync` 返回 503
  `host_control_failed`/`unavailable`，NTP 配置变更触发的 settings apply 返回 503
  `host_control_failed` 并保留当前生效配置、内部记录 `rejected` 行；手动
  `systemctl restart sentinel.service` / `systemctl reload suricata.service` 与
  `RUNBOOK.md` §2.1 的 NTP 手动命令仍可使用。补齐步骤见 `UPGRADE.md` §10（新包
  `install.sh --from ... --no-start --no-admin` 后 `systemctl start
  sentinel-control.socket`）。安装/卸载不自动写主机 NTP 配置；首次需显式下发或
  修改/确认后 apply。
- **开放模式**：显式设置 `[auth].require_auth=false` 时匿名身份按 `effective_role=admin`
  处理，同样可触发重启 Sentinel / 重载检测规则 / NTP 下发与重新同步，与既有
  设置/用户管理写操作一致；这只用于本地开发/显式降级，生产部署应保持认证开启。
- **功能边界**：重启会中断当前 HTTP/SSE 连接并清空进程内限速/任务/操作记录；
  PCAP 目录/模式、bootstrap 配置与 Suricata 主配置变更仍需重启对应服务，重载
  检测规则不会重新读取检测引擎主配置。仓库内 `suricata.config_path` 默认
  未指向实际部署的 `/etc/suricata/sentinel-suricata.yaml`，该历史问题本次未解决，
  文案与按钮不承诺校验/重读主配置。控制通道只覆盖上述六个固定动作，不提供任意
  unit 控制或命令执行。NTP 只支持 `chrony` 与 `systemd-timesyncd`（优先 chrony
  active，其次 systemd-timesyncd active，其次已加载者），不支持 `ntpd`/`ntpsec`
  等其他实现；chrony 要求 `/etc/chrony/chrony.conf` 含有效
  `sourcedir /etc/chrony/sources.d` 行；helper 不在 `/etc` 下自建目录，缺失返回
  `ntp_dir_missing`。`ntp-resync` 只重启活跃同步服务；已安装但 inactive 时返回
  `ntp_no_service: no active NTP service found` 且不启动服务；`apply-ntp` 仍可对
  已安装但 inactive 的服务启用/禁用。NTP 校验拒绝全部由数字和点组成但非合法
  IPv4 的条目（含无点 `"123"`、`"1.2.3"`、`"123."`），`123abc`/`123.example.com`
  按主机名接受；超过 8 个只报一条数量错误并短路逐项/重复校验；前端镜像同一规则。
  NTP 配置 apply 采用“先下发主机、后提交 SQLite 内部记录”的顺序：若主机下发成功而
  随后本地事务失败，后端会持有 NTP gate 调用 helper 用上一生效配置补偿回滚
  主机，并在内部 rejected 行 `status_message` 追加 `(host NTP rolled back)` 或
  `(host NTP rollback failed)`（API 仍返回 500 `apply_failed`，当前生效配置
  保留）；补偿成功时无残留不一致，**补偿本身失败**（helper busy/不可达/拒绝）时
  才残留主机 NTP 已更新而内部记录为 rejected 的窗口。**崩溃/重启窗口**：若进程在
  “主机 NTP 下发成功之后、SQLite 提交之前”崩溃或被 `POST
  /api/v1/system/restart` 重启，补偿不会执行（`system/restart` 不检查 NTP gate，
  也没有自动对账），重启后主机 NTP 可能与当前生效配置不一致。首次 `apply-ntp` 的
  systemctl 步骤失败时 helper 会恢复旧 Sentinel 文件并尽力恢复服务之前的
  `UnitFileState`/`ActiveState`（失败记 journal），仅原服务 active 时尝试旧配置
  reload/restart；若旧文件、服务状态或旧配置恢复失败，同样存在主机配置/状态与
  当前生效配置不一致的残余风险。
  **恢复对齐**（helper 下发失败、补偿失败、崩溃或重启中断后）：不要直接再次
  `POST /api/v1/settings/apply`——`fail_apply` 已把 desired 恢复到上一基线，因
  NTP 无变化该调用不会触碰主机（若出现 `(host NTP rollback failed)`，主机仍是
  被拒绝的新配置）。统一做法：① 用 `GET /api/v1/system/ntp/status` 与查看
  `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
  `/etc/chrony/sources.d/sentinel.sources` 核对主机；② 在设置页“时间同步”标签页
  点“下发配置到主机”（`POST /api/v1/system/ntp/apply`）强制把当前生效配置
  重新下发，使主机与当前生效配置对齐；③ 要重试原先失败的目标配置，必须重新
  PATCH 或导入该配置后再 apply。经典 NTP 无客户端认证，可被伪造/欺骗（time
  spoofing），应只使用可信源并在必要时限制 UDP 123 出向；`apply-ntp` 成功下发
  后重启仍生效，禁用会删除 Sentinel drop-in 并停用对应服务。
- **验证边界**：隔离测试与打包/安装/校验脚本覆盖了 helper 六命令、`busy`/
  `unknown`/错误路径（临时 PATH 的假 `systemctl`、`timedatectl`、`chronyc`，临时
  状态目录、临时锁路径与临时 NTP 配置根 `SENTINEL_CONTROL_NTP_ETC`/
  `SENTINEL_CONTROL_NTP_LOCK`，不碰真实 `/var/lib/sentinel`、`/etc` 或正式
  服务）、NTP 服务检测优先级/状态解析降级/drop-in 内容与 0644/启用禁用调用顺序/
  chrony include 缺失/目录缺失与符号链接拒绝/旧配置恢复/服务
  `UnitFileState`/`ActiveState` 恢复/NTP 控制锁 `busy` 且 status 不受影响/超时
  常量/数字单标签校验/`ntp-resync` 仅重启 active 且 inactive 报错/输入校验与第二行
  超时、`--destdir` staging 单元安装/卸载、NTP 空目录创建与仅清理 Sentinel 文件、
  `systemd-analyze verify`；Rust 测试覆盖配置校验（含超过 8 个短路与数字单标签）、
  设置保存/apply/导入导出、helper 失败 rejected 内部记录、数据库提交失败的主机 NTP
  补偿与补偿失败摘要、`ntp_gate` 串行化（settings apply 与系统 apply 冲突
  409/`ntp_busy`）、NTP API 错误映射/冷却/审计/CSRF/RBAC。前端 Vitest 覆盖校验/
  状态模型/错误映射/stale 重置；`web/e2e/specs/ntp-settings.spec.ts` 已加入 E2E
  清单（5 个用例，route mock 阻断系统 NTP 端点，不触真实 NTP），但受 ClickHouse
  认证/测试库凭据尚未就绪影响尚未在真实浏览器环境执行。真实 root 主机上的 socket
  激活、0600 权限、helper 单元加固下 `systemctl` 通过 `/run/systemd`/D-Bus 的实际
  调用、NTP 写入/重启/状态恢复与完整升级演练仍未在目标 systemd 主机实测（测试
  环境无 root/不触碰系统服务）。开发测试主机上已有只读检测可见
  `systemd-timesyncd` 的事实，但未在该机执行实际下发/写入验证，`chrony` 路径也未
  在该机验证；首次启用按 `RUNBOOK.md` §2.1 / `INSTALL.md` §2 / `UPGRADE.md` §10
  在维护窗口人工确认。

## 4. WebUI 与 API 功能缺口

### 4.1 流量/事件页面（已落地；剩余限制）

- **现状**：WebUI 已提供 `/flows` 与 `/events` 页面及顶部统一检索框；后端
  `GET /api/v1/flows`、`GET /api/v1/events/{event_type}` 新增筛选项并与
  OpenAPI/前端 schema 同步：flows 支持 `ip`（源或目标）、`src_ip`、`dst_ip`、
  `src_port`、`dst_port`、`port`（源或目标）、`proto`、`app_proto`；events
  （dns/tls/http）支持 `ip`、`src_ip`、`dst_ip`、`src_port`、`dst_port`、`port`、
  `domain`（DNS `query` / TLS `sni` / HTTP `hostname`，大小写不敏感）。时间窗口、
  `sensor_id`、`flow_id`、`limit` 与 keyset `cursor` 语义不变。统一检索支持
  IP、端口、域名、`IP 端口`、`IP>端口`、`IP:端口` 六种输入：IP/端口/组合跳
  `/flows`，域名跳 `/events?type=dns&domain=...`；无法解析时页内提示且不发起请求。
  两个页面筛选同步 URL（可刷新/分享），加载/空/错误态、keyset 加载更多齐全，
  行内“查看告警”按现有 `/alerts` 参数模型（`src_ip`/`dst_ip`/`dst_port`/
  `sensor_id`）跳转。
- **影响**：可直接通过 WebUI 浏览与筛选流和 DNS/TLS/HTTP 事件；仍不能全文检索
  或从页面直接下载 PCAP。
- **规避**：全文检索用告警页或按具体字段精确筛选；PCAP 下载仍从告警详情/时间线
  或 `GET /api/v1/pcap/{flow_id}`；`/alerts` 无 `flow_id` 查询参数，流/事件行跳
  告警按来源 IP、目标 IP、目的端口与传感器过滤。
- **剩余限制**：统一检索 `IP:端口` 语义为目标 IP+目的端口、`IP>端口` 为来源 IP+
  目的端口，IPv6 带端口需写 `[地址]:端口`，单标签主机名（如 `localhost`）不识别
  为域名；`proto`/`app_proto` 精确匹配且区分大小写、各限 64 UTF-8 字节，`domain`
  大小写不敏感、限 253 UTF-8 字节；空 `from`/`to`/`sensor_id` 与 `/alerts` 一致
  视为未设置（省略不发），其他筛选空原始 token 进入错误态；`cursor`/`limit` 不
  写入 URL，刷新后回到首屏（与 `/alerts` 一致）；浏览器 E2E 尚未新增这两个页面
  的用例（纯逻辑由 Vitest 覆盖，后端筛选/翻页由单测与独立测试库 Rust 集成测试
  覆盖）。
- **后续阶段**：按需补全文/模糊检索、PCAP 快捷下载与更多浏览器 E2E 用例
  （triage 状态筛选已在告警页落地，见 §4.4）。

### 4.2 规则页契约缺口与只读限制（部分已落地；剩余延期）

- **已落地（只读）**：`GET /api/v1/rules/effectiveness`（窗口 1–90 天，默认 7；
  UTC 自然日含今天；每日桶；阈值 `active ≥ 10`、`stale 1–9`、`no_hits 0`；
  `q/source/status/enabled/sensor_id/sort/order/limit/offset`；`limit` 1–500
  默认 50，仅限制当前页行数，汇总/`total` 覆盖完整窗口；`offset` 0–1000000；
  summary 查询上限 200000 个不同签名、daily 查询上限 50000 行且只查询分页后的
  page SIDs（500×90 最多 45000 行），超限返回 400；返回过滤总数与未过滤汇总）；
  `GET /api/v1/rules/versions`（完整版本目录，`limit/offset`，按 manifest
  `created_at` 降序后名称降序，不含绝对路径与来源错误消息）；`GET
  /api/v1/rules/versions/{version}`；`GET /api/v1/rules/versions/{version}/diff`
  （`against=previous|current|<version>`，默认 `previous` 即时间上更旧的下一个
  版本，无上一版本时 `from_version=null` 且全部 added；`added`=仅目标有、
  `removed`=仅基线有、`changed`=双方都有但 rev/source/规则文本不同；
  `change=added,removed,changed` 可逗号筛选；`limit` 1–500 默认 50、`offset`
  0–1000000；规则文本清理控制字符并截断到 2048 字节并带
  `signature_truncated`）。`/rules` 页面新增中文“有效性”“版本历史”只读页签；
  顶部刷新按钮只在概览页签显示，新页签使用各自刷新按钮。
- **剩余缺口/限制**：
  - 仍无本地覆盖/自定义规则读写接口；源类型缺口已收敛：`/api/v1/rules/sources`、
    规则状态与 `/api/v1/settings` 的规则源返回只读 `format` 字段
    （`RuleSourceView.format`、`SettingsRuleSource.format`，OpenAPI/前端类型同步），
    规则页与设置页已展示源类型（含可选 `ip-list`）。版本列表/
    diff/效果列表均为 offset 分页（上限 1000000），动态数据或版本目录在翻页间变化时
    可能重复/漏行（m7），未改 keyset；版本 diff 响应不返回完整 `sentinel.rules` 文件，
    只返回规则行摘要；版本 API 不返回 manifest 中每个来源的失败 `message`（避免泄漏
    本地路径）。
  - 版本文件边界：完整版本 = 真实版本目录（不是符号链接）+ 普通文件
    `sentinel.rules`/`manifest.json`/`rules.jsonl`（`rules.jsonl` ≤256 MiB）+
    可解析 manifest + 版本名符合字母/数字/`-`/`_` 且不属于保留名
    `current`/`previous`；旧 manifest 缺 `accepted`/`verified` 仍按 true 兼容。
    缺 `rules.jsonl`、符号链接版本目录/规则文件、超限规则文件/损坏 manifest 的
    目录不会列出，详情/diff 返回 404；损坏 JSON/非 UTF-8 的 `rules.jsonl` 仍可
    作为普通文件读出 manifest 摘要（详情 200），但 diff 读取规则数据返回 404 而非
    500。文件大小上限：manifest 1 MiB、`rules.jsonl` 256 MiB、单行 1 MiB（含
    换行），错误使用稳定文件标签（`manifest.json`/`rules.jsonl`）不暴露绝对路径。
    打开版本文件使用 `O_NOFOLLOW` 拒绝最终组件符号链接；父目录/`versions/` 路径
    祖先在“列目录→打开”之间仍存在窄 TOCTOU 窗口（需要本地写权限才能触发，数据
    目录应按服务用户 0700 控制）。
  - 有效性目录缓存：文件型 SQLite 以 `rule_sids` 的进程内写入 generation +
    SQLite 主文件/`-wal`/`-shm` 的 len/mtime 为指纹，不再逐请求聚合扫描全表；内存
    测试库退回 `PRAGMA data_version`/`total_changes()`/聚合快照。cache key 还包含
    current 版本名 + `rules.jsonl` 长度/mtime/manifest rules_total；缓存条目独立
    记录上一次 current 版本指纹（与来源无关）。策略收敛为：冷缓存（无同目录缓存
    条目）优先当前版本 `rules.jsonl`；缓存条目存在且 current 指纹变化（不要求上次
    来源为 SQLite）时记录 warn 并优先当前版本 `rules.jsonl`，连续版本切换失败也会
    检测；current 未变但 SQLite 指纹变化时再读 `rule_sids`，其为空/读取失败或行数
    与 manifest `rules_total` 不一致时回退 `rules.jsonl`；两者都不可用才保留旧
    `rule_sids` 或空目录。冷缓存若 current 本身不可读、或内容与 SQLite 同数量但
    SQLite 陈旧且无上次缓存指纹可比时无法可靠识别，按现有 fallback 告警策略处理。
    内存库仍走聚合快照查询，仅用于测试/无文件场景。每日趋势只对当前页 SID 查询，
    合并/过滤/排序/组装在 `spawn_blocking` 中执行，日期标签每请求生成一次、仅对
    分页行复制（最多 500×90）。“最近检出时间”在页面沿用共享 `formatTimestamp`，
    当前分支显示 UTC，rebase 到 main 后随统一格式化显示北京时间；每日趋势桶固定
    为 UTC 自然日。
  - diff 计算/读文件在 `spawn_blocking` 中执行；单次计算上限 20000 条差异或
    8 MiB 估算字节，超限返回 400（field=version）提示对比更近版本/使用 CLI；缓存
    只存 diff 结果（已清理/截断的规则行，不再保存完整规则映射），最多 4 组、每组
    ≤10000 条且总估算字节 ≤4 MiB，超过缓存上限（但在单次计算上限内）的结果不缓存
    且每次重算但分页响应仍受限；缓存命中不等待信号量，semaphore 只包住冷计算并
    限制并发为 2（非 singleflight，等待者在获得许可后会复查缓存）。健康检查后的
    ClickHouse 迁移与首次调用之间若列尚未补齐仍可能短暂 500（既有迁移行为，非本页
    新增）；`prune` 与 `list_versions` 定义一致：保留 current 与最多 max_versions
    个 accepted 完整版本，删除其余真实版本子目录（含缺 `rules.jsonl`、损坏
    manifest、保留名目录），不跟随符号链接；`/rules` 新页签暂未加入提交的浏览器
    E2E 用例（Vitest + Rust 单测/集成测试 + 临时 Playwright 1440×900 冒烟覆盖，
    其他视口未验证）。
- **影响**：WebUI 可查看规则有效性与任意版本逐条 diff、选择历史版本查看摘要，但
  仍不能在线编辑本地覆盖/自定义规则；效果统计按 UTC 日与固定阈值，不按规则严重
  级别加权；规则总数汇总包含窗口内出现过的已下线 SID；offset 分页在告警持续写入
  时可能重复或漏行。
- **规避**：本地覆盖按 `deploy/rules/README.md` 放在 `rules.overrides_dir` 并重跑
  `sentinel rules update`；需要完整规则文本/任意规则级历史时用 CLI `rules
  status --json` 与规则目录（`<rules_dir>/versions/`、`rules.jsonl`）；差异超过
  2048 字节时查看完整 `sentinel.rules` 文件；路径穿越/符号链接请求应被 400/404
  拒绝，不要通过放宽目录权限绕过；大规则集 diff 可先按 `change` 过滤或直接查看
  版本文件；需要稳定分页时缩小时间范围/传感器或使用告警筛选。
- **后续阶段**：后续版本可补本地覆盖读写 API/页面、规则级历史、keyset 分页与浏览器
  E2E 用例。

### 4.3 传感器页契约缺口与未消费新字段（延期）

- **更新（流影切片 7）**：`GET /api/v1/sensor` 新增 `pcap_policy`（有效抓包模式、
  抓包缓存/流记录占用与预算、留存/水位配置），WebUI `/sensor` 已展示该区块与抓包
  缓存留存删除计数；`pcap` 计数器仍只在服务运行时非 null。

- **现状**：P4 S2 已在后端 `/api/v1/sensor`/`sensor status` 补齐窗口 pps、事件
  延迟、`last_event_at`、接口 up/down、data/flows 磁盘、规则摘要、活跃告警、
  数据存储 parts/磁盘等；WebUI `/sensor` 尚未消费这些新字段，仍展示累计计数
  推算的“平均包速率”等。`bandwidth_bps` 与 flow/stream memcap 仍明确标注
  `not_collected`（无数据源）；`/api/v1/sensor` 的 u64 计数器按 JSON number 传输，
  超过 2^53 浏览器会丢精度；空/无效时间统一显示“—”。
- **影响**：页面能看到整体健康与累计/待写入缓存状态，但看不到新的窗口 pps/延迟/磁盘/
  规则/告警摘要；超大 u64 计数可能精度不足。
- **规避**：用 `sentinel sensor status --json`（CLI 用字符串/原值输出）或直接
  `GET /api/v1/sensor` 查看完整字段；生产避免依赖页面超大计数器精度。
- **后续阶段**：后续 WebUI 迭代消费新字段并把大 u64 序列化改为字符串（API/页面
  联动）。

### 4.4 资产与告警筛选/详情限制（限制/部分延期）

- **现状**：
  - `GET /api/v1/assets` 流影切片 5 已补 keyset 分页与搜索：按 `(name, id)` 升序，
    `limit` 默认 50、范围 1-500，`cursor` 为上一页 `next_cursor`
    （`hex(name):hex(id)`，名称/id 含冒号与 UTF-8 不歧义，≤2048 字节）；响应保持
    `items` 并新增可选 `next_cursor`，不返回 `total`（避免搜索时全表 `COUNT(*)`）。
    `q` 匹配 name/group/owner/tags 数组元素/description/网段 CIDR 与备注，大小写
    不敏感（SQLite `LOWER`/`LIKE` 仅 ASCII 大小写折叠，非 ASCII 按原样匹配），
    tags 经 `json_valid`+`json_each` 只匹配元素、不再把 `"`/`[`/`]` 当搜索文本；
    `%`/`_`/`\` 转义为字面量且全部参数化；`q` 去除首尾空白后为空表示不搜索，上限
    256 UTF-8 字节；非法/超长 `limit`/`cursor`/`q` 返回 400 对应 field；默认 50 条
    与旧无参数调用兼容；`GET /api/v1/assets/{id}` 的 id/name 解析优先精确 id。
    `/assets` 页面接入搜索、每页数量、上一页/下一页并同步 URL 的 `q`/`limit`/
    `cursor`（前端预校验 `hex:hex` 游标与长度；非法参数显示“列表参数无效”错误态，
    刷新按钮禁用，重置/搜索/改每页可清除错误恢复；使用 replaceState，不承诺浏览器
    前进/后退保留分页；刷新停留在当前游标页），保留原有新增/编辑/删除/网段管理；
    无 `total`，页面只显示本页数量与是否还有下一页。
  - 新增只读 `GET /api/v1/assets/{id}/profile`（按 id 或名称，id 优先；viewer 可读，
    资产不存在 404）：窗口支持 `days`（默认 30，1-180）或 `from`/`to`（RFC 3339，
    最大 180 天且绝对范围 1970-01-01T00:00:00Z..2100-01-01T00:00:00Z），`days` 与
    `from`/`to` 不可同时使用，非法 400；返回资产基本信息、有效窗口、各表 `retention`、
    告警统计（总数、按严重级别、按方向源/目标、按事件类型最多 50 个、Top 10
    规则签名、Top 10 目的端口、Top 10 目标地址、最近 20 条告警）与事件统计
    （flows/dns/tls/http 总数及源/目标方向）。**口径**：
    - 告警只按资产名称精确匹配 ClickHouse `alerts.src_asset` / `alerts.dst_asset`；
      资产组用于返回与跳转链接（`/alerts?asset_group=`，按目标资产所属组、可能含
      同组其他资产），不把同组其他资产的告警混入本资产画像；方向计数中一条告警
      源/目标均为该资产时两边各计一次（面板注明重叠）。
    - ClickHouse `flows`/`dns`/`tls`/`http` 表没有资产列，事件统计按资产配置的
      网段做 IP 关联（`src_ip`/`dest_ip` 落在任一组网段区间内）；按 CIDR 排序、
      去重规范化区间、跳过无效网段（warn）后最多使用前 64 个有效网段并返回
      `truncated`；资产无网段时 `scope=no_asset_networks`，有网段但全部无效时
      `scope=no_valid_asset_networks`，两者事件计数均为 0 且不查事件表。
    - 各表 TTL 不一致：alerts 180 天、flows 14 天、dns/tls/http 90 天；响应
      `retention` 返回这些保留期，窗口超过某表 TTL 时该表旧数据不可查，面板提示
      “数据保留期…超出各表保留期的数据不可查”，不能把 180 天窗口内无事件误读为
      一定没有发生。
    - 画像全部 ClickHouse 查询参数化、带窗口条件；Top/最近/事件类型列表带 LIMIT，
      分组聚合无 LIMIT 但结果受窗口与有限分组约束；7 条告警聚合并发执行、4 条
      事件查询并发执行，事件查询用子查询把每个网段范围绑定只放一次（64 网段×4 表
      仍有约 1024 个绑定，成本有界并与窗口扫描量成正比）；外层总预算取
      `storage.clickhouse.operation_timeout_ms`；超时返回 503 `clickhouse is
      unavailable`，网络错误沿用既有 503 固定文案，其它服务端错误 500 仅日志。
    - 页面在资产卡片内展开画像面板（默认 30 天，可切 7/30/90/180 天），展示统计、
      Top 列表、最近告警（标注最多 20 条）、事件口径与保留期；跳转 `/alerts` 的
      资产链接使用单值精确 `asset_name`（资产名中的逗号不拆分）、资产组链接使用
      `asset_group`，最近告警 `alert_id` 深链复用 `/alerts` 现有筛选语义；画像不
      返回原始事件列表，不提供自定义窗口输入（除后端 `from`/`to`），不改变历史
      告警富化结果。
  - `/alerts`、`/alerts/timeseries`、`/dashboard` 新增单值精确筛选 `asset_name`
    （≤1024 字节，不拆逗号，匹配 `src_asset`/`dst_asset` 完全相等）；原 `asset`
    逗号列表语义保留不变。含逗号资产名（如 `web,db`）画像跳转/筛选一致性由
    API + 前端 + 浏览器 E2E 覆盖。2026-12-20 起 `/dashboard` 无筛选参数时为「总览」
    （总览模式数据来自 `GET /api/v1/overview`；`/api/v1/overview` 只接受 `window`
    严格枚举 `1h`/`24h`/`7d`，精确匹配不 trim，重复 `window` 返回 400
    `invalid_argument` `field=window`，`from`/`to`、`asset_name` 与其他筛选参数等
    未知参数被忽略）；带旧筛选参数（含 `asset_name` / `asset_group`）仍进入筛选
    视图并沿用 `/api/v1/dashboard`。筛选视图无显式 `from`/`to` 时把 `window` 预设
    从同一时刻起算换算为 RFC 3339 `[from,to]` 发给 `/api/v1/dashboard`（24h 也显式
    下发）；URL 显式带 `from`/`to` 时显式范围优先，页头隐藏窗口分段并显示「自定义
    时间范围」徽标（移除「时间范围」chip 才能回到预设窗口）；`status=untriaged`
    的筛选 chip 显示「未处置」。切换窗口/筛选失败清空旧数据转错误/骨架，只有同
    key 刷新失败保留旧数据；手动刷新/切换窗口/筛选会重置 60 秒自动刷新计时。
    `/api/v1/overview` 的缓存/超时语义见 §4.6（同 preset 并发共享一次 in-flight
    装载，发起请求取消/超时以固定 503 唤醒等待者且不缓存）。
  - `/alerts?q=` 接受但忽略；已补 `status` 筛选（`open`/`acknowledged`/`closed`/
    `false_positive`/`untriaged`）：无 `alert_state` 行的告警有效状态为 `open`，
    因此 `status=open` 含未处置告警，`untriaged` 仅匹配无行告警；`api/mod.rs`
    的 `Get /api/v1/dashboard` 仍忽略 `status`（筛选视图/仪表盘未新增该参数），
    `/api/v1/overview` 也不接受 `status`/筛选参数（多余参数不参与查询，`window`
    枚举之外或重复 `window` 返回 400）；
  - （以下为扁平 `/api/v1/alerts` 与兼容 `batch-state` 端点的既有行为；WebUI 告警页默认已改为折叠组视图与组处置，见 §4.10）`GET /api/v1/alerts` 返回合并后的 `triage_status`/`assignee_id`/
    `triage_updated_at` 与 `alert_count`，扁平列表响应直接携带状态与告警次数
    （优先采用最新列表返回值，刷新时合并/清理抽屉缓存）；`POST /api/v1/alerts/
    batch-state` 批量处置为全有或全无（状态与逐条 `alert.state` 审计在同一
    SQLite 事务内提交/回滚，最多 200 个去重 id）；写入前校验所有 id 存在于
    ClickHouse `alerts` 保留窗口（180 天），不存在返回 400 `field=alert_ids` 且不
    写状态/审计（ClickHouse 不可用 503）；省略 `note` 与单条 PATCH 一样写入空备注
    （清空原备注，前端空备注会二次确认），省略 `assignee_id` 时非 `open` 状态默认
    当前用户，显式负责人必须是未禁用用户，`open` 不允许指定负责人；单条
    `PATCH /alerts/{id}/state` 仍不校验 ClickHouse 存在性（为兼容离线/SQLite-only
    调用而保留的边界），直接调用单条接口仍可能为不存在或已过期 id 写入孤儿
    `alert_state`，管理员应优先用批量/UI；批量校验在 `alerts` 上按时间窗两段查询：
    先查最近 7 天分区，未命中 id 再回退查第 7–180 天，总超时取
    `min(operation_timeout_ms, 5s)`（因为 `alerts` 无 `alert_id` 索引，大表上仍可能
    扫描保留期分区，超时返回 503 且不写入）；
  - triage 状态筛选在状态 id 不超过 1000 时直接以参数化 `IN`/`NOT IN` 下推
    ClickHouse；超过 1000 时 `/alerts` 改为每批 500 行、单请求最多扫描 50000 行的
    分批扫描，并通过 `storage.clickhouse.operation_timeout_ms` 设置整个 fallback
    扫描的总 deadline（每块用剩余时间）；超时且无结果返回 503，已有结果返回部分
    结果 + `next_cursor`；达到行数上限或超时部分结果可能产生空 `items` + 非空
    `next_cursor`，客户端需继续跟随游标直至为空（前端空页分支显示继续加载与失败
    重试）；
  - `GET /api/v1/alerts/timeseries` 固定 300 秒桶（`bucket_seconds` 省略或 300，
    其它值 400），窗口默认最近 24 小时、上限 90 天，返回零填充桶与
    `severity_counts`，空窗口 `items` 为空；无状态筛选时 ClickHouse 聚合；带状态
    筛选时采用混合策略：状态 id 集合 ≤1000（匹配或排除）时用参数化 `IN`/`NOT IN`
    交给 ClickHouse 在请求时间窗内聚合（仍受时间窗约束），超过 1000 时在请求时间
    窗内按 keyset 分批（每批 1000 行）扫描并用 SQLite 状态在 Rust 聚合，总超时取
    `operation_timeout_ms`、窗口内扫描上限 100000 行（达到上限返回 400
    `field=status` 提示缩小时间范围或筛选）；历史 `alert_state` 总量超过 20000
    不再导致永久 400；
  - `GET /api/v1/alerts/{alert_id}/export` 返回 JSON 报告（告警含合并处置字段、
    脱敏 `raw`、处置状态含备注、相关四组、时间线、PCAP 元数据）；查看权限与
    `GET /alerts/{id}` 相同（viewer 可读，按读权限），成功写 `alert.export` 审计；
    轻量只读 `GET /api/v1/alerts/{alert_id}/raw` 返回脱敏 raw（写 `alert.raw`
    审计），抽屉“查看原始告警记录”使用该接口而非完整导出；脱敏对 JSON/query/header
    键按规范化 token 匹配（支持 `-`/`_`/token 拆分/camelCase、`x-api-key`/
    `api-key`/`access_key`/`client_key`/任意 `*_key`/`-key`、`key`/`session`
    精确键、`password/passwd/pwd/pass/passphrase/auth/authentication/token/
    cookie/secret` 等，避免 `session_resumed`/`design`/`assign`/`monkey` 等误伤），
    支持 `?token[]=...` 等方括号 key；对所有字符串处理相对路径、协议相对
    `//authority`、`?query`、`#fragment`、多 URL、authority userinfo、敏感
    query/fragment 参数（未加引号值不在 `,`/`;` 截断留下残余）、`key=value` 赋值
    与 header 行（仅识别行首/换行后或引号对象键，避免把 `https://auth.example.com:443`
    当 header），timeline HTTP summary 使用同一规则；无法解析为 JSON 的 raw 返回
    空串。该脱敏是结构化文本的尽力而为，不解析/解密加密或编码的不透明 payload，
    也不能保证识别任意自定义文本格式中的秘密；
  - 无 `from`/`to` 时，列表的 `alert_count` 每次请求都会对相关 sensor 在 180 天
    保留期内的数据做一次聚合统计。隔离测试库实测（50 万行、6 天分区、50 个
    页面 key）：无时间窗聚合约 68–70 ms、读取约 30.4 万行；带 1 天 from/to 时
    约 54–55 ms、读取约 16 万行。数据量或保留分区继续增大时无时间窗请求成本
    会上升；计数聚合失败时列表仍返回 200，但本页次数列全部显示 `—`（时间窗内
    的计数口径与实测见 `CONTEXT.md` 文末）；
  - triage 状态仍按 `alert_id` 单键存储，不同 sensor 上相同 `alert_id` 共享
    同一持久状态（既有语义）；
  - 告警详情不返回原始告警记录行/原始扩展 JSON（抽屉通过 `/raw` 按需读取脱敏
    原始告警记录），详情本身仅展示 API 告警对象；
  - 关联分组只有同流记录（仅 `flow_id`，`community_id` 以流关联标识展示但不参与分组）、同五元组、同源地址、同目标地址（不分端口）四组，无同手法（规则签名/tag/MITRE technique）分组，每组
    上限 200（PLAN 写 50）；导出报告复用同一逻辑并受同样上限；
  - 抑制列表与 PCAP 列表只取前 50 条（抑制有截断提示，PCAP 无加载更多）；导出报告
    PCAP 元数据最多 100 条并带 `truncated`；抑制列表不标记告警是否被抑制；
  - 浏览器 `localStorage` 保存告警列表列显示偏好（`sentinel.alerts.columns.v1`），
    至少保留一列；
  - `asset_group` 网段匹配按组内网段任一命中，不做跨组重叠最长前缀；存量兜底
    （`dst_asset` 非空且行 `asset_group` 等于筛选组）在改名/移组后可能与当前资产
    表展示不一致（预期口径）；SSE 客户端匹配只能用告警行 `asset_group` 近似。
  - **历史告警分类/严重级别不回填**：新写入的 `ET REMOTE_ACCESS `/
    `RemoteAccessTool` 告警归为 `remote_access`（界面「远程访问」），`ET INFO `
    规则 severity 统一写 `4`；升级不会自动修改历史 `alerts` 行，旧行仍保持当时的
    `event_type`/`severity`。需手工执行 `deploy/clickhouse/backfill-et-classification.sql`
    （发布包内 `share/sentinel/clickhouse/backfill-et-classification.sql`，安装后
    `/usr/share/sentinel/clickhouse/backfill-et-classification.sql`；幂等、非自动
    迁移）时，回填范围仅限 `event_type='other'` 且匹配 `ET REMOTE_ACCESS %` 或
    `RemoteAccessTool` 的旧行以及 `ET INFO %` 且 `severity != 4` 的行；历史已被
    MITRE tactic 或自定义 `event_type_map` 归为其它类型的行不会自动修改，需用
    `UPGRADE.md` §7.1 的审计查询核对后手工决定。`mutations_sync = 1` 建议维护
    窗口/暂停写入时执行并核对前后计数。旧 spool v2 文件保存的是已映射行，重放不会
    重新分类/归一化；spool v1 重放会走新逻辑。告警列表筛选按存储值匹配，因此回填
    前按「远程访问」或 `severity=4` 筛选不会命中旧行。
- **影响**：大数据量资产/关联查看受限，筛选能力与 PLAN 有差异；资产列表已可分页
  搜索，但无 `total` 且搜索按名称/字段子串扫描 SQLite（大小写折叠仅 ASCII，tags
  逐元素匹配）；画像单资产窗口最多 180 天、事件按网段 IP 关联且最多 64 个有效
  网段，各表保留期不同（alerts 180d、flows 14d、dns/tls/http 90d）导致超 TTL
  窗口旧数据不可得，同组其他资产告警不混入；画像每个请求并发跑 7 条告警聚合与
  4 条事件查询，64 网段仍有有界绑定成本；状态筛选极大状态集时 `/alerts` 单请求
  扫描/超时有界、`/timeseries` 状态筛选窗口内 10 万行上限；不属于 180 天保留
  窗口的告警不能批量处置；脱敏不解码不透明 payload；详情原始数据不如原始告警记录完整
  （原始告警记录走 `/raw` 与导出）；客户端实时匹配与后端资产表动态匹配可能有细小
  差异。
- **规避**：用 API 分页/筛选参数、时间窗口与敏感字段状态筛选缩小查询；大列表用
  自定义 from/to 或缩小时间窗（缓解无时间窗告警次数聚合成本）；关联/抑制/PCAP
  完整列表可直接调 API；资产量很大时避免依赖全量页面，资产画像需要精确事件口径
  时给资产维护规范 CIDR，告警画像只按名称口径、单资产精确跳转用
  `/alerts?asset_name=`（不拆逗号），组范围请走 `/alerts?asset_group=`；历史过期
  告警如需处置需先确认其仍在 ClickHouse 保留窗口内。
- **后续阶段**：后续按需补抑制/PCAP 分页、资产画像图表/自定义 from-to UI/更多
  Top 指标与同手法关联、更完整的原始告警记录展示（当前随导出/`/raw` 接口提供）；
  告警次数的默认时间窗、预聚合/物化视图或缓存优化尚未实现。（非 P5 阻塞项）。

### 4.10 告警聚合（事件 + 折叠组）限制（限制）

- **现状**：告警页默认展示折叠组（`GET /api/v1/alerts/groups`，按
  `(sensor_id, src_ip, dst_ip, dst_port, proto)` 折叠，筛选先于分组），两级展开
  事件（`GET /api/v1/alerts/groups/events`，固定 UTC 60 秒桶）与原始告警（复用
  `GET /api/v1/alerts`），整组/批量处置调用 `POST /api/v1/alerts/groups/state`。
  组键 `proto` 允许为空（零元组协议异常），`/groups/events`、分页游标与
  `/groups/state` 对空 `proto` 组键有效，前端请求显式携带 `proto=`；共享的
  `proto` 列表筛选本身仍要求非空。本轮刻意接受的边界：
  - **组视图状态筛选 1000 上限**：`status` 筛选在解析时先读取全局
    `alert_state` 匹配或排除的 id 集合（与 `from`/`to` 及其他筛选无关），超过
    1000 条返回 400 `field=status`，文案
    `status filter matches or excludes more than 1000 alert_state rows globally; clear the status filter for the grouped view`；
    组列表、组事件与组处置的 `scope` 一致，校验在写入前完成、不写状态。WebUI 在
    组列表/事件/原始告警展开/组处置统一把该错误映射为中文可操作提示「状态筛选命中
    的历史处置记录超过 1000 条（全局上限），折叠组视图暂不支持该状态筛选，请清除
    状态筛选后重试」，不显示英文原文。扁平
    `/api/v1/alerts` 保留原有有界扫描（每请求最多 50000 行、总超时
    `operation_timeout_ms`），`/alerts/timeseries` 保留窗口内 10 万行上限扫描。
  - **组列表 triage 统计两条路径**：非 `open` 状态映射上限 5000（复用 dashboard
    的 `MAX_STATE_IDS`），≤5000 时按分块（每块 1000 id）查 ClickHouse 映射到组并
    用 `open = alert_count - 非 open` 推算（显式 `open` 行也算 `open`）；>5000 时
    回退为按当页组扫描成员，单页成员上限 20000 条，超限返回 400
    `field=filters`，文案
    `selected groups on this page contain more than 20000 alerts; narrow the time range or filters`。
    若异常导致非 `open` 计数超过 `alert_count`，记 `warn` 日志并将 `open` clamp 为
    0（计数仍可能超过成员数，属于统计异常时的保守处理）。
  - **精确 total 每页重算**：`total_groups` 与 `total_events` 是每次请求重新计算的
    精确聚合（不随游标变化、不缓存），与分页查询共用
    `storage.clickhouse.operation_timeout_ms` 超时保护（超时/不可用返回 503）；
    大数据量或大时间窗建议显式带 `from`/`to` 收窄范围。
  - **跨库非事务 / TOCTOU**：ClickHouse 告警行与 SQLite `alert_state` 仍是两次
    独立读取，没有跨库事务；组列表/事件的 triage 计数与状态在并发写入时可能短暂
    不一致。组处置（`POST /alerts/groups/state`）先从 ClickHouse 解析当前
    `scope` 下每个组键的成员（每请求最多 2000 条告警，原始 `groups` 数组上限
    1000、去重后 1–200 组；校验失败、某组无匹配成员或超限时全部不写），再在
    单个 SQLite 事务内 upsert 状态并写入逐条审计；成员解析后、写事务前新增/删除
    的 ClickHouse 告警不纳入本次处置。ClickHouse 告警行从不被修改。
  - **事件展开窗口求交**：事件为固定桶 `[event_start, event_end)`；前端展开事件
    时先把该桶区间与当前列表 `scope` 的 `from`/`to` 求交（相等或倒序则不发请求），
    再用交集作为 `GET /api/v1/alerts` 的时间窗并叠加组键字段（`sensor_id`、
    `src_ip`、`dst_ip`、`dst_port`、`proto` 覆盖为组键）及其他筛选；列表 `to` 为
    排他上界，桶边界按 UTC epoch 60 秒对齐（非本地时区分钟）。
  - **审计形态**：组处置复用 `write_alert_states`，每条告警一行
    `alert.state`（`object_type=alert`、`object_id=alert_id`、`result=success`），
    没有组级汇总行，不记录 before/after/note/status 详情；单请求最多 2000 行，
    与状态 upsert 及写后回读在同一 SQLite 事务中提交或回滚，任一失败整批不生效。
  - **原生 IPv6 与输入上限**：地址输出（`display_ip`）只把真正的 IPv4-mapped
    IPv6 剥成点分 IPv4（如 `::ffff:10.0.4.21` → `10.0.4.21`），原生 IPv6（如
    `2001:db8::1`、`::ffff:1:2:3:4` 这类非嵌入 IPv4 位型）原样保留；输入
    `src_ip`/`dst_ip` 与组键 IP 用 `canonical_ip` 归一（IPv4-mapped → IPv4）。
    共享 `AlertFilters` 收紧并同步适用于 `/alerts`、`/alerts/timeseries`、
    `/dashboard` 与 3 个组端点：`sensor_id` ≤256B、`event_type` 元素 ≤128B、
    `asset` 元素 ≤1024B、`proto` ≤64B（区分大小写、去空白后非空）、
    `asset_name` ≤1024B、`asset_group` ≤256B、多值字段最多 100 项；前端本地校验已同步
    `sensor_id` ≤256B、`event_type` 每项 ≤128B、`asset` 每项 ≤1024B（含 URL 原始空
    token/超长值拒绝）；组处置 `groups` 原始数组 ≤1000、去重后 1–200、单请求成员
    ≤2000；组列表/事件 `cursor` ≤4096B（不透明 hex JSON，非法/超长 400
    `field=cursor`）。
  - **前端取舍**：处置概览严重级别构成是「组内最高级别 × 告警条数」折算值（界面
    已标注非逐条精确分布）；组视图负责人列显示「—」，需展开到单条告警查看/设置；
    整组/单条处置或手动刷新后已展开组保持展开，但事件/原始告警子级缓存清空并重
    载（子级展开态复位，已折叠组缓存同样清空、重新展开重新请求，已消失组缓存裁剪）；
    切换筛选/URL 变化清空组缓存。跨页/静默刷新后的组选择用组键自包含解析
    （`parseGroupKey`/`resolveSelectedGroupSelectors`），不依赖已加载行，无法解析的
    键会移除并提示；过滤切换/重叠刷新通过请求票据、展开代次/令牌与处置代次丢弃
    过期响应及其副作用；筛选切换、手动刷新与批量成功后清理组级处置错误。
  - **固定 60s 桶边界**：跨桶不合并，同一桶内不同规则的命中合并为 1 个事件；
    筛选时间窗先于分组，窗口边缘不会把窗口外的告警并入。真实 replay 256 条告警
    在固定桶语义下得到 124 个事件（01:36 两笔事务落在同一桶），规则计数为
    125/125/1；合成 perf 用例（50,000 条单组 + 256 条 replay 形状）断言
    `event_count=125`（该合成数据的桶分布与真实 replay 不同）。隔离 ClickHouse
    测试库 + debug 构建实测：组列表 warm 27.7ms、事件列表 warm 28.7ms、截断回退
    扫描 45.8ms、>20000 成员上限拒绝 125.2ms。
- **既有基线（非本次引入）**：`crates/sentinel/tests/alerts_filters.rs` 的 ignored
  真实 ClickHouse 用例 `alert_list_enriches_triage_status_and_occurrence_counts`
  仍断言详情与 `/related` 不返回 `triage_status`/`alert_count`，而当前
  `GET /api/v1/alerts/{id}` 与 `/related` 已附带合并后的 triage 字段（列表字段
  契约），该断言与实现矛盾且不属告警聚合改动范围；本次未修改该测试，待后续单独
  对齐测试与文档。
- **既有并发稳定性观察（非本次功能引入）**：全量门禁中 `clickhouse_migrate::concurrent_migrations_apply_once` 出现一次锁接管瞬态失败，连续两次重跑通过；属于既有迁移锁并发稳定性观察，与告警聚合改动无关。
- **影响**：状态筛选全局状态量超过 1000 的部署不能在组视图同时使用状态筛选（WebUI 会提示
  清除状态筛选后重试）；
  全局非 open 状态超过 5000 且单页成员超过 20000 时需缩小时间/筛选；无时间窗的
  大表查询因精确 `total_*` 重算成本高于扁平列表；跨库读取在并发写入下可能短暂
  不一致；组处置与列表/事件查询之间是两次独立解析，不提供快照隔离。
- **规避**：需要状态筛选或超大结果集时清掉 `status` 改用扁平端点/缩小时间窗；
  组列表/事件查询带 `from`/`to`；批量处置控制单次组数与时间范围（≤2000 条）；
  需要严格逐条统计时使用详情/导出或展开事件查看原始告警；按组处置后刷新列表核对
  状态与审计。
- **后续阶段**：可按需评估组级状态缓存/物化、跨库快照或合并查询、组级审计汇总、
  `status` 筛选组视图分批策略与更高成员上限的时间窗兜底。（非当前发布阻塞项。）

### 4.11 行为检测（周期行为分析引擎）限制（限制）

- **现状**：`sentinel serve` 内可选的周期行为检测（`[behavior]`，27 项配置，默认
  `enabled = false`，全部字段修改需重启 `serve` 生效）在回看窗口内查询 ClickHouse
  `flows`/`dns`/`tls`/`http`，运行原有四类模型（周期信标、DNS 隧道/隐蔽信道、
  疑似挖矿、内网新主机/新服务发现与端口/主机扫描）与新增五个未知威胁基线模型
  （新增域名、新增外联 ASN、新增 TLS 指纹、自签证书、长连接大流量外传），产生
  `rule_source=behavior`、`category=行为检测`、`flow_id=0` 的告警：原有模型
  `event_type=behavior`，新增模型 `event_type` 为 `behavior_new_domain` /
  `behavior_new_asn` / `behavior_new_fingerprint` / `behavior_self_signed` /
  `behavior_exfil`（共 6 种行为事件类型），固定 SID 9100001–9100011（11 个签名）；
  三个基线模型复用 SQLite `behavior_seen`（kind `domain`/`asn`/`fingerprint`），
  不新增迁移/表。本轮刻意接受的边界：
  - **默认关闭与重启语义**：`enabled=false` 时 `serve` 不启动任务；没有独立 CLI
    手动触发或单轮执行命令；所有 `behavior.*` 键均为 `needs_restart`，不支持热
    更新。任务启动后先等待一个完整 `interval_secs` 才执行首轮，首轮前窗口内的
    新主机/新服务只建立基线、不回灌告警；状态丢失或换用新数据库后会重新建立基线。
  - **冷启动种子窗口与基线完整性（新增模型）**：三个基线模型首次按
    `baseline_seed_window_secs`（默认 24 小时）静默播种，窗口受原始表保留期限制
    （`flows` 14 天、`dns`/`tls` 90 天）；种子/检测查询有 LIMIT 截断（种子：域名
    20,000、ASN 目的 IP 5,000、指纹 5,000；检测：域名 5,000、ASN 目的 IP 2,000、
    指纹 2,000、自签证书分组 1,000、外传 100 条流），按连接数/查询数（外传按
    `bytes_toserver`）降序取 top-N，窗口候选超过上限时低频键可能漏检；种子被截断
    时未播种的旧键之后仍可能被当作新键告警；`behavior_seen` 保留 180 天，淘汰后
    旧域名/ASN/指纹可能再次告警。种子查询超时取 `query_timeout_ms * 3` 并封顶
    60,000ms（默认 10 秒 → 30 秒；SQL `max_execution_time` 按秒向上取整、客户端
    `tokio` 按毫秒计时，非整秒时客户端略先超时，属安全方向），其余查询用
    `query_timeout_ms`；种子失败按模型独立记 warn，下一轮按 `interval_secs`（默认
    300 秒）重试，无额外退避状态/新表。
    ASN 基线依赖离线 GeoIP：未配置或未命中 ASN（`asn = 0`）的目的地址静默跳过、
    不告警也不写该地址的 ASN 基线键（种子查询执行后仍写 `__baseline__` 标记，
    避免首个有响应的 ASN 被当作基线吞掉）。自签证书仅比较 subject/issuer 文本（小写、逗号拆分、压缩
    空白、排序），不验证证书链或签名，无法识别字段缺失、DN 转义或多值 RDN 差异，
    可能漏报或误判；异常外传只针对已结束的流记录（无法发现仍在进行的长连接），
    且受 `flows` 保留 14 天限制，字节口径为内网源向外网目的单向 `bytes_toserver`。
    `new_domain`/`new_asn`/`new_fingerprint`/`self_signed` 的 `hosts` 来自有界客户端
    采样（每组最多 64 个客户端，多目的地合并取最大值），实际主机数可能更多，是
    下界。
  - **查询与候选上限（大流量长尾）**：每条 ClickHouse 查询带 `sensor_id` 与半开
    时间窗，但行数受限：DNS 查询 20,000 行、挖矿域名证据 `dns`/`tls`/`http` 各
    200 行、内网主机发现源/目的各 2,000 行、内网服务 2,000 行、每模型候选 100
    个（scan 例外，独立候选上限 2,000 个）；排序与 `LIMIT` 可能截断长尾（例如
    第 20,001 个 DNS 名称或第 201 个矿池域名不参与本轮分析，候选超过 100 的组
    按现有排序取前 100，scan 取前 2,000）。
    行为查询直接读取原始 `flows`（未使用仍无写入方的 `flows_1m`），大回看窗口
    或高流量部署的查询成本随数据量增长，受 `query_timeout_ms`（默认 10 秒；基线
    种子查询为 3 倍并封顶 60 秒）与 SQL `max_execution_time` 保护；超时/失败时
    该模型本轮跳过并记 warn 日志（种子失败下一轮按 `interval_secs` 重试），不影响
    其它模型。字段过滤边界：所有涉及 `proto` 的 `flows`/`dns` 查询（beacon、
    mining flow、service 发现、scan、DNS 隧道与域名证据）过滤 `proto` ≤64 字节，
    DNS 隧道另过滤 `query` ≤255 字节、`query_type`/`rcode` ≤64 字节，并在
    `GROUP BY`/`LIMIT 20000` 之前按内网源或手工资产网段 IPv6 区间过滤源地址（IPv4
    以 `::ffff:` 映射、`toIPv6(?)` 参数绑定），`LIMIT` 只作用于范围内候选，公网源
    噪声不挤占名额；挖矿域名证据
    的 DNS `query`/TLS `sni`/HTTP `hostname` 过滤 ≤255 字节且 `proto` ≤64 字节；
    DNS `answers` 在 SQL 内先过滤掉每条 >255 字节的应答，再取过滤后最多前 8 条
    （`arraySlice(..., 1, 8)`），有效应答超过 8 条或前 8 条均不是可解析 IP 时无法
    解析出真实目标地址，会回退为 DNS 服务器地址/端口（`resolved.is_none()`），可能
    影响矿池域名证据的目的端点归属；解码后字段再按字符上限截断。`normalize_proto` 仅 trim、按 UTF-8 截断 64 字节、空值回退 `ip` 并
    **保留原始大小写**（不再转小写），告警/组键/去重键沿用该大小写。内网发现谓词
    直接对 `flows.src_ip`/`flows.dest_ip` 的 IPv6 列做区间比较（IPv4 以 `::ffff:`
    映射存储）覆盖 RFC1918/CGNAT/ULA/链路本地，不再在 SQL 内逐行
    `toString`/`isIPAddressInRange`。beacon 与 mining flow 查询在 `GROUP BY`/
    `HAVING`/`LIMIT` 之前统一排除 unspecified（`0.0.0.0`/`::`）、链路本地
    （`169.254/16`、`fe80::/10`）、多播（`224/4`、`ff00::/8`）、广播
    `255.255.255.255` 目标（IPv4 以 `::ffff:` 映射比较），标准周期基础服务目的端口
    （0、53、67、68、123、137、138、161、162、500、546、547、1900、3702、4500、
    5353、5355；端口与协议列表由 `models.rs` 常量生成），ICMP/ICMPv4/ICMPv6/
    ICMP6/IPv4-ICMP/IPv6-ICMP 协议与 `app_proto=dns`（SQL 同时限制 `app_proto` ≤64 字节）；模型入口用同口径纯函数
    `is_excluded_periodic_flow` 复核。内网发现的主机/服务查询在同一排除口径上另应用
    `discovery_flow_exclusion_sql`：排除回环（`127/8`、`::1`，IPv4-mapped 折叠）、
    自环（`flows.src_ip != flows.dest_ip`）与目的端口 `>= 32768`
    （`DISCOVERY_EPHEMERAL_PORT_MIN`），主机查询另过滤 `length(proto) <= 64`，服务查询
    取 `argMin(flows.app_proto, ts)`。流级端口/协议/`app_proto`/自环过滤由 ClickHouse
    SQL 承担（host 与 service）；Rust 侧 `new_service` 入口
    `is_discovery_service_observation` 用共享谓词 `is_discovery_flow_allowed` 复核
    流级规则与 `proto`/`app_proto` ≤64 字节，并 `merge_service_observations` 合并；
    `new_host` 观测已在 SQL 聚合，Rust 入口只复核内网、地址排除与最小流量阈值，
    不逐流复核端口/协议。域名-only finding 另排除链路本地/多播/广播/
    unspecified 目标与 ICMP 协议，但不排除 DNS 53/0 端口（域名证据来自 DNS 查询或
    答案解析）。自签查询 WHERE 要求 `subject`/`issuer` ≤512，超长 subject/issuer
    行直接不进入自签候选（不参与自签判定，也不计入自签连接数）；新增指纹/自签
    查询对 `sni` ≤255、`tls_version` ≤64、`ja3`/`ja4`/`fingerprint` ≤128 的超长值
    视为缺失但连接计数保留；`normalize_new_domain` 拒绝控制字符、按字符数 ≤253；
    日志中截断后的状态/证据 key 做转义，避免控制字符注入。
  - **单轮告警上限与顺延**：默认每轮最多 100 条（`max_alerts_per_run`，1–200），
    按评分从高到低取；超出上限的发现不写冷却、顺延下一轮重新评估。writer channel
    满或关闭时同样顺延剩余告警且不记录冷却，可能造成同一发现多轮重复候选（最终
    仍受同 `(sensor, model, dedup_key)` 冷却约束）。冷却仅在告警成功交给 writer
    channel 后写入 SQLite；若投递成功后 `record_alert` 写 SQLite 失败，只记 warn，
    下一轮可能重复发送一次（新资产 seen 键也会在冷却跳过时尝试补写）。
  - **端口/主机扫描按目的聚合、24 小时冷却与候选上限**：
    scan 按被扫目的 `(dest_ip, proto)` 聚合（`build_scan_sql` 输出 `dest_ip`、
    `sources = uniqExact(src_ip)`、`ports = uniqExact(dest_port)`、`flows`、
    `sample_sources`（最多 5 个）、`sample_ports`（最多 5 个）、
    `representative_src`、`representative_port`；`GROUP BY dest_ip, proto`；
    `HAVING uniqExact(dest_port) >= ? OR uniqExact(src_ip) >= ?`；
    `ORDER BY (ports + sources) DESC, flows DESC`）。`scan_min_hosts` 语义为扫描
    同一目的地址的不同来源数；`scan_min_ports` 为该目的地址被扫描的不同端口数；
    扫描不限制来源范围，外网扫描器→资产照常告警。每个 finding 的 `src_ip` 取
    最早流的代表源，`dest_ip` 为被扫目的，`dest_port` 取最早流端口，summary 为
    目的视角（`{dest_ip} 在 {window_secs} 秒内被 {sources} 个源扫描 {ports} 个
    端口（{flows} 条流）`）；evidence 为 `sources`/`ports`/`flows`/`window_secs`/
    `sample_ports`/`sample_sources`（`sample_sources` 为规范化地址字符串），不再
    输出 `hosts`/`sample_hosts`（180 天内历史 scan 告警仍保留旧字段，前端保留旧
    标签以便展示）。去重/冷却键为 `dest_ip|proto`（公共
    `scan_dedup_key(dest_ip, proto)`；旧 `src_ip|proto` 行与新键格式相同，均为
    `canonical_ip|proto`：旧源行 IP 与新目的 IP 相同且 proto 一致时会碰撞命中
    前置过滤与发送循环冷却检查；冷却下限从 21600 提到 86400 后旧行可能重新变为
    活跃，跳过首轮并计入 `skipped_cooldown`。旧冷却行按 30 天清理过期，最多抑制
    该目的该协议一条告警至 24 小时）。scan
    冷却取 `max(cooldown_secs, SCAN_COOLDOWN_SECS)`（`SCAN_COOLDOWN_SECS = 86_400`
    = 24 小时；其它模型仍用 `cooldown_secs`），`cooldown_secs_for` 同时用于前置
    过滤 `load_active_cooldown_keys` 与发送循环 `in_cooldown`。
    `MAX_SCAN_CANDIDATES_PER_MODEL = 2,000` 与 `queries.rs` 的
    `SCAN_CANDIDATE_LIMIT = 2,000` 独立于共享 `CANDIDATE_LIMIT = 100`/
    `MAX_CANDIDATES_PER_MODEL = 100`；`build_scan_sql` 保留 5 个占位符顺序
    （`sensor_id`/`start_us`/`end_us`/`min_ports`/`min_hosts`）；`analyze_scan`
    按 score 降序、dedup_key 升序确定性排序并使用该上限。`run_round` 在 scan 查询/
    `analyze_scan` 前用 `state::load_active_cooldown_keys` 按轮加载活跃 scan 冷却
    `dedup_key` 并过滤观测：冷却命中不再占用候选截断名额并计入 `skipped_cooldown`；
    加载失败只 warn 回退空集，发送循环 `in_cooldown` 保留兜底。限制：按目的聚合后
    多个扫描源扫同一目的只出 1 条 finding，逐源明细只剩 5 个样例源，仍需逐源线索
    时查原始 `flows`；2,000 为有界上限（现场峰值约 535/min、活跃 scan 冷却最多约
    1.4k，总和超过 2,000 时仍可能截断）；多源扫同一目的合并为 1 条的对面是单源
    扫多个目的时每个目的各自成 finding（测试单源扫 150 个目的输出 150 条），可能更快
    占满 `max_alerts_per_run`（默认 100）额度，其它模型 finding 记为 deferred 下轮
    重评；60 秒采样窗口、300 秒轮次与 deferred 仍是覆盖瓶颈；`skipped_cooldown` 含
    前置过滤与发送循环兜底两部分。SQL 仍先 `LIMIT 2000` 再在
    Rust 侧过滤活跃冷却（未下推）：若合格候选总数或活跃冷却目的地址超过 2,000，
    新扫描目的地址仍可能被 SQL LIMIT 挤出（当前 44.160 观测候选峰值约 535/min、
    活跃 scan 冷却约 1.4k，2,000 留有 headroom；后续规模接近时可把冷却过滤下推
    ClickHouse 或分页拉取）。`load_active_cooldown_keys` 每轮读取该 sensor/model
    全部 30 天保留期冷却行再在 Rust 按 `last_alert_at` 过滤（当前约 1.8k 行可控；
    长期大量目的地址时需下推 `last_alert_at` 过滤或加索引/分页）。SQL 排序
    `(ports+sources) DESC, flows DESC` 无最终 tie-break，2,000 边界候选由
    ClickHouse 决定，模型内部按 `dedup_key` 确定性排序。scan 高分 finding 占用
    全局每轮额度：按 score 降序且同分时 `model_order` 中 scan=1 优先于
    beacon/dns_tunnel 等，大量新扫描目的地址或单源扫多目的的反向放大时默认 100 条
    `max_alerts_per_run` 仍可能被 scan 占用，其它模型 finding 记为 deferred 下轮重评
    （后续可考虑每模型配额）。
  - **启发式与误报**：行为模型都是阈值/关键词启发式而非流量确认（新增模型同理：
    新域名/新 ASN/新指纹可能只是正常新业务或 CDN/升级变化，自签证书与异常外传的
    启发式与阈值边界见上）。周期信标看源范围、流时间间隔、连接数、每流总包数、
    来源扩散度与响应证据：源范围与 DNS 隧道共用 `DnsSourceScope`（内网地址或
    手工资产网段；`build_beacon_sql` 的 `g`/`s` 两个派生表都下推
    `dns_source_predicate`，`analyze_beacon` 复核 `scope.allows_source`；每轮只加载
    一次 scope；`asset_networks` 读取失败或合并区间超过 256 个时回退仅内网源）。
    外部失陷主机发起的周期外联不再由 beacon 覆盖（交其它模型/规则），外部源→资产
    的周期扫描也不再产生 beacon（避免误报）；登记为手工资产后可重新纳入。内置
    门槛 `BEACON_MIN_PACKETS_PER_FLOW = 3`（每流 `packets_toserver +
    packets_toclient` 平均 ≥3）、`BEACON_MAX_SOURCE_DESTINATIONS = 3`（同
    `(src_ip, dest_port, proto)` 窗口内不同目的数 ≤3），以及非 UDP 协议（TCP 等）
    要求对端响应 `sum(packets_toclient) >= connections`（模型侧复核
    `packets_toclient >= connections`；UDP 仍不要求回包）。`g` 派生表保留
    `count() AS flow_records`，`connections = if(upper(trimBoth(proto)) = 'UDP',
    count(), uniqExact(src_port))`：非 UDP 按不同源端口计真实连接，UDP 仍按 flow
    记录 `count()`，连接上下限/包数/回包门槛均按该真实连接数，避免同一长连接被
    Suricata 流超时切成多条 flow 记录时误算成多次连接（例如现场 3 条 MQTT/OVH
    17301 保活长连接误报）。限制是同一 TCP 源端口在窗口内被复用会被少计为 1 条
    连接、可能漏掉真实信标，`times` 仍收集全部 flow 切片，UDP 同源端口周期流仍按
    flow 记录计数。正常长连接/定时轮询仍
    可能命中，但每流仅 2 包（1+1）的 UDP 心跳会被过滤，同源同端口向 >3 个目的的真实
    周期行为会被当作扫描排除，无响应 TCP 周期连接不再被判为信标；beacon 与 mining 已排除
    unspecified/链路本地/多播/广播目标、标准周期基础服务目的端口（DNS 53、DHCPv4
    67/68、NTP 123、NetBIOS 137/138、SNMP 161/162、IKE 500/4500、DHCPv6 546/547、
    SSDP 1900、WS-Discovery 3702、mDNS 5353、LLMNR 5355）与 ICMP/ICMPv6/NDP，降低
    基础服务误报，但非标准端口上的同类周期服务仍可能被当作 beacon，非默认端口的
    基础服务不保证排除；beacon 证据新增 `packets_toclient`、`total_packets`、
    `source_destinations`（`packets_toclient` 复用既有「下行包数」前端字段展示；
    `total_packets` 与 `source_destinations` 前端抽屉不展示，仅 raw/导出可见），且 TCP 以外非 UDP
    协议同样按有响应要求处理，特殊形态可能被过滤；资产网段加载失败或超限回退仅
    内网源的轮次，手工资产源的 beacon 暂不告警。DNS 隧道只在源为内网地址（RFC1918/CGNAT/ULA/链路本地）或
    命中手工资产网段（`asset_networks`，含公网网段）时分析，目的地址不限：未登记的
    公网源（例如公网 DNS 解析器的 CDN 长域名查询）不再告警，无手工资产时公网源
    主机不检测；把公网主机/网段登记为资产后会重新纳入（`0.0.0.0/0` 放开全部 IPv4
    （mapped）源，`::/0` 放开全部 IPv6 及 IPv4-mapped（即 IPv4）源）；无效/损坏的
    CIDR 行静默跳过；香农熵只统计 `normalized.subdomain`（不含 base domain），且
    组内唯一查询名需 ≥ `DNS_TUNNEL_MIN_UNIQUE_NAMES = 8`（过滤合法 DKIM/DMARC/CDN
    少量固定名称的重复查询），并需 `abnormal_queries > 0`（TXT/NULL/ANY）或失败率
    ≥ `DNS_TUNNEL_MIN_FAILURE_RATIO = 0.25`，纯 A/NOERROR 的合法 CDN/SaaS 长域名
    不再因随机子域误报，但纯 A/NOERROR、无 TXT/NULL/ANY 且失败率 <0.25 的真实隧道
    会漏检；唯一查询名 <8 的低频真实隧道也可能漏检；内网或资产源上的合法长域名在
    带 TXT/NULL/ANY 或高失败率时仍按香农熵、子域长度（≥40 字符）/标签深度（≥5）与
    查询量触发而可能误报。
    响应证据：`new_service`、`new_asn`（seed/detect）与 `new_host` 目的侧共用谓词
    `packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)`
    （`RESPONSE_EVIDENCE_SQL`）：TCP（及所有非 UDP 协议）要求发起方向 ≥2 包且目的侧
    ≥1 回包，UDP 要求请求+响应；单包 SYN 探测与 TCP SYN+RST（1+1 包）不再制造
    主机/服务/ASN 基线；`new_host` 源侧不要求回包（保留单向扫描发现，例如
    172.16.1.151 的源侧 SMB 扫描）。取舍：非 UDP 其它协议（如 SCTP）沿用 ≥2 包
    门槛，特殊形态可能被过滤；单回包、单向 UDP 新服务、无回包外联与只收不回的新
    主机（目的侧）可能漏检，源侧单向扫描仍会触发 `new_host`。以上阈值均为
    `models.rs`/`queries.rs` 内置常量，不新增配置键，`[behavior]` 仍 27 项，旧配置
    快照无需修改。
    资产网段每轮从 SQLite 读取并合并重叠/相邻区间，读取失败或合并后超过 256 个
    区间时该轮只 warn 并回退为仅检查内网源（可能漏掉公网资产源的隧道）。上限代价：
    最多 256 个 OR 区间 / 512 个绑定参数，极端情况下 SQL 变重可能触及
    `query_timeout_ms`；`load_asset_network_cidrs` 每轮读取整张 `asset_networks`
    表，无行数保护。口径差异：`DnsSourceScope`/SQL 先把 IPv4 映射成 `::ffff:a.b.c.d`
    再与 IPv6 区间比较，因此在 prefix < 96 的 IPv6 网段（如 `::/0`、
    `::ffff:0:0/95`）上 mapped IPv4 可能命中该 IPv6 区间；`AssetIndex::lookup`
    先把地址折叠为 IPv4 并只查 V4 索引，不会命中这类 IPv6 网段（与当前 SQL/
    `ipv6_range` 口径一致，属于已知差异）。疑似挖矿的 flow 触发必须有强信号
    （矿池端口，如 3333/4444/8333 等，或强矿池关键词域名，含 `stratum` 等），
    弱关键词域名、小流量固定份额与周期连接只参与评分/证据，不再仅凭「固定小包+
    周期连接」触发；仅域名 finding 只由强关键词域名触发并受 `mining_connections`
    限制。域名匹配是标签子串匹配、不做矿池情报确认：含 `pool`/`mining`/`miner`/
    `xmr`（弱，仅佐证）或强关键词的合法域名可能误报；不含关键词的自建/纯 IP 矿池
    （尤其非标端口纯 IP 挖矿）不检出；矿池端口被非挖矿服务使用或真实矿池使用非标准
    端口且无强域名时仍可能误报或漏报，混淆域名无法识别；发现/扫描模型可能把正常
    服务探测、监控扫描或新上线资产当作发现/扫描。内网发现模型在 SQL 层已排除周期
    基础流量、回环/链路本地/组播/广播、自环、ICMP、`app_proto=dns` 与客户端临时
    端口（目的端口 `>= 32768`）；首次基线轮会把窗口内所有有效内网主机/服务写入
    已见（含仅 1–2 条有效流的新主机，不告警），并写入 `__baseline__` 标记使空基线
    也视为已初始化（cleanup 保留该标记）。基线建立后，未见过的 `new_host` 须在
    同一回看窗口内达到 3 条有效流才告警，1–2 条流只在当轮跳过且不写 seen，后续
    同一回看窗口内达到阈值仍会告警，跨窗口不累计；基线轮已写入的 1–2 条流主机
    之后到达阈值也不再告警（已见）。已知取舍：运行在 `32768` 及以上高位端口的
    真实新服务不会告警，窗口内只有 1–2 条有效流的新主机不会告警，非默认端口的
    基础服务不保证排除；新服务 seen/dedup 键为 `ip|port`（同地址端口多协议合并为
    一条，代表协议取流量最大者，并列依次按归一化协议、原始协议、`app_proto`
    字典序；客户端取最早观测，并列按规范地址字符串字典序），每轮用
    `normalize_service_seen_keys` 将旧 `ip|port|proto` 键归一化为 `ip|port` 基键
    后查找（`10.0.0.1|80` 不会误匹配 `10.0.0.1|8080|TCP`），旧键行保留到 180 天
    清理周期。所有告警固定 11 个
    签名，无法按单条规则调参，仅能调整模型阈值、冷却、回看/扫描窗口、外传阈值、
    基线播种窗口与模型开关（发现过滤与最小流量为内置规则，不新增设置项）。
  - **状态表写入与增长**：`behavior_seen` 与 `behavior_cooldowns` 是普通 SQLite
    表；每轮对已存在主机/服务逐条 `INSERT ... ON CONFLICT` upsert；首轮基线播种
    改为单事务内每批 150 行的多行 upsert（幂等；同批重复 key 按首次 `first_seen_at`、
    最后一次 `last_seen_at`/`observed_count` 合并，对齐旧逐条 upsert），并已覆盖
    >1000 行种子批量写入与幂等测试。已见键查询按 100 键分块加载全部候选（不再受
    1000 键截断，避免大域名/指纹基线误判）。高资产规模下仍有明显 SQLite 写入与
    事务开销；`behavior_seen` 保留 180 天、`behavior_cooldowns` 保留 30 天，每轮
    结束执行清理（按 `last_seen_at`/`last_alert_at` 索引删除；seen 清理排除
    `__baseline__` 基线标记），长期运行时表规模随观测到的唯一内网资产数增长。
  - **`flow_id=0` 的展示边界**：行为告警不是真实流，`/related` 跳同流组、`/timeline`
    返回空、PCAP 提取跳过，`GET /api/v1/pcap?alert_id=` 直接返回空列表，导出报告
    PCAP 元数据返回空（无抓包文件）；告警组按
    `(sensor, src, dst, dst_port, proto)` 折叠时可能与同五元组的其它来源告警同组；
    仍经 writer live 路径入库，启用 syslog 时照常外发并受现有抑制规则过滤。
  - **`raw` 证据与前端展示**：`raw.behavior.evidence` 字符串截断到 255 字符、数组
    最多 16 项、键截断到 64 字符，summary 截断 512 字符；序列化后整个 `raw` 超过
    32 KiB 时降级为 `{"event_type":"behavior","behavior":{"model","model_name",
    "confidence","score","summary":<截断到 256 字符>,"window_start","window_end",
    "evidence":{"truncated":true}}}`（保留模型/评分/置信度/窗口与截断摘要，evidence
    整体替换为 truncated 标记）；`new_fingerprint` 证据含总目的地址数
    `destinations` 与最多 3 个 `sample_destinations`，`self_signed` 证据含 `hosts`
    与 `first_seen`；详情抽屉证据区只格式化已知证据键，未知键不显示（仍可在原始
    告警记录中查看）；证据加载失败需点击重试。告警 severity 只落在 2/3/4（不产生 1），
    UI 显示“高/中/低”。
- **测试基线说明**：`crates/sentinel/tests/behavior_detection.rs` 的 23 个真实
  ClickHouse 用例需 `SENTINEL_TEST_CLICKHOUSE=1` 才运行（默认 ignored，共 23 个
  ClickHouse ignored 用例；覆盖原四类模型回归、未知威胁基线、超长
  SNI/tls_version、>3 个目的地址、仅 JA3、空种子重试/GeoIP 缺失等边界，DNS 隧道
  源范围（`dns_tunnel_source_scope_excludes_public_sources_and_allows_manual_assets`），
  发现模型误报修复：
  `discovery_excludes_infrastructure_ephemeral_and_self_loop_traffic`、
  `discovery_detects_real_new_hosts_and_services_once_with_merged_protocols_and_legacy_keys`、
  `discovery_empty_seed_marks_baseline_and_host_threshold_uses_current_window`，
  以及本次误报过滤新增：`beacon_filters_single_packet_retries_and_scattered_sources`、
  `beacon_source_scope_and_tcp_response_filters`、
  `beacon_tcp_counts_unique_source_ports_not_flow_slices`、
  `scan_cooldown_prefilter_does_not_crowd_out_new_scan_destination`、
  `scan_candidates_are_not_truncated_at_100`、
  `scan_aggregates_external_sources_by_destination_with_24h_cooldown`、
  `dns_tunnel_requires_minimum_unique_query_names_in_sql_path`、
  `discovery_filters_single_packet_probes_but_keeps_real_host_and_service`、
  `new_asn_seed_and_detection_ignore_single_packet_probes`、
  `new_asn_empty_seed_marks_baseline_and_later_responsive_asn_alerts`、
  `response_evidence_requires_protocol_specific_packets`）；
  2026-12-25 发现误报修复切片实测与最终全量门禁（20.99，flock 串行，
  `CARGO_BUILD_JOBS=2`，`SENTINEL_TEST_CLICKHOUSE=1 ... bash scripts/ci.sh rust
  web openapi replay clickhouse e2e geoip embed` 后同锁执行
  `cargo test -p sentinel --test behavior_detection -- --ignored
  --test-threads=1`，退出码 0，`[ci] all requested stages passed`）：rust
  fmt/clippy 通过；`cargo test --workspace` **1025 passed / 0 failed / 45
  ignored**（34 个测试二进制 + 2 个 doc-tests 共 36 个 `test result` 行；
  与历史文档 1031/42 的差异原因未查，以本次实测为准）；
  `cargo test -p sentinel --lib behavior` **58 passed**；
  `behavior_detection --ignored --test-threads=1` **11 passed / 0 failed**；
  web `pnpm install --frozen-lockfile`、eslint、`svelte-kit sync` 与
  `svelte-check`（0 errors / 0 warnings）通过，Vitest **89 个测试文件 / 1108 个
  用例**全部通过；openapi `contract up to date`；replay `[replay-smoke] OK
  alerts=4 errors=3 anomaly=2 anomaly8=3`；clickhouse 阶段
  `clickhouse_migrate` **7 passed**、`overview` **1 passed**、
  `watchlist_clickhouse` **3 passed**、`protocol_anomaly` **1 passed**；e2e
  **30 个 spec 文件 / 145 passed**（约 5.0 分钟，0 failed）；geoip 按 CI 默认
  skip（未提供 mmdb 环境变量）；embed WebUI 构建、release 构建（约 3m25s）与
  嵌入校验通过；`behavior_detection` 既有 4 个与 `settings-form-layout` 2 个
  E2E 用例包含在全量 145 passed 内。状态层与模型单测覆盖 >1000 键分块查询不
  截断、种子批量写入幂等与同批重复 key 合并、seed_timeout 边界无 panic、超长
  指纹回退 DN、域名控制字符拒绝与日志 key 截断转义，以及发现过滤/阈值/协议合并/
  旧 seen 键（含 proto 含 `|` 的旧键）兼容/映射地址归一；本次未改前端、设置项与
  OpenAPI。既有 `alerts_filters` 全量 ignored 中有 1 个与本功能无关的旧失败
  （`alert_list_enriches_triage_status_and_occurrence_counts`）仍不在本次行为检测
  改动范围内。DNS 隧道源范围收敛切片（2026-12-26）实测：`cargo fmt --all --
  --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；
  `cargo test --workspace` **1050 passed / 0 failed / 46 ignored**；
  `cargo test -p sentinel --lib behavior` **67 passed**；`behavior_detection` 的
  ignored 用例经 SSH 隧道连接 44.160 的 ClickHouse（独立 throwaway 库，跑后已
  清理、未触碰生产 `sentinel` 库）实测 **12 passed / 0 failed / 0 ignored**
  （含新增 `dns_tunnel_source_scope_excludes_public_sources_and_allows_manual_assets`），
  前端未改。本次误报过滤切片（2026-12-27，开发服务器 ch-dev 隔离目录 /
  `TestDatabaseGuard` 临时库 `sentinel_behavior_it_*`，已清理无残留、未触碰生产
  `sentinel` 库）：`cargo fmt --all -- --check`、`cargo clippy --workspace
  --all-targets -- -D warnings` 通过；`cargo test --workspace` **1069 passed / 0
  failed / 55 ignored**（36 个 `test result` 行）；`behavior_detection -- --ignored
  --test-threads=1` **21 passed**（含上述 9 个新增用例），`protocol_anomaly --
  --ignored` **1 passed**；`models.rs`/`queries.rs` 新增 beacon、DNS 门控与响应
  证据单测（beacon 二次收紧另增 `beacon_requires_scoped_sources_and_tcp_responses`
  与 SQL scope/绑定单测；三次小修新增 `beacon_tcp_counts_unique_source_ports_not_flow_slices`
  ignored 用例；scan 修复新增 `scan_analysis_is_not_truncated_at_shared_100_cap`、
  `scan_sql_keeps_five_binds_and_uses_the_scan_specific_limit` 与 `state.rs`
  活跃冷却读取单测），`anomaly.rs` 新增 9 个解析器诊断/独立去重表单测。前端未改。
- **影响**：默认关闭的部署完全不受影响；启用后在高流量/大内网环境可能因查询与
  候选上限漏掉长尾、产生启发式误报，并增加 ClickHouse 查询与 SQLite 写入负载；
  大规模部署需要调整阈值/回看窗口/模型开关并观察日志与告警噪声。
- **规避**：先在小回看窗口与目标模型开关下试运行，按误报调整阈值/冷却/扫描窗口；
  大流量场景缩短 `lookback_secs`、增大 `query_timeout_ms` 或只启用需要的模型；
  对已确认的白名单资产/服务使用现有抑制规则（按 category/tag/signature/src_ip/
  dst_ip/cidr/port/domain）；行为告警无 PCAP 时可结合原始流/事件表排障；需要
  额外资产规模时评估批量 upsert 或清理策略。
- **后续阶段**：可评估批量状态 upsert、查询结果流式/分页或使用 `flows_1m`
  预聚合、可配置的单模型签名/白名单、手动单轮执行与运行计数指标；非当前发布
  阻塞项。

### 4.12 被动资产测绘与设备画像（限制）

- **现状**：`/api/v1/passive/{hosts,hosts/{ip}/profile,domains,urls,certificates,services}`
  在查询时实时只读聚合既有 `flows`/`dns`/`http`/`tls`/`alerts` 与 SQLite
  `assets`/`alert_state`，不新增探针、不新增表或迁移、不写资产表，也不做主动扫描
  或自动注册资产；被动发现本身不自动登记追踪清单（人工维护的关注目标清单见 §4.13）。
  本轮刻意接受的边界：
  - **实时聚合非持久化**：没有聚合表、物化视图或跨请求缓存，每次列表/画像请求都
    扫描原始表并按窗口聚合；首末见时间受所选窗口与原始保留期限制（flows 14 天、
    DNS/HTTP/TLS 90 天、告警 180 天）。列表窗口默认 7 天、最大 30 天，画像窗口
    默认 7 天、最大 90 天；大窗口或高并发查询可能返回 503，受每条查询
    `max_execution_time ≤8s`、`max_threads = 2`、`max_result_rows = 10000`、
    请求外层总超时（数据存储操作超时配置）与画像在途查询并发
    ≤4 保护；建议优先使用默认 7 天窗口。接口超时/数据存储不可用统一映射 503
    （固定错误码 `unavailable`，中文界面提示服务不可用，不返回内部细节）。
  - **截断与采样上限**：主机画像对服务与端口 50、关联域名 50、HTTP 样本 20、
    TLS 分组 20、规则来源 20、高频规则签名 10、最近告警 20 截断；服务列表只有
    单页（`limit` 最大 200）并以 `truncated` 标记，不提供游标分页。处置状态统计
    只采样窗口内最新 5000 条告警的 `alert_id` 并去重后结合 `alert_state` 计数，
    超过时返回 `triage_truncated=true` 并在界面提示；告警表存在重复 `alert_id`
    行时，四态 `by_status` 之和可能小于告警总数。各列表/画像的 `truncated` 标记
    与界面截断提示一一对应，但被截断的数据不会出现在当前响应中。
  - **自环与流量口径**：主机列表按 `src_ip` 与 `dest_ip` 两分支 UNION，自环
    （`src_ip = dest_ip`）只计入一次；主机画像的 `as_source_flows` 计入自环、
    `as_destination_flows` 排除自环，因此 `as_source_flows + as_destination_flows
    = flows`。字节/数据包为双向合计（`bytes_toserver + bytes_toclient` /
    `packets_toserver + packets_toclient`）；服务分组的角色按 `src_ip` 是否命中
    该主机判定（自环归为来源/外联）。
  - **地理信息**：画像优先读取共享 `GeoIpStore`，可返回国家、城市（本地库内英文名，
    仅画像返回、不落告警表）、ASN 与组织；无库或查不到时回退窗口内告警已存的
    `country`/`asn`/`org` 列（无城市）；仍无则返回 `source="none"`、
    `available=false`，界面显示“地理位置数据不可用”。内网地址没有地理信息，界面
    显示“内网地址，无地理位置信息”。GeoIP 库文件缺失/损坏时降级为空，不阻塞启动；
    GeoIP 在监听前加载，目录较大时会延迟启动（consumer/behavior/API 共用同一
    store，已消除行为检测重复加载；`peek` 只读查询不增加富化错误计数）。画像
    地理回退只查窗口内告警，窗口外或没有告警地理列的 IP 会显示无数据。
  - **DNS 解析反向关联**：画像的 DNS 应答归属用 `has(answers, '<display_ip>')`
    精确字符串匹配，IPv6 文本表示差异（大小写、零压缩形式等）可能导致漏匹配；
    只在所选窗口内的 `dns` 表查询，未覆盖自动化测试。
  - **证书**：证书列表按非空 `fingerprint` 聚合，subject/issuer/有效期/SNI 取窗口
    内最新一次观测（`argMax`）；TLS 表没有证书序列号字段，界面不展示序列号。
    无指纹（未观测到证书）的 TLS 连接不出现在证书列表，仅在域名统计与主机画像的
    TLS 分组中体现（分组键含 SNI/指纹/JA3/JA4）。画像 TLS 分组同样的字段也取
    窗口内最新观测，历史证书字段变化不会保留中间版本。
  - **原始观测字段不做品牌脱敏**：域名、URL、HTTP Host+URI、证书主题与颁发者、
    SNI、ASN 组织、地理组织等按数据原样展示，不做品牌脱敏（避免破坏观测数据）；
    签名与规则来源已通过中性映射（未知/空来源归为“其他规则”，告警签名保留中文
    优先与清洗后的英文原文）。若真实观测数据本身包含上游品牌词，界面会原样显示；
    去上游品牌扫描用例对此类动态观测字段需按设计预期理解。
  - **列表搜索与范围**：`q` 是显示 IP / 名称子串匹配（各类型分别匹配显示 IP、域
    名、host/uri、证书指纹/主题/颁发者/SNI、协议/应用协议），不是全文检索，最长
    128 字符。主机列表仅包含内网主机（RFC1918、`100.64/10`、IPv6 ULA 与链路
    本地，不含回环）；外部 IP 不列入清单，但可通过告警详情深链或直接访问画像页
    查询外部 IP 画像。URL 按 host+uri 聚合，方法与状态码取窗口内最近观测；域名
    列表由 DNS 查询、HTTP Host、TLS SNI 三源聚合。
  - **配置/错误小项**：主机画像外层总超时同时覆盖 SQLite 资产/处置状态读取与
    数据存储查询，统一映射 503；SQLite 极慢时也会得到“数据存储不可用”文案。
    参数错误（如非法 `cursor`/`days`/`limit`/`q`/`host`）返回 400 并在界面提供
    重置/重试；`services` 列表不支持游标分页。
- **测试基线说明**：隔离环境 `scripts/ci.sh rust web openapi e2e embed` 全部阶段
  通过（`[ci] all requested stages passed`）：`cargo fmt --all -- --check`、
  `cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test
  --workspace` **907 passed / 0 failed / 32 ignored**（33 个测试二进制）；
  web 的 install/lint/`svelte-kit sync`/`svelte-check` 与 Vitest 全部通过，
  Vitest **82 个测试文件 / 1032 个用例**；OpenAPI contract up to date；WebUI
  build、release build（约 6m07s）与嵌入检查通过。全量 E2E（真实 serve + 隔离
  测试库）**26 个 spec / 123 passed（0 skipped，约 4.1m）**，其中定向
  `passive-assets`/`assets`/`alert-detail-layout`/`no-upstream-names`/`responsive`
  **30 passed**，被动发现与主机画像截图 **7 张**。ignored 数据存储测试
  （`crates/sentinel/tests/passive_assets.rs` 等，隔离随机/固定测试库，主库未
  触碰）通过：`passive_assets` **2 passed**、`behavior_detection` **3 passed**、
  `assets` **1 passed**、`clickhouse_migrate` **6 passed**、`overview` **1 passed**。
- **影响**：不改变手工资产、告警富化、告警查询与行为检测语义；高流量或大时间窗下
  被动列表/画像查询成本随原始表扫描量增长，可能变慢或返回 503；截断/采样与实时
  口径让结果不是精确全量清单；无聚合表/缓存意味着重复访问不会加速。外部 IP 与
  原始观测字段的品牌词按设计可见。
- **规避**：优先使用默认 7 天窗口，按需放大但不超列表 30 天/画像 90 天；缩小
  `q`、按 `sensor_id`/协议/端口筛选或减少并发；需要精确全量时结合流量/事件页与
  原始告警页核对；遇到 503 稍后重试或缩小窗口；内网/无库环境的地理缺失属预期，
  可部署合法本地地理位置库改善画像；IPv6 DNS 反向关联不命中时可从 DNS 事件页
  按域名查询核对。
- **后续阶段**：评估聚合表/物化视图或短 TTL 查询缓存、可配置窗口与并发上限、
  DNS 应答规范化后匹配（覆盖 IPv6 文本表示差异）、证书序列号等字段扩展（需原始
  解析与表结构变更）、观测字段与品牌去痕策略的明确边界；均非当前发布阻塞项。

### 4.13 追踪清单（watchlist）限制（限制）

- **现状**：SQLite 迁移 `0009_watchlist.sql` 新增 `watchlist_groups`/`watchlist_targets`
  维护人工登记的 IP/网段/端口/域名关注目标与分组（目标上限 1000、分组 100），
  `/api/v1/watchlist/*` 提供列表/增删改/命中详情/分组/导入导出，前端 `/tracking`
  （导航第 7 项（共 9 项））提供筛选、统计窗口 7/14/30、卡片/表格、新建编辑删除、
  分组管理、导入导出与详情抽屉（窗口 7/14/30/90、被动摘要与快捷链接）；命中统计在
  查询时实时聚合 ClickHouse，不新增 ClickHouse 表/迁移或聚合缓存。本轮刻意接受的
  边界：
  - **域名目标不关联告警**：告警表没有域名字段，域名目标只匹配 `dns.query`/`tls.sni`/
    `http.hostname` 自身与子域名，`alerts_status` 为 `unsupported`，列表/详情的告警
    列为“不适用”且不提供告警快捷链接；需要告警关联时请对相关 IP/网段/端口登记目标
    或改用告警页 `cidr` 筛选。
  - **保留期与窗口**：时间窗为 `[now-days, now]`；`alerts` 保留 180 天、`flows` 保留
    14 天、`dns`/`tls`/`http` 保留 90 天，超过保留期的数据不可查。`flows` 仅 14 天
    会使长窗口（15/30/90 天）的流量统计缺失较早数据，IP/网段/端口目标的流量命中
    与长时段趋势因此不完整；域名目标走 dns/tls/http 90 天。列表 `days` 1..30
    （默认 7，UI 7/14/30），详情 `days` 1..90（默认 7，UI 7/14/30/90）。
  - **实时聚合无缓存/无后台刷新与查询成本**：没有聚合表、物化视图、跨请求缓存或
    后台刷新，每次列表/详情都扫描原始表并按窗口聚合；重复访问不会加速。所有
    ClickHouse 查询带时间窗与固定 `LIMIT`、共享 `SETTINGS max_execution_time<=8`/
    `max_threads=2`/`max_result_rows=10000`、请求级总预算（`storage.clickhouse.operation_timeout_ms`）
    和并发信号量 ≤4；分块聚合上限 ip/port 200、cidr/domain 64，CIDR 预先按数值区间
    预过滤；域名/网段匹配依赖 `toDate(ts)` 分区裁剪，窗口越大或目标越多成本越高。
    降级语义：列表查询失败/超时仍返回 200 并给出 `stats_status`（`ok`/`partial`/
    `unavailable`），界面显示“正常/部分不可用/命中统计暂不可用”；选择非“全部”的
    `match` 筛选时按每批 200 个目标扫描直到 SQL 耗尽或 lookahead 确认下一匹配
    （不设 1000 行硬上限），共享请求总预算，所需指标不可用或预算耗尽返回 503
    `unavailable` 并提示无法按命中筛选；详情 `/hits` 失败仍返回 200，告警/流量小节
    各自 `unavailable`，页面显示该小节“暂不可用”。高并发、大窗口或大目标集下可能
    变慢或降级，建议优先使用默认 7 天窗口并减少并发。
  - **样本与分布截断**：详情最近告警/流量样本各最多 10 条（`LIMIT 11` 判断
    `recent_truncated`）；按处置状态分布对窗口内最新 5000 个 `alert_id` 采样
    （`LIMIT 5001` 判断 `status_truncated`），与总告警数不一定精确一致（告警表若
    存在重复 `alert_id` 行也可能不一致）；按严重级别分布只返回观测到的级别。界面
    在对应位置显示截断提示，被截断数据不会出现在当前响应中。
  - **导出上限与 CSV 公式注入**：`GET /api/v1/watchlist/export` 最多返回 1000 条
    （与目标总数上限相同），超限时截断并只记 warn 日志，响应本身不携带截断标记，
    界面无法提示被省略的行；“当前筛选”不含命中筛选与统计窗口。导出 CSV 字段只做
    RFC 4180 引号转义，**未做公式注入转义**：值以 `=`、`+`、`-`、`@` 开头时可能被
    表格软件当作公式执行，请用纯文本编辑器打开或在表格软件中禁用公式自动计算；
    导出内容含原始名称/备注/标签，分享前请确认敏感信息。
  - **导入写锁与 SQLite busy 映射**：非 dry-run 导入的解析/校验在 `BEGIN IMMEDIATE`
    写事务内执行，会持有 SQLite 写锁；高并发导入可能在 `busy_timeout` 5s 后返回 503
    `unavailable`。SQLite 的 busy/locked/`PoolTimedOut` 已统一映射为 503（不挂起请求），
    建议先 `dry_run` 校验、拆分批次并避免并发导入。
  - **开关式接口 schema 未统一**：OpenAPI 中 watchlist schema 的 nullable/required
    未完全一致：写接口的可选/可空字段（如创建/更新的 `name`、`note`、`group_id`、
    `tags`、`priority`、`enabled`，更新的全量替换语义，分组更新的省略保留语义）
    未统一为固定风格，前端/生成类型把始终输出的 null 字段当作可选；调用方应以服务端
    校验与各端点说明为准，区分“省略重置默认”与“省略保留原值”，不要依赖统一的可空
    schema 推断。
  - **`/alerts` 与 `/flows` 的 `cidr` 仅限这两个列表端点**：裸 IP 按 `/32`（IPv6 为
    `/128`），拒绝 `/0` 与非法值，匹配源或目的 IP 落在区间内且与其他筛选 AND；
    `/alerts/timeseries`、`/alerts/groups`、`/dashboard` 不接受该参数（前端也不暴露
    输入控件，只显示 URL/链接传入时的可清除 chip 或在追踪抽屉跳转时带上）。
  - **导入格式限制与行号规则**：内容 ≤256 KiB、数据行 ≤500；CSV 表头必须包含
    `target_type` 与 `value`（完整列 `target_type,value,name,note,group,tags,priority,enabled`），
    tag 用 `;` 分隔且 tag 内禁止 `;` 与控制字符；CSV 数据行号从 2 起（空行跳过）、
    JSON 行号从 1 起；JSON 接受数组或带 `targets[]` 的对象，导出包为
    `{version, exported_at, targets[]}`。重复行计入 `skipped` 并在 `issues` 带
    `duplicate_existing`/`duplicate_in_file`；错误码 `invalid_type`/`invalid_value`/
    `invalid_name`/`invalid_note`/`invalid_priority`/`invalid_enabled`/`invalid_tags`/
    `invalid_group`/`group_not_found`/`limit_exceeded`；`dry_run=true` 不写入也不写
    审计；导入为单事务，但失败行的跳过与成功行写入同时发生，不是全有或全无。
  - **其他校验与并发测试**：CSV tag 禁 `;` 与控制字符、name 禁控制字符/换行、note 禁
    NUL、group description 禁 NUL；并发测试默认 `current_thread` 协作式（配合文件库
    多连接 + barrier + 保守断言）。
- **测试基线说明**：全量门禁 `CARGO_BUILD_JOBS=2 SENTINEL_TEST_CLICKHOUSE=1 bash scripts/ci.sh rust web openapi e2e embed` 串行通过（约 23 分钟，退出码 0）：
  - rust：fmt/clippy 通过；`cargo test --workspace` **963 passed / 0 failed / 37 ignored**
    （含 doc-tests；`src/lib.rs` 701 passed / 3 ignored、`tests/watchlist.rs` 14 passed、
    `tests/watchlist_clickhouse.rs` 非 ignored 1 passed / 3 ignored、
    `tests/api_surface.rs` 12 passed / 1 ignored、`tests/signature_labels.rs` 18 passed）。
  - 隔离 ClickHouse：定向执行 `cargo test -p sentinel --test watchlist_clickhouse -- --ignored`
    **3 passed**（含 `match_scan_cursor_boundaries_against_clickhouse`、5000+ 状态采样
    截断等）；`watchlist_clickhouse` 已加入 `scripts/ci.sh clickhouse` stage。
  - web：eslint 通过、svelte-check 0 errors / 0 warnings、Vitest **87 个测试文件 /
    1078 个用例**全部通过。
  - openapi：`openapi-check.sh` 输出 `contract up to date`。
  - e2e：**29 个 spec 文件 / 139 个用例全部通过**（0 failed、0 skipped，1 worker，
    约 4.8 分钟）；`tracking.spec.ts` 含 10 个常规用例 + 1 个受
    `SENTINEL_TRACKING_SHOTS_DIR` 控制的截图用例（带该 env 定向运行为 11 passed）。
  - embed：WebUI 生产构建 + release 构建通过，embedded 校验通过（无 `NO_WEB_BUILD`
    占位）。不包含真实宿主机或生产数据验证。
- **影响**：不改变既有告警/流量/事件查询与写入链路；但追踪清单查询会占用 ClickHouse
  查询资源，大窗口/多目标/高并发下可能变慢或降级；导入写事务会持有 SQLite 写锁；
  域名目标无告警命中属设计边界。
- **规避**：优先使用默认 7 天窗口，按需放大但不超列表 30 天/详情 90 天；减少并发
  或缩小匹配范围；域名目标改看流量命中或事件页精确域名查询；长窗口流量缺失时可
  结合流量/事件原始页核对；导出内容用纯文本编辑器打开并注意公式注入；需要大批量
  导入时拆分到 ≤256 KiB/≤500 行并先 `dry_run` 校验，注意已有目标计数上限 1000。
- **后续阶段**：评估聚合表/物化视图或短 TTL 缓存、可配置窗口/并发/分块上限、域名
  与告警的关联字段（需事件解析与表结构变更）、CSV 公式注入转义/导出截断标记、统一
  写接口可空/必填 schema；均非当前发布阻塞项。

### 4.14 协议异常接入（Suricata anomaly）限制（限制）

- **现状**：`EventType`/`rule_source` 新增 `protocol_anomaly`，Suricata EVE
  `anomaly` 事件经 consumer 的 `AnomalyGate`（`[anomaly]` 7 项，默认仅启用
  `applayer`、`decode`/`stream` 默认关闭、默认忽略 8 项高噪声应用层事件、
  去重 300 秒、每分钟上限 20 条，需重启生效）过滤/去重/限速后映射为 `alerts`
  告警（固定 SID 9200001–9200099、87 条已知事件
  中文映射 + 4 个兜底 SID、severity 仅 3/4（解析器诊断固定 4 且追加 `解析器诊断`
  标签，按事件+无序 `/16` 网段对聚合至少 6 小时、`raw` 只保留首条）、`raw` 保留
  原始 EVE 整行）；replay
  （含 `--mode suricata` 内嵌 `replay.yaml` 显式开启 decode/stream/applayer
  anomaly）也把 anomaly 写入 `alerts`（不套实时 gate），前端抽屉展示「协议异常
  证据」区块，无新表或迁移。本轮刻意接受的边界：
  - **无五元组与 `flow_id=0`**：decode/stream 包级异常通常没有 `flow_id`/五元组/
    协议，告警行按 `flow_id=0`、全零地址（接口/序列化仍为 `::`）、端口 0、空
    `proto`/`app_proto` 保存；界面统一把未指定地址（`::`、`0.0.0.0`、
    `::ffff:0.0.0.0`、全零 IPv6、空串）显示为「—」（源/目的均未指定时端点整体
    单个「—」，单侧未指定显示单侧「—」），协议为空显示「—」；Geo 区块显示「—」/
    无可用地理信息且不渲染 IP 画像链接。这类告警不进入同流关联、`/timeline` 与
    PCAP 提取/下载（返回空），也不参与同源/同目标/同五元组关联的互相串联（真实
    IP 的 `flow_id=0` 行为告警仍可同源/同目的关联）；仍参与列表、事件类型/严重
    级别等筛选、分组（空 `proto` 组可展开、分页与整组处置）、处置、导出与抑制。
    API 既有筛选字段仍接受 `::`、`0.0.0.0`、端口 0 等值，界面通常无需使用。
  - **真实流量噪声与默认收紧**：Sentinel 44.160 启用 #47 后 8 分钟 480 条全部
    applayer 告警打满原 `max_alerts_per_minute=60`，Top 子类型
    `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 273 条、
    `RESPONSE_HEADER_REPETITION` 58 条、`WRONG_DIRECTION_FIRST_DATA` 54 条、
    `UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 41 条（Top 4 共 426/480）；decode/stream
    关闭时约 12.3 万条计入 `anomaly_filtered_total`。44.160 实际 raw
    `anomaly.event` 名为大写带 `APPLAYER_` 前缀的原名；applied v7 配置只忽略
    `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 与
    `APPLAYER_WRONG_DIRECTION_FIRST_DATA` 两项、`max_alerts_per_minute=15`、
    decode/stream=false 后，protocol_anomaly 从 60 条/分钟降到约 14 条/分钟，8 分钟
    窗口残余 proto_parser 类仍有 `RESPONSE_HEADER_REPETITION` 32 条、
    `UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 31 条、`INVALID_GAP` 16 条等。默认因此
    收紧为只收 applayer、忽略 Top 4 的带/不带 `APPLAYER_` 前缀写法（共 8 项，
    不带前缀条目为兼容旧写法/其它形式保留，当前现场 raw 直接命中带前缀条目；按
    EVE `anomaly.event` trim + ASCII 大小写不敏感 + 点/下划线归一化匹配，`applayer.`
    前缀不去掉，带与不带前缀互不等价；仅有 `code` 无 `event` 的 unknown 无法忽略）、
    `max_alerts_per_minute=20`（默认 8 项忽略 Top 4 后，残余约为原始非 Top 4 的
    54 条/8 分钟，即约 6.7 条/分钟，含 `INVALID_GAP` 等，经 300 秒去重后更低；
    留约 3 倍余量；`15` 可作为更保守的现场调优值，即部署 applied v7 实测值）；
    `dedupe_window_secs` 维持 300（key 已含 flow/五元组/事件，刷屏主因是子类型多
    而非同键重复，延长窗口收益小且无五元组时可能压掉不同主机同事件）。默认 8 项
    只忽略 Top 4 高噪声低价值的应用层解析/一致性事件；`INVALID_GAP`、
    `APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS`（双向协议不匹配）、
    `APPLAYER_PROTO_DETECTION_FAILED`、`APPLAYER_UNEXPECTED_PROTOCOL`、
    `APPLAYER_NO_TLS_AFTER_STARTTLS` 等解析错误/协议不一致类保留可见
    （`INVALID_GAP` 不在 87 条已知映射表内，走兜底签名，默认 ignore 不命中它）。
    忽略在去重/限速之前，被忽略事件不占额度、不落库，仅计入
    `anomaly_filtered_total`；`unknown` 类型不受三个类型开关过滤，仍按兜底
    SID 9200094 落库。默认只影响缺省/未覆盖配置，已有 `sentinel.toml` 显式值不变；
    `KNOWN_EVENTS` 87 条未改。
  - **应用层解析器诊断聚合（本次修复）**：`type=applayer` 且 `layer` 归一化为
    `parser`/`proto_parser`/`proto_detect` 的事件视为解析器诊断，severity 固定 4
    （覆盖已知表）、tags 追加 `解析器诊断`；去重键为 `sensor_id` + 规范化事件名
    （剥离可选 `APPLAYER_` 前缀）+ `type` + `layer` + `app_proto` + `proto` +
    无序 IP `/16` 网段对（IPv4-mapped 还原 IPv4；原生 IPv6 用完整地址不跨主机
    合并；无 IP 时仍用诊断作用域空桶键，事件名等身份字段仍参与，不回退旧五元组/
    流键；仅一侧缺失时用单侧网段），不含 `flow_id`/端口/方向。窗口取
    `dedupe_window_secs` 与 21600s 的较大值，配置 0 时诊断去重同样禁用；非诊断
    事件保持原 key 与配置窗口。聚合命中复用 `anomaly_deduped_total`；告警 `raw`
    只保留窗口内首条、无折叠计数列；副作用是同传感器同 `/16` 网段对的不同服务/
    主机可能被合并成一条告警，排障需查 `/api/v1/sensor` 计数与原始 EVE，而不期望
    窗口内留全量后续事件。未新增配置键，旧显式配置快照（如 44.160 v9）自动生效。
  - **去重/限速状态在内存**：固定窗口去重（默认 300s，0 关闭；诊断事件窗口取
    21600s 与配置的较大值）与 60 秒固定窗口限速（默认 20 条/分钟，0 不限）的
    状态只存在进程内，`serve` 重启后清空、多实例之间不共享；去重表拆为两个
    独立有界表（非诊断与诊断各上限 `MAX_DEDUPE_ENTRIES = 50,000` 条，合计最多
    100,000 条），两表各自按自身固定窗口清理过期项，满时淘汰该表最旧条目，
    极端流量下新事件可能提前淘汰旧键；窗口是固定窗口而非滑动窗口，窗口重置时
    可能出现短时突发。被限速事件不写去重表；超过上限/被去重/被过滤的事件直接
    丢弃，不做合并计数（只在 `/api/v1/sensor` 的 `ingest` 计数中体现）。
  - **队列满与优先级**：协议异常告警用 `try_send` 入队以避免阻塞规则告警；队列满
    时丢弃并计 `anomaly_pressure_dropped_total`，不落 spool。`alerts_total` 与
    `anomaly_alerts_total` 在尝试入队时已计数，因此包含随后被压力丢弃的告警。
  - **Replay 不受 `[anomaly]` 约束**：`sentinel pcap replay` 不套实时开关、忽略
    列表、去重与限速，但仍应用内置自身告警过滤（本机源且非 `to_server` 的 anomaly
    在 CLI Sink 写入前丢弃），输入中的其余 anomaly 均保留；`--mode suricata` 的内嵌
    配置 `crates/sentinel/assets/replay.yaml` 已显式开启 `anomaly` 的 `decode`/
    `stream`/`applayer`，EVE 与 Suricata 模式都会入库未被内置自身告警过滤丢弃的
    anomaly。摘要 `alerts=` 仍只统计 `alert` 事件（anomaly 单独在 `anomaly=<n>`，
    `skipped` 仅含 `stats` 与 `unknown`；摘要按解析事件计数，含被过滤事件）；离线
    回放与实时入库的告警数量/去重结果可能不同。
  - **事件名映射需随 Suricata 版本维护**：内置 87 条已知事件映射表；未收录事件只能
    以中文前缀 + 清洗后原始事件名（如 `协议异常：解码未归类事件（<事件名>）`、
    `协议异常：应用层解析异常（<事件名>）`、`协议异常：未知异常事件（<事件名>）`，
    事件名 ≤80 字符）兜底，或仅 `协议异常：未知异常代码 <code>`；不同版本新增/改名的事件
    会落入兜底 SID（9200091–9200094），需要更新 `crates/sentinel/src/anomaly.rs`
    的映射表才能得到精确中文签名；签名 id 变化可能影响依赖固定 SID 的告警筛选/
    抑制规则。
  - **体积最坏估算与告警列表压力**：默认限速 20 条/分钟最坏为 28,800 条/天（原
    60 条/分钟为 86,400 条/天；按平均 `raw` 约 0.4–0.8 KB 估算约 11–23 MB/天未
    压缩；ClickHouse 压缩后通常约 1–5 MB/天，180 天 TTL 最坏约 0.3–1 GB 量级；
    均为估算，实际取决于流量与事件分布）。默认 8 项忽略 Top 4 后，残余约为
    原始非 Top 4 的 54 条/8 分钟（约 6.7 条/分钟，含 `INVALID_GAP` 等，经 300 秒
    去重后更低）；默认上限 20 留约 3 倍余量，`15` 为更保守的现场调优值（applied
    v7 实测只忽略 2 项 + 上限 15 时仍约 14 条/分钟），但高噪声/畸形流量下最坏
    情况仍可能产生大量告警行并影响告警列表、分组与查询；可继续调低
    `max_alerts_per_minute`、在 `ignore_events` 中忽略高频事件，或在 `[anomaly]`
    与 Suricata 模板关闭 `decode`/`stream` 类型。
  - **Suricata 8 模板与生产同步**：Suricata 8 的 EVE `anomaly` 默认只启用
    `applayer`；仓库两个模板仍显式开启 `decode`/`stream`/`applayer`（本次默认收紧
    不改模板与 `replay.yaml`），但本切片未改生产主机配置。Sentinel 侧默认只收
    `applayer`，模板输出的 decode/stream 异常会被 gate 过滤并计入
    `anomaly_filtered_total`；要接收需打开 `[anomaly]` 对应开关并重启
    `serve`。部署时需按模板重新渲染主机配置（`sentinel capture render`）或核对
    `suricata --dump-config` 的 `anomaly.types`；未同步前主机只会上报
    `applayer` 异常，decode/stream 告警不会出现。模板把某类型设为 `no` 后
    Suricata 不再写该类型 EVE，可用于减少输出带宽（是否改模板由现场决定）；
    Sentinel 侧 `[anomaly]` 开关只过滤已收到的事件。
  - **证据展示截断与缺失默认值**：抽屉「协议异常证据」中异常类型缺失显示「未知」、
    事件标识缺失显示「—」，触发层级/应用协议/错误码/描述缺失时省略；触发层级/
    事件标识/应用协议/描述超过 256 字符会截断并加「…」（错误码不截断，完整内容在
    「详情」页签的原始告警记录 raw 中查看）；字段清洗控制/双向控制与零宽格式字符，
    并移除上游品牌变体。
  - **事件映射与其他筛选现状**：`event_type_map` 已支持 `protocol_anomaly`，但协议
    异常告警不经过规则分类映射，自定义映射不会改变其 `event_type`；既有告警筛选
    `q` 仍不检索签名文本、也没有 `rule_source` 筛选参数（沿用既有已知限制，均未
    在本次扩展），`protocol_anomaly` 与 `behavior`/`remote_access` 一样在图表事件
    类型色板走确定性 hash 回退色，可能与其他类型同色（文本/图例仍按类型区分）。
- **影响**：不改变规则告警、流量/事件入库与既有查询语义，无 schema/迁移变更；但
  无五元组告警的关联/取证能力受限，实时去重/限速状态不跨重启/实例，replay 与
  live 结果可能不同，最坏流量下告警量受上限约束但仍可能较大，且未同步 Suricata
  模板时缺少 decode/stream 异常。
- **规避**：按实际噪声调整 `max_alerts_per_minute`、`dedupe_window_secs` 与
  `ignore_events`，或在 `[anomaly]`/模板关闭不需要的层；用 `/api/v1/sensor` 的
  5 个 `anomaly_*` 计数观察过滤/去重/限速/丢弃分布；需关联五元组时使用带五元组的
  应用层异常或其他事件表；升级 Suricata 后核对 `suricata --dump-config` 的
  `anomaly.types` 并安排模板重新渲染；高噪声环境先小范围观察再开启全层；升级
  本默认收紧版本后如仍需原行为，应在 `sentinel.toml` 的 `[anomaly]` 显式写回
  `decode_enabled = true`、`stream_enabled = true`、`ignore_events = []`、
  `max_alerts_per_minute = 60`（逐字段覆盖默认值）。
- **测试基线说明（2026-12-25 默认值收紧切片，本机实测；rebase 到 `origin/main`
  合入 #49 规则重载超时后）**：`cargo fmt --all --
  --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；
  `cargo test --workspace` **1041 passed / 0 failed / 45 ignored**（34 个测试二进制
  + 2 个 doc-tests 共 36 个 `test result` 行；sentinel lib 769 passed / 3 ignored，
  含 #49 的 13 个新测试与本切片新增 3 个 anomaly gate 默认值单测）；web `pnpm -C web lint`、`svelte-kit
  sync`、`svelte-check`（0 errors / 0 warnings）通过，Vitest **89 个测试文件 /
  1109 个用例**全部通过（含 #49 新增 1 个前端断言）；`bash scripts/openapi-check.sh` contract up to date。
  E2E 与 ClickHouse ignored 测试因本机无 docker 未运行（交 CI），E2E 默认值期望
  已更新至 `protocol-anomaly.spec.ts`。
- **测试基线说明（2026-12-27 解析器诊断降噪与行为检测误报过滤切片，开发服务器
  实测）**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets
  -- -D warnings` 通过；`cargo test --workspace` **1069 passed / 0 failed / 55
  ignored**（36 个 `test result` 行，含 beacon 二次/三次收紧与 scan 修复新增单测与 ignored 用例）；
  `crates/sentinel/tests/protocol_anomaly.rs`
  适配 `解析器诊断` tags 断言，`anomaly.rs` 新增 9 个单测（severity/tag、/16
  聚合键、事件名前缀、6h 窗口与 0 禁用、缺/单侧/无 IP、非诊断五元组短窗口、两表
  独立清理上限、`layer=parser`、ignore/限速顺序）；ClickHouse ignored 在 ch-dev
  上用 `TestDatabaseGuard` 临时库 `sentinel_behavior_it_*` 实测：
  `behavior_detection -- --ignored --test-threads=1` **21 passed**、
  `protocol_anomaly -- --ignored` **1 passed**，临时库已清理、未触碰生产
  `sentinel` 库。前端未改。
- **后续阶段**：评估把去重/限速状态持久化或跨实例共享、滑动窗口限速、按事件/层
  同步导入 Suricata 事件名映射、可选的协议异常聚合/汇总视图、无五元组告警在界面
  与关联查询上的专用展示，以及告警签名全文检索/`rule_source` 筛选；均非当前发布
  阻塞项。

### 4.15 告警详情 AI 研判限制（限制）

- **现状**：告警详情抽屉的 AI 研判（SQLite 迁移 0010 `alert_ai_messages`，默认关闭，
  `ai.*` apply 后热生效）按需调用管理员配置的 OpenAI 兼容模型服务；结论写入线程但
  不自动修改 `alert_state`/处置状态，无每日配额。线程按告警共享并持久化（verdict 行的
  `context_json` 随 `GET /ai` 的 `messages` 返回，刷新/重新打开抽屉仍可恢复上下文）；
  `available=false`（未启用或缺少 `base_url`/`model`）时前端按设计不渲染历史内容，
  仅管理员显示未配置提示，历史行仍保留在 SQLite。此前（PR #60 解析修复）定向验证：
  后端 ai 单测 **47 passed**、`ai_analysis` **12 passed**、`openapi check` 通过；
  Vitest **1193 passed**（`ai.test.ts` **40 passed**）；Playwright `alert-ai` +
  `settings-form-layout` **11 passed**。加入回包/失陷上下文轮次（未改前端、未复跑前端
  测试）定向验证：后端 ai 单测 **52 passed**、`ai_analysis` **14 passed**、全量
  `cargo test --workspace` 通过；`alert_payload_flow_timeline` 真实 ClickHouse ignored
  用例 **1 passed**。本次（证据上限提升、related_alerts 与 timeline，并同步抽屉加宽
  `max-w-[min(94vw,680px)]`；审查修复 B1–B3 与 S1–S5）验证：`cargo fmt --all
  -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；全量
  `cargo test --workspace` **1189 passed / 0 failed / 62 ignored**（39 个 `test result`
  行，含 doc-tests，其中 sentinel lib 895 passed / 3 ignored）；真实 ClickHouse ignored
  `alert_payload_flow_timeline` **1 passed**；前端 `bash scripts/ci.sh web` 通过
  （lint、svelte-kit sync、svelte-check 0 errors / 0 warnings、Vitest **95 个测试
  文件 / 1211 个用例**），`pnpm -C web build` 通过；Playwright
  `alert-detail-layout.spec.ts` **12 passed**（含 1440/720/320 双主题无横向溢出与
  按 `min(94vw,680px)` 的抽屉宽度断言（±2px））。
- **限制**：
  - `related.counts` 是 `/related` 返回的组内行数（每组查询上限 200），`truncated=true`
    时可能小于真实总数而非精确全局计数；`signature_history` 查询失败时返回 null。
  - OpenAI 兼容差异：仅 `POST {base_url}/chat/completions` + `max_tokens`/`stream`，
    不传 `temperature`/`response_format`/tool calling；非流式取
    `choices[0].message.content` 与可选 `finish_reason`（`choices[0].message` 可
    缺省、`content` 可为 `null`/缺省并视为空串，仍保留 `finish_reason`；其值 trim +
    ASCII 小写归一，如 `" LENGTH "`→`length`），SSE 只取 `delta.content` / `[DONE]`；
    仅响应体不是合法 OpenAI JSON 结构（缺/空 `choices`、`content` 非字符串、SSE
    格式不符）才报协议错误。不保证兼容所有供应商扩展；`base_url` 需自行包含 `/v1`
    （服务端仅校验绝对 `http(s)` URL、禁止 userinfo/query/fragment，不强制路径）；
    不跟随 HTTP 重定向；`max_output_tokens * 8` 字符上限是近似保护，不是精确 token
    计量。
  - 首判解析容错仍是有界最小兼容：保留 256 KiB 扫描窗口、常规正向扫描最多 16 个
    候选 `{`、要求完整闭合 JSON 对象；成对 `<think>…</think>` 在 256 KiB 窗口内用
    嵌套深度状态机线性处理**全部**成对块并跳过（不设固定块数上限；标签 ASCII 大小写
    不敏感、允许标签内空白如 `</think >`）；think 标签扫描维护 `{`/`[` 容器栈与
    字符串/转义状态，只把容器内 `"` 当 JSON 字符串，字符串内 `<think>`/`</think>`
    不参与 think 深度/范围，未转义换行退出字符串状态，think 边界重置；仅移除字符串外
    紧邻 `}`/`]` 的尾逗号（含转义引号场景），不接受注释、单引号或其它宽松 JSON
    （不做宽松修复）；不映射中文 `verdict`；`verdict` 允许空白/ASCII 大小写、
    `confidence` 允许数字字符串（非法按 0，四舍五入 clamp 0..=100）；超出窗口/候选数
    或非严格 JSON 仍为 `parsed=null`。服务端字段上限保留摘要 ≤1000、理由 ≤8×500、
    建议动作 ≤1000、缺失证据 ≤8×500（提示词已要求更短的摘要/建议 ≤300 字、
    理由/缺失证据 ≤5×200 字）。
  - 未闭合 `<think>` 的启发式边界：后端改用单次线性栈匹配 `{`/`}`，只保留最后 16 个
    闭合候选对象并从后往前解析；仅在对象栈非空时处理字符串状态，首个 `{` 前 prose
    未配对引号不影响 JSON 扫描，仍跟踪转义引号/字符串内花括号/嵌套/多个对象；单遍
    线性、256 KiB 窗口不变。通常可跳过 think 内草稿并优先采用后续有效 verdict（大量
    `{` 不会耗尽正向候选）；但若未闭合 think 后只有一个草稿 verdict 且没有后续答案
    JSON，文本上无法区分草稿与最终答案，仍可能采用该唯一对象。仅含成对 think 草稿
    没有后续 JSON 时仍为未解析。
  - 非流式首判仅在 `parsed=None` 且上游 `finish_reason=length`（含
    `message.content:null` 或省略 `message`）时返回明确 503（“模型输出达到上限被截断，
    请管理员调高 ai.max_output_tokens 后重试”）并**不写 verdict 行/不落原文**；
    `finish_reason=content_filter` 同样返回明确 503（内容安全策略拦截）且不落库，
    `content:null`/缺 message 仍可触发对应错误。解析成功时即使
    `finish_reason=length` 仍保存已解析结果；其它普通解析失败（含 `finish_reason`
    缺省）仍返回 200 并保存 raw + `parsed=null` 供前端未结构化展示。**SSE 追问流
    暂不解析/检查 `finish_reason`**，流中途因 token 上限截断不会有专门 `length`
    提示，可能只显示未完成/错误或普通结束。
  - 未结构化卡片（`formatVerdictRaw`）仅在 `parsed=None` 时计算且有界：UTF-8 字节
    超 256 KiB 直接返回原文；最多尝试 16 个候选 `{`、16 个代码围栏、4 组成对
    `<think>`、嵌套深度上限 64、pretty 输出上限 512 KiB（超深/超大回退原文）；单遍/
    限量搜索无回溯正则。先做引号感知的 `{...}`/`[...]` JSON 外观保护（覆盖截断、
    尾逗号、数组；未闭合容器保护到扫描窗口末尾）再提取 think，JSON 字符串内的
    `<think>` 字面量不被提取或改写；`findFencedJson` 跳过完整非 json 代码块，合法
    JSON 对象/数组（整段/代码块/首个容器）可缩进美化并保留周边文字；不修复尾逗号/
    截断等非严格 JSON 的解析（其内容仍受外观保护但按原文显示）。`<think>` 块
    （含未闭合时尽量拆分，不丢正文）折叠为「模型思考过程」，HTML 文本按纯文本展示、
    限高滚动；提示文案区分可写用户（可点击「重新研判」重试）与 viewer（请由分析员或
    管理员重新研判），viewer 无「重新研判」按钮。该卡片不改变“结论仅供辅助”的口径。
  - 代理与数据出网：`reqwest` 读取 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`，
    经代理出网时上下文对代理可见；请求包含固定提示词与受限告警上下文（告警摘要、
    五元组/IP、国家与 ASN、资产名称/分组/关键级别、关联告警样本与 `related_alerts`
    有界证据、时间线 `timeline` counts 与最新紧凑事件、处置状态/备注/负责人用户名、
    匹配抑制、行为/协议异常证据摘要），追问还会发送问题与历史问答；
    **不发送原始 EVE/PCAP/完整时间线、主告警内部 ID 或 `pcap_ref`；`related_alerts`
    与时间线中的其它告警保留各自 `alert_id`，但不发送 `sensor_id`；既有
    `related.samples` 保留样本 `alert_id`/`sensor_id`（与主告警同传感器）；AI `timeline`
    排除主告警自身 alert 行，`counts.alerts` 只统计同流其它告警**；普通规则告警有
    触发载荷时会发送经脱敏并截断到 4 KiB 的 `payload_printable`（`payload.truncated`，
    不含 Base64 `payload`）；`alert_responses` 有记录时发送经脱敏并截断到 8 KiB 的
    `response`（`excerpt`/`db_truncated`/`context_truncated` 等，见 §4.17）；
    `compromised_alerts` 有记录时发送 `compromise`（`host_compromised`/`evidence`/
    ≤512 B 脱敏 `evidence_snippet`）。启用前需评估数据出网合规与模型服务条款。
  - 无每日配额/费用上限/自动重试；每次研判或追问都会调用上游并可能按 token 计费。
    全局并发 2、`ai.timeout_secs`（5..=600，默认 60）与 `max_output_tokens`
    （64..=8192，默认 1024）只是资源保护；同告警串行、清空与在途互斥（在途 409）。
  - 上下文整体上限 64 KiB（序列化 JSON 上限；`escape_context_json` 会转义
    `<`/`>`/`&` 后再拼入上游消息，实际消息体积可能更大，既有机制），超限按清空
    `timeline.events`（置 `timeline.truncated=true`）→ `related_alerts` → 清空
    `related.samples` → `evidence.summary` → `response` → `payload` → `compromise`
    → `suppressions` 尾部 → `alert.tags` → `alert.cve` → 告警字段极限收缩裁剪；字符串
    段 ≤512 字符（`triage.note` ≤1024）、主告警 `payload.payload_printable` ≤4 KiB、
    `response.excerpt` ≤8 KiB、`compromise.evidence_snippet` ≤512 B、每组样本 ≤5、
    tags ≤20、CVE ≤50、证据深度/数组/键有界；`related_alerts` 最多 12 条（去重、按
    关系优先级 `same_flow > same_five_tuple > same_src > same_dst` + 组内最新），每条
    证据 payload/response ≤1 KiB、snippet ≤512 B，单条失败只省略对应证据；`timeline`
    最多 20 条最新跨 kind 事件（普通文本 ≤256 字符、JA3/JA4 ≤128、DNS answers ≤8×128，
    空字段省略），`counts` 覆盖查询返回的其它告警/flow/dns/tls/http 行（每表最多 200
    行；排除主告警自身 alert 行——主告警已在顶层 `alert`，`counts.alerts` 只统计同流
    其它告警；其它 alert 事件保留各自 `alert_id` 且不携带证据），`related_alerts` 保留
    各自 `alert_id` 但不输出 `sensor_id`（内部去重仍用 `(sensor_id, ts, alert_id)`），
    `flow_id=0` 或查询失败省略该段；裁剪会丢失部分关联/时间线或证据。
    `response`/`compromise` 主告警与关联告警点查沿用各自 `sensor_id + ts ±1h + alert_id`
    窗口；失败仅 warn 并省略，对模型与无记录不可区分；关联证据并发上限 6（12 条上限
    最多 36 次点查），整阶段共享一个 ClickHouse 操作超时截止时间（默认 10s），超时后
    未完成证据按 best-effort 省略并 warn，不阻塞研判；`compromise` 保留原始检测判定
    （`triage.status=false_positive` 仍为 `host_compromised=true`）；有记录但
    excerpt/snippet 为空时保留空字符串段；旧 verdict 快照不回填，需重新研判。
  - 流式追问持久化：上游部分失败保存部分回答并标 `complete=false`（界面「未完成」）；
    上游失败且无文本或空 SSE 删除空 answer；客户端断开取消上游并删除未完成 answer、
    保留 question。`alert.ai.analyze`/`ask`/`clear` 审计为 best-effort（写失败只记
    日志，不含问题/回答/上下文/密钥），请求取消时由 guard 写 failure。
  - 线程表当前无自动清理/保留上限；重复研判累计上下文快照（单份 ≤64 KiB）占用 SQLite
    空间，需手动清空单告警线程或后续加清理。
  - 未做真实 ClickHouse 大数据量下的上下文构建耗时/容量验证；上下文构建包含 `/related`、
    时间线、关联证据点查与 7 天签名历史等查询，依赖既有查询超时与 503 降级；关联证据
    阶段最多 6 并发且整阶段共享一个 ClickHouse 操作超时（默认 10s），最坏不再按 12 条×
    3 次查询×单次超时（约 60s）累加，但整体请求仍可能跨多个串行阶段累计耗时。
- **规避**：`truncated=true` 时不要把 `related.counts` 当作精确总数；选择真正兼容
  `chat/completions` 的服务并按需通过网关转换参数；首判出现截断错误时管理员调高
  `ai.max_output_tokens`（64..=8192，默认 1024；`message.content:null`/缺 message
  时仍按 `finish_reason` 报对应 503）或换更简洁输出/更强模型，内容过滤时检查告警
  内容与上游策略；未结构化时先「重新研判」，反复出现检查模型配置/输出长度与
  `<think>` 使用情况；使用独立 API Key、供应商额度/预算告警与受控出网（或内网模型）；
  用抽屉「清空」或 `DELETE /api/v1/alerts/{alert_id}/ai` 清理线程；确认配置并
  apply 后再启用，避免 `available=false` 隐藏已有结论；大流量场景先对关联/签名
  历史查询成本做评估。
- **后续阶段**：可选的线程清理/保留策略、每日配额/成本控制、更多 OpenAI 参数/
  结构化输出兼容、上下文查询性能优化及真实 ClickHouse 大数据量验证；均非当前发布
  阻塞项。

### 4.16 主机失陷判定与提醒限制（限制）

- **现状**：`sentinel serve` 常驻 `compromise::supervise`（无配置开关）每 60 秒滚动
  扫描最近 15 分钟，按 `capture_file` 指向的 ring pcap 解析告警关联流（TCP 双向
  重组，每方向最多 1 MiB），在响应负载（HTTP 需 2xx，非 HTTP 直接匹配）或资产发起
  的请求负载中匹配高危内容规则；命中写入 `compromised_alerts`（迁移 0004 建立、
  0005 增加 `evidence`/`evidence_snippet`，`ReplacingMergeTree`，TTL 180 天），
  所有成功解析出回包的告警写入 `alert_responses`（迁移 0005，TTL 自写入时间
  `detected_at` 起 14 天）；启动时对仍存在的 ring 文件做一次补扫（分文件/分页，
  单文件失败只 warn 继续其余文件）。每轮分别加载窗口内两张表的已有 `alert_id`：
  只有 `alert_responses` 有行的告警整条跳过，`compromised_alerts` 已有 hit 不重插
  （只补缺失的 `alert_responses`）；请求命中但无回包时仍写 hit 但不写
  `alert_responses`；无命中且无回包/缺元数据的候选下轮重试直到窗口滑出；候选页大小
  2,000 触顶按 `(ts, alert_id)` keyset 续页，仅对剩余待处理候选按
  `(sensor_id, alert_id)` 小批取 `raw`。已有 `alert_responses` 行的告警不重评，
  ring 写入时序可能定格首轮解析结果（部分响应或后续追加内容不会更新）。查询侧
  `AlertOverview.compromised_hosts`、`Workbench.compromised_hosts`、
  `AlertGroupItem.host_compromised`、`AlertItem.host_compromised` 展示，误报按
  `load_non_open_states`（最近 5000 条非 `open`）排除。
- **TLS 加密内容不可见**：ring pcap 只包含密文，TLS/HTTPS 应用内容无法做高危内容
  匹配（HTTP 状态码/头也看不到）；只有明文 HTTP 与非加密协议的负载可判定。启用
  TLS 的业务流量即使真实失陷也不会被本判定标记。
- **压缩响应不解压**：不对 gzip/br/deflate 等压缩 body 解压；响应是否命中规则与
  `alert_responses.excerpt` 都基于压缩后的原始字节。压缩的敏感内容通常无法命中，
  摘录也只是压缩字节的可打印形式（含乱码替换为 `.`）。分块传输（chunked）按原始
  字节保留分块边界，内容规则仍可能命中明文片段但可能被分块头干扰。
- **只看每方向前 1 MiB 与前 4096 段**：TCP 重组每方向上限 1 MiB
  （`MAX_DIRECTION_BYTES`）且最多保留 4096 个段（`MAX_SEGMENTS_PER_DIRECTION`），
  超出部分截断并标记 `truncated`；命中内容只在 1 MiB 之后时漏判，
  `alert_responses.truncated=1` 也可能由 1 MiB 上限、段数上限或 8 KiB 摘录截断导致
  （共用该标记）。
- **ring 轮转/文件缺失**：只读取告警 raw `capture_file` 指向且仍位于
  `pcap.ring_dir` 下、真实可读的 ring 文件；Suricata ring 按 worker 轮转
  （`max-files: 32`），旧文件被删除后该告警每轮跳过且不写任何行，窗口滑出后不再
  判定；启动补扫也只覆盖启动时仍存在的 ring 文件。文件不存在、路径越界（含符号
  链接指向 ring 外）或不可读时只跳过不报错。非 TCP（UDP/ICMP 等）告警直接跳过。
  长时间停机期间 ring 已轮转的旧告警无法补判。
- **无回包与缺流方向元数据**：没有响应方向负载且没有请求方向命中时不写
  `alert_responses` 也不标失陷，每轮重试直到 15 分钟窗口滑出；资产发起请求命中但
  无回包时仍写 `compromised_alerts`（不写 `alert_responses`），已有 hit 不会每轮
  重复写。告警 raw 无 `flow` 对象且 `flows` 表无同 `sensor_id + flow_id` 行
  （`flows` 保留 14 天）时跳过；行为检测/协议异常等没有 `capture_file` 的合成告警
  永不参与。HTTP 响应状态行畸形或非 2xx 不参与响应方向内容匹配（请求方向仍只对
  资产发起的流匹配）。
- **规则启发式与误报/漏报**：高危内容规则是固定强特征正则清单（系统账户、私钥、
  Windows 哈希、数据库连接串/环境变量、云凭据、Web 泄露、常见 token 等），不是
  DLP；自定义格式凭据、编码/混淆内容、跨 TCP 段缺失（丢包/IP 分片）可能漏报；
  完整行/强特征规则在网页示例或文档中恰好出现时可能误报。误报可在界面标记
  `false_positive` 从计数/徽章/横幅排除，改回其他状态恢复；任务本身不读取处置
  状态，也不提供手动标记/解除。
- **alert_responses 14 天与旧告警**：`alert_responses` TTL 自写入时间
  `detected_at` 起 14 天，超过后 payload 接口返回 `has_response=false`；升级前或
  更早的旧告警只有启动补扫时 ring 文件仍在才能补到回包（旧告警的 `ts` 不影响写入
  行的 TTL）。`compromised_alerts` 保留 180 天；旧口径（flows established/closed）
  写入的行 `evidence` 为空，升级时需手工清理（迁移 0005 不自动清空），否则旧标记
  继续展示且滚动窗口与启动补扫中的旧行都会让新任务把对应告警当作已有命中而跳过
  写入。清表时序：必须在停服务、`sentinel migrate` 成功之后且首次启动新版本
  `sentinel serve` 之前 `TRUNCATE TABLE sentinel.compromised_alerts`（此时
  `alert_responses` 尚为空，启动补扫才能重判并写 hit）；如果已经启动过新版本让
  启动补扫跑过，则需停服务并**同时**清空 `compromised_alerts` 与
  `alert_responses` 后重启重跑补扫，不能只清 `compromised_alerts`（否则旧告警已有
  response 行会被整条跳过，新命中永久丢失直到 response TTL 过期）。
- **误报排除 5000 截断与规模风险**：误报 id 来自 `load_non_open_states` 最近 5000
  条非 `open` 状态（与 `triage_truncated` 同口径），超过后极少数更早误报可能仍被
  计入/标记；这些误报 id 以 `toString(alert_id) NOT IN (?, ...)` 一次带入 ClickHouse
  查询，上限 5000 个参数，规模继续增长时需调整查询分块/结构。
- **证据与回包落库隐私**：`alert_responses.excerpt` 保存脱敏后的响应可打印文本
  （最多 8 KiB）14 天，`evidence_snippet` 保存命中行/片段（最多 512 字节）180 天；
  脱敏是 best-effort（基于 `sanitize_string` 的键值/头/URL userinfo 规则），不保证
  识别所有自定义秘密格式或不透明编码内容，需按合规要求控制 API 访问与保留。
- **后台任务实现取舍**：每轮/补扫逐候选流式读取对应 ring 文件并解析（内存受双向
  2 MiB 暂存/1 MiB 重组上限与每方向 4096 段上限约束，未匹配五元组的包不复制负载），
  同一 ring 文件内多条告警会重复打开读取文件，文件大或告警多时耗时增加；启动补扫
  按文件/页加载已有 id 与处理，单个文件查询/处理失败只 warn 并继续其余文件，ring
  文件多时启动耗时增加；`load_existing_ids` 读取窗口/页内全部已有 `alert_id`
  （`max_result_rows=0`）；候选页 2,000 keyset 续页，整列 `raw` 只对过滤后剩余
  待处理候选按 `(sensor_id, alert_id)` 小批加载，已处理告警每轮不再拉 `raw`；每 64 条
  批量写入两张表，`compromised_alerts` 与 `alert_responses` 分别加载/判断，任一写入
  失败后下轮会补写缺失的那张表且不重插已有 hit；任务日志 target 为
  `sentinel::compromise`，仅写入/失败时输出；查询侧超时按既有 503 映射。
- **规避**：对 TLS/压缩流量依赖其他检测手段；关注 ring 保留与轮转；对疑似失陷但无
  回包的告警检查 raw `capture_file` 与 ring 文件是否仍在；误报及时标记
  `false_positive`；升级时按 §4.16 的时序清空旧 `compromised_alerts`（若已启动过新
  版本，停服务后同时清空 `compromised_alerts` 与 `alert_responses`）；观察
  `alert_responses` 行数与任务耗时，必要时调整 ring 规模/候选上限。

### 4.17 告警载荷、流摘要与结构化时间线限制（限制）

- **单报文载荷与 4KB buffer**：`payload`/`payload_printable` 只是触发规则那个报文的载荷，
  不是整条会话，也不做 HTTP/DNS/TLS 应用层正文提取。采集模板设
  `payload-buffer-size: 4kb`，Suricata 8 实测单报文最多输出 **4095 字节**；
  `payload_length` 是截断后的实际输出长度（不是原始完整长度），`payload_printable`
  为非可打印字节替换为 `.` 的有损文本。
- **Base64 不解码不脱敏**：`payload` 字段按 Suricata 原样以 Base64 保留，不做解码、
  内容扫描或脱敏；只有 `payload_printable` 走与 `/raw` 相同的字符串脱敏。`/raw` 与
  `/export` 的 `raw` 会包含新的 `payload`/`payload_printable`，按告警保留 180 天，
  启用后需观察 `alerts.raw` 的 ClickHouse 存储增长；对载荷内容有合规要求时需在
  Suricata 侧关闭 `payload` 选项或限制访问与保留。
- **旧告警与行为/异常告警**：升级前入库的旧告警没有顶层 `payload*` 字段（接口返回
  `has_payload=false`）；行为/协议异常告警的 raw 不是 EVE 告警，同样无 payload；
  升级后新采集只对新告警生效，不会回填旧触发报文 payload。回包摘录是独立字段：
  失陷判定任务启动补扫仍存在的 ring 文件时可为旧告警补 `alert_responses`，但受
  `alert_responses` 14 天 TTL 与 ring 轮转限制（见 §4.16）。
- **回包摘录（`alert_responses`）**：`GET /api/v1/alerts/{alert_id}/payload` 的
  `response_*` 字段来自 `alert_responses`（迁移 0005，TTL 14 天），由失陷判定任务
  仅对 TCP 写库，每方向最多重组 1 MiB、摘录最多 8 KiB；非 HTTP 或状态行解析失败
  `http_status=0`（接口 `response_status=null`），无回包/超保留期时
  `has_response=false` 其余字段 `null`/`false`。摘录是脱敏后的可打印响应内容，
  仍可能包含业务敏感信息，访问与保留需纳入合规评估。无回包时不影响触发报文
  payload 字段。
- **流摘要回退与字段缺失**：`alert_flow` 来自 `alerts.raw` 顶层 `flow`，实测 Suricata
  8.0.9 该对象没有 `state`/`end`（`flow_state`/`flow_end` 省略），`start` 归一化为
  RFC 3339；`flow_record` 回退查询 `flows` 表且该表 TTL 14 天，超过 14 天的旧告警
  若 raw 无 flow 对象则无流摘要（界面「无流量统计」）。`flow_id=0` 行为/协议异常
  告警始终无流摘要与时间线。`toserver/toclient` 与流端点以流首包发起方为基准，
  回包方向告警的顶层 `src/dst` 可能相反。
- **时间线最新 200 条**：五张事件表各自 `ORDER BY ts DESC LIMIT 200` 后合并升序，
  `truncated=true` 表示较早记录被丢弃；同一流某类事件超过 200 条时，当前告警条目
  本身也可能落在较早记录中被截掉（界面仍提示每类最多 200 条）。
- **结构化时间线脱敏范围与 AI 上下文差异**：`/timeline` API 仅 HTTP `uri` 经
  `sanitize_string` 脱敏；`http.hostname`、`dns.query`、`tls.sni` 沿用既有未脱敏口径，
  `dns.answers`、证书字段等也未逐项脱敏。AI 上下文的 `timeline` 段口径更严：所有
  字符串先 `sanitize_string` 再截断（普通文本 ≤256 字符、JA3/JA4 ≤128、answers
  ≤8×128），且排除主告警自身 alert 行（其它 alert 事件保留各自 `alert_id`）；
  `TimelineEntry.summary` 保留兼容，旧响应缺结构化字段时前端回退 summary。
- **AI 上下文与 payload/回包/失陷/关联/时间线隐私**：普通规则告警有 `payload_printable`
  时，AI 上下文会携带经脱敏并截断到 4 KiB 的 `payload_printable`（`payload.truncated`
  标记是否截断），不发送 Base64 `payload` 或原始 EVE；`alert_responses` 有记录时携带
  经 `sanitize_string` 并截断到 8 KiB 的 `response`（`http_status`/`content_type`/
  `response_length`/`excerpt`/`db_truncated`/`context_truncated`），`compromised_alerts`
  有记录时携带 `compromise`（`host_compromised=true`/`evidence`/≤512 B 脱敏
  `evidence_snippet`/`evidence_snippet_truncated`）；`related_alerts` 会额外发送最多
  12 条关联告警的元数据和脱敏证据（每条 payload/response ≤1 KiB、snippet ≤512 B），
  `timeline` 会额外发送同 flow 的 counts（排除主告警自身，`counts.alerts` 只统计同流
  其它告警）与最多 20 条最新紧凑事件（所有字符串先 `sanitize_string` 脱敏，普通文本
  ≤256 字符、JA ≤128、answers ≤8×128、空字段省略，排除主告警自身 alert 行，其它
  alert 事件保留各自 `alert_id` 且不重复携带证据），不发送完整 raw/PCAP/完整时间线。
  `related_alerts` 保留各自 `alert_id`，不输出 `sensor_id`。`compromise` 反映原始检测
  判定（即使当前 `triage.status=false_positive` 也保留原始证据供参考）；
  `response`/`compromise` 查询沿用各告警 `sensor_id + ts ±1h + alert_id` 窗口，关联证据
  并发上限 6（最多 36 次点查）且整阶段共享一个 ClickHouse 操作超时截止时间（默认 10s，
  超时省略未完成证据），时间线查询失败与 `flow_id=0` 省略 `timeline`；查询失败与无记录
  对模型都表现为省略对应 key（仅服务端日志区分）；有记录但 excerpt/snippet 为空时保留
  空字符串段。关联告警证据仅作相关性参考，主告警结论由系统提示要求以主告警字段为准。
  均来自不可信攻击者
  可控数据，仍会把触发报文、回包摘录、失陷证据、关联证据与时间线摘要发送给管理员配置
  的模型服务（可能经代理出网），启用前需评估数据出网与隐私合规。上下文整体仍受 64 KiB
  上限裁剪（序列化 JSON 上限；`escape_context_json` 转义 `<`/`>`/`&` 后发往上游的消息
  体积可能更大），超限依次清空 timeline events、丢弃 related_alerts、samples、
  evidence.summary、response、payload、compromise…；无记录省略 key，点查失败 warn 并
  省略。旧 verdict 的 `context_json` 快照不回填，需重新研判才会带新字段；历史线程的
  `GET /api/v1/alerts/{alert_id}/ai` 读取快照不写 `alert.payload` 审计；只有打开抽屉
  交互内容页签/调用 payload 接口才写 `alert.payload`。
- **接口与超时**：payload 接口复用告警查找与 `alerts.raw` 点查，无 raw/raw 解析失败
  返回 `has_payload=false`；详情 `flow_summary` 的 raw 点查 + `flows` 回退都在告警
  详情单次操作预算内，任一查询失败会降级为无摘要或回退（不阻塞详情）。审计失败沿用
  best-effort。
- **规避**：对载荷有合规要求时关闭模板 `payload` 选项并重新 `capture render` +
  重启 Suricata；不要把 Base64 `payload` 视为已脱敏；关注 14 天流保留与 200 条时间线
  截断；需要完整事件时缩小时间窗或直接查询 ClickHouse；AI 出网前评估
  `payload_printable`、`response.excerpt` 与 `compromise.evidence_snippet` 的隐私影响。

### 4.18 仅看失陷主机筛选限制（限制）

- **SSE 新告警计数近似**：`host_compromised=true` 的过滤由服务端 ClickHouse 下推
  （`(sensor_id, alert_id) IN (SELECT ... FROM compromised_alerts)` 并排除误报），
  刷新后的列表/分组/时序/总数以服务端结果为准；但 SSE 推送的 `AlertItem` 不做失陷
  富化（`host_compromised` 恒为 `false`），筛选开启时前端无法从推送判定是否命中，
  「N 条新告警」横幅把新推送按「无法判定 → 视为匹配」计入（可能多于实际命中），
  刷新后以服务端列表为准。
- **误报排除 5000 截断**：筛选排除 `false_positive` 沿用 `load_non_open_states`
  最近 5000 条非 `open` 状态截断口径（与总览/分组统计一致，不精确加载全部误报）；
  超过后更早的误报可能仍出现在 `host_compromised=true` 结果中，而这些列表项按当页
  精确 `triage_status` 显示为 `host_compromised=false`，边界上可能与显示不一致。
- **时间窗口与持久化**：筛选子查询要求 `compromised_alerts.ts` 落在请求 `from`/`to`
  窗口内（列表为 `ts >= from AND ts < to`，分组/时序使用同请求窗口），无 `from`/`to`
  时不加时间条件但受 `compromised_alerts` 180 天 TTL 约束；告警本身不在判定表时间
  范围（或判定尚未写入/已清理）时不会出现在筛选结果中。ClickHouse 侧用 `DISTINCT`
  子查询避免 `ReplacingMergeTree` 未合并重复行放大列表行数，但大时间窗下该集合
  子查询仍需扫描 `compromised_alerts` 的对应分区。
- **前端与 dashboard 边界**：`/alerts` 筛选栏与批量处置 scope 支持该字段；`/dashboard`
  不新增筛选视图/chip，共享解析/校验但前端解析阶段（`parseDashboardFilters`）同样
  丢弃 `host_compromised`，`buildDashboardQuery` 构造 `/api/v1/dashboard` 查询时再
  剔除该字段（URL 携带时不会进入筛选模式，图表点击与「查看告警」跳转均不泄漏该
  参数）。告警页筛选只在 `true` 时写入 URL/查询参数，`false` 与缺省等价（不加过滤）。
- **规避**：需要精确命中清单时刷新列表/分组并以服务端结果为准；误报较多时注意
  5000 条截断；跨天查询缩小时间窗以降低子查询扫描量。

### 4.19 内置自身告警过滤（内置规则/限制）

- **行为**：源码内置不可配置的自身告警过滤（`crates/sentinel/src/self_alerts.rs`，
  无配置键/环境变量/API/UI）。启动时枚举本机全部接口 IPv4/IPv6（含 loopback/链路
  本地；`nix::ifaddrs::getifaddrs`，并加入 `server.bind` 的明确单播 IP；枚举失败
  记 warn 并保留 loopback + bind IP），IPv4-mapped IPv6 规范化为 IPv4。告警源 IP
  在本机地址集合且 EVE `direction` 不是显式 `to_server`（去空白、大小写不敏感）时
  丢弃：`to_client`、缺失/空方向、非 JSON 或其它值都算非 `to_server`。本机源显式
  `to_server`（本机主动外连）保留；所有外部源告警（包括 `dest_ip` 为本机的真实
  入站扫描/攻击）保留。
- **生效位置**：`consumer` 对 `Event::Alert` 在富化/映射/告警指标计数/入队前过滤；
  `Event::Anomaly` 从 raw 顶层解析 `direction`（缺失→None），本机源且非 `to_server`
  时于 `AnomalyGate` 之前丢弃（不占 gate 配额/告警指标）；解析事件计数
  `events_total`/`eve_events` 仍计入上述被过滤事件。`clickhouse_writer` 在 `alerts`
  批内去重后按 `AlertRow` 化谓词（16 字节源 IP + raw JSON `direction`，先判本机源
  再解析 raw）再过滤，覆盖 behavior、直接入 writer 与 spool v1/v2 重放；spool 写入
  前（`try_spool`，含 ClickHouse 不健康与关机路径）同样过滤。`sentinel pcap replay`
  的 CLI Sink 同样过滤 alert 行；replay 摘要始终按解析事件计数（含被过滤事件），
  实际写入按过滤后执行。被丢弃告警不写 ClickHouse、不投递 PCAP 提取、不转发
  syslog、不计告警指标（`alerts_total`/`anomaly_alerts_total`），全批被过滤时不
  调用 insert。
- **与既有机制/历史数据的关系**：SQLite `suppressions` 仍只作用于 syslog 外发；
  内置过滤是独立前置规则。历史已入库的自身告警不回溯删除，也不改变既有查询/导出
  语义；升级后新告警才应用过滤。
- **限制/边界**：本机地址集合在进程启动时计算，运行中新增/变更接口地址需重启
  `sentinel serve`（或 `pcap replay` 重新运行）；若流量源地址是未配置在本机接口
  上的 NAT/漂移地址，则不会被识别为自身；仅依据 EVE `direction`，缺少方向的
  本机源告警一律丢弃（本机主动外连但 raw 无 `direction` 的合成事件也会被丢弃）；
  被过滤告警不计告警指标（`alerts_total`/`anomaly_alerts_total`），`events_total`/
  `eve_events` 仍按解析事件计数，没有独立的过滤计数；replay 摘要始终按解析事件
  计数（含被过滤事件），实际写入按过滤后执行。

### 4.8 `api_surface` 既有环境失败复现与隔离说明

- **现状**：`cargo test -p sentinel --test api_surface` 中
  `reads_are_open_to_every_role_and_settings_are_admin_only` 在测试服务器上失败
  （`GET /api/v1/rules` 返回 500，期望 200）；其余 9 项通过，
  `old_alert_window_cursor_and_timeline_truncation` 按设计 ignored。
- **实际代码路径与根因**：失败与 ClickHouse 无关。`GET /api/v1/rules`
  （`api/rules.rs` 的 `rules_status`）调用 `rules::status(&config)`
  （`rules/mod.rs:417`）→ `read_status` 读取
  `<rules.rules_dir>/status.json` 与 `versions::current_version` 读取
  `<rules.rules_dir>/current`。测试使用 `Config::default()`
  （`api_surface.rs` 的 `state()`），`rules.rules_dir` 默认为
  `/var/lib/sentinel/rules`；测试服务器上 `/var/lib/sentinel` 属
  `sentinel:sentinel` 且权限 `0750`，测试进程用户 `debian` 无法穿越该目录，
  `fs::read` 返回 `PermissionDenied`（不是 `NotFound`，所以不会回退默认状态），
  `rules_status` 将其映射为通用 500。
- **复现**：在测试服务器执行
  `ls -ld /var/lib/sentinel` 显示 `drwxr-x--- sentinel sentinel`，
  `namei -l /var/lib/sentinel/rules/status.json` 在 `rules` 处显示
  `Permission denied`；完整运行 `api_surface` 得到
  `9 passed / 1 failed / 1 ignored`（失败断言为 `/api/v1/rules` 500 != 200）。
- **隔离/规避**：在 `/var/lib/sentinel` 不存在或对该用户可读的环境（如 GitHub
  Actions rust job 无该目录时 `read` 返回 `NotFound` 并回退默认状态）运行该用例；
  或在测试服务器只运行其余用例
  `cargo test -p sentinel --test api_surface -- --skip reads_are_open_to_every_role_and_settings_are_admin_only`
  （9 passed / 1 ignored / 1 filtered）。不要为通过测试修改测试逻辑、改变服务器
  `/var/lib/sentinel` 权限或改动正式服务数据。
- **后续阶段**：如后续允许调整测试夹具，可让 `api_surface::state()` 使用临时
  `rules_dir` 或显式忽略依赖默认主机目录的用例；本切片按约束未改。

### 4.5 用户管理与审计 details 限制（限制）

- **现状**：HTTP 用户管理已提供（`GET/POST /api/v1/users`、`PATCH
  /api/v1/users/{id}`、`POST /api/v1/users/{id}/reset-password`，仅 admin，WebUI
  `/settings → 用户`），审计行已提供可空 `details`（迁移 0006）。限制：没有删除
  用户接口；用户列表一次返回全部、仅按 username 排序、无分页/搜索；没有自助改密、
  首次登录强制改密或自助“忘记密码”流程；用户名控制字符任何位置（含首尾）拒绝，
  首尾普通空白 trim 后要求 1–64 UTF-8 字节且无内部空白/控制字符，重复仅大小写
  不同按 ASCII `COLLATE NOCASE` 拒绝（登录仍精确匹配）；任何角色或 disabled 变化（包括重新启用）会撤销该用户全部会话与 API
  token，CLI `user disable` 保留的旧 token 在 HTTP 启用时也被清除、不会复活；
  创建/重置的 HTTP 口令输入省略、`null` 或空串都生成一次性临时口令，其他值校验
  `[auth].password_min_length` 与弱口令策略；禁止禁用/降级自己与最后一个启用
  admin（409；PATCH 与 reset-password 都用 `BEGIN IMMEDIATE` 串行化，并发失败方/
  SQLite busy 返回 409 而非 500）；开放模式匿名 admin 可执行用户管理且写审计 `actor_id` 为空（与
  settings 一致，最后 admin 守卫仍生效）；`details` 最多 2048 字节、写入时脱敏且
  多数旧写接口不填；`/auth/tokens` GET 任意已认证只返回本人令牌，POST 仅 admin
  （开放模式匿名写 403 `anonymous`），DELETE admin 可删任意、其他角色仅删本人。
  未新增提交的 Playwright E2E spec；用户页签的浏览器路径由临时 `sentinel serve`
  冒烟验证（创建/禁用确认/重置确认/审计 details 展示），见 `CONTEXT.md`
  「流影借鉴 4」。
- **影响**：不能在 WebUI 删除用户、分页/搜索大量账号或让他人查看令牌；审计
  details 仅是摘要且可能被截断（复杂变更仍结合 `config_versions`、日志与对象
  状态核对）；一次性临时口令关闭提示后只能重新重置。
- **规避**：需要删除账号/批量管理时继续使用本机 CLI（`user list --json` 含
  `updated_at`）或直接维护 SQLite（先停服务并备份）；关闭临时口令提示前复制保存；
  排障结合 `config_versions`、日志与对象状态。
- **后续阶段**：按运维需求再评估用户删除/分页/搜索、自助改密与首次登录强制改密、
  更多写接口的 details；P5 不阻塞。

### 4.9 流影切片 4/6 分支迁移与 rebase 限制（限制）

- **现状**：本分支仍基于旧 main（SQLite 只有 `0001_init`–`0004_config_management`），
  新增了 `0006_audit_details.sql` 与 `0007_suppressions_window.sql`；
  `0005_signature_labels.sql` 预留给 main 的 `signature_labels` 迁移。sqlx 在全新/
  仅迁移过 0001–0004 的库上接受跳号并记录 `_sqlx_migrations` 版本
  `[1,2,3,4,6,7]`（迁移断言 6）。当前分支创建 14 张业务表（`0007` 只重建
  `suppressions`，业务表数不变；加 `_sqlx_migrations` 共 15 张）；rebase 合入 main
  的 0005 后应为 **16 张业务表（加 `_sqlx_migrations` 共 17 张）**，迁移文件共 7 个，
  应用版本列表为 `[1,2,3,4,5,6,7]`，迁移断言改为 7。
- **影响 / 规避**：**当前分支二进制不能直接用于已由 main（含 0005）迁移过的
  SQLite 库**：该库 `_sqlx_migrations` 有本分支 migrator 不认识的 0005，sqlx 会报
  `VersionMissing`。不要对正式/已迁移库使用本分支产物；rebase 时需合并
  `0005_signature_labels.sql` 与 labels 映射、同步迁移计数断言
  （`store/sqlite.rs`/`cli.rs` 的迁移断言 6→7、版本列表加 5；备份测试
  `tests/backup.rs` 的 14 张业务表/15 张总表种子与注释调整为 16/17，并同步
  文档与备份/恢复行数校验）、重新生成 `docs/openapi.json` 与
  `web/src/lib/api/schema.ts` 并重跑全套门禁。**迁移 0007 是表重建迁移，必须经
  `sentinel migrate`/`sentinel serve` 的 sqlx 事务执行**（SQLite DDL 可回滚；
  事务中途失败/ROLLBACK 保留旧表、旧行与旧 CHECK，已有显式事务回滚测试）；不要在
  事务外手工逐条执行 DROP/ALTER，进程中断可能丢失 `suppressions` 表。
- **切片 5 说明**：资产分页/搜索与资产画像不新增迁移，主要改动
  `api/assets.rs`、`enrich/asset.rs`（分页查询 helper）、`api/mod.rs`（路由/
  OpenAPI）、`tests/assets.rs`、前端 `/assets`、`src/lib/assets/`、
  `api/client.ts`、`api/schema.ts` 与文档；分支仍保留上述旧 main 迁移限制，
  rebase 时保留 `web/src/routes/assets/+page.svelte` 的中文与现有时间格式化
  （北京时间）及共享 labels 映射，重新生成 `docs/openapi.json` 与 `schema.ts`。
- **后续阶段**：由所有流影切片完成后的统一 rebase 处理 F1。

### 4.6 设置页/前端测试与前端工程限制（延期/限制）

- **现状**：
  - 导入 TOML 字节数本地按 trim 后
    估算（后端校验原始请求体）；PATCH 不包含规则源增删改（仅规则源访问密钥三态
    字段 `rule_source_auth_keys`），GET 不返回 bootstrap 字段；
    本地校验只是前置提示，后端配置校验是最终裁决；
  - 暂存保存队列（本轮）：队列仅保存在浏览器内存、不持久化，刷新/关闭页面会
    丢失未保存更改；`beforeunload` 只尝试提醒，不保证所有浏览器都会弹窗。真实
    服务重启与真实 NTP 主机下发在 E2E 中用 `page.route` mock（`e2e/mocks.ts`
    的 `installRestartMocks` 等与各 spec 路由，避免触发宿主机 root helper，NTP
    apply 不在真实后端执行）；真实重启恢复/超时/阻塞场景由 Vitest 与后续手工
    验证覆盖。重启健康等待约 150 秒，若服务优雅停止耗时更久会显示超时并由用户
    「继续等待/重试检查」，不自动回滚或重复重启。结果未知的 apply 先重新读取设置与
    最近应用记录核对（`applied_version`/`last_apply`），核对信息不可用时保守重试
    （可能重复应用一次，不会误判成功）。健康探测/重启
    检查期间设置页控件与标签锁定；用户/令牌/审计等未迁移面板不做队列前的行为
    不变。未迁移域清单与后续扩展点：告警处置/抑制、资产/网段、用户/令牌、规则
    页动作仍为即时写；后续可在执行器预留的 `business`/`rule-tasks`（规则 202
    任务）/`credentials`（一次性凭据）阶段与 `actionHandlers` 接入。暂存队列本身
    无后端/API/迁移变更；后续 settings-simple 已删除版本/回滚 API、调整响应字段
    并重新生成 OpenAPI（见 `CONTEXT.md` 文末与 `CHANGELOG.md`）。
  - `svelte-check` 当前 0 errors / 0 warnings（`AlertDrawer.svelte` 的 2 个
    `state_referenced_locally` 警告已用 `untrack` 捕获初始 prop 消除）；
  - Vitest 仍为 node 环境，没有 DOM/Svelte 组件级单元测试；E2E 为浏览器级集成
    测试，不替代组件单测；
  - ECharts 全量 chunk 构建超 500 kB 提示（仅图表挂载时动态加载，加载失败可重试）；
  - 响应式：已在 1920×1080、1440×900、1366×768、1080×1080、720×900 验证六个
    主页面无横向滚动；总览/驾驶舱 KPI 网格 1920/1440 五块一排、1366/1080 为
    2+2+1 换行、720 单列；未覆盖更多移动设备/横竖屏组合与旧浏览器；
  - 2026-12-20 总览与双主题（含三轨审查修复）：新增
    `web/src/lib/theme/{theme,palette,contrast,motion}.ts` 与
    token/对比度/色板/打印调色板/motion 测试、`web/src/lib/overview/*`
    纯函数/图表/请求测试；此前隔离远端 `pnpm test` 真实输出为
    **51 文件 / 587 tests**（原 44 / 530），最终全量门禁由 `scripts/ci.sh`
    验证（含 `pnpm lint/check/test/build` 与 clickhouse/e2e 阶段）；2026-12-20 当时最终门禁：Vitest
    **59 个测试文件 / 731 个用例**全部通过，Playwright E2E **19 个 spec / 72 passed**
    （含 `no-upstream-names.spec.ts`，断言关键页面不出现开源名，排除 `/about` 与
    页脚合规区）。`DashboardFilterBar` 已删除；
    E2E 断言已更新（当时 10 个 spec，新增 `theme.spec.ts`；后续加入
    `ntp-settings.spec.ts`、`overview-card-height.spec.ts`、`top-nav.spec.ts`、`rule-source-labels.spec.ts`、`topbar-search.spec.ts`、`overview-timeline.spec.ts`、`info-hint.spec.ts`、`about-license.spec.ts`、`no-upstream-names.spec.ts`、`alert-detail-layout.spec.ts` 与 `signature-localization.spec.ts` 后 #27/#28 为 21 个（告警详情抽屉重排后 20 spec / 81 passed）；大屏新增 `screen.spec.ts` 与统一保存流程新增 `save-flow.spec.ts` 8 个用例并更新 `ntp-settings`/`service-control`/`rules-auth-key`/`auth-flow`/`open-mode`/`top-nav` 等 spec 为队列语义，纳入 `save-flow.spec.ts` 与 `screen.spec.ts`，合并 #29/#30 与大屏后共 23 个 spec，最终门禁实测 Vitest 73 个测试文件 / 941 个用例全部通过、Playwright E2E 23 个 spec / 100 passed（约 3.6m，设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed；`playwright test --list` 默认 23 files / 100 tests、设 `SENTINEL_SCREEN_SHOTS_DIR` 时 23 files / 101 tests）；告警详情地理信息小节后最新门禁实测 Vitest 75 个测试文件 / 956 个用例全部通过、Playwright E2E 23 个 spec / 102 passed（约 6m，设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时含截图用例 103 passed；`playwright test --list` 默认 23 files / 102 tests、设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时 23 files / 103 tests；新增 `web/src/lib/alerts/geo.test.ts` 11 用例与 `geo-contract.test.ts` 4 用例、`alert-detail-layout.spec.ts` 2 个地理信息常规用例）；settings-simple（2026-12-23）当前门禁：Vitest 75 个测试文件 / 947 个用例全部通过、Playwright E2E 23 个 spec / 102 passed（约 3.5m）、Rust `cargo test --workspace` 848 passed / 0 failed / 23 ignored（`settings_management` 52 passed、`api_surface` 11 passed / 1 ignored）、`cargo fmt`/`clippy -D warnings`/`openapi-check`/`svelte-check`（0 errors / 0 warnings）/`embed` 通过；ClickHouse 集成首轮并行 2 例锁/时序超时后重跑 6 passed + overview ignored 1 passed（不放宽断言）；UAT smoke 步骤 g 通过（历史基线：合并 #29/#30 后 Vitest 67 个测试文件 / 881 个用例、Playwright 22 个 spec / 92 passed；大屏单分支 Vitest 66 个测试文件 / 806 个用例、Playwright 22 个 spec / 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 93 passed）；`scripts/ci.sh web openapi e2e embed` 通过（lint 通过、svelte-check 0 errors / 0 warnings、OpenAPI contract up to date）；`auth-flow` 增加
    1h/7d 下钻与筛选视图切窗口断言；`responsive` 覆盖五种视口与 KPI 网格），
    完整门禁见 `scripts/ci.sh`（含 `SENTINEL_TEST_CLICKHOUSE=1` 的
    clickhouse/e2e 阶段），本文件不预记门禁通过数字；KPI 网格类名链与 4 直接
    子卡仍是测试契约（`OverviewKpi` 与筛选视图 `DashboardWorkbench` 均保留）；
  - 已实现并有单测的行为：打印媒体下 CSS token 与 ECharts/DOM 调色板一起回落
    浅色（`initPrintTheme`/`printingStore`/`chartThemeStore`/`resolveChartTheme`）；
    `prefers-reduced-motion: reduce` 下 `EChart.svelte` 通过
    `applyMotionPreference` 强制 `animation: false`；级别分布对 1–4 之外追加
    「未知」行，趋势存在未知级别时加小注；流量协议展示后端最多 12 条且标题动态
    「Top N 协议」；应用层 `count>0 && top 为空` 区分「暂无有效域名/SNI/Host」；
    总览 Sankey 提供资产组 DOM 下钻按钮（排除合成未分组节点
    `group:__ungrouped__` 与四个合成合并节点精确 id `src:__other__`/
    `type:__other__`/`target:__other__`/`group:__other__`，真实资产组同名「未分组」
    或以 `:__other__` 结尾的真实组名仍可下钻；每列按流量最多 8 个真实节点 +
    1 个「其他（合并）」节点、关系上限 500 条，合并节点不可点击/筛选；事件类型/
    来源/目标通过对应排行 DOM 按钮下钻，Sankey 图本体仍为鼠标点击）；自动刷新在
    手动刷新/切换窗口/筛选后重置 60s 计时；
  - `/screen` 安全态势大屏（2026-12-23）：三维地球依赖浏览器 WebGL；无 WebGL 或运行中 WebGL 上下文丢失（`webglcontextlost`，`data-webgl-reason="lost"`）时停止循环并显示中文降级提示（「当前环境无法渲染三维地球」/「WebGL 上下文已丢失」），其余面板仍正常；headless Chromium 需在 `screen.spec.ts` 局部以 `--use-gl=angle --use-angle=swiftshader --enable-unsafe-swiftshader --ignore-gpu-blocklist` 启用真实 WebGL，其他 22 个 spec 不受影响。地球国家标签最多显示 10 个，按告警数排序，投影重叠时可能相互遮挡（未做标签避让/碰撞检测）；真实模式初始加载与 SSE 的连接竞态由「流首次 `open` 后补拉 + `mergeScreenAlerts` 合并」兜底，`onLag`/`onReconnectGap` 走同一单次在途去重补拉；初始加载失败/重试恢复、无国家码提示与首次 `open` 补拉用 `page.route` mock 的 E2E 覆盖，但真实网络断连后的重连缺口仍无专门 E2E；`?demo=1` 数据为静态演示（不请求告警接口与 SSE），页面可见标记「演示数据 / 非真实告警 / 演示模式」；页面为 full-screen 固定深色布局（不随主题切换，`position: fixed; inset: 0; overflow: hidden`），仅针对 1920×1080、1440×900、1280×720 布局验证，未覆盖更小屏幕；`screen.spec.ts` 的 WebGL 像素断言依赖 SwiftShader 渲染且截图时隐藏标签，真实 GPU/其他浏览器未实测；`screen.spec.ts` 三视口无溢出用例同时覆盖页头时钟两行几何（`meta` 与时间不重叠、时间/日期格式、`clock` 在 header 内且不与 `brand`/右侧控件重叠）。
  - 总览已知限制：无环比（`overview` 不返回前一窗口）；无传感器历史 sparkline
    （`/api/v1/sensor` 只返回当前值/累计值）；Top 列表最多 10 条（协议 Top 12）；
    筛选视图不显示全局流量/应用层/Top 端口/最近告警模块（总览才显示）；默认
    窗口 24h；趋势桶名义 1h=12/24h=24/7d=7，按 epoch 对齐可能为 13/25/8（与
    `/api/v1/dashboard` 同口径，首桶为部分桶）；筛选视图 URL 显式带 `from`/`to`
    时页头不显示窗口分段，需移除「时间范围」chip 才能切换预设；总览趋势中的
    告警趋势图中未知告警级别不单独堆叠（只计入总数并有文字注记；页头时间分布条另以「其他级别」中性段展示，见下条）；Sankey 聚合相关限制（真实资产组名 `__other__` 与合成 id 冲突、即使某列 ≤8 未触发合并真实 id `group:__other__` 仍被精确 id 判定视为不可点击的合并节点并触发 `hasOther` 说明、48 标签阈值不可达、依赖真实 ClickHouse 的 6 个 ignored 用例未执行、无 `DashboardSankey` 组件/DOM 测试）见 `CONTEXT.md`「攻击关系 Sankey 聚合改造（2026-12-28）」小节；
  - 总览页头时间分布条（2026-12-20）：测试覆盖包括
    `web/src/lib/overview/timeline.test.ts`（桶合并与部分桶裁剪、同网格重复点
    累加、乱序排序、窗口外点过滤、6 位微秒 RFC3339、60 桶/400 刻度防御上限、
    告警 22px/2px 与流量 6px/1px 缩放、未知级别 other 段（部分/全未知/
    `count<sum`/重复+未知组合）、全零空态、1h/24h/7d 对齐刻度、7d UTC 日桶
    显示北京时间 08:00、tooltip/`aria-label`/窗口汇总「时间分布（北京时间）：」）、
    `web/src/lib/components/overview/layout.test.ts` 的时间条静态契约
    （`data-testid`、根 `role="group"`/非 `aria-hidden`、SVG `aria-hidden`、
    主题 token 含 `--color-ink-4`、tooltip `id`/`aria-describedby`/
    `w-[min(18rem,100%)]`/`top-full`/`pointer-events-none`/`print:hidden`、
    motion-reduce、总览/筛选传参），以及后端 `overview.rs` 单测与
    `tests/overview.rs` ignored 真 ClickHouse 用例（`traffic.trend` 同网格、
    零填充、对齐/非对齐桶、`[from, to)` 半开边界与按桶求和）。E2E 新增
    `web/e2e/specs/overview-timeline.spec.ts`（8 个常规用例 + 1 个受
    `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例），`web/e2e/specs/` 当时共 16 个
    spec；隔离远端全量 `scripts/ci.sh e2e` Playwright 51 passed（约 1.9m；新增 8 +
    既有 15 spec 43 无回归），`pnpm -C web lint`、`pnpm -C web build` 通过；8 张真实
    截图已生成到 `本机临时截图目录`（tooltip 图已目视确认
    提示框在端点行下方、未遮挡端点；未逐张人工视觉审查）。仍存在的限制：
    时间条只展示当前总览窗口（1h/24h/7d）内的分布，不支持缩放或与下方图表联动
    选区间；7d 桶按 UTC 日对齐，桶边界在页面上显示为北京时间 08:00；筛选视图
    不展示告警/流量分布（预设窗口只保留刻度与平基线，自定义 `from`/`to` 隐藏整条
    时间轴）；「其他级别」在浅色主题下使用中性色 `--color-ink-4`，与 sev4
    较接近，但 tooltip 与 `aria-label` 文案可区分；`scripts/ci.sh` 的
    `clickhouse` 阶段在 `SENTINEL_TEST_CLICKHOUSE=1` 时同时运行
    `clickhouse_migrate --ignored` 与 `overview --ignored`，也可用
    `SENTINEL_TEST_CLICKHOUSE=1 … cargo test -p sentinel --test overview -- --ignored --nocapture`
    单独执行；默认并行线程下既有 `clickhouse_migrate` 用例偶发超时，单线程或
    重跑可通过；
  - `/api/v1/overview` 缓存与超时：三个固定 preset 槽互不驱逐；同一 preset 的并发 miss 共享一次 in-flight 装载，所有等待者收到同一结果（成功、错误或空结果都会共享一次）；装载结束即清除 in-flight，错误/空结果不持久缓存，下一次请求可重试；只有非空成功结果从装载完成时刻起缓存 30s。每个请求的 `query_timeout` 覆盖等待加加载全过程；发起请求被取消或超时时，守卫立即清除 in-flight 并以固定 503 `clickhouse is unavailable` 唤醒等待者（不挂起、不缓存）；不同 preset 的槽位独立、互不阻塞、互不驱逐。共享错误仍映射：503 固定文案，其它 500 `internal server error`（500 路径等待请求可能各自记录一次日志）。
    缓存仅在进程内，重启后清空、多实例不共享；开发服务器两个既有 `/var/lib/sentinel`
    权限环境失败保持记录（`backup::tests::force_cleanup_guard_rejects_dangerous_directories`
    与 `api_surface::reads_are_open_to_every_role_and_settings_are_admin_only`，见
    §4.4），本轮未改目录权限或测试逻辑；
  - 双主题工程限制：主题预绘内联脚本依赖 CSP `'unsafe-inline'`（§2.2）；默认
    深色主题下 `chartPalette('dark')` 的 hex 与 `app.css` 深色 token 必须同步，
    由 `tokens.test.ts` 校验但新增图表色仍需两边同改；`tokens.test.ts` 不校验
    `prefers-contrast`（仅 `app.css` 的 CSS 规则）与打印样式；浅色/深色切换只在
    浏览器本地持久化（`sentinel.theme.v1`），不随用户/服务端同步；未做跨浏览器
    主题截图回归（仅 Chromium 验证）；
  - 遗留限制（2026-12-20 复审后）：流量协议最多 12 条但协议色板只有 10 色
    （`chartPalette.eventType`/事件类型色板 10 色循环），第 11/12 条会复用第
    1/2 条颜色（不影响文本/计数区分；如需唯一色需扩展色板 token）；事件类型色板
    仍保持 10 个固定映射（`behavior`、5 个新增 `behavior_*` 事件类型、`remote_access`
    与 `protocol_anomaly` 走确定性 hash 回退到同一 10 色色板，可能与其他类型同色，
    文本/图例仍按事件类型区分）；打印时 CSS
    token 与 `chartThemeStore` 回落浅色已实现并有单测，但真实浏览器打印预览/PDF
    的 `beforeprint` 到 ECharts 重绘时序未做人工端到端验证，Linux 打印/PDF 未验证；
    显式 `from/to` 的「自定义时间范围」UI、Sankey 资产组 DOM 按钮键盘操作、
    `prefers-reduced-motion` 下 ECharts 重绘目前仅由单测/静态覆盖，无专门 E2E；
    除顶部导航由 `top-nav.spec.ts` 覆盖 320×640 外，1280 宽与其余页面 320/375 窄屏未人工复查（现有 `responsive.spec.ts` 为 1920/1440/1366/
    1080/720 五视口、六页面无横向溢出 + KPI 网格断言）。
- **影响**：极端配置值/导入边界仍需依赖后端错误；组件级回归依赖
  E2E 与纯函数单测；首次进入总览/含图表页面图表加载体积较大；跨设备主题选择
  不一致由浏览器本地存储决定；未知告警级别在趋势中不可见（仅级别分布与文字
  注记）；打印/窄屏仍需目标环境目视确认；统一暂存队列仅存在内存，刷新/关闭会
  丢失未保存更改，重启健康等待超时与真实控制通道行为需目标环境复核。
- **规避**：页面本地校验作为预检，最终看后端 400 `field` 中文提示；
  无 DOM 单测处用 E2E 与后续补测；新增 token/
  图表色时同步 `app.css` 与 `palette.ts` 并跑 `pnpm test` 的 `tokens.test.ts`；
  显式 `from`/`to` 的筛选视图先移除「时间范围」chip 再切换预设窗口；保存前检查
  队列并留在页面等待重启恢复，超时先用面板诊断/继续等待与重试检查，不直接刷新。
- **后续阶段**：补组件 DOM 测试（如引入 happy-dom/jsdom）、ECharts 按需打包、
  `AlertDrawer` 警告清理、总览环比/sparkline 数据源、未知级别趋势堆叠、
  CSP 收紧、未迁移域（告警处置/抑制、资产/网段、用户/令牌、规则页动作）接入统一
  队列与真实重启/NTP 宿主验证（后续迭代）。

- 告警聚合合并 main #36 后当前测试基线：Rust `cargo test --workspace` **865 passed / 0 failed / 26 ignored**（`alert_groups` ignored **3 passed**）、Vitest **77 个测试文件 / 990 个用例**、Playwright E2E **24 个 spec / 110 passed**（约 4.1m；设 `SENTINEL_ALERT_GROUP_SHOTS_DIR` 时 111 passed，`alert-groups.spec.ts` 5 个常规用例 + 1 个截图用例）；最终以 `scripts/ci.sh` 复跑为准。

### 4.7 浏览器支持（限制）

- **现状**：E2E 在 Playwright Chromium 1.66.0 上验证；未验证 Firefox/Safari/旧版
  浏览器。前端要求现代常青浏览器（需支持 CSS 自定义属性、`:root[data-theme]`、
  `color-scheme`、`localStorage`、`matchMedia`/`beforeprint`/`afterprint`、
  `@media (prefers-contrast: more)` 与 `@media (prefers-reduced-motion: reduce)`；
  不支持者会忽略增强样式，回落到默认可读状态）。打印媒体下 CSS token 与
  ECharts/DOM 调色板均回落浅色（有打印调色板单测），`prefers-reduced-motion`
  下 ECharts 动画关闭。
- **影响**：极旧浏览器可能不兼容 Svelte/Tailwind 输出或主题 token；**Linux 系统
  打印/PDF 与真实打印机未做端到端人工验证**，1280 宽与部分窄屏组合也未人工复查；
  纸张/PDF 视觉与分页可能因浏览器而异。
- **规避**：使用当前主流版本 Chromium/Chrome/Edge/Firefox/Safari；不提供 IE；
  打印前在目标浏览器预览，必要时手动切浅色或调整缩放。
- **后续阶段**：如有明确客户浏览器矩阵，再补跨浏览器 E2E、1280/窄屏与打印/PDF
  目视回归。

## 5. 备份、恢复与升级

### 5.1 备份包不加密、不签名（限制）

- **现状**：备份 bundle 为 `0700`/`0600` 目录/文件，包含明文 active secrets；
  不加密、不压缩、不签名；manifest 只记录哈希与键名（不含 secret 明文），但
  bundle 中 `secrets/active/<slug>`（如 `storage.clickhouse.password` 对应
  `storage-clickhouse-password`）是明文。
- **影响**：备份介质访问控制失效或传输泄漏会暴露 secret；无法验证来源真实性
  （依赖外部渠道/sidecar）。
- **规避**：备份放受控本地盘/加密存储/加密传输，仅 `sentinel`/授权用户可读；
  分发/存储按敏感数据管理；定期清理旧备份。
- **后续阶段**：如合规要求，评估 age/gpg 或 KMS 加密与签名（非 P4 范围）。

### 5.2 备份/恢复的组件级边界（限制/未验证）

- **现状**：
  - 恢复不是跨组件事务：中途组件失败可能留下部分已恢复本地数据，需清理/
    `--force` 重跑；报告会指出失败项，但组件 I/O/ClickHouse 操作经 `?` 提前返回的
    错误不会渲染已部分收集的完整报告。
  - 进程被 SIGKILL 等强杀可能残留 bundle 输出/暂存目录临时 zip（
    `sentinel-backup-*`/`sentinel-restore-*`）或目标旁 `.restore-*` 文件；正常错误
    路径有 guard，SIGKILL 无 trap 需手工清理。
  - 严格模式要求采集窗口写入静止（或 `--allow-concurrent-writes` 接受 ClickHouse
    精确校验降级）；`pcap.ring`、pending secret、`$CREDENTIALS_DIRECTORY` 明文值
    不备份；`config_versions` 历史快照旧路径不重写（仅 applied 与 desired 重定基）；
  - ClickHouse 原生备份恢复保留 table UUID/schema，不支持跨 ClickHouse 版本向后
    降级；恢复期间目标库表被替换/`--force` 先 drop；
  - 源 SQLite 存在 `-wal` 但缺 `-shm` 时只读快照助手拒绝创建 sidecar；
  - `pcap.flows_dir` 相对路径历史行靠配置前缀/transform 映射，依赖恢复主机目录
    语义。
- **影响**：极端中断/满盘/跨版本场景需要人工介入；在线备份无法保证 CH 逐表精确
  校验（但 SQLite/配置/secrets/PCAP 仍各自按哈希校验）。
- **规避**：按 `RUNBOOK.md` §3 在低写入窗口或停写做严格备份；保留空间与权限；
  中断后按临时文件命名规则清理；恢复前 `backup verify`；恢复后跑 `doctor`/
  `schema status`/健康检查。跨 ClickHouse 版本升级前先做逻辑验证或同版本恢复。
- **后续阶段**：P5 已交付自动备份/恢复演练（临时 CH 容器，自动 smoke 步骤 j）与
  UAT M9 目标环境真实路径演练步骤（`docs/UAT.md` §7.8/§8.9）；目标环境真实路径
  演练仍未执行，完成前不得视为通过；如需要可加事务编排/清理工具（后续）。

### 5.3 升级/回滚的脚本与测试边界（限制/未验证）

- **现状**：升级失败自动回滚只恢复二进制并重启旧服务，不自动回滚已完成的 schema
  迁移（要求向前兼容）；破坏性迁移需 `--restore-backup --force` 或 `--force-schema`
  （仅确认兼容时）；旧 metadata 无 `schema_before/after` 无法检测新迁移；无
  `inspect` 工具（当前二进制过旧且未传 `--inspect-binary`）时 rollback 降级为直接
  读 SQLite 并跳过配置内容比对与 ClickHouse 行数检查；`--restore-backup` 失败或
  替换失败保持服务停止并保留现场；`state-dir` 信任 metadata 的 `--start-command`
  等字段（已做权限/属主/symlink 校验，必须 0700 受控）；旧备份/`previous` 不自动
  清理；升级/回滚只比较 sha256/本地 metadata，不验发布包签名。
- **影响**：运维需理解迁移向前兼容与回滚限制；旧版本兼容性检查可能降级。
- **规避**：严格遵循 `UPGRADE.md`；破坏性 schema 变更必须附带恢复方案；升级前
  保留备份与旧二进制；用 `--inspect-binary` 指定可检查工具；受控维护窗口执行。
- **后续阶段**：P5 已交付 UAT M4 真实 systemd 完整演练步骤与既有 pidfile 演练
  证据；真实 systemd 目标机完整演练仍未执行（待 UAT M4），不视为通过；后续可加
  发布包签名验证/自动备份清理策略。

## 6. 可观测性与故障行为

### 6.1 未采集字段与边界（限制）

- **现状**：`bandwidth_bps`（Suricata decoder bytes 未映射到
  `sensor_stats`/telemetry）与 flow/stream memcap 仍为 `not_collected`；
  `sensor_stats.clickhouse_parts` 当前管线恒写 0（如实读取已有列，不是
  `not_collected`）；applied 回退目前没有单独字段标明配置来源（file vs applied
  snapshot）；`no_events` 的 API 无历史事件时以进程启动时间为参照（启动后满 10
  分钟才告警），CLI 在 CH 可用且从未有事件时也触发；PCAP retention 用“投影用量
  > 水位”（`>`）而 `disk_high` 用 `>=` 水位，边界差异已记录；`/sensor` 的
  host/rules spawn_blocking 超时后任务不取消、GeoIP SQLite 查询 2s 超时；未做
  真实慢服务耗时基准。
- **影响**：不能从页面/CLI 直接看实时带宽或 memcap；极端慢盘/慢 CH 下后台读取
  任务可能继续完成但不影响请求返回；启动初期 `no_events` 判定有 10 分钟宽限。
- **规避**：带宽/丢包用 Suricata stats、`kernel_drops` 与系统网卡计数交叉核对；
  memcap 在 Suricata 配置/日志查看；慢查询用日志与 CH 监控。
- **后续阶段**：如 Plan 要求带宽/memcap 指标，再映射到 `sensor_stats` 与页面。

- **TLS 扩展字段依赖配置**：裸 `- tls` 仍输出基础证书字段（`subject`/`issuerdn`/
  `subjectaltname`，无证书流为 `tls:{}`），但 SNI/version/fingerprint/serial/
  notbefore/notafter 需 `extended: yes`，JA3/JA3S/JA4 还需顶层
  `app-layer.protocols.tls` 的 `ja3-fingerprints: yes`/`ja4-fingerprints: yes`；
  SAN 不依赖 `extended` 或指纹开关。旧版渲染配置可能缺少这些开关；模板已补齐，
  已有部署需要重新 render/apply Suricata 配置并重启 Suricata 后生效，历史数据不回填。

### 6.2 规则/资产/通知的已知限制（限制）

- 规则源失败第三次告警内存去重（重启重复发）；规则 `flock` 需本地文件系统；
  `rules.status.json` 状态快照而非历史（历史看 `rule_updates`）；旧 URLhaus/
  ThreatFox 导出 410（v2 用 `{auth_key}` URL 路径模板），未配置 Auth-Key 的源
  以 `needs_auth_key` 跳过且不计失败；ThreatFox/URLhaus 导出超每日字节限额返回
  429，可能整轮保留 last good；下载源畸形行跳过并 warning 计数（本地覆盖严格
  解析），空或全畸形仍失败回退；`max_failed_rules` 默认 0 时真实大源若含被
  `suricata -T` 拒绝的规则会整轮失败（可调，见 §1.4）；SSLBL 证书 rules 可能
  滞后（见 §1.4）。可选示例源 IPsum（`format = "ip-list"`，默认不启用）噪声与
  误报偏高（含 Censys/Shodan 等扫描器），告警/日志量可能明显增加，建议先观察或
  选 `levels/4.txt`；最多 1 个 `ip-list` 源（SID 段 `908000000..=908999999`），
  超限/畸形行按宽松解析并汇总 warn，0 条有效条目按空 payload 失败回退 last good；
  旧版缓存 state 无 `format` 字段时，同一升级中同源同 URL 切换格式可能持续 304
  失败直到上游变化（可用性边界，见 §1.4）。
- syslog 外发仅 live 插入路径（重放/spool 重试不外发，at-most-once）；队列满丢弃
  计 `syslog_dropped`、发送失败计 `syslog_send_failures`；已确认/已关闭 triage
  状态不过滤外发（抑制过滤已实现但不看 triage 状态）。抑制扩展为
  `src_ip`/`dst_ip`/`cidr`/`port`/`domain` 与周/时段/跨午夜时间窗（按 `rules.timezone`，
  默认 UTC，跨午夜后半夜按窗口开始日算星期；域名为原始告警记录 DNS query/TLS SNI/
  HTTP Host 精确匹配、不支持通配符、无域名不命中）；抑制只过滤 syslog 外发，
  不改变告警入库/列表/总览/SSE，列表不标记 suppressed；唯一键仍为
  `(match_type, match_value)`，时间窗字段随旧库升级默认每天/全天；切片 6 说明见
  `CONTEXT.md` 文末。
- 抑制过滤边界：`serve` 启动时若整次 `suppressions` 查询失败（SQLite 锁/损坏），
  只记 warn 并**禁用抑制过滤**（继续外发、不启动刷新任务，也不自动重试加载），
  需修复 SQLite 后重启；单行无效 `match_type`/`match_value`/时间窗/`expires_at`
  只 warn 跳过该行，不影响其它规则；API 列表对损坏的窗口列降级为每天/全天并保留
  行 id 以便删除；`GET /suppressions` 不标记告警是否被抑制。
- 告警 `q` 忽略、SSE 水位+30s 宽限期等见 §2.5/§4.4。
- 周期行为检测（默认关闭、重启生效、查询/候选上限与长尾、启发式误报、首轮基线、
  状态表逐条 upsert、冷却仅投递成功后记录、`flow_id=0` 无关联/时间线/抓包（PCAP
  列表与导出返回空）、新增模型冷启动种子窗口受保留期与 LIMIT 截断、180 天 seen
  淘汰后旧值可能再告警、GeoIP 缺失时 new_asn 静默跳过、自签证书仅 DN 文本启发式、
  外传仅已结束流等）见 §4.11；告警证据区只展示已知证据键见 §4.11。
- 资产更新/告警富化按入库时当前资产表；改资产/组后历史行不回溯重写（`asset_group`
  筛选有兜底，见 §4.4）；资产画像告警按名称匹配历史行，改名后旧告警不回溯；
  flows/dns/tls/http 无资产列，画像事件按当前资产网段 IP 关联，网段变更后旧事件
  可能进入/离开画像（口径见 §4.4）。

### 6.3 PCAP 全量 ring 配置化与留存分级（限制/未验证）

- **模式语义**：`pcap.mode` 取值 `alerts`（默认，`pcap-log conditional: alerts`）、
  `all`（全流量 ring，渲染去掉 conditional）或 `off`（渲染不含 `pcap-log`，serve
  不启动 PCAP 提取/留存）；显式 `mode` 优先，旧配置 `enabled=false` → `off`、
  `full_capture_ring=true` → `all`、否则 `alerts`。`pcap.enabled`/
  `full_capture_ring` 保留为兼容字段；Settings PATCH 修改旧字段时按旧映射解析
  有效 mode，仅在有效 mode 变化时回写 `mode`，同请求显式 `pcap_mode` 优先。
- **预算校验**：`ring_file_bytes`（默认 128 MiB，Suricata 8 最小 4 MiB）、
  `ring_max_files`（默认 32）、`ring_budget_bytes`（默认 8 GiB，≥
  `ring_file_bytes * ring_max_files`）非法时 `config check` 失败、settings PATCH
  400 带 field；`per_flow_max_bytes <= max_bytes`、`retention_days` 1..36500、
  水位 (0,1] 等既有校验保留。Suricata 实际 ring 总上限还受 worker 数影响
  （`limit * max-files * threads`），`ring_budget_bytes` 是 Sentinel 留存预算，
  两者不强制相等：代码默认按 2 worker × 32 文件 × 128 MiB = 8 GiB 估算，8 核部署
  推荐 `capture.threads=4` + `ring_max_files=16`（4 worker × 16 文件 × 128 MiB =
  8 GiB），与默认预算一致。
- **留存行为**：flows 留存规则不变（按年龄/`max_bytes`/水位删除 `*.pcap.zst` 并
  删除 `pcap` 行别名）。ring 清理**仅在 `mode=all`** 执行：按文件 mtime 最旧优先、
  `retention_days`、`ring_budget_bytes` 与 filesystem 水位清理 `ring_dir` 顶层
  `*.pcap`；不递归、不跟随 symlink、不写 `pcap` 表也不删除任何 `pcap` 行。每个
  worker 最新文件（按 `sentinel-alert-<worker>-<ts>.pcap` 解析）与 120 秒内修改
  过的文件受保护；因此活跃文件或受保护文件本身超过预算时占用会暂时高于预算（日志
  debug 记录）。权限不可读/非目录/不存在目录安全处理（不存在视为空；读取失败
  计 `retention_failures`/日志，不阻塞 flows 留存）；`mode=off` 时留存整轮跳过，
  `alerts` 模式不清理 ring 目录，旧 ring 文件需由 Suricata `max-files` 轮转或人工
  处理（切换到 `all`/`off` 不会自动清旧 ring）。ring 清理与正在写入文件的竞争
  依赖命名/mtime 保护，仍可能存在极端情况下 Suricata 打开文件后被并发判为非活跃
  的窗口，生产需关注 Suricata 日志。
- **未验证项（真实 SPAN/性能）**：测试服务器无真实 SPAN，无法验证 `mode=all` 在
  真实双向镜像与持续线速下的磁盘写放大、I/O 抖动、ring 轮转/丢包、Suricata CPU/
  内存与 Sentinel 60s 清理并发行为；合成/临时目录与 `suricata -T` 只证明配置可
  渲染/加载与留存逻辑单测，不代表生产容量或丢包已验收。全量 ring 可能显著增加磁盘
  写入与占用，启用前需按流量、保留天数与预算评估磁盘容量并做现场验证。
- **运行中策略与重启语义**：`pcap_policy.mode`/`ring_cleanup_enabled`/目录/占用
  与预算报告运行中 PCAP 任务实际值（来自启动时 `PcapRuntimeSettings` 与热更新锁），
  另返回 `configured_mode`/`restart_required`；`pcap.mode`/`ring_file_bytes`/
  `ring_max_files`/公共目录/`flows_dir` 变更 apply 后未重启时 `restart_required=true`
  且运行中策略不变，重启 `serve` 后才一致。TOML 中显式 `mode` 与旧字段冲突时显式
  mode 优先（已文档化）；同一 settings PATCH 同传冲突的 `pcap_mode` 与
  `pcap_enabled`/`pcap_full_capture_ring` 返回 400 `field=pcap_mode`。旧字段
  `enabled=false` 优先于 `full_capture_ring=true`（映射 off）；旧字段无实际有效
  mode 变化不会写 `mode`/触发重启。
- **其他口径**：`pcap_policy` 占用扫描有 5 秒进程内短 TTL 缓存（按 flows/ring
  目录路径为键，flows 递归 depth≤4 `*.pcap.zst`，ring 顶层 `*.pcap`），超大目录/
  慢盘首次扫描仍可能影响 `/sensor` 响应时间，缓存命中时最多 5 秒延迟；多实例/
  多进程各自缓存，不共享；`/sensor` 的 `disks` 采样已纳入解析后的 ring 目录。
  flows 与 ring 清理相互独立：`flows_dir` 读取失败计 `read_failures` 并继续
  `mode=all` ring 清理，ring 根 symlink/非目录/文件系统根/与 `flows_dir` 重叠会被
  拒绝并计失败；ring 条目 symlink/子目录/非 `.pcap` 跳过；remove_file 失败与
  读取失败都会计入 `retention_failures`（与 flows 口径一致）。ring 水位投影会先
  扣除年龄/预算已选文件，避免多删（flows 同样修正）。`get-settings` 已带
  `pcap_mode` 与 ring 字段，`retention-policy.json` 增加
  `mode`/`effective_ring_dir`/`ring_cleanup_enabled`/ring 预算字段；
  `pcap.mode`/`ring_file_bytes`/`ring_max_files` 变更需重启 `serve`（并让
  Suricata 加载新渲染配置），`ring_budget_bytes` 为热生效。

## 7. 稳定性、容量与环境未验证项

### 7.1 24 小时稳定性未验证（未完成，UAT M2）

- **现状**：S8 实际跑的是 600s 缩短版 soak（`SOAK_DURATION_SECONDS=600`、
  `SOAK_RATE=50`），PASS：发送 29990/600s（achieved 49.98 ev/s）、0 丢失 0 重复、
  spool 全程 0、`parse_errors=0`、health 61/61 200、SIGTERM 优雅停止、SQLite
  `integrity_check=ok`；RSS 43.04–46.32 MB，预热后斜率 5.10 MB/h、总增长 0.82 MB
  （未触发泄漏判据）。PLAN §12.6 的 24h（86400s）目标未在当前会话跑满。
  P5 自动 smoke（`docs/UAT_EVIDENCE.md`）只验证功能链路，未跑 24h soak；该目标
  仍属 UAT 真实环境 M2（`docs/UAT.md` §8.2）。
- **影响**：10 分钟窗口不能证明长期无泄漏/无退化，未覆盖 CH merge/compaction、
  SQLite WAL checkpoint、spool 长期累积与 allocator 碎片；外推 24h 约 122 MB 只是
  线性外推，不是验证。
- **规避**：在目标硬件 + release 二进制运行默认 24h soak（见 `RUNBOOK.md` §9 与
  `docs/UAT.md` §8.2），确认磁盘/日志轮转/CH 保留；监控内存斜率、VmHWM、
  queue/spool、逐表计数与 cleanup；保留报告。
- **后续阶段**：UAT M2 必做出口项；未跑满 86400s 前不得记为通过（P5 未关闭）。

### 7.2 300 Mbps 线速与真实 SPAN/Suricata 解码未验证（未完成，UAT M1/M3）

- **现状**：`perf-smoke.sh` 只测合成 EVE 事件速率：默认 100/500/1000/2500 ev/s ×
  15s 四档全 clean（最高 achieved 2466.67 ev/s），扩展 5s/档探针 5000/10000 ev/s
  也 clean（最高 achieved 9600 ev/s），CPU 随速率增长至 82.73%/最大 100%，未探到
  饱和上限；这些是 debug 二进制、同机 ClickHouse（4 vCPU/8 GiB），不是网络 Mbps，
  也不是真实 Suricata 解码/规则匹配/SPAN。600s soak EVE payload 18.26 MB 约
  0.24 Mbps，与 300 Mbps 相差多个量级。真实 SPAN 单方向只用合成单向 EVE 验证过
  不崩溃/入库正常；`suricata-restart` 的 EVE 客户端与 bad-rules 的 reload socket
  为 Python 模拟（`suricata -T` 是真实 `/usr/bin/suricata` 8.0.8）。P5 自动
  smoke 仅合成 EVE/合成 ring/loopback，不等价真实 SPAN；真实环境验证仍属 UAT
  M1/M3（`docs/UAT.md` §8.1/§8.3）。
- **影响**：不能宣称 300 Mbps 线速或真实 SPAN/真实 Suricata 全链路达标；cycle
  性能数字不代表 release。
- **规避**：在带 SPAN/TAP + 真实 Suricata 8 的目标环境按 PLAN §8.1/`RUNBOOK.md`
  §9/`docs/UAT.md` §8.1、§8.3 执行，记录 `kernel_drops`、Suricata stats/自身丢
  事件日志、Sentinel 指标、CH 写入延迟与磁盘/CPU/内存；发布前用 release 二进制
  重跑 soak/perf-smoke。
- **后续阶段**：UAT M1/M3 必做出口项；真实 SPAN 5 天与 300 Mbps 1 小时未执行前
  不得记为通过（P5 未关闭）。

### 7.3 演练环境与降级路径限制（未验证/限制）

- **现状**：故障演练在测试服务器（非 root）执行；`disk-full` 主路径用 32 MiB
  tmpfs 真实填到 85%/100%，未测真实物理盘/配额/inode 耗尽/长期满盘 WAL 多重恢复；
  `disk-full` 强制降级路径只验证不可写 spool 错误计数与进程存活，不伪造满盘，
  明确标注 DEGRADED；Flaky health 在共享/高负载主机可能瞬时 503，soak 脚本按
  容差记 warning（≤10% 样本、连续 <3、最终 ok 且 `/sensor` 数据面健康），本次
  600s 干净运行 0/61 异常；PCAP/规则/GeoIP 在 soak 中关闭，不验证长期并发；演练
  脚本自身被 SIGKILL 时无 trap 清理，需按输出手工清理；`no_events` 10 分钟阈值
  在演练中未真实等待（空 sensor 触发路径 + 单测覆盖）。SIGKILL 会丢尚未落 spool/
  未提交的内存数据（已提交+已落 spool 不丢不重已验证）。
- **影响**：生产真实满盘/慢盘/inode/长时间故障需现场判断；健康 503 单次不等于
  数据面故障。
- **规避**：生产保持磁盘余量、监控告警；排障组合 `/api/v1/sensor`、`sensor
  status` 与 CH 行数；不依赖单次 health；脚本中断后按 `RUNBOOK.md` §7 清理；对
  内存数据边界使用 spool/停止窗口管理。
- **后续阶段**：P5 已交付 UAT M1/M3/M9 的真实环境验证步骤与自动 smoke 合成
  路径证据；真实/目标存储与真实 Suricata/SPAN 环境补充验证仍属 UAT 待执行项，
  未完成前不得视为通过。

### 7.4 GeoIP 离线匹配未验证（未验证，UAT M6）

- **现状**：仓库不含 `.mmdb` fixture/GeoIP 数据库（不打包、不自动下载）；
  `scripts/ci.sh geoip` 需要 `SENTINEL_GEOIP_TEST_DIR`（或
  `SENTINEL_GEOIP_TEST_CITY_MMDB`/`SENTINEL_GEOIP_TEST_ASN_MMDB`），P4 复跑因
  环境无 fixture 记为 `SKIP`（`docs/P4_ACCEPTANCE.md` §8.1）；P5 自动 smoke 未
  覆盖真实 `.mmdb` 离线匹配，真实库 `geoip reload`/`geoip show`/告警国家与 ASN
  字段填充/`geoip_expired` 告警未在目标环境实测。2026-12-23 在测试服务器只读查询
  线上 267 条告警：`dst_country` 非空 257（CN 254、DE 2、US 1），`src_country` 非空
  2（源多为 10.x/192.168.x/127.0.0.1 私网/回环 261/267），`dst_asn`/`dst_org` 富化
  正常；告警详情已在「地理信息」小节展示中文国家名与 ASN，空国家私网显示
  「内网地址，无地理归属」、公网无记录/占位代码显示「未知」。
- **影响**：不能仅凭现有自动测试宣称真实 GeoIP 库离线匹配、过期告警与署名展示
  已在目标环境通过；fixture 测试与真实库行为需在持有许可数据库的验收机确认。
- **规避**：按 `docs/UAT.md` §8.6（M6）准备 fixture 或获授权的 MaxMind GeoLite2 /
  DB-IP Lite `.mmdb`（遵守 `THIRD_PARTY.md` 署名与许可，不自动下载/不打包），
  执行 `scripts/ci.sh geoip` 或 `sentinel geoip reload`/`geoip show`，核对新告警
  `src_country`/`dst_country`/`src_asn`/`dst_asn` 与过期告警；证据与现状见
  `docs/P4_ACCEPTANCE.md` §8.1 与 `docs/UAT.md` §8.6。
- **后续阶段**：UAT M6 待执行项；未验证前不得记为通过。

### 7.5 Suricata AF_PACKET ring 与冷启动超时（已缓解，需重新渲染生效）

- **现状**：AF_PACKET 模板此前缺 `ring-size`，Suricata 按
  `max-pending-packets * 2 / threads` 推导（默认 `max-pending-packets=1024`、8
  线程只有 256 包/线程），配合 1 MiB `block-size` 每 worker 只有一个块；44.160
  真实流量实测持续约 3.5% 内核丢包。模板已补 `ring-size: 16384`（约 26
  MiB/worker，8 worker 约 208 MiB），44.160 补后实测丢包降为 0；`buffer-size`
  只是 SO_RCVBUF，不决定 mmap ring。大规则集（~53.7 万条）冷启动实测 877 秒，
  超过 systemd 默认超时或常见的 300 秒 drop-in，通用
  `suricata.service.d/sentinel.conf` 已补 `TimeoutStartSec=1800`。
- **影响**：只改仓库模板与通用 drop-in，不会改动已部署主机的
  `suricata.yaml`/额外 drop-in。未重新渲染或仍被排序靠后的 drop-in（如
  `zz-*.conf`）以更短 `TimeoutStartSec` 覆盖的主机，仍会缺少 ring-size 或启动
  超时被杀；44.160 主机侧另行处理。
- **规避**：升级后执行 `sentinel capture render` 并重启 Suricata，用
  `suricata --dump-config -c /run/sentinel/suricata.yaml | grep '^af-packet\.0\.ring-size'`
  确认 `af-packet.0.ring-size = 16384`（配置路径不同时按实际路径传）；用
  `systemctl show suricata -p TimeoutStartUSec` 确认启动超时未被后续 drop-in
  覆盖（修改后先 `systemctl daemon-reload`）。
- **后续阶段**：模板/配置已固化；真实 300 Mbps 线速下的丢包验收仍属 §7.2 的
  UAT M1/M3 待执行项。

## 8. P3 延期项在 P4 的处置与 P5 收口

### 8.0 P5 收口说明（v1.0.0）

P5 已交付：版本 1.0.0 定版与 `CHANGELOG.md` 入包；UAT 执行包 `docs/UAT.md`、
自动 smoke `scripts/uat-smoke.sh` 与证据 `docs/UAT_EVIDENCE.md` 及
`docs/uat-evidence/`（仓库文档，不随包分发；11 步 PASS、0 FAIL、0 SKIP）；P5 验收报告 `docs/P5_ACCEPTANCE.md` 与
移交记录 `docs/HANDOVER.md`（仓库文档，不随包分发）；文档收口与 2026-12-17
供应链/SBOM 复查（无新增未豁免高危，豁免口径不变）；发布包可复现构建/校验流程
（最终定版双构建与门禁在发布前校验中记录）。**仍未关闭**：UAT 真实环境 M1–M9（见 §8.2 与
`docs/UAT.md` §8）及最终定版门禁/双构建，签字前不得视为通过。

### 8.1 P3 延期/已知缺口在 P4 的处置

| P3 延期/缺口 | P4 处置 | 理由/去向 |
|---|---|---|
| 密钥非 keyring（文件存储 `secrets/active`） | 保留并加固：目录 0700/文件 0600、pending→active、备份含 active、不在 SQLite/diff/日志；文档说明不做的理由 | 后续阶段（headless 无 session bus、credential 只读不可作主存储；P5 未改） |
| 流量/事件页面 UI 未做 | 后续切片已新增 `/flows`、`/events` 与顶部统一检索，后端补齐筛选参数与 OpenAPI | 已处置（§4.1 仅余限制） |
| 规则页契约缺口（版本历史/逐条 diff/本地覆盖/源类型） | 流影切片 3 新增只读 `/rules/effectiveness`、`/rules/versions`、`/rules/versions/{version}`、`/rules/versions/{version}/diff` 与 `/rules` 有效性/版本历史页签；P4 补了安全/可观测（规则失败告警、`rule_reload_failed`、源许可归集到 `/about` 与许可文档展示、URLhaus 许可口径）；规则源 `format` 只读字段已暴露到 API/OpenAPI/UI | 版本历史/逐条 diff/有效性已落地，源类型已收敛；本地覆盖读写/游标分页/新页签提交的 E2E 仍延期（§4.2） |
| 传感器页契约缺口（瞬时 pps/带宽/事件延迟/磁盘等） | 后端 `/api/v1/sensor` 与 `sensor status` 已补齐窗口 pps/事件延迟（`eve_lag_ms`）/last_event_at/接口 up/down/磁盘/规则/告警/CH parts&disk；带宽/memcap 仍 `not_collected`；WebUI 尚未消费新字段 | 后端已处置，页面消费仍延期（§4.3） |
| 资产与告警筛选（q 忽略/处置状态筛选/列表状态/导出/关联分组/上限制） | 流影借鉴切片 1 补 `src_ip`/`dst_ip`/`dst_port`/`asset_group` 等；切片 2 补 `status` 筛选、列表合并状态、批量处置、5 分钟时序与导出（含脱敏原始告警记录）；切片 5 补 `GET /assets` keyset 分页/搜索与 `GET /assets/{id}/profile` 资产画像（告警按名称聚合，事件按网段 IP 关联）；`q`（告警列表）仍忽略、关联仍四组/200 上限、抑制/PCAP 仍无分页 | 部分处置，其余仍延期（§4.4） |
| 审计 details 缺失 / 无 HTTP 用户管理 / 令牌限制 | 流影切片 4 已新增仅 admin 的 HTTP 用户管理（列表/创建/更新角色与启停/重置口令，WebUI `/settings → 用户`）与审计 `details`（迁移 0006，脱敏+2048 字节上限）；P4 安全测试覆盖秘密不泄漏与弱口令/重置撤销 | 已处置；剩余限制见 §4.5，分支迁移/rebase 限制见 §4.9 |
| 设置页/前端测试（导入估算/无 DOM 组件单测/ECharts chunk/2 警告） | 设置页已改为保存生效（版本/草稿/回滚入口与 API 已移除）；P4 S8 Playwright 浏览器 E2E 与响应式验证补齐；无 DOM 组件单测仍缺 | 仍延期（§4.6） |
| 响应式断点 | P3 S8 已补 `wide:90rem` 与五视口无横向滚动验收；P4 未再改 | 已处置 |
| E2E/单测映射缺口 | S8 E2E 覆盖登录/告警/总览（原驾驶舱）/设置/角色/开放模式/响应式；P4 全量门禁重跑；2026-12-20 总览/双主题 E2E 断言已更新（当时 10 个 spec，含 `theme.spec.ts`；合并前各分支基线 22 个，合并 #29/#30 与大屏后共 23 个 spec / 100 passed（设 `SENTINEL_SCREEN_SHOTS_DIR` 时 101 passed），新增 `ntp-settings.spec.ts`、`overview-card-height.spec.ts`、`top-nav.spec.ts`、`rule-source-labels.spec.ts`、`topbar-search.spec.ts`、`overview-timeline.spec.ts`、`info-hint.spec.ts`、`about-license.spec.ts`、`no-upstream-names.spec.ts`、`alert-detail-layout.spec.ts`、`signature-localization.spec.ts`、`save-flow.spec.ts`（8 个用例；`e2e/mocks.ts` 提供重启/operations/health mock）与 `screen.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_SCREEN_SHOTS_DIR` 控制的截图用例），`ntp-settings`/`service-control`/`rules-auth-key`/`auth-flow`/`open-mode`/`top-nav` 等更新为队列语义；告警详情地理信息小节后实测 Vitest 75 个测试文件 / 956 个用例、Playwright E2E 23 个 spec / 102 passed（设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时 103 passed；settings-simple 后实测 Vitest 75 个测试文件 / 947 个用例、Playwright E2E 23 个 spec / 102 passed（约 3.5m）、Rust 848 passed / 0 failed / 23 ignored；历史基线：合并 #29/#30 与大屏后 Vitest 73 个测试文件 / 941 个用例、Playwright 23 个 spec / 100 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 101 passed；合并 #29/#30 后 Vitest 67 个测试文件 / 881 个用例、Playwright 22 个 spec / 92 passed；大屏单分支 Vitest 66 个测试文件 / 806 个用例、Playwright 22 个 spec / 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 93 passed）），完整门禁见 `scripts/ci.sh` | 已处置（组件 DOM 单测仍缺） |
| `asset_group` 网段匹配/兜底/SSE 近似 | 保持口径并文档化（S9/P4） | 预期限制（§4.4） |
| 其他 P3 功能延期（P4 范围外） | 见 §8.2 P5 收口与剩余项 | 留 P5/后续 |

### 8.2 P5 收口与剩余项（原 P5 待做项，不计入 P4 缺陷）

1. **真实 SPAN UAT 5 天**：P5 已交付 UAT 执行步骤/5 天每日检查模板（`docs/UAT.md`
   §8.1 M1）；测试服务器无 SPAN，自动 smoke 仅合成 EVE/ring，**真实 SPAN 双向
   采集、5 天现场 UAT、真实 Suricata 重启/坏规则/reload 行为仍未验证**，属 UAT
   M1 待用户执行项，签字前不得视为通过。
2. **24 小时稳定性**：P5 提供 M2 步骤与 `soak.sh` 默认 86400s 指引；**P4 仅
   600s 缩短版（debug），P5 未跑满 24h**，仍属 UAT M2 待执行项，不视为通过。
3. **300 Mbps 线速验证**：P5 提供 M3 步骤与 `RUNBOOK.md` §9 指引；**未验证
   300 Mbps 1 小时无丢包/真实 SPAN 解码**，`perf-smoke.sh` 合成 EVE 非 Mbps，属
   UAT M1/M3 待执行项，不视为通过。
4. **真实 systemd 安装/升级/回滚演练**：P5 已交付 staging/打包自动校验与 M4
   真实 systemd 步骤（`docs/UAT.md` §8.4）；**live root 安装/卸载/升级/自动
   回滚/`--restore-backup`/systemd 后 syslog 投递仍未实测**，属 UAT M4 待执行项。
5. **发布前依赖复查与正式包**：P5（2026-12-17）已复跑 `supply-chain.sh`（exit 0，
   `--strict` 预期仅因 dev high 豁免失败）、`sbom.py --check`（605 components，当时值；2026-12-23 加 cobe 后当前 606）
   与许可证清单生成，无新增未豁免高危；3 条 Rust unmaintained 与
   `G4-DEV-SVELTEKIT-2.70.4` 豁免口径不变（`docs/SUPPLY_CHAIN.md` §7）；正式定版
   包按显式 `SOURCE_DATE_EPOCH`/`SENTINEL_BUILD_COMMIT` 可复现构建（双构建 sha
   一致），最终 sha256 与门禁结果记录在仓库验收报告中（不随包分发）；代码签名/备份加密
   未提供，如需由用户确认后另行排期。
6. **文档与培训/交接**：P5 已交付/更新入包文档（`CHANGELOG.md`、`KNOWN_ISSUES.md`、
   `RUNBOOK.md` §9、`PACKAGING.md` 等）、UAT 执行包/证据、验收报告
   `docs/P5_ACCEPTANCE.md` 与移交记录 `docs/HANDOVER.md`（含培训提纲与签字栏）；
   **实际培训/交接与移交/验收签字仍为人工项**，待用户/接收方执行并留档。
7. **可选增强（不阻塞 P5）**：WebUI 消费 S2 新字段/大 u64 字符串化、规则页/
   告警页契约补齐、DOM 组件测试、CSP 收紧、Docker 完整链路（M8）等仍为后续
   迭代（审计 details 与 HTTP 用户管理已由流影切片 4 落地，剩余限制见 §4.5）；
   需用户在验收时确认列为后续并记录规避方案（`docs/UAT.md` §9.5、
   `docs/P5_ACCEPTANCE.md` §8.3）。
