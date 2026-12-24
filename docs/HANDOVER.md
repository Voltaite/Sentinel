# Sentinel v1.0.0 移交记录

本文件记录 Sentinel v1.0.0 的交付范围、交付物位置、环境与运维交接清单、培训
提纲、已知限制摘要及移交/接收签字栏。**本文件保留在仓库 `docs/`，不随发布包
分发**；发布包内面向运维/分析员的文档在 `/usr/share/doc/sentinel/`。验收结论
签字见 `docs/UAT.md` §10，由用户/验收人填写；本文件不代签验收结论。

## 1. 移交范围

- **产品与版本**：Sentinel v1.0.0（单传感器旁挂式网络 IDS；P1 基础骨架、P2 核心
  IDS MVP、P3 WebUI 驾驶舱、P4 运营加固、P5 验收交付）。
- **代码与构建**：仓库工作树（`crates/sentinel`、`crates/sentinel-eve`、`web/`、
  `config/`、`deploy/`、`fixtures/`、`packaging/`、`scripts/`、`docs/`）。
- **发布包**：`scripts/package.sh` 按 `docs/PACKAGING.md` 生成
  `target/dist/sentinel-1.0.0-linux-x86_64.tar.gz` 与 `.sha256` sidecar（可复现
  构建；D 片最终定版包 tarball sha256
  `517106c8cf9aa9891f53304d3c6523b5f03aac3ab9a6b3b6ce0e0428453da523`、binary
  sha256 `1de9e0b725e18131bcb4cea30cd2c7141c409490bc357f9cce6af4fb3d8a92dd`，
  见 `docs/P5_ACCEPTANCE.md` §7 与 `docs/UAT_EVIDENCE.md` §2）。
- **运维脚本**：`scripts/install.sh`、`uninstall.sh`、`upgrade.sh`、
  `rollback.sh`、`backup.sh`、`restore.sh` 与共享 `scripts/lib/`（随发布包分发到
  `/usr/lib/sentinel/scripts/`；演练/验收脚本 `package.sh`、`verify-package.sh`、
  `test-packaging.sh`、`backup-drill.sh`、`upgrade-drill.sh`、`fault-drill.sh`、
  `soak.sh`、`perf-smoke.sh`、`uat-smoke.sh` 留在仓库，不随发布包分发）。
- **文档与证据**：发布包内 11 份文档 + 许可/SBOM（见 §2）；仓库内 UAT 执行包
  `docs/UAT.md`、自动证据 `docs/UAT_EVIDENCE.md` 与 `docs/uat-evidence/smoke-6/`、
  P5 验收报告 `docs/P5_ACCEPTANCE.md`、历史证据 `docs/P4_ACCEPTANCE.md`/
  `docs/FAULT_DRILLS.md`/`docs/STABILITY.md`、全周期方案 `docs/PLAN.md`。

## 2. 交付物位置表

| 类别 | 位置 | 说明 |
|---|---|---|
| 发布包内文档 | 包内 `share/doc/sentinel/`；安装后 `/usr/share/doc/sentinel/` | `INSTALL.md`、`PACKAGING.md`、`UPGRADE.md`、`ADMIN.md`、`USER.md`、`RUNBOOK.md`、`KNOWN_ISSUES.md`、`CHANGELOG.md`、`LICENSE`、`THIRD_PARTY.md`、`SUPPLY_CHAIN.md`、`sbom/sentinel-sbom.cdx.json`（均为 `0644`） |
| 安装/运维脚本 | 包内 `share/sentinel/scripts/`；安装后 `/usr/lib/sentinel/scripts/` | `install.sh`、`uninstall.sh`、`upgrade.sh`、`rollback.sh`、`backup.sh`、`restore.sh` 与 `lib/` 共享校验库 |
| 二进制与 WebUI | 包内 `bin/sentinel`；安装后 `/usr/bin/sentinel` | release 二进制内嵌 WebUI 静态资源；版本 `sentinel 1.0.0` |
| 配置与模板 | `/etc/sentinel/sentinel.toml`（来自 `config/sentinel.example.toml`，`0640`）；安装后 `/usr/share/sentinel/rules/` 与 `/usr/share/sentinel/suricata/` | 规则覆盖模板、Suricata 配置模板（AF_PACKET/AF_XDP）、占位规则与许可说明；`/etc/systemd/system/` 下的 `sentinel.service` 与 Suricata/ClickHouse drop-in |
| 仓库文档 | 仓库 `docs/`、根 `README.md` | 包括发布包内文档源文件与不入包文档（`PLAN.md`、`UAT.md`、`UAT_EVIDENCE.md`、`P5_ACCEPTANCE.md`、`HANDOVER.md`、`P4_ACCEPTANCE.md`、`FAULT_DRILLS.md`、`STABILITY.md`、`CONTEXT.md`） |
| UAT/验收证据 | 仓库 `docs/UAT.md`（执行包/判定表/签字页）、`docs/UAT_EVIDENCE.md`、`docs/uat-evidence/smoke-6/`（50 个脱敏文件）、`docs/P5_ACCEPTANCE.md` | 自动 smoke 原始运行目录在测试服务器 `target/uat/evidence/smoke-6/`（不提交）；人工/目标环境证据建议放 `docs/uat-evidence/manual-<YYYY-MM-DD>/M1-D1..D5/` 等；不得含口令/token/cookie/私钥 |
| 演练/稳定性证据 | 仓库 `docs/FAULT_DRILLS.md`、`docs/STABILITY.md`、`docs/UPGRADE.md` §8、`docs/P4_ACCEPTANCE.md` | P2–P4 实测记录；不随发布包分发 |

## 3. 环境与运维交接清单

### 3.1 目标主机与依赖

- **主机规格（PLAN §4.1 / `docs/UAT.md` §2.1）**：8 vCPU、16 GB 内存、300 GB SSD；
  1 块采集网卡接 SPAN/TAP（不配 IP，采集口带宽大于镜像流量）+ 1 块管理网卡。
- **操作系统**：Debian 12 / Ubuntu 24.04；启用 NTP；采集网卡关闭
  GRO/LRO/GSO/TSO；`vm.swappiness=10`；管理面防火墙只开放必要端口；WebUI 默认
  仅监听 `127.0.0.1:8080`，远程访问走 SSH 隧道或 TLS 反向代理（生产保持
  `[auth].cookie_secure=true` 并配 HTTPS/`trusted_proxies`）。
- **依赖软件**：Suricata 8.0.8（采集/EVE socket/规则匹配/PCAP ring）、ClickHouse
  26.8 LTS（存储；仅 localhost/管理网可达）；Docker 29.x 为可选交付路径（非主
  交付，完整服务链路见 `docs/UAT.md` M8 与 `docs/KNOWN_ISSUES.md` §3.4）。构建
  WebUI/发布包另需 rust-toolchain 1.99.1、Node 24、pnpm 12.16.1 与 `python3`。
- **口令与凭据**：ClickHouse 口令、数据库用户、Sentinel 管理员口令、API token、
  secret 与规则源 `auth_key` **由现场移交/在目标环境设置，不在仓库、发布包或
  本文件写值**；管理员/接收方以安全渠道交接。CLI 口令通过交互输入或
  `--password-stdin` 读取（stdin 可来自受控 `0600` 文件），不支持管理员口令
  环境变量；环境变量仅用于测试临时口令（如 `SENTINEL_TEST_CLICKHOUSE_PASSWORD`）。
  安装脚本生成的初始 admin 口令会打印到 stdout 一次，须在交互终端运行安装、
  勿重定向/采集 stdout 到持久日志，安装后立即用
  `sentinel --config /etc/sentinel/sentinel.toml user passwd admin` 改密
  （见 `docs/INSTALL.md:147-149` 与 `docs/KNOWN_ISSUES.md` §2.1）；口令不写入
  命令行参数、持久日志、证据目录或提交记录。规则源 `auth_key` 支持两种模式：
  URL 带 `{auth_key}` 占位符时只在请求时于内存展开（展示与持久化 URL 保留模板
  字面），无占位符旧用法仍作为 `Auth-Key` 请求头发送（仅同 origin）；key 在
  “设置 → 规则调度”的“规则源访问密钥”密码框或 secret store `rules.sources.<name>.auth_key` 中
  write-only 配置，不进入生成的 TOML/内部应用快照/导出/API/日志/状态文件/manifest/
  ClickHouse，也不回显；`rules.sources` 非热更新，apply 后需重启 `sentinel serve`。
  `auth_key` 两种模式都拒绝 `{`/`}`；占位符模式还须为路径安全字符（ASCII 字母
  数字与 `-._~`）且不能是 `.`/`..`，旧 header key 含花括号需更换；旧配置把 key
  直接写进 URL（无 `{auth_key}` 占位符）时展示/清洗会在 path/query 内把已配置
  key 字面值替换为 `***`，带 `{auth_key}` 模板的 URL 原样保留，应迁移到占位符。

### 3.2 路径、服务与日志

- **配置**：`/etc/sentinel/sentinel.toml`（`root:sentinel-capture` `0640`；目录
  `0750`）；规则覆盖 `/etc/sentinel/rules/overrides/`；bootstrap 键（`paths.*`、
  `server.bind`、`suricata.*`、`doctor` 等）只能改文件并重启；其余配置可在
  WebUI `/settings` 编辑后点顶栏「保存」即生效（需要重启的项保存后自动重启；
  生成文件位于 `<run_dir>/suricata.yaml` 与 `<data_dir>/generated/*`，不要手改）。
- **运行目录**：`/var/lib/sentinel`（`sentinel:sentinel` `0750`，SQLite/spool/
  GeoIP/规则版本等）；`/var/lib/sentinel/pcap`（PCAP 根；提取文件按日期目录
  `0700`/文件 `0600`）；`/var/lib/sentinel/pcap/ring`（
  `sentinel:sentinel-capture` `0770`，Suricata 写 ring）；`/var/log/sentinel`
  （`0750`，Suricata 渲染配置/`suricata -T` 日志等）；`/run/sentinel`
  （`sentinel:sentinel-capture` `0750`，EVE socket 与渲染出的 `suricata.yaml`）。
  升级状态/备份默认 `/var/lib/sentinel/upgrade`（`0700`）与
  `/var/lib/sentinel/upgrade/backups`。
- **服务**：`sentinel.service`（主服务，以 `sentinel` 用户 / `sentinel-capture`
  组运行）、`suricata.service`、`clickhouse-server.service`；采集口与 gro 等
  参数按 `docs/INSTALL.md` 准备；Suricata 若以 `suricata` 用户运行需加入
  `sentinel-capture` 组。
- **日志**：Sentinel 结构化日志输出 stderr，由 journald 收集：
  `journalctl -u sentinel.service`（也可看 `/api/v1/health`、`sensor status`）；
  `suricata.service` 与 `clickhouse-server.service` 日志分别用 `journalctl -u`；
  日志中不打印 ClickHouse 密码、规则源 `auth_key` 或 secret。
- **备份目录与保留策略**：备份由运维触发 `scripts/backup.sh` 输出到受控本地/
  NAS/加密存储（默认示例 `/var/backups/sentinel/backup-<UTC>`）；ClickHouse
  备份暂存目录由 `backups.allowed_path` 控制（示例 `/var/backups/clickhouse`，
  见 `docs/RUNBOOK.md` §3.1）。bundle 为 `0700`/`0600` 且含明文 active secrets，
  不加密不签名，需限制介质访问并定期清理旧备份；`upgrade.sh` 的 `previous/`
  历史不自动清理；保留份数/RPO 由现场按业务确定（PLAN §16 待定：本地/NAS/S3）。
- **时间同步与磁盘告警**：启用 NTP/chrony 保持主机与 ClickHouse/收集端时间一致
  （TLS 校验、审计与告警时间依赖）；`doctor.min_free_bytes` 默认 10 GiB 以下为
  `fail`，`disk_high` 在 `paths.data_dir` 或 `pcap.flows_dir` 使用率
  `>= pcap.disk_high_watermark`（默认 0.80）触发；监控 `/var/lib/sentinel`
  （spool/pcap/backups）/`/var/log/sentinel`/`/var/backups` 与 ClickHouse 磁盘
  水位，按 `docs/RUNBOOK.md` §1 每日巡检。
- **监控关注指标**：`sentinel sensor status`（`events_total`/`alerts_total`/
  `flows_total`、`parse_errors`、`queue_depth`、`eve_connected`/`eve_lag_ms`、
  `kernel_drops`、`spool` 文件/字节/写失败/背压/丢弃、以及 `disk_high`、
  `clickhouse_unavailable`、`no_events`、`interface_down`、`rule_reload_failed`、
  `geoip_expired` 告警）；`/api/v1/health` 200 且 `status=ok`；Suricata 日志中
  `events were dropped due to slow or disconnected socket`（Sentinel 无法计数）；
  `sentinel rules status` 的 `last_update`/`consecutive_failures`/`next_retry`；
  `/api/v1/sensor` 的 CH parts/磁盘与规则摘要。

## 4. 运维独立操作指引

以下操作均以发布包内文档（`/usr/share/doc/sentinel/`，仓库同名 `docs/`）为准；
移交后运维应能独立完成：

| 主题 | 指引文档 | 关键入口 |
|---|---|---|
| 安装、卸载、首次启动与目录权限 | `docs/INSTALL.md` | 发布包校验 → `install.sh` → `doctor`/`systemctl status`/`/health`；staging 演练 `--destdir` |
| 管理员初始化、配置、认证/RBAC、巡检、日志、安全加固 | `docs/ADMIN.md` | `user add/passwd/reset/token`、`config check/export`、`/settings`、`sentinel doctor`/`sensor status` |
| 日常巡检、启停、备份恢复、故障处置、日志/指标排障、清理、紧急恢复 | `docs/RUNBOOK.md` | §1 巡检、§2 启停、§3 备份/恢复/季度演练、§5 故障场景、§6 排障、§7 清理、§8 紧急恢复、§9 容量与稳定性 |
| 升级与回滚 | `docs/UPGRADE.md`、`docs/RUNBOOK.md` §4 | `scripts/upgrade.sh`/`rollback.sh`（systemd 模式见 `UPGRADE.md` §4.1/§9）、`sentinel migrate`/`schema status`、失败自动回滚、`--restore-backup --force` |
| 用户操作与 WebUI | `docs/USER.md` | 登录/会话/角色、`/alerts`、`/dashboard`、`/rules`、`/assets`、`/sensor`、`/settings`、只读限制与响应式 |
| 已知问题与限制 | `docs/KNOWN_ISSUES.md` | 供应链豁免、安全边界、安装/升级/备份限制、WebUI/API 缺口、未验证项 |
| UAT 真实环境项与判定 | 仓库 `docs/UAT.md`（不随包分发；运维参考 `RUNBOOK.md` §9 与对应包内手册） | M1–M9 步骤、§9 判定表、§10 签字页 |

## 5. 培训提纲

建议在目标环境/验收窗口完成，可结合真实主机演练；共约 1 天（可按角色拆分）。
培训结果与签到/移交记录留档（`docs/uat-evidence/manual-<YYYY-MM-DD>/` 或用户
受控记录）。

| # | 主题 | 建议时长/形式 | 覆盖要点 |
|---|---|---|---|
| 1 | 架构与数据流 | 45 分钟 / 讲授 + 架构图 | SPAN → Suricata（EVE socket + PCAP ring）→ Sentinel 常驻管线（spool/背压）→ ClickHouse → API/WebUI/syslog；组件边界与单传感器假设 |
| 2 | 日常巡检与告警处置 | 60 分钟 / 演示 + 动手 | `doctor` 0 fail、`sensor status` 告警与指标、journald、Suricata 丢事件日志；`/alerts` 筛选/详情/关联/时间线、确认/关闭/误报/备注/抑制、角色权限与审计 |
| 3 | 规则更新与回滚 | 45 分钟 / 演示 | 默认四源与许可（ET Open、SSLBL 证书 CC0、ThreatFox/URLhaus abuse.ch Terms）、可选示例源 IPsum（`ip-list`，The Unlicense，默认不启用，噪声/阈值与单源限制）、`rules update --check`/`update`/`rollback`、`suricata -T` 与 reload/stats、坏规则/失败回退、abuse.ch v2 路径 `{auth_key}` 模板与“设置 → 规则调度”的“规则源访问密钥”（apply/重启、`needs_auth_key` 跳过）、旧导出 410 与 429 限额；`/rules` 页（功能化中文名/说明、只读 `format` 源类型与 `/about` 许可入口）与 CLI/CH 核对 |
| 4 | 配置保存生效与导入导出 | 45 分钟 / 演示 + 动手 | `/settings` 6 个标签页（配置编辑/时间同步/导入导出/用户/审计日志/API 令牌）、编辑入队→顶栏保存→PATCH→apply（需重启项自动重启）、导入导出、5 个生成文件、`needs_restart`、secret 脱敏、bootstrap 键；`config check`/`config export` 与审计 |
| 5 | PCAP 与隐私边界 | 30 分钟 / 讲授 + 演示 | PCAP 提取/下载/retention、`0700`/`0600` 权限与 RBAC/审计、`pcap.path`、敏感数据与证据脱敏/访问控制；外发 syslog 内容与 at-most-once 边界 |
| 6 | 备份与恢复 | 45 分钟 / 演示 + 演练 | `backups.allowed_path`/暂存目录权限、严格一致性备份与 `--allow-concurrent-writes`、`backup verify`、`restore.sh --force`、季度恢复演练、备份不加密不签名与介质控制 |
| 7 | 升级、回滚与迁移锁 | 45 分钟 / 演示 + 动手 | `upgrade.sh`/`rollback.sh`、升级前严格备份与 verify、健康/doctor/schema/行数校验、失败自动回滚、新迁移保护、`--restore-backup --force`、systemd 模式注意项与 300 秒迁移锁窗口、真实 systemd 演练（M4） |
| 8 | 故障演练与降级 | 60 分钟 / 演练 + 讨论 | 7 类场景（ClickHouse 不可用、spool 背压、磁盘满、Suricata 重启、服务被杀、坏规则、SPAN 单向）、spool/告警不丢语义、DEGRADED 路径、紧急恢复与回滚（`RUNBOOK.md` §5/§8） |
| 9 | 安全边界与已知限制 | 30 分钟 / 讲授 | 本地认证/RBAC/CSRF/CSP、默认回环监听与反代/防火墙、secret 文件存储与权限、PCAP/备份敏感、供应链 dev high 豁免与 3 条 unmaintained、CSP `'unsafe-inline'`、首次登录改密、WebUI/API 契约缺口与规避 |
| 10 | UAT 执行与证据采集 | 60 分钟 / 讲解 + 实操 | `docs/UAT.md` 自动 smoke（a–k）与人工/真实环境 M1–M9、证据目录与脱敏要求、判定表 §9 与签字页 §10、清理确认与不得预填/造假；目标环境真实项分工排期 |

## 6. 已知限制与未验证项摘要

与 `docs/KNOWN_ISSUES.md`、`docs/UAT.md` §8 一致（逐项现状/影响/规避/后续见
`KNOWN_ISSUES.md`；签字前请确认规避方案）：

- **真实环境 UAT 未完成项**：真实 SPAN 双向 5 天现场 UAT（M1）、目标硬件 +
  release 二进制 24 小时 soak（M2）、300 Mbps 1 小时无丢包（M3）、真实 root
  systemd 安装/升级/自动回滚/数据恢复（M4）、真实四源规则下载/更新/回滚与
  reload <60 秒（M5）、GeoIP fixture/真实 `.mmdb` 匹配与过期告警（M6）、浏览器
  人工页面/驾驶舱联动/响应式/角色（M7）、Docker 完整 ClickHouse/Suricata 服务
  链路（M8，可选）、目标环境真实路径备份恢复与外部 syslog collector TLS/UDP
  （M9）。自动 smoke 仅覆盖 a–k 功能链路，**不代表以上项已通过**。
- **性能/稳定性边界**：P4 仅 600s debug 缩短版 soak；`perf-smoke.sh` 为合成
  EVE 事件/s 非网络 Mbps；EVE→CH P95 <1s、告警到 PCAP <5s 需真实环境测量；
  `bandwidth_bps` 与 flow/stream memcap 为 `not_collected`。
- **安全/合规边界**：CSP 保留 `'unsafe-inline'`；首次登录不强制改密；secret
  非系统 keyring（`0700`/`0600` 文件 + 备份访问控制）；审计 `details`（脱敏）与
  用户管理页面均已落地，初始化与应急可通过服务器运维方式/CLI；备份不加密不签名、SIGKILL 残留/非跨组件事务、ClickHouse 不支持
  跨版本降级；无代码签名/公证，完整性依赖 sidecar/SHA256SUMS；无独立浏览器
  XSS 扫描与组件 DOM 单测；Docker 仅有限验证。
- **供应链与许可**：3 条 Rust unmaintained（`chrono 0.4.46`、
  `chrono-tz 0.10.4`、`rustls-pemfile 2.2.0`，无可用修复）与 dev 工具链
  `@sveltejs/kit 2.70.4` 正式豁免 `G4-DEV-SVELTEKIT-2.70.4`（`--strict` 预期
  失败以保持可见）；SBOM 依赖图仅直接依赖边、npm 仅 linux-x64；ThreatFox 与
  URLhaus 适用 abuse.ch Terms of Use（公平使用/每日导出字节限额、商业使用可能
  需 Spamhaus 付费订阅/替换/禁用），SSLBL 证书（及 Feodo/SSLBL/YARAify）为
  CC0-1.0；默认源已移除 Feodo/SSLBL JA3（`feodo-csv` 解析器保留），可选示例源
  IPsum 为 The Unlicense（默认不启用，噪声偏高），SSLBL 证书
  rules 可能滞后（文件头 2026-10-21 对 CSV 2026-12-02，原因未核实）；GeoIP 不
  打包不自动下载，需遵守 MaxMind/DB-IP 署名与许可；PLAN 旧 CC0 表述已注明过时。
- **产品/功能边界**：WebUI 已新增 `/flows`、`/events`、统一检索与告警研判增强
  （状态筛选、告警页默认折叠组视图 + 两级展开（60 秒事件 → 原始告警）、规则来源
  中文徽标、整组/批量组处置、5 分钟时序、JSON 导出与轻量脱敏 raw 接口）；
  仍存在 WebUI 未消费 P4 新传感器字段、大 u64 number 精度限制、规则页本地覆盖
  缺口、`/alerts?q=` 忽略、关联四组/200 上限；告警组视图/事件/组处置的状态筛选
  在全局 `alert_state` id 超过 1000 时返回 400（WebUI 映射中文可操作提示，清除状态筛选后重试），组列表 triage
  统计在全局非 open 状态 >5000 时回退成员扫描、单页成员 >20000 返回 400；组处置
  走 ClickHouse 成员解析 + SQLite 单事务（≤200 组/≤2000 告警），不修改 ClickHouse；
  扁平 `/alerts` 状态筛选大批量时为有界扫描（约 5 万行/请求、总超时，可能空页+游标），
  `/timeseries` 状态筛选窗口内上限 10 万行；固定 UTC 60 秒事件桶（真实 replay
  256 条得 124 个事件），详见 `KNOWN_ISSUES.md` §4.10；raw/导出脱敏是结构化文本
  尽力而为、不解密不透明 payload；资产更新不回溯历史。
- **安装/升级边界**：真实 root live systemd 安装/升级未实测（M4）；live-root
  路径为分步 check-then-use 残余竞态（受控维护窗口执行）；`upgrade-drill` 为
  pidfile 模式；迁移锁 300 秒窗口与破坏性迁移需 `--restore-backup --force`。

## 7. 移交/接收签字栏

（留空，由移交双方现场填写，不代签；验收结论签字见 `docs/UAT.md` §10。）

| 项目 | 填写内容 |
|---|---|
| 移交人（姓名 / 职务） | |
| 接收人（姓名 / 职务） | |
| 移交日期 | |
| 备注（移交范围、培训完成情况、遗留问题与约定） | |

**培训/交接确认**（可选勾选）：

- [ ] 已按 §5 完成培训并留存签到/记录
- [ ] 接收方已能独立完成安装、升级、回滚、备份恢复与排障
- [ ] 已知限制/未验证项与规避方案已说明并确认
- [ ] 现场凭据（ClickHouse 口令、管理员口令/令牌等）已通过安全渠道移交，未写入仓库/持久日志

> 验收签字见 `docs/UAT.md` §10，由用户/验收人填写；移交签收不等于验收通过。
