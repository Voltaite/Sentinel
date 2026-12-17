# Sentinel v1.0.0 P5 验收报告与交付物映射

本报告记录 P5 验收交付片（C 片文档收口）的范围、G5 门禁核对、PLAN §13 交付物
逐项映射、PLAN §14 验收清单逐项状态、P4 未验证项在 P5 的处置与遗留事项。**本
文件保留在仓库 `docs/` 作为验收证据，不随发布包分发**（发布包内文档为
`share/doc/sentinel/` 下的 `INSTALL.md`、`PACKAGING.md`、`UPGRADE.md`、
`ADMIN.md`、`USER.md`、`RUNBOOK.md`、`KNOWN_ISSUES.md`、`CHANGELOG.md`、
`LICENSE`、`THIRD_PARTY.md`、`SUPPLY_CHAIN.md` 与 `sbom/sentinel-sbom.cdx.json`，
共 11 份文档 + SBOM）。

## 1. 范围、环境与证据原则

- **范围**：Sentinel v1.0.0（P1–P4 功能交付 + P5 定版、UAT 执行包、自动 smoke
  与文档/移交收口）。本片不修改功能代码、`docs/PLAN.md`、版本号与既有 P2–P4
  验收/稳定性/演练证据。
- **日期**：2026-12-17。
- **基线提交**：`f623f33`（`docs: 新增 P5 UAT 执行包与自动验收脚本`）起；v1.0.0
  版本定版提交为 `ddbe965`（`build: P5 定版 1.0.0 与发布说明`）。本片改动基于
  该基线工作树完成，最终提交由后续流程处理，本报告不预填最终提交哈希。
- **环境**：自动 smoke 与供应链复跑在测试服务器 `sentinel-dev`（主机
  `CodeServer`，4 vCPU / 约 7.8 GiB 内存 / 约 296 GiB 根盘 / Linux
  6.12.100 / ClickHouse 26.8.36.3（容器 `ch-dev`，主库 `sentinel` 未触碰）/
  Suricata 8.0.8 / Docker 29.9.2 / rustc 1.99.1 / Node 24.24.0 / pnpm
  12.16.1）执行；非目标 SPAN 环境、非真实 root systemd 主机。
- **证据原则**：只写实际执行并留存输出的项目。自动可验证项引用
  `docs/uat-evidence/smoke-4/` 与实跑命令输出；已有 P2–P4 证据引用对应文档；
  未在真实/目标环境执行的项目一律标为「待 UAT 真实环境」或「未验证」，**不将
  未验证写成通过**。验收结论以用户填写 `docs/UAT.md` §10 签字页为准，本报告与
  仓库不预填结论、不代签。
- **UAT 入口**：`docs/UAT.md`（执行步骤 §7、真实环境 M1–M9 §8、判定表 §9、
  签字页 §10）；自动 smoke 证据 `docs/UAT_EVIDENCE.md` 与
  `docs/uat-evidence/smoke-4/`（48 个脱敏文件）；移交记录 `docs/HANDOVER.md`。

## 2. G5 门禁逐条核对（PLAN §12.9）

| G5 条件 | 状态 | 证据/说明 |
|---|---|---|
| UAT 签字 | **待用户执行（未签）** | 签字页在 `docs/UAT.md` §10；真实环境项 M1–M9（SPAN 5 天、24h soak、300 Mbps、真实 root systemd、真实规则更新/回滚、GeoIP、浏览器、Docker 可选、目标环境备份/外部 syslog）须先执行。仓库与自动脚本不预填、不代签；**本报告不宣称 UAT 已签或已通过** |
| 文档齐全 | **已备齐（仓库文档与包内文档映射见 §3）** | 发布包内 11 份文档 + SBOM 已由 `docs/uat-evidence/smoke-4/step-a.log`/`step-b.log` 校验；仓库内 UAT 执行包 `docs/UAT.md`、自动证据 `docs/UAT_EVIDENCE.md`、本报告与 `docs/HANDOVER.md` 已交付；培训/移交签字为人工项（见 §8） |
| 发布包可复现 | **待 D 片最终双构建（占位，见 §7）** | 已有 B 片证据包（显式 `SOURCE_DATE_EPOCH=1797487097` / commit `ddbe965...`）：tarball sha256 `f9a3679a16cef5346c7ab29a44c69166045cff3f83236aaf9455b89b48bd9299`、`bin/sentinel` sha256 `2d43de5a8e4ca904e8bef6a3867496687a4bbf681cdb6afe4e6f76a281e62610`，`verify-package.sh` 通过（`docs/UAT_EVIDENCE.md` §2）；A 片功能验证包 sha256 `d1069fb2...8d3377`（见 `CONTEXT.md` P5 A 片）。D 片将执行最终定版双构建与完整门禁并替换 §7 占位 |

## 3. PLAN §13 交付物清单逐项映射

| # | 交付物 | 实际文件路径 | 随发布包分发 | 证据/说明 |
|---|---|---|---|---|
| 1 | 源码和构建脚本 | `crates/sentinel/`、`crates/sentinel-eve/`、`web/`、`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`scripts/`（`package.sh`、`verify-package.sh`、`install.sh`、`uninstall.sh`、`upgrade.sh`、`rollback.sh`、`backup.sh`、`restore.sh`、`ci.sh`、`openapi-check.sh` 等）、`packaging/` | 否（发布包只含 release 二进制与运维脚本/文档；不含源码与构建脚本） | P4 `docs/P4_ACCEPTANCE.md` §8.1/§9；打包与可复现构建 `scripts/package.sh`（`docs/PACKAGING.md` §1–§3）；D 片最终门禁见 §7 |
| 2 | `sentinel` 二进制 | 源码 `crates/sentinel/`；发布包内 `bin/sentinel`；安装后 `/usr/bin/sentinel` | 是（`bin/sentinel`，release 内嵌 WebUI，0755） | B 片证据包二进制 sha256 `2d43de5a8e4ca904e8bef6a3867496687a4bbf681cdb6afe4e6f76a281e62610`（41,006,568 字节，`sentinel 1.0.0`），`docs/UAT_EVIDENCE.md` §2；D 片最终包记录最终 sha256 |
| 3 | WebUI 静态资源 | 源码 `web/`（构建输出 `web/build/`，不提交）；发布时经 `package.sh` 构建并内嵌进 `bin/sentinel` | 是（随 `bin/sentinel` 内嵌，包内无独立静态文件） | `docs/UAT_EVIDENCE.md` §2：内嵌资源标记 `_app/immutable/entry/start.D372QxbP.js`、manifest `web` 文件数 52；smoke-4 step a 校验通过 |
| 4 | systemd 单元 | `deploy/systemd/sentinel.service`、`deploy/systemd/suricata.service.d/sentinel.conf`、`deploy/systemd/clickhouse-server.service.d/sentinel.conf` | 是（`lib/systemd/system/`；安装到 `/etc/systemd/system/` 及对应 `*.service.d/`） | smoke-4 step b 落位与权限检查通过；`verify-package.sh` 的 `systemd-analyze verify` + drop-in 结构检查通过（`step-a.log`）；真实 root systemd 安装/升级/回滚属 UAT M4（未验证） |
| 5 | Suricata / ClickHouse 配置模板 | Suricata：`deploy/suricata/suricata-af-packet.yaml.tmpl`、`suricata-af-xdp.yaml.tmpl`、`deploy/suricata/README.md`、`deploy/suricata/rules/sentinel.rules`；Sentinel 配置示例：`config/sentinel.example.toml`；规则覆盖模板：`deploy/rules/overrides/{disable,enable,modify}.conf`；ClickHouse：`deploy/systemd/clickhouse-server.service.d/sentinel.conf` 资源限制 drop-in + `config/sentinel.example.toml` 连接配置 + `crates/sentinel/migrations/clickhouse/` 迁移；`backups.xml` 示例见 `docs/RUNBOOK.md` §3.1 | Suricata 模板、配置示例、规则覆盖与 drop-in：是（`share/sentinel/suricata/`、`etc/sentinel/sentinel.toml`、`share/sentinel/rules/overrides/`、`lib/systemd/system/*.service.d/`）；**无独立 ClickHouse server 配置模板** | **现状与理由**：ClickHouse 由系统包安装，Sentinel 只提供/安装自己的单元和资源配置 drop-in（`docs/INSTALL.md:10`）；连接与库/用户/密码通过 `/etc/sentinel/sentinel.toml` 配置，备份暂存目录 `backups.allowed_path` 在 `docs/RUNBOOK.md` §3.1 给出 XML 示例，未额外打包独立 ClickHouse XML 模板（避免与发行版配置布局耦合）。Suricata 模板渲染与校验：smoke-4 step b 落位、`sentinel capture render` 与 P4 故障演练/测试覆盖 |
| 6 | SQLite / ClickHouse 迁移 | `crates/sentinel/migrations/sqlite/0001_init.sql`、`0002_rule_sids.sql`、`0003_audit_context.sql`、`0004_config_management.sql`；`crates/sentinel/migrations/clickhouse/0001_schema.sql`、`0002_alert_criticality.sql`、`0003_rule_sources_snapshot.sql` | 随二进制内嵌（包内不单独提供迁移文件） | smoke-4 step d：SQLite `applied=[1,2,3,4]`、ClickHouse 三迁移应用，`schema status` 显示 SQLite 4 迁移/15 表、ClickHouse 3 迁移/12 表（含 10 业务表），`docs/uat-evidence/smoke-4/migrate.json`、`schema-status.json` |
| 7 | OpenAPI 文档 | 仓库 `docs/openapi.json`（250,617 字节）；运行时 `sentinel openapi` 生成/`GET /api/v1/openapi.json` 提供；契约检查 `scripts/openapi-check.sh` | 否（不随发布包分发；由二进制提供/公开端点） | P4 全量门禁 `OpenAPI contract diff OK`（`docs/P4_ACCEPTANCE.md` §8.1）；A 片重生成后本片未改代码/契约；D 片最终门禁复跑契约检查 |
| 8 | 安装手册 | `docs/INSTALL.md` | 是（`share/doc/sentinel/INSTALL.md`） | smoke-4 step a/b 校验文档存在与 0644 权限；`docs/uat-evidence/smoke-4/step-a.log`、`step-b.log` |
| 9 | 管理员手册 | `docs/ADMIN.md` | 是（`share/doc/sentinel/ADMIN.md`） | 同上（smoke-4 step a/b） |
| 10 | 用户手册 | `docs/USER.md` | 是（`share/doc/sentinel/USER.md`） | 同上（smoke-4 step a/b） |
| 11 | 运行手册（故障处理、备份、升级、回滚） | `docs/RUNBOOK.md`（另 `docs/UPGRADE.md` 为升级/回滚专章） | 是（`share/doc/sentinel/RUNBOOK.md`、`UPGRADE.md`） | 同上（smoke-4 step a/b）；P4 7 场景故障演练与备份恢复/升级回滚证据见 `docs/FAULT_DRILLS.md`、`docs/P4_ACCEPTANCE.md` §4/§5 |
| 12 | 验收报告 | `docs/P5_ACCEPTANCE.md`（本文件）、`docs/P4_ACCEPTANCE.md`（P4 历史报告）、UAT 执行包 `docs/UAT.md` 与自动证据 `docs/UAT_EVIDENCE.md`、`docs/uat-evidence/smoke-4/` | 否（验收证据/报告保留在仓库） | 本报告 §4/§5；UAT 自动实跑 11 步 PASS/0 FAIL/0 SKIP（`docs/UAT_EVIDENCE.md` §3）；真实环境 UAT 待用户执行签字 |
| 13 | 测试 fixture 和 PCAP 样本 | `fixtures/eve/*.jsonl`（alert/anomaly/dns/flow/http/malformed/stats/tls/unknown）、`fixtures/pcap/scan.pcap` 与 `gen_fixture.py`、`fixtures/rules/local.rules`、`fixtures/syslog/*`、`crates/sentinel/tests/`（含 `security.rs`、`backup.rs` 等）、`crates/sentinel-eve/tests/fixtures.rs`、`scripts/lib/uat_tool.py` | 否（发布包不含 fixtures/tests/演练脚本；PCAP 回放需在仓库或验收环境使用） | P4 门禁 `cargo test --workspace` 与 `PCAP replay smoke`（`docs/P4_ACCEPTANCE.md` §8.1）；smoke-4 step f/h 使用合成 EVE 与合成 ring PCAP（`docs/UAT_EVIDENCE.md` §3） |
| 14 | SBOM 和许可证清单 | `docs/sbom/sentinel-sbom.cdx.json`、根 `LICENSE`（Apache-2.0）、`docs/THIRD_PARTY.md`、`docs/SUPPLY_CHAIN.md`、`deploy/rules/LICENSES.md`；生成物 `target/supply-chain/licenses.tsv`（不提交仓库） | 是（`share/doc/sentinel/LICENSE`、`THIRD_PARTY.md`、`SUPPLY_CHAIN.md`、`sbom/sentinel-sbom.cdx.json`；`share/sentinel/rules/LICENSES.md`） | SBOM `--check` 2026-12-17 通过（605 components，372 cargo + 233 npm linux-x64）；`supply-chain.sh` 2026-12-17 复跑通过（`docs/SUPPLY_CHAIN.md` §7）；smoke-4 step a/b 校验包内文件 |
| 15 | 发布说明和已知问题 | `docs/CHANGELOG.md`、`docs/KNOWN_ISSUES.md` | 是（`share/doc/sentinel/CHANGELOG.md`、`KNOWN_ISSUES.md`） | smoke-4 step a/b 校验存在与权限；A 片新增 CHANGELOG 并入包，C 片更新 P5 交付内容与 P1–P5 已知问题状态 |

## 4. PLAN §14 验收清单逐项核对（27 项）

口径与 `docs/UAT.md` §9 判定表逐条一致（每行对应 UAT §9 的同名检查项）。状态
取值：**自动已验证**（自动 smoke/测试有实跑输出）、**已有 P2–P4 证据**（历史
实测，明确不代表目标环境）、**待 UAT 真实环境**（需人工/真实环境执行）、
**未验证**。自动 PASS 不等于整项「通过」，最终结果由用户在 UAT 判定表/签字页
填写。

### 4.1 功能（12 项）

| # | 检查项 | 状态 | 证据位置 | 备注 |
|---|---|---|---|---|
| 1 | SPAN 双向采集正常 | 待 UAT 真实环境 | `docs/UAT.md` §8.1（M1）、§9.1；P4 `docs/FAULT_DRILLS.md`（合成单向 EVE 不崩溃/入库） | 当前环境无 SPAN/TAP；合成单向仅验证降级不入盲区，不等价真实双向 |
| 2 | ET Open + abuse.ch 四源规则加载 | 自动已验证（四源状态可见）；待 UAT 真实环境（真实更新/加载） | `docs/uat-evidence/smoke-4/api-rules.json`、`rules-sources-cli.json`、`rules-status-cli.json`；`docs/UAT.md` §7.4/§8.5（M5） | 自动 smoke step g：API/CLI 显示四个配置源（`rules.enabled=false`）；真实下载、`suricata -T`、许可核对（`/rules` 或 CH `rule_sources.license`）属 M5 |
| 3 | 每日规则更新成功，失败可回滚 | 待 UAT 真实环境；已有 P2/P4 测试与 `bad-rules` 演练证据 | `docs/UAT.md` §8.5（M5）；P4 `docs/P4_ACCEPTANCE.md` §5（`bad-rules` 真实 `suricata -T` 拒绝坏候选）、§4.2（规则回滚）；`crates/sentinel/tests/rules_pipeline.rs` | 自动 smoke 未执行真实网络更新与 reload；P4 为测试环境/socket 模拟场景 |
| 4 | 告警列表、详情、关联、时间线可用 | 自动已验证（API）；待 UAT 真实环境（M7 浏览器） | `docs/uat-evidence/smoke-4/api-alerts.json`；`docs/UAT.md` §7.3/§8.7（M7）；P3/P4 E2E（`docs/P4_ACCEPTANCE.md` §8.1） | step g 断言 list/detail/related（base/窗口/分组结构）/timeline 200 且含 flow/alert；浏览器抽屉属 M7 |
| 5 | triage 状态持久化 | 自动已验证（API 写入/重读/重启持久化）；待 UAT 真实环境（M7） | `docs/uat-evidence/smoke-4/api-triage.json`、`api-triage-persist.json`；`docs/UAT.md` §7.3/§8.7 | step g/h：analyst 写入 acknowledged+备注、`alert.state` 审计 success、重启后仍持久化、viewer 写 403 |
| 6 | PCAP 可提取、可下载、可清理 | 自动已验证（合成 ring 链路）；待 UAT 真实环境（M1/M7 真实 SPAN） | `docs/uat-evidence/smoke-4/api-pcap.json`、`api-pcap-cleanup.json`、`pcap-424242.pcap.zst`；`docs/UAT.md` §7.5/§8.1 | step h：合成 ring 提取、0600/0700、下载哈希/审计、retention 删除文件与行；真实 SPAN 提取与 <5s 时延见 #4.2-4 与 M1 |
| 7 | 资产表可配置，告警能显示资产 | 自动已验证（API 创建/富化）；待 UAT 真实环境（M7） | `docs/uat-evidence/smoke-4/api-assets.json`、`api-alert-asset.json`；`docs/UAT.md` §7.9/§8.7 | step g/h：创建资产+网段，重启后第二条告警 `dst_asset=uat-web`/`asset_group=uat-dmz`/`criticality=high`；历史行不回溯为已知限制 |
| 8 | GeoIP 离线匹配正常 | 未验证；待 UAT 真实环境（M6） | `docs/UAT.md` §8.6（M6）、§9.1；`docs/KNOWN_ISSUES.md` §7.4；`docs/P4_ACCEPTANCE.md` §8.1（`ci.sh geoip` 因无 `.mmdb` fixture SKIP） | 无 `.mmdb` fixture，自动 smoke 未覆盖；需 fixture 或真实库 reload/show/过期告警 |
| 9 | syslog 能收到告警 | 自动已验证（本地 TCP）；待 UAT 真实环境（M9 外部 collector/TLS/UDP） | `docs/uat-evidence/smoke-4/api-syslog.json`、`syslog-received.log`；`docs/UAT.md` §7.6/§8.9（M9） | step i：`<134>1` test 与 `<130>1` alert 帧、JSON 字段、`syslog_sent` 1→2、失败计数不增 |
| 10 | 驾驶舱四块统计和 Sankey 正确联动 | 自动已验证（API 数据）；待 UAT 真实环境（M7 浏览器联动） | `docs/uat-evidence/smoke-4/api-dashboard.json`；`docs/UAT.md` §7.9/§8.7；P4 E2E | step g：`total_alerts=1`、event_types、Sankey nodes/links、trend/recent；浏览器点击联动属 M7 |
| 11 | 配置 apply/回滚可用 | 自动已验证（API/生成文件）；待 UAT 真实环境（M7） | `docs/uat-evidence/smoke-4/api-settings.json`、`api-settings-cleanup.json`；`docs/UAT.md` §7.7 | step g：apply v1(45)→v2(60)→rollback v3(`source_version=1`,45)；5 个生成文件哈希、`needs_restart=[]`、快照密码脱敏 |
| 12 | 本地认证和 RBAC 生效 | 自动已验证（API/CSRF/RBAC）；待 UAT 真实环境（M7） | `docs/uat-evidence/smoke-4/api-auth.json`、`api-triage.json`、`api-settings.json`；`docs/P4_ACCEPTANCE.md` §3.1（`tests/security.rs` 8 项）；`docs/UAT.md` §8.7 | step g：未认证 401、viewer/analyst/admin 边界、CSRF 缺失 403；浏览器会话/限速属 M7 |

### 4.2 性能（5 项）

| # | 检查项 | 状态 | 证据位置 | 备注 |
|---|---|---|---|---|
| 1 | 300 Mbps 1 小时无丢包 | 未验证；待 UAT 真实环境（M3） | `docs/UAT.md` §8.3（M3）、§9.2；`docs/STABILITY.md` §8 | 现有 `perf-smoke.sh` 为合成 EVE 事件/s，不是网络 Mbps；600s soak payload ≈0.24 Mbps |
| 2 | EVE → ClickHouse P95 < 1 秒 | 未验证；待 UAT 真实环境（M1/M2/M3） | `docs/UAT.md` §9.2；P4 `docs/STABILITY.md`（600s debug `eve_lag_ms` 仅测试环境参考） | 自动 smoke 只验证功能入库；P4 为 debug/同机 CH，非 release/目标环境 P95 证据 |
| 3 | 规则 reload < 60 秒 | 待 UAT 真实环境（M5）；已有 P4 合成 socket/`suricata -T` 证据 | `docs/UAT.md` §7.4/§8.5（M5）、§9.2；P4 `docs/P4_ACCEPTANCE.md` §5（`bad-rules`） | 需真实 Suricata command socket 记录更新到 reload/stats 完成耗时 |
| 4 | 告警到 PCAP < 5 秒 | 未验证；待 UAT 真实环境（M1/M3） | `docs/UAT.md` §9.2、§8.1/§8.3 | step h 仅验证合成 ring 提取链路，不测真实时延 |
| 5 | 24 小时稳定性通过 | 未验证（未跑满）；待 UAT 真实环境（M2） | `docs/UAT.md` §8.2（M2）、§9.2；P4 `docs/STABILITY.md` §4（600s debug 缩短版） | P4 600s 结果不可冒充 24h；需目标硬件 + release 二进制 `soak.sh` 默认 86400s |

### 4.3 运维（5 项）

| # | 检查项 | 状态 | 证据位置 | 备注 |
|---|---|---|---|---|
| 1 | 安装脚本可用 | 自动已验证（staging/打包校验）；待 UAT 真实环境（M4 live root systemd） | `docs/uat-evidence/smoke-4/step-b.log`、`step-a.log`；`docs/UAT.md` §7.1、§8.4（M4）；P4 `docs/P4_ACCEPTANCE.md` §9 | step b：`--destdir` staging 落位 11 份文档 + SBOM、6 脚本、配置、模板、3 单元；真实 root systemd 安装/卸载/重装未实测 |
| 2 | 备份恢复演练通过 | 自动已验证（临时容器）；待 UAT 真实环境（M9 真实路径） | `docs/uat-evidence/smoke-4/step-j.log`、`backup-drill.log`；`docs/UAT.md` §7.8/§8.9；P4 `docs/P4_ACCEPTANCE.md` §4.1 | step j：包内二进制 + 临时 CH 容器 backup/verify/restore，SQLite 15 表/18 行、CH 10 表、配置/secret/PCAP 一致 |
| 3 | 升级/回滚演练通过 | 已有 P2–P4 证据（pidfile 演练）；待 UAT 真实环境（M4 systemd） | `docs/P4_ACCEPTANCE.md` §4.2；`docs/UPGRADE.md` §8/§9；`docs/UAT.md` §7.1 C、§8.4（M4） | 自动 smoke 不含升级/回滚演练；真实 systemd 升级/回滚/`--restore-backup` 与失败注入待目标机执行 |
| 4 | 故障演练通过 | 已有 P2–P4 证据（7/7 PASS）；待 UAT 真实环境（M1 复核） | `docs/P4_ACCEPTANCE.md` §5；`docs/FAULT_DRILLS.md` §3；`docs/UAT.md` §9.3 | 2026-12-16 `fault-drill.sh --all` 7/7 PASS；真实 SPAN/Suricata 场景与长期满盘边界仍需 M1 |
| 5 | 文档齐全 | 自动已验证（包内文档/权限）；仓库 P5 文档已交付；人工培训/移交待执行 | `docs/uat-evidence/smoke-4/step-a.log`、`step-b.log`；本报告 §3；`docs/UAT.md` §4.3/§9.3；`docs/HANDOVER.md` | 包内 11 份文档 + SBOM 校验通过；UAT/验收/移交文档在仓库（不随包）；培训签到/移交签字为人工留档 |

### 4.4 安全（5 项）

| # | 检查项 | 状态 | 证据位置 | 备注 |
|---|---|---|---|---|
| 1 | 管理面不暴露公网 | 已有 P2–P4 证据（默认回环绑定）；待 UAT 真实环境（M4/M7 部署核对） | `docs/P4_ACCEPTANCE.md` §7；`docs/uat-evidence/smoke-4/config-check.log`、`step-c.log`；`docs/UAT.md` §9.4 | 默认 `server.bind = 127.0.0.1:8080`，Docker 仅映射回环；目标机需核对 `ss -ltnp`/防火墙/反代与 TLS |
| 2 | CSRF/XSS/越权测试通过 | 自动已验证（API/RBAC/CSRF + P4 `security.rs` 8 项）；待 UAT 真实环境（M7 浏览器） | `docs/uat-evidence/smoke-4/api-auth.json`、`api-triage.json`；`docs/P4_ACCEPTANCE.md` §3.1；`docs/UAT.md` §8.7 | 未执行独立浏览器 XSS 扫描、CSP 仍含 `'unsafe-inline'`（已知限制）；浏览器侧按 M7 核对 |
| 3 | 依赖无高危漏洞 | 自动已验证（2026-12-17 P5 复查） | 本报告 §6；`docs/SUPPLY_CHAIN.md` §3/§7；`docs/KNOWN_ISSUES.md` §1.1/§1.2 | `cargo audit` 0 漏洞、`cargo deny` 四项 ok、`pnpm audit --prod` 0、SBOM `--check` 通过；dev 工具链 `@sveltejs/kit 2.70.4` high 为已记录正式豁免 `G4-DEV-SVELTEKIT-2.70.4`，`--strict` 按预期仅因该豁免失败；无未豁免高危 |
| 4 | PCAP 权限和审计生效 | 自动已验证（合成 ring 链路）；待 UAT 真实环境（M1） | `docs/uat-evidence/smoke-4/api-pcap.json`、`api-pcap-cleanup.json`；`docs/P4_ACCEPTANCE.md` §3.1（路径穿越拒绝）；`docs/UAT.md` §7.5 | step h：文件 0600、目录 0700、下载 RBAC、`pcap.download` 审计 success；真实 SPAN 文件权限按 M1 复核 |
| 5 | 许可证清单齐全 | 自动已验证（包内许可/SBOM 存在与校验）；待人工许可/署名审阅与用户确认 | `docs/uat-evidence/smoke-4/step-a.log`、`step-b.log`；`docs/THIRD_PARTY.md`；`docs/SUPPLY_CHAIN.md` §6；`docs/UAT.md` §9.4 | 包内 `LICENSE`/`THIRD_PARTY.md`/`SUPPLY_CHAIN.md`/SBOM 齐全；规则源许可（ET Open 混合 BSD/GPLv2、Feodo/SSLBL CC0-1.0、URLhaus abuse.ch Terms of Use）与 GeoIP 署名需用户在验收/签字确认；PLAN 旧 CC0 表述已注明过时 |

## 5. P4 未验证项在 P5 的处置与自动 smoke 结果

### 5.1 P4 未验证项逐项处置

| P4 未验证项 | P5 处置 | 现状/证据 |
|---|---|---|
| 24 小时 soak | 提供 UAT 执行步骤与判定（`docs/UAT.md` §8.2 M2，`scripts/soak.sh` 默认 86400s）；**未跑满，仍为 UAT 待做项** | P4 只有 600s debug 记录（`docs/STABILITY.md`）；不在本片冒充 24h；`docs/KNOWN_ISSUES.md` §7.1 保留未验证 |
| 300 Mbps / 真实 SPAN | 提供 M1/M3 执行步骤、每日检查模板与判定；**未验证，UAT 真实环境必做** | 自动 smoke 仅合成 EVE/合成 ring/loopback；`perf-smoke.sh` 不是 Mbps；`docs/KNOWN_ISSUES.md` §7.2 保留未验证 |
| 真实 root systemd 安装升级 | 提供 M4 步骤（staging 已自动验证），真实 live root systemd 安装/卸载/升级/回滚未实测 | `docs/UAT.md` §7.1 B/C、§8.4；`docs/KNOWN_ISSUES.md` §3.1/§3.2 |
| Docker 完整链路 | 保留为可选交付路径，M8 明确用户选择或签字确认不采用；仅 P4 验证过镜像 build/inspect/非 root/版本/config check/健康命令 | `docs/UAT.md` §8.8 M8；`docs/KNOWN_ISSUES.md` §3.4；`docs/PACKAGING.md` §5 |
| GeoIP fixture / 真实 `.mmdb` | 提供 M6 步骤（fixture `ci.sh geoip` 或真实库 reload/show/过期告警）；当前环境无 fixture，自动 `geoip` stage SKIP | `docs/UAT.md` §8.6（M6）；`docs/P4_ACCEPTANCE.md` §8.1；`docs/KNOWN_ISSUES.md` §7.4 |
| 真实四源规则更新/回滚 | 自动 smoke 仅验证四源配置/状态可见；真实下载、`suricata -T`、reload/stats、失败回滚与 reload 计时列为 M5 人工项 | `docs/UAT.md` §7.4/§8.5；`docs/UAT_EVIDENCE.md` §4 |

### 5.2 自动 smoke 覆盖与结果（B 片实跑，`docs/UAT_EVIDENCE.md`）

- **结果**：`scripts/uat-smoke.sh` 对 v1.0.0 发布包执行 `docs/UAT.md` 步骤 a–k，
  **11 步全部 PASS，0 FAIL，0 SKIP，退出码 0**；`summary.json` `overall=PASS`、
  `incomplete=false`、`interrupted=false`、`missing_steps=[]`、
  `counts={pass:11,fail:0,skip:0}`（`docs/uat-evidence/smoke-4/summary.json`）。
- **包与二进制**：B 片证据包 tarball sha256
  `f9a3679a16cef5346c7ab29a44c69166045cff3f83236aaf9455b89b48bd9299`；包内
  `bin/sentinel` sha256
  `2d43de5a8e4ca904e8bef6a3867496687a4bbf681cdb6afe4e6f76a281e62610`；版本
  `sentinel 1.0.0` 与期望匹配（`version_matches=true`）。
- **覆盖范围**：a 发布包校验/版本固定；b staging 安装落位；c `config check` +
  `doctor`（0 fail，3 warn 逐条记录）；d 临时库 `migrate`/`schema status`；
  e CLI 用户 + `serve` 健康；f 合成 EVE 注入与逐表入库计数；g API 套件
  （认证/CSRF/RBAC、告警/related/timeline、triage+审计、驾驶舱、资产、四源状态、
  配置 apply/rollback 与生成文件/脱敏断言）；h 合成 ring PCAP 提取/下载/审计/
  retention 与重启后 triage 持久化/资产富化；i 本地 TCP syslog test/alert 帧与
  `syslog_sent` 增长；j 备份恢复演练（临时 CH 26.8 容器）；k 清理与汇总。
- **临时资源与清理**：临时库 `sentinel_uat_8c82a6040b`，结束时
  `DROP DATABASE` 并校验消失；`cleanup.json`：`db_dropped=true`、
  `db_drop_verified=true`、`work_removed=true`、`processes_ok=true`、
  `drill_started=true`、`drill_temp_dirs_checked=["/tmp/opencode"]`、
  `drill_temp_dirs_leftovers=[]`、`drill_containers_checked="checked"`、
  `drill_containers_leftovers=[]`、`cleanup_failed=false`；主库 `sentinel` 与
  系统服务未被触碰；脱敏副本 48 文件位于 `docs/uat-evidence/smoke-4/`。
- **未自动化的项**：M1–M9（见 §5.1 与 `docs/UAT.md` §8）不在自动范围；自动脚本
  未将任何真实环境项记为通过。脚本语义自测（SKIP 退出码 3、版本不匹配 FAIL 1、
  环境护栏/提前失败清理退出 2）见 `docs/UAT_EVIDENCE.md` §3。

## 6. 供应链、SBOM 与文档收口证据

- **供应链复跑（2026-12-17，测试服务器 `sentinel-dev`）**：
  - `python3 scripts/sbom.py --check` → `[sbom] OK docs/sbom/sentinel-sbom.cdx.json
    is up to date`、`checked 605 components`（exit 0）。
  - `bash scripts/supply-chain.sh` → `SUPPLY_EXIT=0`：`cargo audit`
    `vulnerabilities=0 unmaintained=3`（与 P4 相同的 3 条：`chrono 0.4.46`、
    `chrono-tz 0.10.4`、`rustls-pemfile 2.2.0`）；`cargo deny check advisories bans
    licenses sources` 四项 ok；`pnpm -C web audit --prod` 无已知漏洞；全 lockfile
    1 条 dev high（另 1 moderate/2 low + `cookie` low，均在同一 dev 工具链豁免
    范围）；SBOM check OK；许可证清单生成 605 components。
  - `bash scripts/supply-chain.sh --strict` → 退出码 **1**，仅因全 lockfile dev
    high `@sveltejs/kit` 豁免项失败（`FAIL pnpm audit (full lockfile) has
    high/critical advisories`），无新增未豁免问题；豁免口径未改变（见
    `docs/SUPPLY_CHAIN.md` §6/§7、`docs/KNOWN_ISSUES.md` §1.1）。
- **文档收口**：`docs/CHANGELOG.md` P5 小节更新为实际交付内容（保留 UAT 边界）；
  `docs/KNOWN_ISSUES.md` 更新为 P1–P5 / v1.0.0 状态；`README.md` 状态与快速入口；
  `docs/PACKAGING.md` 说明 UAT/验收/移交文档不随包；`docs/RUNBOOK.md` §9 指向
  UAT M2/M3 与 `scripts/uat-smoke.sh`；`docs/SUPPLY_CHAIN.md` 记录 P5 复查日期与
  结论；`docs/HANDOVER.md` 移交记录（待人工签字）；`CONTEXT.md` 追加 C 片条目。

## 7. 最终门禁与发布包（D 片占位）

<!-- D-GATE-BLOCK -->

本节将在 D 片执行最终全量门禁并替换占位内容，需填入：

- `SENTINEL_TEST_CLICKHOUSE=1 bash scripts/ci.sh` 结果（fmt/clippy/test/web/
  openapi/clickhouse/e2e 各阶段及测试计数；geoip 环境缺失时 SKIP 如实记录）；
- `bash scripts/supply-chain.sh` 与 `python3 scripts/sbom.py --check`（及
  `--strict` 观察结果）；
- OpenAPI 契约与前端 schema 一致性；
- 最终定版发布包显式 `SOURCE_DATE_EPOCH`/`SENTINEL_BUILD_COMMIT` 双构建
  （`scripts/package.sh --reproducible-check`）sha256 一致结果、最终
  tarball/二进制 sha256、`scripts/verify-package.sh` 与
  `scripts/test-packaging.sh` 结果；
- 本报告 §2/§3 中引用最终包 sha256 的占位（当前引用 B 片证据包
  `f9a3679a...bd9299`）。

当前状态（D 片前）：本片未执行最终定版双构建与全量门禁；不把 A/B 阶段构建或
B 片证据包冒充最终发布包。

## 8. 审查结论、限制与待用户拍板清单

### 8.1 审查结论摘要

- **A 片（版本定版与发布说明）**：独立三轨审查通过（记录见 `CONTEXT.md` P5
  A 片）。
- **B 片（UAT 执行包与自动 smoke）**：独立三轨审查经两轮返工后复审通过；修复
  包括文档/命令方法、权限与 token 分工、规则许可核对路径、证据脱敏与
  `smoke-4` 纳入、trap/cleanup/退出码语义与 `backup-drill` 无口令 argv 等
  （记录见 `CONTEXT.md` P5 B 片与 `docs/UAT_EVIDENCE.md` §6）。
- **最终三轨复审**：待最终门禁与发布包完成后记录；本报告不预判最终复审结论。

### 8.2 未验证/限制项与规避

与 `docs/KNOWN_ISSUES.md`、`docs/UAT.md` §8 一致，签字前须完成或确认规避：

- **真实环境 UAT 项（M1–M9）**：真实 SPAN 双向 5 天（M1）、24h soak（M2）、
  300 Mbps 1 小时（M3）、真实 root systemd 安装/升级/回滚（M4）、真实四源规则
  更新/回滚与 reload 计时（M5）、GeoIP fixture/真实 `.mmdb`（M6）、浏览器人工
  页面/角色/驾驶舱联动/响应式（M7）、Docker 完整服务链路（M8，可选）、目标
  环境真实路径备份/恢复与外部 syslog collector（M9）。对应规避：按
  `docs/UAT.md` 执行并用目标环境证据补全，未完成前不得在签字表标为通过。
- **已知产品/工程边界**：CSP 仍含 `'unsafe-inline'`（后续收紧）；首次登录不
  强制改密（安装后立即 `sentinel user passwd`）；secret 非 keyring（文件
  `0700`/`0600` + 备份访问控制）；审计无 `details` / 用户仅 CLI 管理；备份
  不加密不签名、SIGKILL 残留/非跨组件事务、ClickHouse 跨版本降级不支持；
  WebUI 未消费 S2 新字段/大 u64 number 精度/流量与事件页未做/规则与告警契约
  缺口；无 DOM 组件单测与独立浏览器 XSS 扫描；`bandwidth_bps` 与 memcap
  `not_collected`；无代码签名/公证；Docker 仅有限验证。规避见
  `docs/KNOWN_ISSUES.md` 对应小节和 `docs/RUNBOOK.md`。
- **供应链**：3 条 unmaintained 无可用修复（精确 ignore）；dev 工具链
  `@sveltejs/kit 2.70.4` 正式豁免 `G4-DEV-SVELTEKIT-2.70.4`（`--strict` 预期
  失败以保持可见）；SBOM 依赖图仅直接边、npm 仅 linux-x64。
- **规则与数据许可**：URLhaus 按 abuse.ch Terms of Use（非 CC0，商业使用可能
  需订阅/禁用或替换源）；GeoIP 数据库不打包不自动下载，需遵守 MaxMind/DB-IP
  署名与许可。

### 8.3 待用户签字/拍板清单

1. **UAT 执行与签字**：在目标环境执行 `docs/UAT.md` §7/§8 后填写 §9 判定表与
   §10 验收签字页（通过/有条件通过/不通过、遗留问题与规避、验收人/复核人/
   日期）；仓库与自动脚本不代签、不预填。
2. **验收结论**：确认是否按 `docs/P5_ACCEPTANCE.md` 与 `docs/UAT.md` 结论通过
   或有条件通过。
3. **移交签字**：按 `docs/HANDOVER.md` 完成培训/交接并填写移交/接收签字栏
   （移交人、接收人、日期、备注）。
4. **PLAN §16 待定事项及 P5 新增待确认项**（需用户拍板/记录，不阻塞已有功能）：
   - Sentinel 自身许可证（当前按默认 Apache-2.0 落地，需确认）；
   - 备份目标：本地磁盘 / NAS / S3（当前实现为本地/受控存储路径，不含加密/
     签名）；
   - 多传感器中心化管理（当前单传感器）；
   - OIDC/SSO（当前本地认证 + RBAC）；
   - 深色主题（当前浅色驾驶舱）；
   - 资产 CSV 批量导入（当前 WebUI/CLI 单条管理）；
   - ClickHouse 高可用（当前单实例 + spool 降级/备份）；
   - 自动攻击链判定（未实现）；
   - Docker 是否作为正式交付路径（当前可选，仅有限验证，按 M8 确认或签字
     不采用）；
   - 规则源许可与 URLhaus 使用策略（确认订阅/替换/禁用方案）。
