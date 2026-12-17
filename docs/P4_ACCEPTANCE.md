# Sentinel P4 验收测试报告（G4 证据）

本报告记录 P4 运营加固切片（S1–S9）的实现范围、实测证据、G4 门禁逐条核对与
未验证项。所有实测均在**测试服务器/临时环境**（非生产、非目标 SPAN 网络）完成；
主库 `sentinel`、系统 `sentinel` 服务与其他子代理数据未被触碰，测试资源使用随机
临时目录/独立数据库/临时容器并在退出时清理。日期：2026-12-16 / 2026-12-17
（UTC 记录见各命令输出）；基线提交 `04f9f9f`（P3 结束），P4 改动未提交（由 Mars
提交）。本报告不进入发布包，保留在仓库 `docs/` 作为验收与 P5 交接证据。

## 1. 交付物与文档

| 交付物 | 位置 | 说明 |
|---|---|---|
| 发布包 | `target/dist/sentinel-0.1.0-linux-x86_64.tar.gz` + `.sha256`（运行后清理，可重建） | release 二进制内嵌 WebUI、systemd 单元/drop-in、配置/规则/Suricata 模板、运维脚本、文档/SBOM、manifest/SHA256SUMS |
| 管理文档 | `docs/ADMIN.md`（包内） | 安装/管理员初始化、配置/版本/回滚、CLI 用户/token/审计/规则/资产/GeoIP、巡检、日志、备份恢复、升级回滚、安全与密钥存储、故障处置概要 |
| 用户文档 | `docs/USER.md`（包内） | 登录/RBAC、告警列表/triage/抽屉/PCAP/抑制/快捷键、驾驶舱、规则/资产/传感器/设置页、只读限制、浏览器/响应式 |
| 运行手册 | `docs/RUNBOOK.md`（包内） | 日常巡检、启停、备份恢复与演练、升级回滚、7 类故障处置、日志/指标排障、清理残留、容量/P5 指引、紧急恢复 |
| 已知问题 | `docs/KNOWN_ISSUES.md`（包内） | S1–S8/历史缺口、豁免、延期项、未验证项（现状/影响/规避/后续阶段） |
| 安装与打包 | `docs/INSTALL.md`、`docs/PACKAGING.md`（包内） | 发布包布局、安装/卸载、staging、可复现构建、校验负向测试、Docker 可选路径 |
| 升级与回滚 | `docs/UPGRADE.md`（包内） | CLI migrate/schema status、upgrade/rollback 脚本、配置/规则回滚、演练记录与限制 |
| 供应链与许可 | `docs/THIRD_PARTY.md`、`docs/SUPPLY_CHAIN.md`、`docs/sbom/sentinel-sbom.cdx.json`、根 `LICENSE`（包内） | 依赖扫描结果、正式豁免、SBOM、许可证清单与规则源/GeoIP 署名 |
| 演练证据（仓库内） | `docs/FAULT_DRILLS.md`、`docs/STABILITY.md` | S5 故障演练与 S8 稳定性/容量实测（含环境细节，不进入发布包） |
| 验收报告 | `docs/P4_ACCEPTANCE.md` | 本文件 |

## 2. G4 门禁逐条核对

PLAN §12.6 出口条件逐条对照（实测数字见后续章节）：

| G4 出口条件 | 状态 | 证据 |
|---|---|---|
| 所有故障演练通过 | **通过** | S5 `scripts/fault-drill.sh --all` 7/7 场景 PASS（`clickhouse-down`、`spool-backpressure`、`disk-full`、`suricata-restart`、`service-kill`、`bad-rules`、`span-unidirectional`）；`disk-full` DEGRADED fallback 单独验证通过；见 §5 与 `docs/FAULT_DRILLS.md` |
| 备份能恢复 | **通过** | §4：S3 `backup-drill` 实测（临时 ClickHouse 26.8 容器、独立源/目标库、SQLite/CH/PCAP/secrets/配置恢复与校验和/重定基）、`tests/backup.rs`、S3 真实 CH 迁移/恢复 live 测试记录 |
| 升级和回滚不丢配置 | **通过** | §4：`scripts/upgrade-drill.sh` 实测（旧版 `04f9f9f` → 新版）覆盖升级、配置 v1→v2→rollback v3、规则回滚、二进制回滚、`--restore-backup --force`、迁移失败自动回滚；配置/数据/规则/PCAP 校验通过 |
| 无高危漏洞 | **通过（附正式豁免）** | §3.3/§8.2：`cargo audit` 0 漏洞；`cargo deny` advisories/bans/licenses/sources ok；`pnpm audit --prod` 0 漏洞；dev 工具链 `@sveltejs/kit 2.70.4` 1 high/1 moderate/2 low + cookie low 按 `G4-DEV-SVELTEKIT-2.70.4` 正式豁免（非生产静态产物不可达，补偿控制与升级条件见 `KNOWN_ISSUES.md` §1.1） |
| 24 小时稳定性通过 | **未完成（P5）** | §6：P4 实测为 600s 缩短版 soak（PASS，0 丢失/0 重复，内存未触发泄漏判据）与 B1 收尾短跑，PLAN §12.6 的 24h（86400s）目标未在当前会话跑满；目标硬件 + release 二进制 24h 验证列入 P5（`RUNBOOK.md` §9）。不将 600s 结果冒充 24h 通过 |

## 3. 实现范围与安全（S1–S2、S7）

### 3.1 S1 安全加固与安全测试

- **统一安全响应头**：API 成功/错误、认证拒绝、404/405/503、静态 WebUI、文件
  下载统一加 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、
  `Referrer-Policy: no-referrer`、`Permissions-Policy: camera=(), microphone=(),
  geolocation=()` 与 CSP（`default-src 'self'; script-src 'self' 'unsafe-inline';
  style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self';
  connect-src 'self'; media-src 'none'; object-src 'none'; frame-src 'none';
  frame-ancestors 'none'; base-uri 'self'; form-action 'self'`）。`'unsafe-inline'`
  为 SvelteKit 引导脚本/组件/ECharts 内联样式保留，收紧项见 `KNOWN_ISSUES.md`。
- **弱口令与口令边界**：CLI `user add/passwd/reset` 统一策略（最小长度、常见
  弱词/leet、重复字符、重复模式、顺序序列；空/纯空白永远拒绝）；`user reset`
  一次性临时口令同样过策略并撤销会话/token；Argon2id PHC 存储。
- **PCAP 权限与路径**：`flows_dir` 及 `YYYY/MM/DD`/`tmp` 0700、文件 0600，历史
  0755 目录收紧；`resolve_capture_path` canonical 前缀守卫 + inode/dev 复核，
  绝对/相对穿越与指向外部的 symlink 拒绝；下载走 RBAC 并写审计（`audit_log`）。
- **密钥与权限**：active/pending secret 目录 0700/文件 0600；secret 不写
  SQLite/版本快照/diff/导出/日志/审计；settings export/audit 不泄漏明文；弱口令
  与空口令 CLI 拒绝；`user reset` 审计不含明文。
- **`crates/sentinel/tests/security.rs` 8 项测试**（`cargo test` 实际运行通过）：
  1. `security_headers_cover_api_success_errors_and_static_webui`
  2. `csrf_bearer_roles_and_authentication_boundaries_hold`
  3. `pcap_download_rejects_path_traversal_variants`
  4. `json_responses_keep_json_content_type_and_csp_for_html_payloads`
  5. `settings_export_and_audit_never_contain_plaintext_secrets`
  6. `weak_passwords_are_rejected_by_policy_and_cli`
  7. `user_reset_prints_a_policy_password_and_revokes_credentials`
  8. `hardened_defaults_are_local_and_secure`
- **XSS/越权/CSRF 范围**：CSRF 常量时间比较 + `X-CSRF-Token` cookie/Bearer 豁免
  规则、401/403 边界、越权矩阵、JSON-only + `nosniff` + Svelte 输出转义 + CSP 为
  XSS 缓解；未执行独立浏览器 XSS 漏洞扫描/模糊测试（已知限制，见
  `KNOWN_ISSUES.md`）。

### 3.2 S2 可观测性与故障行为

- `sentinel sensor status [--json]` 使用 effective applied config + active secrets
  只读加载（pending 不生效、空/损坏快照回退文件配置、DB 缺失不创建文件/不写
  sidecar、0500 只读目录可读、WAL 边界降级）；`/api/v1/sensor` 与 CLI 统一
  ClickHouse 必需表/schema 口径，错误只回分类摘要不泄漏密码/原文。
- 告警口径：`disk_high`（data_dir 与 pcap flows_dir 双目标 `>=`
  `pcap.disk_high_watermark`，默认 0.80）、`clickhouse_unavailable`、
  `no_events`（600s；CLI 无历史事件也触发，API 以启动时间参照满 10 分钟）、
  `kernel_drops`、`interface_down`、`rule_reload_failed`（区分手工回滚
  `last_update_was_manual_rollback`）、`geoip_expired`。`bandwidth_bps` 与
  flow/stream memcap 明确 `not_collected`（不编造）。
- `/sensor` 新增 `disks`、`memcap`、`clickhouse_storage`、窗口 `capture_pps_basis`
  pps、`eve_lag_ms`、`last_event_at`、规则摘要、活跃告警等；测试覆盖 `observe`、
  `tests/sensor_status.rs`、`tests/consumer_enrich.rs`。门禁 `clickhouse` stage 只运行
  `tests/clickhouse_migrate.rs` 的 6 个 ignored 测试；`sensor_status`/`backup`/
  `alerts_filters`/`dashboard`/`pcap_extract`/`api_surface` 等其余 ignored live
  测试需要手动 `SENTINEL_TEST_CLICKHOUSE=1` 单独运行（见 §8.1 的说明）。
- 已知边界（applied 回退来源标记缺失、WebUI 未消费新字段、大 u64 number 精度、
  spawn_blocking 不可取消、慢服务无基准）已记录 `KNOWN_ISSUES.md`。

### 3.3 S7 供应链、SBOM 与许可（2026-12-16 初始结果，S9 复跑见 §8.2）

- Rust：`cargo audit` 0 漏洞、3 条 unmaintained（`chrono 0.4.46`、
  `chrono-tz 0.10.4`、`rustls-pemfile 2.2.0`）；`cargo deny check advisories bans
  licenses sources` 全 ok；`deny.toml` 精确 ignore 3 条。
- WebUI：`pnpm -C web audit --prod` 0 漏洞；全 lockfile 1 high/1 moderate/3 low
  全在 dev 工具链，violation 为 `@sveltejs/kit 2.70.4`，豁免
  `G4-DEV-SVELTEKIT-2.70.4`；`vitest` 已升 5.1.2 清理 critical/moderate。
- SBOM：`scripts/sbom.py --check` 通过；`components` 605 个组件（372 cargo +
  233 npm linux-x64；不含 `metadata.component` 根组件，含根组件共 606）、
  0 `NOASSERTION`、原子写/只读校验/互斥参数（S9 小修）与
  `scripts/test_sbom.py` 单测通过。
- 许可与署名：Apache-2.0 根 LICENSE；`THIRD_PARTY.md`/`deploy/rules/LICENSES.md`；
  ET Open 混合 BSD/GPLv2、Feodo/SSLBL CC0-1.0、URLhaus 按 abuse.ch Terms of Use
  （注明 PLAN 旧 CC0 表述过时）；GeoIP MaxMind/DB-IP 署名进配置、规则页与全局
  页脚。

## 4. 备份恢复与升级回滚（S3、S4）

### 4.1 备份与恢复

- **S3 实现**：`sentinel backup create/verify/restore`、`sentinel config export`；
  `scripts/backup.sh`/`restore.sh`/`backup-drill.sh`。严格模式前后校验 SQLite/
  配置/secret/PCAP/ClickHouse 元数据一致（并发变化重试 3 次后失败或
  `--allow-concurrent-writes` 显式降级）；bundle 0700/0600 含 manifest/哈希/
  SQLite 行数/CH schema+行数+校验和/PCAP 清单/active secrets；恢复先完整 verify、
  非空目标需 `--force`、危险路径护栏、SQLite 临时文件校验后替换、环境字段重定基、
  active secret 恢复、PCAP 逐级 symlink 拒绝与 0700/0600、ClickHouse RESTORE
  + 严格行数/校验和断言、`pcap.path` 前缀重定基与孤儿分类。
- **S3 真实 ClickHouse 临时容器测试**：S3 实现记录 `tests/backup.rs` 19 项
  （含 2 项 ignored live 测试：`clickhouse_backup_restores_into_new_database`、
  `clickhouse_relative_pcap_config_prefix_rebase`，需 `SENTINEL_TEST_CLICKHOUSE=1`
  与 `backups.allowed_path`；S3 切片在临时容器环境运行覆盖空目标库恢复、严格
  行数/校验和、历史相对 pcap 行/孤儿行、孤儿不匹配失败、`--force`、并发模式
  `[N/A]`，用独立临时库名 + drop guard 清理，暂存目录无残留）。
- **S9 `scripts/backup-drill.sh` 实测**：命令与结果见下方（S9 实际重跑，临时
  ClickHouse 26.8 容器、随机名/密码/端口、源/目标独立库
  `sentinel_p4_drill_*`；退出 trap 删除容器/临时目录）：

```text
命令：
  REMOTE_DIR=<remote-dir> bash scripts/remote.sh \
    'SENTINEL_BIN=target/debug/sentinel bash scripts/backup-drill.sh'
二进制：target/debug/sentinel sha256
  15570b6fe956b0aa3e4ef9e4426aca5b938d180b88ff5dfd479ce20beae88219
临时 ClickHouse：容器 sentinel-p4-drill-d153f22ad16b（随机端口 32794），
  源库 sentinel_p4_drill_src → 目标库 sentinel_p4_drill_dst
结果（BACKUP_DRILL_EXIT=0，摘要）：
  backup created: format=sentinel-backup/v1 (6 files hashed), consistency=strict
  config version=1 secrets_configured=1 active_secrets=1
  sqlite schema=[1,2,3,4] tables=15 rows=18 integrity=ok
  clickhouse schema=[0001_schema.sql,0002_alert_criticality.sql,0003_rule_sources_snapshot.sql]
    tables=12 rows=21 archive=sha256
  pcap: 1 file(s), 32 bytes
  backup verify: OK（files 6、config、secrets、sqlite、clickhouse、pcap 全部 [ OK ]）
  restore: OK（sqlite 15 表/18 行一致；clickhouse 12 表行数与校验和全部匹配，
    10 张业务表：alerts=4 flows=2 flows_1m=1 dns=3 tls=2 http=2 pcap=1
    sensor_stats=1 rule_sources=1 rule_updates=1；config applied version=1；
    active secret sha256 匹配 0600/0700、pending 排除；pcap 文件 sha256 匹配
    0600/0700；pcap.path 重定基 1 行，旧前缀剩余 0）
  drill OK（容器与临时目录已由 trap 清理）
```

- **证据**：`bin/sentinel` sha256 见记录；备份包内 SQLite 表行数、ClickHouse 10
  张表行数、恢复报告校验和、配置导出、secret 哈希/权限、PCAP 哈希/权限与
  `pcap.path` 重定基全部断言通过。限制：备份不加密/不签名、SIGKILL 残留、
  非跨组件事务、ClickHouse 跨版本降级不支持（`KNOWN_ISSUES.md` §5）。

### 4.2 升级与回滚

- **S4 实现**：`sentinel migrate [--sqlite-only|--clickhouse-only]`、
  `sentinel schema status`、`scripts/upgrade.sh`、`rollback.sh`。升级：只停
  Sentinel → 严格备份+verify → 保存旧二进制/metadata（0700/0600）→ 原子替换 →
  migrate → 启动健康 → 验证（sha/版本/doctor/config export/schema/行数/规则/PCAP）
  → 失败自动回滚；`rollback.sh` 默认回滚二进制保留数据，检测新迁移时拒绝纯二进制
  回滚并要求 `--restore-backup ... --force` 或 `--force-schema`。
- **S4 演练记录（`docs/UPGRADE.md` §8，2026-12-16 测试服务器，旧版 main
  `04f9f9f` 导出编译 debug 二进制，新版为当前分支 debug 二进制）**：
  - 旧版 sha256 `df1f26da169f4cacce5bb38abbf00094fedefcc93f059d6e313cdc439a4d785c`
    （`sentinel 0.1.0`）；S4 当时新版 sha256
    `58a4a6211526f102fff5f936249a54dd8ebec6ea1463443696d977d5d1f064fe`。
  - 命令：`SENTINEL_BIN=target/debug/sentinel SENTINEL_OLD_BIN=<old-target-dir>/debug/sentinel
    bash scripts/upgrade-drill.sh`。
  - 升级：严格备份 `pre-upgrade-20261216T141241Z` 创建且 `backup verify: OK`；
    `migrate` SQLite `applied_before=[1,2,3,4]`→`[1,2,3,4]` 无新迁移、ClickHouse
    三迁移无新；metadata 含 `schema_before/schema_after/migrations_applied`；
    报告 `ok=true` 全部 `[ OK ]`（sha/版本、进程、config export v1、SQLite 15 表、
    ClickHouse 12 表、PCAP 1 文件哈希、规则 current、doctor 0 fail）。
  - 配置回滚：HTTP API v1 `10.10.10.10` → PATCH+apply v2
    `10.20.30.40` → `POST /api/v1/settings/rollback {"version":1}` 生成 v3
    （`source_version=1`，恢复 `10.10.10.10`，v1/v2 superseded）。
  - 规则回滚：`sentinel rules rollback` 输出
    `rolled-back: version=20261216T000000Z rules=1 +0 -0 ~0`（Suricata 未运行
    警告、下次启动生效）；`rule_sids` 2→1，`last_update.status=rolled-back`。
  - 二进制回滚：`rollback.sh` 报告 `ok=true`，旧 sha/版本恢复、健康，config
    export v3 一致、SQLite 15 表/ClickHouse 12 表行数不丢、PCAP 哈希一致、规则
    current 不变（`rollback-20261216T141316Z.json`）。
  - `--restore-backup --force`：第二次升级生成 `pre-upgrade-20261216T141323Z`，
    显式恢复另一份 `pre-upgrade-20261216T141241Z`；报告
    `restore_backup.performed/ok=true`，按实际 bundle manifest 核对
    `config_applied_version manifest=1 post=1`、SQLite/CH 行数等于 manifest、
    PCAP 哈希一致，独立 `config export` 为 version=1
    （`rollback-20261216T141339Z.json`）。
  - 迁移失败自动回滚：包装脚本让 migrate 返回 1，upgrade 非零退出，报告
    `ok=false`、`failure` 含 `schema migration failed`、`rollback.performed=true/
    ok=true`、旧二进制恢复且健康。
  - 其他负向断言：metadata 新迁移拒绝纯回滚、0666 metadata/symlink 拒绝、并发
    锁拒绝、伪造 pidfile 指向 sleep 拒绝、保存/pidfile 写失败路径、fail-open
    断言（`schema status`/`rules status` 失败非零）、restore 后替换失败保持停止。
- **S9 复跑（已执行）**：

```text
命令（测试服务器默认工作目录；旧二进制为 main 04f9f9f 构建的 debug 二进制，
新版为当前工作树 debug 二进制）：
  SENTINEL_BIN=target/debug/sentinel \
  SENTINEL_OLD_BIN=<old-target-dir>/debug/sentinel \
  bash scripts/upgrade-drill.sh
sha256：
  old df1f26da169f4cacce5bb38abbf00094fedefcc93f059d6e313cdc439a4d785c
  new 15570b6fe956b0aa3e4ef9e4426aca5b938d180b88ff5dfd479ce20beae88219
结果：UPGRADE_DRILL6_EXIT=0，drill: ALL OK
  upgrade report upgrade-20261217T040204Z.json、备份 pre-upgrade-20261217T040204Z
  backup verify OK；rollback-20261217T040214Z.json（配置 applied v3、数据/规则/
  PCAP 保留）；restore rollback-20261217T040224Z.json（不同 bundle 恢复 manifest
  校验、applied version=1）
  config v1->v2->v3（applied, source_version=1, host=10.10.10.10）
  rules 20261216T010000Z->20261216T000000Z（status=rolled-back，rule_sids 2->1）
  自动回滚（migrate 失败）、并发锁拒绝、伪造 pidfile 身份拒绝、保存阶段失败、
  pidfile 写失败清理子进程、rollback/upgrade post-check 失败非 fail-open、
  restore 后二进制替换失败保持停止且不启动新二进制均通过
说明：S9 复跑最初两次在升级演练的 #7 因演练 harness 连续重启/升级时序竞争失败
（服务刚启动时 ClickHouse 迁移锁尚未释放、被立即停止后锁残留 300s；以及手动 kill
后 SQLite `-wal` 无 `-shm` 导致只读 `schema status` 拒绝）。已在 `scripts/
upgrade-drill.sh` 中修正演练组合：`wait_health` 等待 ClickHouse 迁移锁释放、
故意 kill 子进程后清理陈旧锁、停服务后先 checkpoint SQLite；业务代码与
upgrade/rollback 逻辑未改，`UPGRADE.md` §9 记录该迁移锁窗口限制，修正后上述
演练全通过。
```

## 5. 故障演练（S5）

2026-12-16 在测试服务器执行（审查修复后重跑，退出码 0）：

```text
REMOTE_DIR=<remote-dir> \
  bash scripts/remote.sh 'SENTINEL_BIN=target/debug/sentinel bash scripts/fault-drill.sh --all'
```

实际输出（7/7 PASS）：

```text
clickhouse-down:PASS
spool-backpressure:PASS
disk-full:PASS
suricata-restart:PASS
service-kill:PASS
bad-rules:PASS
span-unidirectional:PASS
fault drill: PASS
```

- **降级路径**：`SENTINEL_DRILL_FORCE_FALLBACK=1 ... --scenario disk-full` 输出
  `=== disk-full: DEGRADED ===` 与 `fault drill: PASS (DEGRADED: disk-full)`；
  验证不可写 spool 时 `spool_write_failures=1`、进程存活无 panic、恢复权限并
  重启 CH 后告警最终入库 2 条且唯一；明确标注不伪造 85% 数据，不等价完整场景。
- **关键数字**：见 `docs/FAULT_DRILLS.md` §3（逐场景证据）：`clickhouse-down`
  停 CH 后 spool 3 文件/14805 字节、恢复后 `replayed_batches=3`、alerts 10 条
  唯一 10；`spool-backpressure` `dropped_non_alert=5`、损坏文件 `*.bad` 隔离、
  `backpressure_count=1`、恢复后 alerts 6 条唯一 6；`disk-full` 32 MiB tmpfs 真实
  85.01%/100%、retention 删除最旧后 78.89%、满盘提取失败 1/spool 写失败 1/
  SQLite 完好、释放后 3 条唯一 3；`suricata-restart` `eve_connected` true→false→true、
  alerts 4 唯一 4；`service-kill` SIGKILL 两轮 spool 完好、alerts 11 唯一 11，
  SIGTERM 尾部落盘 3 条重放至 14 唯一 14；`bad-rules` 真实 `suricata -T` 拒绝
  坏候选、`current` 保留 V1、reload 拒绝删候选、恢复后 rule_sids=3；
  `span-unidirectional` 合成单向 EVE 10 条入库 alerts=2/flows=2/dns=2/http=2、
  `parse_errors=0`。
- **未验证**：真实 SPAN/单向镜像、真实 Suricata daemon EVE/reload 全链路、
  `no_events` 真实等待 10 分钟、物理盘/inode/长期满盘、SIGKILL 内存数据边界
  （详见 `docs/FAULT_DRILLS.md` §4 与 `KNOWN_ISSUES.md` §7.3）。

## 6. 稳定性与容量（S8）

2026-12-16 在测试服务器使用调试工作树构建的 **debug** 二进制（sha256
`8ea397baec10f83611a94b3659ecf6e5dfda09f6dad4e675e6488c45de3c5882`），
数据详情见 `docs/STABILITY.md`。

- **600s 缩短版 soak（PASS）**：发送 29990/600s（目标 50 ev/s，achieved
  49.98），alert=2999/flow=11996/dns=5998/tls=3599/http=3599/stats=1799；
  ClickHouse 逐表行数/唯一数与发送完全一致（0 丢失 0 重复）；parse/truncated/
  dropped/spool 计数 0；queue 峰值 0/8192、spool 全程 0；health 61/61 200；
  `eve_lag_ms` avg 0.8ms/max 5.0ms；RSS 43.04–46.32 MB、预热后斜率 5.10 MB/h、
  总增长 0.82 MB、未触发泄漏判据；SIGTERM 优雅停止、SQLite `integrity_check=ok`；
  cleanup `db_dropped/db_drop_verified/work_removed=true`。
- **容量 smoke（PASS）**：默认 100/500/1000/2500 ev/s ×15s 四档全 clean
  （achieved 98.67/493.33/986.67/2466.67 ev/s，合计 60,680 条全部入库，0 drop/
  0 parse，RSS 峰值 45.64–54.86 MB，CPU 1.95→21.54%）；扩展 5s 探针 5000/10000
  ev/s 也 clean（achieved 4800/9600，CPU 最高 100%，queue 峰值 1），
  `sustainable_synthetic_events_per_s=2466.67`、`saturated=false`。
- **S8 B1 收尾短跑（2026-12-17，非 600s 重跑）**：Saturn 复审 B1 边界补齐后，
  用同一 debug 二进制（sha256 `8ea397…5882`）执行 `soak.sh --self-test` /
  `perf-smoke.sh --self-test` 与短跑验证，退出码 0、PASS：
  - 30s soak：`298` 条/30.00s（目标 10 ev/s，achieved `9.93 ev/s`；target=300、
    tolerance=2、min_expected=298、shortfall=2、`duration_ok=true`、
    `overrun_seconds=0.0`），alert=30/flow=119/dns=59/tls=36/http=36/stats=18；
    CH 逐表行数与唯一数全部一致（0 丢失/0 重复）；`eve_lag_ms` 28 样本均为
    0.0ms；health 0/29 异常、`/sensor` 数据面全部健康；spool 全程 0、drain
    1.143s、SIGTERM 优雅停止、SQLite `integrity_check=ok`；RSS
    42.91–45.5 MB（预热 30s 后仅 1 样本 `insufficient_samples=true` 仅记
    warning）；cleanup `db_dropped/db_drop_verified/work_removed=true`、
    `cleanup_failed=false`。
  - perf 100/500 ev/s ×5s：两档 clean（`achieved` 96.0/480.0 ev/s，发送
    480/2400 条，CH 入库 480/2400（48/192、240/960），`duration_ok/achieved_ok`
    全 true，`overrun_seconds=0.0`，健康 0 异常、0 drop/parse、queue/spool 峰值 0，
    drain 0.643/0.642s），`sustainable_synthetic_events_per_s=480.0`、
    `sustainable_target_rate_events_per_s=500.0`、`saturated=false`。
  - **版本边界**：600s 与默认 4 档 15s 的数字来自 B1 边界补齐前的 2026-12-16
    实测（原报告归档 `target/soak/previous-2026-12-16-1605/`）；B1 补齐后未重跑
    600s/4 档，只重跑上述 `--self-test` 与短跑；PLAN 24h 仍未跑。细节见
    `docs/STABILITY.md` §4.1/§5.1。
- **明确未验证**：PLAN 24h（86400s）未跑满（本次 600s）；300 Mbps 线速未验证
  （合成 EVE 事件/s ≠ Mbps，600s payload≈0.24 Mbps）；真实 SPAN/TAP 与真实
  Suricata 解码/规则匹配/PCAP ring 压力未验证；本次为 debug 二进制，不代表
  release；同机 ClickHouse 4 vCPU/8 GiB 非目标 8C/16G；PCAP/规则/GeoIP 在 soak
  中关闭。P5 指引见 `RUNBOOK.md` §9 与 `KNOWN_ISSUES.md` §7。

## 7. §9 安全与合规逐项核对

| PLAN §9 条目 | 状态 | 证据/说明 |
|---|---|---|
| WebUI 默认只监听管理网段，不暴露公网 | 满足 | 默认 `server.bind = "127.0.0.1:8080"`；`ADMIN.md` §8.2 防火墙/反代建议；Docker compose 仅映射 `127.0.0.1:8080` |
| session cookie HttpOnly/Secure/SameSite；写操作 CSRF | 满足 | `sentinel_session`：`HttpOnly; SameSite=Lax; Path=/`，默认 `Secure`（`[auth].cookie_secure`）；`X-CSRF-Token` 常量时间比较；`tests/security.rs` 与 Vitest/Playwright E2E 覆盖 |
| API token 哈希存储，最小权限 | 满足 | 会话/token 只存 SHA-256；`scope=read` 降为 viewer，`write` 受用户角色限制；明文只返回一次；创建/删除审计 |
| PCAP 敏感数据权限 0600，下载 RBAC 与审计 | 满足 | `flows_dir`/日期目录/tmp 0700、文件 0600；下载需认证并按 RBAC；下载写 `audit_log`；canonical 前缀+inode/dev 复核；`tests/security.rs` 路径遍历拒绝 |
| secrets 不进日志、前端、Git | 满足 | active/pending 文件 0700/0600；secret 不入 SQLite/版本/diff/导出/日志/审计；`settings export`/`audit` 测试不泄漏明文；`.gitignore` 不收录 secret；备份包内 active secret 需介质访问控制（见 `KNOWN_ISSUES.md` §5.1） |
| 依赖使用 cargo audit/cargo deny/npm audit，产出 SBOM | 满足 | §3.3/§8.2 实际结果：audit 0 漏洞、deny 四项 ok、`pnpm audit --prod` 0、SBOM 605 个 `components` 组件（含根 606）`--check` 通过；dev high 正式豁免记录 |
| ET Open 混合许可，UI 显示真实许可，分发附许可证 | 满足 | UI 规则源行/说明显示 ET Open BSD/GPLv2 混合；后端 `license_for`；`THIRD_PARTY.md`/`deploy/rules/LICENSES.md` 分发要求；未在仓库/包内附带规则本体 |
| abuse.ch 为 CC0-1.0（旧 PLAN 表述） | 按现行条款处理 | URLhaus 改为 abuse.ch Terms of Use（非 CC0，商业可能需订阅）；Feodo/SSLBL 仍 CC0-1.0；已在 `THIRD_PARTY.md`/`SUPPLY_CHAIN.md`/规则页/页脚注明 PLAN 旧表述过时 |
| GeoIP 数据库按来源许可，GeoLite2 账号、DB-IP 署名 | 满足 | 不打包数据库、不自动下载；配置注释、`THIRD_PARTY.md` §5、WebUI 全局页脚含 DB-IP 链接与 MaxMind 署名示例；过期告警 |
| Sentinel 自身许可默认 Apache-2.0 | 满足 | 根 `LICENSE` Apache-2.0 全文，`Cargo.toml`/SBOM/manifest 一致 |

## 8. 门禁与供应链复跑（S9）

### 8.1 全量 `scripts/ci.sh`

实际命令（测试服务器默认工作目录 `REMOTE_DIR`，独立测试 ClickHouse 库由测试
自动创建/清理；不触碰主库 `sentinel`）：

```sh
REMOTE_DIR=<remote-dir> bash scripts/remote.sh \
  'source scripts/lib/env.sh && SENTINEL_TEST_CLICKHOUSE=1 \
   SENTINEL_TEST_CLICKHOUSE_PASSWORD=<test-ch-password> bash scripts/ci.sh'
```

实际结果（2026-12-17 最终复跑）：

```text
cargo fmt --all -- --check                         OK
cargo clippy --workspace --all-targets -- -D warnings OK
cargo test --workspace                             OK（20 个测试二进制，合计 554 passed / 0 failed / 15 ignored；security.rs 8 项、backup.rs 19 项含 2 ignored 等）
web: pnpm install --frozen-lockfile                OK
web lint (svelte-kit sync + eslint)                OK
web svelte-kit sync                                OK
web svelte-check                                   OK（0 errors，2 条既有 AlertDrawer state_referenced_locally warning）
web test (Vitest)                                  OK（25 files / 284 tests passed）
OpenAPI contract diff                              OK
PCAP replay smoke                                  OK（alerts=4 errors=3）
ClickHouse integration tests                       OK（6 passed / 0 failed，21.81s）
E2E browser tests                                  OK（11 passed，45.6s；临时库 sentinel_p3_e2e_9870b864 已 drop、运行目录已删）
GeoIP integration test                             SKIP（未设置 SENTINEL_GEOIP_TEST_DIR，环境无 .mmdb fixture）
build WebUI + embed release binary                 OK（release 构建 1m44s；内嵌资源 _app/immutable/entry/start.CB_LbOd_.js 校验通过）
all requested stages passed                        CI_EXIT=0
```

- **ignored live 测试覆盖范围（如实说明）**：门禁 `clickhouse` stage 仅执行
  `cargo test --workspace --test clickhouse_migrate -- --ignored` 的 6 项
  （`migrate_creates_schema_and_is_idempotent`、`concurrent_migrations_apply_once`、
  `a_live_lock_blocks_and_a_stale_lock_is_taken_over`、`replay_writes_the_alert_fixture`、
  `a_cancelled_migration_releases_the_lock`、
  `drop_and_immediate_recreate_acquires_the_lock_without_a_sleep`）。cargo test 其余 9 项 ignored live 测试**不在该 stage 内**，需要手动
  `SENTINEL_TEST_CLICKHOUSE=1 ... cargo test ... -- --ignored` 单独运行：
  `alerts_filters` 1 项、`dashboard` 1 项、`backup` 2 项、`pcap_extract` 1 项、
  `api_surface` 1 项、`sensor_status` 1 项、`clickhouse_writer` 1 项、`rules`
  1 项。手工结果/引用：`alerts_filters` 与 `dashboard` 的 ignored 测试在 P3 S9
  切片于测试服务器用独立库（`sentinel_p3_s9_test`，drop guard 清理）手动运行通过
  （见 `CONTEXT.md` P3 S9）；`backup` 的 2 项 ignored live 测试由 S3 在临时
  ClickHouse 容器/独立库环境运行（见 `CONTEXT.md` P4 S3），S9 另用
  `scripts/backup-drill.sh` 做端到端备份/恢复验证（§4.1）；`sensor_status`/
  `pcap_extract`/`api_surface`/`clickhouse_writer`/`rules` 的 ignored 项由各切片
  实现与 S1/S2 测试记录覆盖，S9 **未**在最终复跑中逐一手工运行，不声称门禁
  `clickhouse` stage 覆盖它们。
- **测试凭据说明**：`.github/workflows/ci.yml` 的 `sentinel-ci-e2e` 是 GitHub
  Actions 临时 ClickHouse service container 口令（非生产凭据）；2026-12-17 S9
  收口已把工作树文档中的旧开发测试口令字面值替换为 `<test-ch-password>` 占位符，
  全仓库当前工作树不再包含该旧口令字符串；该值曾出现在旧提交历史中，建议运维
  轮换测试服务器 ClickHouse 口令（本切片未修改服务器密码）。详见 `KNOWN_ISSUES.md`
  §2.6。

### 8.2 供应链检查

```sh
bash scripts/ci.sh supply-chain        # 非 strict，默认只读 SBOM check
python3 scripts/sbom.py --check
```

结果摘要：

```text
cargo audit: vulnerabilities=0 unmaintained=3
  - RUSTSEC-2026-0543 chrono@0.4.46
  - RUSTSEC-2026-0555 chrono-tz@0.10.4
  - RUSTSEC-2025-0134 rustls-pemfile@2.2.0
cargo deny check advisories bans licenses sources: advisories ok, bans ok, licenses ok, sources ok
pnpm -C web audit --prod: No known vulnerabilities found (OK)
pnpm -C web audit (full lockfile): 1 dev high (@sveltejs/kit form DoS) → WARN + 豁免 G4-DEV-SVELTEKIT-2.70.4；OK pnpm audit --prod
scripts/sbom.py --check: OK docs/sbom/sentinel-sbom.cdx.json is up to date; checked 605 components
license inventory: target/supply-chain/licenses.tsv（605 components）
scripts/test_sbom.py: 11 tests OK
supply-chain.sh --help: 不再输出 set -euo pipefail
SUPPLY_EXIT=0
```

- `--strict` 预期仅因已豁免 dev high 失败（`@sveltejs/kit 2.70.4`），未将 strict
  作为阻塞门禁；正式豁免与复评条件见 `KNOWN_ISSUES.md` §1.1。

## 9. 发布包与打包验证（S6、S9）

最终包构建与校验（测试服务器临时/默认工作目录，`target/dist` 运行后清理）：

```sh
SOURCE_DATE_EPOCH=1797409951 \
  SENTINEL_BUILD_COMMIT=04f9f9ffdf0647be23b5e0b1130e9fd29c90b31d \
  bash scripts/package.sh --out target/dist
bash scripts/package.sh --reproducible-check
bash scripts/verify-package.sh target/dist/sentinel-0.1.0-linux-x86_64.tar.gz
bash scripts/test-packaging.sh target/dist/sentinel-0.1.0-linux-x86_64.tar.gz
```

结果：

```text
构建参数：SOURCE_DATE_EPOCH=1797409951（04f9f9f commit 时间），
  SENTINEL_BUILD_COMMIT=04f9f9ffdf0647be23b5e0b1130e9fd29c90b31d
产物：
  sentinel-0.1.0-linux-x86_64.tar.gz
    sha256 fcc1926112d92f5c7bd6a58898ce7c38172ec22e7ee5f5616b1845e97c5ea998
  .sha256 sidecar sha256
    207240c8e26f525264c7426ac65e2139c4ac0f7907c6d8fb072117837b0e08db
  bin/sentinel（release 内嵌 WebUI _app/immutable/entry/start.BabOTd3k.js）
    sha256 71234236b4ff01b30477e404f5692455d89dd0aa79fb6b48b80df49918575a2a
  包内 docs 清单确认：ADMIN.md、USER.md、RUNBOOK.md、KNOWN_ISSUES.md、INSTALL.md、
    PACKAGING.md、UPGRADE.md、THIRD_PARTY.md、SUPPLY_CHAIN.md、LICENSE、sbom/；
    FAULT_DRILLS.md/STABILITY.md/P4_ACCEPTANCE.md 不在包内。
verify-package.sh：OK（sidecar、archive members、extracted tree types 55 项、
  layout 36 required files、permissions 55 entries、required file modes、
  SHA256SUMS 35 files、manifest 0.1.0/binary sha、host/build path scan、
  --version、config check、embedded WebUI、systemd-analyze verify + drop-in）。
test-packaging.sh：全部负向/安全测试 OK（0 FAIL，共 84 项 [test] OK，含新增文档后
  的 fake-package 版本精确匹配断言、staging/解包/仓库根安装的 `share/doc/sentinel`
  必需文档+SBOM 与 0644 权限断言、仓库检出 staging 安装；此前已补齐
  scripts/lib/test_fixtures.py 的 ADMIN/USER/RUNBOOK/KNOWN_ISSUES；最终包另做手工
  `--destdir ... --no-systemd --no-user --no-admin` staging 安装，输出
  STAGING_DOCS_OK，10 个文档+SBOM 均存在且 0644）。
package.sh --reproducible-check：两轮构建一致
  pass1/pass2 binary=71234236b4ff01b30477e404f5692455d89dd0aa79fb6b48b80df49918575a2a
  pass1/pass2 web tree=9a932ce0fc9cd2ae2a5bb45f03af8a6dbc6c471f650472c55eae04fb0e43b59b
  pass1/pass2 tarball=fcc1926112d92f5c7bd6a58898ce7c38172ec22e7ee5f5616b1845e97c5ea998
  OK binary/WebUI tree/manifest/tarball identical；FIX_PACKAGE_EXIT=0
```

- 包内新增 `ADMIN.md`、`USER.md`、`RUNBOOK.md`、`KNOWN_ISSUES.md` 已加入
  `package.sh`/`verify-package.sh`/`install.sh` 的必需文档与安装清单；泄漏扫描覆盖文本、
  文档、脚本与 release 二进制，`FAULT_DRILLS.md`/`STABILITY.md`/`P4_ACCEPTANCE.md`
  不进入发布包。
- Docker（可选）验证结果：

```text
命令：DOCKER_BUILDKIT=1 docker build -f packaging/Dockerfile \
  --build-arg SENTINEL_VERSION=0.1.0 \
  --build-arg SENTINEL_TARBALL=sentinel-0.1.0-linux-x86_64.tar.gz \
  --build-arg SENTINEL_REVISION=04f9f9ffdf0647be23b5e0b1130e9fd29c90b31d \
  -t sentinel:0.1.0-p4 .
结果：DOCKER_EXIT=0；image id sha256:261dfbb54534aa15b18afdd40141a674e90ecb17281c9c9680a2621f7a26167b；
  user=sentinel:sentinel-capture；OCI labels（title/description/version/revision/
  source/licenses=Apache-2.0）正确；容器内 `--version` 输出 `sentinel 0.1.0`；
  /usr/share/doc/sentinel 含新增 ADMIN/USER/RUNBOOK/KNOWN_ISSUES 及全部文档/SBOM；
  最终镜像内无 sentinel-*.tar.gz；镜像已在验证后删除。范围仍为镜像构建/元数据/
  非 root/版本/docs/无 tarball，未跑完整 ClickHouse/Suricata 服务链路（已知限制）。
```

## 10. 独立审查结论与遗留非阻塞建议

- **切片审查记录**：S1–S8 的实现均经独立审查通过；仓库内可核对的修复与复审
  记录包括：S1 补审建议（retention 历史相对路径清理、`relative_capture_path`
  归一、`resolve_capture_path` 空/目录/相对分支与单测）已落地；S2/S3 的边界
  单测与真实环境测试记录见 CONTEXT S2/S3；S4 复审修复（restore 模式按实际
  bundle manifest 验证、非 fail-open 检查、pidfile 身份校验、原子写/权限/symlink、
  新迁移保护、信号 trap、并发锁等）见 CONTEXT S4 与 `UPGRADE.md` §9；S5 审查
  修复后 7 场景重跑 PASS；S6 打包/安装负向测试与泄漏门禁通过；S7 依赖升级
  `vitest 5.1.2`、SBOM fail-closed 与 `G4-DEV-SVELTEKIT-2.70.4` 豁免记录；
  S8 发现并修复 `$app/navigation replaceState` 导致筛选 URL/history 不同步的
  产品缺陷并补 E2E 断言；S8 审查修复项中 B1 边界文档/短跑由并行 S8 收尾，本
  报告引用当前工作树 `docs/STABILITY.md` 与实测结果。逐条审查会话记录不在仓库
  内，本报告只陈述可核对的结论与修复项。
- **遗留非阻塞建议/限制**：均归入 `docs/KNOWN_ISSUES.md` 与 `docs/UPGRADE.md`
  §9、`docs/FAULT_DRILLS.md` §4、`docs/STABILITY.md` §8–§9、
  `docs/SUPPLY_CHAIN.md` §6、`docs/PACKAGING.md` §6；主要包括 dev high 豁免与
  升级条件、3 个 unmaintained、SBOM 依赖图限制、首次登录不强制改密、真实 root
  systemd live 安装/升级未实测、Docker 未跑完整服务链路、live-root
  check-then-use 残余竞态、CSP `'unsafe-inline'` 收紧、密钥非 keyring、WebUI
  未做流量/事件页与新字段消费、规则/传感器/告警契约缺口、无 HTTP 用户管理/
  审计 details、组件 DOM 单测缺、ECharts chunk、备份不加密不签名/SIGKILL 残留/
  跨组件事务、24h/300Mbps/真实 SPAN/debug 未验证等。
- **结论**：P4 的运营加固交付物（安装/管理/用户/运行文档、打包、备份恢复、
  升级回滚、故障演练、安全与供应链、稳定性缩短版）已按证据交付；**G4 中 24h
  稳定性与 300 Mbps/真实 SPAN 未在本切片完成，明确列入 P5**（见 §2 状态列）；
  其余 G4 出口条件与验收项有上述实测证据。P5 按 `RUNBOOK.md` §9 与
  `KNOWN_ISSUES.md` §8.2 执行。
