# Sentinel v1.0.0 UAT 验收执行包

本文件供用户在目标环境完成一轮端到端验收并填写签字页。它是仓库内验收文档，
**不随发布包分发**；发布包内面向运维/分析的文档是 `share/doc/sentinel/` 下的
`INSTALL.md`、`PACKAGING.md`、`UPGRADE.md`、`ADMIN.md`、`USER.md`、`RUNBOOK.md`、
`KNOWN_ISSUES.md`、`CHANGELOG.md` 等。

自动 smoke 脚本为 `scripts/uat-smoke.sh`；本仓库在 2026-12-17 对 v1.0.0 最终定版
发布包（tarball sha256 `517106c8...3da523`，binary sha256 `1de9e0b7...d8a92dd`）的
自动实跑记录见 `docs/UAT_EVIDENCE.md` 与 `docs/uat-evidence/smoke-6/`。自动实跑只覆盖可在测试服务器完成的
部分；真实 SPAN、24 小时、300 Mbps、真实 root systemd 安装/升级/回滚、GeoIP
真实库、浏览器人工操作和 Docker 完整链路需在目标环境验证（§7、§8）。

文中 `<...>` 均为占位符。**不要把真实口令、API token、cookie 或私钥写入命令行
参数、仓库文件、证据目录或提交记录**；口令从环境变量/受控 0600 文件或交互输入
读取。

## 1. 目的、范围与角色

目的：确认 Sentinel v1.0.0 在目标环境满足 `docs/PLAN.md` §14 验收清单，并通过
`docs/PLAN.md` §12.7（P5）出口条件；验收结论由用户签字，仓库不预填。

范围：

- 发布包完整性校验与 staging/live 安装；
- 采集/回放、告警列表/详情/关联/时间线、triage 持久化；
- 规则默认四源（示例配置九源）状态、真实网络更新与回滚；
- PCAP 提取/下载/清理；
- syslog 本地接收/外发核对；
- 配置保存生效、apply 与导入导出；
- 备份/恢复；
- 驾驶舱、本地认证与 RBAC（API 与浏览器）；
- 清理残留，以及真实环境专项验证（§7、§8）。

角色与建议时长：

| 角色 | 职责 | 建议参与时段 |
|---|---|---|
| 验收负责人 / 用户 | 决定执行范围、审阅证据、填写 §10 签字页 | 启动、每日抽查、验收签字 |
| 运维管理员 | 安装/升级/回滚、配置、规则、备份恢复、清理 | 安装窗口、每日巡检、异常处置 |
| 分析员 / 值班 | 告警列表/详情/triage/PCAP/驾驶舱、告警质量抽样 | 5 天现场 UAT 每日 |
| 复核人 | 核对自动与人工证据、已知问题规避方案 | 每日或验收前 |

建议时间：自动 smoke 约 1–3 分钟（含 docker 备份演练约 25–40 秒）；真实环境
5 天现场 UAT（PLAN §12.7）与 24 小时 soak 可在目标机并行，300 Mbps 1 小时
测试安排在维护/流量可控窗口，真实 root systemd 安装/升级/回滚与签字各留独立
窗口。

## 2. 环境要求与当前限制

### 2.1 目标 UAT 环境要求（PLAN §4.1）

- 硬件：8 vCPU、16 GB 内存、300 GB SSD；1 块采集网卡（接 SPAN/TAP，不配 IP）
  + 1 块管理网卡；采集口带宽大于镜像流量。
- 系统：Debian 12 / Ubuntu 24.04；NTP 开启；采集网卡关闭 GRO/LRO/GSO/TSO；
  `vm.swappiness=10`；管理面防火墙只开放必要端口。
- 软件：Suricata 8.0.8、ClickHouse 26.8 LTS、Sentinel v1.0.0 release 二进制
  （`sentinel --version` 输出 `sentinel 1.0.0`）；Node 24/pnpm 仅构建 WebUI 时需要。
- 采集：SPAN 必须双向镜像并保留 VLAN tag；`capture.interface`、promiscuous、
  Suricata 服务与 EVE socket 可用；ClickHouse 仅在 localhost/管理网可达。
- 浏览器：现代常青版 Chromium/Chrome/Edge/Firefox/Safari；管理面默认只监听
  `127.0.0.1:8080`，远程访问通过 SSH 隧道或 TLS 反向代理。

### 2.2 当前开发/测试服务器限制（自动证据环境）

2026-12-17 的自动证据在测试服务器 `sentinel-dev` 上完成（主机 `CodeServer`，
4 vCPU、约 7.8 GiB 内存、约 296 GiB 根盘、Linux 6.12.100、ClickHouse 26.8.36.3、
Suricata 8.0.8、Docker 29.9.2）。限制：

- **没有真实 SPAN/TAP 采集环境**：`uat-smoke.sh` 通过 loopback 与合成 EVE unix
  socket 注入、加合成 ring PCAP 触发告警提取，不等价真实 Suricata 抓包/规则匹配；
- 真实 SPAN 双向采集、5 天现场 UAT、24 小时 soak、300 Mbps 线速、真实 root
  systemd 安装/升级/回滚、真实 `mmdb` GeoIP、Docker 完整服务链路均**未在当前
  环境验证**，必须按 §7/§8 在目标环境人工/专项执行；
- 测试服务器以 `--destdir` staging 安装、非 root 运行；不碰系统服务、`ch-dev`
  主库 `sentinel` 与既有数据。自动脚本只创建并清理临时库
  `sentinel_uat_<hex>`、临时目录与临时容器（备份演练）；
- 自动证据为 D 片最终定版 1.0.0 发布包（tarball sha256
  `517106c8cf9aa9891f53304d3c6523b5f03aac3ab9a6b3b6ce0e0428453da523`，见
  `docs/UAT_EVIDENCE.md` 与 `docs/P5_ACCEPTANCE.md` §7）；B/D 片中间证据
  （smoke-4、smoke-5）已被最终包重跑替换，仅保留在 git 历史。

### 2.3 自动 smoke 的临时配置说明

`uat-smoke.sh` 使用 `/tmp/opencode` 下的 0700 临时目录作为 data/log/run/pcap 路径。
由于测试机 `/tmp` 是约 3.9 GiB 的 tmpfs，临时配置把 `doctor.min_free_bytes` 设为
512 MiB；生产/目标环境必须使用默认 10 GiB 阈值执行 `doctor`（§4.2）。自动步骤 c
要求 **0 fail**，可接受 warn 在证据中逐条列出（本次为 capture 提示尚无渲染配置、
ClickHouse 迁移前缺表、ring 组写权限无法确认）。临时配置的 syslog 为本地
`127.0.0.1:<临时端口>` TCP，auth 开启，规则 `rules.enabled = false`。

## 3. 证据目录约定

- 自动 smoke 运行产物：`SENTINEL_UAT_EVIDENCE_DIR` 指定的目录，默认
  `target/uat/evidence/<UTC 时间戳>-<hex>`。该路径必须不存在（拒绝复用覆盖）、
  不是 symlink 且不能是 `/` 或仓库根；脚本新建后设为 `0700`，运行期直接写入的
  证据文件（`summary.txt`、`summary.json`、`step-a.log`…`step-k.log`、
  `api-*.json`、`health-*.json`、下载的 `pcap-<flow_id>.pcap.zst`、
  `backup-drill.log`、`cleanup.json` 等）默认 `0600`（含敏感 PCAP/告警数据）。
  `target/` 被 `.gitignore` 忽略，`target/uat/evidence/<run>` 只是本次运行工作目录
  中的原始产物，不随仓库提交。
- 需要随仓库交付/复核的证据：从运行目录复制脱敏后的可见文件到
  `docs/uat-evidence/<run>/`（如 `docs/uat-evidence/smoke-6/`），由 git 管理；
  仓库副本不保留运行期 `0600` 权限语义，按普通仓库文件权限/权限位管理。复制前
  必须做敏感信息扫描（无明文口令/token/cookie/私钥；允许服务器路径与哈希）。
  本次 2026-12-17 实跑证据见 `docs/uat-evidence/smoke-6/`（原始运行工作目录在
  测试服务器 `/home/debian/work/sentinel-p1/target/uat/evidence/smoke-6/`）。
- 人工证据：建议放在 `docs/uat-evidence/manual-<YYYY-MM-DD>/`（或先放受控的
  本地 `target/uat/evidence/manual-...`，脱敏后再复制入仓库），按本文步骤保存
  命令输出、截图、导出报告与抽样记录；文件名建议含步骤号与日期（如
  `M1-D1-sensor-status.json`）。证据中不得出现口令、token、cookie、私钥；含敏感
  PCAP 的目录不要公开分发。
- 自动脚本退出码语义：`0` = a–k 全部 `PASS`、无中断标记且清理校验通过；
  `1` = 存在 `FAIL`、汇总不完整/被中断或清理校验失败；`2` = 参数/前置条件错误
  或环境目录护栏拒绝；`3` = 存在 `SKIP`（`SKIP` 不算通过；仅当显式设置
  `SENTINEL_UAT_ALLOW_SKIPS=1` 时 SKIP-only 运行才返回 0）。`summary.json` 的
  `overall` 为 `PASS`、`PASS_WITH_SKIPS`、`FAIL` 或 `INCOMPLETE`；缺少 a–k 任一
  步骤记录、存在重复/非法状态或中断标记时判 `INCOMPLETE`。

## 4. 发布包获取与校验

### 4.1 获取/构建发布包

发布包产物：

```text
target/dist/sentinel-1.0.0-linux-x86_64.tar.gz
target/dist/sentinel-1.0.0-linux-x86_64.tar.gz.sha256
```

如尚未拿到最终发布包，可在构建机/开发服务器重建（正式发布需显式传入提交时间
与 commit；本仓库 2026-12-17 的 D 片最终定版包参数为
`SOURCE_DATE_EPOCH=1797493933`、`SENTINEL_BUILD_COMMIT=d5c7a2e3d064d60ea5ebd87eb64afd0c6fa61b98`，
见 `docs/UAT_EVIDENCE.md` §2）：

```sh
SOURCE_DATE_EPOCH=<提交 Unix 秒> \
SENTINEL_BUILD_COMMIT=<40 位 commit> \
bash scripts/package.sh --out target/dist
```

若已有交付的 tarball 与 sidecar，将它们放到同一目录，拷贝时确认 sidecar 文件名
严格为 `<tarball 基名>.sha256` 且内容为单行 `<64位小写hex>  <tarball 基名>`。

### 4.2 校验发布包（目标机或校验机均可）

```sh
cd <tarball 所在目录>
sha256sum -c sentinel-1.0.0-linux-x86_64.tar.gz.sha256
bash <仓库>/scripts/verify-package.sh "$PWD/sentinel-1.0.0-linux-x86_64.tar.gz"
```

预期：`sha256sum -c` 输出 `<tarball>: OK`；`verify-package.sh` 逐项打印
`[verify] OK ...` 并以 `[verify] OK <tarball>`、退出码 0 结束。校验覆盖 sidecar、
归档成员安全、解包权限、必需文件布局、`SHA256SUMS`、`manifest.json`、
`bin/sentinel --version`、包内配置 `config check`、内嵌 WebUI、主机路径泄漏扫描；
系统装了 `systemd-analyze` 时还会校验单元与 drop-in（未安装时该子项 SKIP）。

可复现/负向测试（可选，发布门禁使用）：

```sh
bash scripts/package.sh --reproducible-check
bash scripts/test-packaging.sh target/dist/sentinel-1.0.0-linux-x86_64.tar.gz
```

### 4.3 包内文档与脚本位置

解包后的顶层目录 `sentinel-1.0.0-linux-x86_64/` 中：

- `bin/sentinel`：release 二进制（内嵌 WebUI）；
- `share/doc/sentinel/`：`INSTALL.md`、`PACKAGING.md`、`UPGRADE.md`、`ADMIN.md`、
  `USER.md`、`RUNBOOK.md`、`KNOWN_ISSUES.md`、`CHANGELOG.md`、`LICENSE`、
  `THIRD_PARTY.md`、`SUPPLY_CHAIN.md`、`sbom/sentinel-sbom.cdx.json`；
- `share/sentinel/scripts/`：`install.sh`、`uninstall.sh`、`upgrade.sh`、`rollback.sh`、
  `backup.sh`、`restore.sh` 与 `lib/`；
- `etc/sentinel/sentinel.toml`：配置示例（0640）；
- `lib/systemd/system/sentinel.service` 与 Suricata/ClickHouse drop-in；
- `share/sentinel/rules/`、`share/sentinel/suricata/` 模板与占位规则。

安装后对应位置为 `/usr/bin/sentinel`、`/usr/share/doc/sentinel/`、
`/usr/lib/sentinel/scripts/`、`/etc/sentinel/sentinel.toml`。仓库内的
`docs/UAT.md`、`docs/UAT_EVIDENCE.md`、`PLAN.md`、`FAULT_DRILLS.md`、`STABILITY.md`
和既有验收报告不进入发布包。

## 5. 自动 smoke 的执行与判定

`scripts/uat-smoke.sh` 是仓库/验收工具，不在发布包内，也不接入默认 `scripts/ci.sh`
（避免拖慢常规门禁）；在仓库检出（或同步到测试机的仓库树）中执行：

```sh
# 在受控 shell 中设置环境变量；真实口令不要写入仓库、脚本、证据或回报
export SENTINEL_UAT_CLICKHOUSE_PASSWORD='<ClickHouse 密码，占位符>'
SENTINEL_UAT_EVIDENCE_DIR=target/uat/evidence/<run-name> \
bash scripts/uat-smoke.sh
```

口令也可沿用 `scripts/soak.sh`/`scripts/backup-drill.sh` 的环境变量约定，从受控
环境读取（脚本依次读取 `SENTINEL_UAT_CLICKHOUSE_PASSWORD`、`SOAK_CH_PASSWORD`、
`SENTINEL_TEST_CLICKHOUSE_PASSWORD`），不会写入子进程 argv、日志或证据；不要把
真实口令写进脚本或仓库。

常用环境变量：

| 变量 | 默认/说明 |
|---|---|
| `SENTINEL_UAT_TARBALL` | `target/dist/sentinel-1.0.0-linux-x86_64.tar.gz`；必须同时存在 `.sha256` sidecar |
| `SENTINEL_UAT_BIN` | 无 tarball 时的回退二进制；步骤 a/b 标 `SKIP` 且元数据标明 `fallback_bin`，**不作为正式验收通过依据** |
| `SENTINEL_UAT_EVIDENCE_DIR` | 证据目录；必须是新的、非 symlink 路径（拒绝复用/覆盖），不能为 `/` 或仓库根；默认 `target/uat/evidence/<UTC 时间戳>-<hex>` |
| `SENTINEL_UAT_TMP_BASE` | 临时目录根，默认 `/tmp/opencode`；拒绝 `/`、仓库根、symlink、非目录或非空目录；仅对本次新建目录 chmod 0700 |
| `SENTINEL_UAT_EXPECT_VERSION` | 期望的二进制/包版本，默认 `1.0.0`；步骤 a 不匹配即 `FAIL` 并记录校验结果 |
| `SENTINEL_UAT_ALLOW_SKIPS=1` | 允许仅 `SKIP` 运行时退出码为 0；默认有 SKIP 退出码 3（SKIP 不计为 PASS） |
| `SENTINEL_UAT_CLICKHOUSE_URL` | 默认沿用 `SOAK_CH_URL`/`SENTINEL_TEST_CLICKHOUSE_URL`/`http://127.0.0.1:8123`；拒绝 userinfo、空白/控制字符、`?` 与 `#` |
| `SENTINEL_UAT_CLICKHOUSE_USER` | 默认沿用 `SOAK_CH_USER`/`SENTINEL_TEST_CLICKHOUSE_USER`/`default` |
| `SENTINEL_UAT_CLICKHOUSE_PASSWORD` | 口令来源之一（见上），只写入 0600 临时配置/curl 文件 |
| `SENTINEL_UAT_BACKUP_DRILL=0` | 跳过步骤 j（无可用的本地 ClickHouse 容器镜像时脚本也会自动 `SKIP` 并提示改走人工步骤） |

脚本步骤（每步输出 `PASS`/`FAIL`/`SKIP` 和耗时，证据在 `step-<id>.log` 及下列
文件）：

| 步骤 | 覆盖内容 | 主要证据 |
|---|---|---|
| a | `verify-package.sh` 校验发布包并解包取包内二进制；二进制版本必须等于 `SENTINEL_UAT_EXPECT_VERSION`（默认 `1.0.0`），记录 `version_matches=true` | `step-a.log`、`package-metadata.json`、`package.sha256` |
| b | 用包内 `install.sh --destdir <tmp> --systemd --no-admin` staging 安装，检查二进制/文档/脚本/配置示例/覆盖模板/Suricata 模板/systemd 单元落位与权限 | `step-b.log` |
| c | 临时配置 `config check` 与 `doctor --json`（要求 0 fail；warn 逐条记录） | `config-check.log`、`doctor.json`、`step-c.log` |
| d | 临时库 `migrate --json` + `schema status --json`（SQLite 迁移、ClickHouse 三迁移、10 业务表） | `migrate.json`、`schema-status.json`、`step-d.log` |
| e | CLI `user add` 创建 admin/analyst/viewer（随机口令仅存 0600 文件）、启动 `sentinel serve`（127.0.0.1 临时端口、auth 开启）、健康/EVE socket 就绪 | `health-serve1.json`、`step-e.log` |
| f | 构造合成 ring PCAP（2 个带 payload 的 TCP 帧），经 EVE unix socket 注入 alert/flow/dns/tls/http/stats fixture，核对 ClickHouse 逐表行数 | `db-counts-phase1.txt`、`step-f.log` |
| g | API：未认证 401/公开 health；admin/analyst/viewer 登录与 CSRF/RBAC；告警列表/详情/related（base/分组结构/窗口/列表项断言）/timeline；triage 写入+重读+`alert.state` 审计行；驾驶舱；资产 add/network/list；规则 API 与 CLI 四源状态（CLI 不含 license 字段）；配置读取 → 保存并应用 PATCH 45+apply → PATCH 60+apply、导出当前生效配置（无版本字段）、导入并应用、生成文件恰为 5 个且哈希匹配、`needs_restart` 断言为空、内部快照 5 文件且密码脱敏；确认版本/回滚 API 与响应中的 draft/diff/version 字段已移除 | `api-auth.json`、`api-alerts.json`、`api-triage.json`、`api-dashboard.json`、`api-assets.json`、`api-rules.json`、`rules-status-cli.json`、`rules-sources-cli.json`、`api-settings.json`、`step-g.log` |
| h | PCAP 提取（合成 ring 匹配告警五元组）→ API 列表 → zstd 下载/sha256/0600/审计 → `/sensor` PCAP 计数；apply 小预算 → 重启 serve 触发 retention → 文件/行删除、下载 404、`retention_deleted_files>=1`；重启后 triage 仍持久化；注入第二条告警验证资产富化（`dst_asset`/`asset_group`/`criticality`） | `api-pcap.json`、`pcap-<flow>.pcap.zst`、`api-sensor.json`、`api-settings-cleanup.json`、`api-pcap-cleanup.json`、`api-triage-persist.json`、`api-alert-asset.json`、`health-serve2.json`、`step-h.log` |
| i | 本地 TCP RFC 6587 接收器核对 `POST /settings/syslog/test` 的 RFC 5424 test 报文与在线告警报文（`<134>1`/`<130>1`、`sentinel - test/alert -`、JSON 字段），并断言 `/sensor` 的 `syslog_sent` 增长、`syslog_send_failures` 不增 | `api-syslog.json`、`syslog-received.log`、`step-i.log` |
| j | 用包内二进制运行 `scripts/backup-drill.sh`（临时 ClickHouse 26.8 容器、独立源/目标库、备份 create/verify/restore、SQLite/配置/密钥/PCAP/CH 比对、退出清理；临时配置/`clickhouse.env`/curl 配置 0600、curl 用 0600 `-K` 文件、docker 用 `--env-file`、无口令进 argv）；`backup-drill.log` 运行目录内强制 0600；无 docker、docker CLI 存在但 daemon/权限不可用、无本地镜像或 `SENTINEL_UAT_BACKUP_DRILL=0` 时明确 `SKIP` 并留给人工步骤；尝试启动前写 `drill-started` 标记 | `step-j.log`、`backup-drill.log` |
| k | 停止进程（校验 `/proc/<pid>/cmdline` 身份并等待消失）、`DROP DATABASE` 并校验临时库消失、检查无 `sentinel-p4-drill.*` 临时目录；仅当步骤 j 实际尝试过演练（`drill_started=true`）时检查 `sentinel-p4-drill-*` 容器残留，未尝试记 `not_attempted`，docker/daemon 不可用记 `docker_unavailable` 且不置 `cleanup_failed`；删除临时目录并校验；输出汇总与退出码判定 | `cleanup.json`、`summary.txt`、`summary.json`、`step-k.log` |

使用说明：脚本只创建 `sentinel_uat_<hex>` 临时库并在退出时 drop + 校验，不触碰
主库 `sentinel`、系统服务或既有数据；EXIT/INT/TERM trap 在创建临时工作目录后、
写任何凭据文件之前安装，中断/失败时仍会清理并校验（清理失败或进程/容器/临时目录
残留计为 `cleanup_failed=true`，不得被忽略）。`SKIP` 在汇总单列，不算通过：
退出码 `0` 只表示 a–k 全部 `PASS`、无中断标记且清理校验通过；`1` 表示 FAIL/
INCOMPLETE/清理失败；`3` 表示存在 SKIP（`SENTINEL_UAT_ALLOW_SKIPS=1` 时仅 SKIP
才可返回 0）；`2` 为参数/前置或目录护栏错误。`summary.txt`/`summary.json` 记录
包 sha256、二进制 sha256、版本校验、每步状态/耗时/证据路径、缺失/重复步骤与
清理检查。当前 v1.0.0 自动实跑结果（2026-12-17，a–k 全部 PASS，0 SKIP，退出码
0）见 `docs/UAT_EVIDENCE.md` 与 `docs/uat-evidence/smoke-6/`。注意：步骤 h 的合成
ring PCAP 用于覆盖提取链路（与 `crates/sentinel/tests/pcap_extract.rs` 同思路）；
`sentinel pcap replay` 本身不触发 PCAP 提取，真实 SPAN 下的提取需按 §7 人工验证。

## 6. 自动覆盖与人工边界

已由 `scripts/uat-smoke.sh` 全自动覆盖（测试服务器实测见 `docs/UAT_EVIDENCE.md`）：

- 发布包校验（a）、staging 安装落位（b）、临时配置 `config check`/`doctor`（c）、
  临时库 `migrate`/`schema status`（d）、CLI 用户 + serve 启动健康（e）、合成 EVE
  注入与逐表入库（f）、API 认证/CSRF/RBAC/告警/triage/驾驶舱/资产/规则状态/配置
  保存生效与导入导出（g）、合成 ring PCAP 提取/下载/清理与重启后 triage 持久化/资产
  富化（h）、本地 TCP syslog test+告警核对（i）、CLI 备份恢复演练（j，需 docker
  与本地 `clickhouse-server:26.8` 镜像）、清理与汇总（k）。

必须人工/在真实环境完成：

- **M1** 真实 SPAN 双向采集与 5 天现场 UAT（含真实 Suricata 8 抓包/规则匹配）；
- **M2** 目标硬件 + release 二进制 24 小时 soak；
- **M3** 300 Mbps 线速 1 小时无丢包验证（`perf-smoke.sh` 的合成 EVE 事件/s 不等于
  Mbps）；
- **M4** 真实 root systemd 主机安装、升级、自动回滚、数据恢复与 systemd 服务控制；
- **M5** 真实网络下规则默认四源（示例配置九源）更新、`suricata -T`/reload、失败/坏规则回滚（自动
  smoke 只查默认四源状态）；
- **M6** GeoIP fixture/真实 `.mmdb` 离线匹配与 `geoip show`/过期告警；
- **M7** 浏览器人工页面/角色/驾驶舱四块与 Sankey 联动/设置页/响应式；
- **M8** Docker 完整服务链路（可选路径，仅有限验证）；
- **M9** 目标环境真实路径的备份/恢复演练与外部 syslog 收集端（TLS/UDP/生产
  collector）核对，以及清理确认。

## 7. 分步执行（目标环境）

以下每步给出目的、命令、预期、通过判定、证据采集与排障入口。命令中的
`$CFG` 默认 `/etc/sentinel/sentinel.toml`、`$STATE` 默认
`/var/lib/sentinel/upgrade`、`$BACKUPS` 默认 `/var/lib/sentinel/upgrade/backups`、
`$CH_STAGE` 默认 `/var/backups/clickhouse`；`<...>` 按现场替换。不要将口令写入
命令行；`<evidence>` 指第 3 节的证据目录。

### 7.1 安装/升级（staging 或 live root）

目的：确认发布包可校验、可安装、文件布局与权限正确；生产安装/升级/回滚流程有
可执行路径。升级/回滚的完整参数、保护机制与已知限制见发布包内
`/usr/share/doc/sentinel/UPGRADE.md`（仓库 `docs/UPGRADE.md`）§4/§5/§8/§9。

#### A. staging 安装演练（非 root，可在任意验收机）

```sh
mkdir -p /tmp/opencode
dest="$(mktemp -d /tmp/opencode/sentinel-uat-install.XXXXXX)"
tar -xzf sentinel-1.0.0-linux-x86_64.tar.gz
bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/install.sh \
  --from sentinel-1.0.0-linux-x86_64.tar.gz \
  --destdir "$dest" --systemd --no-admin \
  > <evidence>/install-staging.log 2>&1
find "$dest" -maxdepth 6 -printf '%M %p\n' | sort > <evidence>/install-staging-layout.txt
bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/uninstall.sh \
  --destdir "$dest" --systemd --purge >> <evidence>/install-staging.log 2>&1
rm -rf "$dest"
```

预期：`install.sh` 输出 `installation complete` 且不调用 `systemctl`、不创建宿主
用户；`find` 可见 `/usr/bin/sentinel`、`/usr/share/doc/sentinel/`（11 份文档 +
SBOM，0644）、`/usr/lib/sentinel/scripts/`（6 个 0755 脚本 + `lib/`）、
`/etc/sentinel/sentinel.toml`（0640）、三个规则覆盖文件、Suricata 模板与
systemd 单元/drop-in。通过判定：安装退出 0、必需文件齐全、关键权限正确、
`uninstall.sh` 退出 0 且 `$dest` 受控路径已清理。证据：上面两个文件。
失败/排障：看 `INSTALL.md` §2/§3、`RUNBOOK.md` §1/§7；权限/路径拒绝时检查
`--destdir` 为绝对路径、非 symlink、不是 `/`。

#### B. live root systemd 安装（目标机 root，人工）

> 当前环境未在真实 root systemd 主机实测（`KNOWN_ISSUES.md` §3.1），必须按本节在
> 目标机执行并记录。建议先完成 A 的 staging 检查，并在维护窗口执行。

```sh
cd <tarball 所在目录>
# 在交互终端运行；不要把 stdout 重定向/tee 到持久日志（一次性管理员口令只出现一次）
sudo bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/install.sh \
  --from "$PWD/sentinel-1.0.0-linux-x86_64.tar.gz"
# 安装后立即改密（口令交互输入，不写命令行）：
sudo sentinel --config "$CFG" user passwd admin
sudo systemctl status sentinel.service --no-pager | tee <evidence>/install-live-status.txt
curl -fsS http://127.0.0.1:8080/api/v1/health | tee <evidence>/health-after-install.json
sudo sentinel --config "$CFG" doctor --json > <evidence>/doctor-after-install.json
sudo sentinel --config "$CFG" sensor status --json > <evidence>/sensor-after-install.json
```

预期：二进制、文档、脚本、配置、systemd 单元与 drop-in 落位；`sentinel.service`
active；`/api/v1/health` 返回 `status=ok`（若 ClickHouse 尚未迁移，首次启动后台
迁移完成后再确认 `schema_ready=true`）；`doctor` 0 fail，warn 逐条确认（见
`RUNBOOK.md` §1）。通过判定：安装退出 0、服务 active、健康 200、doctor 0 fail、
管理员可登录（浏览器/API）、`systemctl is-enabled sentinel` 为 enabled、卸载
演练按 `INSTALL.md` §4 可执行（或按维护窗口另行记录）。证据：安装后核对记录
（`install-live-status.txt`、`health-after-install.json`、`doctor-after-install.json`、
`sensor-after-install.json`，均不含一次性口令）、审计/登录截图。
失败/排障：`INSTALL.md` §2/§4、`RUNBOOK.md` §2/§6/§8；已存在用户/组、SELinux/
AppArmor、端口占用、systemd 版本差异需现场确认。

#### C. 升级/回滚演练

目的：确认升级前严格备份、二进制替换、迁移、健康校验与失败自动回滚可用；回滚
可恢复二进制/配置/数据。完整步骤与限制见 `UPGRADE.md` §4/§5/§9 与
`RUNBOOK.md` §4/§8。自动 pidfile 演练已有 P4 记录（`docs/P4_ACCEPTANCE.md`
§4.2、`docs/UPGRADE.md` §8），**真实 systemd 模式未实测**，目标机需执行：

```sh
# 准备旧/新二进制与受控 state/backup 目录（权限 0700/0600），确保 ClickHouse
# backups.allowed_path 与暂存目录就绪（RUNBOOK §3.1）
sudo /usr/lib/sentinel/scripts/upgrade.sh \
  --service-mode systemd --unit sentinel \
  --new-binary <new-release>/bin/sentinel \
  --config "$CFG" --state-dir "$STATE" --backup-dir "$BACKUPS" \
  --include-pcap --clickhouse-server-dir "$CH_STAGE" --clickhouse-local-dir "$CH_STAGE" \
  2>&1 | tee <evidence>/upgrade-systemd.log
# 检查 <STATE>/upgrade-<ts>.json 的 ok、checks、rollback 字段
sudo /usr/lib/sentinel/scripts/rollback.sh \
  --state-dir "$STATE" --config "$CFG" --service-mode systemd --unit sentinel \
  2>&1 | tee <evidence>/rollback-systemd.log
```

预期：`upgrade.sh` 成功退出且报告 `ok=true`（备份/verify、sha/版本、健康、
doctor、config export、schema/行数、规则 `current`、PCAP 哈希全部通过）；如演练
破坏性迁移后的数据回滚，按 `UPGRADE.md` §5.2 加
`--restore-backup <bundle> --force`；`rollback.sh` 报告 `ok=true` 且服务健康、
配置/数据/规则/PCAP 按预期保留或恢复。通过判定：升级与回滚报告
`ok=true`、系统服务健康、内部 applied 配置/数据无意外丢失、失败自动回滚演练
（可用包装脚本让 migrate 返回失败）恢复旧二进制并健康。证据：升级/回滚报告 JSON、
`systemctl status`/健康/`doctor`/`schema status`/`config export` 脱敏输出。失败/
排障：`UPGRADE.md` §9（迁移锁 300 秒窗口、新迁移保护、`state-dir` 权限、旧
metadata 限制）与 `RUNBOOK.md` §8；不要在 systemd 升级未验证前直接上生产。

### 7.2 采集/回放

目的：确认 EVE 事件进入 Sentinel 并写入 ClickHouse；覆盖合成回放与 pcap replay。
自动 smoke 步骤 f 已覆盖合成 EVE socket → 入库；目标环境真实 SPAN 流量见 §8.1。

```sh
# 1) 合成 EVE 回放（默认写配置中的数据库；不要在共享生产库随意回放测试数据，
#    建议使用临时库配置或确认可接受测试数据）
sudo sentinel --config "$CFG" pcap replay <repo>/fixtures/eve/alert.jsonl \
  2>&1 | tee <evidence>/replay-eve.log
# 2) pcap 经 Suricata 回放入库（需 Suricata 8；dry-run 仍会启动 Suricata 统计输入）
sudo sentinel --config "$CFG" pcap replay <repo>/fixtures/pcap/scan.pcap \
  --mode suricata 2>&1 | tee <evidence>/replay-pcap-suricata.log
# 3) 运行中核对
sudo sentinel --config "$CFG" sensor status --json > <evidence>/sensor-status.json
curl -fsS http://127.0.0.1:8080/api/v1/health | tee <evidence>/health.json
```

预期：EVE 回放摘要含 `parsed=... alerts=...` 且退出码 0（坏行时退出 2 并计数）；
pcap suricata 模式按二进制内嵌最小配置与本地规则回放并输出摘要（本机无
Suricata 时退出 1，需在目标机执行）；`sensor status` 显示 `events_total`/
`alerts_total` 增长、`parse_errors=0`、`eve_connected` 在真实 Suricata 连接时为
true；ClickHouse 查询可见 `alerts/flows/...` 行数增长（只读查询见 `RUNBOOK.md`
§6.2）。通过判定：回放退出码符合预期、事件/告警入库、无异常 parse/drop 计数、
健康 200。证据：`replay-*.log`、`sensor-status.json`、ClickHouse 只读查询输出。
失败/排障：`RUNBOOK.md` §6（日志/指标/CH 连接）、`KNOWN_ISSUES.md` §2/§6；
注意 `pcap replay` 不触发 PCAP 提取（提取链路见 §7.5 与 §8）。

### 7.3 告警列表、详情、关联、时间线与 triage 持久化

目的：确认告警查询、详情抽屉（关联/时间线/扩展信息与原始告警记录/抓包取证/抑制）和告警处置状态
持久化可用。API 部分已由自动 smoke 步骤 g/h 覆盖（含写入、重读、重启后持久化、
viewer 写入 403）；浏览器界面需人工按 `USER.md` §2 验证。

```sh
# 浏览器：ssh -L 8080:127.0.0.1:8080 <user>@<host> 后打开 http://127.0.0.1:8080/
# 管理员在目标机创建账号（口令交互输入；不要写进命令行）：
sudo sentinel --config "$CFG" user add analyst1 --role analyst
sudo sentinel --config "$CFG" user add viewer1 --role viewer
# CLI/API 核对：只读令牌仅用于读取；写接口与 admin-only 审计使用 admin/write 令牌。
# 两个令牌都从 0600 文件读取，不要把 token 打印到终端或日志。
TOKEN_FILE=<受控路径>/uat-read.token
(umask 077; sudo sentinel --config "$CFG" user token create admin --scope read --name uat-read > "$TOKEN_FILE")
chmod 600 "$TOKEN_FILE"
TOKEN="$(cat "$TOKEN_FILE")"
ADMIN_TOKEN_FILE=<受控路径>/uat-admin.token
(umask 077; sudo sentinel --config "$CFG" user token create admin --scope write --name uat-admin > "$ADMIN_TOKEN_FILE")
chmod 600 "$ADMIN_TOKEN_FILE"
ADMIN_TOKEN="$(cat "$ADMIN_TOKEN_FILE")"

curl -fsS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/v1/alerts?limit=50" > <evidence>/alerts-list.json
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/v1/alerts/<alert_id>?sensor_id=<sensor_id>" > <evidence>/alert-detail.json
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/v1/alerts/<alert_id>/related?sensor_id=<sensor_id>" > <evidence>/alert-related.json
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/v1/alerts/<alert_id>/timeline?sensor_id=<sensor_id>" > <evidence>/alert-timeline.json
# admin-only 审计查询使用 ADMIN_TOKEN（见下）：
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "http://127.0.0.1:8080/api/v1/audit?action=alert.state&limit=20" > <evidence>/alert-state-audit.json
```

浏览器检查（证据：截图/记录）：`/alerts` 筛选（时间/severity/event_type/asset/
signature/src_ip/dst_ip/dst_port/asset_group）、列表/加载更多、打开抽屉查看详情/
关联四组/时间线/扩展信息与原始告警记录；用 analyst 执行确认/关闭/误报/备注，刷新页面、退出
重登、重启 `sentinel.service`（`sudo systemctl restart sentinel`）后状态与备注
仍在；viewer 打开同一告警应看到只读限制且写操作 403/禁用；查看审计
（`GET /api/v1/audit?action=alert.state`，使用 `ADMIN_TOKEN`）含 `alert.state` success 行。
通过判定：API 200 且字段/计数正确（自动 smoke 还断言 related base/分组/窗口结构与
triage 写入产生 `alert.state` 审计行）；浏览器可查看/筛选/关联/时间线；triage 写后
重读与重启后持久化；viewer 不可写；关联/时间线无 500/超时。失败/排障：
`RUNBOOK.md` §6、`KNOWN_ISSUES.md` §4.4（关联分组/上限、无 `from`/`to` 时告警
次数聚合成本与失败降级、triage 状态无筛选与按 `alert_id` 单键共享、`q` 忽略为
已知限制）。

### 7.4 规则（默认四源状态、更新、回滚）

目的：确认默认四源（ET Open + abuse.ch）配置可见、真实网络更新可校验并切换、
失败可回滚；使用示例配置时另含 5 个持续更新源（`pawpatrules`、
`the-hunters-ledger/open`、`offseq/mirage`、`ipfire/dbl`、
`julioliraup/antiphishing`）。自动 smoke 步骤 g 已核对 API/CLI 默认四源状态
（`rules.enabled=false` 时仍显示配置源；示例配置列出 9 个源）；真实更新/回滚
本次未自动执行（需网络/Suricata），必须人工 M5。

```sh
sudo sentinel --config "$CFG" rules list-sources \
  | tee <evidence>/rules-sources-before.txt
sudo sentinel --config "$CFG" rules status --json > <evidence>/rules-status-before.json
# 只读预检（不写文件/不切换）：
sudo sentinel --config "$CFG" rules update --check 2>&1 | tee <evidence>/rules-update-check.log
# 正式更新（确保网络/规则源鉴权就绪；URLhaus 旧地址可能 410，必要时配置
# auth_key 或使用已授权导出地址/禁用该源）：
sudo sentinel --config "$CFG" rules update 2>&1 | tee <evidence>/rules-update.log
sudo sentinel --config "$CFG" rules status --json > <evidence>/rules-status-after.json
# 回滚到上一 accepted 版本：
sudo sentinel --config "$CFG" rules rollback 2>&1 | tee <evidence>/rules-rollback.log
sudo sentinel --config "$CFG" rules status --json > <evidence>/rules-status-rolledback.json
```

预期：`list-sources`/`status` 显示四个默认源 `et/open`、`abuse.ch/sslbl-cert`、
`abuse.ch/threatfox`、`abuse.ch/urlhaus` 的状态/规则数/失败与重试（两个 abuse.ch
v2 源未配置 Auth-Key 时显示 `needs_auth_key`）；使用示例配置时额外显示 5 个
持续更新源（其中 `the-hunters-ledger/open`、`offseq/mirage` 需要 Suricata
≥8.0.0，`pawpatrules` 为 CC BY-NC-SA 4.0 非商用限制，`julioliraup/antiphishing`
为 GPL-3.0）；`rules list-sources --json` 与
API 源列表/规则状态响应带只读 `format` 字段，CLI `rules status --json` 不含
`format`/`license`；可选示例源 IPsum（`format = "ip-list"`，默认不启用）见
`deploy/rules/README.md`。CLI 的 `rules list-sources` 与 API `RuleSourceView`
**不含 license 字段**。许可需另行核对：浏览器 `/about` 页展示的规则源许可与署名（`/rules` 页规则源行以功能化中文名展示并提供 `/about` 入口，不再展示上游 URL 与许可摘要），或
ClickHouse `rule_sources.license`（需先至少执行一次真实更新生成快照；查询方式见
§7.10 的只读认证说明）：
`SELECT source, license FROM <database>.rule_sources FINAL ORDER BY source`；
`update --check` 不写文件/DB/`current`；`rules update` 下载、使用 `suricata -T`
校验候选、原子切换 `current` 并触发 reload/stats 校验；失败或坏规则时候选回滚、
`current` 保持上一 accepted、不发布空集；`rules rollback` 将 `current` 切到上一
accepted 版本（Suricata socket 不可用时警告、下次启动生效）。通过判定：默认
四源（或示例配置九源）状态可见；真实更新成功且 `current`/`rule_sources`/`rule_updates`/`rule_sids`
更新正确；坏规则/失败候选被拒绝且 `current` 不变；回滚成功；许可经 `/about`
页面（或 `docs/THIRD_PARTY.md`/`deploy/rules/LICENSES.md`）与 CH `rule_sources.license` 核对正确；规则 reload 时间
< 60 秒（见 §9 性能 3）。证据：上面各文件、规则目录 `<rules_dir>/versions/`、
`current` 链接、ClickHouse `rule_sources`（含 `license`）/`rule_updates`/
`rule_sids` 查询、浏览器 `/rules` 与 `/about` 截图、刷新/回滚耗时记录。失败/排障：`RUNBOOK.md` §1/§5（bad-rules）、`ADMIN.md` §2.3、
`KNOWN_ISSUES.md` §6.2；确认 `rules.rules_dir` 在本地文件系统、Suricata command
socket 可用、`auth_key` 通过环境/配置安全提供。

### 7.5 PCAP（提取、下载、清理）

目的：确认告警触发的 PCAP 提取、权限、下载哈希、审计和 retention 清理可用。
自动 smoke 步骤 h 已用合成 ring PCAP 覆盖提取/下载/审计/清理；真实 SPAN 下需
M1 验证 Suricata ring 产出的 PCAP。

前置：`[pcap].enabled = true`，`capture.ring_dir`（或 `pcap.ring_dir`）由
Suricata 写入，`pcap.flows_dir` 可写；真实 Suricata 需对 ring 目录有组写权限
（见 `INSTALL.md` §2 属主/权限）。手工检查提取文件：

```sh
# 只读列出与下载（使用只读 $TOKEN；viewer/read 可读列表与下载；勿打印 token）：
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/v1/pcap?alert_id=<alert_id>&sensor_id=<sensor_id>" \
  > <evidence>/pcap-list.json
curl -fsS -H "Authorization: Bearer $TOKEN" \
  -o <evidence>/<flow_id>.pcap.zst \
  "http://127.0.0.1:8080/api/v1/pcap/<flow_id>?sensor_id=<sensor_id>"
# 文件权限/落盘位置（在服务器上以 sentinel 用户只读检查）：
sudo -u sentinel stat -c '%a %U:%G %n' <flows_dir>/YYYY/MM/DD/<flow_id>.pcap.zst
# 审计（admin 令牌；或 WebUI 设置→审计）：
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "http://127.0.0.1:8080/api/v1/audit?action=pcap.download&limit=20" \
  > <evidence>/pcap-audit.json
# 清理由 retention 执行：通过设置页/API/配置调小 pcap.max_bytes 或调
# retention_days，等待后台 retention 周期（每 60 秒）触发；也可重启服务让启动时
# 立即执行一次 retention。
curl -fsS -X PATCH -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"pcap_max_bytes":1,"pcap_per_flow_max_bytes":1}' \
  http://127.0.0.1:8080/api/v1/settings
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/settings/apply
```

（上述 curl 若用 cookie 会话需额外带 `X-CSRF-Token` 请求头与 `sentinel_session`
cookie；Bearer token 不需要 CSRF。清理验证完成后可通过 PATCH 并 apply 恢复
原来的 `pcap.max_bytes`/`per_flow_max_bytes`（设置页编辑后点击顶栏保存），
避免后续 PCAP 被误删。）

预期：提取文件位于 `<flows_dir>/YYYY/MM/DD/<flow_id>.pcap.zst`，文件 0600、
日期目录与 flows 目录 0700；列表返回 `path` 相对 flows_dir、`size`、64 位
`sha256`、`packets`、`truncated=false`；下载响应
`Content-Type: application/zstd`、`Content-Disposition: attachment; filename="<flow_id>.pcap.zst"`、
下载字节的 sha256 与列表一致、zstd 魔数正确；`pcap.download` 审计 success；
retention 触发后文件与 `pcap` 行同时删除，下载返回 404。通过判定：上述链路
全部成立；真实环境另测告警到 PCAP <5 秒（§9 性能 4）与真实 SPAN 提取（M1）。
证据：`pcap-list.json`、下载的 `.pcap.zst`、权限 stat、`pcap-audit.json`、
清理前后列表/`sensor status` 的 `retention_deleted_files` 与文件不存在确认。
失败/排障：`RUNBOOK.md` §1/§6/§7（残留清理）、`KNOWN_ISSUES.md` §4.4/§7；
若 ring 目录组写/权限不对看 `doctor` 权限 warn；`pcap replay` 不产生提取，需由
真实告警或合成 ring（自动 smoke 步骤 h）触发。

### 7.6 syslog（test 发送与本地接收核对）

目的：确认 syslog 外发启用、测试报文可达收集端、在线告警按 RFC 5424 发出。
自动 smoke 步骤 i 已启动本地 TCP 接收器并核对 test 与告警报文；生产外部收集端
（TLS/UDP/真实 collector）按 M9 人工核对。

1. 配置并 apply：在设置页或 `[syslog]`/设置 API 中启用 `syslog.enabled=true`，
   设置收集端 `host`/`port`/`protocol`（`tls`/`tcp`/`udp`）、`facility`、必要的
   `tls_ca`/`tls_cert`/`tls_key`，apply；确认收集端可达（firewall/监听）。
2. 发送测试报文并核对：

```sh
# 使用 §7.3 创建的 admin/write 令牌 ADMIN_TOKEN（或 admin cookie + CSRF）；
# 不要使用 read 只读令牌（该接口为 admin-only）
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/settings/syslog/test \
  | tee <evidence>/syslog-test-response.json
```

预期：响应 200 `{"sent":true,"host":"<collector>","port":<port>,"protocol":"tls|tcp|udp"}`
（未启用返回 409，收集端失败返回 503）。收集端收到 RFC 5424 测试报文
`<134>1 <ts> <sensor_id> sentinel - test - {... "kind":"test" ...}`；随后触发
一条真实/合成告警，收集端收到 `<130>1 <ts> <sensor_id> sentinel - alert - {...}`
（严重级别映射、`kind=alert`、`alert_id`/`signature`/`src_ip`/`dest_ip`/`proto`/
`event_type`/`detail_url` 等 JSON 字段完整）。本地无外部收集端时可按自动 smoke
方式用 Python TCP 接收器做 RFC 6587 八位组计数帧核对（见 `scripts/lib/uat_tool.py
syslog-collect` 或参考 `crates/sentinel/tests/syslog_sender.rs`）。通过判定：
test 返回 sent=true、收集端收到 test 与 alert 两类报文且格式/字段正确，
`sensor status`/API 的 `syslog_sent` 增长、`syslog_send_failures` 未异常增加。
证据：`syslog-test-response.json`、收集端原始报文（注意脱敏/控制访问）、
`sensor status --json`、配置导出脱敏结果。失败/排障：`RUNBOOK.md` §6、
`KNOWN_ISSUES.md` §6.2（at-most-once、仅 live 插入外发、已关闭 triage 不参与
过滤、队列满丢弃计数）；TLS 失败检查 CA/证书/时间同步。

### 7.7 配置读取、保存生效与导入导出

目的：确认设置读取、编辑后保存即生效（PATCH → apply，需重启项自动重启）、导入
导出与生成文件一致，secret 不泄漏。当前设置页为 6 个标签页，修改保存即生效，
已移除配置版本管理与回滚相关入口/API。自动 smoke 步骤 g 按新流程核对：读取
`pcap_retention_days=90` → PATCH 45/apply → PATCH 60/apply、导出当前生效配置、
导入并保存应用；步骤 h 另用 apply 小预算驱动 retention。浏览器设置页按
`USER.md` §7 人工检查（编辑 → 顶栏保存 → 自动 apply/按需自动重启）。
`docs/uat-evidence/smoke-6/` 中的 settings 证据属于旧版本/回滚流程的历史记录，
重跑 smoke 后以新流程证据为准。

```sh
# 命令行/API 也可以核对（admin 令牌或会话+CSRF）：
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:8080/api/v1/settings \
  > <evidence>/settings-before.json
curl -fsS -X PATCH -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"pcap_retention_days":45}' http://127.0.0.1:8080/api/v1/settings
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/settings/apply > <evidence>/settings-apply-45.json
curl -fsS -X PATCH -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"pcap_retention_days":60}' http://127.0.0.1:8080/api/v1/settings
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/settings/apply > <evidence>/settings-apply-60.json
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/settings/export > <evidence>/settings-export.json
# 导出响应为 JSON（含 config_toml 字段、不含 version 字段）
# 取 config_toml（TOML）修改 pcap_retention_days=45 后，通过设置页导入并点击顶栏保存
# （或调用 POST /api/v1/settings/import），再读取确认当前生效配置：
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:8080/api/v1/settings \
  > <evidence>/settings-after.json
```

预期：`GET /settings` 可编辑、secret 字段为 `***`/仅 configured；响应不含
`draft_pending`/`diff`/`last_applied_at`，`last_apply`/`applied_version` 仅供内部
核对（UI 不展示版本）；PATCH 只保存待生效配置，apply 返回 `files` 哈希、
`applied_runtime`、`needs_restart`、`drift`/`drift_files`/`message`，不再返回
`version`/`status`/`diff`/`draft_pending`/`source_version`；生成
`run/suricata.yaml`、`data/generated/{rules-include.yaml,retention-policy.json,syslog.json,sentinel.toml}`
共 5 个文件（自动 smoke 断言文件数/文件名集合/哈希，且仅改热字段时
`needs_restart=[]`；内部应用快照也含 5 文件且 ClickHouse 密码脱敏为空/`***`）；
导出响应 JSON 的 `config_toml` 为当前生效配置的脱敏 TOML（响应无 `version` 字段，
界面展示经清洗，复制/下载保留原始上游地址、仅密钥脱敏）；导入作为整份替换入队，
保存应用后生效；`/api/v1/settings/versions*`
与 `/api/v1/settings/rollback` 已移除，响应/审计不再暴露版本号；secret 值不进
导出/日志/审计。通过判定：保存/apply/导入导出与生成文件一致、生成文件哈希无
drift、敏感值未泄漏。证据：`settings-*.json/`、`settings-export.json`、生成文件
哈希核对、审计 `settings.apply`/`settings.update`/`settings.import`/`settings.export`。
失败/排障：`RUNBOOK.md` §2/§8、`ADMIN.md` §2.2、`KNOWN_ISSUES.md` §4.6/§2.3；
bootstrap 键只能改配置文件重启，不能通过设置修改。

### 7.8 备份与恢复（backup.sh / restore.sh 或 CLI）

目的：确认严格一致性备份、离线校验、恢复到目标环境后 SQLite/配置/active
secrets/PCAP/ClickHouse 一致。自动 smoke 步骤 j 已用包内二进制和
`scripts/backup-drill.sh`（临时 ClickHouse 26.8 容器、独立源/目标库）覆盖
`backup create/verify/restore` 全链路；目标环境真实路径/真实 CH 的演练按 M9
人工执行。前置：配置 ClickHouse `backups.allowed_path` 与共享暂存目录（见
`RUNBOOK.md` §3.1），暂存目录需存在且 ClickHouse 服务用户可写、Sentinel 用户可
读/删。

```sh
# 低写入窗口或停写 serve 时做严格备份（snapshot/备份含明文 active secrets，
# 目录 0700/文件 0600，放受控本地盘/加密存储）：
sudo /usr/lib/sentinel/scripts/backup.sh \
  --config "$CFG" \
  --out /var/backups/sentinel/backup-$(date -u +%Y%m%dT%H%M%SZ) \
  --include-pcap \
  --clickhouse-server-dir "$CH_STAGE" --clickhouse-local-dir "$CH_STAGE" \
  2>&1 | tee <evidence>/backup-create.log
# 离线校验（不需要 --config）：
sudo sentinel backup verify <bundle> 2>&1 | tee <evidence>/backup-verify.log
# 恢复到隔离目标或当前目标（非空目标需要 --force；先 verify；按 RUNBOOK §3.3）：
sudo /usr/lib/sentinel/scripts/restore.sh \
  --bundle <bundle> --config "$CFG" \
  --clickhouse-server-dir "$CH_STAGE" --clickhouse-local-dir "$CH_STAGE" \
  --force 2>&1 | tee <evidence>/restore.log
sudo sentinel --config "$CFG" doctor
sudo sentinel --config "$CFG" schema status --json > <evidence>/schema-after-restore.json
```

预期：`backup create` 输出 `backup created`、`consistency: strict`、SQLite schema/
tables/rows、ClickHouse database/schema/tables/rows、PCAP 文件数/字节；
`backup verify` 输出 `backup verify: OK`（files/config/secrets/sqlite/clickhouse/
pcap 全部 OK）；config/导出不包含明文 secret；`restore` 报告各项 `[ OK ]` 与
`backup restore: OK`，目标 SQLite 行数/完整性、ClickHouse 表行数/校验和、配置
applied 版本与环境字段重定基、active secret 权限 0600/目录 0700、PCAP 哈希与
0600 权限及 `pcap.path` 重定基一致；回滚/恢复后服务启动健康。通过判定：备份
verify OK、恢复报告全部 OK 且数据一致、权限正确、可启动健康。证据：
`backup-create.log`、`backup-verify.log`、`restore.log`、bundle 的
`manifest.json` 摘要、数据/配置核对输出、恢复后 health/doctor。失败/排障：
`RUNBOOK.md` §3.1/§3.3/§7、`KNOWN_ISSUES.md` §5（备份不加密/不签名、
SIGKILL 残留、非跨组件事务、CH 跨版本不支持、严格模式需低写入窗口）。

### 7.9 驾驶舱、认证与 RBAC

目的：确认本地认证、会话/CSRF/RBAC、审计、驾驶舱统计与 Sankey 展示正确联动。
自动 smoke 步骤 g 已核对 API：未认证 401、公开 health 200、三种角色登录、
viewer/analyst/admin 权限边界、CSRF 缺失 403、dashboard 四块/Sankey 链路与
告警计数；浏览器交互与视觉需 M7 人工验证。

```sh
# 角色与令牌 CLI（口令交互输入，不写命令行）：
sudo sentinel --config "$CFG" user add admin2 --role admin
sudo sentinel --config "$CFG" user add analyst2 --role analyst
sudo sentinel --config "$CFG" user add viewer2 --role viewer
sudo sentinel --config "$CFG" user list --json > <evidence>/users.json
# 可选：为 admin2 创建 write 令牌（明文只出现一次，保存到 0600 文件；不要回显到日志）；
# 写接口继续使用 §7.3 的 ADMIN_TOKEN 或下面新赋值 ADMIN2_TOKEN
ADMIN2_TOKEN_FILE=<受控路径>/admin2.token
(umask 077; sudo sentinel --config "$CFG" user token create admin2 --scope write --name uat-admin2 > "$ADMIN2_TOKEN_FILE")
chmod 600 "$ADMIN2_TOKEN_FILE"
ADMIN2_TOKEN="$(cat "$ADMIN2_TOKEN_FILE")"
```

浏览器检查（M7，证据：截图/记录）：浏览器访问管理面（默认 loopback，远程用 SSH
隧道或 TLS 反代，生产 `[auth].cookie_secure=true` 需 HTTPS）；未登录跳转登录页；
admin/analyst/viewer 登录后 `/dashboard` 四块（待处理、总告警、高危、处置进度）、
事件类型分布、Sankey（来源→事件类型→目标→资产组）、时间趋势、Top 10 来源/
目标、最近 20 事件与点击筛选联动；`/alerts` 与 `/rules`、`/assets`、`/sensor`、
`/settings` 按角色可见/可写；`/settings` 仅 admin；viewer/analyst 写按钮禁用或
403；审计页/API 有登录/告警状态/设置/资产/规则等记录；刷新/会话过期/退出行为
符合 `USER.md` §1。通过判定：认证与 RBAC 矩阵全部符合；CSRF 保护 cookie 写；
总览四块与 Sankey 数据一致且筛选联动；无越权读取/写入；审计有记录。证据：
浏览器截图/操作记录、API 响应、`GET /api/v1/auth/me`、审计查询、响应头
（`X-Content-Type-Options`/`X-Frame-Options`/CSP 等安全头，见 `KNOWN_ISSUES.md`
§2.2/§2.5）。失败/排障：`USER.md` §1–§8、`ADMIN.md` §3、`RUNBOOK.md` §6；确认
`auth.require_auth=true`、cookie_secure 与访问协议匹配、trusted_proxies 配置。

### 7.10 清理

目的：确认验收临时资源全部清理，不留下测试库、进程、容器、临时目录或文件。

```sh
# 自动 smoke 会在退出时清理；手工演练后核对：
ps -eo pid,args | grep -E 'sentinel serve|soak_load|fault_eve|uat_tool' | grep -v grep
ls -la /tmp/opencode 2>/dev/null
docker ps -a --format '{{.Names}} {{.Status}}'
# ClickHouse 临时库（只读查看；不要碰主库 sentinel）；不要把口令写到命令行/历史：
# 方式 A（推荐）：curl -K 读取 0600 配置文件（文件内 user="<user>:<口令>"，不落 argv）
#   curl -sS -K <0600-curl-cfg> http://127.0.0.1:8123/ --data-binary \
#     "SELECT name FROM system.databases ORDER BY name FORMAT TSV"
# 方式 B：在交互终端运行 clickhouse-client，按客户端提示输入口令
clickhouse-client --host 127.0.0.1 --user <user> --query "SELECT name FROM system.databases ORDER BY name"
```

预期：没有本 UAT 留下的 `sentinel serve`/加载器/接收器进程；`/tmp/opencode` 无
临时目录（`sentinel-uat-*`、`sentinel-p4-drill-*` 等）；`docker ps -a` 无
`sentinel-p4-drill-*` 临时容器（`ch-dev` 等既有容器除外）；ClickHouse 数据库
只剩 `default`/`system`/`information_schema`/`INFORMATION_SCHEMA`/`sentinel` 等
既有库，无 `sentinel_uat_*`/`sentinel_p4_*`。通过判定：以上均为空/无残留；主库
`sentinel` 未被删除或清空；自动 smoke 的 `cleanup.json` 为
`db_dropped=true/db_drop_verified=true/work_removed=true/processes_ok=true/cleanup_failed=false`；
步骤 j 未尝试时 `drill_started=false`/`drill_containers_checked=not_attempted`，Docker
不可用时为 `docker_unavailable` 且不导致清理失败。
证据：清理命令输出、`cleanup.json`。失败/排障：`RUNBOOK.md` §7 清理残留（先确认
无运行进程，仅删除确认属于测试的前缀库/临时目录/容器）。

## 8. 需真实环境/不可在本机自动验证的验证步骤与边界

以下项基于 `docs/KNOWN_ISSUES.md` §7/§8.2 与 `docs/P4_ACCEPTANCE.md`：自动
smoke 与历史演练不能替代目标环境验证，未执行前不得在签字中视为通过。

### 8.1 M1 真实 SPAN 双向采集与 5 天 UAT

要求：目标机接真实 SPAN/TAP（双向镜像、保留 VLAN tag、采集口带宽 > 镜像流量），
真实 Suricata 8.0.8 写入 EVE socket 与告警 ring；Sentinel release 二进制运行；
按 `RUNBOOK.md` §1 每日巡检至少 5 天（PLAN §12.7）。当前环境无真实 SPAN；合成
单向 EVE 仅验证不崩溃/入库（`docs/FAULT_DRILLS.md`）。

执行：1) 确认 SPAN 双向（管理口用 `tcpdump -i <iface> -nn -c 20` 或镜像抓包看
请求/响应两个方向、VLAN tag 与 Suricata stats）；2) 确认 `capture.interface`、
promiscuous、Suricata 配置、NTP、磁盘与 `doctor` 0 fail；3) 连续 5 天收集下表
证据，每天触发并核对告警、PCAP、syslog、规则状态与资源；4) 汇总每日检查项与
异常处置，签字。

5 天每日检查模板（每日复制一份，结果栏填实际值/证据文件名）：

| 检查项 | 判定/记录要点 | D1 | D2 | D3 | D4 | D5 | 证据 |
|---|---|---|---|---|---|---|---|
| 服务与健康 | `systemctl status sentinel/suricata/clickhouse`、`/health` 200、`doctor` 0 fail、`sensor status` | | | | | | `M1-D*-health/doctor/sensor.json` |
| SPAN 双向与采集 | 抓包/统计确认双向流量可见；`events_total`/`alerts_total`/`flows_total` 增长 | | | | | | `M1-D*-sensor.json`、Suricata stats |
| 丢包与背压 | `kernel_drops`/Suricata 自身丢事件日志、`queue`/`spool`/`backpressure_count`、`eve_lag_ms` | | | | | | `M1-D*-stats.log` |
| 磁盘与保留 | `df -h`、data/pcap 使用率、PCAP retention、日志轮转、CH parts/TTL、80% 告警 | | | | | | `M1-D*-df.txt`、sensor/CH 查询 |
| 告警质量抽样 | 每日抽 20 条告警：真/误报、规则/SID、资产/GeoIP、备注与抑制建议 | | | | | | `M1-D*-alert-sample.tsv` |
| 告警操作 | 列表/详情/关联/时间线/triage/PCAP 下载与审计 | | | | | | 截图/API 输出 |
| PCAP | ring 提取存在、0600/0700、下载哈希一致、retention 清理 | | | | | | `M1-D*-pcap.txt` |
| syslog | 收集端收到告警/test、`syslog_sent`/`syslog_send_failures` | | | | | | 收集端日志、sensor |
| 规则 | `rules status`/`current`、每日更新成功或失败回滚、`rule_updates` | | | | | | `M1-D*-rules.json` |
| 资源与异常 | CPU/RSS、CH 延迟、异常事件/重启/回滚记录与处理 | | | | | | `M1-D*-notes.md` |

通过判定：5 天均有完整检查记录；功能项中 SPAN 双向采集、告警、PCAP、syslog、
规则、triage 与资产/GeoIP 在真实流量下成立；丢包/异常有量化数据与处置；无未
解释的持续丢事件/崩溃/数据丢失。证据：每日目录 `docs/uat-evidence/manual-<date>/M1-D1..D5/`。

### 8.2 M2 24 小时稳定性（release 二进制 + 目标硬件）

现状：P4 只跑了 600 秒缩短版 soak（debug 二进制），PLAN 24h 未完成
（`KNOWN_ISSUES.md` §7.1）。目标环境在仓库检出（`scripts/soak.sh`、`scripts/lib/soak_load.py`、
`fixtures/eve/` 不随发布包分发）执行默认 86400 秒：

```sh
SOAK_CH_PASSWORD='<ClickHouse 密码>' \
SOAK_BIN=/usr/bin/sentinel \
SOAK_REPORT_DIR=target/soak-24h \
bash scripts/soak.sh
```

说明：默认 `SOAK_DURATION_SECONDS=86400`、`SOAK_RATE=50`；脚本使用独立库
`sentinel_p4_soak_<hex>`、临时配置/端口/目录并在退出时 drop/清理，不触碰主库
`sentinel`；口令从环境读取，不写 argv/日志。预期：报告 `soak-report.json` 与
`soak-summary.txt` 判定 PASS：发送/入库逐表 0 丢失 0 重复、`parse_errors=0`、
spool 全程为空或可解释、`/health` 持续 ok、SIGTERM 优雅停止、SQLite
`PRAGMA integrity_check=ok`、内存斜率/总增长未触发泄漏判据、cleanup
`db_dropped/db_drop_verified/work_removed=true` 且 `cleanup_failed=false`。同时
人工记录 24 小时磁盘用量/日志轮转、CH TTL/merge/磁盘水位、SQLite WAL 体积、
RSS/VmHWM、queue/spool 峰值。通过判定：报告 PASS 且观察项有记录；未跑满 86400
秒不得记作通过。证据：`target/soak-24h/soak-report.json`、`soak-summary.txt`、
监控记录与清理输出。失败/排障：`RUNBOOK.md` §9、`KNOWN_ISSUES.md` §7.1/§7.3。

### 8.3 M3 300 Mbps 线速（真实 SPAN/Suricata，1 小时无丢包）

现状：`perf-smoke.sh` 只测合成 EVE 事件/s（默认最高 2500 ev/s，扩展探针 10000
ev/s，debug/同机 CH），**不是网络 Mbps**；600s soak EVE payload 约 0.24 Mbps；
真实 SPAN/Suricata 解码与 300 Mbps 未验证（`KNOWN_ISSUES.md` §7.2）。目标
环境按 PLAN §8.1/`RUNBOOK.md` §9 执行：

1. 使用目标规格主机（或等价环境）与 release 二进制，配置真实 SPAN 双向镜像与
   Suricata 8，确认 `capture.interface`/promisc/规则集/Suricata stats；
2. 通过真实链路或流量发生器注入/回放 300 Mbps 流量持续 1 小时（可同时覆盖
   Web/文件/TLS/DNS 等混合流量，保持 PCAP ring 与规则启用）；
3. 期间/结束记录：`kernel_drops`（采集口 `ethtool -S`/Suricata stats/ifdrops）、
   Suricata 自身“events were dropped due to slow or disconnected socket”、
   Sentinel `events_total`/`alerts_total`/`queue`/`spool`/`eve_lag_ms`、
   ClickHouse 写入与查询延迟/磁盘/CPU/内存、PCAP 提取与 ring 压力；
4. 合成回归仍可跑 `SOAK_BIN=/usr/bin/sentinel bash scripts/perf-smoke.sh`（合成
   EVE 事件/s 仅作回归，不替代 Mbps 验证）。

通过判定：300 Mbps 持续 1 小时 `kernel_drops=0`（或量化丢包并定位到环境/硬件
原因，不能是未解释静默丢包）、Suricata 无持续自身丢事件、Sentinel 无持续
queue/spool 背压或事件/告警丢失、CH 写入与查询延迟满足要求（EVE→CH P95 <1s，
见 §9 性能 2）、资源/磁盘在预算内。证据：流量参数、Suricata/Sentinel/系统指标
时间序列、CH 延迟、丢包统计、告警/告警质量抽样、PCAP/syslog 核对、资源报告。

### 8.4 M4 真实 root systemd 安装/升级/回滚

现状：自动化只覆盖 `--destdir` staging、tarball 校验/负向测试与虚拟 live root
helper；真实 root 在 systemd 主机上的安装、`systemctl enable/start`、宿主用户/组
创建、`chown`、systemd 模式升级/回滚（`systemctl` 停止/启动/`MainPID`/`ExecStart`
校验、`/proc/<pid>/exe`）均未在测试服务器实测（`KNOWN_ISSUES.md` §3.1/§3.2、
`UPGRADE.md` §9）。执行：按 §7.1 B 做首次 live 安装、卸载（默认保留配置/数据与
`--purge` 场景）、再安装；按 §7.1 C 用 `upgrade.sh --service-mode systemd` 做
真实升级、验证报告与健康、用 `rollback.sh --service-mode systemd` 回滚二进制
（保留数据）及 `--restore-backup ... --force` 数据恢复；同时验证失败注入自动
回滚、`--no-auto-rollback` 后手动回滚、`--no-start`/`--skip-doctor` 等分支及
syslog 升级后实际投递。通过判定：安装/卸载/重装/升级/回滚/数据恢复均成功，
systemd 服务 active/enabled 与健康/doctor/`schema status`/`config export`/
规则/PCAP 符合预期，报告 `ok=true`，无残留进程/旧单元。证据：安装后核对记录（不含口令）、
`systemd-analyze verify`、`systemctl status/show`、升级/回滚报告 JSON、健康与
数据比对输出、`UPGRADE.md` §9 注意事项记录。

### 8.5 M5 真实规则更新/回滚与规则 reload 计时

自动 smoke 只核对默认四源配置与状态（示例配置九源）；真实规则下载、`suricata -T`、reload/stats
与失败回滚需在目标环境网络下执行 §7.4 的命令。通过判定：默认四源（或示例配置九源）状态与 `/about` 许可显示
正确；`rules update --check` 只读；`rules update` 成功切换并刷新
`rule_sources`/`rule_updates`/`rule_sids`；人为/上游坏规则被 `suricata -T` 或
reload/stats 拒绝且候选删除、`current` 保留上一 accepted、失败计数增长并可
`rules rollback`；reload 耗时 <60 秒（记录起止时间）；`rule_reload_failed` 告警
在适用场景出现/消失。证据：§7.4 命令输出、`rules status --json`、规则目录
`versions/`/`current`、CH 表查询、耗时记录。注意 URLhaus 旧地址 410 与
auth_key 不落日志（`KNOWN_ISSUES.md` §6.2）。

### 8.6 M6 GeoIP 离线匹配

现状：当前环境无 `.mmdb` fixture，`scripts/ci.sh geoip` 自动 SKIP（见
`docs/P4_ACCEPTANCE.md` §8.1）。fixture 方式（在持有许可数据库的验收机）：

```sh
SENTINEL_GEOIP_TEST_DIR=<含 *city*.mmdb 与可选 *asn*.mmdb 的目录> \
  bash <repo>/scripts/ci.sh geoip
# 或直接：
SENTINEL_GEOIP_TEST_CITY_MMDB=<GeoLite2-City.mmdb> \
SENTINEL_GEOIP_TEST_ASN_MMDB=<GeoLite2-ASN.mmdb> \
  cargo test -p sentinel --test geoip_mmdb
```

真实库手动验证：取得授权的 MaxMind GeoLite2 或 DB-IP Lite `.mmdb`（遵守
`THIRD_PARTY.md`/`KNOWN_ISSUES.md` 署名与许可；不自动下载/不打包），放入
`geoip.dir`（默认 `/var/lib/sentinel/geoip/`），执行：

```sh
sudo install -m 0644 <city.mmdb> /var/lib/sentinel/geoip/
sudo sentinel --config "$CFG" geoip reload
sudo sentinel --config "$CFG" geoip show | tee <evidence>/geoip-show.txt
```

预期：`geoip reload` 成功；`geoip show` 显示数据库路径/版本/状态与过期信息；
新告警（真实或合成 EVE 回放/注入）`src_country`/`dst_country`/`src_asn`/`dst_asn`
按库填充（IPv4 输出不带 `::ffff:`）；库过期超过 `geoip.warning_days`（默认 45
天）产生 `geoip_expired` 告警；历史行不回溯（`KNOWN_ISSUES.md` §6.2）。通过
判定：fixture 测试通过或真实库 reload/show/告警字段验证通过、过期告警可触发、
许可署名可见。证据：`scripts/ci.sh geoip` 输出、`geoip-show.txt`、含 GeoIP 字段
的告警 JSON/截图。失败/排障：`RUNBOOK.md` §1/§6、`KNOWN_ISSUES.md` §4.3/§6.1。

### 8.7 M7 浏览器人工步骤

自动 smoke 不开浏览器；需按 `USER.md` 完成：登录/退出/会话过期与限速；`/alerts`
筛选/列表/加载更多/详情抽屉/关联/时间线/扩展信息与原始告警记录/告警处置/抑制/抓包文件下载/快捷键；
`/dashboard` 四块/事件类型/Sankey 四层联动/趋势/Top 10/最近事件点击跳转筛选；
`/rules` 状态与更新/回滚界面；`/assets` 资产/网络 CRUD；`/sensor` 页面字段与
刷新/轮询；`/settings` 6 标签页（配置编辑/时间同步/导入导出/用户/审计日志/API 令牌）、
编辑→顶栏保存→apply（需重启自动重启）、保存成功提示与生成文件状态（drift）/重新生成、
导入导出、syslog 测试、审计/令牌，无版本/草稿/回滚入口；
viewer/analyst 只读视图与 403 提示；五种视口（1920×1080、1440×900、1366×768、
1080×1080、720×900）无横向滚动（`KNOWN_ISSUES.md` §4.6/§4.7）。证据：截图/
录屏/操作记录，记录浏览器版本与视口。已知限制：无 DOM 组件单测、无独立浏览器
XSS 扫描、CSP 仍含 `'unsafe-inline'`、流量/事件页未做 UI、传感器页未消费 S2 新
字段、规则页版本历史/逐条 diff 接口缺口、`q` 忽略等（`KNOWN_ISSUES.md` §4、
§8.2）；签字时确认这些均有规避方案。

### 8.8 M8 Docker 完整链路（可选）

现状：`packaging/Dockerfile` 与 compose 仅验证镜像 build/inspect、非 root 用户、
`--version`、`config check`、健康检查命令、元数据与最终镜像不含 tarball；
**未验证完整 ClickHouse/Suricata 服务链路**，Docker 只是可选交付路径
（`KNOWN_ISSUES.md` §3.4、`PACKAGING.md` §5）。如用户选择 Docker 交付：按
`PACKAGING.md` §5 构建并运行镜像，挂载自定义 `/etc/sentinel/sentinel.toml` 连接
外部 ClickHouse/Suricata（compose 不包含 CH/Suricata），容器内创建管理员
（`sentinel --config ... user add admin --role admin`），逐项验证健康、告警/PCA/
syslog/驾驶舱/备份恢复。通过判定：用户明确选择该路径并完成上述链路，或签字
确认不采用 Docker 路径。

### 8.9 M9 目标环境备份/恢复与外部 syslog 核对

自动步骤 j 是临时容器演练；目标环境按 §7.8 用真实 `$CFG`/`$CH_STAGE` 做一次
备份→离线 verify→隔离恢复（或维护窗口 `--force` 恢复）并记录报告，确认备份
不含明文 secret 的导出/清单、bundle 权限 0700/0600、ClickHouse
`backups.allowed_path` 与暂存目录权限、恢复后服务健康；按 §7.6 用真实目标
collector（TLS/UDP/生产 syslog）核对 test 与告警投递及 `syslog_sent`/
`syslog_send_failures`。通过判定：§7.8/§7.6 的通过判据在目标环境全部成立。
证据：`backup-*.log`、manifest/restore 报告、collector 日志与屏幕记录。

## 9. 通过/不通过判定表

结果列由验收人填写（`通过`/`不通过`/`有条件通过`+说明），仓库不预填。自动可
验证项标注 2026-12-17 最终定版包（smoke-6）自动 smoke 结果（详见
`docs/UAT_EVIDENCE.md`；最终发布包 tarball sha256
`517106c8cf9aa9891f53304d3c6523b5f03aac3ab9a6b3b6ce0e0428453da523`、binary
sha256 `1de9e0b725e18131bcb4cea30cd2c7141c409490bc357f9cce6af4fb3d8a92dd`，见
`docs/P5_ACCEPTANCE.md` §7）。

### 9.1 功能（PLAN §14 功能 12 项）

| 检查项 | 验证方式（自动脚本步骤/人工步骤/真实环境） | 判定标准 | 结果（待填） | 证据路径 |
|---|---|---|---|---|
| SPAN 双向采集正常 | 真实环境 M1（5 天现场 + 双向抓包/Suricata stats）；当前环境无 SPAN，不可由自动 smoke 证明 | 采集口收到双向镜像流量；EVE 事件/告警/流按预期入库；`parse_errors=0`；无单向缺失导致的盲区 |  | `docs/uat-evidence/manual-<date>/M1-D1..D5/`（抓包/Suricata stats/sensor JSON） |
| ET Open + abuse.ch 四源规则加载（示例配置另含 5 个持续更新源） | 自动 step g（当前 PASS：API/CLI 默认四源状态可见；CLI/API 无 license 字段）+ 人工 M5 真实更新 | 默认四源名称/状态可见（示例配置为九源）；真实更新后 `current` 指向 accepted 版本、规则数与 `rule_sids`/`rule_sources` 一致；`suricata -T` 通过；许可经浏览器 `/about` 或 CH `rule_sources.license` 核对（ET Open 混合 BSD/GPLv2、Feodo/SSLBL CC0-1.0、URLhaus abuse.ch Terms of Use；新源为 CC BY-NC-SA 4.0 / CC-BY-4.0 / CC-BY-SA-4.0 / GPL-3.0） |  | `docs/uat-evidence/smoke-6/api-rules.json`、`rules-sources-cli.json`；§7.4 `rules-status-after.json`、`/rules` 与 `/about` 截图或 CH `rule_sources` 查询 |
| 每日规则更新成功，失败可回滚 | 人工 M5（真实网络/`suricata -T`/reload；自动 smoke 只查状态） | 每日/手工更新成功切换并记录 `rule_updates`；坏候选/失败不切 `current`、不发布空集、失败可回滚到上一 accepted |  | §7.4 `rules-update.log`、`rules-status-after.json`、`rules-rollback.log`、CH 查询 |
| 告警列表、详情、关联、时间线可用 | 自动 step g（当前 PASS：list/detail/related（base/窗口/分组列表结构断言）/timeline 200 且含 alert/flow 条目）+ 人工 M7 浏览器 | 列表筛选/分页/详情/关联四组/时间线可用且字段正确；无 500/超时；UI 抽屉可查看 |  | `docs/uat-evidence/smoke-6/api-alerts.json`；M7 截图/记录 |
| triage 状态持久化 | 自动 step g/h（当前 PASS：写入+重读+`alert.state` 审计 success + serve 重启后仍为 acknowledged/note，viewer 403）+ 人工 M7 | 状态/备注写入 SQLite；刷新/重登/重启后保持；角色权限正确；审计记录 `alert.state` |  | `docs/uat-evidence/smoke-6/api-triage.json`、`api-triage-persist.json`；M7 记录 |
| PCAP 可提取、可下载、可清理 | 自动 step h（当前 PASS：合成 ring 提取/下载哈希/0600/审计/retention 删除文件+行）+ 人工 M1/M7 真实 SPAN | 告警触发提取文件 0600、目录 0700；下载 zstd 哈希一致且写审计；retention 到期/超预算后文件与行删除；真实 SPAN 提取成功 |  | `docs/uat-evidence/smoke-6/api-pcap.json`、`api-pcap-cleanup.json`、`pcap-424242.pcap.zst`；M1/M7 证据 |
| 资产表可配置，告警能显示资产 | 自动 step g/h（当前 PASS：资产+网段创建/列表，重启后第二条告警 `dst_asset=uat-web`/`asset_group=uat-dmz`/`criticality=high`）+ 人工 M7 | 资产/网段 CRUD 与页面可用；新告警按当前资产表富化 `src_asset`/`dst_asset`/`asset_group`/`criticality`；历史不回溯为已知限制 |  | `docs/uat-evidence/smoke-6/api-assets.json`、`api-alert-asset.json`；M7 记录 |
| GeoIP 离线匹配正常 | 真实环境/人工 M6（fixture `ci.sh geoip` 或真实 `.mmdb` reload/show；当前环境无 fixture，自动 smoke 未覆盖） | fixture 测试通过；真实库 `geoip reload`/`geoip show` 正常，新告警国家/ASN 字段正确填充；过期告警触发；许可署名可见 |  | M6 输出（`ci.sh geoip`、`geoip-show.txt`、告警 JSON） |
| syslog 能收到告警 | 自动 step i（当前 PASS：本地 TCP 收到 `<134>1` test 与 `<130>1` alert 帧，`/sensor` `syslog_sent` 增长 1→2、`syslog_send_failures=0`）+ 人工 M9 目标 collector/TLS/UDP | 收集端收到 RFC 5424 test 与真实告警报文，JSON 字段完整；`settings/syslog/test` 200；`syslog_sent` 增长、无持续失败 |  | `docs/uat-evidence/smoke-6/api-syslog.json`、`syslog-received.log`；M9 collector 日志 |
| 总览四块统计和 Sankey 正确联动 | 自动 step g（当前 PASS：API 结构/计数/Sankey 节点与链路非空）+ 人工 M7 浏览器 | API 四块/事件类型/Sankey/趋势/最近事件数据一致；浏览器展示正确且点击筛选联动到告警页 |  | `docs/uat-evidence/smoke-6/api-dashboard.json`；M7 截图 |
| 配置保存生效与导入导出可用 | 自动 step g（smoke-6 证据为旧版本/回滚流程历史记录；当前设置页已改为保存生效，重跑 smoke 后按新流程判定）+ 人工 M7 | 设置读取/编辑入队/顶栏保存/apply/导入导出/生成文件数量与哈希一致；响应无 draft/diff/version 字段，版本历史/回滚 UI 与 API 已移除；内部快照脱敏；secret 不回显/不入日志；`needs_restart` 正确 |  | `docs/uat-evidence/smoke-6/api-settings.json`（历史）、重跑后的 `api-settings.json`/`settings-*.json`；M7 记录 |
| 本地认证和 RBAC 生效 | 自动 step g（当前 PASS：未认证 401、viewer/analyst/admin 权限边界、CSRF 缺失 403）+ 人工 M7 | 默认 `require_auth=true`；会话/CSRF/令牌边界与三角色矩阵正确；越权 403、未认证 401；审计记录 |  | `docs/uat-evidence/smoke-6/api-auth.json`、`api-triage.json`、`api-settings.json`；M7 记录 |

### 9.2 性能（PLAN §14 性能 5 项）

| 检查项 | 验证方式（自动脚本步骤/人工步骤/真实环境） | 判定标准 | 结果（待填） | 证据路径 |
|---|---|---|---|---|
| 300 Mbps 1 小时无丢包 | 真实环境 M3（真实 SPAN/TAP + Suricata 8 + release 二进制；`perf-smoke.sh` 合成事件/s 不能替代） | 持续 1 小时 300 Mbps；`kernel_drops=0`（或量化并定位环境原因）；Suricata 无持续自身丢事件；Sentinel 无持续 queue/spool 丢弃；资源/磁盘在预算内 |  | M3 报告（流量参数、kernel/Suricata/Sentinel 指标、CH 延迟、资源） |
| EVE → ClickHouse P95 < 1 秒 | 真实环境 M1/M3 测量（自动 smoke 仅功能入库；P4 600s debug 的 `eve_lag_ms` 非 release/目标环境证据，见 `docs/STABILITY.md`） | 稳态流量下 EVE 到 ClickHouse 写入延迟 P95 < 1 秒（记录采样窗口与算法） |  | M1/M2/M3 指标时间序列、`eve_lag_ms`、CH 写入延迟 |
| 规则 reload < 60 秒 | 人工 M5（真实 Suricata command socket；P4 `bad-rules` 为合成 socket/`suricata -T` 验证） | 规则更新成功切换到 reload/stats 验证完成耗时 <60 秒 |  | §7.4 更新日志时间戳/耗时记录、`rules status --json` |
| 告警到 PCAP < 5 秒 | 真实环境 M1/M3（自动 step h 只验证提取链路存在，不测真实时延） | 从告警事件时间/入库到 `pcap` 行写入/文件生成的时间差 P95/抽样 <5 秒；提取成功 |  | M1/M3 抽样时间记录（告警 ts、`pcap` row ts/文件 mtime、日志） |
| 24 小时稳定性通过 | 真实环境 M2（目标硬件 + release 二进制 `scripts/soak.sh` 默认 86400s；P4 600s 缩短版不可冒充） | 报告 PASS：逐表 0 丢失 0 重复、parse/drop 计数正常、spool 0 或可解释、健康、内存趋势未超阈值、优雅停止、cleanup 校验通过；磁盘/日志轮转/CH TTL/WAL 记录完整 |  | M2 `target/soak-24h/soak-report.json`、`soak-summary.txt`、监控记录、cleanup |

### 9.3 运维（PLAN §14 运维 5 项）

| 检查项 | 验证方式（自动脚本步骤/人工步骤/真实环境） | 判定标准 | 结果（待填） | 证据路径 |
|---|---|---|---|---|
| 安装脚本可用 | 自动 step b（当前 PASS：staging 安装 11 docs+SBOM/6 脚本/配置/模板/3 系统单元落位与权限，卸载可清理）+ 人工 M4 真实 root systemd 安装/卸载 | staging 布局与权限正确；live root 安装后服务 active、健康、doctor 0 fail；卸载按 `INSTALL.md` 可回退/保留或 `--purge` |  | `docs/uat-evidence/smoke-6/step-b.log`；M4 `install-live-status.txt`/health/doctor 记录、systemd/health/doctor |
| 备份恢复演练通过 | 自动 step j（当前 PASS：`backup-drill.sh` 用包内二进制完成临时容器 backup/verify/restore，SQLite 15 表/18 行、ClickHouse 12 表（10 张业务表 + `schema_migrations`/`schema_migrations_lock`）、配置/密钥/PCAP 一致）+ 人工 M9 目标真实路径演练 | backup verify OK；restore 报告全部 OK、行数/校验和/配置/secret 权限/PCAP 哈希与重定基一致；恢复后可启动健康 |  | `docs/uat-evidence/smoke-6/step-j.log`、`backup-drill.log`；M9 `backup-*.log`、manifest/restore 报告 |
| 升级/回滚演练通过 | 人工 M4 真实 systemd 升级/回滚 + 既有 P4 pidfile 演练证据（`docs/P4_ACCEPTANCE.md` §4.2、`docs/UPGRADE.md` §8/§9；systemd 未实测） | 升级报告 `ok=true`（备份/verify/健康/doctor/config/schema/行数/规则/PCAP）；失败自动回滚旧二进制并健康；回滚保留数据或 `--restore-backup --force` 恢复一致；新迁移保护生效 |  | M4 `upgrade-*.json`/`rollback-*.json`；P4 既有证据路径 `docs/P4_ACCEPTANCE.md` §4.2 |
| 故障演练通过 | 既有 `scripts/fault-drill.sh --all`（2026-12-16 P4 7/7 PASS，见 `docs/P4_ACCEPTANCE.md` §5/`docs/FAULT_DRILLS.md`）+ 真实环境 M1 复核真实 SPAN/Suricata 场景 | 7/7 场景 PASS；真实环境观察与演练边界一致（无未解释崩溃/数据丢失）；`disk-full` 降级路径标注 DEGRADED |  | `docs/FAULT_DRILLS.md`、`docs/P4_ACCEPTANCE.md` §5；M1 D1-D5 证据 |
| 文档齐全 | 自动 step a/b（当前 PASS：包内 11 份文档 + SBOM 存在、布局/权限通过 verify-package）+ 人工交付/培训记录 | 发布包文档清单齐全（INSTALL/PACKAGING/UPGRADE/ADMIN/USER/RUNBOOK/KNOWN_ISSUES/CHANGELOG/LICENSE/THIRD_PARTY/SUPPLY_CHAIN/SBOM）；UAT 执行包与证据齐全；完成用户培训/移交记录 |  | `docs/uat-evidence/smoke-6/step-a.log`、`step-b.log`；移交/培训记录（人工） |

### 9.4 安全（PLAN §14 安全 5 项）

| 检查项 | 验证方式（自动脚本步骤/人工步骤/真实环境） | 判定标准 | 结果（待填） | 证据路径 |
|---|---|---|---|---|
| 管理面不暴露公网 | 自动 step c config check 确认配置合法 + 人工 M4/M7 核对部署与 `ss -ltnp`/防火墙；P4 `docs/P4_ACCEPTANCE.md` §7 记录默认 `127.0.0.1:8080` | 默认 bind 回环；仅管理网/TLS 反代可达；防火墙只开管理必要端口；公网无 8080/8123 暴露 |  | 包内默认配置、`ss -ltnp`/防火墙规则/网络拓扑记录（人工） |
| CSRF/XSS/越权测试通过 | 自动 step g（当前 PASS：401/403、viewer/analyst/admin 越权边界、cookie 写缺 CSRF 403 `csrf_failed`）+ M7 浏览器 + `crates/sentinel/tests/security.rs` 8 项（P4 通过） | 未认证 401、越权 403、cookie 写强制 CSRF、Bearer/会话规则正确；安全响应头/CSP 生效；无已知 XSS/越权缺陷（未做独立浏览器 XSS 扫描为已知边界） |  | `docs/uat-evidence/smoke-6/api-auth.json`、`api-triage.json`；`docs/P4_ACCEPTANCE.md` §3.1；M7 记录 |
| 依赖无高危漏洞 | 供应链复核：`bash scripts/supply-chain.sh` 与 `python3 scripts/sbom.py --check`（P4 §8.2：cargo audit 0 漏洞、deny 四项 ok、pnpm audit --prod 0、dev `@sveltejs/kit` high 豁免 `G4-DEV-SVELTEKIT-2.70.4`）+ 发布前门禁复查 | 无未豁免高危漏洞；豁免项有补偿控制与升级条件（`KNOWN_ISSUES.md` §1.1）；SBOM `--check` 通过 |  | `docs/SUPPLY_CHAIN.md`、`docs/P4_ACCEPTANCE.md` §8.2；目标/发布前复跑输出 |
| PCAP 权限和审计生效 | 自动 step h（当前 PASS：文件 0600、目录 0700、下载 RBAC、`pcap.download` 审计 success，下载哈希一致；路径穿越拒绝由 tests 覆盖）+ 人工 M1 | PCAP 文件 0600/目录 0700；下载需认证并按 RBAC；每次下载写审计；越权/穿越拒绝 |  | `docs/uat-evidence/smoke-6/api-pcap.json`、`api-pcap-cleanup.json`；M1 权限 stat/审计查询 |
| 许可证清单齐全 | 自动 step a/b（当前 PASS：包内 LICENSE/THIRD_PARTY.md/SUPPLY_CHAIN.md/SBOM 存在且校验）+ 人工许可/署名审阅 | `LICENSE` Apache-2.0、第三方许可/规则源许可/GeoIP 署名/SBOM 齐全并在 UI/文档展示；分发不含未授权规则/GeoIP 库 |  | `docs/uat-evidence/smoke-6/step-a.log`、`step-b.log`、包内 `share/doc/sentinel/`；M7 页脚/`/about`/规则页截图 |

### 9.5 P4 未验证项与 P5 待做项对照（`KNOWN_ISSUES.md` §8.2）

| 检查项 | 验证方式（自动脚本步骤/人工步骤/真实环境） | 判定标准 | 结果（待填） | 证据路径 |
|---|---|---|---|---|
| 1. 真实 SPAN UAT 5 天 | 真实环境 M1 | 完成 5 天每日检查模板；真实双向 SPAN/Suricata 链路、告警质量、PCAP、syslog、规则、单向/双向对照验证通过 |  | §8.1 每日证据目录 |
| 2. 24 小时稳定性 | 真实环境 M2（release 二进制 + 目标硬件，`soak.sh` 默认 86400s） | 报告 PASS 且磁盘/日志轮转/CH TTL/SQLite WAL/内存长期趋势有记录；不将 600s 结果冒充 24h |  | §8.2 报告与监控记录 |
| 3. 300 Mbps 线速验证 | 真实环境 M3（真实 SPAN/TAP + Suricata 8；`perf-smoke.sh` 仅合成回归） | 300 Mbps 1 小时无丢包或量化原因；记录 `kernel_drops`、Suricata 丢事件、CH 延迟、PCAP ring/资源 |  | §8.3 报告与时间序列 |
| 4. 真实 systemd 安装/升级/回滚演练 | 人工 M4（`UPGRADE.md` §9、`INSTALL.md`）；含 `--restore-backup --force`、自动回滚、升级后 syslog 投递人工核对 | 安装/卸载/重装/升级/回滚/数据恢复全部通过并留报告；systemd 控制与进程身份校验正确 |  | §8.4 安装/升级/回滚日志与报告 JSON |
| 5. 发布前依赖复查与最终包 | 门禁/运维执行：`bash scripts/supply-chain.sh`（含已知 dev high 豁免评估）、`python3 scripts/sbom.py --check`、显式 `SOURCE_DATE_EPOCH`/`SENTINEL_BUILD_COMMIT` 重建最终包；自动 a/b 校验 | 供应链结果无新未豁免高危；SBOM 最新；最终包可校验/可复现（同主机/工具链）；最终定版包已由 D 片双构建复现并记录 sha256：tarball `517106c8cf9aa9891f53304d3c6523b5f03aac3ab9a6b3b6ce0e0428453da523`、binary `1de9e0b725e18131bcb4cea30cd2c7141c409490bc357f9cce6af4fb3d8a92dd`（`docs/P5_ACCEPTANCE.md` §7、`docs/UAT_EVIDENCE.md` §2） |  | `docs/SUPPLY_CHAIN.md`、门禁输出、最终包校验日志与 P5 验收记录 |
| 6. 文档与培训/交接 | 人工：审阅 UAT 文档/发布包文档，执行培训并留存签到/移交记录 | 文档齐全准确；运维/分析员完成培训并能独立完成安装/升级/回滚/排障；移交记录签字 |  | `docs/uat-evidence/manual-<date>/training-handover/`；发布包 `share/doc/sentinel/` |
| 7. 可选增强（不阻塞 P5） | 人工 M7/M8 复核或按用户需求排期：WebUI 消费 S2 新字段/大 u64 字符串化、规则页/告警页契约补齐、DOM 组件测试、CSP 收紧、审计 details/HTTP 用户管理、Docker 完整链路（M8） | 与用户确认列为后续迭代并在签字页“遗留问题/规避方案”记录；不阻塞 P5 出口 |  | `KNOWN_ISSUES.md` §4/§8.2；M7/M8 记录；签字页 |

其他 P4 已知限制（`KNOWN_ISSUES.md` §3–§7）在验收记录中明确：真实 SPAN 单向/
双向对照与真实 Suricata 重启/坏规则/reload 归入 M1/M5；真实 root systemd 归入
M4；Docker 仅有限验证归入 M8；GeoIP fixture/真实库归入 M6；浏览器/UI 契约缺口
归入 M7；备份不加密/不签名、SIGKILL 残留、跨组件事务、CH 跨版本限制在 §7.8 与
签字遗留项中确认规避方案。

## 10. 验收签字页

**验收结论（三选一，勾选并说明条件）**：

- [ ] 通过
- [ ] 有条件通过（条件/期限：____________________）
- [ ] 不通过（主要阻塞项：____________________）

**遗留问题与规避方案**（逐条写：问题、影响、规避/后续计划、负责人、期限）：

```text
1.
2.
3.
```

**验收范围声明**：已执行（自动 / 人工 / 真实环境）项：____________________；
未执行项及原因：____________________；已知问题与规避方案已与交付方确认。

**验收日期**：____________________

**验收人**（姓名 / 职务 / 签字）：____________________

**复核人**（姓名 / 职务 / 签字）：____________________

**用户单位/部门（可选）**：____________________

> 本签字页由用户填写并签字；仓库与自动脚本不预填验收结论、姓名、日期或签字。
> 签字前请确认 `docs/PLAN.md` §12.7 出口条件：验收清单全部通过或已知问题有明确
> 规避方案，且运维能独立完成安装、升级、回滚、排障。
