# Sentinel v1.0.0 UAT 自动 smoke 实跑证据（B 片）

本文件记录 2026-12-17 在测试服务器 `sentinel-dev` 上用
`scripts/uat-smoke.sh` 对 **v1.0.0 发布包**实跑的自动化证据。自动脚本覆盖
`docs/UAT.md` 的步骤 a–k（11 步全部 PASS，0 FAIL，0 SKIP，退出码 0）；真实 SPAN、
24 小时 soak、300 Mbps、真实 root systemd、真实规则更新/回滚、GeoIP 真实库、
浏览器人工步骤与 Docker 完整链路不在本次自动范围，已在 `docs/UAT.md` §8 列明。

说明：

- 本次证据运行目录在测试服务器
  `/home/debian/work/sentinel-p1/target/uat/evidence/smoke-4/`（运行期目录
  `0700`/文件 `0600`，原始产物不随仓库提交）；脱敏后的可见证据复制到仓库
  `docs/uat-evidence/smoke-4/`（48 个文件，由 git 管理，普通仓库权限）。
- 本文件记录的是 B 片证据包，由 2026-12-17 提交 `ddbe965` 在测试服务器显式传入
  `SOURCE_DATE_EPOCH`/`SENTINEL_BUILD_COMMIT` 重建；最终定版包在后续 P5 最终门禁
  重建后记录最终 sha256（以最终门禁记录为准，本文件不引用尚未生成的报告）。
- 本次未写入任何口令、API token、cookie 或服务器私有凭据；自动脚本从服务器环境
  读取 ClickHouse 口令，仅写入运行期 0600 临时文件；复制入仓库前已做敏感信息
  扫描（见 §5）。

## 1. 环境与基线

| 项目 | 实测值 |
|---|---|
| 日期（UTC） | 2026-12-17 |
| 主机 | `CodeServer` |
| 内核/架构 | `6.12.100+deb13-cloud-amd64` / `x86_64` |
| CPU / 内存 | 4 vCPU / `MemTotal 8138592 kB`（约 7.8 GiB，无 swap） |
| 根盘 | `total 316846297088` 字节（约 296 GiB），`free 205686767616` 字节 |
| ClickHouse | `26.8.36.3`（容器 `ch-dev`，`http://127.0.0.1:8123`；主库 `sentinel` 未触碰） |
| Suricata | `8.0.8` |
| Docker | `29.9.2`（本地已有 `clickhouse/clickhouse-server:26.8` 镜像） |
| Rust / Cargo | `rustc 1.99.1` / `cargo 1.99.1` |
| Node / pnpm | `v24.24.0` / `12.16.1` |
| Python | `3.13.5` |
| 仓库提交 | `ddbe965023401219d9a51aa7fe29e088fcb3d929`（`build: P5 定版 1.0.0 与发布说明`） |
| 二进制版本 | `sentinel 1.0.0`（`SENTINEL_UAT_EXPECT_VERSION=1.0.0` 校验匹配） |
| 真实 SPAN / 真实 `.mmdb` | **无**（当前环境限制；见 `docs/UAT.md` §2.2/§8） |

## 2. 发布包构建与校验

构建命令（同步到测试服务器的仓库树，显式传入提交时间与 commit；本次修复后按
审查要求重新构建）：

```sh
SOURCE_DATE_EPOCH=1797487097 \
SENTINEL_BUILD_COMMIT=ddbe965023401219d9a51aa7fe29e088fcb3d929 \
bash scripts/package.sh --out target/dist
```

本次修复只改仓库内 UAT 工具/文档与未入包的 `scripts/backup-drill.sh`，发布包内
文件未变；固定 `SOURCE_DATE_EPOCH`/commit 下可复现，tarball 与二进制 sha256 与
上次构建一致（本轮按要求复核重建，sha256 仍为下列值）：

| 项目 | 值 |
|---|---|
| tarball | `target/dist/sentinel-1.0.0-linux-x86_64.tar.gz` |
| tarball sha256 | `f9a3679a16cef5346c7ab29a44c69166045cff3f83236aaf9455b89b48bd9299` |
| `.sha256` sidecar 内容 | `f9a3679a16cef5346c7ab29a44c69166045cff3f83236aaf9455b89b48bd9299  sentinel-1.0.0-linux-x86_64.tar.gz` |
| 包内 `bin/sentinel` sha256 | `2d43de5a8e4ca904e8bef6a3867496687a4bbf681cdb6afe4e6f76a281e62610`（41,006,568 字节） |
| manifest version / build_commit | `1.0.0` / `ddbe965023401219d9a51aa7fe29e088fcb3d929` |
| manifest build_time / source_date_epoch | `2026-12-17T05:58:17Z` / `1797487097` |
| 内嵌 WebUI 资源标记 / 文件数 | `_app/immutable/entry/start.D372QxbP.js` / 52 |
| 预期版本校验 | `expected_version=1.0.0`、`version_matches=true`（`package-metadata.json`） |

`verify-package.sh` 结果（完整输出在 `docs/uat-evidence/smoke-4/step-a.log`）：

```text
[verify] OK sidecar .../sentinel-1.0.0-linux-x86_64.tar.gz.sha256
[verify] OK archive members (sentinel-1.0.0-linux-x86_64)
[verify] OK extracted tree types (56 regular files/directories)
[verify] OK layout (37 required files present)
[verify] OK permissions (56 entries checked)
[verify] OK required file modes
[verify] OK SHA256SUMS (36 files, parsed and verified)
[verify] OK manifest (version 1.0.0, built 2026-12-17T05:58:17Z, binary 2d43de...)
[verify] OK host/build path scan
[verify] OK --version (sentinel 1.0.0)
[verify] OK config check (configuration .../etc/sentinel/sentinel.toml is valid)
[verify] OK embedded WebUI (_app/immutable/entry/start.D372QxbP.js)
[verify] OK systemd-analyze verify + drop-in structure
[verify] OK .../sentinel-1.0.0-linux-x86_64.tar.gz
version check: '1.0.0' matches expected '1.0.0'
```

## 3. 自动 smoke 实跑结果

运行命令（口令从服务器环境读取，未写入命令行/仓库；此处用占位符表示）：

```sh
SENTINEL_UAT_CLICKHOUSE_PASSWORD='<从服务器环境读取，未记录>' \
SENTINEL_UAT_EVIDENCE_DIR=target/uat/evidence/smoke-4 \
bash scripts/uat-smoke.sh
```

结果：退出码 **0**；`overall: PASS (pass=11 fail=0 skip=0)`；`incomplete=false`、
`interrupted=false`；开始约 06:55:22 UTC，汇总记录 06:55:42 UTC；临时库
`sentinel_uat_8c82a6040b`（脚本随机生成，结束后 drop 并校验不存在）。

| 步骤 | 结果 | 耗时 | 关键输出摘要 | 证据文件（`docs/uat-evidence/smoke-4/`） |
|---|---|---:|---|---|
| a 发布包校验 | PASS | 3s | 见 §2；版本 `1.0.0` 与期望匹配；包 sha256 `f9a3679a...bd9299`、二进制 sha256 `2d43de5a...e62610` | `step-a.log`、`package-metadata.json`、`package.sha256` |
| b staging 安装 | PASS | 0s | 包内 `install.sh --destdir <tmp> --systemd --no-admin` 退出 0；staging 落位 11 份文档 + SBOM（0644）、6 个脚本（0755）+ 3 个库、配置（0640）+ 3 个规则覆盖、2 个 Suricata 模板、3 个 systemd 单元/drop-in；staged 二进制 sha256 与包内一致；未调用 systemctl、未改宿主用户 | `step-b.log` |
| c config check + doctor | PASS | 1s | 临时配置 `is valid`；`doctor --json` 共 8 项：5 ok / 3 warn / 0 fail。warn：capture（尚无渲染的 suricata.yaml 等）、clickhouse（迁移前缺 10 张表，属预期）、permissions（无法确认 Suricata 可写 0700 ring 目录）。临时配置因 `/tmp` 为 3.9 GiB tmpfs 把 `doctor.min_free_bytes` 设为 512 MiB（生产默认 10 GiB，见 `docs/UAT.md` §2.3） | `config-check.log`、`doctor.json`、`doctor.stderr`（空）、`step-c.log` |
| d 临时库 migrate + schema status | PASS | 1s | SQLite `applied=[1,2,3,4] new=[1,2,3,4]`；ClickHouse `applied/new=['0001_schema.sql','0002_alert_criticality.sql','0003_rule_sources_snapshot.sql']`；`schema status` SQLite 4 迁移/15 表，ClickHouse reachable、3 迁移/12 表（含 10 张业务表） | `migrate.json`、`migrate.stderr`、`schema-status.json`、`schema-status.stderr`、`step-d.log` |
| e 启动 serve + 用户 + 健康 | PASS | 0s | CLI `user add` 创建 `admin`/`analyst`/`viewer`（随机口令仅存 0700 目录下 0600 文件，未打印）；`serve` 绑定 `127.0.0.1:<临时端口>`、auth 开启；health `{"status":"ok","version":"1.0.0","clickhouse":"ok","schema_ready":true,"uptime_seconds":0}`；EVE socket 就绪 | `health-serve1.json`、`step-e.log` |
| f 合成 EVE 注入与入库计数 | PASS | 0s | 生成合成 ring PCAP（2 个带 payload 的 TCP 帧，匹配告警五元组 `192.0.2.10:54321 -> 198.51.100.20:80`）；经 EVE unix socket 注入 alert=1/flow=2/dns=2/tls=2/http=2/stats=1（合计 10 条）；ClickHouse 逐表计数达到 `alerts=1 flows=2 dns=2 tls=2 http=2 sensor_stats=1` | `db-counts-phase1.txt`、`step-f.log` |
| g API 套件 | PASS | 1s | auth：未认证 `/alerts` 401 `unauthorized`、公开 `/health` 200；viewer `/alerts` 200、`/settings` 403、triage 写 403；analyst settings 写 403；admin cookie 缺 CSRF 403 `csrf_failed`。告警：找到 flow 424242 告警（alert_id `17031242752483709275`、signature 2010935）、详情/related/timeline 200（related 断言 base/窗口 3600/分组列表结构；timeline 含 flow/alert）。triage：analyst 写 acknowledged+备注、重读一致、viewer 写 403，并断言 `alert.state` 审计 success 行。驾驶舱：`total_alerts=1`、event_types=1、Sankey nodes=4/links=3、trend/recent 非空。资产：创建 `uat-web`（network、`uat-dmz`、high、`198.51.100.0/24`）并列表可见。规则：API/CLI 均显示 4 个配置源（`et/open`、`abuse.ch/feodotracker`、`abuse.ch/urlhaus`、`abuse.ch/sslbl-ja3`，`rules.enabled=false`）。配置：读取 `pcap_retention_days=90` → apply v1(45) → apply v2(60) → rollback v3（`source_version=1`，恢复 45）；每次生成文件恰 5 个（`suricata.yaml`、`rules-include.yaml`、`retention-policy.json`、`syslog.json`、`sentinel.toml`）且哈希匹配；仅热字段变化时 `needs_restart=[]`；版本 1 快照含 5 文件、`config_toml` 非空且 ClickHouse 密码脱敏、`secret_keys` 含 `storage.clickhouse.password`；`retention-policy.json` 回滚后为 45，版本状态 1/2 superseded、3 applied | `api-auth.json`、`api-alerts.json`、`api-triage.json`、`api-dashboard.json`、`api-assets.json`、`api-rules.json`、`rules-status-cli.json`、`rules-sources-cli.json`、`api-settings.json`、`step-g.log` |
| h PCAP + 重启复核 | PASS | 1s | 提取 flow 424242：2 包、187 字节、sha256 `bb294487...96f52`，落盘 0600/目录 0700；viewer 下载 200（`application/zstd`、`attachment; filename="424242.pcap.zst"`），下载字节 sha256/大小与列表一致、zstd 魔数正确；审计有 `pcap.download` success（object_id 424242）；`/sensor` PCAP `written_files=1/rows_written=1/packets=2`，extraction_failures/queue_full_drops=0。apply v4（`pcap_max_bytes=1`、`pcap_per_flow_max_bytes=1`，生成 5 文件/`needs_restart=[]`）后重启 serve，retention 删除文件与行（`retention_deleted_files=1`、列表空、下载 404、无 `.pcap.zst` 残留）；重启后 alert `17031242752483709275` 仍 acknowledged+note；注入第二条告警（flow 424244，alert_id `10183444337337971747`）得到 `dst_asset=uat-web`、`asset_group=uat-dmz`、`criticality=high` | `api-pcap.json`、`pcap-424242.pcap.zst`（187B）、`api-sensor.json`、`api-settings-cleanup.json`、`api-pcap-cleanup.json`、`api-triage-persist.json`、`api-alert-asset.json`、`health-serve2.json`、`step-h.log` |
| i syslog 本地接收 | PASS | 0s | 本地 TCP RFC 6587 接收器收到 3 帧；`POST /settings/syslog/test` 返回 `sent:true host=127.0.0.1 port=<临时端口> protocol=tcp`；test 帧 `<134>1 ... sentinel - test - {"kind":"test",...}`；告警帧 `<130>1 ... sentinel - alert - {... "kind":"alert","alert_id":"17031242752483709275","severity":2,"severity_label":"critical","suricata_severity":1,"src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","event_type":"network_attack","detail_url":"..." }`；`/sensor` `syslog_sent` 1→2（delta=1），`syslog_send_failures` 0→0 | `api-syslog.json`、`syslog-received.log`、`step-i.log` |
| j 备份/恢复演练 | PASS | 11s | 用包内 release 二进制和 `SENTINEL_DRILL_TMP=/tmp/opencode` 运行 `scripts/backup-drill.sh`：随机名/口令的临时 ClickHouse 26.8 容器与随机端口（退出删除），源/目标临时库 `sentinel_p4_drill_src/dst`；backup create/verify OK；restore 报告全部 `[ OK ]`（SQLite 15 表/18 行一致、ClickHouse 10 张业务表行数一致、config version=1 恢复、active secret 哈希/0600 匹配/pending 排除、PCAP 哈希/0600 与 `pcap.path` 重定基一致）；输出 `drill OK`；临时容器与目录由脚本 trap 清理。`backup-drill.sh` 的 cleanup trap 在写 `ch-curl.cfg` 前安装，临时 `sentinel.toml`/`clickhouse.env`/curl 配置 0600、curl 使用 0600 `-K` 文件、docker 使用 `--env-file`、bundle 泄漏检查与 export 检查用 Python 读 0600 env 文件（argv 无一次性口令），本步无额外 `umask` 放宽也通过；`backup-drill.log` 在运行目录内权限 0600（仓库副本按普通权限 0644） | `step-j.log`、`backup-drill.log` |
| k 清理与汇总 | PASS | 0s | 按 `/proc/<pid>/cmdline` 校验身份后停止 serve/syslog 进程并等待消失；`DROP DATABASE` 临时库并校验 `db_dropped=true db_drop_verified=true`；`drill_started=true` 时检查无 `sentinel-p4-drill-*` 容器（`checked`，leftovers `[]`），并检查 `/tmp/opencode/sentinel-p4-drill.*` 目录（checked `["/tmp/opencode"]`，leftovers `[]`）；临时目录已删除 `work_removed=true`、`processes_ok=true`、`cleanup_failed=false`；a–k 11 步齐全、无中断标记，输出汇总 | `cleanup.json`、`summary.txt`、`summary.json`、`step-k.log` |

汇总关键字段（`docs/uat-evidence/smoke-4/summary.json`）：`overall=PASS`、
`incomplete=false`、`interrupted=false`、`missing_steps=[]`、
`counts={pass:11,fail:0,skip:0}`、`package.mode=package`、tarball sha256
`f9a3679a...bd9299`、binary sha256 `2d43de5a...e62610`、
`version_string="sentinel 1.0.0"`、`expected_version="1.0.0"`、`version_matches=true`；
`cleanup` 中 `db_dropped=true`、`db_drop_verified=true`、`work_removed=true`、
`processes_ok=true`、`drill_started=true`、`drill_temp_dirs_checked=["/tmp/opencode"]`、
`drill_temp_dirs_leftovers=[]`、`drill_containers_checked="checked"`、
`drill_containers_leftovers=[]`、`cleanup_failed=false`。

### 脚本语义自测（临时证据目录已清理，不计入正式证据）

- **SKIP / Docker 不可用语义**：`SENTINEL_UAT_BACKUP_DRILL=0` 实跑得到
  `overall=PASS_WITH_SKIPS (pass=10 fail=0 skip=1)`、步骤 j `SKIP`
  （原因 `SENTINEL_UAT_BACKUP_DRILL=0`）、退出码 **3**、`cleanup_failed=false`、
  `drill_started=false`、`drill_containers_checked=not_attempted`。
  另用 PATH 中的假 `docker`（`docker info` 返回 1）模拟 CLI 存在但 daemon/权限
  不可用：步骤 j `SKIP`（原因 `docker CLI available but daemon/permission unavailable`）、
  退出码 **3**、`cleanup_failed=false`、`drill_containers_checked=not_attempted`；
  仅当步骤 j 实际尝试备份演练（写 `drill-started` 标记）时 cleanup 才检查
  `sentinel-p4-drill-*` 容器残留，Docker 不可用记为 `docker_unavailable` 且不置
  `cleanup_failed`。加 `SENTINEL_UAT_ALLOW_SKIPS=1` 时 SKIP-only 退出 0。
- **版本固定**：`SENTINEL_UAT_EXPECT_VERSION=9.9.9` 实跑时步骤 a 明确输出
  `package version '1.0.0' does not match expected '9.9.9'` 并 FAIL，退出码 **1**。
- **环境护栏与提前失败清理**：`SENTINEL_UAT_EVIDENCE_DIR=/`、
  `SENTINEL_UAT_TMP_BASE=/`、复用已有 `docs` 目录均以退出码 2 拒绝；
  证据目录在只读 `/proc/...` 创建失败时退出码 **2**（前置/环境错误），
  `/tmp/opencode` 无残留 `sentinel-uat.*` 工作目录。
- **Trap 顺序**：最小 early trap 在 `work` 创建后立即安装（仅剩 mktemp 与
  trap 安装之间的不可失败区间），随后在写 `ch-curl.cfg`/`sentinel.toml` 前替换为
  完整 cleanup trap；`backup-drill.sh` 的 cleanup trap 也在写 `ch-curl.cfg` 前安装。
- **backup-drill 无口令 argv**：`ch-curl.cfg`、`clickhouse.env`、临时
  `sentinel.toml` 均 0600；`docker run` 使用 `--env-file`；bundle
  config/manifest 泄漏检查与 export 配置检查均由 Python 从 0600 env 文件读口令，
  argv 不含一次性临时口令。

### SKIP 项与原因

本次正式实跑 **0 SKIP**。脚本保留的 SKIP 场景：无 tarball 时使用
`SENTINEL_UAT_BIN` 回退（步骤 a/b 标 SKIP 并标记 `fallback_bin`，不作为正式验收
依据）；步骤 j 在 `SENTINEL_UAT_BACKUP_DRILL=0` 或缺少 docker/本地
`clickhouse-server:26.8` 镜像时 SKIP 并提示改走人工备份恢复步骤。SKIP 默认退出码
为 3，不计为 PASS。

## 4. 本次未自动化的项（必须在目标环境人工/真实环境完成）

自动脚本不覆盖以下项目，本次实跑没有把它们记为通过；对应执行步骤见
`docs/UAT.md`：

| 项目 | 原因/现状 | UAT 步骤 |
|---|---|---|
| 真实 SPAN 双向采集与 5 天现场 UAT | 当前测试环境无 SPAN/TAP 与真实采集网卡；本次只验证了合成 EVE socket、合成 ring PCAP 与 loopback 配置 | `docs/UAT.md` §8.1（M1） |
| 24 小时稳定性 soak（release 二进制 + 目标硬件） | 本次未跑 86400s；P4 只有 600s debug 记录，不能冒充 24h | `docs/UAT.md` §8.2（M2） |
| 300 Mbps 线速 1 小时 | 当前环境无真实 SPAN/Suricata 线速流量；`perf-smoke.sh` 合成 EVE 事件/s 不是 Mbps | `docs/UAT.md` §8.3（M3） |
| 真实 root systemd 安装/升级/回滚 | 测试服务器非 root、不碰系统服务；本次只验证 `--destdir` staging 与打包校验 | `docs/UAT.md` §8.4（M4） |
| 真实规则四源下载/更新/回滚与 reload 计时 | 自动 smoke 只验证四源状态；真实下载依赖外网与 Suricata command socket；CLI/API 无 license 字段，许可需 `/rules` 或 CH `rule_sources.license` 核对 | `docs/UAT.md` §7.4/§8.5（M5） |
| GeoIP fixture/真实 `.mmdb` 匹配 | 当前环境无 `.mmdb` fixture（`docs/P4_ACCEPTANCE.md` §8.1 记为 SKIP），自动 smoke 未覆盖 | `docs/UAT.md` §8.6（M6） |
| 浏览器人工步骤（告警抽屉/驾驶舱/驾驶舱 Sankey 联动/设置/规则/资产/传感器/角色/响应式） | 自动 smoke 只验证 API 与本地 syslog/PCAP 文件；未驱动浏览器 | `docs/UAT.md` §8.7（M7） |
| Docker 完整服务链路 | 仅 P4 历史验证过镜像 build/inspect/非 root/版本/config check/健康命令；未验证 CH/Suricata 完整链路，Docker 为可选路径 | `docs/UAT.md` §8.8（M8） |
| 目标环境真实路径备份/恢复与外部 syslog collector（TLS/UDP） | 本次备份演练用临时容器/临时目录；syslog 用本地 TCP 接收器 | `docs/UAT.md` §7.6/§7.8/§8.9（M9） |

## 5. 脱敏扫描与清理确认

复制到 `docs/uat-evidence/smoke-4/` 前在测试服务器对运行目录执行扫描：

```text
scan literal ClickHouse password: no match          # 用服务器当前口令做固定串扫描（未打印口令）
scan credential patterns: no match                   # Authorization: Bearer、sentinel_session=、sentinel_csrf=、*CLICKHOUSE_PASSWORD=
scan json secret-like fields: no match               # 排除 "***" / 空值后的 password/secret/token 字段
```

实跑结束后在测试服务器复核：

```text
ps -eo pid,args | grep -E 'sentinel serve|uat_tool|fault_eve|soak_load' | grep -v grep
  → 无输出（无残留 serve/接收器/加载器进程）
docker ps -a --format '{{.Names}} {{.Status}}'
  → 仅 ch-dev Up 2 days（backup-drill 临时容器已由脚本 trap 删除，无 sentinel-p4-* 容器）
ls -la /tmp/opencode
  → 空目录（无 sentinel-uat-* / sentinel-p4-drill-* 临时目录）
ClickHouse system.databases（只读查询）
  → INFORMATION_SCHEMA / default / information_schema / sentinel / system
    （无 sentinel_uat_* / sentinel_p4_* 临时库）
```

`cleanup.json`：`database=sentinel_uat_8c82a6040b`、`db_state=touched`、
`db_dropped=true`、`db_drop_verified=true`、`work_removed=true`、
`processes_ok=true`、`drill_started=true`、`drill_temp_dirs_checked=["/tmp/opencode"]`、
`drill_temp_dirs_leftovers=[]`、`drill_containers_checked="checked"`、
`drill_containers_leftovers=[]`、`cleanup_failed=false`、`error=null`。
主库 `sentinel`、`ch-dev` 容器本身与系统 `sentinel` 服务未被触碰；备份演练
临时容器/临时库/目录已清理。正式证据保存在服务器
`/home/debian/work/sentinel-p1/target/uat/evidence/smoke-4/`，脱敏副本在仓库
`docs/uat-evidence/smoke-4/`（48 文件，0644，git 跟踪；本地运行副本在
`target/uat/evidence/smoke-4/`，gitignored）。

## 6. 结论与限制

- 自动 smoke a–k 在 v1.0.0 重建包上 **全部 PASS（11/11，0 FAIL，0 SKIP）**，
  退出码 0；汇总无缺失/重复/非法步骤与中断标记；版本固定校验通过；
  临时库/进程/容器/目录清理校验通过。
- 本次修复项已落地并验证：环境目录护栏与 trap 前移、进程 cmdline 身份校验与
  彻底清理（含 `sentinel-p4-drill-*` 容器/临时目录残留检查）、证据权限
  （`backup-drill.log` 及运行目录证据 0600；`backup-drill.sh` 临时配置 0600、
  curl 改用 0600 `-K` 文件）、汇总完整性/退出码语义（0/1/2/3）、版本固定、
  `?`/`#` URL 拒绝、settings 生成文件数/`needs_restart`/快照脱敏断言、
  syslog `syslog_sent` 增长断言、triage `alert.state` 审计断言、related 结构断言。
- 复审补充修复：步骤 j 仅在 docker CLI/daemon/权限与本地镜像均可用时尝试演练；
  仅实际尝试（`drill-started` 标记）时 cleanup 检查 `sentinel-p4-drill-*` 容器残留，
  未尝试记 `not_attempted`，Docker 不可用记 `docker_unavailable` 且不置
  `cleanup_failed`（`SENTINEL_UAT_BACKUP_DRILL=0` 与假 docker 不可用自测均为
  exit 3 / `PASS_WITH_SKIPS` / `cleanup_failed=false`）；work 创建后立即安装最小
  early trap，前置/环境错误（含证据目录创建失败）返回 2 且无 work 残留；
  `backup-drill.sh` cleanup trap 前移到写凭据前，docker 改用 0600 `--env-file`、
  bundle 泄漏检查与 export 校验用 Python 从 0600 env 文件读口令（argv 无一次性
  口令），临时配置强制 0600；`docs/UAT.md`/`UAT_EVIDENCE.md` 小笔误已校正。
- 本次结论仅覆盖 `docs/UAT.md` 表中列出的自动化范围；真实 SPAN 5 天、24 小时
  soak、300 Mbps、真实 root systemd、真实规则更新/回滚、GeoIP 真实库、浏览器
  人工步骤与 Docker 完整链路仍是签字前必须完成的人工/真实环境项（`docs/UAT.md`
  §8、§9）。
- 实跑中未发现影响验收的产品缺陷；构建后包 sha256 与上次一致，属于固定
  `SOURCE_DATE_EPOCH`/commit 下的可复现结果（本次改动不在发布包内）。
- 本次未把口令、API token、cookie 或服务器私有凭据写入仓库、证据或报告。
