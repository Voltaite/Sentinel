# 稳定性与容量验证（P4 S8，PLAN §8、§12.6）

本文记录 `scripts/soak.sh` 持续写入稳定性测试和 `scripts/perf-smoke.sh` 合成 EVE
容量冒烟的方法、参数、实际结果、PASS 判据、限制与未完成项。所有数字来自
2026-12-16/17 在 `sentinel-dev` 上实际运行的报告；未执行的项目明确标为未验证，不用
估算数字替代。

## 1. 范围与方式

- **持续写入稳定性**：`scripts/soak.sh` 使用独立 0700 临时目录、临时配置、随机本机
  端口、随机密码的临时 admin 用户/Bearer token 与独立 ClickHouse 测试库
  `sentinel_p4_soak_<10 位十六进制>`（运行在已有 `ch-dev` 容器上，退出时 drop 并
  校验已消失；不碰主库 `sentinel`）。脚本通过 `scripts/lib/soak_load.py` 合成 EVE
  JSONL，经 EVE UNIX socket 持续注入 `alert`/`flow`/`dns`/`tls`/`http`/`stats`
  事件，按目标速率与 0.2s 批次间隔发送（socket `sendall` 超时可配置，避免把对端不
  消费误判成丢事件）。
- **身份与清理安全**：`SOAK_DB_PREFIX` 只接受字面量 `sentinel_p4_soak`；生成的库名
  必须匹配 `^sentinel_p4_soak_[0-9a-f]+$` 且不是 `sentinel`/`system`/`default`/
  `INFORMATION_SCHEMA` 等系统库。所有 ClickHouse SQL 的库名使用反引号标识符；校验
  在创建临时目录、写配置或发出任何查询之前完成，非法前缀直接退出 2 且不执行 DROP。
  cleanup 在 DROP 前再次校验白名单，DROP 后查询 `system.databases` 确认库已消失；
  drop 失败/验证失败/`rm -rf` 失败/报告更新失败都会把报告改为 `FAIL` 并以非零退出。
- **凭据不进 argv/子进程环境**：脚本顶层先 `unset -v SOAK_CH_SECRET`，再从
  `SOAK_CH_PASSWORD`（或别名 `SENTINEL_TEST_CLICKHOUSE_PASSWORD`）赋值到非导出
  shell 变量，并 `unset` 两个导出的环境变量别名。`sentinel.toml` 中的 CH 密码经
  管道 stdin 交给 Python 写入；`ch-curl.cfg` 与 `api-curl.cfg` 用 shell 内建
  `printf` 加内建重定向写入（不启动子进程、不进 argv/env）后 `chmod 0600`；用户名/
  密码/token 含 `\n` 或 `\r` 时在写入前直接拒绝。文件写入后再次 `unset` 密码变量，
  之后才启动 `migrate`/`serve`/loader/curl 子进程；Config、报告、summary 和日志不含
  密码/token。`SOAK_CH_URL` 拒绝含 userinfo（`user:pass@` 或 `user@`）以及空白/控制
  字符的 URL，凭据只能走 `SOAK_CH_USER`/`SOAK_CH_PASSWORD`，避免 URL 进入
  argv/meta/日志时泄漏。实测运行中检查了 sentinel 与 loader 的
  `/proc/<pid>/cmdline` 与环境，均未出现密码、`SOAK_CH_PASSWORD` 或 `Bearer`。
- **注入器语义**：每个事件带全局唯一的 `flow_id`；时间戳按批次墙钟时间 +
  批内微秒递增生成（`timestamp_mode=wall_clock_batch_microseconds`），批间不会累计
  压缩，`eve_lag_ms` 保持毫秒级；DNS query、TLS SNI、HTTP URL 带唯一 token；
  `alerts.alert_id` 由唯一 `flow_id`+时间戳+`signature_id` 决定。结束时逐表核对
  `count()` 与 `uniqExact(flow_id)`/`uniqExact(alert_id)`/`uniqExact(query|sni|url|ts)`。
  `completed` 要求 `sent_total >= target_events - ceil(rate*batch_interval)`（目标
  发送量减去最多一个未到点批次），且发送时长达到目标；发送不足/阻塞欠发记为
  `completed=false` + 非空 error、返回非零，不能算完成。发送时长同时有上界：
  `elapsed` 必须落在 `[target - 0.05s, target + max(0.5s, 2*batch_interval)]`；
  `sendall` 阻塞跨过 deadline 使总时长超过上界时记为 `completed=false`、error 含
  `send overrun`、`elapsed_ok=false` 并返回非零。loader 结果 JSON 给出
  `elapsed_ok`、`overrun_seconds`、`max_overrun_seconds`。`duration <= batch_interval`
  或 `min_expected_events <= 0`（零事件/短时长低速率）在连接和发送前直接拒绝（退出
  2），不会产生零事件 PASS。
- 运行期间周期采样：时间、发送进度（已发送总数/分类/achieved）、`/api/v1/health`、
  `/api/v1/sensor`（queue_depth、events/alerts/flows/stats 计数、parse_errors、
  truncated_lines、dropped_under_pressure、spooled/replayed、spool 字节/文件/
  corrupt/写失败/背压、eve_connected、clickhouse_healthy、storage、eve_lag_ms）、
  `/proc/<pid>/status` 的 `VmRSS`/`VmHWM`/`Threads`、`/proc/<pid>/stat` 的 CPU ticks、
  spool 目录实际文件数与字节数，以及周期 ClickHouse 行数。
- 结束时等待 drain（`queue_depth=0`、spool 空、逐表计数与唯一计数匹配），再
  SIGTERM 优雅停止 serve（仅当 `serve_stop_mode=term` 才算通过）、检查 SQLite
  `PRAGMA integrity_check` 与停机后 spool 目录，做内存趋势分析，写出
  `target/soak/soak-report.json`（完整样本）和 `target/soak/soak-summary.txt`
  （可读摘要）；退出 trap 清理进程、drop 并验证数据库、删除临时目录，并把
  `cleanup` 字段/行写入报告和摘要。
- **容量冒烟**：`scripts/perf-smoke.sh` 复用同一套临时环境与事件注入器，依次以固定
  目标速率（默认 100/500/1000/2500 events/s，每档 15s）注入合成 EVE。每档检查
  achieved 速率是否达到 `target_events - ceil(rate*batch_interval)`、发送时长是否在
  `[target - 0.05s, target + max(0.5s, 2*batch_interval)]`（`duration_ok` 并入
  `achieved_ok` 与 clean 判定）、所有样本的 `/api/v1/sensor` 数据面健康（HTTP 200、
  `clickhouse_healthy=true`、`storage_clickhouse=ok`、`storage_schema_ready=true`，
  逐样本 `sensor_data_healthy` 失败计入 correctness failure）、`/api/v1/health`
  HTTP/status/schema、逐表计数增量、drop/parse/spool/queue、drain、查询延迟和资源；
  未达标档记为 capacity 类（目标/时长检查失败）并停止升档，只有干净档计入可持续速率。
  finalize 拒绝零事件/非正 achieved 的“干净”档、非正可持续速率，以及缺少
  `post.json`（优雅停止/SQLite/spool 校验）的报告。报告把 `target_rate` 与
  `achieved_events_per_s` 分开，`sustainable_synthetic_events_per_s` 取干净档的
  **实测 achieved 速率**，另给 `sustainable_target_rate_events_per_s`。
- 两个脚本都支持 `--self-test`（离线校验前缀白名单、非法库名/注入串拒绝、含
  userinfo 的 `SOAK_CH_URL` 拒绝且错误输出不回显密码、凭据含 `\n`/`\r` 拒绝、非法
  drain timeout/warmup 拒绝、soak/perf 零事件目标配置拒绝、恶意前缀 CLI 直接退 2
  且无 cleanup，以及 `soak_load.py --self-test` 的完成阈值/零事件边界与阻塞、
  overrun mock socket 失败）。两者都不触碰系统 `sentinel` 服务、Suricata 系统进程、
  `ch-dev` 主库 `sentinel` 或其他子代理。

## 2. 复现命令

在本地工作树同步到远端独立目录，并首次复制 `Cargo.lock`（`scripts/remote.sh` 默认
排除 `Cargo.lock`）：

```sh
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 \
  bash scripts/remote.sh 'source scripts/lib/env.sh && cargo build -p sentinel --bin sentinel'
scp -q Cargo.lock sentinel-dev:/home/debian/work/sentinel-p4-s8/Cargo.lock

# 缩短版稳定性演练（本次实际执行的参数）
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 bash scripts/remote.sh \
  'SOAK_CH_PASSWORD=<ch-dev-password> \
   SOAK_DURATION_SECONDS=600 SOAK_RATE=50 \
   SOAK_SAMPLE_INTERVAL_SECONDS=10 SOAK_CH_COUNT_INTERVAL_SECONDS=60 \
   SOAK_DRAIN_TIMEOUT_SECONDS=120 \
   bash scripts/soak.sh'

# PLAN 24h 目标（脚本默认 SOAK_DURATION_SECONDS=86400；当前会话未跑满）
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 bash scripts/remote.sh \
  'SOAK_CH_PASSWORD=<ch-dev-password> bash scripts/soak.sh'

# 合成 EVE 容量 smoke（默认 100/500/1000/2500 events/s × 15s）
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 bash scripts/remote.sh \
  'SOAK_CH_PASSWORD=<ch-dev-password> bash scripts/perf-smoke.sh'

# 离线自检、本地静态检查（不执行测试逻辑的脚本路径）
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 bash scripts/remote.sh \
  'bash scripts/soak.sh --self-test && bash scripts/perf-smoke.sh --self-test'
bash -n scripts/soak.sh scripts/perf-smoke.sh
python3 -m py_compile scripts/lib/soak_load.py

# B1 收尾短跑验证（2026-12-17 实际执行）
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 bash scripts/remote.sh \
  'SOAK_CH_PASSWORD=<ch-dev-password> \
   SOAK_DURATION_SECONDS=30 SOAK_RATE=10 SOAK_SAMPLE_INTERVAL_SECONDS=1 \
   SOAK_CH_COUNT_INTERVAL_SECONDS=10 SOAK_DRAIN_TIMEOUT_SECONDS=30 \
   bash scripts/soak.sh'
REMOTE_DIR=/home/debian/work/sentinel-p4-s8 bash scripts/remote.sh \
  'SOAK_CH_PASSWORD=<ch-dev-password> \
   PERF_RATES="100 500" PERF_STEP_SECONDS=5 PERF_SAMPLE_INTERVAL_SECONDS=1 \
   PERF_DRAIN_TIMEOUT_SECONDS=30 \
   bash scripts/perf-smoke.sh'
```

常用环境变量（`scripts/soak.sh --help` 有完整列表；脚本会校验类型和范围）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `SOAK_DURATION_SECONDS` | `86400` | 目标持续时间秒；演练可设 600 |
| `SOAK_RATE` | `50` | 目标合成事件速率 events/s |
| `SOAK_BATCH_INTERVAL_SECONDS` | `0.2` | 注入器节拍间隔（有限正数 >0）；完成容差按 `ceil(rate*interval)`、时长上界按 `max(0.5,2*interval)` 计算 |
| `SOAK_SEND_TIMEOUT_SECONDS` | `30` | 单次 `sendall` 最大阻塞秒数（有限正数 >0）；超时记 error/`completed=false` |
| `SOAK_MIX` | `alert:10,flow:40,dns:20,tls:12,http:12,stats:6` | 事件类型权重 |
| `SOAK_SAMPLE_INTERVAL_SECONDS` | `30` | 采样间隔秒；有限正数（>0，允许小数）；600s 演练用 10s、短跑用 1s |
| `SOAK_CH_COUNT_INTERVAL_SECONDS` | `60` | 运行中 ClickHouse 计数快照间隔；有限正数（>0） |
| `SOAK_DRAIN_TIMEOUT_SECONDS` | `120` | 结束等待 drain/计数一致超时，只接受正整数 |
| `SOAK_WARMUP_SECONDS` | 自动 `min(max(10%×时长,30),300)` | 内存趋势剔除预热段，须 >= 0 |
| `SOAK_MEM_SLOPE_LIMIT_MB_PER_HOUR` | `32` | 线性回归斜率阈值 |
| `SOAK_MEM_GROWTH_LIMIT_MB` | `16` | 预热后 RSS 总增长阈值（斜率条件配套） |
| `SOAK_MEM_TOTAL_GROWTH_LIMIT_MB` | `64` | 预热后 RSS 绝对增长上限（独立于斜率） |
| `SOAK_BIN` / `SENTINEL_BIN` | `target/debug/sentinel` | Sentinel 二进制 |
| `SOAK_CH_URL` / `SOAK_CH_USER` / `SOAK_CH_PASSWORD` | `http://127.0.0.1:8123` / `default` / 空 | 也接受 `SENTINEL_TEST_CLICKHOUSE_*` 别名；URL 拒绝 userinfo 和空白/控制字符，用户名/密码/token 拒绝 `\n`/`\r` |
| `SOAK_DB_PREFIX` | `sentinel_p4_soak` | 仅接受此字面量；其他值退出 2 且不 DROP |
| `SOAK_TMP_BASE` | `/tmp/opencode` | 临时目录父目录 |
| `SOAK_REPORT_DIR` | `target/soak` | 报告副本输出目录 |

`perf-smoke.sh` 额外支持 `PERF_RATES`（默认 `100 500 1000 2500`）、
`PERF_STEP_SECONDS`（默认 `15`）、`PERF_MIX`、`PERF_BATCH_INTERVAL_SECONDS`
（默认 `0.2`）、`PERF_SAMPLE_INTERVAL_SECONDS`（默认 `2`）、
`PERF_DRAIN_TIMEOUT_SECONDS`（默认 `30`，正整数）、`PERF_SEND_TIMEOUT_SECONDS`
（默认 `10`）；步长、批间隔、采样间隔、send timeout 和每档速率要求有限正数（>0），
每档 `duration > batch_interval` 且 `min_expected_events > 0`，否则退出 2。

## 3. 实测环境与参数

- 主机：`sentinel-dev`（`CodeServer`），用户 `debian`（非 root），Linux
  `6.12.100+deb13-cloud-amd64`，4 vCPU（Intel i7-9700），约 8 GiB RAM。
- ClickHouse：已有 `ch-dev` 容器 `clickhouse/clickhouse-server:26.8`（实测
  `26.8.36.3`），与 Sentinel 同机；测试使用独立数据库 `sentinel_p4_soak_*`，
  结束后 drop 并查询 `system.databases` 确认。
- 二进制：由本 worktree（分支 `p4-hardening`，含并行切片未提交改动）在 2026-12-16
  重新以 `cargo build -p sentinel --bin sentinel` 构建的 **debug** 二进制
  `target/debug/sentinel`，版本 `sentinel 0.1.0`，sha256
  `8ea397baec10f83611a94b3659ecf6e5dfda09f6dad4e675e6488c45de3c5882`。
- Python 3.13.5，curl 8.14.1。
- 配置：`pcap.enabled=false`、`rules.enabled=false`、`geoip.enabled=false`、
  `auth.require_auth=true`、`ingest.queue_capacity=8192`、
  `storage.clickhouse.flush_interval_ms=1000`、`flush_max_rows=10000`、
  spool 默认上限 2 GiB / 20000 文件。
- 实测参数（缩短版 soak）：`SOAK_DURATION_SECONDS=600`、`SOAK_RATE=50`、
  `SOAK_BATCH_INTERVAL_SECONDS=0.2`、`SOAK_SEND_TIMEOUT_SECONDS=30`、
  `SOAK_MIX=alert:10,flow:40,dns:20,tls:12,http:12,stats:6`、
  采样间隔 10s、CH 计数间隔 60s、drain 超时 120s、预热 60s。

## 4. 实测结果（10 分钟缩短版，非 24 小时）

2026-12-16（修复 B1–B4 后）实际执行上述 600s 演练，退出码 0，结果 **PASS**。本次是
10 分钟缩短版：PLAN §12.6 的 24h（86400s）目标**未在当前会话跑满**。

**版本说明**：以下 600s 数字来自 2026-12-16 早先的完整缩短版运行；其后 Saturn 复审
追加的 B1 边界补齐（loader 时长上界/`sendall` overrun/零事件拒绝、perf
`duration_ok`/逐样本 `sensor_data_healthy`/post 必填、cleanup 失败与标签语义、
userinfo/换行凭据拒绝）**没有重跑 600s**，而是在 2026-12-17 通过 `--self-test` 与
30s soak / 2×5s perf 短跑验证（见 §4.1、§5.1）。原 600s/4 档报告副本已归档在本地
`target/soak/previous-2026-12-16-1605/`；当前 `target/soak/soak-report.json` 与
`perf-smoke-report.json` 是 2026-12-17 的短跑报告（gitignored）。

- 实际发送：`29990` 条 / 600.00s，目标 50 ev/s、实测 achieved `49.98 ev/s`；
  `target_events=30000`、`tolerance_events=ceil(50*0.2)=10`、
  `min_expected_events=29990`、`shortfall_events=10`，`achieved_rate_ok=true`
  （固定 600s 窗口最后一个未到点节拍不补发，欠发正好一个 tick，无阻塞欠发）。
  分类：`alert=2999, flow=11996, dns=5998, tls=3599, http=3599, stats=1799`；
  EVE payload 18,262,803 字节；发送阻塞最大 6.621ms（未见持续 socket 缓冲压力）。
- 时间戳模式 `wall_clock_batch_microseconds`；`eve_lag_ms` 60 个样本 avg=0.8ms、
  max=5.0ms、min=0.0ms、last=1ms（无随时间增长的压缩延迟）。
- API 最终 `/api/v1/sensor`：`events_total=29990`、`alerts_total=2999`、
  `flows_total=11996`、`stats_total=1799`、`parse_errors=0`、
  `truncated_lines=0`、`dropped_under_pressure=0`、`spooled_batches=0`、
  `replayed_batches=0`、`queue_depth=0`；61/61 个采样 `/api/v1/health` 返回
  200 `ok`/`schema_ready=true`，`/api/v1/sensor` 返回 200 且
  `clickhouse_healthy=true`、`storage_clickhouse=ok`、`storage_schema_ready=true`；
  本次 health 延迟最大 49.388ms、sensor 延迟最大 59.272ms（含共享主机抖动）。
- spool：全程 0 文件/0 字节，`spool_corrupt_files=0`、`spool_write_failures=0`；
  停机后 spool 目录 0 文件/0 字节/0 个 `.bad`；queue 峰值 0/8192。
- ClickHouse 逐表计数（与发送数完全一致，0 丢失、0 重复）：

| 表 | 行数 | 唯一数 | 期望 |
|---|---:|---:|---:|
| alerts | 2999 | alert_id=2999, flow_id=2999 | 2999 |
| flows | 11996 | flow_id=11996 | 11996 |
| dns | 5998 | flow_id=5998, query=5998 | 5998 |
| tls | 3599 | flow_id=3599, sni=3599 | 3599 |
| http | 3599 | flow_id=3599, url=3599 | 3599 |
| sensor_stats | 1799 | ts=1799 | 1799 |
| **合计** | **29990** | | **29990** |

- 周期计数快照（来自报告 `ch_counts`）：61.0s 时 alerts=298、flows=1192、
  dns=596、tls=358、http=357、sensor_stats=179；303.2s 时 alerts=1508、
  flows=6032、dns=3016、tls=1810、http=1809、sensor_stats=905；545.4s 时
  alerts=2718、flows=10872、dns=5436、tls=3262、http=3261、sensor_stats=1631；
  606.0s 时 2999/11996/5998/3599/3599/1799。入库随发送持续增长，没有停写或积压。
- drain：0.087s 内 queue/spool/逐表计数收敛；SIGTERM 优雅停止
  （`serve_stop_mode=term`，`serve_stopped_gracefully` PASS）；停机后 SQLite
  `PRAGMA integrity_check=ok`。
- 内存（`VmRSS`/`VmHWM`，单位 MB）：总览 start=43.04、end=46.32、min=43.04、
  max=46.32、VmHWM=46.32；剔除 60s 预热后 55 个样本 start=45.50、end=46.32、
  总增长 0.824 MB、线性斜率 5.1039 MB/h（0.08506 MB/min）、R²=0.857、
  monotonic_fraction=1.0；未触发泄漏判据，`leak_suspect=false`。
- 资源：Sentinel CPU 平均 1.37%（单核百分比口径）、最大 2.53%，600s 累计
  8.33 CPU 秒；线程 11（start/end/max 均 11）；queue_depth 峰值 0/8192；spool 峰值 0。
- cleanup：退出时 `db_dropped=true`、`db_drop_verified=true`、`work_removed=true`、
  `cleanup_failed=false`；报告 `cleanup` 字段与摘要追加行记录同样的结果。该 600s
  报告生成于 cleanup 标签修正之前，使用旧标签 `loader_stopped=not_started`/
  `sentinel_stopped=already_stopped`；新标签语义见 §6.8，2026-12-17 短跑报告已使用
  新标签（`not_running_at_cleanup`/`stopped_by_main:term`）。
- 一次历史观察：此前一轮 600s 演练恰逢共享主机负载尖峰（load average 曾 2–4），
  53 个样本中有 2 个 `/api/v1/health` 因 2s ClickHouse 探针预算超时返回 503
  `degraded`（同时 `/sensor` 为 200、`clickhouse_healthy=true`，数据与计数
  0 丢失），采样间隔也被宿主卡顿拉长。脚本将“孤立瞬时 health 超时且 `/sensor`
  HTTP/clickhouse_healthy/storage_clickhouse=ok/storage_schema_ready=true 均健康”
  记为 warning（容差：≤10% 样本、连续 <3、最终样本必须 ok；任一不满足直接 FAIL），
  本次干净运行 0/61 次异常作为上述 PASS 证据。生产上 `/api/v1/health` 的 2s
  探针预算在共享/高负载主机可能瞬时抖动，排障应结合 `/api/v1/sensor` 与数据计数。

### 4.1 B1 收尾短跑验证（2026-12-17，30s）

按 §2 的短跑命令执行 `SOAK_DURATION_SECONDS=30 SOAK_RATE=10
SOAK_SAMPLE_INTERVAL_SECONDS=1 SOAK_CH_COUNT_INTERVAL_SECONDS=10
SOAK_DRAIN_TIMEOUT_SECONDS=30`（其余默认，同一 debug 二进制 sha256
`8ea397…5882`，预热自动取 30s），退出码 0，结果 **PASS**。这是修改后代码的正常路径
验证，不是 600s 重跑。

- 发送：`298` 条 / `30.00s`，achieved `9.93 ev/s`；`target_events=300`、
  `tolerance=ceil(10*0.2)=2`、`min_expected=298`、`shortfall=2`；
  `loader_completed=true`、`duration_ok=true`、`achieved_rate_ok=true`、
  `overrun_seconds=0.0`、`max_overrun_seconds=0.5`（时长上界 30.5s）。
  分类 `alert=30, flow=119, dns=59, tls=36, http=36, stats=18`；payload 181,176
  字节；`send_block_max_ms=0.064`；`batches=149`。
- `eve_lag_ms`：28 个样本 avg/max/min/last 均为 0.0ms。
- API/健康：29 个样本 `/api/v1/health` 0/29 非 200（允许 ≤2），连续异常 0，最终
  ok/schema_ready=true，`health_data_path_unhealthy_samples=0`；所有样本
  `/api/v1/sensor` 为 200 且 `clickhouse_healthy=true`、`storage_clickhouse=ok`、
  `storage_schema_ready=true`（`clickhouse_unhealthy_samples=0`）。最终
  `events_total=298`、`alerts_total=30`、`flows_total=119`、`stats_total=18`，
  各错误/丢弃/丢弃 spool/spool 写入失败/损坏计数均为 0，`spooled_batches=0`、
  `queue_depth=0`。
- ClickHouse 计数：合计 298 行，逐表行数和唯一数与发送数完全一致
  （alerts 30/30/30、flows 119/119、dns 59/59/59、tls 36/36/36、http 36/36/36、
  sensor_stats 18/18），`mismatches=[]`。
- spool/drain/停机：全程 API spool 峰值 0 文件/0 字节；停机后 spool 目录
  0/0/0；drain `1.143s`；`serve_stop_mode=term`；SQLite
  `PRAGMA integrity_check=ok`。
- 资源/内存：`VmRSS` start 42.91、end 45.5、max 45.5 MB，VmHWM 45.5 MB；
  预热 30s 后仅 1 个样本，`insufficient_samples=true` 只记短跑 warning
  （<180s 不判泄漏）；CPU 平均 1.49% / 最大 2.81%（累计 0.47 CPU 秒）；线程 11；
  queue/spool 峰值 0。
- cleanup：`db_dropped=true`、`db_drop_verified=true`、`work_removed=true`、
  `loader_stopped=not_running_at_cleanup`、`sentinel_stopped=stopped_by_main:term`、
  `cleanup_failed=false`；报告 `cleanup` 字段与摘要追加行一致。

## 5. 容量 smoke 实测结果

2026-12-16（修复后、同一 debug 二进制，早于本轮 B1 边界/健康规则补齐；2026-12-17
短跑验证见 §5.1）实际执行默认容量 smoke（4 档 × 15s = 60s 注入），退出码 0，结果
**PASS**；当时报告副本在 `target/soak/perf-smoke-report.json` 与
`perf-smoke-summary.txt`（已归档到 `target/soak/previous-2026-12-16-1605/`）。四档
全部干净，未触发饱和/降档：

| 目标 ev/s | 实测 achieved ev/s | 达标下界 ev/s | 发送数 | CH 入库行数（alerts/flows） | drain s | health p95 ms | sensor p95 ms | CH count 查询 p95 ms | RSS 峰值 MB | CPU 平均/最大 % | 结果 |
|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---|
| 100 | 98.67 | 98.67 | 1480 | 1480（148/592） | 0.076 | 5.770 | 14.366 | 147.268¹ | 45.64 | 1.95/2.40 | clean |
| 500 | 493.33 | 493.33 | 7400 | 7400（740/2960） | 0.077 | 8.984 | 14.384 | 2.058 | 47.91 | 5.20/6.70 | clean |
| 1000 | 986.67 | 986.67 | 14800 | 14800（1480/5920） | 0.080 | 6.086 | 15.579 | 1.887 | 49.66 | 9.38/11.49 | clean |
| 2500 | 2466.67 | 2466.67 | 37000 | 37000（3700/14800） | 0.092 | 26.358 | 15.404 | 1.810 | 54.86 | 21.54/26.08 | clean |

¹ 第一档含冷启动/首查（`SELECT 1` p95 156.495ms、count p95 147.268ms），后续档
回到 ~1.6–2.6ms。

- 四档合计发送 60,680 条、ClickHouse 入库 60,680 行（alerts 6068、flows 24272），
  每档 `achieved_ok=true`、`health_ok=true`、`counts_match=true`、
  `parse_errors=0`、`truncated_lines=0`、`dropped_under_pressure=0`、
  `spool_dropped_non_alert=0`、`spool_write_failures=0`、`spool_corrupt_files=0`，
  queue/spool 峰值均 0，SQLite `PRAGMA integrity_check=ok`、spool 空、优雅停止。
- 报告摘要字段含义：`sustainable_synthetic_events_per_s=2466.67` 是干净档的**实测
  achieved 速率**；`sustainable_target_rate_events_per_s=2500`；
  `highest_tested_target_rate_events_per_s=2500`；
  `highest_achieved_rate_events_per_s=2466.67`；`saturated=false`。
- 另做了一次 5s/档的升档探针（独立报告目录 `target/soak/limit-probe/`）：
  5000 ev/s 档实测 4800.0 ev/s（目标 25000、下界 24000、实发 24000 条，
  alerts 2400/flows 9600，CPU 平均 40.30%/最大 48.45%，RSS 峰值 60.39 MB，
  drain 0.645s），10000 ev/s 档实测 9600.0 ev/s（目标 50000、下界 48000、实发
  48000 条，alerts 4800/flows 19200，CPU 平均 82.73%/最大 100.0%，RSS 峰值
  69.56 MB，queue 峰值 1，drain 0.078s）；两档均 clean、0 drop/0 parse error、
  0 丢失。**仍未探到饱和上限**：默认 60s 测试最高 2500 target / 2466.67 achieved
  干净，扩展探针最高 10000 target / 9600 achieved 干净；更高速率与更长时间未测，
  不宣称上限。
- 速率容差说明：注入器在每档固定时长末尾最多少发一个节拍
  `ceil(rate*0.2)`，所以 15s 档 achieved 比 target 低约 1.33%（例如 2500→2466.67），
  5s 档低约 4%（10000→9600），600s soak 仅低约 0.033%（50→49.98）；低于
  `target_events - ceil(rate*batch_interval)` 或时长越界会归为 capacity 类不达标
  （不算 clean、停止升档、不计入可持续速率）。
- **300 Mbps 线速未验证**：上述数字是“合成 EVE 事件/秒”，不是网络 Mbps，也不是
  真实 Suricata 解码/检测/SPAN。作为量级对照，600s soak 共发送 EVE payload
  18.26 MB，约 0.24 Mbps，与 300 Mbps 线速相差多个量级；`perf-smoke` 不能替代
  PLAN §8.1 的 300 Mbps 验证。

### 5.1 B1 收尾短跑验证（2026-12-17，100/500 × 5s）

按 §2 的短跑命令执行 `PERF_RATES="100 500" PERF_STEP_SECONDS=5
PERF_SAMPLE_INTERVAL_SECONDS=1 PERF_DRAIN_TIMEOUT_SECONDS=30`（其余默认，同一
debug 二进制），退出码 0，结果 **PASS**；当前报告副本 `target/soak/
perf-smoke-report.json` 与 `perf-smoke-summary.txt` 即本次结果。两档均 clean，
`clean_steps=[0,1]`、`sustainable_synthetic_events_per_s=480.0`、
`sustainable_target_rate_events_per_s=500.0`、`saturated=false`。

| 目标 ev/s | achieved / 下界 ev/s | 发送数 | 目标/下界事件 | duration_ok / achieved_ok | overrun / max s | CH 入库行数（alerts/flows） | drain s | health p95 / sensor p95 / CH count p95 ms | RSS 峰值 MB | CPU 平均/最大 % | 结果 |
|---:|---|---:|---|---|---|---:|---:|---|---:|---:|---|
| 100 | 96.0 / 96.0 | 480 | 500 / 480 | true / true | 0.0 / 0.5 | 480（48/192） | 0.643 | 7.195 / 8.961 / 19.161 | 45.09 | 2.37/2.77 | clean |
| 500 | 480.0 / 480.0 | 2400 | 2500 / 2400 | true / true | 0.0 / 0.5 | 2400（240/960） | 0.642 | 5.098 / 11.973 / 1.863 | 46.25 | 5.58/6.45 | clean |

- 两档逐表行数和唯一数增量与发送数完全一致，`parse_errors=0`、
  `truncated_lines=0`、`dropped_under_pressure=0`、`spool_dropped_non_alert=0`、
  `spool_write_failures=0`、`spool_corrupt_files=0`，queue/spool 峰值 0；每档 6 个
  样本的 `/api/v1/health` 0 异常、`/api/v1/sensor` 数据面全部健康
  （`sensor_unhealthy_samples=0`、`data_path_unhealthy_samples=0`）。
- 发送时长均为 5.0s（目标 5.0s，上界 5.5s）；5s 固定窗口末端少发一个节拍，
  100 ev/s 档 shortfall=20、500 ev/s 档 shortfall=100，仍恰好达到
  `min_expected_events`（480/2400）。`loader_rc=0`、`loader_completed=true`。
- post/停机：SQLite `PRAGMA integrity_check=ok`、停机后 spool 0/0/0、
  `serve_stop_mode=term`；cleanup 行 `db_dropped=true`、
  `db_drop_verified=true`、`work_removed=true`、
  `loader_stopped=not_running_at_cleanup`、`sentinel_stopped=stopped_by_main:term`、
  `cleanup_failed=false`。

## 6. PASS 判据与内存趋势算法

`soak.sh` 的 PASS 要求以下检查全部通过（报告 JSON 的 `checks` 数组逐项给出证据）：

1. **注入完整与速率下界**：`loader_rc=0`、`completed=true`、无 error/interrupted；
   `achieved_rate_lower_bound` 检查 `sent_total >= target_events -
   ceil(rate*batch_interval)` 且发送时长落在 `[target - 0.05s, target +
   max(0.5s, 2*batch_interval)]`；报告分别给出 `target_rate_events_per_s`、
   `achieved_rate_events_per_s`、`min_expected_events`、`shortfall_events`、
   `duration_ok`、`overrun_seconds`、`max_overrun_seconds`、`achieved_rate_ok`。
   欠发/阻塞超时由 loader 标为 `completed=false` + error 并返回非零，不作为完成；
   `sendall` 阻塞使总时长超过上界同样记 `completed=false` + `send overrun` +
   `elapsed_ok=false`；零事件/零下界配置在启动前退出 2；采样期间 Sentinel 进程
   始终存活。
2. **health 健康（带容差）**：`/api/v1/sensor` 每个运行期样本必须 HTTP 200 且
   `clickhouse_healthy=true`、`storage_clickhouse="ok"`、
   `storage_schema_ready=true`。`/api/v1/health` 允许孤立瞬时非 200，但必须同时满足：
   非 200 样本数 <= `max(1, floor(样本数/10))`（≤10%）、连续非 200 最多 2 个
   （<3）、最终样本必须 HTTP 200 `ok` 且 `schema_ready=true`，并且每个非 200 样本
   的 `/sensor` 必须满足上一句的全部健康条件（`health_data_path_unhealthy_samples=0`）。
   任一不满足即 FAIL；只有 health 检查总体通过且存在容差内瞬时样本时才写“瞬时探针
   超时”warning，避免在 health FAIL 时误报“数据面健康”。容差理由：本次开发机与
   其他切片共享，2s ClickHouse 探针预算会在宿主负载尖峰下抖动，而数据面可由
   `/sensor` 与逐表计数直接验证。
3. **计数/丢弃**：最终 `/api/v1/sensor` 的 `parse_errors`、`truncated_lines`、
   `dropped_under_pressure`、`spool_dropped_non_alert`、`spool_write_failures`、
   `spool_corrupt_files`、`rejected_peers` 均为 0；`events_total`、`alerts_total`、
   `flows_total`、`stats_total` 与注入器发送计数一致。
4. **ClickHouse 不丢不重**：`alerts` 行数、`uniqExact(flow_id)`、
   `uniqExact(alert_id)` 等于发送 alert 数；`flows/dns/tls/http` 行数与
   `uniqExact(flow_id)` 等于各自发送数，`dns.query`/`tls.sni`/`http.url` 唯一数也
   等于发送数；`sensor_stats` 行数与 `uniqExact(ts)` 等于 stats 发送数。
5. **drain 与 spool**：drain 在超时内完成；最终样本与停机后 spool 目录
   `files=0`、`bytes=0`、`bad_files=0`，`queue_depth=0`。
6. **优雅停止**：`serve_stopped_gracefully` 要求 `post.serve_stop_mode == "term"`；
   进程被 SIGKILL 或未按预期停止即 FAIL。
7. **SQLite 完整性**：停机后 `PRAGMA integrity_check` 为 `ok`。
8. **清理成功**：退出 trap 停止 loader/serve，校验并 DROP 测试库（再查
   `system.databases` 确认消失），删除临时目录，并把结果写入报告 `cleanup` 字段和
   摘要 cleanup 行；`db_dropped/db_drop_verified/work_removed/cleanup_failed` 任一
   失败都会把报告改为 `result: FAIL`、追加 failure 并以非零退出（不会出现 PASS
   但 cleanup 失败仍返回 0）。摘要更新失败本身也计入 `cleanup_failed` 并返回非零。
   摘要数据库行不再预先声称“已 drop”，以实际 cleanup 记录为准。停止标签语义：
   `not_running_at_cleanup` 表示 cleanup 时进程已不在运行（正常结束/主流程已停），
   `stopped_by_main:<term|kill|none>` 表示主流程停止，`stopped_by_cleanup:<mode>`
   表示由退出 trap 停止；perf 正常路径的标签同样是
   `loader_stopped=not_running_at_cleanup`、`sentinel_stopped=stopped_by_main:term`。
9. **内存趋势**：见下。

内存趋势算法：以发送开始为时间零点，剔除 `warmup` 预热段样本后，对 `VmRSS`（MB）
关于时间（小时）做最小二乘线性回归，输出全部样本的 start/end/min/max、`VmHWM`
峰值，以及预热后样本的 start/end、斜率 `slope_mb_per_hour`、增长 `growth_mb`、
线性拟合 R²、非递减比例 `monotonic_fraction`（增量 >= -0.25 MiB 视为非下降）。
判定为 `leak_suspect`（FAIL）的条件是：

```text
monotonic_fraction >= 0.6
and ( (slope_mb_per_hour > 32 and growth_mb > 16) or growth_mb > 64 )
```

阈值可用环境变量覆盖（`SOAK_MEM_SLOPE_LIMIT_MB_PER_HOUR`、
`SOAK_MEM_GROWTH_LIMIT_MB`、`SOAK_MEM_TOTAL_GROWTH_LIMIT_MB`）。这样同时约束
“每小时趋势”和“绝对增长”：如果只看斜率，31 MB/h 在 24h 可累计约 744 MB 而不触发
斜率阈值；加入 64 MB 绝对增长上限后，长跑中 slope<=32 MB/h 但总增长超过 64 MB
也会触发 FAIL。反过来，短跑中斜率略高但增长只有几 MB（预热/缓存台阶）不会触发。
阈值是工程启发式，不是统计显著性检验，也不证明无泄漏。样本数量要求：运行时长
>=180s 时预热后样本必须 >=3 个，否则 `memory_trend_ok` FAIL（`required_samples_missing`）；
<180s 的缩短演练样本不足只给 warning，不据此判泄漏。

`perf-smoke.sh` 的每档 clean 还要求：`duration_ok`（时长上界同 soak）、
actual achieved 达到下界、`loader_completed=true`、health 判定通过（与 soak 相同的
≤10%/连续<3/最终 ok 规则，且**每个样本**都执行 `sensor_data_healthy`：HTTP 200、
`clickhouse_healthy=true`、`storage_clickhouse=ok`、`storage_schema_ready=true`，
失败计入 correctness failure）、逐表行数与唯一数增量等于本档发送数、
drop/parse/truncated/spool/queue 正常、无 `clickhouse` 异常、Sentinel 存活；首次
非 clean 档（容量类目标/时长不达标）停止升档并记录 `saturated=true`；只有干净档的
实测 achieved 最大值写入 `sustainable_synthetic_events_per_s`。finalize 还拒绝：
`step.clean` 但 `sent_total<=0` 或 achieved<=0、可持续速率为非正、缺少 `post.json`
（post/优雅停止/SQLite/spool 校验必填）、任意 correctness step 或 harness 失败；
无干净档时 FAIL。

## 7. 资源与内存分析

- **内存**：600s soak 期间进程 RSS 在 43.04–46.32 MB 之间，VmHWM 峰值 46.32 MB；
  预热后 55 个样本的线性斜率 5.10 MB/h、总增长 0.82 MB，R²=0.857。按表面数字线性
  外推 24h 约 122 MB，但这只是外推而非验证；本窗口未触发泄漏判据（斜率 32 MB/h、
  增长 16 MB、绝对增长 64 MB 均未触及），不能排除更慢泄漏或长期 allocator 碎片。
  线程数稳定 11（无持续增长），队列峰值 0、spool 峰值 0，说明 50 ev/s 远低于该环境
  处理能力。
- **CPU/容量**：soak 50 ev/s 时 Sentinel 仅用约 1.37% 单核 CPU（最大 2.53%，
  8.33 CPU 秒/600s）；perf-smoke 升档时 CPU 随速率增长：100 ev/s 1.95% →
  2500 ev/s 21.54% → 5000 ev/s 40.30% → 10000 ev/s 82.73%（最大 100.0%）。
  RSS 峰值从 45.64 MB 升到 69.56 MB（含每档新建连接/缓存），queue/spool 在默认档
  始终为 0，10000 ev/s 探针 queue 峰值 1 且正常 drain，未观察到丢数据；但 10000 ev/s
  仅维持 5s 且 debug 二进制约占满单核，不能据此推断长期上限或 release 性能。
- **延迟**：默认 perf-smoke 各档 `/api/v1/health` p95 5.77–26.36ms、
  `/api/v1/sensor` p95 14.37–15.58ms、ClickHouse count 查询 p95 1.81–2.06ms
  （第一档含冷启动/首查异常值 147.27ms）；drain 0.076–0.092s。升档探针
  10000 ev/s 时 sensor p95 15.40ms、CH count p95 2.81ms、drain 0.078s，仍远低于
  `operation_timeout_ms=10000`。soak 600s 期间 API health 最大 49.39ms、sensor
  最大 59.27ms，`eve_lag_ms` 平均 0.8ms/最大 5ms。
- **稳定性观察**：共享主机负载尖峰能在不影响数据完整性的前提下触发
  `/api/v1/health` 的 2s 探针超时（见 §4），而 `/api/v1/sensor`（含
  clickhouse_healthy/storage/schema）与 ClickHouse 写入仍健康；噪声来源是宿主
  CPU/IO 争用，不是 Sentinel 自身泄漏或丢数据。生产容量评估应在隔离的目标规格
  主机上进行。

## 8. 未完成项与后续 P5 建议

- **PLAN 24 小时稳定性未在本次会话跑满**：脚本默认 `SOAK_DURATION_SECONDS=86400`，
  本次实测仅执行 600s 缩短版（2026-12-16，见 §4）与 30s 收尾短跑（2026-12-17，见
  §4.1）。P5 需在目标硬件/发布二进制上运行完整 86400s 并保留 `soak-report.json`；
  建议确认磁盘/CH 保留/清理策略与 24h 期间日志轮转。
- **300 Mbps 线速容量未验证**：环境无真实 SPAN/镜像端口，`perf-smoke.sh` 只测
  合成 EVE 事件速率，不等价于 300 Mbps 流量、Suricata 解码/规则匹配和 PCAP ring
  压力。P5 需在带 SPAN/TAP 和真实 Suricata 8 的测试环境按 PLAN §8.1 验证 300 Mbps；
  同时记录 `kernel_drops`、Suricata stats 与 ClickHouse 写入延迟。
- **发布二进制性能**：本次是 debug 构建，事件吞吐/延迟数字不代表 release 性能；
  P5 发布前用 release 二进制重跑 `soak.sh` 与 `perf-smoke.sh`。
- **持续写入长期趋势**：10 分钟窗口无法覆盖 ClickHouse merge/compaction、SQLite
  WAL checkpoint、spool 累积和长时间内存碎片；24h 运行是必须项，并建议结合
  `SOAK_MEM_TOTAL_GROWTH_LIMIT_MB`/斜率阈值调整和更长采样窗口评估。
- **合成 EVE 的边界**：`soak_load.py` 直接写 EVE UNIX socket，不经过 Suricata
  解析/检测，也不模拟 Suricata 在 EVE socket 阻塞时的自身丢事件行为（Sentinel 无法
  计数这类丢失，见 CONTEXT P2）；P5 真实链路验证时需结合 Suricata 自身日志/stats。
- **环境同机**：Sentinel、`ch-dev` ClickHouse 与 Python 注入器共享 4 vCPU/8 GiB
  主机，CH 非 PLAN 的 8C/16G 目标；测试结果只代表该开发环境。P5 建议在独立/目标
  规格主机复测。
- **PCAP 提取/规则/GeoIP 未启用**：本次 soak 为聚焦 EVE→CH 与 spool 稳定性关闭了
  `pcap.enabled`、`rules.enabled`、`geoip.enabled`，不验证 PCAP 提取预算/磁盘水位
  与规则更新并存时的长期稳定性；故障演练（`docs/FAULT_DRILLS.md`）覆盖了这些
  故障路径。

## 9. 限制

- 合成 EVE 事件速率不是网络吞吐，也不是 300 Mbps 线速/真实 Suricata 解码与 SPAN；
  300 Mbps 与真实 SPAN 均未验证。
- debug 二进制构建；不构成 release 容量声明。
- 短时（600s 历史实测、30s 收尾短跑）稳定性运行不能证明 24h 无泄漏/无退化。
- 内存阈值是工程启发式（单调比例 + 逐小时斜率 + 总增长 + 绝对增长上限），不是
  统计显著性保证；慢泄漏/周期性分配需要更长窗口和多轮运行；样本不足 >=180s 会
  FAIL，但短跑只给 warning。
- 单机同机 ClickHouse；未模拟 CH 重负载、磁盘满、网络延迟等外部压力（这些由故障
  演练覆盖）。
- 时间戳使用墙钟批次微秒（每批最多批大小微秒的批内偏移），不是逐事件真实
  Suricata 时间；`eve_lag_ms` 只在本机低延迟 EVE 注入下有意义。
- 报告/日志不含 ClickHouse 密码、admin 口令或 Bearer token；凭据只在退出清理前
  存在 0600 临时文件并被删除；`/proc` 检查覆盖 serve 与 loader 进程。
- 清理失败会使报告/退出码失败；但极端情况下（脚本被 SIGKILL）trap 无法运行，
  可能残留临时目录/测试库，需要运维按 `sentinel_p4_soak_*` 前缀和
  `/tmp/opencode/sentinel-p4-*` 目录清理。

## 10. 清理确认

2026-12-17 B1 收尾短跑（30s soak、100/500×5s perf smoke、`--self-test`）以及
2026-12-16 的 600s/default 4 档/升档探针结束后，在 `sentinel-dev` 上检查：

- `docker ps -a --format "{{.Names}} {{.Image}} {{.Ports}}"` 仅剩原有
  `ch-dev clickhouse/clickhouse-server:26.8 127.0.0.1:8123->8123/tcp, ...`；
  未创建任何临时容器（soak/perf-smoke 使用已有 `ch-dev` 的独立测试库）。
- `system.databases` 仅有 `INFORMATION_SCHEMA / default / information_schema /
  sentinel / system`，无任何 `sentinel_p4_*` 残留；主库 `sentinel` 未被触碰。
- `/tmp/opencode/sentinel-p4-soak*` 与 `/tmp/opencode/sentinel-p4-perf*` 临时
  目录均不存在；本地 `/tmp/opencode` 中本次日志/临时文件已清理；本地
  `scripts/lib/__pycache__` 已清理。
- 无残留 `sentinel serve`、`soak_load.py`、`soak.sh`、`perf-smoke.sh` 进程
  （`pgrep -af` 只匹配到检查命令自身）。
- 运行凭据 live 检查记录来自 2026-12-16 运行：sentinel/loader 的
  `/proc/<pid>/cmdline` 与环境均不含 `SOAK_CH_PASSWORD`、
  `SENTINEL_TEST_CLICKHOUSE_PASSWORD`、CH 密码、`Bearer`；工作目录 0700，
  `sentinel.toml`/`ch-curl.cfg`/`api-curl.cfg` 均 0600。2026-12-17 短跑报告/
  摘要同样不含密码/token。
- 当前 `target/soak/soak-report.json`、`soak-summary.txt`、
  `perf-smoke-report.json`、`perf-smoke-summary.txt`（远端
  `/home/debian/work/sentinel-p4-s8/target/soak/` 与本地 worktree `target/soak/`
  已同步，gitignored）是 2026-12-17 短跑报告，`cleanup` 字段均为
  `db_dropped=true`、`db_drop_verified=true`、`work_removed=true`、
  `loader_stopped=not_running_at_cleanup`、
  `sentinel_stopped=stopped_by_main:term`、`cleanup_failed=false`；摘要末尾均有
  对应 cleanup 行。2026-12-16 的 600s soak 与默认 4 档 perf-smoke 报告已归档到
  本地 `target/soak/previous-2026-12-16-1605/`（远端已被短跑报告覆盖）；升档探针
  仍在 `target/soak/limit-probe/`。权限 0600/0700 由脚本 `umask 077` 设置，不含
  密码/token。
- 未触碰系统 `sentinel` 服务、Suricata 系统进程、`ch-dev` 主库或其他子代理
  目录；远端工作目录 `sentinel-p4-s8` 为独立目录。
- 静态检查与自检：`bash -n scripts/soak.sh scripts/perf-smoke.sh`、
  `python3 -m py_compile scripts/lib/soak_load.py` 通过；远端
  `bash scripts/soak.sh --self-test` 输出 `soak_load self-test: OK`、
  `[soak] self-test: OK`，`bash scripts/perf-smoke.sh --self-test` 输出
  `soak_load self-test: OK`、`[perf-smoke] self-test: OK`（覆盖恶意前缀、非法
  库名、userinfo URL 拒绝、换行/CR 凭据拒绝、零事件 soak/perf 配置拒绝、非法
  drain timeout/warmup、阻塞与 overrun mock socket、完成阈值边界）。本轮实际只改
  `scripts/soak.sh` 的头部注释与 `docs/STABILITY.md`；`scripts/lib/soak_load.py`、
  `scripts/perf-smoke.sh` 与 `scripts/soak.sh` 的 B1 修复由前一子代理完成，本轮核对
  并实跑验证未再改其逻辑。未改 Rust/Web，未重跑 `ci.sh`；此前同一工作树的
  `ci.sh fmt clippy test web openapi` 已通过。
