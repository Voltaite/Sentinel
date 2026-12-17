# 故障演练记录（P4 S5，G4）

本文件记录 `scripts/fault-drill.sh` 的演练范围、实际执行结果、证据、降级路径与未验证项。

## 1. 范围、前置条件与方式

- 演练脚本：`scripts/fault-drill.sh`，EVE 注入/长连接客户端：`scripts/lib/fault_eve.py`。
- 支持 `--scenario NAME`、`--all`（默认无参数也串行运行全部）、`--list`。
- 每次运行创建自己的随机临时目录和随机本机端口；所有场景共享**一个**一次性
  ClickHouse 26.8 容器（随机容器名、随机密码、固定随机宿主端口），每个场景使用
  独立数据库 `sentinel_p4_fault_<tag>_<hex>`。退出时（正常结束、场景失败、Ctrl-C/
  SIGTERM）清理进程（按 `/proc/<pid>/stat` 启动时间校验，避免 PID 复用误杀）、先
  drop 名字匹配 `^sentinel_p4_fault_[a-z]+_[0-9a-f]+$` 的库，再删除临时容器、恢复
  临时目录权限并删除；`SIGKILL` 脚本自身无法运行 EXIT trap，此时需按输出
  `work_root` 和容器元数据 `ch-container-id`/容器名手工清理。
- 不触碰系统 `sentinel` 服务、Suricata 系统进程、`ch-dev` 主库 `sentinel`
  或其他子代理目录/数据库（包括并行 S8 的 `sentinel_p4_soak_*`）。
- 当前执行环境：`sentinel-dev`（用户 `debian`，非 root），`/usr/bin/suricata`
  8.0.8 RELEASE，内核支持 `unshare -r -m --propagation private` 挂载 tmpfs（不需要
  root/sudo）。主路径 `disk-full` 使用 32 MiB tmpfs 真实填到 85%/100%。

前置条件清单：

| 项 | 要求 |
|---|---|
| 二进制 | `SENTINEL_BIN` 指向可执行的 `sentinel`（默认 `target/debug/sentinel`） |
| 仓库文件 | `fixtures/eve/{alert,flow,dns,tls,http,stats}.jsonl`、`fixtures/rules/local.rules`、`scripts/lib/fault_eve.py` |
| 命令 | `docker`、`python3`、`curl`、`sqlite3`、`dd`、`df`、`stat`、`mktemp`、`timeout` |
| Docker 镜像 | 本地必须已有 `clickhouse/clickhouse-server:26.8`；脚本用 `docker image inspect` 检查并以 `--pull=never` 创建容器，不联网拉取，缺失时退出 2 |
| Suricata | `bad-rules` 使用真实 `/usr/bin/suricata`（或 PATH 中的 `suricata`）执行 `-T`；缺失时该场景失败 |
| 用户命名空间 | `disk-full` 主路径需要 `unshare -r -m --propagation private` 且能在其中 `mount -t tmpfs`；不满足时进入 DEGRADED fallback（见第 5 节） |
| 可选环境变量 | `SENTINEL_DRILL_TMP`（默认 `/tmp/opencode`）；`SENTINEL_DRILL_KEEP=1` 保留临时工作目录（容器/数据库仍会清理）；`SENTINEL_DRILL_FORCE_FALLBACK=1` 强制走 `disk-full` 降级路径用于验证 fallback |

## 2. 复现命令

```sh
REMOTE_DIR=/home/debian/work/sentinel-p4-s5 bash scripts/remote.sh 'source scripts/lib/env.sh && cargo build -p sentinel --bin sentinel'
# remote.sh 默认排除 Cargo.lock；首次同步后把本地 Cargo.lock 复制到远端目录
scp -q Cargo.lock sentinel-dev:/home/debian/work/sentinel-p4-s5/Cargo.lock

REMOTE_DIR=/home/debian/work/sentinel-p4-s5 \
  bash scripts/remote.sh 'SENTINEL_BIN=target/debug/sentinel bash scripts/fault-drill.sh --all'
```

2026-12-16（审查修复后重跑）实际执行上述命令，退出码 0；当前环境走 `unshare`
主路径，7 个场景全部 PASS：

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

另用 `SENTINEL_DRILL_FORCE_FALLBACK=1 ... --scenario disk-full` 单独验证降级路径，
输出 `=== disk-full: DEGRADED ===` 与 `fault drill: PASS (DEGRADED: disk-full)`：
验证了非可写 spool 下 `spool_write_failures=1`、进程存活无 panic、恢复权限并重启
CH 后告警最终入库 2 条且唯一；该次运行不伪造 85% 数据，明确标注降级。

超时与健壮性：

- 所有轮询等待都带超时上限；外部命令加 `timeout` 包装（`sensor status`/`rules status`
  60s、`rules update` 180s、`suricata -T` 60s、`migrate` 60s、`doctor` 30s、满盘时
  `asset add`/`config export` 20s、`disk-full` 子场景整体 360s 等）。
- `fault_eve.py` 连接/发送带超时（connect 默认 15s，`sendall` 默认 10s），`--count`
  上限 10000，`--base-flow-id` 不能为负。

## 3. 场景结果摘要

| 场景 | 注入/操作 | 预期 | 实际证据（2026-12-16 实跑） | 结果 |
|---|---|---|---|---|
| `clickhouse-down` | 临时 CH 容器运行，EVE socket 注入 15 个事件（alerts=4, flows=3, dns=2, tls=2, http=2, stats=2）→ 正常入库；`docker stop` 停 CH 后注入 9 个事件（alerts=5, flows=2, dns=1, http=1），等待 spool 精确包含全部 9 条（`alerts=5 dns=1 flows=2 http=1`）后再恢复；`docker start` 后重放并补 1 条告警 | 健康/查询降级、spool 落盘、API 503 不 panic、恢复后重放不丢不重 | 初始入库 6 表全部等于注入数；停 CH 后 `/health` 503 `{"status":"degraded",...,"clickhouse":"degraded"}`；`/sensor` 与 `sentinel sensor status` 均报 `clickhouse_unavailable`；`GET /api/v1/alerts?limit=1` 返回 503 `clickhouse is unavailable`；writer `clickhouse_healthy=false`，spool 3 文件/14805 字节（`spooled_batches=3`），恢复前 spool 逐表统计 `alerts=5 dns=1 flows=2 http=1`；恢复后 spool 清空 0 字节，`replayed_batches=3`，告警注入 10 条（4 停前 +5 停中 +1 恢复后）入库 10、`uniqExact(alert_id)=10`，flows=5 dns=3 http=3 tls=2 | PASS |
| `spool-backpressure` | 配置 `spool_max_bytes=65536`、`spool_max_files=3`、`flush_max_rows=5`；预置 1 个损坏 spool 文件；停 CH 后注入 4 批 flow（每批 5 条），前 3 批占满 3 文件，第 4 批触发满丢非告警；逐个注入 3 条告警（驱逐旧非告警文件腾位），再注入 1 条告警触发背压，再注入 2 条告警留在队列/内存 | spool 满先丢非告警并计数、告警保留不丢、背压计数、损坏文件隔离、恢复后告警全部入库且无重复 | 损坏文件隔离为 `*.bad`，`spool.corrupt_files=1` 且不影响后续；满 spool `files=3`、`spool.dropped_non_alert=5`；3 条告警落盘（spool 中 `alerts=3`，旧 flow 文件被逐出）；第 4 条告警触发 `spool.backpressure_count=1`；恢复后 `spool.files=0`、`replayed_batches=3`，告警入库 6、`uniqExact(alert_id)=6`；`spool_write_failures=0` | PASS |
| `disk-full` | `unshare -r -m --propagation private` 挂载 32 MiB tmpfs，预置 3 个 2 MiB 旧 PCAP；填到 >=85% 验证 `disk_high`/`doctor`/PCAP retention；再填到 >=85% 验证 API `disk_high`；再填到 100%（`available=0`）验证提取失败、SQLite/配置写失败、停 CH 后 spool 写失败；释放空间后 spool 恢复并重启 CH 重放 | 真实 85%/100% 行为符合 PLAN：告警/清理/计数/写失败不崩溃、恢复后继续工作、SQLite 不损坏 | `df`: `used=27856KiB/32768KiB`（85.01%）；`sensor status` 与 `/api/v1/sensor` 均含 `disk_high`（`used_percent=85.009765625`）；`doctor` 在 >=85% 时 `disk=fail`、`permissions=warn`，retention 删除最旧 1 个 2 MiB 文件后剩余 2 个、`used_percent=78.89`、`disk_high` 消失、`doctor` `disk=pass`；填满 100% 后 `used=32768/32768, available=0`；注入 1 条告警后 `pcap.extraction_failures=1`、`written_files=0`，告警仍入 ClickHouse（1 条）；`asset add` 因 SQLite `database or disk is full` 退出非零，`config export --output` 因 `No space left on device (os error 28)` 退出非零且无残留临时输出；停 CH 注入 2 条告警 `spool.write_failures=1`、`files=0`、进程不崩溃；删除 filler 后 spool 落盘 `alerts=2`、SQLite `PRAGMA integrity_check=ok`、`asset add` 恢复成功；重启 CH 后 `spool.files=0`，告警总数 3、唯一 3，`extraction_failures=1`、`write_failures=1` | PASS |
| `suricata-restart` | 模拟 Suricata EVE 客户端（`fault_eve.py hold`，持续连接发送 alert+stats）：先发 4 事件（2 alert+2 stats）→ 删除 EVE socket 文件并断开 → 验证 `eve_connected` false 且 consumer 重新监听 → 新客户端重连发 4 事件；另用空 sensor id 走 `no_events` 真实告警路径 | `eve_connected` true→false→true，重连后新告警入库、`last_event_at` 更新、socket 重建，不崩溃 | `capture.eve_connected` true（`events_total=4`，`last_event_at=2026-12-16T14:40:18.008221Z`）→ 断开+删 socket 后 false，socket 被 consumer 重建 → 重连后 true（`events_total=8`），`last_event_at=2026-12-16T14:40:18.617363Z`（较前推进）；ClickHouse alerts=4、`uniqExact=4`，sensor_stats=4；空 sensor id 的 `sensor status` 报 `no_events: no EVE events have been recorded` | PASS |
| `service-kill` | 三轮：① CH 可用时入库 alerts=3/flows=2 后 `kill -9`，重启验证数据与 SQLite 完整性，再注入 2 条；② 停 CH 注入 alerts=4/flows=2 并等待 spool 精确等于 `alerts=4 flows=2` 后 `kill -9`，CH 仍不可用时重启，恢复 CH 重放 spool，再注入 2 条；③ 长 flush 间隔（60s）配置下注入 3 条告警留在进程缓冲，`SIGTERM` 优雅退出，验证尾部落 spool、重启后回放 | 进程退出、SQLite 完好、已提交/已落 spool 不丢不重、新事件继续入库；SIGTERM 优雅 flush | ① SIGKILL exit=137，`PRAGMA integrity_check=ok`，重启后 alerts=3 unique=3 flows=2，新注入后 alerts=5 unique=5；② spool 统计 `alerts=4 flows=2`，SIGKILL exit=137 后 spool 文件完好（本次 1 文件含全部行）、SQLite `ok`，重启+恢复 CH 后 `replayed_batches≥1`、alerts=11 unique=11（5+4 spool+2 live）、flows=4、spool 清空；③ SIGTERM exit=0，尾部 spool `alerts=3`，重启后回放至 alerts=14 unique=14 | PASS |
| `bad-rules` | 真实 `/usr/bin/suricata` 8.0.8 + 本地 HTTP 规则源 + Python 模拟 Suricata 命令 socket：先合法 2 规则更新成功；再提供 Sentinel 可解析但含未知关键字 `bogus_keyword` 的候选（真实 `suricata -T` 拒绝）；再提供合法 3 规则候选并让命令 socket 拒绝 reload；最后换回合法 3 规则更新恢复 | 坏候选被 `suricata -T`/reload 拒绝、失败计数增加、`last_update.status` failed/error、`current` 指回上一 accepted 版本且仍可用、`sensor status` 报 `rule_reload_failed`、随后恢复 | 初始 `current=20261216T144042Z`、rule_sids=2；`bogus_keyword` 候选真实 `suricata -T` exit 1，更新退出非零，`current` 仍为 V1、`consecutive_failures=1`、`last_update.status=failed`、消息含 `suricata -T` 与 `unknown rule keyword`；`sensor status` alerts 含 `rule_reload_failed`，V1 `sentinel.rules` 手动 `suricata -T` exit 0；reload 被 fake socket 拒绝后 `current` 仍 V1、失败候选版本被删除（只剩 1 个版本目录）、`consecutive_failures=2`；恢复更新成功后 rule_sids=3、`last_update.status=success`、`consecutive_failures=0`、`rule_reload_failed` 消失；ClickHouse `rule_updates` 精确断言 success=2、failed/error=4（2 次失败 × source+pipeline），不等则场景 FAIL | PASS |
| `span-unidirectional` | 合成仅单向 EVE 事件（alert/flow/dns/http/stats 取 fixture 并置 `pkts_toclient=0`、`bytes_toclient=0`，DNS 仅 request），EVE socket 注入 10 条 | 不崩溃、事件/告警/流入库、sensor 指标更新 | 进程存活，`events_total=10`、`alerts_total=2`、`flows_total=2`、`parse_errors=0`、`kernel_packets=153240`；ClickHouse alerts=2 flows=2 dns=2 http=2 sensor_stats=2；健康正常 | PASS |

## 4. 未验证项与环境限制

- **真实 SPAN / 单向镜像未验证**：`span-unidirectional` 是合成单向 EVE 事件验证
  （不崩溃、指标与入库正常），没有真实 SPAN 端口、单向镜像 pcap 或双向/单向抓包
  对照。真实 SPAN 单方向需在 P5 UAT 环境验证。
- **真实 Suricata 进程与 SPAN 数据流**：`suricata-restart` 的 EVE 客户端是 Python
  模拟的 Suricata `unix_stream` 客户端（无真实 Suricata 进程、无 SPAN 流量）；
  `bad-rules` 使用真实 `/usr/bin/suricata -T` 校验候选，但 reload 阶段的 command
  socket 是 Python 模拟的 Suricata 命令 socket，不能替代真实 daemon 的 reload 行为。
  `suricata -T` 在非 root 下有 Hyperscan 缓存目录 warning，但退出码与规则解析结果正确。
- **`no_events` 10 分钟阈值未真实等待 10 分钟**：演练通过空 sensor id 触发
  `no_events` 的真实 CLI 告警路径（“no EVE events have been recorded”），并验证
  `last_event_at` 在断开/重连期间存在且推进；10 分钟边界由已有单元测试
  `observe::tests::no_events_uses_a_ten_minute_window` 覆盖；`scripts/ci.sh` 的
  `cargo test` 已通过，未在演练中额外等待 10 分钟。
- **SIGKILL 内存数据边界**：SIGKILL 会丢失尚未落 spool/未提交到 ClickHouse 的
  进程内数据。本次演练在 CH 不可用周期等待事件全部落 spool 后再 `kill -9`，验证
  “已提交 + 已落 spool”不丢不重，没有把“SIGKILL 不丢任意内存数据”当作保证。
- **disk-full 的范围**：主路径使用 32 MiB `tmpfs` 真实填满到 85% 与 100%，不是
  伪造 `df` 输出；但没有测试真实物理盘/配额、inode 耗尽、长期满盘下 WAL 多重恢复
  或 tmpfs 以外的文件系统语义。`doctor` 的 `permissions` 在 tmpfs 目录上为 `warn`
  （非 `fail`），是目录 mode/权限提示，不表示权限检查失效。
- **失败重试/高频连接**：模拟 EVE 客户端在两次发送之间等待事件被消费后再建立下一次
  连接（真实 Suricata 是单客户端长连接）。consumer 单客户端语义下的高频/并发第二
  连接不在本演练范围。
- **临时 ClickHouse 容器**：一个演练运行共享一个容器，但每个场景有独立数据库；
  `docker stop/start` 后容器内数据库保留，固定映射到随机空闲宿主端口；演练结束前
  先 drop 形如 `sentinel_p4_fault_<tag>_<hex>` 的库再 `docker rm -f` 临时容器。

## 5. `disk-full` DEGRADED 降级路径

当 `unshare -r -m --propagation private` 或 tmpfs 挂载不可用，或显式设置
`SENTINEL_DRILL_FORCE_FALLBACK=1` 时，`disk-full` 进入
`scenario_disk_full_fallback`：

1. 复用 `make_work` 创建完整临时布局（`data/spool`、`pcap/ring`、`pcap/flows`、
   `rules/{sources,staging,overrides}`、`geoip`、`log`、`run`，`data`/`pcap`/`rules`
   0700），配置路径与目录一致。
2. 启动 serve，用调低的 `pcap.disk_high_watermark=0.001` 验证 `disk_high` 告警路径；
   输出明确标注“仅靠降低水位触发，文件系统并未 85% 满”。
3. `chmod 0500` 把 spool 目录设为不可写，停止临时 CH，注入 2 条告警，断言
   `spool.write_failures >= 1`、`spool.files == 0`、`clickhouse_healthy == false`、
   `alerts_total >= 2`，并检查进程存活、日志无 `panic`。
4. `chmod 0700` 恢复 spool 权限并重启 CH，断言 spool 最终 `files=0`，
   ClickHouse 告警最终入库 2 条且唯一 2 条。
5. 场景结论标记为 `DEGRADED`（`=== disk-full: DEGRADED ===`、总结
   `disk-full:DEGRADED`、`fault drill: PASS (DEGRADED: disk-full)`，退出码 0），
   明确打印这是**降级验证**；真实 85%/100% 文件系统、真实水位 retention、ENOSPC
   提取/spool 写失败和 SQLite 满盘路径均未验证，与完整场景 PASS 不等价。

2026-12-16 在 `sentinel-dev` 用 `SENTINEL_DRILL_FORCE_FALLBACK=1` 实跑该分支通过：
`spool write_failures=1 files=0 alerts_total=2`、恢复后 `alerts=2 unique=2`；当前
`--all` 正常路径不触发该分支（走 unshare tmpfs，结果 PASS）。

## 6. 清理确认

2026-12-16 全套演练及强制降级演练完成后在 `sentinel-dev` 上检查：

- `docker ps -a` 仅保留原有 `ch-dev`（`clickhouse/clickhouse-server:26.8`）；所有
  `sentinel-p4-fault-*` 临时容器已删除（正常结束和场景失败路径由 EXIT trap 清理；
  脚本本身被 SIGKILL 时 trap 无法运行，需按输出信息手工清理）。
- 临时目录 `/tmp/opencode/sentinel-p4-fault-drill*` 不存在（失败时 `cleanup_all`
  先 `chmod -R u+rwX` 再删除；`SENTINEL_DRILL_KEEP=1` 时保留工作目录但容器/数据库
  仍清理）。
- 无本次演练残留的 `fault_eve` / `fake-http` / `fake-command` / 演练用 `sentinel serve`
  进程；无 `sentinel_p4_fault_*` 数据库残留（随临时容器删除，且只 drop 匹配完整白名单
  正则的库）；未触碰系统服务、主库 `sentinel`、并行 S8 的 `sentinel_p4_soak.*` 临时
  目录/进程（检查时 S8 soak 仍在运行）或其他子代理目录。
