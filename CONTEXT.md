# Sentinel P1 背景与已知取舍

本文记录 P1（基础骨架）里刻意做出的选择、为验收所做的主机准备，以及明确留到 P2 的债。改代码前先看这里，避免把已决定的取舍当成 bug 重新讨论。

## P1 范围内的刻意取舍

- **回放时间线平移**：默认把首条事件平移到回放时刻，其余事件保持相对间隔；ClickHouse 的 TTL 在读取时生效，不平移会让早于保留期的数据「写进去但查不到」。`--preserve-timestamps` 关闭平移、按原时间写入。`alert_id` 始终哈希 EVE 原始时间戳，所以同一份抓包两次回放的 id 一致；原始行也保存在 `raw` 列。
- **IPv6 用 `[u8; 16]` 存储**：ClickHouse 的 `alerts/flows/...` 地址列是 `IPv6`。IPv4 写成 IPv4-mapped 形式（`::ffff:a.b.c.d`），与 ClickHouse `toIPv6` 的行为一致；API 输出时再剥掉 `::ffff:` 前缀。不要改成字符串，否则 `toString(src_ip)` 和跳数索引的用法都要跟着变。
- **磁盘空间用 `df -Pk`**：workspace 禁止 `unsafe`，`statvfs` 不可用；`df -Pk` 是 POSIX、按 1024 字节块输出，解析第 4 列。换实现时保持这条约束。
- **`flows_1m` 的排序键**：当前表按 `(sensor_id, ts)` 排序；P1 不写聚合，等 P2 真正追加聚合维度时再评估排序键前缀，别现在为它加列。
- **工具链 1.99.1**：`rust-toolchain.toml` 固定稳定版 1.99.1。sqlx 0.9 的 MSRV 是 1.94，低于此版本的裸 `cargo test` 会直接失败；升级 sqlx 前先确认 MSRV 与固定工具链的关系。
- **TLS `fingerprint` 两种形状**：Suricata 8 的 `tls.fingerprint` 是 SHA1 字符串；部分构建/工具给 `{sha1, sha256}` 对象。解析层两种都收，入库优先 SHA-256、否则 SHA-1。
- **Suricata 回放不读系统 YAML**：`sentinel pcap replay --mode suricata` 使用二进制内嵌的最小配置（`crates/sentinel/assets/replay.yaml`，EVE 输出到普通文件 `eve.json`），规则文件同样内嵌后写入临时目录。回放临时目录权限 0700，且不复用已存在的目录。`--dry-run` 在 suricata 模式仍会启动 Suricata，因为 `eve.json` 就是被统计的输入。
- **`alert_id` 对外是字符串**：值为完整 `u64`，JSON 里序列化成十进制字符串，避免 JavaScript 超过 2^53 丢精度。SQLite 的 `alert_state.alert_id` 也是 `TEXT`；cursor 内部仍是数值。

## `doctor` 的 warn / fail 语义

- `fail` 只给「按当前配置无法工作」：内核主版本不足、网卡不存在、Suricata 缺失或低于 8、ClickHouse 连不上、磁盘低于阈值、路径存在但不可写等。
- `warn` 是「能用但生产前应处理」：promiscuous 未开、`rmem_max`/`netdev_max_backlog` 偏低、目录权限允许 group/other 写、路径尚未创建但父目录可写、AF_XDP 缺少 driver-backed netdev（auto 回退 AF_PACKET）、无法确认 Suricata 能写 ring 目录等。Sentinel 自身不抓包，因此不再检查 `CAP_NET_RAW`。
- 「全绿」指 **0 fail**；warn 数量不参与退出码，但报告会逐条列出。P1 验收里为达到 0 fail 做的主机准备：
  - `net.core.rmem_max`、`net.core.netdev_max_backlog` 调到检查阈值以上；
  - 抓包网卡（验收用 `lo`）打开 promiscuous；
  - Suricata 以 root（或带 `CAP_NET_RAW`）运行；`doctor` 本身只需数据/日志/运行/PCAP/spool 目录可读可写；
  - ClickHouse 在 `127.0.0.1:8123` 可达，`sentinel` 库已迁移。

## P1 明确不做

- 认证与鉴权、会话/API token 落地（表结构已在 SQLite，但无接口）。
- SSE 告警流。
- PCAP 提取与 `pcap_ref` 填充（列留空）。
- 资产表、GeoIP、规则来源（`rule_source` 等列留空）。
- `anomaly` / 未知类型入库：只计数（`stats` 已由常驻管线的 `sensor_stats` 写入，不再跳过）。

## P2 数据面语义（常驻管线）

- **spool v2 存已映射行**：落盘的是 `TableRow` 的最终值（含资产/GeoIP/规则富化、`event_type`、`criticality` 与 `sensor_stats` 计数），重放直接反序列化插入，不再重新 map/reclassify。v1 老文件（只有 `table + raw`）仍可读，但重放会丢富化并用内置事件类型表重新分类，属于已知降级。
- **spool 上限与背压**：默认 2 GiB / 20000 文件。超限时先删最旧、且**不含 alert 行**的 spool 文件腾空间；本批 rows 里的非 alert 直接丢弃并计数；仍放不下时 writer 停止读 channel，让消费者对 alert 的 `send().await` 阻塞。alert 从不被静默丢弃，但 spool 满且磁盘 I/O 失败时 shutdown 可能无法落盘，日志会明确记录。
- **Suricata 侧不可见的事件丢失**：socket 背压最终会堵住 Suricata 的 EVE unix_stream。Suricata 在 socket 慢/断开时会丢弃 EVE 事件并只写自己的日志（`events were dropped due to slow or disconnected socket`），Sentinel 无法计数这些事件；`spool_backpressure_count` 只说明发生了背压，不代表事件全量。
- **live 重试走重放去重**：一个批次只要尝试过一次 insert，无论失败原因（超时/断连/已提交但响应丢失），恢复后都用 `AlertsReplay`（`sensor_id = ?` + `ts BETWEEN` 窗口）重试；只有从未尝试过的实时批次走 `AlertsLive`。这保证不会因客户端重发而重复插入 alert。
- **迁移锁是 owner 租约**：锁表一行为 `(name='migration', owner=随机 token, updated_at)`，`ReplacingMergeTree(updated_at)` 最新 claim 胜出；租约 300 秒，每应用一个迁移文件前续租。过期判断在 ClickHouse 侧用 `now64()` 计算，Sentinel 主机时钟前跳不会误删有效锁；释放只删自己的 `owner`。`migrate` 被上层 timeout 取消时，一个后台 guard 在宽限期后重试释放，避免锁泄漏到 TTL。

## 延期到 P2 的已知债

- keyset 查询的 `SELECT` 用不到 `ORDER BY` 前缀优化（当前数据量与排序已够用）。
- 仓库缺 `LICENSE` 文件（Cargo 元数据已声明 Apache-2.0）。
- 前端没有 `svelte-check`/类型检查阶段。
- spool 计数（含 `spool_corrupt_files`）已进 `telemetry::Snapshot`，但
  `/api/v1/sensor` 和 WebUI 尚未接线（下一片做）。

## 已还的 P1 债

- `storage.clickhouse.flush_interval_ms` 已实现：常驻 writer 按间隔定时 flush（回放仍按 `flush_max_rows`/结束落盘）。
- EVE 单行长度上限已实现（`ingest.eve_max_line_bytes`，默认 1 MiB，超长行丢弃并计数）。
- `schema_migrations` 并发去重已实现：ClickHouse 侧 owner 租约锁 + `SELECT DISTINCT version`。

## P2 规则管理（已完成切片）

- **`rules.enabled` 默认 false**：新装机器不会在无人要求时联网抓取规则源。手动
  `sentinel rules update` 不受这个开关影响；`serve` 只在 true 时启动每日任务。
- **`rule_sources` 是当前状态快照**，不是历史。migration 0003 去掉
  `PARTITION BY toDate(ts)`（ReplacingMergeTree 只在同一分区内合并，按天分区
  会让旧快照永远不消失），按 `(sensor_id, source)` 排序。查询当前状态用
  `FINAL`，或 `argMax(..., ts)`；历史看 `rule_updates`（保留 180 天）。
- **版本目录与 current**：`<rules.rules_dir>/versions/<UTC 时间戳>/` 存
  `sentinel.rules`、`manifest.json`、`rules.jsonl`；`current` 是指向版本目录
  的相对符号链接，用 `rename(2)` 原子替换。`suricata.yaml` 的
  `default-rule-path` 指到 `current`，`rule-files` 只列 `sentinel.rules`。
- **last_good 与 last_download 分开**：每个源缓存两份 payload。`last_good`
  是最后一次被接受、Suricata 正在使用的规则集；`last_download` 只是最近一次
  解析成功的内容。条件请求只跟 `last_good` 的 ETag/Last-Modified 走，所以
  一次被 `suricata -T` 拒绝的下载不会被后续 304 复活；失败回退也只读
  `last_good`。源 URL 变化时清空该源全部缓存。
- **规则源失败不 reload 空集**：单个源若既没有新内容也没有 `last_good`，记为
  失败、不参与候选；有 `last_good` 时状态记为 `cached`，不刷新
  `last_success`。只有所有启用源都失败才报「no source produced rules」。
- **候选条数下限**：候选规则数低于上一被接受版本条数的
  `rules.min_rules_ratio`（默认 0.5）时拒绝更新，`current` 和退避状态不变。
- **接受标记**：版本 manifest 的 `accepted` 默认 false，只有切换、reload 和
  `ruleset-stats` 条数检查全部通过后才置 true。reload 失败、stats 超时或失败
  规则超阈值时，立即删除候选版本目录、`current` 指回上一 accepted 版本并
  reload；`previous_version`/`rules rollback` 只在 accepted 版本里挑，`prune`
  也只保留 accepted（另加 current 指针对象，避免悬空）。升级前写入的旧
  manifest 没有这个字段，反序列化为 false，所以升级后要先跑一次成功的
  `rules update` 才有回滚目标。
- **`rule_sids` 只在最终接受的版本上写**：`suricata -T` 失败、reload 失败或
  失败规则超阈值回滚时都不写候选集，避免把没上线的 SID 带进富化。回滚成功
  后用上一版 `rules.jsonl` 再 upsert。已被上游删除的旧 SID 不会自动清理。
- **abuse.ch Auth-Key 不进 URL**：`[[rules.sources]]` 用独立 `auth_key`
  发送 `Auth-Key` 请求头；`SourceState`、`status.json`、manifest、
  `rule_sources`/`rule_updates`、`--json` 和日志里的 URL 一律去掉 query（以及
  `user:pass@`），只保留公开 URL。URL 里出现 `?auth-key=`/`?api_key=` 之类
  参数会 warn。`RuleSourceConfig` 的 Debug 把 key 显示为 `***`。2026-10-21
  起旧 URLhaus 导出返回 410，默认源仍指向旧地址；Feodo Tracker 从 CSV 转换，
  SID 从 907000000 起按 IP 排序稳定分配。
- **Suricata 命令 socket 权限**：`suricata.command_socket` 默认
  `/var/run/suricata/suricata-command.socket`。探测方式是尝试连接：`NotFound`
  视为 Suricata 未运行（切换照常、下次启动生效）；权限错误/其他 IO 错误是
  失败并提示检查 sentinel 用户权限。生产要让 sentinel 用户能访问这个 socket。
- **reload 后轮询 stats**：`reload_and_inspect` 在 `rules.reload_settle_ms`
  （默认 5s）内轮询 `ruleset-stats`，直到 `rules_loaded` 等于候选条数；超时
  视为失败并回滚。`suricata -T` 解析出的失败规则数在切换前就与
  `max_failed_rules` 比较。
- **flow 方向归一**：`rule_sids.direction` 和告警富化统一用
  `to_server`/`to_client`，`from_client` 归一为 `to_server`、`from_server`
  归一为 `to_client`；header 的 `->`/`<>` 只在没有方向性 `flow` 关键字时保留。
- **第三次失败告警**：`serve` 的调度任务在连续第 3 次失败时产生
  `RuleAlert`，落 tracing `error`、telemetry `RuleState.alerts`，并通过
  `RuleAlertSink` 写入 ClickHouse `rule_updates`（`status=error`，表里没有
  独立 severity 列）。syslog 侧接入待下一切片。
- **0003 是破坏性迁移的例外**：`0003_rule_sources_snapshot.sql` 直接
  `DROP TABLE rule_sources` 再按快照语义重建。P1 从未写过这张表，所以不丢
  数据；以后需要保留数据的表不能照抄这种写法。
- **`--check` 真正只读**：不建目录、不写 `status.json`、不写
  `rule_updates`/`rule_sources`/`rule_sids`、不更新源缓存，也不改调度退避；
  失败只在内存里返回原因。CLI 的 `rules` 子命令按需打开 SQLite/ClickHouse。

## P2 配置收口、采集渲染与 EVE socket 安全（已完成切片）

- **spool/operation timeout 是配置键**：`[storage.clickhouse]` 的
  `spool_max_bytes`（2 GiB）、`spool_max_files`（20000）、
  `operation_timeout_ms`（10s）替换了 `spool.rs` 与 writer 里的常量。writer
  的限额和每次 ClickHouse 操作的超时都从 `Config` 构造；`SpoolLimits::default`
  仍引用 `config` 里的默认常量，两处不会再漂。
- **`pcap.ring_dir` 省略时复用 `capture.ring_dir`**：它是 `Option<PathBuf>`，
  `None` 表示「和采集共用一个 ring」，避免两处配置写同一个目录却各自漂移。
  读取用 `Config::pcap_ring_dir()`。
- **PCAP / syslog / auth 只加配置**：`[pcap]`（提取预算与窗口）、`[syslog]`
  （TLS/TCP/UDP、facility、队列与超时）、`[auth]`（会话/token TTL、Argon2
  参数、`require_auth`）都进了 `Config::default()`、example.toml 和
  `validate()`；提取器、syslog 发送器和认证中间件在下一片实现。
  `serve` 只按 `require_auth` 打一行提示，不挂中间件。
- **模板渲染只有一个实现**：两个 `deploy/suricata/*.yaml.tmpl` 用
  `include_str!` 编进二进制，`sentinel capture render` 从 `Config` 渲染。
  `--engine auto` 跟随 `capture.mode`（`af-xdp` 才用 XDP 模板，其余含
  `auto` 用 AF_PACKET）。渲染先写同目录临时文件再 `rename`，未知占位符直接
  报错；命令最后打印 `eve_socket=`/`command_socket=`/`ring_dir=`，dev 脚本
  据此拿实际路径。`scripts/suricata-dev.sh` 不再用 `sed` 复制一套渲染逻辑。
- **EVE socket 属组用 `nix`**：workspace 禁止 `unsafe`，`libc` 的 `chown`/
  `getsockopt` 要 `unsafe`，`nix` 提供安全封装（`fs`/`socket`/`user`
  features）。绑定后设 `0660` 并 `chown` 到 `[suricata].socket_group`
  （默认 `sentinel-capture`）；组不存在或 chown 失败只 warn。
- **对端校验用 `SO_PEERCRED`**：accept 后读对端 uid，与
  `[ingest].accept_uids`（默认空 = 不限制）比较，不匹配就断开并计入
  `telemetry` 的 `rejected_peers`；读不到凭据时按旧行为接受并 warn。
- **只 unlink 自己绑过的 socket**：消费者记录「本进程是否 bind 成功」，退出
  时只有 `bound_here` 为真才删 socket，避免误删另一个实例的路径。
- **doctor 的 capture 检查读渲染结果**：`<paths.run_dir>/suricata.yaml` 不存在
  或仍含 `{{` 时 warn 并提示 `sentinel capture render`；不做完整 YAML 解析，
  真正的语法校验仍由 `suricata -T`（规则更新路径）负责。
