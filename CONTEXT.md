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

## 已还的 P1 债

- spool 计数（含 `spool_corrupt_files`）已进 `telemetry::Snapshot`，并已在
  `/api/v1/sensor` 与 WebUI `/sensor` 展示（P3 S7）。
- `storage.clickhouse.flush_interval_ms` 已实现：常驻 writer 按间隔定时 flush（回放仍按 `flush_max_rows`/结束落盘）。
- EVE 单行长度上限已实现（`ingest.eve_max_line_bytes`，默认 1 MiB，超长行丢弃并计数）。
- `schema_migrations` 并发去重已实现：ClickHouse 侧 owner 租约锁 + `SELECT DISTINCT version`。
- 前端 `svelte-check`/类型检查阶段已接入（P3 S1：`pnpm check` 与 `scripts/ci.sh web`）。

## P2 规则管理（已完成切片）

- **`rules.enabled` 默认 false**：新装机器不会在无人要求时联网抓取规则源。手动
  `sentinel rules update` 不受这个开关影响；`serve` 只在 true 时启动每日任务。
- **`rule_sources` 是当前状态快照**，不是历史。migration 0003 去掉
  `PARTITION BY toDate(ts)`（ReplacingMergeTree 只在同一分区内合并，按天分区
  会让旧快照永远不消失），按 `(sensor_id, source)` 排序。查询当前状态用
  `FINAL`，或 `argMax(..., ts)`；历史看 `rule_updates`（保留 180 天）。
- **版本目录与 current**：`<rules.rules_dir>/versions/<UTC 时间戳>/` 存
  `sentinel.rules`、`manifest.json`、`rules.jsonl`，以及规则归档附带的可选
  数据文件（`.lst`/`.txt`，保留归档相对路径并剥离一层 `rules/` 前缀，例如
  `datasets/uas.lst`，与 `sentinel.rules` 同级）；`current` 是指向版本目录
  的相对符号链接，用 `rename(2)` 原子替换，`current/datasets/...` 可供运行期
  Suricata 按 `default-rule-path` 找到。`suricata.yaml` 的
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
  `sentinel rules update --force` 跳过这个检查，用于上游合法大幅缩水的逃生口；
  消息和 ClickHouse `rule_updates.message` 会带 `(forced)`。
- **接受标记**：版本 manifest 的 `accepted` 在旧文件里缺省为 **true**（历史
  版本当时都通过过检查），新写入显式 false。只有切换、reload 和
  `ruleset-stats` 条数检查全部通过后才 `mark_accepted`（同时置
  `verified=true`）。reload 失败、stats 超时或失败规则超阈值时，立即删除候选
  版本目录、`current` 指回上一 accepted 版本并 reload；切换失败时保留候选并
  报错，不删除。`previous_version`/`rules rollback` 只在 accepted 版本里挑，
  `prune` 保留 accepted 版本和 current 指针对象（即使 current 尚未 accepted，
  以免悬空）。
- **未验证的 current**：Suricata command socket 不可用时更新照常安装，但不
  `mark_accepted`：manifest 保持 `accepted=false, verified=false`，状态消息写
  “waiting for Suricata verification”。下一次 unchanged 更新或 `serve` 启动
  时会读 `ruleset-stats`，条数与 manifest 一致且失败规则不超阈值就补标
  accepted。
- **`rule_sids` 只在最终接受的版本上写**：`suricata -T` 失败、reload 失败或
  失败规则超阈值回滚时都不写候选集，避免把没上线的 SID 带进富化。回滚成功
  后用上一版 `rules.jsonl` 再 upsert。已被上游删除的旧 SID 会在同一个 SQLite
  事务里随 upsert 一并删除（见下方补审收口一节）。
- **abuse.ch Auth-Key 不进 URL**：`[[rules.sources]]` 的 `auth_key` 兼容旧用法：
  URL 无占位符时作为 `Auth-Key` 请求头发送（重定向手动最多 5 跳，仅同
  scheme+host+port 保留）；v2 文件导出要求 key 在 URL 路径中，URL 模板支持
  `{auth_key}` 占位符（完整路径段出现一次），仅在请求时于内存展开，展示与
  持久化保留模板字面；未配置时源状态 `needs_auth_key` 并跳过（见文末切片）。
  `SourceState`、`status.json`、manifest、`rule_sources`/`rule_updates`、`--json`
  和日志里的 URL 一律去掉 query（以及 `user:pass@`），只保留公开 URL；query
  含 `auth/key/token/secret/password/sig` 等敏感参数在更新时直接报错。
  `RuleSourceConfig` 的 Debug 把 URL 脱敏、key 显示为 `***`；`Serialize` 省略
  `auth_key`，所以 `config check` 的回写不会带出 key。HTTP 自动重定向已关闭，
  改为手动最多 5 跳，只有同 scheme+host+port 才保留 `Auth-Key`；HTTP 错误 body
  截到 200 字符并去掉 URL query。2026-10-21 起旧 URLhaus/ThreatFox 导出返回
  410，默认源改为 v2 模板，不再指向旧地址；Feodo Tracker 从 CSV 转换，SID 从
  907000000 起按 IP 排序稳定分配（已退出默认列表，`feodo-csv` 解析器保留）。
  可选示例源 IPsum 使用 `ip-list` 格式（默认不启用），SID 从 908000000 起按 IP
  数值+前缀排序稳定分配，上限 1,000,000 条；配置校验强制最多只允许 1 个
  `ip-list` 源（避免多个 ip-list 源共享同一 SID 范围）。该范围不保留给其他
  格式源或本地规则：若其他源或本地规则占用 908000000..=908999999，更新时先按
  候选顺序去重并保留先出现者，内容不同记 warning（`find_sid_conflicts` 仅兜底）。
- **Suricata 命令 socket 权限**：`suricata.command_socket` 默认
  `/var/run/suricata/suricata-command.socket`。探测方式是尝试连接：`NotFound`
  视为 Suricata 未运行（切换照常、下次启动生效）；权限错误/其他 IO 错误是
  失败并提示检查 sentinel 用户权限。生产要让 sentinel 用户能访问这个 socket。
- **reload 总预算与 settle**：`reload_and_inspect` 用 `rules.reload_timeout_ms`
  （默认 180000 ms，上限 3600000 ms）作为 reload 命令等待 + `rules.reload_settle_ms`
  （默认 5000 ms）内 `ruleset-stats` 轮询的总预算；stats 匹配后的
  `ruleset-failed-rules` 读取共用 settle 剩余时间（也受总预算截断）。settle
  deadline 取 `min(now + reload_settle_ms, 总 deadline)`。旧行为是 180 秒单命令
  超时加之后 settle 窗口；普通快 reload 行为不变，贴近 180 秒的 reload 或显式
  调大 settle 的旧配置会稍严格。超时视为失败并回滚。`suricata -T` 解析出的失败
  规则数在切换前就与 `max_failed_rules` 比较。
- **flow 方向归一**：`rule_sids.direction` 和告警富化统一用
  `to_server`/`to_client`，`from_client` 归一为 `to_server`、`from_server`
  归一为 `to_client`；header 的 `->`/`<>` 只在没有方向性 `flow` 关键字时保留。
- **第三次失败告警**：`serve` 的调度任务在整轮或**单个源**连续第 3 次失败时
  产生 `RuleAlert`，落 tracing `error`、telemetry `RuleState.alerts`，并通过
  `RuleAlertSink` 写入 ClickHouse `rule_updates`（`status=error`，表里没有
  独立 severity 列）。`cached` 回退也计入该源失败 streak，所以 URLhaus 长期
  410 会触发源级告警；整轮仍可以用 last good 成功。源级计数和 `next_retry`
  存在 `status.json`，`rules status` 会显示。syslog 侧由后续切片接入。
- **update/rollback 互斥**：`<rules_dir>/.lock` + `flock` 非阻塞排他锁；
  `--check` 不取锁。锁被占用时 CLI 立即报 “another rule update is in
  progress”，调度任务记录失败。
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

## P2 syslog 告警外发（已完成切片）

- **只发 live 插入路径的告警**：`clickhouse_writer::flush` 只在
  `AlertsLive` 插入成功后把告警交给 `syslog::AlertForwarder`；
  `AlertsReplay`（spool 重放，以及「已尝试过」的批次重试）一律不外发。
  合起来是 at-most-once：首插失败、只靠重放进 ClickHouse 的告警不会外发，
  但收集端不会因为重连 ClickHouse 收到重复或历史告警。triage 状态接入前，
  「入库即外发」；抑制/已处理过滤还没实现。
- **队列满与发送失败是两种丢弃**：`syslog.queue_capacity` 满时 `try_send`
  失败，计 `telemetry.snapshot().syslog_dropped`；消息在
  `syslog.retry_attempts` 次尝试（退避从 `retry_backoff_ms` 起、10s 封顶、
  每次 `timeout_ms`）后仍失败计 `syslog_send_failures`。两种都不阻塞
  writer，告警本体仍在 ClickHouse。
- **报文格式**：`<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - {JSON}`，
  `TIMESTAMP` 用事件时间（`alert.ts`）。TCP/TLS 走 RFC 6587 octet-counting
  (`MSG-LEN SP MSG`)，UDP 一报文一 datagram。severity 映射：告警
  `severity` 1/2/3/4 → 2/3/4/6，facility 默认 `local0`（所以 PRI 从 130
  起）；JSON 里的 `severity` 是 RFC 5424 数字，另给 `severity_label` 和
  `suricata_severity`；`alert_id` 是十进制字符串。
- **TLS 校验证书**：给了 `tls_ca` 就只用该 CA；省略时用 Mozilla 根证书
  （webpki-roots），不读系统信任库，私有 CA 必须显式配 `tls_ca`。
  `tls_cert`/`tls_key` 同时给出才启用客户端证书（mTLS）。
- **详情 URL 与测试发送**：`syslog.alert_url_template` 的 `{alert_id}`
  替换成告警 id。`SyslogSender::send_test()` 绕过队列直接连一次收集端，
  给后续 `/settings` 的测试按钮用；`syslog.send_test_on_start=true` 让
  `serve` 启动时发一条，仅用于部署验证。
- **规则失败告警**：`serve` 用 `FanoutAlertSink` 把第三次失败的 `RuleAlert`
  同时交给 `ClickHouseAlertSink` 和 `SyslogRuleAlertSink`；syslog 报文
  `kind="rule_failure"`、`MSGID=rule`、severity 3（err），带
  `rule_source`/`consecutive_failures`/`last_error`/`next_retry`。

## P2 本地认证、RBAC 与审计（已完成切片）

- **角色用 schema 的拼写**：`users.role` 的 CHECK 约束是
  `admin|analyst|viewer`，PLAN §6.10 里的 `operator` 在本片按 `analyst`
  落地（权限等同于 PLAN 的 operator：只读 + 告警状态/抑制写）。要改名得
  做数据迁移，不在 P2 范围。
- **认证顺序是 bearer 优先、cookie 次之**：有 `Authorization: Bearer` 就
  只认 token，不再回退 cookie；两者都没有才 401。会话 cookie 名
  `sentinel_session`，属性 `HttpOnly; SameSite=Lax; Path=/; Max-Age=...`，
  默认还带 `Secure`（`[auth].cookie_secure` 默认 true；本地 HTTP 调试可设
  false）。CSRF token = `sha256("sentinel-csrf:" + 会话 secret)`，登录响应
  返回 `csrf_token` 并同时下发非 HttpOnly 的 `sentinel_csrf` cookie；cookie
  认证的非 GET/HEAD/OPTIONS 请求必须带 `X-CSRF-Token`（否则 403
  `csrf_failed`），Bearer 与 `/auth/login` 豁免。
- **公开路径只有三个**：`GET /api/v1/health`、`GET /api/v1/openapi.json`、
  `POST /api/v1/auth/login`。其余 `/api/v1/*` 都要认证，包括未知路径的
  fallback（未认证先 401，不泄露路由表）。`POST /auth/logout` 任何已认证
  角色都能调用，方便 viewer 自己退出。
- **RBAC 矩阵**：`viewer` 只读（GET/HEAD）；`analyst` 额外允许
  `/api/v1/alerts*` 与 `/api/v1/suppressions*` 的非 GET 写（triage、抑制）；
  `/api/v1/audit*` 与 `/api/v1/settings*` 连读也要求 `admin`；
  其余写操作（用户、token、设置、规则更新/回滚、资产写）一律 `admin`。
  已认证但越权是 403，未认证是 401，两者都用 `{"error":{...}}` 信封。
- **token scope 只降不升**：`read` scope 的 token 即使属于 admin 也按
  viewer 处理；`write` scope 仍受 owner 角色限制。这样“给自动化一个只读
  token”不会因为创建者权限高而变成写权限。
- **会话与 token 都只存哈希**：`sessions.token_hash` 和
  `api_tokens.token_hash` 是 `sha256(secret)` 的小写 hex；明文只在
  登录响应（cookie）和 `sentinel user token create` 的 stdout 出现一次。
  会话/token 的最后使用时间更新节流为 60s 一次；`serve` 启动时清理过期
  sessions 与 tokens，`list_tokens` 过滤过期，会话被看到过期时也会删除。
- **口令是 Argon2id PHC 字符串**：成本和迭代取 `[auth].argon2_memory_kib` /
  `argon2_iterations`，盐每次随机。PHC 自带参数，所以调高配置后旧哈希
  仍可验证，下次改密才升到新成本。
- **审计落 `audit_log`**：migration 0003 给它加了 `result` 与 `source_ip`
  两列。记录的动作是 `auth.login`（成功/失败）、`auth.logout`、
  `token.create`/`token.delete`、`user.create`/`user.password`/
  `user.disable`。HTTP 侧来源地址默认只用连接对端（`ConnectInfo`）；只有
  对端落在 `[auth].trusted_proxies` 里时才取 `X-Forwarded-For` 最右侧非可信
  跳，不再使用 `X-Real-IP`；CLI 写 `source_ip='cli'` 且 `actor_id`
  为空（本地命令没有 HTTP 身份）。认证路径上的审计写入失败只记 error，
  不把登录一并失败掉。
- **`require_auth=false` 是显式降级**：所有请求按匿名 admin 放行，`serve`
  启动时打一条 warn。它只用于本地开发；生产必须保持 true。
- **WebUI 现状**：P3 S1 已补齐登录页 `/login`、`GET /auth/me` 会话恢复、
  统一 401 跳转与 CSRF 头注入；`require_auth=true` 未登录时跳登录页，
  `require_auth=false` 以匿名身份直接进入应用壳。约定与已知缺口见下方
  「P3 前端认证与底座（S1）」。
- **初始化没有默认账号**：`serve` 不会自动建 admin。首次使用先
  `sentinel user add <name> --role admin`，口令走交互或
  `--password-stdin`；没有明文口令参数，避免进 shell history。

## P2 补审收口（恢复 P2 后的修复轮）

补审针对 `f45d65c` 的认证、syslog、HTTP 接口面与规则第三轮做了独立三轨审查，
以下是结论落地后的约定。

### 认证与平台层

- **登录限速**是进程内存计数，键 `(username, client_ip)`：默认 5 次失败 / 10
  分钟窗口 → 锁 5 分钟，429 + `Retry-After`，审计结果 `rate_limited`；成功登录
  清零；重启清零。参数 `[auth].login_max_attempts`/`login_window_secs`/
  `login_lockout_secs`。
- **账号枚举与时序**：未知用户、禁用账号、错误口令统一返回
  `invalid username or password`（401）；未知用户也跑一次固定成本 dummy
  Argon2id，拉平时延。禁用账号不再单独报文案。
- **/audit* 与 /settings* 读写都只给 admin**（原先 docs 写 admin、实现却按 GET
  放行所有角色，已对齐）。`/auth/me` 额外返回 `effective_role`（read token
  被压到 viewer 后的实际角色）与 `token_scope`。
- **失败/限速登录的审计**统一 `actor_id=NULL, object_id=username`；成功登录
  `actor_id=user_id, object_id=username`。
- **凭据边界**：session TTL 上限 525600 分钟、token TTL 上限 3650 天；
  `ttl_days=0` 或溢出返回 400（不再静默变成立即过期）。
- **改密与禁用**在同一事务撤销该用户全部 sessions 与 API tokens；token 删除
  API 允许 admin 删任意、其他角色删自己的；CLI 增加 `user token list`/`delete`
  与 `user reset <name>`（打印一次性临时口令，随后撤销其会话与 token）。
  `[auth].password_min_length`（默认 8，0 不限）在 `user add/passwd/reset`
  校验。开放模式（`require_auth=false`）下匿名主体的 token 写返回 403
  `anonymous`，不再触发外键错误。
- **CSRF**：见上「认证顺序」条目。`X-CSRF-Token` 与签名用常量时间比较；登出
  等 cookie 写请求同样需要 token。
- **SSE 凭证复查**：`/stream/alerts` 每连接每 30s 复查 session/token 仍存在、
  未过期、用户未禁用，失效即断开（流内自实现 SQLite 复查，未依赖 auth 函数）。

### syslog

- **关闭顺序**：syslog 的停止信号与 writer 的 stop 解耦；先等 writer 与规则
  任务结束并 drop sender，再 `shutdown(6s)`，runner 排空到队列空或 deadline，
  超时则 `abort()` 并统计剩余。默认 `retry_attempts=2`、`timeout_ms=2000`、
  `retry_backoff_ms=500`，最坏 4.5s ≤ 6s 预算。`send_test` 有总 deadline 并
  遍历全部解析地址。
- **抑制过滤**：外发前经 `SuppressionFilter`（SQLite `suppressions`，启动加载
  + 15s 刷新）按 category / tags / mitre_tactic（id 与 name）/ signature（id
  与文本）匹配并忽略过期规则；被抑制的告警不入队、不计 `syslog_dropped`。
  已确认/已关闭的 triage 状态暂不过滤。
- **指标**：`/sensor` 的 ingest 块增加 `syslog_sent`/`syslog_dropped`/
  `syslog_closed`/`syslog_send_failures`；`syslog_dropped` 只表示队列满，
  `syslog_closed` 表示 sender 已停或关闭超时的残余。
- **/settings/syslog/test** 用 throwaway sender 直接 `send_test()`（不启动完整
  service，避免 `send_test_on_start` 再发一条），审计按真实结果记
  success/failure（失败返回 503）。`FanoutAlertSink` 并行投递各 sink 并各套
  5s 超时。

### 规则管理

- **重定向与 SSRF**：手动跟随重定向，每跳要求目标为 https（除非
  `rules.allow_insecure_http=true`），拒绝回环/私有/链路本地/ULA/未指定地址，
  域名解析后再校验一次；`Auth-Key` 仍只对同 origin 发送。URL 模板中的
  `{auth_key}` 占位符只在请求时于内存展开（展示/持久化保留模板字面）。
  `rules.sources[].url` 的 query 含 `auth/key/token/secret/password/sig` 类参数
  已在配置校验（`Config::validate`）和运行时双保险拒绝并提示改用 `auth_key`；
  两处共用 `config::url_has_sensitive_query`（同样的 markers 与 percent-decode，
  例如 `%61uth=` 同样被拒）。
- **CH 写入超时与总预算**：`ClickHouseStore` 的查询/插入统一用
  `tokio::time::timeout(operation_timeout_ms)` 包住（迁移锁查询与
  `insert_row` 都在内）；`run_update` 外层预算
  `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`
  （`UPDATE_BUDGET = 8 小时` 下限，`update_budget()`；含更新失败时的自动回滚
  `rollback_to`，多源共享预算），`run_rollback` 外层
  `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`（`rollback_budget()`，默认仍是
  15 分钟），超时先释放 `.lock` 再记失败。
- **`rule_sids` 整集合一个 SQLite 事务**：upsert 与 stale SID 删除在同一次
  commit（原分块删已移除）。
- **解压上限**：所有 tar 成员（含被跳过的）先按 header size 预检累计 512 MiB
  与 10000 成员上限，gzip 实际解压输出再由计数 reader 限制（单成员 64 MiB）；
  归档数据文件单归档 128 MiB、跨源聚合 256 MiB。
- **下载/校验超时**：下载无单请求总超时，使用连接超时 30s + 读取/空闲超时
  180s（每次成功读取后重置）；瞬时发送/读取网络错误（timeout/connect/明确
  body 流中断）同一次 fetch 内重试 3 次（2s/5s/10s），HTTP 非 2xx、TLS 证书/
  builder/非法 header、重定向策略与超限不重试；body 中途失败重试是整份重下，
  不是断点续传。`rules.check_timeout_ms` 默认 900000（15 分钟）。实测依据见
  文末切片。
- **下载源宽松解析**：下载的 `rules` 与 `tar.gz` 内 `.rules` 逐行宽松解析，单条
  畸形行跳过并在日志 warning 记录计数（最多保留前 3 条行错误，日志展示首条、
  错误文本脱敏），有效规则保留；规则 header 含非 ASCII 视为畸形行跳过；`|xx|`
  十六进制转义原样保留，CRLF、空行与注释行正常处理。本地 `overrides_dir` 的
  `*.rules` 仍严格解析；空 payload 或全部行畸形得到无规则，仍按“空/无规则”失败
  回退 last good；SID 冲突与 `min_rules_ratio` 语义不变。
- **`--check` 真正只读**：`load_state(read_only=true)` 遇损坏状态文件只 warn 不
  改名 `.bad`；URL 变化只读路径不清缓存；不取锁、不写状态/CH/版本。
- **`verify_current` 取非阻塞 `RulesLock`**，被占用就跳过记 debug；`run_update`
  已持锁时走内部 locked 版本。回滚失败切回 current 后用 current manifest 的
  `rules_total` 作 reload 期望条数。
- **`reload_and_inspect`** 的 `ruleset-stats`/`ruleset-failed-rules` 都套
  `min(now + reload_settle_ms, reload_timeout_ms 总 deadline)` 剩余预算，不再各吃
  180s 命令超时；`reload_rules_with_timeout` 自己套外层 `tokio::time::timeout`
  作为整体 deadline（手动重载 command socket 路径也复用它），`CommandSender::send_with_timeout`
  对 `CommandSocket` 克隆并放大 socket 读超时；failed-rules 读取前剩余时间为 0
  时显式返回 `Timeout(command="ruleset-failed-rules")`。
- **版本**按 manifest `created_at` 排序（不是目录名）；`prune` 同时清掉缺
  manifest/rules 的半成品目录。
- **迁移锁**：claim 未可见时 200ms→2s 退避；锁表 `updated_at DateTime64(9)`
  （旧表自动 `ALTER`），锁查询带操作超时，按 `(updated_at DESC, owner DESC)`
  选行。
- **对外错误摘要化**：`/rules` 与状态文件里只存顶层摘要，完整 anyhow 链写日志。
- **已知限制**：单源第三次失败告警的去重集合在进程内存，`serve` 重启后同一
  failure streak 会再发一次；要跨重启去重可在 `status.json` 记录上次告警时的
  `consecutive_failures`。`rules_dir` 上的 `flock` 要求本地文件系统（NFS 不
  可靠）。

### HTTP 接口面

- **告警详情默认窗口是条件性的**：只有不传 `sensor_id` 时才默认最近 7 天
  （`alert_id` 无索引）；传 `sensor_id` 走 `(sensor_id, ts)` 排序键前缀，不套
  默认窗口；更早的无 sensor 查询要显式 `from`/`to`。`/related`、`/timeline`、
  `/pcap?alert_id=` 共用同一查找。`from<to` 在所有带区间的端点统一 400。
- **keyset 游标含 `sensor_id`**：alerts 用 `micros:alert_id:sensor_id`，
  flows/events 用 `micros:flow_id:sensor_id`，pcap 用
  `micros:flow_id:signature_id:sensor_id`；`ORDER BY` 以 `(ts, id, sensor_id)`
  降序，避免多 sensor 相同 `(ts, id)` 边界跳行/重复。
- **SSE 用「水位 + 30s 宽限期」**：poller 每轮重扫 watermark 前 30s 并按
  `(ts, sensor_id, alert_id)` 去重；更老的延迟/spool 告警不补发，走 `/alerts`。
  未知/过旧的 `Last-Event-ID` 先发 `lag {"skipped": buffer.len()}` 再重放缓冲。
- **`/related` 与 `/timeline`** 四组/五表并发查询，每组 `LIMIT 200`，响应带
  `truncated`，整个请求套单次 `operation_timeout_ms` 预算。
- **PCAP 列表只给相对路径**（相对 `pcap.flows_dir`），越界路径只回文件名；
  下载仍按内部路径校验并做 inode/dev 复核。`alert_id` 不存在 404、存在但无
  捕获 200 空列表。
- **规则任务槽有 Drop 兜底**（panic 或取消也置 failed）；任务状态只在进程内，
  重启丢失，持久结果看 `status`。`/rules/sources` 暴露 `consecutive_failures`
  与 `next_retry`，`POST /rules/update?force=true` 透传 `--force`。
- **错误信封统一**：JSON body 拒绝、路径参数拒绝、405 都回
  `{"error":{"code","message","field"}}`；503 的 CH 网络错误只回固定文案
  `clickhouse is unavailable`，细节只进日志。过滤参数列表（`signature_id` 等）
  长度上限 100；`/alerts?q=` 接受但忽略（OpenAPI 已标 not implemented）。
- **契约与路由对齐**：`tests/api_surface.rs` 里有一个「router 的 path×method
  集合 == 生成的 OpenAPI 集合」的测试；新加端点要同时补 utoipa。

### P2 尾巴四项的取舍

- **CSRF、cookie `Secure`、登录限速**：P2 必须有，已实现（见上）。依据 PLAN
  §6.10 与 §7.4/附录 C。
- **`GET /api/v1/dashboard`**：推迟到 P3。PLAN §12.4 的 P2 任务与出口条件未列
  它，§6.9 驾驶舱属于 P3 任务与 G3。
- **`/settings` 配置热改 / apply / 回滚 / `config_versions`**：推迟到 P3。PLAN
  §12.5 的「配置版本、diff、apply、回滚、drift」是 P3 任务；当前
  `GET /api/v1/settings`（admin only）是只读摘要，`PATCH /settings` 显式返回
  501，`config_versions` 表保持空置。
- **`/api/v1/sensor` 的 `pcap` 块**：已接线（`install_pcap_metrics`），
  `pcap.enabled=false` 或服务未启动时为 `null`。

## P3 前端认证与底座（S1，已完成切片）

- **登录与会话**：`/login` 用户名/密码表单调 `POST /api/v1/auth/login`；
  401 显示通用凭证错误，429 展示 `Retry-After`（解析上限 24 小时），失败后
  清空密码。登录成功由根布局守卫单点导航回 `redirectTo`（仅接受 `/` 开头、
  非 `//`、非 `/login` 的同源路径，默认 `/alerts`），消除页面与布局双重
  `goto`；导航失败不当作登录失败。启动/导航调 `GET /api/v1/auth/me`；仅
  初始加载与错误重试显示 loading，已认证或匿名状态下导航后后台刷新，跳转
  `/login` 不因重验闪烁。开放模式以 `/auth/me` 返回 200 且
  `auth="anonymous"` 作为可用身份（`effective_role=admin`），直接进入应用壳。
- **401 与认证代次（epoch）**：`createApiFetch` 统一上报 401（排除
  `/api/v1/auth/login`），回调携带请求发出时捕获的 auth epoch；`session.ts`
  只在 epoch 等于当前值时清理本地会话并触发守卫跳 `/login`，同时推进
  epoch。`loginSession` 成功与 `logoutSession` 登出成功都推进 epoch，旧请求
  晚到的 401 不会清掉重新登录后的新会话。`Authorization` 的 Bearer 判定用
  `/^Bearer\s/i`，其他认证方案不触发豁免。
- **CSRF 与敏感头**：cookie 认证的非 GET/HEAD/OPTIONS 写请求且同源、非
  Bearer 时注入 `X-CSRF-Token`；token 来源顺序是可读 `sentinel_csrf` cookie
  优先，登录响应保存的内存值兜底。`Authorization` 与 `X-CSRF-Token` 只在
  目标同源时附加（跨源请求不泄漏敏感头）。403 `csrf_failed` 单独提示
  “凭证已过期，请刷新页面或重新登录”，不按普通无权限处理。
- **登出**：`POST /api/v1/auth/logout` 仅 204 或 401 视为已登出，随后清空
  本地会话、CSRF 与 bearer token 并由守卫跳 `/login`；403/5xx/网络失败保留
  本地已登录态并向调用方抛错，AppShell 提示“退出失败，请重试”。
- **应用壳与路由**：中文优先、单一 sticky 顶部 `<header>` 单行不换行结构（品牌
  链接 + 全站唯一 `nav[aria-label="主导航"]` 8 项横向导航 + 右侧区搜索放大镜/
  主题切换/账号同处一行；2026-12-20 单行顶栏改造后不再分两行，检索改为图标按钮
  + 绝对定位浮层；品牌 `<md` 仅图标、`md+` 词标、`wide+` 副标题，导航 1440/1080
  完整显示、更窄在容器内 `overflow-x-auto` 横向滚动、不换行、无页面级横向滚动；
  2026-12-20 顶部导航改动前曾为顶部栏 + 侧栏 + 窄屏换行导航，该布局已删除）；
  skip link「跳到主要内容」→ `#main-content`（主内容按 `<header bind:clientHeight>`
  实测高度写 inline `scroll-margin-top`，兜底 `scroll-mt-20`；单行顶栏/浮层/浅色
  顶栏修复见文末「WebUI 单行顶栏与顶栏主题修复」）；
  `isNavActive` 在 `web/src/lib/nav.ts`；
  `/` 重定向 `/alerts`；`/alerts` 只调用真实 `listAlerts`，
  首屏错误与“加载更多”错误分离：加载更多失败保留已加载列表与
  `nextCursor`，底部显示可重试错误条，重试走 `loadMore()`。S1 时
  `/dashboard`、`/rules`、`/assets`、`/sensor`、`/settings` 为建设中占位页；
  后续 `/dashboard`（S5）与 `/rules`、`/assets`、`/sensor`（S7）已接入真实数据，
  `/settings` 仍为建设中占位。mock 数据文件
  `web/src/lib/mock/alerts.ts` 已删除，不再在 API 失败时保留或显示 mock。
- **检查与单测**：`web` 增加 `svelte-check` 依赖、`pnpm check` 脚本，并在
  `scripts/ci.sh web` 阶段先 `svelte-kit sync` 再 `svelte-check`。Vitest 保持
  `environment: node`；单测覆盖 CSRF/敏感头注入、同源限制、401 与 epoch
  竞态、错误体与 Retry-After 解析、session 的 401/500、登出失败、开放模式
  匿名身份，以及登录表单校验/重定向/错误文案。
- **已知缺口**：Vitest 为 node 环境，暂无 DOM 或 Svelte 组件测试；浏览器
  E2E 与 1920/1440/1080/720 响应式视觉验收已在 S8 完成；S1 时 `dashboard` 等占位页
  未接真实数据与操作，后续 `/dashboard` 在 S5、`/rules`/`/assets`/`/sensor` 在
  S7 接入，`/settings` 仍为占位；`/alerts` 的筛选、详情与 triage 在 S3 接入（见下方
  「P3 S3 告警 triage」）。

## P3 S3 告警 triage（S3，已完成切片）

- **筛选与 URL**：`/alerts` 只使用后端已有参数 `q`、`from`、`to`、
  `sensor_id`、`signature_id`、`severity`、`event_type`、`asset`，筛选模型
  在 `web/src/lib/alerts/filters.ts`。URL 写入用 SvelteKit 客户端
  `goto(url, { replaceState: true, noScroll: true, keepFocus: true })`
  （S8 由 `$app/navigation` 的 `replaceState` 改为 `goto`：该 `replaceState`
  不更新 `page.url` 且把旧 URL 写入 history.state，浏览器前进/后退会丢失
  筛选 query）并订阅 `$page.url.search` 回填筛选与重载列表，覆盖前进/后退、
  AppShell 点击 `/alerts` 和外部改 URL；与当前筛选相等的 URL 变化（自身写入
  回显）跳过，避免循环。初始或外部 URL 校验失败时显示“筛选条件无效”错误态；时间按
  RFC 3339 严格要求时刻与时区，对齐后端 `parse_from_rfc3339`。`q` 保留透传
  并在 UI 标注后端忽略，不计入“已启用筛选”数量。`severity` 1-4 为切换钮，
  时间支持 1h/24h/7d/30d 预设与自定义 from/to；加载更多失败保留列表和
  cursor 的错误隔离沿用 S1。
- **SSE 与筛选关系**：EventSource 同源带 cookie 连 `/api/v1/stream/alerts`。
  新告警只进入 pending 缓冲，顶部按当前筛选计算匹配数量显示“N 条新告警”，
  点击刷新列表并清零；不自动跳转或打断详情/编辑。`lag` 与手动重建连接后的
  可能遗漏也汇入同一提示。加载成功（含静默刷新和加载更多）后按 `alertKey`
  过滤已出现在列表中的 pending。CLOSED 连接先探测 `/auth/me`：401/403 停止
  重试并交给 S1 401 跳转，开放模式（200 匿名身份）与其他错误按退避重建。
  组件销毁时关闭 EventSource 与定时器。
- **详情抽屉**：右侧抽屉保留列表上下文，并行加载详情、`/related`、
  `/timeline`、`/pcap?alert_id=...&sensor_id=...` 与抑制列表。处置支持
  `acknowledged`、`closed`、`false_positive`、`open` 与备注（4096 字节校验），
  写前在状态未缓存时先 GET state 并在 PATCH 中回传现有备注，避免后端省略
  `note` 时清空备注；备注草稿用 dirty 标记，状态操作刷新 `updated_at` 时不
  覆盖未保存文本。抑制表单用后端 `match_type`/`match_value`/`reason`/
  `expires_at` 契约，可按类型带出告警字段建议，创建/删除后清空列表错误并
  提供失败重试；列表展示过期时间与 50 条截断提示。PCAP 通过
  `GET /pcap/{flow_id}?sensor_id=` 取 blob，按 Content-Disposition 触发下载，
  失败用中文 `ApiError` 文案。
- **角色与快捷键**：写权限只看 `effective_role`（`admin`/`analyst`）；
  `viewer` 禁用状态、备注、抑制写操作并显示只读原因，仍可读详情与下载
  PCAP。列表页非输入框焦点下 `/` 聚焦搜索、`j/k` 切换选中、`Enter` 打开详情、
  `a` 确认、`c` 关闭、`Esc` 关闭抽屉；输入框焦点下屏蔽其余快捷键。告警抽屉
  打开时所有页面级快捷键（`/`、`j/k`、`Enter`、`a`、`c`）被屏蔽，仅 `Esc`
  关闭抽屉一次（textarea/input/select 内同样生效，但抽屉内打开的 InfoHint
  在焦点位于其触发器/说明内时优先消费第一次 `Esc` 关闭浮层并归还触发器焦点）。
  快捷键与按钮共用 `performTriage`。
- **测试**：Vitest 覆盖筛选 URL 解析/序列化/严格时间校验/URL 同步判定/
  pending 对账、SSE 事件解析与重连/401/开放模式、快捷键（含 textarea Esc）、
  角色权限（含 `role=admin` 但 `effective_role=viewer` 被拒）、triage 与
  抑制请求构造/错误文案、客户端端点 URL 与 CSRF/精度（`alert_id` 保持完整
  十进制字符串）；新增 `listRequest` 纯函数测试覆盖静默刷新抢占旧 loading
  的竞态。
- **已知缺口**：
  - 后端 `GET /api/v1/alerts` 的 `q` 接受但忽略，前端标注“后端暂未实现全文
    检索”并透传；没有按 triage 状态筛选的参数（`src_ip`/`dst_ip` 等筛选参数
    已在 S9 补齐）。
  - 告警详情接口不返回原始 EVE 行或原始扩展 JSON，抽屉的“原始数据”展示的
    是 API 返回的完整告警对象 JSON；扩展字段按后端现有 `AlertItem` 字段展示。
  - 关联分组与 PLAN §6.7 有差异：后端只返回同流（仅 `flow_id`，不含
    `community_id`）、同五元组、同源 IP、同目标 IP（不分端口）四组，没有
    同手法（签名/tag/MITRE technique）分组；每组上限 200 而非 PLAN 的 50。
  - 列表首屏展示每条告警的持久 triage 状态（来自 `GET /api/v1/alerts` 的
    `triage_status`，本地已打开抽屉/已执行处置的缓存优先）；告警次数列同切片
    补齐，口径与降级行为见文末「告警列表确认状态与告警次数」。
  - 抽屉内抑制列表与 PCAP 列表都只请求前 50 条；抑制列表有截断提示，PCAP
    列表未做“加载更多”。
  - svelte-check 原有 2 个 `state_referenced_locally` 警告（详情组件按
    `selectedKey` 重挂载，初始捕获是有意行为）已于 2026-12-23 用 `untrack` 捕获
    初始 prop 消除（当前 0 errors / 0 warnings）。
  - Vitest 仍为 node 环境，没有浏览器 E2E（S8 已补 Playwright 浏览器级 E2E，见下方
    「P3 S8」）；ClickHouse 真实数据面未冒烟
    （临时 Open 模式冒烟只验证了状态高精度 ID、抑制 409/204 与 SSE 200，
    ClickHouse HTTP 需要密码导致告警/关联/时间线/PCAP 查询返回 500）。

## P3 S5 前端统计驾驶舱（S5，已完成切片）

- **定位与导航**：`/` 仍重定向 `/alerts`，首屏 triage 不变；导航第二项
  `/dashboard` 改为“统计”并去掉建设中标记。页面明确标注次要统计视图与数据源
  `GET /api/v1/dashboard`，显示有效窗口、环比对照窗口、趋势桶粒度与查询时间。
- **筛选与 URL**：复用 `web/src/lib/alerts/filters.ts` 全部解析/序列化/校验/
  URL 同步函数，经 `web/src/lib/dashboard/params.ts` 薄封装保持两个页面参数
  语法不漂移；筛选栏支持时间预设（1h/24h/7d/30d）与自定义 from/to、severity、
  event_type、asset、sensor_id、signature_id、q。筛选写入 URL（`goto` 客户端
  replaceState 与 `$page.url.search` 回填，刷新/分享/前进后退一致；原因同 S3
  的 S8 修正），每次筛选变化整页重新请求 dashboard，所有模块共用同一响应。URL 同步先校验原始 search
  （`decideDashboardUrlSync` / `decideAlertUrlSync`），归一化后相等但原始 token
  非法时仍进入错误态；非法分支推进请求票据废弃在途响应，错误态下“刷新”不发
  非法筛选请求（dashboard 与 `/alerts` 都有守卫并引导重置）。
- **模块与状态**：工作台四卡（待处理、总告警、高危、处置进度，含 4 状态堆叠条
  与处置率），`triage_truncated=true` 显示 5000 条截断提示；Sankey 为
  来源 → 事件类型 → 目标 → 资产组（ECharts SVG，按 kind 分层着色，资产组空
  标签兜底“未分组”，关系上限 500 条，每列按节点流量保留前 8 个真实节点、
  其余合并为每列一个「其他（合并）」节点（每列 ≤9、四列 ≤36），合并节点
  不可点击/不可筛选且不进入资产组下钻；`truncated=true` 提示仅展示前 500 条
  关系；超 48 节点隐藏文字标签保留为防御（新上限下真实数据最多 36 节点）；
  存在合并节点时页脚提示「每列仅展示流量前 8 个节点，其余合并为“其他（合并）”，
  不可点击筛选」）；
  事件类型环图 + 可点击图例 + 总数，统计表含数量/占比/高危数/处置率/环比
  （`change_rate=null` 显示“—”，悬浮显示 `previous_count`）；时间趋势为柱状
  总数 + 折线高危，轴标签按 `bucket_seconds` 选择格式；Top 10 来源/目标表；最近
  20 条事件表（`alert_id` 保持字符串）。加载骨架、合法零值空状态、中文
  `ApiError` 重试态与 503 固定文案均覆盖。
- **图表实现**：纯数据映射在 `web/src/lib/dashboard/charts.ts`（Sankey/环图/
  趋势的 option、tooltip HTML 转义、kind 颜色/层级、eventType 稳定配色），
  Sankey 节点 `value` 由过滤后的 links 汇总（incoming/outgoing 取较大值）写入
  节点数据，保证真实 ECharts hover 的计数正确；Vitest node 环境直接测 option
  构造函数。`EChart.svelte` 在 `onMount` 动态 `import('echarts')` 并用
  ResizeObserver 自适应；加载失败显示“重试加载图表”按钮，点击会重新 import 并
  挂载实例，卸载时清理 observer/实例并废弃在途加载。
- **交互与 `/alerts` 深链**：点击事件类型图例、环图扇区、统计表行、Sankey
  事件类型节点会切换 `event_type` 筛选并写 URL：多选时点击已选 token 真正从
  逗号列表移除该 token，单 token 时清空，未选 token 追加；`isEventTypeActive`
  按 token 判定高亮与文案。最近事件行跳转 `/alerts`，带当前筛选 + 有效窗口
  `from`/`to` + `alert_id`；`/alerts` 在完整 search 变化时单独比较 `alert_id`
  （新增/变更/清除都能触发，即使归一化筛选相等），清除 `alert_id` 关闭抽屉，
  筛选变化写出 URL 时丢弃 `alert_id`。读取 `alert_id` 先用
  `parseFocusAlertId` 校验十进制 u64 范围（非法发中文提示且不发请求），再先用
  已加载列表定位，否则用 `getAlert(alert_id, {from,to,sensor_id})` 取详情；
  `getAlert` 返回后用 focus token 与当前 focus id 校验，期间筛选或焦点变化则
  丢弃旧响应，不打开与当前上下文不一致的抽屉。
- **契约缺口（按现有契约实现，未改后端）**：
  - `RecentEvent` 不含 `sensor_id`，深链用有效窗口 + `alert_id` 定位；若告警
    在窗口外或查询失败，抽屉改为显示定位失败提示。
  - 布局无横向滚动：工作台 `md:grid-cols-2 xl:grid-cols-4`（1440/1920 四块一
    排、1080 2×2、720 单列降级）；表格在窄屏转为多行标签卡片，桌面保持高密度
    网格。
- **测试与已知缺口**：新增 `alerts/deepLink.test.ts`（`alert_id` u64 校验、
  深链新增/变更/清除与非法 URL 判定、focus token 竞态守卫），
  `dashboard/params.test.ts`（参数复用/校验/非法原始 token 判定、多 event_type
  token 切换/移除、跳转 query）、`format.test.ts`（工作台汇总零值、环比 null、
  占比、资产组、IPv6 host:port、桶粒度/轴格式）、`charts.test.ts`（Sankey/环图/
  趋势 option 映射、Sankey 节点 link 汇总计数、tooltip 转义、节点限制、空数据）、
  `requests.test.ts`（`listDashboard` query、503 固定文案、401 回调）。Vitest 仍
  为 node 环境，图表未做 DOM/浏览器渲染与 1920/1440/1080/720 视觉验收；ECharts
  全量 chunk 触发构建 >500 kB 体积提示（仅图表挂载时动态加载）；动态 import
  失败重试按钮没有 DOM 测试。

## P3 S7 规则、资产与传感器页（S7，已完成切片）

- **路由与导航**：`/rules`、`/assets`、`/sensor` 从 `PlaceholderPage` 换成真实
  API 页面，`nav.ts` 去掉这三项的 `pending` 标记；`/settings` 仍为建设中占位。
  三页沿用浅色驾驶舱样式（白卡片、slate 边框、中文标签、窄屏卡片降级无页面
  级横向滚动），请求统一走 `client.ts` 的 `createApiClient` fetch 包装
  （CSRF、Bearer、401 epoch 语义未改）。
- **规则页 `/rules`**：并行请求 `GET /api/v1/rules` 与
  `GET /api/v1/rules/sources`；展示 `enabled`、`current_version`、`rules`、
  `next_scheduled`、`next_retry`、`consecutive_failures`、`last_error`、
  `last_update`（status/version/message/rules/added/removed/changed）和
  `task`（kind/state/check/started_at/finished_at/id/version/message）。
  源表展示后端实际字段 `name/url/enabled/status/rules/last_success/message/
  consecutive_failures/next_retry`。更新按钮调用
  `POST /api/v1/rules/update`，可选 `check=true`（只读检查）与 `force=true`
  （跳过最小规则比例检查）；回滚按钮两步确认后调用
  `POST /api/v1/rules/rollback`。操作均按 `effective_role === admin` 判定，
  非 admin 禁用按钮并显示只读原因；后台任务 `state=running` 时每 1.5s 轮询
  `GET /rules`，组件销毁清理定时器。409 显示已有任务运行；403 `csrf_failed`
  复用 `describeApiError` 的凭证过期文案，仅 403 `forbidden` 提示仅管理员；
  其余错误用中文 `describeApiError`。操作后重新拉取状态与源列表。
- **规则契约缺口（页面显式标注“后端暂未提供”）**：没有版本历史列表/可用
  回滚版本查询接口；逐条规则 diff 明细/规则级历史后端仅有 `last_update` 的
  `rules`/`added`/`removed`/`changed` 计数与 `task.message` 摘要；没有
  本地覆盖/自定义规则读写接口；`RuleSourceView` 无独立源类型字段（后续 IPsum/
  `ip-list` 切片已暴露只读 `format` 字段，见文末）；任务状态
  为进程内状态，重启丢失。
- **资产页 `/assets`**：`GET /api/v1/assets` 一次返回全部资产（后端无分页
  参数；流影切片 5 已补 keyset 分页/搜索与资产画像，见文末），按后端顺序展示名称、类型、关键级别、group/owner/tags/description
  与网段；新增/编辑用 `POST /assets` 与 `PUT /assets/{id}`（`client.ts` 同时
  提供 `patchAsset` 覆盖 PATCH 别名），删除与移除网段均为两步确认，追加网段用
  `POST /assets/{id}/networks`，移除用
  `DELETE /assets/{id}/networks/{network_id}`，DELETE 仅 204 视为成功。写操作
  仅 `effective_role === admin` 可用，其他角色显示只读提示并禁用写按钮与表单。
  `web/src/lib/assets/model.ts` 校验名称必填、`asset_type`/`criticality` 枚举
  （与后端一致）、IPv4/IPv6/CIDR 按后端 `normalize_cidr` 形状校验（支持裸 IP
  默认 /32 或 /128、前缀范围、IPv4-mapped IPv6）。后端 400 会返回
  `field:"name"`/`"asset_type"`/`"criticality"`/`"cidr"`，前端映射到对应
  表单字段；未知字段或 `field:"body"`（如 `AssetError::Invalid` 通用错误）
  作为表单/页级中文错误展示，409/404/403 用中文文案。标签输入按逗号/中文
  逗号/换行拆分，但编辑已有资产时表单保留原始 `tags` 数组，仅当当前输入与
  初始显示文本不同时才重新拆分（改回原文本仍保留原数组），避免含逗号/换行
  的标签被静默拆坏。保存/删除/网段变更进行中时冻结卡片级新增/编辑/删除与
  网段操作按钮，并禁用资产表单的输入/提交/取消；`saveAsset` 入口同样拒绝
  并发提交；保存成功仅在 `editor.key` 仍是发起请求的那一份时才关闭表单，
  避免旧请求返回关掉新打开的编辑表单。
- **传感器页 `/sensor`**：`GET /api/v1/sensor` 全部实际字段按采集、EVE 管线、
  spool、存储/抓包分组展示，提供总体健康徽标（storage/schema/ingest/eve）、
  `eve_connected`、ClickHouse 与 schema 徽标、队列与 spool 占用进度条、累计
  计数器告警着色、`pcap=null` 空态；不再显示原始 JSON 折叠区。支持手动刷新
  与 3/5/10 秒可选自动轮询（默认关闭），`$effect` 清理 interval，组件销毁
  废弃在途请求；旧数据刷新失败保留当前内容并显示错误条。页面在渲染前对
  `capture`/`ingest`/`spool`/`storage`（以及非 null 的 `pcap`）做最小存在性
  判断，异常响应仅显示结构异常提示文字而不整页崩溃；`formatTimestamp`
  对空/无效时间显示为“—”。指标格式、结构检查与健康判定纯函数在
  `web/src/lib/sensor/format.ts`。
- **传感器契约缺口（页面显式标注）**：后端未提供瞬时 pps、带宽、EVE 延迟、
  磁盘剩余空间字段；页面“平均包速率”由累计 `kernel_packets` ÷
  `capture.uptime_seconds` 推算，丢包占比同样基于累计计数；磁盘只展示 spool
  `bytes/max_bytes` 与 `files/max_files` 预算占用。P4 S2 已通过
  `GET /api/v1/sensor` 补齐窗口 pps、EVE 延迟、last_event_at、接口 up/down、
  data_dir/flows_dir 磁盘、规则摘要、活跃告警与 ClickHouse parts/磁盘；带宽和
  flow/stream memcap 仍明确为 `not_collected`，页面尚未消费这些新字段。
- **技术债**：`/api/v1/sensor` 的 u64 计数器按 JSON number 传输，超过 2^53
  时会在浏览器丢失精度（后端未改为字符串）；无效/空时间戳目前统一显示
  “—”，不区分“字段缺失”与“格式无效”。
- **测试**：新增 `assets/model.test.ts`（CIDR/IPv4/IPv6 校验、表单/网段校验、
  标签原样保留与改动后拆分、请求体映射、真实 `body`/`cidr` 400 错误映射、
  admin 权限与变更忙碌判定）、`rules/format.test.ts`（源/更新/任务状态映射、
  轮询判定、`effective_role` 权限、409/403 forbidden/csrf_failed 文案）、
  `sensor/format.test.ts`（健康判定、结构缺块检查、轮询 tick 判定、比例/速率/
  uptime/队列与 spool 计算）、`api/resources.test.ts`（规则/资产/传感器端点
  URL、`check=true`/`force=true` 查询参数、POST/PUT/PATCH/网段请求 body、
  CSRF 与 rollback CSRF、401 epoch 上报、DELETE 204 语义与错误信封）。
  `svelte-check` 0 errors，仅保留原有 `AlertDrawer.svelte` 的 2 个警告；Vitest
  保持 node 环境，无浏览器 E2E。

## P3 S4 后端配置管理（已提交，契约与约定）

- **desired 与版本表（内部记录；对外版本/回滚 API 已移除，见文末 settings-simple）**：`settings_desired` 是单行（`id=1`）的脱敏 TOML（`config_toml`）、已配置密钥键名 JSON（`secret_keys`）与更新者/时间；首次 PATCH/导入/启动 seed 时从配置文件初始化（`ensure_initialized`），未初始化的 GET 直接以文件配置作为 desired 只读视图且不写库。`config_versions` 每次 apply/import 尝试递增 `version`：成功行 `status='applied'` 并把旧 `applied` 改为 `superseded`，成功后 `settings_desired` 对齐到该版本；校验/生成/提交失败记录 `status='rejected'`（`status_message` 为摘要），并把 `settings_desired` 与 pending secret 恢复到上一 applied 基线。版本行包含内部 `diff`、`config_toml`（脱敏快照）、`secret_keys`、`files`（路径+SHA-256）、`source_version`、`actor_id`/`actor_username`；内部查询按 `version DESC`，不再向用户/API 暴露 `GET /settings/versions*` 或 `POST /settings/rollback`。
- **PATCH/PUT 与 apply**：`PATCH /api/v1/settings`（PUT 别名）按 `SettingsPatch` 字段部分合并到 desired、校验 `Config::validate` 并落库，不生成文件也不激活；`POST /api/v1/settings/apply` 再校验配置、生成运行时文件、以临时文件+rename 原子替换、记录内部应用快照、提交 pending secrets 并激活热更新项；`?regenerate=true` 即使无待生效变更也重生成文件，作为 drift 修复入口。rejected 记录时机需要区分：`PATCH` 的字段/配置校验失败直接返回 400，不写 `config_versions`；回滚 API 已移除（不再有回滚前置 404/409 分支）；`import` 的 TOML 解析、大小（≤256 KiB）/secrets 条数（≤128）、密钥键、bootstrap 与候选配置校验都在进入 `apply_locked` 前返回 400，不产生 rejected。只有 `apply` 的候选 `Config::validate`/bootstrap 校验失败（先 `fail_apply` 记录 rejected 并把 desired/pending secret 恢复到上一 applied 基线，再返回 400），以及 `import` 已写入 desired 并进入 apply 流程后的校验、生成文件、写入文件、secret 提交或 SQLite 事务失败才记录 rejected 行。校验类错误统一 400 `invalid_argument`（带 `field`，`config_validation_error` 取第一条问题冒号前的键，多个问题用 `; ` 拼接）；校验通过之后的生成文件/写入/secret 提交/事务失败才返回 500 `code=apply_failed` 固定文案 `configuration apply failed; previous version preserved`，具体详情只写日志。进入 apply 流程后的失败保留当前生效配置并留内部 rejected 行（不再有用户可见版本历史/回滚）。
- **bootstrap 键不可改**：`paths.{data_dir,log_dir,run_dir,pcap_dir}`、`server.bind`、`server.web_root`、`storage.sqlite.path`、`suricata.{binary,eve_socket,socket_group,command_socket,config_path,reload_command}`、`doctor` 由 `ensure_bootstrap_unchanged` 在 apply 与 import 时拒绝修改（400 `invalid_argument`，`field` 为该键）；PATCH schema 本身不暴露这些键。`GET /api/v1/settings` 也不返回 bootstrap 字段，只返回可编辑摘要与规则源摘要。
- **secret 存储与掩码语义**：secret 值不写入 SQLite、内部应用快照、导出、日志或审计。活动值在 `paths.data_dir/secrets/active`（目录 0700/文件 0600，可用 `SENTINEL_SECRET_DIR` 重定位），待生效值在 `secrets/pending`（`*.clear` 标记显式清除），只读回退可读 `$CREDENTIALS_DIRECTORY`。PATCH/import 省略或 `"***"` 保持、`""` 清除、其他值设置；只有成功 apply 才把 pending 提交到 active 并清空 pending，apply 失败回滚 pending。GET 仅返回 `storage_clickhouse_password="***"`（或空串）+ `storage_clickhouse_password_configured`，规则源只返回 `auth_key_configured` 与脱敏 URL（保留 `{auth_key}` 模板字面且不做字面遮盖；旧配置无占位符时，已配置 key 的字面值在 URL 的 path/query 内以 `***` 替换）。内部构建 diff 时 secret 只出现 `# secret <key>: configured / updated (***) / cleared` 注释；对外响应不再返回 diff，回滚 API 已移除。
- **生成文件与 drift**：每次 apply 生成 5 个文件：`<paths.run_dir>/suricata.yaml`、`<paths.data_dir>/generated/rules-include.yaml`、`retention-policy.json`、`syslog.json`、`sentinel.toml`（脱敏）。写入前校验目标位于受控目录、拒绝符号链接/非普通文件，保留旧内容以便失败回滚；每版本记录文件路径与 SHA-256。GET/apply 后按 `drift_for_files` 比较磁盘实际哈希，文件缺失或内容不同即 `drift=true` 并在 `drift_files` 列出（expected/actual/exists）；修复入口是 `POST /api/v1/settings/apply?regenerate=true`。
- **热改 vs 需要重启**：`changed_keys` 把 `syslog.*`、`pcap.{retention_days,max_bytes,disk_high_watermark,per_flow_max_bytes,extract_before_sec,extract_after_sec}` 与 `ai.*` 标为 hot，其余（采集、ingest、storage、auth、rules、geoip、`pcap.enabled/ring_dir/flows_dir/full_capture_ring` 等）非 hot。`syslog.*`/`pcap.*` 的 hot 键只有在对应 runtime hook 已挂载（syslog forwarder/service、PCAP runtime）时才进 apply 响应的 `applied_runtime`（syslog 重建 sender 并优雅关闭旧实例，PCAP 更新 runtime）；`ai.*` 由 applied config 直接供新请求读取，无额外 runtime hook，变更后进入 `applied_runtime` 且无需重启（不进入 `needs_restart`，与 STD-3 一致）。`needs_restart` 按进程启动配置与当前 applied 快照的差异计算（不限于本次 apply），GET 与 apply 都返回，必须重启 `sentinel serve` 才生效。
- **错误摘要化与校验**：`SettingsError::InvalidField`/`InvalidConfig` 映射 400 并带 `field`（配置校验取第一条消息冒号前的键，例如 `capture.threads`，多个问题以 `; ` 拼接）；`ApplyFailed`/`Internal` 只回固定摘要，详情写 tracing error；版本/回滚相关 404/409 分支已随 API 移除。内部 diff 构建上限 512 KiB / 2000 行 / 1e6 LCS 单元，超出时省略或截断并写中文/英文注释；读取内部快照时再次 sanitize URL 凭据。
- **导入导出**：`GET /settings/export` 取最新 applied 快照（无则当前文件配置），`export_toml` 把已配置 ClickHouse 密码替换为 `"***"` 并列出 `secrets_configured` 键名；对外响应不含 `version` 字段（内部 `SettingsExport.version` 保留给 CLI `sentinel config export` 与 backup manifest）。`POST /settings/import` 限制 TOML ≤256 KiB、secrets ≤128 项，校验 TOML、bootstrap、支持密钥键（`storage.clickhouse.password`、`rules.sources.<name>.auth_key`），内联密码/auth_key 与 `secrets` 覆盖使用同一 `***`/空串/新值语义，移除规则源时清理其 auth_key；先写 desired 再 apply，校验失败 400 保留旧 desired。
- **审计与令牌**：settings 相关审计 `object_type='settings'`：`settings.update`（成功/失败）、`settings.apply`（成功 `object_id=None`）、`settings.export`、`settings.import`（成功 `object_id=None`）、`settings.syslog_test`（`object_id='syslog'`）；不记录任何 secret 值。`settings.rollback` 代码路径已删除（历史审计记录仍可能带 rollback）。`/api/v1/audit*` 与 `/api/v1/settings*` 读写都仅 admin（analyst/viewer 403 forbidden），`/audit` 为 `created_at DESC, id DESC` keyset 游标分页并支持 `action`/`actor_id` 精确过滤。`POST /settings/syslog/test` 用当前生效 config 构造 throwaway sender，`syslog.enabled=false` 回 409，收集端失败回 503。令牌：`GET /auth/tokens` 返回调用者名下令牌（任意已认证角色）；`POST /auth/tokens` 仅 admin（open 模式匿名回 403 `anonymous`），明文只在创建响应出现一次；`DELETE /auth/tokens/{id}` admin 可删任意、其他角色仅删自己的，成功 204；本地用户管理当时只有 CLI，流影切片 4 已新增 HTTP 用户管理（见文末）。

## P3 S6 前端设置页（历史切片，已被 settings-simple 取代；现状见文末）

> **历史记录（非现状）**：本节正文为 S6 当时的设置页实现记录（含 `draft_pending`/diff/版本历史/回滚描述），已被 `settings-simple` 取代；当前为 6 标签页与顶栏保存即生效、无版本/草稿/回滚入口与 API，现状见文末「设置页简化：保存生效、移除版本/草稿/回滚（settings-simple）」节。内部 `config_versions` 表仍保留供重启恢复/备份/CLI/drift 使用。

- **路由与权限**：`/settings` 替换占位页，`nav.ts` 去掉 `pending` 标记；页面按 `effective_role === 'admin'` 判定权限（viewer/analyst 显示“仅管理员可访问配置管理”、角色说明与返回 `/alerts` 链接，不渲染表单也不发配置请求）。开放模式匿名身份（`effective_role=admin`）可查看配置，但令牌创建被禁用并显示匿名限制说明。所有请求经 `client.ts` 统一客户端（CSRF、Bearer、401 epoch、ApiError 字段保持原语义）。
- **配置编辑**：字段目录与中文标签在 `web/src/lib/settings/model.ts`，按采集与传感器、PCAP 提取、ClickHouse 存储、syslog 外发、GeoIP、规则调度、认证安全 7 组切换，覆盖当前 `SettingsPatch` 全部可编辑字段；`rule_sources` 展示规则源摘要，URL/启停只读（URL 保留 `{auth_key}` 模板字面），Auth-Key 通过 write-only 字段 `rule_source_auth_keys` 三态提交（占位符模式要求路径安全字符，见文末切片），`rules.sources` 非热更新需 apply 后重启，bootstrap 键列表只读说明（GET 不返回）。表单保存时只提交相对初始快照有改动的字段并做本地中文校验（含 pcap 单流上限 ≤ 总容量预算联合校验、ClickHouse URL 仅接受小写 http/https、syslog 主机 ≤255 字符、URL 模板 ≤4096 字符、导入 TOML ≤256 KiB / secrets ≤128 条）；ClickHouse 密码以“保持不变（省略）/设置新值/清除（发送空串）”三态处理，已配置值绝不回填，新密码拒绝空串与 `***`；导入/确认框不显示 secret 值。服务端 400 的扁平字段名（如 `capture_threads`）、点分键（`capture.threads`）、组合字段（`syslog.tls_cert and syslog.tls_key`）映射到表单字段，bootstrap/`body`/`config_toml`/`secrets` 作为页级或导入字段错误；修改字段或密码模式时清除该字段旧 server error；错误文案按上下文中文映射（含后端 `0.9 must be in (0.0, 1.0]` 形式、导入 262144 字节/128 条上限、回滚 409 的 rejected/无快照原因、403/404/409/500 apply_failed/503 syslog 等）。手动刷新成功后若无未保存草稿则 remount 表单显示最新 desired；有草稿则保留并提示表单基于旧快照，“重置更改”与横幅按钮都会放弃草稿并 remount 最新配置。编辑 `syslog_tls_key`/`syslog_tls_cert` 任一字段会同时清除两者的旧组合 server error。
- **Diff、应用、漂移与版本**：`web/src/lib/settings/diff.ts` 解析后端 `--- applied/+++ desired`、`#` 注释、`+/-/ ` 行，输出新增/删除/未变/备注中文标签、字段中文标签与计数（滚动区、折行，无横向滚动）；PATCH 后展示 `draft_pending` 与 diff 提醒需 apply。apply 结果展示响应字段 `version`/`status`/`message`、`applied_runtime` 热生效键、`needs_restart` 待重启键（附中文标签）、生成文件哈希与 diff（`applied_version` 是 GET /settings 摘要字段，不是 apply 响应字段）；drift=true 时列出文件（期望/实际哈希/缺失）并提供一键 `regenerate=true` 修复。版本历史展示时间、操作人（用户名/用户 ID/CLI）、状态徽标（applied/superseded/rejected）、来源版本、摘要、文件数；默认 `limit=50`，页面提供 50/100/200/500 条选择（契约上限 500，无更高分页，超过所选条数的历史需调大 limit 或直接按版本号查询详情）；详情按需 `GET /settings/versions/{version}` 展示 diff、`config_toml` 快照、secret 键名与文件哈希；回滚仅对 applied/superseded 提供两步确认，成功后提示并刷新，明确说明 secret 值保留当前、不随版本恢复；失败后刷新以便看到 rejected 记录。版本加载（loadAll/loadVersions）用独立票据避免并发写状态，标签切换与其它写操作在 saving/applying/rollingBack/导入/令牌写/syslog 测试进行中被禁用。
- **导入导出与 syslog 测试**：导出调用 `GET /settings/export` 展示格式/时间/版本/已配置密钥键名/脱敏 TOML，可复制或下载 `sentinel-settings-v<version>.toml`；导入粘贴 `config_toml` 与可选 `key=value` secrets 行（`***` 保持、空串清除、其他新值），校验并展示两步确认摘要（TOML 字节数、secret 键名与动作标签，不显示值），确认后 `POST /settings/import` 并立即刷新结果；bootstrap 只读键与 `***`/空串语义在页面明示，400/500 中文错误展示。syslog 测试卡片调用 `POST /settings/syslog/test`，展示目标 host:port/protocol 或 409/503 中文提示。
- **审计与令牌**：审计标签页按 `GET /audit` 的 `limit`/`cursor`/`action`/`actor_id` 查询（每页 20/50/100/200）；点击“查询”时记录实际提交的 `{limit, action, actor_id}` 快照，“加载更多”只用该快照加 `next_cursor`，若筛选输入与快照不一致则禁用加载更多并提示先重新查询，首屏错误与加载更多错误分离；展示时间、操作者、动作中文标签、对象、结果徽标、来源 IP 与行 ID，不展示未返回的敏感细节。令牌标签页列出当前账号令牌（列表加载与创建后刷新用 requestId 防竞态）、创建表单（name/scope/ttl_days 1–3650 校验）、创建成功后高亮一次性明文并提示只显示一次（可复制，关闭后不可再查看）、吊销两步确认（204 才成功，404 提示并刷新）。页面顶部（所有标签页可见）和令牌面板当时说明本地用户管理仅通过 CLI `sentinel user add/reset/...`、无 HTTP 用户接口（流影切片 4 已改为 `/settings → 用户` + CLI 应急，见文末）；令牌列表只含本人令牌。后端 RBAC 现状：GET /auth/tokens 与 DELETE /auth/tokens/{id}（仅本人）对任意已认证角色可用，POST /auth/tokens 仅 admin、DELETE 允许 admin 删任意（open 模式匿名写返回 403 `anonymous`）；前端 `/settings` 页面只对 admin 展示，非 admin 看不到令牌区域。
- **测试与已知缺口**：新增 `settings/model.test.ts`（表单映射、dirty 只传改动字段、本地校验含 pcap 联合/URL 小写/syslog 长度、secret 三态与边界、分组计数、权限/匿名令牌限制、错误字段映射、范围/导入上限/错误中文映射）、`settings/diff.test.ts`（diff 解析、标签、注释本地化、计数）、`settings/format.test.ts`（审计/令牌格式化、导入 secrets 解析与动作、导出文件名/模板、导入字节/条数上限、令牌表单输入构建）、`api/settings.test.ts`（settings/apply/export/import/syslog/audit/tokens 端点 URL、query、body、CSRF、204/400/409/401 epoch；versions/rollback 端点已移除，见文末 settings-simple）。`ci.sh web` 全通过且 `svelte-check` 0 errors（仅保留原有 `AlertDrawer.svelte` 2 个警告），`pnpm -C web build` 通过；Vitest 仍为 node 环境，未做 DOM/浏览器 E2E 与 1920/1440/1080/720 视觉验收，未对测试服务器 running `sentinel serve` 做真实交互冒烟。契约与已知缺口：本地校验只是前置提示，后端配置校验仍是最终裁决，部分约束（URL 完整语法/端口/跨字段关系等）以后端 400 field 映射与中文文案为准；导入 TOML 字节数按 trim 后的文本估算（后端最终校验原始请求体）；GET /settings 不返回 bootstrap 字段；PATCH 不包含规则源增删改（仅规则源 Auth-Key 三态字段，规则源 URL/启停仍需导入配置 TOML）；审计行当时无独立 details 字段（流影切片 4 已补，见文末）；令牌列表不返回他人令牌；当时无 HTTP 用户管理接口（流影切片 4 已补，见文末）；导入 secrets 文本行首尾空白会被忽略（不适合需要保留首尾空白的密钥）。


## P3 S9 flow_id 字符串化与驾驶舱筛选联动（已完成切片）

- **对外 `flow_id`/`alert_id` 全链路字符串**：与既有约定一致，所有 API 响应
  里的 `flow_id` 用十进制字符串（`AlertItem`/告警详情/关联组、
  `TimelineEntry` 与 `AlertTimelineResponse.flow_id`、`PcapItem`、`FlowItem`、
  `EventItem`）；路径与查询参数也统一声明为 string（`/api/v1/pcap/{flow_id}`、
  `/api/v1/pcap?flow_id=&alert_id=`、`/api/v1/flows?flow_id=`、
  `/api/v1/events/{event_type}?flow_id=`、`/api/v1/alerts/{alert_id}` 及其
  related/timeline/state 子路径），服务端仍按十进制解析为完整 `u64`，非法/
  超范围保持既有 400，路径穿越拒绝行为不变。OpenAPI/schema 中这些响应字段与
  路径/查询参数类型都是 `string`；前端 `client.ts` 直接传字符串（移除了
  `uint64Param` number 强转），`AlertDrawer` 的流 ID、时间线、PCAP 列表与下载
  不再做 `String(number)` 转换；新增 19/20 位大整数请求 URL、序列化与展示测试。
- **共享筛选参数新增 `src_ip`/`dst_ip`/`dst_port`/`asset_group`**：由
  `api/alerts.rs` 的 `AlertFilters` 统一解析、校验并下推到 ClickHouse
  `/api/v1/alerts` 与 `/api/v1/dashboard` 的所有查询（工作台、来源/目标排行、
  类型统计与环比、趋势、最近事件、Sankey）。
  - `src_ip`/`dst_ip` 为单个 IPv4 或 IPv6 地址：用 `enrich::asset::canonical_ip`
    规范化，IPv4-mapped IPv6（`::ffff:a.b.c.d`）折叠为点分 IPv4、IPv6 压缩小写；
    SQL 条件为 `alerts.src_ip = toIPv6(?)` / `alerts.dest_ip = toIPv6(?)`。
  - `dst_port` 为 0–65535 的 `u16` 全范围（`0` 是 ingest 缺失端口的默认值，
    OpenAPI `minimum=0`/`maximum=65535`）；SQL 条件 `alerts.dest_port = ?`。
    Top 目标排行与 Sankey target `:0` 节点点击会写入 `dst_port=0` 并正常命中。
    后端 400 文案与前端校验/URL/SSE 匹配同步。
  - `asset_group` 为单个非空字符串，UTF-8 上限 256 字节；资产写 API
    （`POST/PUT/PATCH /api/v1/assets`）的 `group` 同步做 trim、空值归一为
    `null`、超 256 UTF-8 字节返回 400 `field=group`，与过滤口径一致。
    口径（`/alerts` 与 `/dashboard` 完全共用同一谓词）：目标资产属于该组——按
    当前 SQLite 资产表解析，目标 IP 落入该组任一资产网段的 IPv6 范围（区间含
    首尾，IPv4 映射到 `::ffff:0:0/96`），或告警行的 `dst_asset` 是该组资产名；
    另保留 `alerts.dst_asset <> '' AND alerts.asset_group = ?` 作为存量/最小数据
    兜底。现有 `asset` 参数仍是存量字段 `src_asset`/`dst_asset` 的逗号列表匹配
    （源或目标资产名），不会被扩展为组名；跨组网段重叠时按任一命中（不做最长
    前缀消歧），当前资产表重命名组后历史行以资产表为准、兜底可能命中已不在该组
    的存量 `dst_asset` 行。`enrich::asset::ipv6_range` 补 `/0`、`/32`、`/128`、
    IPv4-mapped CIDR 与非法输入边界单测；live 测试分别隔离资产名分支
    （`dst_asset=db`、行 `asset_group` 为空）、网段分支与存量兜底分支，并固定
    “兜底选中但当前资产表展示为空”的预期（见 `tests/alerts_filters.rs`）。
- **前端筛选与驾驶舱联动**：
  - `web/src/lib/alerts/filters.ts` 增加四个字段的 URL 解析/序列化/校验/SSE
    客户端匹配，IP 校验与规范化与后端一致（含 `::ffff:` 与 IPv6 压缩）、端口
    0–65535、`asset_group` 256 UTF-8 字节上限，显式空 query 值报错；
    `dst_port=0` 与其它端口一样规范化/写入/匹配；`/alerts` 与 `/dashboard`
    筛选区都增加对应输入。
  - `web/src/lib/dashboard/links.ts` 增加纯函数（排行来源→`src_ip`、目标→
    `dst_ip`+`dst_port`、Sankey 节点 id 解析→`src_ip`/`dst_ip`(+`dst_port`)/
    `asset_group`，`target:ip:port` 从最后一个冒号拆分以兼容 IPv6；
    `group:__ungrouped__` 无筛选值返回 null；四个合成合并节点精确 id
    `src:__other__`/`type:__other__`/`target:__other__`/`group:__other__`
    （`isOtherSankeyNode`，精确匹配而非后缀）同样无筛选值/不参与点击；以
    `:__other__` 结尾的真实 id 如 `group:foo:__other__` 仍按原规则解析）。
    驾驶舱点击 Top 来源/目标行与
    Sankey 来源/目标/资产组节点写入筛选并在本页刷新所有模块、同步 URL；事件
    类型节点/扇区/图例的切换语义保留；移除“后端暂不支持”提示，tooltip/说明
    更新；页面保留“在告警页查看当前筛选”入口。
  - `/dashboard` 与 `/alerts` 深链/刷新/前进后退继续沿用共享 URL 同步纯函数；
    `/alerts` 筛选变化会丢弃 `alert_id`，`/dashboard` 深链携带新筛选。
- **测试与真实后端验证**：新增/更新 Rust 单元与集成测试
  （`api::alerts` 字段规范化/校验/asset_group 谓词/flow_id 序列化、`api::mod`
  契约测试对路径/查询大整数参数 `type=="string"` 与 `dst_port` min/max 断言、
  `enrich::asset` 的 `ipv6_range` 边界单测、`tests/api_surface.rs` 资产 `group`
  trim/长度校验、`tests/alerts_filters.rs` 的 400 field 共用校验与 live
  ClickHouse 测试；两个 live 测试使用 `tests/support` 的 RAII drop guard，断言
  失败也会清理独立测试库）、OpenAPI 文档与
  `docs/openapi.json`/`web/src/lib/api/schema.ts` 重新生成；前端更新
  filters/deepLink/params/links/actions/format/requests/charts 测试并移除
  client 的 number 强转。在测试服务器 `sentinel-dev` 实测（ClickHouse 密码由
  `SENTINEL_TEST_CLICKHOUSE_PASSWORD=<test-ch-password>` 提供）：
  `SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test alerts_filters --
  --ignored` 与 `--test dashboard -- --ignored` 均通过（使用独立库
  `sentinel_p3_s9_test` 并由 drop guard 清理，未触碰主库 `sentinel`）；另用
  临时 `sentinel serve`（`auth.require_auth=false`、临时目录、独立库
  `sentinel_p3_s9_smoke`，已清理）curl 冒烟验证 `/alerts` 与 `/dashboard`
  新筛选命中（含 `dst_port=0` 可接受/命中）、IPv4-mapped 输入、19 位
  `flow_id` 字符串、告警详情、PCAP 列表与 `dst_port=65536` 的 400 响应。
  `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --
  -D warnings`、`cargo test --workspace`、`bash scripts/openapi-check.sh` 与
  `bash scripts/ci.sh rust web openapi embed` 全部通过（`svelte-check` 0 errors、
  仍仅原有 `AlertDrawer.svelte` 2 条警告）。
- **已知限制**：`asset_group` 的网段匹配按组内资产网段区间任一命中，不计算与
  其他组重叠网段的最长前缀；存量兜底命中（`dst_asset` 非空且行 `asset_group`
  等于筛选组）可能出现在当前资产表已将该资产改名/移组的场景，此时列表筛选
  选中该行而 `/dashboard` 目标资产组展示按当前资产表可能为空或另一组，这是
  预期口径（live 测试已固定该断言）；`filters.ts` 的客户端 SSE 匹配只能用告警
  行的 `asset_group` 字段做近似判断，后端资产表动态匹配/兜底仍是列表与统计的
  权威来源；`/api/v1/alerts?q=` 仍未实现全文检索；Vitest 仍为 node 环境，
  DOM/浏览器 E2E 与响应式视觉验收已在 S8 补齐（见下方
  「P3 S8 端到端测试、全量门禁与文档收口」）。


## P3 S8 端到端测试、全量门禁与文档收口（历史切片，设置页流程已被后续 #29 与 settings-simple 取代；现状见文末）

> **历史记录（非现状）**：以下设置页 E2E 流程（草稿/版本详情 diff/回滚等）描述的是 S8 当时实现，已被后续 #29 统一保存队列与文末 `settings-simple` 取代；当前 6 标签页、保存即生效、无版本/草稿/回滚入口与 API，现状见文末「设置页简化：保存生效、移除版本/草稿/回滚（settings-simple）」节。

- **G3 对应实现**：登录/session/CSRF/401 见 S1（后端认证/RBAC 见 P2）；告警
  triage（筛选进 URL、SSE、详情抽屉、确认/关闭/备注/抑制、PCAP 下载、快捷键、
  角色只读）见 S3，`flow_id`/`alert_id` 字符串化与共享筛选参数见 S9；驾驶舱
  统计模块与点击筛选联动见 S5/S9；规则/资产/传感器页见 S7；设置页（查看/编辑/
  脱敏/保存生效/导入导出/审计/令牌；版本/回滚入口已移除，见文末 settings-simple）
  见 S4 后端与 S6 前端。响应式与
  浏览器 E2E 由本切片补齐。
- **E2E 位置与运行方式**：
  - 配置 `web/playwright.config.ts`；用例 `web/e2e/specs/`；初始化/清理由
    `web/e2e/global-setup.ts` / `global-teardown.ts`、ClickHouse 辅助
    `web/e2e/ch.ts`、种子 `web/e2e/seed-data.ts` 和页面辅助 `web/e2e/flows.ts`
    完成；`web/e2e/run.mjs` 是 `pnpm -C web test:e2e` 的入口包装。
  - 每次运行 `run.mjs` 生成唯一 `/tmp/sentinel-e2e-run-*`（0700）目录与
    `sentinel_p3_e2e_<8 位十六进制>` ClickHouse 库；`run.mjs`、globalSetup、
    globalTeardown 与 `ch.ts` 统一强制校验库名匹配 `^sentinel_p3_e2e_[0-9a-f]{8}$`
    （含直接运行 Playwright 且通过 `SENTINEL_E2E_DB` 覆盖的路径），不匹配即拒绝
    执行，SQL 中库名一律用反引号引用标识符。只有经校验的测试库入口下才会建库/
    删库，不触碰主库 `sentinel`，不使用 mock 数据。globalSetup 建库、按 Rust
    迁移文件建表并记录 `schema_migrations`，写入 4 条种子告警（含 19 位 flow_id、
    高危/不同类型/不同来源目标与资产组）、1 条流记录、真实 PCAP 文件与 pcap 行，
    用 CLI 创建 admin/viewer/analyst 与资产，写两份临时配置（0600；`require_auth=true`
    与 `require_auth=false`，`web_root` 指向 `web/build`，临时 data/log/run/pcap/
    rules/spool/geoip 路径，共享临时 flows_dir，随机端口）并启动两个真实
    `sentinel serve`（每 spawn 一个立即记录 pid 到 0600 state 文件），等待
    `/api/v1/health` 为 `ok`。子进程环境移除 `SENTINEL_SECRET_DIR` 与
    `CREDENTIALS_DIRECTORY`，secret 只落在临时 data 目录。`run.mjs` 异步 spawn
    Playwright，并将子进程 `TMPDIR`/`TEMP`/`TMP` 指向 `runDir/tmp`，清理只删
    runDir（不扫描 `/tmp`）；`SENTINEL_E2E_RUN_DIR`/`SENTINEL_E2E_STATE_FILE`
    仅校验为 `/tmp` 下 `sentinel-e2e-run-*` 预期临时路径（或本次生成）时才
    chmod 0700/0600，不修改自定义共享目录权限。`run.mjs` 注册 SIGINT/SIGTERM
    处理器终止子进程组与清理；globalTeardown 与 wrapper 对停进程
    （SIGTERM/SIGKILL 超时报告）、`DROP DATABASE IF EXISTS`、删临时目录都带
    重试，最终失败时非零退出。`+layout.svelte` 的 `afterNavigate` 仅
    `from && from.url.pathname !== to.url.pathname` 时重新校验会话，首次由
    `onMount` 单独负责。
  - 前置：`pnpm -C web build` 产出 `web/build/index.html`、`cargo build -p sentinel`
    的 debug 二进制（`SENTINEL_E2E_BIN` 可覆盖）、ClickHouse 可达并设置
    `SENTINEL_TEST_CLICKHOUSE=1` / `SENTINEL_TEST_CLICKHOUSE_URL` / 用户 / 密码；
    首次主机需 `pnpm -C web exec playwright install --with-deps chromium`（仅
    `playwright install chromium` 不带系统依赖时需自行确认共享库）。在
    `sentinel-dev` 上已执行 `playwright install chromium`（1.66.0，缓存到
    `~/.cache/ms-playwright`）与 `sudo npx playwright install-deps chromium`
    （Debian 13）。
  - 运行：`SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=... pnpm -C web test:e2e`，
    或 `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=... bash scripts/ci.sh e2e`。
  - 用例（13 个，6 个 spec 文件，workers=1 顺序执行）：`alerts-list.spec.ts` 覆盖告警列表的确认状态/告警次数列与筛选；`rules-auth-key.spec.ts` 覆盖设置页规则源 Auth-Key 草稿保存、apply、清除与 write-only 不回显；`auth-flow.spec.ts` 覆盖未登录跳转
    `/login` → admin 登录 → 真实告警列表 → SSE 插入新告警出现“N 条新告警”且
    不自动跳/点击刷新出现 → severity/event_type 写 URL、刷新与浏览器前进后退
    一致 → 抽屉关联告警/时间线 → 确认/备注/关闭并通过 API 与刷新验证持久化 →
    PCAP 下载（文件名含 19 位 flow_id，字节与种子文件一致）→ 驾驶舱模块与
    `event_type`/Top 来源/Top 目标点击写 URL、带筛选跳 `/alerts` 后浏览器
    后退/前进恢复驾驶舱与告警筛选、最近事件深链 `/alerts?...&alert_id=...`
    打开详情抽屉、过滤时不再重复 GET `/auth/me` → 设置修改 `syslog.host` PATCH
    草稿、apply v1/v2、查看版本详情与 diff、回滚生成 v3（来源 v1）、磁盘生成
    文件与 `GET /settings` 核验、审计日志筛选与 API 核验 → 无 CSRF 头的 cookie
    写请求被 403 `csrf_failed` 拒绝、点击退出登录 204 并跳回 `/login`；
    `open-mode.spec.ts` 覆盖 `require_auth=false` 匿名壳/匿名标识、triage、
    驾驶舱、设置 PATCH+apply 及令牌面板匿名限制；`roles.spec.ts` 覆盖 viewer
    只读（抽屉写按钮/备注/抑制禁用、设置页拒绝且 API 403）与 analyst 可 triage
    但不能访问设置（API 403）；`responsive.spec.ts` 在 1920×1080、1440×900、
    1366×768、1080×1080、720×900 对 `/alerts`/`/dashboard`/`/settings`/`/rules`/
    `/assets`/`/sensor` 断言 `documentElement.scrollWidth <= innerWidth + 1`，
    并断言驾驶舱工作台 1920/1440 四块一排、1366/1080 2×2、720 单列。
- **S8 发现并修复的产品缺陷**：`@sveltejs/kit` 2.70.4 的
  `$app/navigation` `replaceState(url, state)` 不更新 `page.url`，并把旧
  `page.url.href` 写入 `history.state`；`/alerts`、`/dashboard` 原先用它在
  筛选变化时改 URL，导致 SPA 内筛选后点击导航再浏览器后退时 `page.url` 恢复为
  无 query 的路径、筛选条件和列表丢失。已将两页 `writeFiltersToUrl` 改为
  `goto(target, { replaceState: true, noScroll: true, keepFocus: true })`，
  保持客户端替换历史条目且让 `page.url`/history.state 与筛选 URL 同步；url-sync
  effect 对相等的筛选保持 noop。E2E 的 `/alerts` 与 `/dashboard` 前进/后退及
  深链断言覆盖并验证了该修复。另将 `+layout.svelte` 的 `afterNavigate`
  `restoreSession()` 收敛为仅首次或 pathname 变化时触发，避免筛选 `goto`
  replaceState 重复 GET `/api/v1/auth/me` 与状态竞态；E2E 断言过滤前后
  `/auth/me` 请求数不增加。
- **门禁**：`scripts/ci.sh` 默认 stages 增加为
  `rust web openapi replay clickhouse e2e geoip embed`；`stage_e2e` 与 `clickhouse`
  一样 opt-in：未设置 `SENTINEL_TEST_CLICKHOUSE=1` 时打印 SKIP 并退出 0；设置后
  执行 `pnpm -C web install --frozen-lockfile`、`pnpm -C web build`、
  `require_file web/build/index.html`、`pnpm -C web exec playwright install chromium`
  （`SENTINEL_E2E_PLAYWRIGHT_WITH_DEPS=1` 时改为追加 `--with-deps`；默认不带，
  适配已装共享库的本地主机）、`cargo build -p sentinel`、从 `cargo metadata` 取
  target_directory 的 `debug/sentinel` 并用 `SENTINEL_E2E_BIN` 传给
  `pnpm -C web test:e2e`。`.github/workflows/ci.yml` 的 `e2e` job 提供
  `clickhouse/clickhouse-server:26.8` service container（端口 8123），其
  `CLICKHOUSE_USER=default` / `CLICKHOUSE_PASSWORD=sentinel-ci-e2e` 与带认证的
  healthcheck（`clickhouse-client --user default --password sentinel-ci-e2e --query 'SELECT 1'`）
  必须设置：镜像 entrypoint 在未设置 `CLICKHOUSE_USER`/`CLICKHOUSE_PASSWORD` 时会
  禁用 `default` 用户的网络访问，导致 HTTP 401（Code 194）；job env 同步
  `SENTINEL_TEST_CLICKHOUSE_USER=default` 与
  `SENTINEL_TEST_CLICKHOUSE_PASSWORD=sentinel-ci-e2e`，并设置
  `SENTINEL_TEST_CLICKHOUSE=1` 与 `SENTINEL_E2E_PLAYWRIGHT_WITH_DEPS=1` 后直接
  调用 `bash scripts/ci.sh e2e`，不再在 workflow 里重复 `pnpm install` 或
  Playwright 安装步骤；本切片在 `sentinel-dev` 验证了 `scripts/ci.sh e2e` 与全阶段。
  该 job 已随 PR #4 实际触发 GitHub Actions，并据此修复了 pnpm 供应链策略
  （`svelte-check` 固定到 4.8.0）与 ClickHouse service 认证问题后重新验证；
  PR #4 最新 run 的最终结论以 PR 检查结果为准。`web/package.json` 增加
  `@playwright/test` devDependency 与 `test:e2e` 脚本，`web/pnpm-lock.yaml` 同步。
- **前端依赖与 pnpm 供应链策略**：`web/package.json` 的 `packageManager` 固定
  `pnpm@12.16.1`，pnpm 12 默认 `minimumReleaseAge=24h`，GitHub Actions 会拒绝
  发布时间不足 24 小时的包；`svelte-check@4.8.1`（2026-12-15 发布）因此使
  `pnpm -C web install --frozen-lockfile` 在供应链策略校验阶段失败。现已精确
  固定为 `svelte-check@4.8.0`（2026-12-11 发布）并同步 `web/pnpm-lock.yaml`，
  保留默认供应链策略；后续升级前端依赖需先确认目标版本发布时间超过 24 小时，
  或显式评估调整 `minimumReleaseAge`。
- **P3 遗留已知缺口与延期项（按真实实现核实）**：
  - **密钥不落 SQLite 但仍非 keyring**：活动值在 `paths.data_dir/secrets/active`
    （目录 0700/文件 0600，`SENTINEL_SECRET_DIR` 可重定位），待生效值在
    `secrets/pending`，只读回退读 `$CREDENTIALS_DIRECTORY`；不实现系统
    keyring/Secret Service（headless 守护进程无桌面 session bus，systemd
    credentials 只读挂载无法作为可写主存储）。见 `crates/sentinel/src/settings.rs`。
  - **流量/事件页面（曾未做 UI，后续已补齐）**：后端已有 `GET /api/v1/flows`、
    `GET /api/v1/events/{event_type}`（字符串 `flow_id` 已对齐）；后续切片已新增
    `/flows`、`/events` 页面与顶部统一检索，并补齐筛选参数、OpenAPI 与前端 schema
    （见文末「流影借鉴 1：流量/事件页与统一检索」）。
  - **规则页契约缺口**：无版本历史列表/可回滚版本查询接口；逐条规则 diff 明细/
    规则级历史只有 `last_update` 的 `rules/added/removed/changed` 计数与
    `task.message` 摘要；无本地覆盖/自定义规则读写接口；`RuleSourceView` 无独立
    源类型字段；任务状态只在进程内，重启丢失。
  - **传感器页契约缺口**：后端未提供瞬时 pps、带宽、EVE 延迟、磁盘剩余空间字段；
    页面“平均包速率”等由累计计数 ÷ uptime 推算并注明；`/api/v1/sensor` 的
    u64 计数器按 JSON number 传输，超过 2^53 浏览器会丢精度；空/无效时间统一
    显示“—”。P4 S2 已在后端补齐窗口 pps、EVE 延迟、磁盘目标、规则/告警与
    ClickHouse parts/磁盘字段；带宽、flow/stream memcap 仍为 `not_collected`，
    WebUI 传感器页尚未展示新增字段。
  - **资产与告警筛选**：`GET /api/v1/assets` 无分页参数，页一次返回全部资产（流影切片 5 已补分页/搜索与画像，见文末）；
    `GET /api/v1/alerts` 的 `q` 接受但忽略（页面已注明）；没有按 triage 状态
    筛选的参数（S9 已补 `src_ip`/`dst_ip`/`dst_port`/`asset_group`）；列表已通过
    `triage_status`/`alert_count` 展示持久状态与告警次数（见文末切片）；
    关联分组只有同流/同五元组/同源/同目标四组（无同手法分组），每组上限 200；
    详情接口不返回原始 EVE，抽屉的“原始数据”展示 API 告警 JSON；抑制与 PCAP
    列表只取前 50 条。
  - **审计与用户/令牌**：审计行当时无独立 `details` 字段（只有
    id/actor/action/object/result/source_ip/created_at；流影切片 4 已补迁移 0006
    见文末）；本地用户管理当时仅 CLI `sentinel user add/reset/passwd/disable`，
    无 HTTP 用户接口（流影切片 4 已补，见文末）；`/auth/tokens`
    后端 RBAC：GET 任意已认证只返回本人令牌，POST 仅具名 admin（开放模式匿名
    403 `anonymous`），DELETE admin 可删任意、其他角色仅删本人（匿名 403），
    read scope 令牌按 viewer 上限处理；前端 `/settings` 仅 admin 展示，匿名身份
    可查看配置但不能创建令牌。
  - **设置页/前端测试**：设置页已改为 6 个标签页保存生效，无版本历史/回滚入口与
    版本 API（见文末 settings-simple）；导入 TOML 字节数
    本地按 trim 后估算；PATCH 不包含规则源增删改（仅规则源 Auth-Key 三态字段），GET 不返回 bootstrap 字段；本地
    校验只是前置提示、后端仍是权威裁决；`svelte-check` 曾在 `AlertDrawer.svelte`
    有 2 个 `state_referenced_locally` 警告（已于 2026-12-23 用 `untrack` 消除，当前 0 errors / 0 warnings）；Vitest 仍是 node 环境，没有组件级
    DOM 单元测试（E2E 为浏览器级集成测试，不替代组件单测）；ECharts 全量 chunk
    构建超 500 kB 提示。
  - **响应式断点**：`app.css` 增加 `@theme --breakpoint-wide: 90rem`（1440px），
    驾驶舱工作台（及 dashboard 骨架）使用
    `grid-cols-1 md:grid-cols-2 wide:grid-cols-4`，满足 PLAN §12.5
    1366×768 2×2；E2E 断言 1920/1440 四块一排、1366/1080 2×2、720 单列，
    且六个主页面在 1920×1080、1440×900、1366×768、1080×1080、720×900 五视口
    均无横向滚动。
  - **E2E 与单测/后端测试覆盖映射**：Sankey/asset_group 节点点击与筛选映射由
    `web/src/lib/dashboard/params.test.ts`（`withSankeyNodeFilter`/`withAssetGroupFilter`/
    `filterFromSankeyNode`/`isOtherSankeyNode` 等）及后端
    `crates/sentinel/src/api/dashboard.rs` 的 `sankey_*` 单测与
    `crates/sentinel/tests/dashboard.rs` 覆盖；
    配置 apply 失败保留上一版本/记录 rejected 版本由
    `crates/sentinel/tests/settings_management.rs` 的
    `failed_apply_keeps_the_previous_version_and_records_rejection`、
    `db_failure_restores_files_secrets_and_desired_state` 等测试覆盖；logout 与
    CSRF 拒绝另在 E2E `auth-flow.spec.ts` 中覆盖。
  - **其它**：`asset_group` 网段匹配按组内网段任一命中、不做跨组最长前缀，
    存量兜底命中时列表与当前资产表展示标签可能不一致（预期口径），SSE 客户端
    匹配只能用告警行 `asset_group` 近似。
- **明确不做 P4/P5**：P3 不包含 P4 运营加固（备份/恢复演练、升级/回滚演练、
  故障注入：杀 Suricata/停 ClickHouse/磁盘 85%/坏规则/SPAN 单方向、24 小时
  稳定性、安全审查、打包二进制/systemd/安装脚本/Docker、安装/管理员/用户/运行
  手册、SBOM/许可证清单）和 P5 UAT/移交；这些留待后续阶段，本切片只做 S8 的
  E2E、门禁与文档收口。

## P4 S1 安全加固（已完成切片）

- **统一安全响应头**：`server.rs` 用一层 `map_response` 给 API 成功/错误、
  认证拒绝、404/405/503 fallback、静态 WebUI 和文件下载统一加
  `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、
  `Referrer-Policy: no-referrer`、
  `Permissions-Policy: camera=(), microphone=(), geolocation=()` 与
  `Content-Security-Policy`。CSP 指令为
  `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; media-src 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`。
  `script-src`/`style-src` 保留 `'unsafe-inline'` 是因为 SvelteKit 内联引导
  脚本以及组件/ECharts 内联样式需要；其余网络访问限制为同源。残余风险：若
  出现 HTML/脚本注入，内联脚本不受 CSP 阻止；API 仍是 JSON-only 且
  `nosniff`/HTML 转义降低了这类路径，后续可再评估 hash/nonce 收紧。
- **弱口令策略范围**：仅作用于本地 CLI 用户管理（`sentinel user
  add/passwd/reset`；`user reset` 生成的临时口令也检查并通过策略）。空口令与
  纯空白口令一律拒绝（含 `password_min_length = 0`）；`0` 仍保持“禁用长度与
  弱口令检查”的语义，非空白弱口令（如 `password`）在 0 下可接受。配置 >0 时
  检查最小长度，并拒绝常见弱词（含 `P@ssw0rd` 这类简单 leet 变体）、单字符
  重复（长度至少 2，不再把单字符空真判成重复）、重复模式和纯递增/递减序列。
- **PCAP 目录权限与路径**：提取器把 `flows_dir` 及其 `YYYY/MM/DD` 子目录和
  `flows_dir/tmp` 创建/收紧为 `0700`（预建为 `0755` 也会收紧），输出文件为
  `0600`。服务主组为 `sentinel-capture`，但 0700 下组权限无效，
  `sentinel-capture` 组不能遍历或读取 flows 目录，只有 `sentinel` 用户（及
  root）能读；安装时不要预建为其他属主/放宽权限。配置仍允许相对
  `pcap.flows_dir`（不强制拒绝以免旧配置升级后无法启动），但提取器在
  `ExtractSettings::from_config`/`output_path`/retention/runtime 中按进程 CWD
  将其绝对化，新写入的 `pcap.path` 索引行始终为绝对路径。下载端
  `resolve_capture_path(stored, flows_dir, cwd)` 对绝对 stored 直接使用，对
  历史相对 stored 按进程 CWD 解析（兼容旧行），随后与 `flows_dir` 一起
  canonicalize，结果必须落在 canonical `flows_dir` 内；绝对 `..` 穿越、相对
  `../` 逃逸、`/etc/passwd` 与指向目录外的 symlink（绝对或相对）都被前缀
  守卫拒绝，并保留 inode/dev TOCTOU 复核。配置注释与 example 建议使用绝对
  `flows_dir`。
- **安全测试覆盖**：`crates/sentinel/tests/security.rs` 覆盖安全头与 CSP 指令
  （API 成功/401/403/404/405/503、静态文件与 `200.html` fallback）、
  认证/RBAC/CSRF 边界、PCAP 路由与参数遍历拒绝、settings/secret/export/audit
  不泄漏明文、pending/active secret 目录与文件权限（0700/0600）、弱口令策略与
  空/空白口令 CLI 拒绝、`user reset` 临时口令策略/撤销 session+token/审计不含
  明文；成功下载的 200 响应头未在无 ClickHouse 的 security 测试里构造，由全局
  `map_response` 安全头层统一覆盖（live ClickHouse/下载测试覆盖该路径）。
  路径 canonical 前缀守卫的纯函数与绝对 traversal/symlink 单测在
  `api::pcap::tests`；相对 `flows_dir` 绝对化单测在 `pcap::extract`/`retention`；
  PCAP 目录/文件权限非 ignored 单测在 `pcap::extract`；HTTP 遍历集成测试只
  覆盖路由/参数阶段，不冒充存储路径守卫。
- **补审建议（Saturn）**：retention 删除文件时同时按绝对路径、相对 `flows_dir`
  路径以及历史相对 `pcap.flows_dir` 拼出的路径调用 `PcapIndex::delete_path`，
  避免历史相对 `pcap.path` 行成为孤立行；`relative_capture_path` 对历史相对
  stored 按 CWD 归一后与绝对化 `flows_dir` 同口径展示（不会再带出相对
  `flows_dir` 前缀），`resolve_capture_path` 拒绝空 stored、目录 stored 且补充
  了相对 `flows_dir` 分支与目录/空路径单测。
- **遗留项**：CSP 的 `'unsafe-inline'` 可在后续改为 hash/nonce 收紧；
  `SENTINEL_SECRET_DIR`/`CREDENTIALS_DIRECTORY` 若在测试宿主环境中被设置，
  会改变进程内 `SettingsRuntime` 的 secret 路径；CLI 子进程测试已显式
  `env_remove` 这两个变量，进程内测试在 Rust 2024 下不并行 `remove_var`（避免
  unsafe/并行竞态），依赖测试环境保持未设置。

## P4 S2 可观测性与故障行为加固（已完成切片）

- **CLI `sensor status` 使用 effective applied config + secrets**：
  `sentinel sensor status [--json]` 先只读打开已有 SQLite，通过
  `settings::applied_config_read_only` 读取最近 `applied` 版本快照并套用
  `SecretStore` 的 active secrets（ClickHouse 密码、规则源 `auth_key`，
  `include_pending=false`），与 `serve` 启动时 `initialize_for_serve` 同口径；
  无 applied 记录、快照解析/校验失败或快照为空/纯空白/仅注释/仅空表头时回退
  文件配置（`sanitize_snapshot_toml` 先把无有效键的 raw TOML 折叠为空串，
  `applied_config_read_only` 与 `initialize_for_serve` 均把空快照视为未初始化
  并回退文件配置；不会因 `Config` 的 `#[serde(default)]` 变成内置默认配置）；
  pending secret 不生效（测试覆盖 pending 不覆盖 active、损坏快照回退、空/
  纯空白/仅注释快照回退、以及 collect/CLI 不改写 SQLite/secrets、不在输出或
  错误中打印密码）。
- **只读 SQLite 边界**：`open_existing_sqlite_read_only` 严格不创建/迁移文件：
  数据库不存在返回 `None`；无 sidecar（已 checkpoint）时用
  `SqliteConnectOptions::read_only(true).immutable(true)` 读取主文件，不创建
  `-wal`/`-shm`，即使 data 目录是 `0500` 也能读 applied 配置与 GeoIP，且目录
  文件清单不变（该 0500 断言在远端非 root 用户 uid 1000 下有效；root 会绕过
  目录权限，immutable 仍保证不创建 sidecar）。存在 `-wal` 时 SQLite 必须使用
  已有的 `-shm`：`-shm` 缺失直接返回错误并降级回退文件配置（GeoIP
  unavailable）；只有 `-shm` 没有 `-wal` 时视为活跃/残留 writer sidecar，同样
  降级而不是用 immutable 跳过锁；目录只读或打不开时同样降级，不创建任何
  sidecar；`-wal` 与 `-shm` 都在时以 `read_only(true)` 读取已提交 WAL 数据，
  不创建新文件、不改主 DB 与 `-wal`，但 SQLite 读 WAL 会更新现有 `-shm` 的
  锁/read-mark 字节（这是 SQLite WAL 读取的固有行为，已用测试固定“主 DB/-wal
  不变且文件清单不变”）。数据库缺少 `geoip_files` 表时 GeoIP 输出
  `available=false`/error。
- **ClickHouse 可用性口径**：CLI 与 `/api/v1/sensor` 一致：bootstrap `ping` 后
  检查 6 张既有必需表（与 `/health` 相同契约：alerts/flows/dns/tls/http/pcap）
  加 `sensor_stats`；schema 未就绪时两者都把 storage 指标标为 `not_collected`
  且不查询 `system.parts`/`system.disks`；`sensor_stats` 或 last-event 关键
  查询失败时 CLI 将 `available` 置 false 并产生 `clickhouse_unavailable` 告警。
  CLI 错误详情区分 authentication/connection/schema/timeout/query，并替换掉
  配置中的 ClickHouse 密码与规则源 auth_key，包含 `system.parts`/`system.disks`
  失败或无权限时的 `not_collected`/`partial` 详情。`/api/v1/sensor` 不返回原始
  ClickHouse 错误文本：`clickhouse_storage.error` 与告警详情只返回分类摘要
  （authentication/connection/schema/timeout/query/unavailable；schema 摘要
  带固定必需表名），原始详情只保留在 CLI；API 只输出摘要也避免了启动配置与
  applied 配置密码不同时的脱敏遗漏。CLI 查询最近 `sensor_stats` 的
  `eve_events`/`insert_queue_depth`/`clickhouse_parts`（均为如实读取的列，
  其中 `clickhouse_parts` 当前管线恒写 0），pps 为最近两条 stats 的
  `delta kernel_packets / delta ts` 窗口平均（字段名与 `capture_pps_basis`
  注明，非瞬时）。
- **`/api/v1/sensor` 的 applied 视图与延迟**：handler 读取
  `state.settings.applied_config()`（ArcSwap 无锁，不引入锁竞争）。热键如
  `pcap.disk_high_watermark` 立即影响告警阈值；非热键（`sensor.id`、
  `capture.interface`、`pcap.flows_dir` 等）在这里只是 applied 视图/重启后
  生效，运行中的 consumer、提取器和 retention 仍使用启动值（`pcap_flows_dir()`
  在 PCAP runtime 挂载时保持启动 flows_dir 直到重启）。响应新增 `disks`、
  `memcap`、`clickhouse_storage`，以及
  `capture.eve_events`/`insert_queue_depth`/`clickhouse_parts` 字段。`/sensor`
  与 `/health` 的 ClickHouse ping + 必需表检查共享同一个 2s 总预算（`/health`
  仍检查 6 表，`/sensor` 加 `sensor_stats`）；host/rules/GeoIP 读取与探测并发。
  `clickhouse_storage` 仅在 ping 成功且 schema 就绪时才查询，使用同一 2s 预算
  的剩余额度；parts/disks 两个查询并发受该剩余额度约束，失败或 schema 未就绪
  时直接 `not_collected`，不再无条件发查询后丢弃。applied 回退目前没有单独字段
  标明配置来源（file vs applied snapshot），属于已知可观测性小缺口。
- **磁盘告警目标**：同时采样 `paths.data_dir` 与 `pcap.flows_dir`，`df -Pk --`
  结果按 filesystem 去重并在 `paths` 中保留两个路径；任一目标使用率
  `>= pcap.disk_high_watermark`（默认 0.80）触发一个 `disk_high` 告警。
  PCAP retention 仍沿用原有的“投影用量 > 水位”删除逻辑（`>`），与告警的
  `>=` 边界差异保留并记录；CLI 保留旧 `disk`（data_dir）并新增 `disks`，
  API 保留 `disk` 并新增 `disks`。
- **告警口径**：`kernel_drops` 取最近 stats 的 `capture_kernel_drops > 0`；
  `interface_down`：接口缺失/`IFF_UP=0` 判 down，sysfs 存在但 flags 不可读时
  记为 `up=null` + error，不触发告警；`no_events`：在该 sensor 的事件表
  （alerts/flows/dns/tls/http/sensor_stats，均按 `sensor_id` 过滤）取 `max(ts)`，
  距最近事件 `>=600s` 触发，未来时间戳钳制为 age 0；CLI 在 ClickHouse 可用且
  查询成功但从未有事件时也触发，ClickHouse 不可用时不判定；API 无历史事件时
  以进程启动时间为参照（启动后满 10 分钟才告警）；`clickhouse_unavailable` 见
  上；`rule_reload_failed` 对应 `last_update.status` 为 `failed`/`error`
  （自动更新/自动 reload 失败即记录为 failed/error；手工 rollback 成功写入
  `rolled-back`，不告警，并在 `RulesSummary.last_update_was_manual_rollback`
  区分；手工 rollback 失败记录 error 会告警）；`geoip_expired` 需
  `geoip.enabled` 且 city/asn 过期。
- **未采集字段**：`bandwidth_bps`（Suricata decoder bytes 未映射到
  `sensor_stats`/telemetry）与 flow/stream memcap（`sensor_stats` 无对应列）
  明确标注 `not_collected`/`null`，不编造；`sensor_stats.clickhouse_parts` 是
  如实读取的已有列（当前管线恒写 0，不是 `not_collected`）。ClickHouse
  `system.parts`/`system.disks` 查询失败时 `clickhouse_storage` 为
  `not_collected`/`partial`。
- **测试与遗留**：`observe` 单测覆盖告警边界（磁盘恰好 80%、10 分钟、未来
  时间、多目标、手动回滚）、表和 `auth_key`/密码脱敏、API 错误摘要丢弃原文、
  `rules_summary` 在 current 链接失败时保留 `last_update`、同 fs 去重；
  `tests/sensor_status.rs` 覆盖不可达端口降级、DB 缺失不落盘、applied 配置+
  secret 只读加载（pending secret 不生效、损坏/空/纯空白/仅注释 applied 快照
  回退）、clean DB 在只读目录下 immutable 读取无 sidecar、活跃 WAL writer 下
  读取已提交配置且不改主 DB/-wal/文件清单、`-wal` 缺 `-shm` 以及只有 `-shm`
  缺 `-wal` 且只读目录下降级不创建文件、API 不泄漏密码/错误原文、API 热更新
  阈值与 schema 未就绪 not_collected，以及 ignored 的真实 ClickHouse 查询/
  缺库/缺单表 schema 降级；`consumer_enrich` 重连测试断言 stats 的
  `eve_lag_ms` 进入 telemetry。`/sensor` 的 host/rules spawn_blocking 读取和
  rules 状态读取有 2s 超时，但 `spawn_blocking` 任务超时后不会被取消（可能
  在后台完成 `df`/文件读取）；GeoIP SQLite 查询 2s 超时；ClickHouse `-wal`
  读取依赖现有 `-shm`，目录只读且无 `-shm` 或只有 `-shm` 时选择降级回退
  文件配置；ClickHouse 探测/存储查询共用 2s 预算但未做真实慢服务耗时基准
  测试（仅代码与集成行为验证）。该后台残留、WAL+只读目录限制、applied 回退
  来源标记缺失与 WebUI 未消费新字段留作后续优化项。


## P4 S3 备份与恢复（已完成切片）

- **CLI 与脚本**：新增 `sentinel backup create --out <dir> [--config <path>]`
  （`--include-pcap`、`--skip-clickhouse`、`--allow-concurrent-writes`、
  `--clickhouse-server-dir`、`--clickhouse-local-dir`）、`sentinel backup verify <bundle>`、
  `sentinel backup restore <bundle> --config <target-config> [--force]
  [--target-clickhouse-database NAME] [--clickhouse-server-dir PATH]
  [--clickhouse-local-dir PATH]`，以及 `sentinel config export
  [--format json|toml] [--output PATH]`（默认 JSON，字段与 HTTP
  `/api/v1/settings/export` 一致；secret 显示 `***`，`secrets_configured`
  只有键名）。包装脚本 `scripts/backup.sh`（create 后自动 verify）与
  `scripts/restore.sh`（verify 后 restore），演练脚本
  `scripts/backup-drill.sh`。退出码：参数错误/显式 `--config` 不存在 2，
  运行失败或校验/比对不一致 1，成功 0；输出与错误不打印 secret/密码。
  `backup verify` 不加载配置文件，因此在没有配置文件的运维机上也能直接校验。
- **一致性契约（严格默认 / 显式在线备份）**：默认 `consistency=strict`。
  采集前后分别校验：源 SQLite 主库与 `-wal` 文件哈希及 applied/export 配置
  版本与内容哈希、配置文件哈希（CLI 提供 `--config` 路径时）、active
  secrets 文件哈希集合、PCAP 文件集/大小/mtime 集合、以及 ClickHouse
  表元数据（含 pcap distinct path 摘要）pre/post 一致。任何组件检测到并发
  变化会清除本次输出并最多重试 3 次，仍变化则退出 1 并提示在低写入窗口/停写
  后重试，或显式使用 `--allow-concurrent-writes`。严格模式不会产出
  “verify 通过但 restore 必失败”的包。显式 `--allow-concurrent-writes`
  会写 `consistency=concurrent` 与说明；SQLite 快照仍由 `VACUUM INTO`
  独立一致、配置导出直接从该快照生成、secrets/PCAP 文件逐一记录哈希，
  但 ClickHouse 行数/校验和仅作参考，restore 只校验归档完整性、schema
  版本与表结构，逐表行数/校验和与 pcap 行/文件对应在报告中标为
  `[N/A ]`。建议默认严格模式在低写入窗口或停写 `serve`/写入端时运行；
  需要不停写在线备份时用并发模式并接受 ClickHouse 精确校验降级。
- **备份包布局与权限**：`--out` 是全新或空目录，整体 0700、目录 0700、
  文件 0600；已有非空输出目录拒绝。布局：
  - `manifest.json`：`format=sentinel-backup/v1`、`sentinel_version`、
    `created_at`、`consistency`（`strict`/`concurrent`）及说明、组件摘要、
    所有非 manifest 文件的 `path/size/sha256`、SQLite `_sqlx_migrations`
    列表与全表行数、ClickHouse `schema_migrations` 版本/每表行数/校验和
    （`toString(groupBitXor(cityHash64(*)))`）、PCAP 文件列表、源
    `pcap.flows_dir`（配置原始形式 + 解析后绝对形式）、`pcap` 表行数/
    distinct path/校验和，以及按流式 distinct path 计算的源孤儿行计数与
    XOR 摘要。manifest 只记录哈希与键名，不含 secret 值明文；verify 拒绝
    缺失/额外文件、路径穿越（含空分量/`..`/NUL/反斜杠）、重复项、symlink、
    哈希或清单摘要不一致；PCAP 相对路径在收集与复制阶段都做分量校验，
    不使用分隔符替换，复制目标经 bundle 根前缀与 symlink 组件检查，防止
    Linux 文件名中的 `\`/`..` 逃逸。
  - `config/settings-export.json`：在 SQLite 快照上执行
    `settings::export_current`（applied 版本优先，无 applied 时回退
    desired/file config），保证配置与快照同一时点；`config/sentinel.toml`：
    源配置文件经 `settings::sanitized_toml` 脱敏后的副本（清除 ClickHouse
    密码、规则源 `auth_key`、URL 凭据）。verify 对两份配置都执行
    `Config::validate()`，拒绝未掩码/明文密码、规则源 `auth_key`、含
    userinfo/敏感 query 的规则 URL 与 ClickHouse URL userinfo。
  - `secrets/active/<key>`：只备份 active 文件（0600/0700），复制字节并记录
    哈希。**明文敏感，备份介质需访问控制**。待生效 secret（`secrets/pending`）不备份（manifest 记
    `pending_present`/`pending_excluded=true`）；`$CREDENTIALS_DIRECTORY`
    只读回退目录不读取内容，仅记 `credentials_dir_present`。无 secret 时保留
    空 `secrets/active` 目录并在 manifest 记空列表。
  - `sqlite/sentinel.db`：从源库只读连接执行 `VACUUM INTO` 的在线一致性
    快照，可在 `serve` 写 WAL 时备份；记录 `PRAGMA integrity_check=ok`、迁移
    版本与 15 张表（14 张业务表 + `_sqlx_migrations`；P4 时点数据，当前分支与
    rebase 后的表数说明见文末「流影借鉴 4」）行数。源 SQLite 以
    文件配置的 `storage.sqlite.path` 为准，其余有效配置（applied 快照 +
    active secret）与 `serve` 启动口径一致。
  - `clickhouse/backup.zip`：原生 `BACKUP DATABASE <db> TO
    File('<staging>/sentinel-backup-<uuid>.zip') SETTINGS async = 0` 生成的
    单文件 zip 归档（含全部表）。备份前要求目标库已迁移（非空表与
    `schema_migrations` 记录），不自动迁移、不改源库；严格模式下在
    `BACKUP` 前后各读一次完整表元数据（含 pcap path 摘要）并比较，相同才
    认可该归档与 manifest 同一状态。暂存文件在复制入包后立即删除（失败路径
    由 guard 清理）。
  - `pcap/flows/...`：仅 `--include-pcap` 时递归复制 `pcap.flows_dir` 下
    `*.pcap.zst` 保留 `YYYY/MM/DD/<flow_id>.pcap.zst` 结构，逐文件 sha256 与
    总字节计入 manifest；同时记录 `pcap` 表行数、distinct path、校验和以及
    无法映射到 bundle 文件的源孤儿行计数/digest（ClickHouse 侧流式读取
    distinct path，不把大表装入内存）。ring（`capture.ring_dir`/
    `pcap.ring_dir`）不备份，manifest 记 `ring_backed_up=false`；未指定
    `--include-pcap` 时 `pcap.skipped=true` 并记录原因。`pcap.flows_dir`
    建议配置绝对路径；相对配置会被记录原始形式与解析后的绝对形式，供历史
    相对 `pcap.path` 重定基。
- **ClickHouse 运维前提/限制**：ClickHouse 26.8 要求暂存目录位于服务端配置
  `config.d` 的 `<backups><allowed_path>...</allowed_path></backups>` 内；CLI
  默认服务端/本地暂存目录均为 `<paths.data_dir>/backups/clickhouse`（可分别用
  `--clickhouse-server-dir`/`--clickhouse-local-dir` 覆盖；容器部署时分别传
  容器内路径与宿主机映射路径）。该目录必须预先存在且对 ClickHouse 服务可
  写、对 Sentinel 运行用户可读（备份归档）并可删除/写入（恢复暂存）。备份
  归档由 ClickHouse 以 0640 服务用户属主创建；建议共享组或 POSIX ACL，
  或让备份脚本以可访问两边的用户运行。恢复暂存的临时 zip 由 CLI 以 0644
  写入同一目录并在 `RESTORE` 后立即删除（仅暂存期间暴露，bundle 内仍为
  0600）。源库/目标库名与表名限制为 `[A-Za-z0-9_]`，拒绝 `system`/`default`/
  `INFORMATION_SCHEMA` 作为恢复目标。`BACKUP`/`RESTORE` 自带 600s 超时。
- **恢复语义**：
  - 先完整 `verify` bundle；任何 hash/清单/SQLite 检查失败直接拒绝，目标不做
    任何修改。随后预检目标环境：SQLite 文件及 `-wal`/`-shm`、active/pending
    secrets 目录、待恢复的 PCAP flows 目录（若包内含 PCAP）以及目标
    ClickHouse 库中存在表均视为非空，非空时拒绝（列明具体目标），除非显式
    `--force`。`--force` 会删除目标 SQLite 及 sidecar、清空 active/pending
    secrets 目录中的扁平文件、仅清理 PCAP flows 目录中受管的 `*.pcap.zst`
    与顶层 `tmp`、并在目标 ClickHouse 库存在表时 `DROP DATABASE` 后重建。
    清理前有危险路径护栏：拒绝 `/`、空路径、含 `..`、目标或祖先路径上的
    symlink/非目录、`/tmp` 等共享系统/临时根目录，以及按 canonical/逐分量解析
    后等于或包含受保护配置根（`paths.data_dir`/`log_dir`/`run_dir`/`pcap_dir`、
    SQLite 父目录、rules/geoip/ring 等）的 `--force` 目标；自定义
    `$SENTINEL_SECRET_DIR` 同样受此约束且只清空一层普通文件，不递归删除。
    flows 目录清理对树内所有 symlink（不止 `.pcap.zst`）一律 unlink 不跟随，
    并把保留的真实日期目录收紧为 0700。
  - SQLite：先复制快照到同目录随机临时文件（0600），**在临时文件上**完成
    完整性、迁移版本与全表行数对 manifest 的校验；任何失败删除临时文件并
    返回 `[FAIL]`，目标原文件不被替换。全部通过后才移除旧目标/sidecar 并
    rename 落位；落位前后续操作由临时文件 guard 兜底清理，并在删除旧目标前
    预检 SQLite 与 `-wal`/`-shm` 现有路径必须是普通文件（目录/symlink 拒绝，
    避免删一半失败）。随后按目标
    config 覆盖 applied（及 `settings_desired`）中的**环境字段**：`paths.*`、
    `storage.sqlite.path`、`storage.clickhouse.{url,database,user,spool_dir}`、
    `pcap.flows_dir`/`ring_dir`、`capture.ring_dir`、`rules.{sources_dir,rules_dir,
    staging_dir,overrides_dir}`、`geoip.dir`、`server.{bind,web_root}`、
    `suricata.{binary,eve_socket,command_socket,config_path}`。行为配置（sensor
    id、syslog、检测/提取阈值、规则源等）保留备份值；secret 值永不写入
    SQLite。这样 `serve` 的 `initialize_for_serve` 优先加载恢复后的 applied
    快照时使用目标主机路径与目标 ClickHouse 库；已有测试断言该行为。空/
    纯空白 `config_toml` 快照直接跳过重定基，不会解析成默认配置写回；
    `settings::parse_stored_config` 同样把空快照视为无效（`export_current`
    回退 desired/file config、`initialize_for_serve` 回退文件配置）。源备份
    无 applied 版本时 `serve` 仍按原语义回退目标 `--config` 文件（bundle 保留
    `config/sentinel.toml` 参考）。生成文件（`run_dir/suricata.yaml`、
    `data_dir/generated/*`）不随包恢复，属于派生文件，下次 settings apply
    重新生成；`config_versions.files` 元数据原样保留。
  - secrets：把 active 文件恢复到目标
    `$SENTINEL_SECRET_DIR` 或 `<data_dir>/secrets/active`（0700 目录/0600 文件），
    比对文件集合与哈希；复制哈希/大小不一致时不再打印 “hashes match”，而是
    在 `[FAIL] secrets` 中列出问题并使退出码为 1；pending 不恢复（`--force`
    时只清理旧 pending 普通文件）；目标 `--config` 的 ClickHouse 密码只用于
    CLI 连接，若为空/`***` 会用包内 active secret 作为 ClickHouse 客户端
    密码；若目标 config 密码与恢复的 secret 不同会输出不泄密的提示
    （`serve` 仍使用恢复的 secret）。恢复后若目标 ClickHouse 实际密码不同，
    运维需通过 settings 导入/API 更新 secret 后再启动 `serve`。
  - PCAP：按相对路径恢复 `*.pcap.zst`。恢复前从 `target_flows_dir` 向下
    逐分量用 `symlink_metadata` 检查：拒绝任何 symlink/非目录分量；每个
    `flows_dir`、`YYYY`、`MM`、`DD`、`tmp` 目录都以 `DirBuilderExt` 0700
    创建或收紧已有 0755 目录，文件 0600，绝不跟随 symlink（`--force` 清理
    阶段已把树内 symlink 删除）。逐文件比对 sha256/数量。恢复 ClickHouse
    后对目标库 `pcap` 表分三步重定基：1) 源绝对 `flows_dir` 前缀 -> 目标
    绝对前缀，使用 `startsWith(path, 源) AND NOT startsWith(path, 目标)` 条件
    （目标在源子目录时避免重复加前缀/误判旧前缀残留；其余情况按源前缀匹配）
    并执行 `ALTER TABLE ... UPDATE path = replaceOne(...) SETTINGS
    mutations_sync=1`；2) 源配置为相对 `flows_dir` 时，将历史相对行按配置
    前缀以及 `./<配置前缀>` 两种历史形式映射为目标绝对路径（前导 `./`
    统一归一）；3) 仍为裸相对（含 `./` 前缀）且归一后能匹配 manifest 文件
    的相对行，通过 `transform` 批量把 path 改写为目标绝对前缀。随后核对
    行数不变、旧谓词 0 行。严格模式以恢复后的 `pcap` 表与 manifest
    ClickHouse 元数据一致为主：能归属到 bundle 文件的行必须对应已恢复文件
    （缺失则失败）；不在 bundle 文件集合中的路径按源备份记录的孤儿计数/
    XOR digest 比对，匹配则作为 NOTE 保留孤儿行，不匹配（例如指向目标
    flows_dir 但文件不存在且非源孤儿）则 `[FAIL]`。重定基会改变 `pcap` 表
    校验和，报告先验证恢复后原始表校验和再报告重定基条数并带 NOTE；并发
    模式下跳过 pcap 行/文件对应检查并标 `[N/A ]`。
  - ClickHouse：把 `clickhouse/backup.zip` 复制到暂存目录后执行
    `RESTORE DATABASE <源库> [AS <目标库>] FROM File('<staging>/...zip') SETTINGS
    async = 0`；目标库可为不存在的干净库、空库或 `--force` 先 drop 重建；
    同名目标使用无 `AS` 形式。恢复后严格模式核对 schema 版本、表集合、每表
    行数与校验和全部等于 manifest；并发模式只校验 schema/表结构/必需表存在
    与归档哈希，逐表行数/校验和及 pcap 行对应在报告中标 `[N/A ]`。
  - 恢复报告逐项打印 `[ OK ]`/`[FAIL]`/`[N/A ]` 与 `[NOTE]`，包含 SQLite
    行数、配置版本/导出内容（重定基后与 manifest 预期完全一致）、secrets
    文件哈希、PCAP 文件数/哈希、ClickHouse 每表行数/校验和（并发模式标
    N/A）；任何失败项使 `report.ok=false`、CLI 退出 1。通过显式
    `report.check` 记录的预检/暂存校验失败（含 SQLite 临时快照校验失败、
    secrets 哈希不匹配等）会渲染已收集的检查项和 `[FAIL]` 行后退出；组件
    I/O 或 ClickHouse 操作经 `?` 提前返回的错误由 CLI 以错误日志退出，不会
    渲染已部分收集的 report（不要理解为所有组件错误都会打印完整报告）。
  - 恢复不是跨组件事务：预检失败不落盘；若中途组件失败可能留下部分已恢复
    的本地数据，需清理/`--force` 后重跑（报告会指出失败项）。进程被 SIGKILL
    等中断时，bundle 输出、暂存目录中的临时 zip 或目标旁 `.restore-*` 临时
    文件可能残留，需要运维按命名清理；正常错误路径有 guard/清理逻辑。
- **配置导出输出文件安全**：`sentinel config export --output` 使用
  `write_private_output_file`：随机 UUID 临时名 + `create_new`（`O_EXCL`，
  不跟随/覆盖已有 symlink）创建 0600 文件；对已打开 File 做 `fchmod`，用
  `hard_link` 原子落位（目标已存在则失败，不覆盖 symlink 或普通文件），失败
  路径由 guard 删除临时文件；拒绝输出父目录链上的 symlink 组件与 `..`。
  该策略是“不覆盖已有输出路径”，需要覆盖时先由运维删除旧文件。
- **未覆盖/限制**：备份包不签名、不加密/压缩（依赖 0700/0600 目录权限与外部
  存储介质保护）；SQLite 源存在 `-wal` 但缺 `-shm` 时只读快照助手拒绝创建
  sidecar（与 S2 只读边界一致）；`pcap.ring`、pending secret、
  `$CREDENTIALS_DIRECTORY` 明文值不备份；ClickHouse 原生备份恢复保留原
  table UUID/schema 定义，不支持跨 ClickHouse 版本的向后降级；`RESTORE`
  期间目标库表均被替换（`--force` 会先 drop 目标库）；`config_versions`
  历史版本快照里的旧路径不重写（仅生效的 applied 与 `settings_desired` 重定基）；
  进程异常中断可能残留暂存/临时文件（见上）；`pcap.flows_dir` 建议绝对路径，
  相对路径历史行通过配置前缀映射处理但依赖恢复主机上的目录归一语义；
  ClickHouse 严格模式要求采集窗口内写入静止，在线写入必须显式
  `--allow-concurrent-writes` 并接受精确表校验降级；恢复后目标 ClickHouse
  凭据以目标配置 + 恢复的 active secret 为准，若目标服务密码不同需恢复后
  更新 secret 再启动 `serve`。
- **测试与演练**：`crates/sentinel/src/backup.rs` 单测覆盖路径/标识符校验、
  report/N/A、配置重定基与空快照跳过、PCAP 身份/嵌套前缀/孤儿与缺文件
  分类、`--force` 危险目录护栏、脱敏配置校验、SQLite 临时文件校验失败保留
  目标与清理、无 SQLite 的 CLI export 回退；`crates/sentinel/tests/backup.rs`
  覆盖 manifest/哈希/篡改（改文件、删文件、多文件、改 manifest 行数）、
  manifest 路径穿越/重复/symlink 拒绝、SQLite WAL 活跃时在线快照、SQLite
  持续写入下严格模式 3 次重试失败与并发模式标记/恢复 N/A、PCAP 反斜杠
  `..` 文件名逃逸拒绝、secrets 权限/pending 排除/`$SENTINEL_SECRET_DIR` 与
  `CREDENTIALS_DIRECTORY` 语义、干净目标恢复（含
  `settings::initialize_for_serve`）、非空目标拒绝/`--force`、危险 flows_dir
  护栏、flows 预置 symlink 目录/0755 日期目录收紧与外部目录无写入、自定义
  secret 目录 symlink/危险路径拒绝、SQLite 目标目录或 sidecar 非普通文件
  预检、空 applied 快照回退文件配置、`config export` 输出 symlink/已存在
  文件/只读父目录安全（root 下跳只读子用例）与 JSON/TOML/无 SQLite 回退及
  CLI 退出码 0/1/2；ignored 真实 ClickHouse 测试
  `clickhouse_backup_restores_into_new_database` 覆盖空目标库恢复、严格
  行数/校验和、历史相对 pcap 行 + 孤儿行恢复成功、孤儿元数据不匹配失败、
  `--force` 清理多余表、并发模式标记与恢复 `[N/A ]`，用独立临时库名 +
  `TestDatabaseGuard` 清理，需 `SENTINEL_TEST_CLICKHOUSE=1`、服务端
  `backups.allowed_path` 与 `SENTINEL_TEST_CLICKHOUSE_BACKUP_SERVER_DIR`/
  `_LOCAL_DIR`（未设置 gating 时打印 skip 返回）；结束断言暂存目录无
  `sentinel-backup-*`/`sentinel-restore-*` 残留；另含相对 `flows_dir`
  （`./` 前缀配置 + 裸相对文件行）重定基用例。`scripts/backup-drill.sh`
  使用随机容器名与随机密码、记录自己的容器 ID 并在 trap 中清理；演练写入
  用户/config_versions/资产/audit/SQLite 多表与 PCAP、回放 fixtures 并补齐
  clickhouse 10 张业务表（含 pcap/sensor_stats/rule_sources/rule_updates/
  flows_1m）→ `backup create` + `verify` → 恢复到全新目录/新库 → 比对
  SQLite 全表行数、ClickHouse 10 表行数、恢复报告校验和、配置导出、secret
  哈希/权限、PCAP 哈希/权限与 pcap path 重定基；结束时删除容器与临时目录。
  包装脚本 usage 不再打印 `set -euo pipefail`，`scripts/backup.sh` 支持转发
  `--allow-concurrent-writes`。

## P4 S4 升级与回滚（已完成切片）

- **新增 CLI**：`sentinel migrate [--config PATH] [--sqlite-only | --clickhouse-only] [--json]`
  显式执行 SQLite（复用 `SqliteStore::connect/migrate`）与 ClickHouse（复用
  `ClickHouseStore::connect/migrate`）迁移并输出已应用/新应用版本；不启动
  `serve`。默认两者都做，ClickHouse 不可用/失败时退出 1（SQLite 可能已迁移，
  故迁移必须幂等且向前兼容）；`--sqlite-only` 不联系 ClickHouse 且总会成功，
  `--clickhouse-only` 不应用 SQLite 迁移。ClickHouse 连接沿用 `serve` 口径：
  从已迁移 SQLite 只读解析 applied 配置快照并应用 active secret，无 applied
  时回退文件配置；错误信息脱敏 ClickHouse 密码、规则源 `auth_key` 与 URL
  userinfo。退出码 0 成功 / 1 迁移或连接失败 / 2 参数或显式 `--config` 缺失。
  `sentinel schema status [--json]` 只读输出 SQLite `_sqlx_migrations`、
  `config_versions` 最新 applied 版本和所有表行数，以及 ClickHouse 可达性、
  `schema_migrations` 与所有表行数（不迁移、不创建 SQLite 文件；ClickHouse
  不可达时带脱敏 `error` 并退出 1）。
- **`scripts/upgrade.sh`（生产与 P5 复用）**：支持 `--service-mode systemd`
  （默认；`--unit` 默认 `sentinel`，从 `ExecStart` 解析旧二进制，回退
  `/usr/bin/sentinel`）与 `--service-mode pidfile`（`--pid-file`，可选
  `--start-command` 以前台 `exec` 约定后台启动，或脚本自启
  `$BINARY serve --config`，日志写 `--log-file`/`<pidfile>.log`）；
  `--new-binary`、`--current-binary`、`--binary-target`、`--config`、
  `--state-dir`、`--backup-dir`、`--health-url`（默认由 `[server].bind`
  推导）、`--health-timeout`、`--stop-timeout`、`--include-pcap`、
  `--clickhouse-server-dir`/`--clickhouse-local-dir`、`--allow-doctor-fail`、
  `--skip-doctor`、`--no-auto-rollback`、`--skip-pre-health`。流程：预检
  （新旧 sha256 不同、`--version`、`config check`、旧健康、新二进制记录
  `schema status`/`config export`/`rules status`）→ 只停 Sentinel（不停
  Suricata/ClickHouse）→ 严格备份 `backup create`（含 `backup verify`，
  失败重启旧服务并中止）→ 旧二进制复制到 `<state-dir>/previous/<ts>/sentinel`
  并写 `metadata.json`/`latest.json`（0600）→ 同目录临时文件+保留属主权限+
  `fsync`+`rename` 原子替换 → `migrate`（SQLite+CH）→ 启动并轮询健康 →
  验证（已安装 sha256/版本、进程、`config export` 内容/版本、SQLite/CH
  schema 与表行数对比备份 manifest、规则 `current`、PCAP 文件哈希、
  `doctor`）。迁移/启动/健康/验证（含 doctor，除非 `--allow-doctor-fail`/
  `--skip-doctor`）失败默认自动恢复旧二进制并重启旧服务；`--no-auto-rollback`
  保留现场并打印可执行 `scripts/rollback.sh` 命令。成功/失败写
  `<state-dir>/upgrade-<ts>.json`（0600），含 checks、旧/新 sha256、备份
  manifest 摘要、previous 信息与 rollback 结果/命令；失败非零退出。
- **`scripts/rollback.sh`**：读取 `--metadata`（默认
  `<state-dir>/previous/latest.json`，也可 `--state-dir`），校验旧二进制存在
  且 sha256 匹配元数据；服务参数未给时取元数据（可覆盖）。默认只停服务、
  原子换回旧二进制、启动并等待健康，**不回滚数据**（配置 applied/规则/
  SQLite/CH/PCAP 保留，依赖迁移向前兼容）；`--restore-backup BUNDLE --force`
  在换二进制前用支持 `backup restore` 的二进制（默认当前目标二进制，可用
  `--restore-binary` 覆盖）执行 `backup restore --force`，恢复失败不换二进制
  并保留现场。回滚后验证旧 sha256/版本、服务与健康、配置 applied 导出内容
  一致（恢复模式则等于 manifest `applied_version`）、SQLite/CH schema 与行数
  不丢（恢复模式等于 manifest 行数）、规则 `current`、PCAP 文件哈希。旧
  二进制不支持 `schema status`/`config export` 时默认把当前新版二进制临时
  复制到 run 目录作检查工具（退出清理），也可 `--inspect-binary`；都不可用
  时降级为直接读 SQLite 并跳过 CH 行数检查。写
  `<state-dir>/rollback-<ts>.json`（0600）；失败保留现场并退出 1。
- **配置/规则回滚**：升级/回滚二进制不改内部 `config_versions` 与规则目录；设置页
  配置版本回滚入口与 API 已移除（见文末 settings-simple），需要恢复旧配置时通过
  导出当前生效配置后修改/导入并保存应用，或在维护窗口按备份恢复；内部
  `config_versions` applied 快照与 `applied_version` 仍供重启恢复、备份与 CLI
  使用；规则回滚走 `sentinel rules rollback`（切到上一
  accepted 版本、更新 `rule_sids`/`status.json`，Suricata 命令 socket 缺失时
  警告并在下次启动生效）。P4 当时未新增迁移（当时 SQLite 0001-0004、CH 0001-0003；当前迁移见文末 AI 研判与 `docs/ARCHITECTURE.md`），迁移只做向前兼容；未来破坏性变更必须带降级脚本或使用
  `rollback.sh --restore-backup ... --force`（已在文档写明）。
- **演练**：`scripts/upgrade-drill.sh` 使用随机临时目录/端口/临时 ClickHouse
  容器与独立测试库（随机密码），构建自 `main 04f9f9f` 的旧二进制与当前新版
  演练：旧实例数据/配置/规则/PCAP/告警 → `upgrade.sh` 升级并验证报告与备份
  `backup verify` → 配置保存/导入验证（历史演练曾含 v1→v2→rollback v3 API，
  该 API 现已移除，见文末 settings-simple）、`rules rollback` 两版切换
  → `rollback.sh` 默认回滚验证数据/配置/规则/PCAP 保留 → 再次升级并
  `rollback.sh --restore-backup --force` 验证备份恢复分支 → 迁移失败包装脚本
  验证 `upgrade.sh` 自动回滚（报告 `ok=false`、`rollback.performed/ok=true`、
  旧二进制与健康恢复）；退出 trap 清理进程/容器/目录/临时库。演练命令与真实
  摘要见 `docs/UPGRADE.md` §8。
- **测试与限制**：`cli.rs` 单测覆盖 `migrate`/`schema status` 解析、冲突参数
  拒绝、SQLite-only 迁移幂等与已应用/新应用报告、ClickHouse 失败错误脱敏
  （不含密码）、`schema status` 读取 SQLite 迁移/配置版本/表行数与缺失 DB 不
  创建文件；脚本经 `bash -n` 与真实远端演练验证。未覆盖：systemd 服务模式
  在测试机不实际执行（无权限/不碰系统服务，仅代码检查与 pidfile 真实演练）；
  `schema status` ClickHouse 失败测试只用不可达端口验证（真实 CH 迁移/查询
  由演练覆盖）；升级速率/超大表行数比对耗时未做基准（`count()` 查询）。
- **S4 复审修复**：`rollback.sh` 的 restore 模式验证改以实际 `--restore-backup` bundle
  的 `manifest.json` 为准（非 restore 模式仍用 metadata 的升级前备份），不再误用
  metadata 记录的另一份备份；`upgrade.sh`/`rollback.sh` 的验证阶段严格区分
  “没有 inspect 工具”与“命令存在但失败”：`rules status`/`schema status`/
  `config export` 非零退出或输出缺失一律记为失败并走自动回滚/非零退出，错误
  详情从 JSON（`clickhouse.error`）和 stderr 提取，不再 fail-open。pidfile 停止
  前校验 `/proc/<pid>/exe` 指向目标二进制且 cmdline 含 `serve`，拒绝向 PID
  复用/无关进程发信号；`wait_health`/`service_is_active` 同时校验进程身份，
  systemd 模式用 `MainPID` + `/proc/<pid>/exe`，pid 死亡或同端口其他实例响应
  不再被当作健康；`start_service` 的 mkdir/`mktemp`/写 pidfile/`mv` 任一步失败
  都杀掉本次启动的子进程并返回失败，启动的子进程关闭锁 fd（`9>&-`）避免继承
  `flock` 锁。新增 `<state-dir>/.upgrade-rollback.lock`（`flock -n`）互斥升级/
  回滚；两个脚本安装 EXIT/INT/TERM trap，停机后未预期失败按状态走
  `abort_before_replace` 或 `fail_and_maybe_rollback` 并写失败报告，自动回滚
  二次失败写入 `rollback.error`；save 前目录/原子文件使用 `mktemp`，非 root
  尽量 `chgrp`；`state-dir`/`runs`/previous 目录 0700、报告/metadata/pending
  临时文件 0600 原子替换；`rollback.sh` 校验 metadata 路径无 symlink 组件、
  属主为 root/当前用户且非 group/other 可写、旧二进制权限可信，并拒绝 symlink。
  restore 模式下恢复成功但旧二进制替换失败时**不启动新二进制**，保持服务停止并
  报告现场。升级 metadata 增加 `schema_before`/`schema_after`/`migrations_applied`，
  rollback 默认检测到新迁移时拒绝纯二进制回滚并提示 `--restore-backup --force`
  或显式 `--force-schema`（避免 sqlx `VersionMissing`）；ClickHouse 行数减少按
  TTL/merge 记录为允许项不误回滚；PCAP 哈希分块读取；预检失败输出 ClickHouse
  具体错误；`cli.rs` 增补 `--sqlite-only` 不碰 ClickHouse、`--clickhouse-only`
  不建/不迁 SQLite、密码/规则 `auth_key`/URL userinfo 脱敏、schema status
  ClickHouse 不可达 JSON 错误脱敏测试。演练新增：metadata/迁移保护与权限/
  symlink 负向断言、恢复与 metadata 不同 bundle、并发锁拒绝、伪造 pidfile
  指向 sleep 进程拒绝、保存阶段失败重启旧服务、pidfile 路径不可写失败及子进程
  清理、rollback/upgrade post-check 失败非 fail-open、restore 后二进制替换失败
  保持停止。已知限制（systemd 未真机实测、syslog 升级后未自动化、`--no-auto-rollback`/
  `--allow-doctor-fail`/`--skip-doctor` 未演练、信号时序未单独自动化、旧
  metadata 无 schema 字段无法检测新迁移、无 inspect 时跳过配置内容/CH 行数检查）
  已写入 `docs/UPGRADE.md` §9。

## P4 S5 故障演练（已完成切片）

- **脚本与方式**：`scripts/fault-drill.sh`（EVE 注入/长连接客户端
  `scripts/lib/fault_eve.py`），支持 `--scenario NAME`、`--all`（默认无参数也串行
  全部）、`--list`。每次运行创建自己的随机临时目录/随机本机端口，所有场景共享一个
  一次性 ClickHouse 26.8 容器（随机容器名/密码/宿主端口），每场景独立库
  `sentinel_p4_fault_<tag>_<hex>`；退出（含失败/Ctrl-C/SIGTERM）按 `/proc/<pid>/stat`
  启动时间校验清理进程、drop 匹配白名单正则的库、删临时容器并恢复/删除临时目录；
  SIGKILL 脚本自身无法跑 trap，需按输出 `work_root`/容器元数据手工清理。不触碰系统
  `sentinel` 服务、系统 Suricata、`ch-dev` 主库 `sentinel` 或其他子代理资源。
- **7 个场景实测（2026-12-16 测试服务器，非 root，真实 `/usr/bin/suricata` 8.0.8；
  审查修复后重跑退出码 0）**：`clickhouse-down`、`spool-backpressure`、`disk-full`、
  `suricata-restart`、`service-kill`、`bad-rules`、`span-unidirectional` 全部 PASS。
  关键数字：`clickhouse-down` 停 CH 后 spool 3 文件/14805 字节、恢复前 spool 逐表
  `alerts=5 dns=1 flows=2 http=1`，恢复后 `replayed_batches=3`、告警 10 条唯一 10、
  flows=5 dns=3 http=3 tls=2；`spool-backpressure` 损坏文件隔离 `*.bad`、
  `dropped_non_alert=5`、`backpressure_count=1`，恢复后告警 6 条唯一 6；`disk-full`
  用 `unshare -r -m --propagation private` 挂载 32 MiB tmpfs 真实填到 85.01%/100%，
  85% 时 `disk_high` 出现、retention 删最旧 1 个 2 MiB 文件后 78.89%、`doctor`
  disk fail→pass，100% 时提取失败 1/spool 写失败 1/SQLite 完好/`config export`
  ENOSPC 无残留，释放后恢复并重放告警 3 条唯一 3；`suricata-restart` 删除 socket+
  断连 `eve_connected` true→false→true，重连后 alerts=4 唯一 4；`service-kill`
  两轮 SIGKILL（已提交+已落 spool 不丢不重，alerts=11 唯一 11）与 SIGTERM 优雅
  退出尾部落盘 3 条重放至 14 唯一 14；`bad-rules` 真实 `suricata -T` 拒绝未知关键
  字候选、`current` 保留 V1、reload 被模拟命令 socket 拒绝删候选版本、恢复后
  rule_sids=3、`rule_updates` success=2/failed+error=4；`span-unidirectional`
  合成单向 EVE 10 条入库 alerts=2/flows=2/dns=2/http=2、`parse_errors=0`。
- **DEGRADED fallback**：`SENTINEL_DRILL_FORCE_FALLBACK=1` 或 user namespace/tmpfs
  不可用时 `disk-full` 走降级路径：降低 `disk_high_watermark` 触发告警，`chmod 0500`
  使 spool 不可写后停 CH 注入 2 条告警，断言 `spool_write_failures>=1`、`files=0`、
  进程存活无 panic；恢复权限并重启 CH 后告警最终入库 2 条且唯一 2 条，输出
  `=== disk-full: DEGRADED ===` 与 `fault drill: PASS (DEGRADED: disk-full)`，
  明确不是真实 85%/100% 验证；已在测试服务器实跑通过。
- **限制与未验证**：真实 SPAN/单向镜像未验证（合成 EVE）；`suricata-restart` EVE
  客户端与 `bad-rules` reload socket 是 Python 模拟（`suricata -T` 真实），不能替代
  真实 Suricata daemon/SPAN；`no_events` 10 分钟阈值未真实等待（空 sensor 路径+
  单测）；SIGKILL 会丢未落 spool/未提交内存数据；`disk-full` 未测真实物理盘/inode
  耗尽/长期满盘 WAL；失败重试/高频第二连接不在范围；临时容器随演练清理。
- **CI**：故障演练需要 Docker/真实 Suricata/用户命名空间，不加入 `scripts/ci.sh`
  默认或可选 stage；脚本经 `bash -n` 与真实远端演练验证。证据文档
  `docs/FAULT_DRILLS.md` 保留仓库内，不进入发布包（含环境路径）。清理确认：演练
  结束 `docker ps -a` 仅原 `ch-dev`、无 `sentinel_p4_fault_*` 库/临时目录/残留进程。

## P4 S6 打包、安装与发布包（已完成切片）

- **包布局与脚本**：`scripts/package.sh` 输出 `target/dist/
  sentinel-<version>-linux-x86_64.tar.gz` 与严格单行 `.sha256`；tarball 顶层单
  目录含 `bin/sentinel`（release 内嵌 WebUI）、`etc/sentinel/sentinel.toml`
  （0640）、systemd 单元与 Suricata/ClickHouse drop-in、
  `share/sentinel/{rules,suricata,scripts}` 与 `share/doc/sentinel` 文档/SBOM、
  `manifest.json`、`SHA256SUMS`（覆盖除自身外全部文件）。必选项缺失即失败：
  运维脚本 `backup.sh restore.sh upgrade.sh rollback.sh install.sh uninstall.sh`、
  共享库 `scripts/lib/{archive.sh,archive_check.py,paths.sh}`、文档
  `LICENSE THIRD_PARTY.md SUPPLY_CHAIN.md INSTALL.md PACKAGING.md UPGRADE.md
  ADMIN.md USER.md RUNBOOK.md KNOWN_ISSUES.md`（S9 追加后四份）与 SBOM。演练
  脚本/测试脚本/`PLAN.md`/`FAULT_DRILLS.md`/`STABILITY.md`/验收报告不进包。
- **可复现修复**：SvelteKit 默认用 `Date.now()` 写入 `_app/version.json` 影响
  资源哈希，导致两轮构建不一致；`package.sh` 在仓库外生成临时 Vite 配置，导入
  `web/svelte.config.js` 的 `adapter`/`paths` 等选项并固定
  `kit.version.name = <version>+<SOURCE_DATE_EPOCH>`（可用
  `SENTINEL_WEB_VERSION` 覆盖），不改 `web/` 源码。`RUSTFLAGS` 用
  `--remap-path-prefix=<repo>=/sentinel` 与 `--remap-path-prefix=<HOME>=/build`
  去掉宿主路径（基于调用前捕获值构造，不重复追加）；`SOURCE_DATE_EPOCH` 未显式
  设置时依次回退 git commit 时间、`Cargo.toml` mtime 并 WARN（正式发布必须显式
  传入）；`--reproducible-check` 连续构建两轮比较二进制/WebUI 树/manifest/tarball
  sha256。
- **泄漏门禁与校验**：`scripts/lib/leak_scan.py`（含 `--include-binary`）扫描常见
  宿主 home、构建临时目录、内部构建主机别名/前缀、Windows 用户目录形式，暂存与
  `verify-package.sh` 两处运行，命中即失败；`verify-package.sh` 还做 tarball/
  sidecar 私有副本、归档成员白名单（仅普通文件/目录、owner 0/0、无 symlink/
  hardlink/设备/FIFO/稀疏/控制字符/绝对路径/`..`/重复名/特殊位/组外写，目录严格
  0755）、`SHA256SUMS` 严格解析、manifest 路径/哈希/版本、二进制 `--version` 与
  `config check`、WebUI 标记、`systemd-analyze verify`（不可用 SKIP）。
  `test-packaging.sh` 负向覆盖 sidecar/归档/成员/路径/权限/manifest/版本/泄漏与
  `install.sh` 校验、`--sha256`、prefix/destdir 穿越与 symlink、live-root helper、
  `--destdir` 自动 `--no-user` 且不调用宿主用户管理、拒绝 `--init-admin`、配置保护
  `--force` 备份、解包副本自动探测、`uninstall --purge` 护栏等。
- **安装脚本**：`scripts/install.sh` 从 tarball/解包目录/仓库根安装；`--destdir`
  staging 自动强制 `no_user`（不建用户/组、不 chown、不调用 systemctl、拒绝
  `--init-admin`），所有路径 canonical 边界/已存在组件 symlink 拒绝；live root
  systemd 模式创建 `sentinel`/`sentinel-capture` 用户组、目录（`/etc/sentinel`
  `0750`/`0640`，`/var/lib/sentinel` `0750`，`pcap/ring` `0770`，`/run/sentinel`
  `0750` 且单元 `RuntimeDirectory=sentinel` 重建/保留），安装/启用/启动并轮询
  `is-active`；`--init-admin` 用 python3 `secrets` 生成随机一次性口令经 stdin 传
  `user add --password-stdin`，只打印 stdout 一次；无首次登录强制改密字段属于
  已知偏离（文档提示立即 `user passwd`）。`uninstall.sh` 默认保留配置/数据/日志/
  run 目录，`--purge` 只删固定受控目录并做危险路径/symlink 护栏、live root root
  时删除用户组。`pcap/flows` 运行时 0700/0600，`pcap.ring` 0770，备份暂存目录
  ClickHouse `allowed_path` 与权限要求见 `deploy/systemd/README.md`。
- **Docker（可选）**：`packaging/Dockerfile` 两阶段，固定 digest
  `debian:trixie-slim@sha256:8aa5a7bf...`，builder 校验 sidecar/归档/manifest/
  `--version`/`config check`/WebUI 标记后只 COPY 必要二进制/配置/脚本/文档到最终
  阶段（不含 tarball/sidecar/构建源码），创建非 root `sentinel`/`sentinel-capture`
  与卷，健康检查请求真实 `/api/v1/health` 验证 `version` 字段；`.dockerignore`
  只放行指定 tarball/sidecar/archive_check/packaging 文件。仅验证镜像 build/
  metadata/`--version`/`config check`/健康检查命令，**未跑完整 ClickHouse/
  Suricata 服务链路**。
- **未验证/限制**：真实 root live systemd 安装、宿主用户/组创建与服务启动未在测试
  服务器实测；live-root 路径安全是分步 check-then-use（未用 openat2/dirfd），
  受控属主目录下有残余并发 symlink 替换窗口；动态链接 glibc 仅 x86_64；可复现只
  证明同主机/工具链/源码；不提供签名/公证，备份不加密不签名；`leak_scan.py` 是
  有限启发式。证据 `docs/PACKAGING.md`/`docs/INSTALL.md`。

## P4 S7 供应链、许可与 SBOM（已完成切片）

- **Sentinel 自身许可**：按 PLAN §9/§16 默认落地 Apache-2.0，根 `LICENSE` 为
  Apache License 2.0 全文，与 `Cargo.toml` 一致，写入 SBOM 根组件与发布包
  `manifest.json.licenses`；`THIRD_PARTY.md` 记录若项目方改许可需同步的地方。
  WebUI 只读 `/about` 页展示自身许可 Apache-2.0 与仓库链接
  <https://github.com/GloamingCN/Sentinel>（版本由 `/api/v1/health` 动态获取，
  失败降级）。
- **Rust 扫描**：`cargo audit`（advisory-db 1651 条，2026-12-16）0 漏洞、exit 0；
  3 条 unmaintained warning（`RUSTSEC-2026-0543 chrono 0.4.46`、
  `RUSTSEC-2026-0555 chrono-tz 0.10.4`、`RUSTSEC-2025-0134 rustls-pemfile 2.2.0`
  上游归档）无可用修复，作为已知风险记录。`deny.toml`：`[advisories]`
  `unmaintained="workspace"`、`yanked="deny"`、仅按 ID 忽略上述 3 条；
  `[bans] wildcards="deny"`；`[licenses] version=2` 窄允许列表；`[sources]` 仅
  crates.io、`unknown-git="deny"`。`cargo deny check advisories bans licenses
  sources` 全 ok（15 条 duplicate 为 warn 不阻塞）。
- **WebUI 扫描**：`pnpm -C web audit --prod` 生产依赖 0 漏洞（阻塞门禁）；
  全 lockfile 审计 1 high +1 moderate +2 low +1 low cookie，均在
  `@sveltejs/kit 2.70.4` dev 依赖链。已将 `vitest` 3.2.7→5.1.2 清掉
  `tinypool` 2 critical 与 vitest 相关 moderate，`pnpm -C web test` 全部通过。
  dev high 走正式豁免 **`G4-DEV-SVELTEKIT-2.70.4`**（评审 2026-12-16）：仅构建/
  开发工具链，`prerender=true` + `adapter-static` 输出静态站点、不运行 SvelteKit
  服务端，未启用 remote functions/`query.batch`/服务端 form action；补偿控制
  `pnpm audit --prod` 阻塞、`supply-chain.sh --strict` 因 dev high 失败保持可见、
  dev server 不暴露；消除条件升级到 `@sveltejs/kit >=3.4.1`（需同时升 Vite 8、
  `@vitejs/plugin-svelte` 7、TypeScript 6/7、`adapter-static` 4 并处理
  `svelte.config.js` 移除与 `openapi-typescript` TS peer 冲突、`svelte-kit sync`
  报 `config_file_unsupported` 已实测）。每 release/P4 收口复评。
- **SBOM 与供应链脚本**：`scripts/sbom.py` 生成 CycloneDX 1.5
  `docs/sbom/sentinel-sbom.cdx.json`，输入 `Cargo.lock`/`cargo metadata`/
  `pnpm-lock.yaml`/`pnpm licenses list --json`，605 个 `components` 组件（372
  cargo + 233 npm linux-x64；另加 `metadata.component` 根组件共 606）、
  0 `NOASSERTION`、按 `(type,name,version,purl)` 排序、
  无生成时间/`serialNumber` 内容派生、失败 fail-closed（`--check` 只读比对、
  `--update` 原子替换、无显式 update 拒绝写、缺 pnpm/许可查询失败不写不报 OK）。
  `-dependencies` 只列根到直接依赖边，不枚举传递边（已知限制）。
  `--check`/`--update` 与 `--licenses-report`：S9 修正为禁止同时 `--check` 与
  `--licenses-report`（`parser.error`，不写文件），补 `test_sbom.py` 用例。
  `scripts/supply-chain.sh` 汇总 `audit`/`deny`/`pnpm-audit`/`sbom`/`licenses`
  步骤，报告写 `target/supply-chain/`，非 strict 工具缺失 SKIP、真实漏洞/SBOM 过期/
  锁不一致失败，`--strict` 把工具缺失/解析失败/dev high 也置失败；S9 修 `--help`
  `sed` 行号不再打印 `set -euo pipefail`。`bash scripts/ci.sh supply-chain` 为可选
  stage（不加入默认列表；GitHub Actions 未新增 job）。
- **规则源/GeoIP 许可与展示**：ET Open 为 BSD/GPLv2 混合（按规则文件头，分发需
  附上游许可）；abuse.ch SSLBL 证书（`abuse.ch/sslbl-cert`）与 Feodo/SSLBL
  JA3 为 CC0-1.0（Terms §3.4）；**URLhaus 与 ThreatFox 不是 CC0-1.0**，按
  abuse.ch Terms of Use（2025-11-04 生效、2026-10-21 更新；公平使用/用量限制，
  社区主机导出有每日下载字节限额与 429，商业使用可能需 Spamhaus 付费订阅，
  §3/§4.1）——`docs/PLAN.md` §6.3/§9 旧“abuse.ch 为 CC0-1.0”表述已过时，
  PLAN 原文不改，在 `THIRD_PARTY.md`/`SUPPLY_CHAIN.md`/`deploy/rules/LICENSES.md`/
  `config/sentinel.example.toml` 注明并由 `rules::source::license_for`、规则页与
  只读 `/about` 页展示（全局页脚精简为产品名 +「关于与许可」链接 + MaxMind/
  DB-IP 简要署名，不再放规则源摘要；`/about` 在匿名、登录、开放模式与后端
  不可达时均可访问，登录页底部与页脚提供入口）；ClickHouse `rule_sources.license`
  写入固定字符串：`et/open` →
  `mixed GPLv2/BSD`；`abuse.ch/sslbl-cert`（及旧 `abuse.ch/feodotracker`、
  `abuse.ch/sslbl-ja3`）→ `CC0-1.0`；`abuse.ch/urlhaus` 与 `abuse.ch/threatfox`
  → `abuse.ch Terms of Use (commercial use may require subscription)`；可选示例源
  `ipsum`（默认不启用）→ `Unlicense`（The Unlicense，公共领域；后端 `license_for`、
  ClickHouse `rule_sources.license` 与前端映射一致）。默认源列表
  调整为 `et/open`、`abuse.ch/sslbl-cert`、
  `abuse.ch/threatfox`、`abuse.ch/urlhaus`，旧 `feodotracker`/`sslbl-ja3` 退出
  默认列表（`feodo-csv` 解析器保留）。GeoIP 不打包数据库；MaxMind GeoLite2（EULA/署名示例）与 DB-IP
  Lite（CC BY 4.0，页脚与 `/about` 均含 DB-IP 链接）署名已进配置注释、
  WebUI 页脚（保留 MaxMind 完整署名句与 DB-IP 链接）、只读 `/about` 页与
  `THIRD_PARTY.md`。`deploy/rules/LICENSES.md` 随包分发。
- **测试与遗留**：`scripts/test_sbom.py`（stdlib unittest）覆盖双文档 lock 解析/
  平台过滤、`NOASSERTION`/空许可拒绝、SPDX 括号/运算符、严格 mode、`--check`
  过期不写、拒写无 update、原子写无残留与 `--check`+`--licenses-report` 拒绝；
  `cargo audit` 0+3 记录、SBOM `--check` 通过（S9 复跑见 S9）。遗留：dev high 豁免
  待升级、3 unmaintained、SBOM 依赖图限制、`supply-chain` 未接 GH Actions 默认 job。

## P4 S8 稳定性与容量冒烟（已完成切片）

- **脚本与安全边界**：`scripts/soak.sh` + `scripts/perf-smoke.sh`（复用
  `scripts/lib/soak_load.py`）。两者创建独立 0700 临时目录、随机配置/端口/
  临时 admin+token、独立 ClickHouse 库 `sentinel_p4_soak_<10 位 hex>`；`SOAK_DB_PREFIX`
  只接受字面量并校验库名白名单/系统库拒绝，SQL 库名反引号，创建临时资源前先
  校验，cleanup 先校验再 DROP 并查询 `system.databases` 确认，失败会把报告改
  FAIL/非零退出。CH 密码/token 从环境捕获后 `unset` 导出变量，经 stdin 写 0600
  文件（工作目录 0700），不进 argv/子进程环境；运行中检查 `/proc/<pid>/cmdline`
  与环境无密码/Bearer。注入器每事件唯一 `flow_id`、唯一 query/sni/url/ts，批次
  墙钟微秒时间戳；完成度要求 `sent_total >= target_events - ceil(rate*batch_interval)`，
  欠发/阻塞标 `completed=false` 并失败。两脚本支持 `--self-test`（前缀/库名/
  注入串/非法参数/阻塞 mock socket 欠发/完成阈值）。
- **600s soak 实测（2026-12-16 测试服务器，debug 二进制，非 24h）**：PASS；
  发送 29990 条/600.00s（目标 50 ev/s，achieved 49.98，欠发正好一个未到点节拍），
  alert=2999/flow=11996/dns=5998/tls=3599/http=3599/stats=1799，payload
  18,262,803 字节；API 最终计数与 CH 逐表行数/唯一数全部一致（0 丢 0 重）；
  `parse_errors/truncated_lines/dropped_under_pressure/spooled_batches=0`、queue
  峰值 0/8192、spool 全程 0 文件/0 字节；`eve_lag_ms` 60 样本 avg 0.8ms/max
  5.0ms；health 61/61 200 ok/schema_ready，sensor 全健康；延迟 max health
  49.388ms/sensor 59.272ms；drain 0.087s、SIGTERM 优雅停止、停机后 SQLite
  `integrity_check=ok`；RSS 43.04–46.32 MB（VmHWM 46.32），预热后 55 样本斜率
  5.1039 MB/h、总增长 0.824 MB、R²=0.857、monotonic=1.0、`leak_suspect=false`；
  CPU 平均 1.37%/最大 2.53%、线程 11；cleanup 全 true。一次历史共享主机负载尖峰
  曾致 2/53 health 瞬时 503（sensor/数据健康、0 丢失）；脚本将“孤立瞬时 health
  超时且 /sensor 数据面健康”记 warning（≤10% 样本、连续 <3、最终必须 ok，
  否则 FAIL），本次 0/61 异常。内存判据为启发式：剔除预热后若
  `monotonic_fraction>=0.6` 且（斜率>32 MB/h 且增长>16 MB 或总增长>64 MB）判
  `leak_suspect`；运行≥180s 预热后样本须≥3；阈值可环境覆盖。
- **perf-smoke 实测（同上 debug 二进制）**：默认 100/500/1000/2500 ev/s ×15s 四档
  全 clean（achieved 98.67/493.33/986.67/2466.67；合计发送 60,680、CH 入库
  60,680；0 drop/0 parse/0 spool；queue/spool 峰值 0；健康全过、逐表增量一致；
  drain 0.076–0.092s；health p95 5.77–26.36ms、sensor p95 14.37–15.58ms、CH
  count 查询 p95 1.81–2.06ms（首档冷启动 147.27ms）；RSS 峰值 45.64–54.86 MB；
  CPU 平均 1.95→21.54%）；另 5s/档升档探针 5000 ev/s achieved 4800（CPU 40.30%/
  48.45%、RSS 60.39 MB）、10000 ev/s achieved 9600（CPU 82.73%/100.0%、RSS
  69.56 MB、queue 峰值 1、drain 0.078s）均 clean，未探到饱和上限
  （`sustainable_synthetic_events_per_s=2466.67`，`saturated=false`）。报告摘要
  区分 `target_rate` 与 achieved，只有干净档计入可持续速率。
- **B1 收尾短跑（2026-12-17，非 600s 重跑）**：Saturn 复审补丁（loader 时长上界/
  `sendall` overrun/零事件拒绝、perf `duration_ok`/逐样本数据面健康、cleanup 标签、
  凭据换行拒绝等）之后，用同一 debug 二进制通过 `--self-test` 与 30s soak
  （298/30s、achieved 9.93 ev/s、0 丢失/0 重复、`eve_lag_ms` 28 样本均 0.0ms、
  health 0/29 异常、drain 1.143s、SQLite ok、cleanup 全 true）及 100/500 ×5s
  perf（480/2400 条、achieved 96/480、0 drop/0 parse、两档 clean）验证；600s 与
  默认 4 档数字是 B1 边界补齐前实测，原报告归档在 `target/soak/previous-2026-12-16-1605/`；
  细节见 `docs/STABILITY.md` §4.1/§5.1 与 `docs/P4_ACCEPTANCE.md` §6。
- **未验证/限制**：PLAN 24h（86400s）未跑满（仅 600s）；300 Mbps 线速未验证
  （合成 EVE 事件/s 不是 Mbps，600s payload≈0.24 Mbps，不等价真实 Suricata/
  SPAN）；真实 SPAN/TAP 未验证；本次是 debug 二进制、debug 构建不代表 release；
  同机 CH（4 vCPU/8 GiB，非 PLAN 8C/16G 目标）；持续写入长期趋势未覆盖 CH
  merge/TTL/SQLite WAL/allocator 碎片；soak 关闭 pcap/rules/geoip 不验证并存长期
  稳定性；Suricata 自身慢 socket 丢事件不可计数。P5 执行指引见
  `docs/STABILITY.md` §8 与 `docs/RUNBOOK.md` §9：目标硬件 release 二进制跑完整
  24h `soak.sh`，真实 SPAN/TAP+Suricata 8 验证 300 Mbps，记录 `kernel_drops`、
  Suricata stats、CH 写入延迟/磁盘/内存并保留报告。
- **清理**：最终 soak/perf-smoke/limit-probe 结束后 `docker ps -a` 仅原 `ch-dev`、
  `system.databases` 仅 `INFORMATION_SCHEMA/default/information_schema/sentinel/
  system`、无 `sentinel_p4_soak_*` 库、临时目录/进程均无残留；报告副本
  `target/soak/`（gitignored，0600/0700，不含密码/token）。证据文档
  `docs/STABILITY.md` 不进入发布包（含环境路径）。`soak.sh`/`perf-smoke.sh`/
  `soak_load.py` 属 S8 专属文件，S9 不修改。

## P3 延期项在 P4 的处置

| P3 延期/已知缺口 | P4 处置 | 结论/理由 |
|---|---|---|
| 密钥非 keyring（文件存储 `secrets/active`） | 保留文件存储并加固 `0700`/`0600`、pending→active、备份含 active、secret 不写 SQLite/diff/导出/日志/审计；补权限/不泄漏测试 | 明确不做 keyring（headless 无 session bus、只读 credential 不能作可写主存储）；P5/后续评估 |
| 流量/事件页面 UI 未做 | 后续切片已新增 `/flows`、`/events` 与顶部统一检索，后端筛选参数与 OpenAPI 同步 | 已处置（见文末「流影借鉴 1」） |
| 规则页契约缺口（版本历史/逐条 diff/本地覆盖/源类型） | 后端契约未扩；P4 补规则失败告警、`rule_reload_failed` 可观测、源许可展示与 URLhaus 条款修正、规则回滚演练 | 仍延期；CLI/规则目录与 `rules rollback` 可用 |
| 传感器页契约缺口（瞬时 pps/带宽/EVE 延迟/磁盘等） | S2 后端 `/api/v1/sensor` 与 `sensor status` 补齐窗口 pps/EVE 延迟/last_event_at/接口 up/down/磁盘/规则/告警/CH parts&disk；带宽/memcap 仍 `not_collected`；WebUI 尚未消费新字段 | 后端已处置；页面消费与 u64 字符串化留后续 |
| 资产与告警筛选（q 忽略/无 triage 状态筛选/关联四组上限 200） | S9 已补 `src_ip/dst_ip/dst_port/asset_group`；流影切片 5 补 `GET /assets` keyset 分页/搜索与 `GET /assets/{id}/profile` 资产画像；`q`（告警列表）仍忽略、关联仍四组/200、抑制/PCAP 无分页 | 部分处置；其余留后续按需 |
| 审计 details 缺失 / 无 HTTP 用户管理 / 令牌限制 | 流影切片 4 已新增仅 admin 的 `/api/v1/users*` 与 `/settings → 用户` 页签，以及 `audit_log.details`（迁移 0006，脱敏 + 2048 字节上限）；P4 安全测试仍覆盖秘密不泄漏、弱口令与 `user reset` 撤销 | 已处置（剩余限制见 `KNOWN_ISSUES.md` §4.5） |
| 设置页/前端测试（版本无分页/导入字节估算/无 DOM 组件单测/ECharts chunk/2 warning） | S8 补 Playwright 浏览器 E2E 与响应式/角色/设置全流程；DOM 组件单测仍缺、ECharts 全量 chunk、2 个 svelte-check 警告保留 | 浏览器 E2E 已处置；组件单测/打包优化留后续 |
| 响应式断点 | S8 补 `wide:90rem`、五视口无横向滚动断言、驾驶舱 4/2×2/1 布局验收 | 已处置 |
| E2E/单测/后端测试映射 | S8 E2E + S9/各切片 Rust live 测试覆盖；S9 全量门禁复跑 | 已处置（组件 DOM 单测仍缺） |
| `asset_group` 网段匹配/存量兜底/SSE 近似 | 保持口径并在 S9/文档固定预期 | 预期限制，非缺陷 |
| 其它 P3 功能延期（P4 范围外） | 见 `KNOWN_ISSUES.md` §8.2 P5 待做项：真实 SPAN UAT、24h 稳定性、300 Mbps、真实 systemd、发布前依赖复查、培训交接等 | 推 P5/后续 |

## P4 S9 文档、门禁与最终交付准备（已完成切片）

- **S8 B1 收尾证据**：边界补齐后的 `--self-test` + 30s soak（298/30s、9.93 ev/s、
  0 丢失重复）与 100/500×5s perf 短跑结果已补入 `docs/P4_ACCEPTANCE.md` §6 与
  `docs/STABILITY.md` §4.1/§5.1；600s/默认 4 档是 B1 补齐前实测，24h 未跑。
- **新增交付文档**：`docs/ADMIN.md`（管理员：安装/管理员初始化与改密、配置与
  WebUI 版本/apply/回滚、CLI 用户/token/审计/规则/资产/GeoIP、`sensor status`/
  `doctor`/`schema status` 巡检、日志/journald、备份恢复、升级回滚、安全加固/
  权限/防火墙/密钥存储、故障处置概要）；`docs/USER.md`（登录与角色、告警筛选/
  快捷键/抽屉/triage/PCAP/抑制、驾驶舱联动、规则/资产/传感器/设置页、只读限制、
  浏览器/响应式）；`docs/RUNBOOK.md`（日常巡检、启停、备份恢复与演练、升级回滚、
  7 类故障处置对应 `FAULT_DRILLS.md`、日志指标排障、清理残留、容量/稳定性验证与
  P5 的 24h/300Mbps/真实 SPAN 执行指引、紧急恢复/回滚）；`docs/KNOWN_ISSUES.md`
  （逐项现状/影响/规避/后续阶段：S7 dev high 豁免 `G4-DEV-SVELTEKIT-2.70.4` 与升级
  条件、Rust 3 unmaintained、SBOM 依赖图限制、首次登录不强制改密、真实 root
  systemd 未实测、Docker 完整链路未测、live-root 竞态、CSP unsafe-inline、密钥
  非 keyring、流量/事件 UI、规则/传感器页契约与 S2 新字段未消费、告警 q/分页/
  triage 筛选/关联限制、无 HTTP 用户管理/审计 details（后续流影切片 4 已补）、组件 DOM 单测/ECharts
  chunk、24h/300Mbps/真实 SPAN/debug 未验证、备份不加密不签名/SIGKILL 残留/跨组件
  事务、P3 其他延期与 P5 待做项）；`docs/P4_ACCEPTANCE.md`（P4 验收测试报告与 G4
  逐条证据，不进入发布包）。`ADMIN/USER/RUNBOOK/KNOWN_ISSUES` 加入
  `scripts/package.sh` 必需文档与 `scripts/verify-package.sh` required_files，
  `docs/PACKAGING.md`/`docs/INSTALL.md` 清单同步；`FAULT_DRILLS.md`/
  `STABILITY.md`/`P4_ACCEPTANCE.md` 不进包。新文档通过 `leak_scan.py`（无宿主路径/
  主机名；P4_ACCEPTANCE 也用占位符）。
- **S7/S4/S6 小修**：`scripts/sbom.py` 禁止 `--check` 与 `--licenses-report` 同时
  传入（`parser.error`，不写文件），`scripts/test_sbom.py` 增用例（11 tests 通过）；
  `scripts/supply-chain.sh` `--help` 的 `sed` 行号改 2–24 不再打印
  `set -euo pipefail`；`docs/THIRD_PARTY.md`/`docs/SUPPLY_CHAIN.md` 注明 PLAN
  §6.3/§9 的 abuse.ch CC0-1.0 旧表述已被 abuse.ch Terms of Use 取代（URLhaus/
  ThreatFox 非 CC0；PLAN 原文不改）；`docs/UPGRADE.md`“只增不减”补 ClickHouse TTL/merge 行数
  减少例外并注明 SQLite 控制面表口径；`docs/FAULT_DRILLS.md` fallback 措辞改为
  “恢复权限并重启 CH 后告警最终入库 2 条且唯一”；`deploy/systemd/README.md` 更新
  为 P4 已提供 `scripts/install.sh`/`package.sh`/备份升级脚本与文档、`RuntimeDirectory`、
  `flows` 0700、备份目录与密钥/限制说明（不再写“安装脚本与打包未完成”）。
- **Saturn S9 复审修复**：B1 `scripts/install.sh` 前置必需检查与安装循环补入
  ADMIN/USER/RUNBOOK/KNOWN_ISSUES，`scripts/test-packaging.sh` 增加 staging/
  解包/仓库根/virtual live-root 安装后的 `share/doc/sentinel` 必需文档+SBOM 与
  0644 权限断言（含仓库检出 `--from .` 用例），`scripts/lib/test_fixtures.py`
  fake-package 已含四份文档；B2 工作树中旧开发 ClickHouse 口令字面值从
  `CONTEXT.md` 移除改为 `<test-ch-password>`，全仓库工作树 grep 无该值
  （`.github` 临时 CI 容器口令 `sentinel-ci-e2e` 非生产，说明见 KNOWN_ISSUES
  §2.6；旧值曾出现在早期提交历史，建议运维轮换测试服务器口令）。文档准确性
  修正：门禁 clickhouse stage 只覆盖 `clickhouse_migrate` 6 项 ignored、其余 live
  测试清单/手工引用如实说明；G4/§ 交叉引用校正；S8 B1 短跑证据补入；ADMIN
  `applied_runtime` 字段名；RUNBOOK/KNOWN_ISSUES secret slug
  `storage-clickhouse-password`；SUPPLY_CHAIN 删除过期 S9 待汇总句；THIRD_PARTY
  示例命令改为合法 `--update --output ... --licenses-report ...`；systemd README
  更正 CLI 无 settings 子命令且 package 外引用标注“仓库内”；P4 S9 复跑措辞与完整
  commit sha；SBOM 计数统一为 `components` 605/含根 606；upgrade-drill SIGKILL 后
  轮询 `kill -0` 再 checkpoint。
- **最终全量门禁（2026-12-17 测试服务器默认工作目录，独立测试库自动清理）**：
  `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=<test-ch-password>
  bash scripts/ci.sh`（默认 `rust web openapi replay clickhouse e2e geoip embed`）
  **全部通过，CI_EXIT=0**：cargo fmt/clippy -D warnings OK；`cargo test --workspace`
  20 个测试二进制合计 **554 passed / 0 failed / 15 ignored**（`tests/security.rs`
  8 项、`tests/backup.rs` 19 项等）；web pnpm install/lint/svelte-kit sync OK；
  `svelte-check` **0 errors / 2 既有 AlertDrawer warnings**；Vitest **25 files /
  284 tests passed**；OpenAPI contract diff OK；PCAP replay smoke OK（alerts=4
  errors=3）；ClickHouse integration **6 passed / 0 failed**（21.81s）；E2E
  **11 passed**（45.6s；临时库 `sentinel_p3_e2e_9870b864` 已 drop、run 目录已删）；
  GeoIP stage **SKIP**（未设置 `SENTINEL_GEOIP_TEST_DIR`，环境无 `.mmdb` fixture）；
  build WebUI + embed release OK（release 1m44s，内嵌资源
  `_app/immutable/entry/start.CB_LbOd_.js` 校验通过）。S7 页脚/许可 UI 未导致 E2E
  失败，业务代码未改。ClickHouse live 测试库里历史遗留 `sentinel_p1_*`/
  `sentinel_p2_*` 已按清理要求 DROP。
- **供应链复跑（S9）**：`bash scripts/ci.sh supply-chain` + `python5 scripts/sbom.py
  --check` + `python5 scripts/test_sbom.py` 全 OK：`cargo audit` 0 漏洞/3
  unmaintained（chrono、chrono-tz、rustls-pemfile）；`cargo deny check advisories
  bans licenses sources` 四项 ok；`pnpm -C web audit --prod` 0；全 lockfile 1 dev
  high（`@sveltejs/kit` form DoS）→ WARN，按 `G4-DEV-SVELTEKIT-2.70.4` 豁免；
  SBOM `--check` 605 个 `components` 组件（含根 606）up to date；license inventory 写
  `target/supply-chain/licenses.tsv`；`test_sbom.py` 11 tests OK；`--strict` 预期仅
  因已豁免 dev high 失败，未作为阻塞门禁。
- **备份/升级演练实测（S9）**：`scripts/backup-drill.sh` 在测试服务器用临时
  ClickHouse 26.8 容器（随机名/密码/端口、源库 `sentinel_p4_drill_src` → 目标
  `sentinel_p4_drill_dst`）实测通过（切换后 debug 二进制 sha256
  `15570b6fe956b0aa3e4ef9e4426aca5b938d180b88ff5dfd479ce20beae88219`）：backup
  created/verify OK，restore OK（SQLite 15 表/18 行、ClickHouse 12 表行数与校验和
  全部匹配、config applied v1、active secret/PCAP 哈希与 0600/0700、`pcap.path`
  重定基 1 行剩余旧前缀 0），容器/临时目录清理。`scripts/upgrade-drill.sh`
  旧版 `04f9f9f`（sha256 `df1f26da169f4cacce5bb38abbf00094fedefcc93f059d6e313cdc439a4d785c`）
  →新版 `15570b...` 复跑通过（`drill: ALL OK`，exit 0）：升级/严格备份 verify、
  配置 v1→v2→rollback v3（当时脚本流程；当前流程见 `docs/UPGRADE.md` §8）
  （source_version=1、host 恢复 10.10.10.10）、规则
  20261216T010000Z→20261216T000000Z（rolled-back、rule_sids 2→1）、二进制回滚
  保留数据、`--restore-backup --force` 不同 bundle 按实际 manifest 验证、migrate
  失败自动回滚及并发锁/伪造 pidfile/保存失败/pidfile 写失败/post-check fail-open/
  restore 替换失败保持停止等负向断言全通过。复跑中发现并修正**演练脚本时序**
  （非业务缺陷）：服务刚启动时 ClickHouse 迁移锁短暂存在（锁 TTL 300s），被立即
  停止/杀子进程会残留锁；手动 kill 后 SQLite 可能留下 `-wal` 无 `-shm` 使只读
  `schema status` 拒绝。`scripts/upgrade-drill.sh` 的 `wait_health` 现等待迁移锁
  释放、pidfile 失败用例清理陈旧锁、停服务后 checkpoint SQLite；`docs/UPGRADE.md`
  §9 记录迁移锁 TTL 窗口限制；业务代码与升级/回滚逻辑未改。
- **最终发布包（S9）**：`SOURCE_DATE_EPOCH=1797409951 SENTINEL_BUILD_COMMIT=
  04f9f9ffdf0647be23b5e0b1130e9fd29c90b31d bash scripts/package.sh --out
  target/dist` 产出 tarball sha256
  `fcc1926112d92f5c7bd6a58898ce7c38172ec22e7ee5f5616b1845e97c5ea998`、sidecar
  sha256 `207240c8e26f525264c7426ac65e2139c4ac0f7907c6d8fb072117837b0e08db`、
  `bin/sentinel` sha256 `71234236b4ff01b30477e404f5692455d89dd0aa79fb6b48b80df49918575a2a`
  （内嵌 `_app/immutable/entry/start.BabOTd3k.js`）；包内含新增四份文档且
  `leak_scan` 通过。`verify-package.sh` 全项 OK（layout 36、permissions 55、
  SHA256SUMS 35、manifest、泄漏扫描、--version、config check、内嵌 WebUI、
  systemd-analyze verify）。`test-packaging.sh` 全部 **84 项 `[test] OK`、0 FAIL**
  （含 staging/解包/仓库根安装文档+SBOM 权限断言与仓库检出用例）；另用最终包手工
  `--destdir ... --no-systemd --no-user --no-admin` staging 安装校验 10 个文档+
  SBOM 均存在且 0644（`STAGING_DOCS_OK`）。`package.sh --reproducible-check`
  两轮 binary/web tree/manifest/tarball 全部一致，`reproducible check OK`。
  Docker（可选）多阶段构建成功（image sha256
  `261dfbb54534aa15b18afdd40141a674e90ecb17281c9c9680a2621f7a26167b`，user
  `sentinel:sentinel-capture`，OCI labels 正确，容器 `--version`=sentinel 0.1.0，
  `/usr/share/doc/sentinel` 含新文档，最终镜像无 sentinel-*.tar.gz；镜像已删，
  完整 ClickHouse/Suricata 服务链路仍未验证）。
- **清理确认**：远端默认工作目录保留 `/home/debian/work/sentinel-p1`（已清
  `target/dist`、`target/supply-chain`、`target/soak`）；删除历史临时目录
  `sentinel-p4-{old-src,old-target,old-build.log,s4,s5,s7,s8}`；`docker ps -a` 仅
  `ch-dev`，`docker images` 仅原 `debian:trixie-slim` 与
  `clickhouse/clickhouse-server:26.8`；`ch-dev` 的 `system.databases` 仅
  `INFORMATION_SCHEMA/default/information_schema/sentinel/system`（遗留
  `sentinel_p1_*`/`sentinel_p2_*` 已 drop，未触碰主库 `sentinel`）；远端
  `/tmp/opencode` 为空，无残留 sentinel/soak/upgrade/fault 进程。本地清理
  `scripts/__pycache__`、`target/dist`、本切片 `/tmp/opencode/s9-*.log`；保留
  `target/soak/`（S8 报告副本，gitignored）。
- **未验证/遗留（与 `KNOWN_ISSUES.md` 一致）**：PLAN 24h 稳定性（仅 600s 缩短版
  通过）、300 Mbps 线速、真实 SPAN/TAP 与真实 Suricata 全链路、debug vs release
  性能、真实 root live systemd 安装/升级、Docker 完整服务链路、`--strict`
  supply-chain（因豁免 dev high 预期失败）、无独立浏览器 XSS 扫描、组件 DOM 单测
  缺；G4 中 24h 未在本切片关闭，P5 按 `RUNBOOK.md` §9 / `KNOWN_ISSUES.md` §8.2
  在目标硬件 + release 二进制 + 真实 SPAN 环境补跑。P5 复用：安装/运行手册、
  演练脚本、验收报告与已知问题清单、P4 发布包构建/校验/可复现流程。

## P5 验收交付（A 片：版本定版与发布说明）

- **范围**：版本 `0.1.0` → `1.0.0`（`Cargo.toml`/`Cargo.lock`/`crates/sentinel/Cargo.toml`
  path 依赖/`web/package.json`/Docker 默认值与文档引用）；新增 `docs/CHANGELOG.md`
  并纳入发布包、安装、校验与测试清单；重生成 OpenAPI/schema/SBOM；补全根
  `README.md`（状态按事实写为 v1.0.0 定版、P1–P4 已交付、P5 进行中）。功能代码
  未改（`system.rs` 仅 schema 示例版本）。
- **服务器验证（2026-12-17，`scripts/remote.sh` → `sentinel-dev`）**：因
  `remote.sh` 不同步 `Cargo.lock`，本地改后的 lock 单独 `scp` 到服务器，
  `cargo metadata --locked` 通过。`bash scripts/ci.sh fmt clippy test web openapi`
  五阶段全 OK（cargo test 434 passed/2 ignored；Vitest 284 passed；OpenAPI
  contract up to date）；`python5 scripts/sbom.py --check`（605 components）与
  `python5 scripts/test_sbom.py`（11 tests）通过。`SOURCE_DATE_EPOCH=1797485406
  scripts/package.sh --version 1.0.0` 产出功能验证包，tarball sha256
  `d1069fb23c9bf43016ba6f6c6db0c89d382ef6b4a40161bd6473aae1268d3377`、binary
  sha256 `3fc91b0b26022e3451bd9ff926a0d9fafe7a046d636f088dcee398690a900f03`；
  `verify-package.sh` 通过（layout 37、SHA256SUMS 36），`test-packaging.sh`
  全通过。**此包仅为 A 片功能验证构建**，最终可复现双构建（`--reproducible-check`）
  留到 P5 最终门禁做。
- **保留未动**：历史/证据文档中的 `0.1.0`（`P4_ACCEPTANCE`/`STABILITY`/`UPGRADE`
  演练记录、`PACKAGING` 精确版本举例）、测试 fixture 常量（`test-packaging.sh`、
  `test_fixtures.py`、`test_sbom.py`、`client.test.ts`）、第三方 npm 包真实版本
  以及 `docs/PLAN.md`/`docs/KNOWN_ISSUES.md` 历史表述。
- **P5 剩余切片**：UAT 执行包；PLAN §13/§14 交付物与验收映射、P5 验收报告；
  移交记录；最终门禁（含可复现双构建、依赖/SBOM 复跑并更新
  `SUPPLY_CHAIN.md` 日期）；审查与 PR。
- **已知未验证边界**：真实 SPAN/TAP 与单向镜像、24 小时 soak、300 Mbps 线速、
  真实 root live systemd 安装/升级/回滚、Docker 完整 ClickHouse/Suricata 服务
  链路、GeoIP `.mmdb` fixture（对应 ci geoip stage 无环境时 SKIP）。这些均为
  UAT 验证项，未经 UAT 不视为已通过。
- **Saturn 三轨审查结论**：通过。

## P5 验收交付（B 片：UAT 执行包与自动 smoke）

- **交付物**：`docs/UAT.md`（中文 UAT 执行包：角色/时长/环境限制、证据约定、
  发布包校验、a–k 分步命令与判据、自动/人工边界、M1–M9 真实环境步骤（含 5 天
  每日检查模板/24h/300 Mbps/systemd/Docker/GeoIP）、PLAN §14 全部 27 项与 P4
  未验证项判定表、待用户填写签字页）；`scripts/uat-smoke.sh` + 辅助
  `scripts/lib/uat_tool.py`；`docs/UAT_EVIDENCE.md` 与脱敏证据
  `docs/uat-evidence/smoke-4/`（48 文件）。仓库文档/工具不随发布包分发，未接入
  `scripts/ci.sh`。
- **自动化边界**：步骤 a 发布包校验/版本固定（默认 1.0.0，可用
  `SENTINEL_UAT_EXPECT_VERSION` 覆写）、b staging 安装落位、c 临时配置
  config check/doctor（`/tmp` tmpfs 下临时配置 min_free_bytes=512 MiB，生产默认
  10 GiB）、d 临时库 `sentinel_uat_<hex>` migrate/schema status、e CLI 用户 +
  serve 健康、f 合成 EVE（alert/flow/dns/tls/http/stats fixture 经 unix socket）
  入库计数、g API（认证/CSRF/RBAC、告警列表/详情/related 结构/timeline、triage
  写读+`alert.state` 审计、驾驶舱、资产、四源规则状态、配置 apply v1/v2/
  rollback v3 + 5 个生成文件/`needs_restart`/快照脱敏断言）、h 合成 ring PCAP
  提取/下载/0600 权限/审计/retention 清理（重启后复核 triage 持久化与第二条告警
  资产富化）、i 本地 TCP RFC 6587 接收器核对 syslog test/alert 帧与 `syslog_sent`
  增长、j `scripts/backup-drill.sh` 临时 CH 容器备份恢复、k 清理与汇总。**不含**
  真实 SPAN/真实 Suricata 抓包、5 天现场 UAT、24h soak、300 Mbps、真实 root
  systemd 安装/升级/回滚、真实规则更新/回滚与 reload 计时、真实 GeoIP `.mmdb`、
  浏览器 UI 人工、Docker 完整服务链路与目标环境真实路径备份/外部 syslog；均列
  为 M1–M9 待目标环境执行。
- **退出码/SKIP 语义**：`0` 仅表示 a–k 11 步全部 PASS、无中断标记且清理校验
  通过；`1` = 有 FAIL/INCOMPLETE/清理失败；`2` = 参数/前置或环境目录护栏错误；
  `3` = 有 SKIP（SKIP 不算通过，`SENTINEL_UAT_ALLOW_SKIPS=1` 才返回 0）。
  `summary.json` 要求 a–k 齐全、无重复/非法状态、无 `.run-incomplete` 中断标记、
  cleanup 存在；`rc==2` 仅当日志含 `SKIP:` 才判 SKIP。环境护栏拒绝
  `/`、仓库根、symlink、已有证据目录复用、非空 TMP_BASE；CLI URL 拒绝 userinfo/
  空白/控制字符/`?`/`#`；仅对新建目录 chmod 0700。
- **证据位置**：原始运行工作目录为 `target/uat/evidence/<run>`（gitignored，
  目录 0700/文件 0600，含服务器路径与哈希），脱敏可见副本纳入
  `docs/uat-evidence/<run>/`（如 smoke-4，git 管理，普通仓库权限）；复制前做敏感
  扫描（无口令/token/cookie）。本次 smoke-4：release 包可复现重建 tarball sha256
  `f9a3679a16cef5346c7ab29a44c69166045cff3f83236aaf9455b89b48bd9299`、binary
  sha256 `2d43de5a8e4ca904e8bef6a3867496687a4bbf681cdb6afe4e6f76a281e62610`
  （同固定 `SOURCE_DATE_EPOCH=1797487097`/commit `ddbe965` 下与上次一致），
  a–k 全 PASS（11/0/0）、退出码 0；清理 `db_dropped/db_drop_verified/
  work_removed/processes_ok=true`、无 `sentinel-p4-drill-*` 容器或临时目录残留。
- **Saturn B 片审查修复**：文档 `POST /api/v1/settings` 改 `PATCH` 并复核全部
  curl 方法/路径/参数；§7.3 先创建 admin/write `ADMIN_TOKEN`（0600 文件）供
  写接口/syslog test/审计，read token 仅只读；规则许可改由 `/rules` 或 CH
  `rule_sources.license` 核对（CLI/API 无 license 字段）；修正 KNOWN_ISSUES/
  供应链门禁引用、移除不存在的 P5 最终验收报告文档引用、staging `mktemp` 先建
  目录、clickhouse-client 认证说明；证据纳入 `docs/uat-evidence/smoke-4/`。
  脚本 trap 前移至创建 work 后、写凭据前；cleanup 校验 `/proc/<pid>/cmdline`
  身份并等待消失、检查 `sentinel-p4-drill-*` 容器与
  `/tmp/opencode/sentinel-p4-drill.*` 残留并计入 `cleanup_failed`；步骤 j 日志
  0600，`backup-drill.sh` 临时 `sentinel.toml` 0600、curl 改用 0600 `-K` 文件
  （去掉 argv `-u`）、backups.xml 0644；汇总要求 a–k 齐全/无中断标记，避免
  rc==2 误判 SKIP；`backup-drill.log` 与运行目录证据 0600；settings/syslog/
  triage/related 断言增强。附加自测：SKIP-only 退出码 3、版本不匹配 FAIL 1、
  目录护栏/提前失败清理退出 2。
- **Saturn 二次复审修复（smoke-4）**：Docker CLI 存在但 daemon/权限不可用或
  `SENTINEL_UAT_BACKUP_DRILL=0` 时步骤 j `SKIP`；仅在步骤 j 实际尝试演练
  （`drill-started` 标记，`cleanup.json.drill_started`）时 cleanup 检查
  `sentinel-p4-drill-*` 容器残留，未尝试记 `not_attempted`，Docker 不可用记
  `docker_unavailable`，均不置 `cleanup_failed`；`DRILL=0` 与假 docker 不可用
  自测均为 `PASS_WITH_SKIPS`/exit 3/`cleanup_failed=false`。work 创建后立即
  安装最小 early trap，前置/环境错误（如证据目录创建失败）返回 2 且无残留；
  `backup-drill.sh` cleanup trap 前移到写凭据前，新增 0600 `clickhouse.env`
  与 `docker run --env-file`，bundle 泄漏检查和 export 校验由 Python 读 0600
  env 文件（argv 无一次性口令）；修正 `docs/UAT.md` §10 签字页引用、配置排障
  `KNOWN_ISSUES.md` §4.6/§2.3 引用，证据目录替换为 `docs/uat-evidence/smoke-4/`
  （48 文件，脱敏扫描无命中；服务器原始目录保留），包 sha256 仍为
  `f9a3679a...bd9299`。
- **仍未验证**：真实 SPAN 双向与 5 天现场 UAT、24h soak（release/目标硬件）、
  300 Mbps 1 小时、真实 root systemd 安装/升级/回滚、真实规则更新/reload/回滚、
  GeoIP fixture/真实 mmdb、浏览器人工步骤、Docker 完整链路、目标环境真实路径
  备份/外部 syslog（M1–M9，详见 `docs/UAT.md` §8）；这些项在签字前不得记为
  通过。
- **Saturn 三轨审查结论**：通过（经 2 次返工后通过；修复记录见本节与
  `docs/UAT_EVIDENCE.md` §6）。

## P5 验收交付（C 片：交付物收口、验收报告与移交记录）

- **新增仓库文档（不随发布包分发）**：`docs/P5_ACCEPTANCE.md`（范围/环境/
  基线/证据原则、G5 逐条核对、PLAN §13 交付物 15 项映射、PLAN §14 验收清单
  27 项逐项状态、P4 未验证项在 P5 的处置与 smoke-4 自动证据、供应链/SBOM
  复查、`<!-- D-GATE-BLOCK -->` 最终门禁占位、审查结论与待用户签字/拍板清单）；
  `docs/HANDOVER.md`（移交范围、交付物位置、环境/运维交接清单、独立运维操作
  指引、培训提纲、已知限制摘要、留空移交/接收签字栏；明示验收签字见
  `docs/UAT.md` §10）。`README.md` 状态与快速入口同步。
- **入包文档定稿**：`docs/CHANGELOG.md` P5 小节改为实际交付内容并保留 UAT 边界
  （去掉「尚未交付」）；`docs/KNOWN_ISSUES.md` 标题/前言改为 P1–P5 / v1.0.0，
  §1.1/§1.2 记录 2026-12-17 复查结论，§3.1/§3.2/§3.4、§5.2/§5.3、§7.1/§7.2/
  §7.3 与 §8 更新为 UAT M1–M9 待做/既有 P2–P4 证据，新增 §8.0 P5 收口说明并
  把 §8.2 改为「P5 收口与剩余项」（真实 SPAN/24h/300Mbps/systemd 仍未验证，
  依赖复查已做，文档/自动证据已交，培训与签字仍为人工）；`docs/PACKAGING.md`
  明确 UAT/验收/移交文档与演练证据一样不随包；`docs/RUNBOOK.md` §9 指向仓库内
  UAT M1/M2/M3 与 `scripts/uat-smoke.sh`（注明不随发布包分发、自动 smoke 边界）；
  `docs/UPGRADE.md` §9 发布包校验说明更新；`docs/SUPPLY_CHAIN.md` 增加 §7 P5
  复查（2026-12-17）。
- **§13 交付物映射结论**：15 项全部有实际路径与分发说明。唯缺项为「ClickHouse
  无独立 server 配置模板」：现状为 `deploy/systemd/clickhouse-server.service.d/
  sentinel.conf` drop-in + `config/sentinel.example.toml` 连接配置 + CH 迁移，
  `backups.xml` 示例在 `RUNBOOK.md` §3.1；理由见 `docs/INSTALL.md:10`（ClickHouse
  由系统包安装，Sentinel 只提供自身单元与 drop-in），本片未补模板（避免与系统
  包配置布局耦合，且会牵动打包/安装/校验清单）；如后续需要可作为单独变更。
  OpenAPI 不随包但由二进制 `sentinel openapi`/`/api/v1/openapi.json` 提供并在
  仓库 `docs/openapi.json` 做契约校验；迁移内嵌二进制；fixtures/源码/验收文档
  不随包。
- **§14 映射结论**：27 项与 `docs/UAT.md` §9 判定表口径一致，无一项被标为
  「通过」；状态分为自动已验证（UAT smoke-4 的 API/合成链路 + P4 测试/门禁）、
  已有 P2–P4 证据（故障演练 7/7、pidfile 升级/回滚、安全测试、默认回环）、
  待 UAT 真实环境 / 未验证（SPAN 5 天 M1、24h M2、300Mbps M3、真实 systemd M4、
  真实规则 M5、GeoIP M6、浏览器 M7、Docker M8 可选、目标备份/外部 syslog M9，
  以及性能 4 项真实时延）。G5 中 UAT 签字待用户执行（未签、不代签）；文档齐全
  由 smoke-4 step a/b 与仓库文档核对；发布包可复现留 D 片最终双构建占位（当前
  引用 B 证据包 sha256 `f9a3679a...bd9299` 与二进制 `2d43de5a...e62610`）。
- **服务器复跑（2026-12-17，`scripts/remote.sh` → `sentinel-dev`）**：
  `python5 scripts/sbom.py --check` → OK、605 components（exit 0）；
  `bash scripts/supply-chain.sh` → `SUPPLY_EXIT=0`：cargo audit 0 漏洞 /
  3 unmaintained（与 P4 同 3 条）、cargo deny 四项 ok（15 duplicate warnings）、
  `pnpm audit --prod` 0 漏洞、全 lockfile 1 dev high `@sveltejs/kit`（已豁免）、
  SBOM check OK、licenses.tsv 605 components；`bash scripts/supply-chain.sh
  --strict` → 退出码 1，仅因上述 dev high 豁免失败（`FAIL pnpm audit
  (full lockfile) has high/critical advisories`），无新增未豁免问题；豁免口径
  未改，`docs/SUPPLY_CHAIN.md` §7 已记录。
- **未做/留给 D 片**：最终全量门禁（`SENTINEL_TEST_CLICKHOUSE=1 bash scripts/ci.sh`、
  supply-chain/sbom、fmt/clippy/test/OpenAPI、geoip SKIP 记录）、最终定版包显式
  `SOURCE_DATE_EPOCH`/`SENTINEL_BUILD_COMMIT` 可复现双构建与 `verify-package.sh`/
  `test-packaging.sh`、最终 sha256 回填 `docs/P5_ACCEPTANCE.md` §7（替换
  `<!-- D-GATE-BLOCK -->` 占位）与必要时微调并重打包、最终复审。本片未改代码/
  脚本，未动 `docs/PLAN.md`、`P4_ACCEPTANCE.md`、`STABILITY.md`、
  `FAULT_DRILLS.md`、`UAT.md`、`UAT_EVIDENCE.md` 与版本号；未做 git 提交。
- **发现与意见**：`docs/UAT.md` §9 判定表本身已注明自动可验证项与人工项；
  本片未发现需修改 UAT/UAT_EVIDENCE 的明显错误。ClickHouse 配置模板缺口属
  「映射如实标注」而非缺交付阻塞；如用户希望包内附 ClickHouse XML 模板
  （`backups.xml`/资源限制）可在 D 片或后续单独并行，但需同步
  `package.sh`/`verify-package.sh`/`test-packaging.sh`/`install.sh`/文档与包
  布局测试。剩余风险仍是 UAT 真实环境 M1–M9 与最终 D 片双构建/复审。

## P5 验收交付（D 片：最终门禁与定版发布包）

- **最终全量门禁（2026-12-17，测试服务器 `sentinel-dev`，基于 `e2fa124` 工作树）**：
  `SENTINEL_TEST_CLICKHOUSE=1 bash scripts/ci.sh`（经 `scripts/remote.sh`，CH 口令
  从服务器环境读取，不落日志/仓库）退出码 **0**（`CI_EXIT=0`，完整输出在服务器
  `target/uat/final-gate.log`）：fmt OK；clippy OK（38.70s）；test OK（20 个测试
  二进制，554 passed / 0 failed / 15 ignored）；web OK（svelte-check 0 errors/2 既有
  警告，Vitest 25 files/284 tests passed）；openapi `contract up to date`；
  replay OK（`alerts=4 errors=3`）；clickhouse 6 passed/0 failed（18.56s）；e2e
  11 passed（42.3s，临时库 `sentinel_p3_e2e_83b3bfae` 已 drop、临时目录已删）；
  geoip **SKIP**（未设置 `SENTINEL_GEOIP_TEST_DIR`，无 `.mmdb` fixture）；embed
  OK（release 构建 1m38s，内嵌资源 `_app/immutable/entry/start.P5skT3ZQ.js`）。
  无 FAIL/无重跑。
- **供应链/SBOM/契约复跑（服务器 `target/uat/supply-sbom.log`）**：
  `sbom.py --check` OK（605 components，exit 0）；`test_sbom.py` 11 tests OK
  （exit 0）；`openapi-check.sh` contract up to date（exit 0）；
  `supply-chain.sh` exit 0（cargo audit 0 漏洞/3 unmaintained、cargo deny 四项
  ok、pnpm audit --prod 0、全 lockfile 1 dev high 豁免、licenses 605 components）；
  `supply-chain.sh --strict` exit 1，仅既有 dev high `@sveltejs/kit` 豁免项失败。
- **定版发布包双构建（可复现）**：`SOURCE_DATE_EPOCH=1797491918`（`e2fa124` 提交
  时间 `2026-12-17 07:18:38 +0000`）、
  `SENTINEL_BUILD_COMMIT=e2fa1248816cce0155768123b02f476d6caba66c`。两次独立
  输出 `target/dist/r1`、`target/dist/r2`：tarball sha256 均为
  `e641e967cf41b3137fd2a593c32f5e480cdee1e9a7a857457deed591ff53e02a`（13,483,303
  字节），包内 `bin/sentinel` sha256 均为
  `62736a725b6973c54937989b8f706a64d8d1f249b38d76bcec849e7a02c50216`
  （41,006,984 字节）；manifest `build_commit=e2fa124...`、
  `build_time=2026-12-17T07:18:38Z`、`source_date_epoch=1797491918`、WebUI
  `asset_token=_app/immutable/entry/start.DY7Uh5WQ.js`（file_count 52）。
- **打包泄露修复**：首轮构建被 `package.sh` 的 host/build path leak 扫描拦截：
  C 片更新的入包文档 `docs/SUPPLY_CHAIN.md` §7 出现主机别名（命中
  `scripts/lib/leak_scan.py` build host alias）。最小改动删去该别名后重新完成上述
  两次双构建；这是 D 片唯一改动的入包文件，未改代码/脚本/版本号。最终包已钉版
  到 `target/dist/sentinel-1.0.0-linux-x86_64.tar.gz` + `.sha256`；
  `sha256sum -c` OK、`verify-package.sh` exit 0（layout 37、SHA256SUMS 36、
  host path scan OK）、`test-packaging.sh` exit 0（`all packaging negative tests
  passed`）。服务器保留 `target/uat/verify-package.log`、`test-packaging.log`、
  `final-package-build.log`。
- **最终包自动 UAT（smoke-5）**：`SENTINEL_UAT_TARBALL=target/dist/sentinel-1.0.0-linux-x86_64.tar.gz
  SENTINEL_UAT_EVIDENCE_DIR=target/uat/evidence/smoke-5 bash scripts/uat-smoke.sh`
  退出码 0，`overall PASS (pass=11 fail=0 skip=0)`，a–k 全 PASS（j 26s），临时库
  `sentinel_uat_209259d9a0` 已 drop+校验，`cleanup.json` 全 true/leftovers 空/
  `cleanup_failed=false`。50 个证据文件原目录 0700/文件 0600；凭据扫描无明文
  口令/token/cookie/私钥（唯一字段名命中为 WebUI `asset_token` 假阳性）；脱敏
  副本入库 `docs/uat-evidence/smoke-5/`（50 文件，0644），旧 `smoke-4/` 已删
  （git 历史保留，B 片历史说明保留在 `docs/UAT_EVIDENCE.md`）。
- **文档更新（均非入包，除上述 `SUPPLY_CHAIN.md` 一行）**：
  `docs/P5_ACCEPTANCE.md` 替换 §7 D-GATE 占位（门禁/供应链/双构建/校验/smoke-5/
  清理/诚实边界），更新基线/日期、§2 G5、§3/§4/§5 引用为最终包与 smoke-5，
  §8.1 审查结论改为「最终审查见 D 片审查记录」；`docs/UAT_EVIDENCE.md` 重写为
  最终包 smoke-5 证据（保留 B 片 smoke-4 历史说明）；`docs/UAT.md` 证据路径、
  最终包 sha、双构建参数与判定表引用同步；`docs/HANDOVER.md` 包 sha 与证据路径
  同步；`README.md` 无旧 sha 未改。`docs/PLAN.md`、`P4_ACCEPTANCE.md`、
  `STABILITY.md`、`FAULT_DRILLS.md`、版本号/代码/脚本未动；未做 git 提交。
- **清理确认**：服务器无残留 `sentinel serve`/`uat_tool`/`fault_eve`/`soak_load`
  进程；`docker ps -a` 仅既有 `ch-dev`（无 `sentinel-p4-drill-*`）；
  `/tmp/opencode` 空；ClickHouse 无 `sentinel_uat_*`/`sentinel_p4_*` 临时库，主库
  `sentinel` 12 张表未动，`ch-dev` 未重建；保留定版包与
  `target/uat/evidence/smoke-5`、门禁/构建日志；`r1`/`r2`/`r3` 临时构建目录已清理。
- **最终树确认构建**：文档/证据更新后在最终工作树追加 `package.sh --out
  target/dist/r3`，sha256 仍为 `e641e967...53e02a`（binary `62736a72...c50216`），
  证明入包内容未因非入包文档更新而漂移。
- **遗留/未验证**：UAT 签字待用户；M1–M9 真实环境项（SPAN 5 天、24h soak、
  300 Mbps、真实 root systemd、真实规则更新/回滚、GeoIP fixture/真实库、浏览器
  人工、Docker 完整链路、目标环境备份/外部 syslog）未验证；全量门禁 geoip SKIP；
  ClickHouse 独立 server 配置模板缺口仍在（C 片记录）；最终三轨审查结论由后续
  Saturn 审查记录补充。

## P5 验收交付（D 片返工：Saturn 最终审查修复与 D1 重定版）

以下记录覆盖上一 D 片条目中的旧包与 smoke-5（旧 `e641e967...`/smoke-5 仅作历史）。

- **Saturn 最终审查**：有条件通过，需修复。问题包括入包文档（`CHANGELOG.md`、
  `RUNBOOK.md`、`KNOWN_ISSUES.md`）引用已删除的具体证据 run 目录名
  `docs/uat-evidence/smoke-4/`，以及 KNOWN_ISSUES 残留内部「B 片」表述；另需
  将非入包文档的「CH 10 表」更正为 ClickHouse 12 表（10 张业务表 +
  `schema_migrations`/`schema_migrations_lock`）、标注脚本语义自测为 B 片历史。
- **D1 提交**：`d5c7a2e3d064d60ea5ebd87eb64afd0c6fa61b98`
  （`docs: P5 最终门禁、定版发布包与验收证据`），已提交并推送；包含最终入包文档
  （`SUPPLY_CHAIN.md` 去主机别名、`CHANGELOG.md`/`RUNBOOK.md`/`KNOWN_ISSUES.md`
  去 run 名/旧 sha）与本阶段前的非入包记录。D1 工作树干净，其后本片只改非入包
  文档（待后续 D2 提交）。
- **D1 全量门禁重跑（2026-12-17，服务器）**：`SENTINEL_TEST_CLICKHOUSE=1 bash
  scripts/ci.sh` 退出码 0（`CI_EXIT=0`，日志 `target/uat/final-gate.log`）：
  fmt OK；clippy OK（36.54s）；test OK（20 个二进制，554 passed / 0 failed /
  15 ignored，编译 4m06s）；web OK（svelte-check 0 errors/2 既有 warning，
  Vitest 25 files/284 tests passed）；openapi `contract up to date`；replay OK
  （`alerts=4 errors=3`）；clickhouse 6 passed/0 failed（19.74s）；e2e 11 passed
  （41.2s，临时库 `sentinel_p3_e2e_670dc5fb` 已 drop、`/tmp/sentinel-e2e-run-2RsDdM`
  已删）；geoip **SKIP**（无 `SENTINEL_GEOIP_TEST_DIR`/`.mmdb` fixture）；embed
  OK（release 1m40s，内嵌资源 `_app/immutable/entry/start.B_oHcLaM.js`）。
- **供应链/SBOM/契约重跑（`target/uat/supply-sbom.log`）**：`sbom.py --check`
  OK 605 components（exit 0）；`test_sbom.py` 11 tests OK（exit 0）；
  `openapi-check.sh` `contract up to date`（exit 0）；`supply-chain.sh` exit 0
  （cargo audit 0 漏洞/3 unmaintained、cargo deny 四项 ok、pnpm audit --prod 0、
  1 dev high 既有豁免、licenses 605）；`supply-chain.sh --strict` exit 1（仅既有
  dev high `@sveltejs/kit` 豁免项失败）。
- **D1 定版包双构建**：`SOURCE_DATE_EPOCH=1797493933`（`git show -s
  --format=%ct d5c7a2e` = `2026-12-17 07:52:13 +0000`）、
  `SENTINEL_BUILD_COMMIT=d5c7a2e3d064d60ea5ebd87eb64afd0c6fa61b98`。独立构建
  `target/dist/r1`、`target/dist/r2`：tarball sha256 均为
  `517106c8cf9aa9891f53304d3c6523b5f03aac3ab9a6b3b6ce0e0428453da523`
  （13,483,167 字节），包内 `bin/sentinel` sha256 均为
  `1de9e0b725e18131bcb4cea30cd2c7141c409490bc357f9cce6af4fb3d8a92dd`
  （41,006,984 字节）；manifest `build_commit=d5c7a2e...`、
  `build_time=2026-12-17T07:52:13Z`、`source_date_epoch=1797493933`、WebUI
  `asset_token=_app/immutable/entry/start.DfwkSHzy.js`（52 文件）。最终包钉版
  `target/dist/sentinel-1.0.0-linux-x86_64.tar.gz` + `.sha256`；
  `sha256sum -c` OK、`verify-package.sh` exit 0（layout 37、SHA256SUMS 36）、
  `test-packaging.sh` exit 0（`all packaging negative tests passed`）；日志
  `target/uat/final-package-build.log`、`verify-package.log`、`test-packaging.log`。
- **smoke-6 重跑**：`SENTINEL_UAT_TARBALL=target/dist/sentinel-1.0.0-linux-x86_64.tar.gz
  SENTINEL_UAT_EVIDENCE_DIR=target/uat/evidence/smoke-6 bash scripts/uat-smoke.sh`
  退出码 0，`overall PASS (pass=11 fail=0 skip=0)`，a–k 全 PASS（j 25s），临时库
  `sentinel_uat_7446db2220` 已 drop+校验，`cleanup_failed=false`/leftovers 空；
  50 证据文件原目录 0700/文件 0600，凭据扫描无明文凭据（唯一字段名命中为
  WebUI `asset_token` 假阳性）；脱敏副本 `docs/uat-evidence/smoke-6/`（50 文件，
  0644，含 `.cleanup-ok`/`.steps.tsv`），旧 `docs/uat-evidence/smoke-5/` 已删
  （git 历史保留）。summary 中 tarball/binary sha 与最终包一致。
- **非入包文档更新**：`docs/P5_ACCEPTANCE.md`（基线改 D1、§2/§3/§4/§5 引用
  smoke-6 与新 sha、§7 全量门禁/双构建/smoke-6/清理重写、§8.1 记录 Saturn 有条件
  通过及 D1 返工）、`docs/UAT_EVIDENCE.md`（smoke-6、新包、D1 溯源与 B/D 历史
  说明）、`docs/UAT.md` 与 `docs/HANDOVER.md`（新 sha/证据路径/构建参数）。
  未改任何入包文件、代码、脚本、版本号、PLAN/P4_ACCEPTANCE/STABILITY/
  FAULT_DRILLS；未做 git 提交。
- **最终溯源说明**：最终包 `build_commit` = D1 `d5c7a2e...`，D1 已含全部最终
  入包文档；后续 D2 提交只改非入包文档，故打包输入与 D1 完全一致，可从 D1 用
  上述固定参数重建复现。可选复核已完成：文档更新后在最终工作树追加
  `target/dist/r3`（同参数，`R3_EXIT=0`），tarball sha256 仍为
  `517106c8...3da523`、大小 13,483,167 字节、binary `1de9e0b7...d8a92dd`
  （`target/uat/final-package-build-r3.log`）。
- **清理确认**：服务器无残留进程；`docker ps -a` 仅既有 `ch-dev`；
  `/tmp/opencode` 空；ClickHouse 无 `sentinel_uat_*`/`sentinel_p4_*` 临时库，主库
  `sentinel` 12 张表未动；`target/dist/r1`/`r2` 临时构建目录已清理，保留最终包与
  `target/uat/evidence/smoke-6`、门禁/构建日志。
- **遗留/未验证**：UAT 签字待用户；M1–M9 真实环境项未验证；`geoip` stage SKIP；
  ClickHouse 独立 server 配置模板缺口仍在。
- **最终三轨复审（Saturn，2026-12-17）**：通过，无剩余 blocker（仅非阻塞提醒）；
  UAT 签字仍待用户，M1–M9 真实环境项仍未验证。

## 用户可见时间统一北京时间（展示层约定）

- **前端展示**：所有用户可见时间按固定时区 `Asia/Shanghai`（UTC+8，不依赖浏览器/
  系统时区）显示为 `YYYY-MM-DD HH:mm:ss`，不带 `UTC` 后缀；空/无效时间显示 `—`
  （`web/src/lib/utils/format.ts` 的 `formatShanghai`/`formatTimestamp`）。行内
  紧凑展示保留短格式：时间线条目 `HH:mm:ss`、抑制列表到期 `YYYY-MM-DD HH:mm`
  （`title` 为完整格式）；Dashboard 有效窗口、表格与查询时间沿用完整格式，
  趋势横轴按 `bucket_seconds` 选择短格式 `HH:mm` / `MM-DD HH:mm` / `MM-DD` /
  `YYYY-MM-DD`（`formatBucketAxis`），桶本身仍按后端 UTC/epoch 对齐，仅展示
  换算为北京时间。
- **输入与提交**：告警筛选、Dashboard 筛选的 `from`/`to` 与告警抑制 `expires_at`
  使用 `datetime-local` 控件，按北京时间解释，提交时转换为 UTC；URL/API 中的
  `from`/`to` 仍是带时区的 RFC 3339（UTC 或带偏移）。非法日期严格拒绝
  （`parseShanghaiDateTimeLocal` 校验日历字段）；抑制过期时间非空且非法时抛错
  提示，不再静默当成永不过期。告警筛选、Dashboard 筛选与抑制过期输入标注
  「北京时间（UTC+8）」，Dashboard 标「有效窗口（北京时间）」并有「时间均为
  北京时间（UTC+8）」说明。
- **CLI 与 JSON 分界**：`crates/sentinel/src/timefmt.rs` 用显式
  `chrono_tz::Asia::Shanghai` 格式化，人类可读输出改为北京时间
  `YYYY-MM-DD HH:mm:ss`：`user list` 的 CREATED、`user token create/list` 的
  expires/last used、`geoip show/reload` 文本 build date、`rules status` 与
  `rules list-sources` 的 next_retry/最近更新时间、`sensor status` 文本渲染
  （stats at / last_event_at / rules last_update_at / `no_events` 告警消息内嵌
  时间）、`backup verify` 报告的 `created=`（`backup restore` 成功路径不输出
  manifest 明细，仅在验证失败明细中可见）。所有 `--json` 输出与
  API/JSON 报告字段保持 UTC RFC 3339 不变；`no_events` 的 API/JSON message 仍
  保留 UTC 原文，仅 CLI 渲染时替换为北京时间。非法 RFC 3339 字符串回退原值
  显示（未过滤控制字符）。
- **明确不转换**：后端存储/数据库、API 请求响应契约（UTC ISO 8601，见
  `docs/openapi.json`）、日志（tracing/日志行）、SSE 原始时间字段、URL/RFC3339
  查询参数、图表 bucket key、对象去重 key、规则版本号/目录名
  （`%Y%m%dT%H%M%SZ`）、默认 token 名称 `token-<UTC 时间>` / `cli-<UTC 时间>`、
  PCAP 路径日期目录、原始 JSON 展示、备份 manifest `created_at` 写入、config
  export `exported_at`、规则生成文件注释 `# generated at`、replay 日志。
- **测试**：前端 Vitest 覆盖北京时间、跨天/跨年、非法日期、带时区校验，以及
  `process.env.TZ` 切换（`UTC` / `America/New_York` / `Asia/Tokyo`）结果一致；
  `web/playwright.config.ts` 设置 `timezoneId: 'America/New_York'`，在非中国
  浏览器时区下运行现有 E2E，防止用例依赖浏览器本地时区（当前 E2E specs 未新增
  渲染时间/datetime-local 断言）。Rust 新增 `timefmt.rs` 单测与 CLI/JSON 分界
  测试（sensor render、`user list`、`backup verify` 报告）。
- **已知限制**：`Asia/Shanghai` 历史夏令时（1986–1991）不覆盖，仅按现代/未来
  时间换算；前端仅接受带 `Z` 或 `±HH:MM` 偏移的 ISO 字符串，无时区字符串视为
  无效显示 `—`；非法 RFC 3339 在 CLI 回退原串且未过滤控制字符。
- **测试环境注意**：因测试服务器存在正式部署目录 `/var/lib/sentinel`，
  `cargo test --workspace` 的 `force_cleanup_guard_rejects_dangerous_directories`
  与 `reads_are_open_to_every_role_and_settings_are_admin_only` 受宿主环境影响；
  本次未修改这两个测试，干净环境/CI 预期通过。
## 中文界面与签名/分类中文映射（A 层字典 + B 层映射，已完成切片）

- **A 层分类中文表**：`crates/sentinel-eve/src/classify.rs` 新增 `CATEGORY_ZH` 与
  `category_label_zh`，覆盖内置 `DEFAULT_CATEGORY_MAP` 全部类别及常见 ET
  classtype/slug；键按 ASCII 小写、`-`/`_` 与连续空白折叠归一化。告警/事件 API
  新增 `category_zh`（未命中为 `null`，前端回退英文原值）。WebUI 前端字典覆盖
  `action`、`rule_direction`、`criticality` 与 MITRE 战术/技术 ID；未收录值透传。
- **B 层签名映射**：SQLite migration
  `crates/sentinel/migrations/sqlite/0005_signature_labels.sql` 新增
  `signature_labels(id, signature_id, signature, label_zh, source, created_at,
  updated_at, UNIQUE(signature_id, signature))` 与标记表
  `signature_label_meta`；命中要求 SID 与签名原文完全一致。种子
  `deploy/labels/signature_zh.tsv`（UTF-8/制表符三列，73 条：SENTINEL 3、E2E 5、
  ET 65）由 `crates/sentinel/src/labels.rs` 编译内嵌。版本化导入：
  `signature_label_meta.seed_imported` 保存已导入的 `SEED_VERSION`（当前 `2`）；
  标记不等于当前版本（缺失或旧值）时 `ensure_seed_imported` 在单个事务内 upsert
  种子（新键插入、已有 `source='seed'` 行刷新 `label_zh`），不覆盖/删除
  `manual`/`import` 行，随后写入当前版本标记；标记等于当前版本则跳过（清空后同版本
  重启不回灌）。`serve` 启动加载整表到 `ArcSwap` 并每 15 秒重读热替换（改
  表/删行/`clear` ≤15s 生效），`rules update/rollback` 不触碰该表。CLI
  `sentinel labels import [--file PATH] [--overwrite]`（默认 INSERT OR IGNORE 不覆盖，
  `--overwrite` 更新）、`labels list [--json]`、`labels clear [--source
  seed|manual|import]`（无 `--source` 清空全表且不可恢复）。
- **API 展示**：告警 `AlertItem` 返回 `signature_zh`/`category_zh`；驾驶舱
  `RecentEvent` 只返回 `signature_zh`；时间线不在条目里返回这两个字段，只在
  `summary` 中为告警使用中文签名（未命中回退英文原文）。中文时间线模板含
  `flow_state_label_zh`（`new`/`established`/`open`/`closed`/`rejected`/
  `bypassed`/`local_bypass` 映射中文，空/未列值原样保留），协议/域名/CVE/原始签名等
  保留原值。
- **低风险加固**：`parse_tsv` 拒绝 SID > `u32::MAX` 及字段 NUL/控制字符，限制输入
  ≤4 MiB、≤10000 行并新增测试；修正 `store/sqlite.rs` 表清单注释；去掉
  `classify.rs` 指向私有函数的 rustdoc 链接（`cargo doc -p sentinel-eve --no-deps`
  无 rustdoc 警告）。
- **文档**：`docs/ADMIN.md` §2.4（表结构/种子/CLI/热生效/覆盖范围）、
  `docs/RUNBOOK.md` §6.3 命令与 §6.4 排障步骤、`docs/USER.md` 中文化与回退说明、
  `deploy/labels/README.md`、`docs/CHANGELOG.md` 未发布条目；未改历史验收记录与
  `docs/PLAN.md`。
- **验证（2026-12-18，sentinel-dev 隔离 tmpfs /var/lib/sentinel）**：
  `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D
  warnings && cargo test --workspace` 退出码 0（21 个 test result，合计 575 passed /
  0 failed / 15 ignored）；`signature_labels` 14 tests passed；
  `api::alerts::tests::timeline_summaries_use_the_chinese_templates` 通过。
- **已知缺口/未验证**：live ClickHouse 测试未跑（workspace 中 15 ignored）；15 秒
  刷新循环无墙钟计时测试（仅单测 `refresh` 换入/删除与 CLI/API 集成覆盖）；种子中
  ET 条目未联网与上游规则原文逐条核对；前端切片并行修改 `web/`，不在本切片验证范围。

## 告警列表确认状态与告警次数（已完成切片）

- **API 契约**：`AlertItem` 新增两个可选字段（`crates/sentinel/src/api/alerts.rs`，
  `docs/openapi.json` 与 `web/src/lib/api/schema.ts` 由生成命令产生）：
  - `triage_status`：`open`/`acknowledged`/`closed`/`false_positive`，来自 SQLite
    `alert_state`；无记录默认 `open`。列表 handler 对当前页 `alert_id` 去重后
    用一次 `IN (...)` 批量查询（页上限 500，远低于 SQLite 绑定变量上限）；
    `alert_state` 读取失败仍按既有错误传播，不降级。
  - `alert_count`：同一 `sensor_id + signature_id + src_ip + dest_ip`（不区分端口、
    协议、事件类型）的告警条数，包含当前行；只应用列表筛选的 `from`/`to`（`from`
    含、`to` 不含），其他筛选条件不影响计数；缺省时间边界按 180 天保留期统计。
    每个列表页用一条 ClickHouse 聚合查询批量算本页唯一 key（key 去重、
    `sensor_id IN`/`signature_id IN` + key 的 `toIPv6(?)` 等值 OR 谓词，按
    `sensor_id, signature_id, src_ip, dest_ip` 分组）。缺失 bucket 保守回退为 1，
    并在 debug 级别记录一次缺失行数。
  - 两者仅在列表项上为 `Some`；详情、关联、SSE `AlertItem` 与驾驶舱
    `RecentEvent` 的旧构造路径保持 `None` 且不序列化，字段与旧行为不变。
  - 计数聚合查询失败降级：记录 `tracing::warn`（固定失败原因文案，如
    ClickHouse 不可达/超时/拒绝查询；不记录 SQL、绑定值或原始服务端错误），本页
    所有 `alert_count` 保持 `None`，列表仍返回 200；前端次数列显示 `—`。
    `load_alert_states` 失败仍返回现有错误。纯函数
    `apply_alert_counts(items, keys, Result<...>)` 单测覆盖 Ok 正常/缺 key 回退 1
    与 Err 全部置 `None`。
- **前端展示（当前已实现）**：告警列表列顺序为时间、级别、签名、告警次数、
  源→目的、协议、确认状态；确认状态优先级为本地 `triageStates`（打开过抽屉或
  已执行处置）> 列表行 `triage_status` > `open`；缺 `alert_count` 的 SSE 新告警
  显示 `—`，刷新列表后获得计数。处置成功提示改为单次“已确认/已关闭/已标记为
  误报/已重新打开”（修复重复“已”）；用户/已知问题文档同步更新（`docs/USER.md`、
  `docs/KNOWN_ISSUES.md`、`docs/CHANGELOG.md` 未发布条目）。
- **成本评估与实测（2026-12-18，`sentinel-dev` 的 `ch-dev` ClickHouse 26.8.36.3，
  独立随机库、插入后已 Drop；非生产数据，仅 dev 参考值）**：
  - 规模与查询：500,000 行批量数据 + 500 行重复目标 key，共 500,500 行，跨 6 个
    `toDate(ts)` 分区（2026-12-13..18）；50 个页面 key 的聚合 SQL 约 7.8 KB
    （50 个 OR key 谓词），目标 key 在 1 天窗口内计数 100、无时间窗计数 500。
  - 3 次热运行 `system.query_log` 中位数/范围：带 1 天 `from`/`to` 约 54–55 ms，
    读取 159,659 行 / 5,841,550 字节，内存约 12 MB；无时间窗约 68–70 ms，读取
    303,892 行 / 10,951,090 字节，内存约 17–21 MB。`EXPLAIN indexes=1` 显示带
    时间窗裁剪到 3/11 parts、24/67 granules，无时间窗为 11/11 parts、67/67
    granules。有时间窗时依赖分区裁剪、
    `(sensor_id, ts)` 主键前缀和 `sensor_id`/`signature_id`/地址索引条件；无时间窗
    会扫描相关 sensor 在 TTL 内的分区。该基准数据量小、缓存与分区合并会影响
    耗时，不代表生产 SLA。
  - 满页 500 行：单测断言 500 个唯一 key 的 SQL < 128 KiB、占位符数量与 binds
    数量一致（2004）；live 用 500 个唯一 key 实测
    `GET /api/v1/alerts?from=...&to=...&limit=500` 返回 200、500 项且
    `alert_count=1`，整次请求（含状态与计数查询）首次约 1.23 s、复跑约 0.25 s，
    未触及 ClickHouse `max_query_size` 或参数上限。
- **测试与运行方式**：Rust 单测覆盖批量状态默认 `open`、计数 SQL/绑定/去重、
  500 key SQL 规模、`AlertItem` 序列化与 `apply_alert_counts` 降级。live 集成测试
  `crates/sentinel/tests/alerts_filters.rs` 的新用例使用随机独立库
  `sentinel_alerts_list_it_*` 与 `TestDatabaseGuard`（失败也会 Drop），覆盖默认
  `open`、PATCH 后持久状态、计数边界（不同端口/签名/源/目的/sensor、时间窗外、
  `ts == from` 计入、`ts == to` 排除、纯 IPv6 `2001:db8::1`→`2001:db8::2`、其他
  筛选不缩小计数、无时间窗计入保留期全部）、详情/related 不含新字段及 500 行上限。
  既有 S9 live 用例仍使用 `sentinel_p3_s9_test`。`scripts/ci.sh clickhouse` 只跑
  `clickhouse_migrate`，不默认运行这些 `alerts_filters` ignored 用例；复跑命令：
  `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_URL=http://127.0.0.1:8123
  SENTINEL_TEST_CLICKHOUSE_PASSWORD=... cargo test -p sentinel --test alerts_filters
  -- --ignored --nocapture`。
- **已知限制/后续未做**：无 `from`/`to` 时每次列表请求做一次保留期聚合，可能
  随数据量变慢（失败时次数列显示 `—`）；`triage_status` 仍按 `alert_id` 单键
  存储（不同 sensor 同 `alert_id` 共享，既有语义）；无按 triage 状态筛选；默认
  列表时间窗、预聚合/物化视图与计数缓存均未实现。

## 规则源 Auth-Key 设置（已完成切片）

- **PATCH/PUT 三态**：`PATCH/PUT /api/v1/settings` 接受 `rule_source_auth_keys`（JSON 对象，键为规则源 `name`）：`***` 保持现有 key、`""` 清除、其他值设置/覆盖；未知源返回 400 `invalid_argument`，字段为 `rule_source_auth_keys.<name>`；同一次请求含未知源或非法值时整次失败，desired 与 pending secret 均不落变更。
- **secret 链路**：值与 `rules.sources.<name>.auth_key` 逻辑键走既有 pending/active secret 存储；只有 apply 才提交到 active 并清空 pending，清除时 apply 删除 active secret 文件并在 diff 写 `# secret rules.sources.<name>.auth_key: cleared`，失败按既有 `pending_undo`/`SecretCommit` 回滚。`rules.sources` 属于非 hot 键，apply 后进入 `needs_restart`。
- **write-only 与校验**：该字段永不回显，GET 仅返回 `rule_sources[].auth_key_configured`；SQLite desired/版本快照、diff、export、生成文件与 `Debug` 均脱敏；TOML 脱敏只改写 `[[rules.sources]]` 块内该源 `name` 对应 secret 的 `url` 值，且只处理非 `{auth_key}` 模板 URL 的 path/query 子串（模板 URL 原样保留）；diff 按源块上下文选择该源 secret，无上下文时保守用全部值但仍限于非模板 URL 的 path/query；host/scheme/userinfo/文件系统路径/注释/section/键不变，已有 `***` 不膨胀，短/常见 key（如 `rules`、`sentinel`、`a`、`*`）不会破坏 `settings_desired`/版本快照/导出/备份 TOML。校验由 `config::validate_rule_auth_key_value` 统一：非空、≤ `MAX_SECRET_LENGTH`（4096）、仅可见 ASCII（`0x20..=0x7e`）且可作 HTTP header 值，且 header 与占位符两种模式都拒绝 `{`/`}`；PATCH 返回 `rule_source_auth_keys.<name>` 字段错误，`Config::validate`（配置加载与 import 的 TOML 内联）同样拒绝，错误文案不含原值。import 的 `secrets` 对所有非空且非 `***` 的 `rules.sources.*.auth_key` 值（包括配置中不存在的 orphan 源）先做同一校验，非法值返回 400 字段 `secrets` 且不写 pending/版本；合法 orphan 键沿用既有行为（参与 secret key 冲突校验与存储）。占位符模式还要求路径安全字符（ASCII 字母数字与 `-._~`）并额外拒绝 `.`/`..`，见文末切片。
- **测试**：Rust 单测/集成覆盖三态、多源混合批次原子性、清除 apply 删除 active、未知源/非法 header/超长值 400 且不回显、apply 失败回滚、RBAC 与 import 非法值；E2E 新增 `rules-auth-key.spec.ts`。

## 流影借鉴 1：流量/事件页与统一检索

- **后端筛选参数（`crates/sentinel/src/api/flows.rs`）**：`GET /api/v1/flows`
  新增 `ip`（`src_ip = toIPv6(?) OR dest_ip = toIPv6(?)`）、`src_ip`、`dst_ip`
  （映射 `dest_ip` 列）、`src_port`、`dst_port`、`port`（`src_port` 或
  `dest_port`）、`proto`、`app_proto`；`GET /api/v1/events/{event_type}` 新增
  `ip`、`src_ip`、`dst_ip`、`src_port`、`dst_port`、`port`、`domain`（dns→
  `lower(query) = lower(?)`、tls→`lower(sni)`、http→`lower(hostname)`）。
  IP 参数先按 `IpAddr` 解析再经 `canonical_ip` 归一（IPv4-mapped IPv6 转
  IPv4，IPv6 压缩），端口 `0-65535`，空值/非法值在查 ClickHouse 前返回 400
  `invalid_argument` 并带 `field`。`proto`/`app_proto` 精确匹配、区分大小写且
  各限 64 UTF-8 字节，`domain` 限 253 UTF-8 字节（按 UTF-8 字节计数，前端
  `filters.ts` 同步校验）；`sensor_id` 沿用既有约定不另设长度上限。IP/端口
  解析 helper 抽到 `api/mod.rs` 的 `pub(crate) parse_ip_filter` /
  `parse_port_filter`，`alerts.rs` 与 `flows.rs` 共用（错误文案与边界不变）。
  所有筛选值只进 `?` 占位符与 `Bind`，SQL 文本静态拼接，不插值用户输入。
  `from`/`to`/`sensor_id`/`flow_id`/`limit` 与 keyset `cursor`
  （`micros:flow_id:sensor_id`，`ORDER BY ts DESC, flow_id DESC, sensor_id
  DESC`）语义不变；空 `from`/`to`/`sensor_id` 与 `/alerts` 一致视为未设置
  （解析为空并省略，不发空参数），其他筛选空原始 token 进入错误态。查询构造
  独立为 `build_flows_query`/`build_events_query`，单测覆盖占位符顺序、参数
  绑定、SQL 注入串不进入 SQL 文本、非法字段与文本长度 400、`domain` 按表
  选列、满页才回 `next_cursor`。
- **契约与测试**：`ApiDoc`（`api/mod.rs`）、`docs/openapi.json`、
  `web/src/lib/api/schema.ts` 同步新增参数（端口 schema 为整数 0–65535，
  `flow_id` 仍为字符串）；契约测试断言新参数存在。`tests/api_surface.rs`
  覆盖 HTTP 层非法筛选 400（不发查询）；新增 `tests/flows_filters.rs` 为
  `#[ignore]` 的独立 ClickHouse 测试（库名 `sentinel_ly_flows_test`，guard
  自动 drop），用真实 ClickHouse 验证 flows/events 各筛选组合与 keyset 翻页。
- **统一检索（`web/src/lib/traffic/search.ts` + `AppShell.svelte`）**：表单位于
  顶栏第一行（`form role="search"` + `#global-search` + 按钮「检索」/「跳转中…」；
  2026-12-20 单行顶栏改造后改为顶栏右侧放大镜按钮 + 绝对定位浮层，见文末「WebUI
  单行顶栏与顶栏主题修复」），
  六种输入语义——`IP` → `/flows?ip=`；`端口` → `/flows?port=`；`域名` →
  `/events?type=dns&domain=`；`IP 端口` → `/flows?ip=&port=`；`IP>端口` →
  `/flows?src_ip=&dst_port=`（源 IP 到目标端口）；`IP:端口` → `/flows?dst_ip=&dst_port=`。
  IPv6 带端口用 `[地址]:端口`，裸 IPv6 永远按 IP 解析，不按冒号拆。域名格式
  非法或端口越界等返回中文错误并在顶部栏提示，不调用 API；解析纯函数返回
  `URLSearchParams`，解析后的 URL 可被页面筛选解析器往返还原。单标签主机名
  （如 `localhost`）不识别为域名，按无法解析提示。
- **页面与 URL（`web/src/routes/flows/+page.svelte`、`routes/events/+page.svelte`）**：
  导航新增“流量”“事件”。筛选模型在 `web/src/lib/traffic/filters.ts`，
  flows URL 参数 `from/to/sensor_id/flow_id/ip/src_ip/dst_ip/src_port/dst_port/
  port/proto/app_proto`，events URL 为 `type=dns|tls|http`（缺省 dns，非法值
  进入筛选错误态不发请求）+ `from/to/sensor_id/flow_id/ip/src_ip/dst_ip/
  src_port/dst_port/port/domain`。URL 写入沿用 `goto(..., { replaceState: true,
  noScroll: true, keepFocus: true })`，`$effect` 订阅 `page.url.search` 回填并
  重载，自身写入等值 URL 判为 noop；非法原始 token 即使归一化后相等仍进错误态
  并废弃在途请求。列表显示关键字段，keyset 加载更多保留已加载行与游标（失败可
  重试），loading/空/错误态齐全，全中文。行内“查看告警”按现有 alerts 查询模型
  带 `src_ip`/`dst_ip`/`dst_port`/`sensor_id`（`/alerts` 无 `flow_id` 参数，
  故不能按流 ID 直接过滤）。
- **前端测试**：`traffic/search.test.ts` 覆盖 6 种语义、IPv4/IPv6 归一、非法
  输入与 URL 往返；`traffic/filters.test.ts` 覆盖序列化/解析往返、校验、原始
  URL 非法 token、URL 同步决策（含类型切换）、告警链接参数；`api/traffic.test.ts`
  覆盖 `listFlows`/`listEvents` 端点、查询参数与空值省略、503/401 错误处理。
- **已知限制**：筛选是精确匹配（`proto`/`app_proto` 区分大小写，`domain`
  大小写不敏感），没有全文/子串检索；页面不下载 PCAP；`cursor`/`limit` 不写
  入 URL；统一检索域名为裸域名走 DNS 事件（不自动查 TLS/HTTP），单标签主机名
  不被识别为域名，其余类型可在 `/events` 页签切换；浏览器 E2E 暂未为
  `/flows`、`/events` 新增用例。
- **验证（`sentinel-dev`）**：`cargo fmt --check`、`cargo clippy -p sentinel
  --all-targets -- -D warnings`、`scripts/openapi-check.sh`（`contract up to
  date`）、`pnpm -C web lint`、`pnpm -C web check`（0 errors / 2 既有
  `AlertDrawer.svelte` 警告）、`pnpm -C web test`（28 文件 320 测试）通过；
  `cargo test -p sentinel --lib api::` 56 项通过（含 `api::flows` 10 项、新增长度
  上限与 `api::tests` OpenAPI 断言，以及 `alerts` 复用 helper 后的既有测试）；
  `cargo test -p sentinel --test flows_filters -- --ignored --nocapture` 在独立库
  `sentinel_ly_flows_test` 实跑通过（1 passed，14.29s；含
  `domain=EXAMPLE.COM`、`ip=::ffff:10.0.0.1`、keyset 翻页；guard 已 drop 临时库）；
  `api_surface` 跳过既有环境失败用例
  `reads_are_open_to_every_role_and_settings_are_admin_only`（根因见本文件与
  `docs/KNOWN_ISSUES.md` §4.8，非 ClickHouse 口令问题）后 9 passed /
  1 ignored，并验证超长 `proto`/`app_proto`/`domain` 返回 400 带 `field`。
  另用独立临时 `sentinel serve`（`/tmp` 临时目录、随机端口、独立 ClickHouse 库
  `sentinel_ly_smoke`，已 drop 并清理）以 curl/HTTP 验证 flows/events 各筛选、
  大小写不敏感 domain、SQL 注入串返回空集、keyset 翻页与非法参数 400
  （`SMOKE_PASS`）。

## 流影借鉴 2：告警研判增强

- **批量处置与单条语义统一（`crates/sentinel/src/api/alerts.rs`）**：
  `POST /api/v1/alerts/batch-state` 接受去重后的 `alert_ids`（十进制 u64 字符串，
  最多 200 个）、`status`（`open`/`acknowledged`/`closed`/`false_positive`）、
  可选 `assignee_id`、可选 `note`。单条 `PATCH /alerts/{id}/state` 与批量共用
  `resolve_assignee` / `write_alert_states`：写入前先完成全部校验（状态、备注
  ≤4096 字节、负责人必须存在且 `disabled = 0`、`open` 不允许指定负责人；批量还
  必须所有 `alert_ids` 存在于 ClickHouse `alerts` 最近 180 天保留窗口，缺失返回
  400 `field=alert_ids` 且不写状态/审计，ClickHouse 不可用/超时返回 503）。为降低
  核对成本，存在性查询分两段：先查最近 7 天分区，未命中 id 再回退查第 7–180 天
  （`alerts` 无 `alert_id` 索引，大表仍可能扫描保留期分区；总超时取
  `min(operation_timeout_ms, 5s)`，超时返回 503 且不写入）。单条 PATCH 保留不校验
  ClickHouse 存在性的兼容边界（可能写孤儿 `alert_state`，已写入 KNOWN_ISSUES）。
  状态写入与逐条 `alert.state` 审计（`object_type=alert`、`object_id=alert_id`）在
  同一个 SQLite 事务内提交或回滚，事务内回读状态后提交；任一失败整体回滚，返回
  通用 500 文案，不回显 note 或内部 SQL 错误。未指定 `assignee_id` 时非 `open`
  默认当前用户、`open` 清空；省略 `note` 与单条 PATCH 一致写入空备注。批量响应
  返回 `updated` 与按去重请求顺序排列的状态项。
- **列表合并状态与 `status` 筛选**：`AlertItem` 新增 `triage_status`（无行时为
  `open`，与 `GET /alerts/{id}/state` 默认一致）、`assignee_id`、
  `triage_updated_at`，列表/详情/关联均从 SQLite `alert_state` 合并。
  `GET /api/v1/alerts` 新增 `status` 查询参数：`open` 含无行与显式 `open` 行，
  `untriaged` 仅匹配无 `alert_state` 行的告警，其余值按存储状态匹配；非法值在查
  ClickHouse 前 400。状态 id 集合不超过 1000 时生成参数化
  `toString(alert_id) IN/NOT IN (?,...)` 与现有筛选、keyset 游标一起下推
  ClickHouse，分页保持精确；超过 1000 时改为每批 500 行走 ClickHouse keyset 扫描、
  每批用 SQLite `IN` 查状态，单请求最多扫描 50000 行；整个 fallback 共享
  `storage.clickhouse.operation_timeout_ms` 的总 deadline，每块查询/SQLite 用剩余
  时间：超时且无结果返回 503 `unavailable`，已有结果返回部分页 + `next_cursor`；
  达到行数上限/超时可能返回少于 `limit` 甚至空 `items` + 非空 `next_cursor`（已在
  OpenAPI/文档说明，客户端需跟随游标直至为空）。`next_cursor` 指向最后返回行
  （满页）或最后扫描行，不跳行。`limit`/游标/其它筛选不变；SSE 新告警使用默认
  `open`。
- **5 分钟时序（`GET /api/v1/alerts/timeseries`）**：复用 `AlertFilters` 与
  `status` 解析（`from`/`to` 默认最近 24 小时、上限 90 天；`bucket_seconds` 省略或
  300，其它值 400），返回 `bucket_seconds=300`、有效 `from`/`to` 与按 epoch 对齐的
  5 分钟桶 `items`（`bucket_start` + `count` + 按 severity 的 `severity_counts`，
  零填充，窗口无匹配时 `items=[]`）。无状态筛选时仍用 ClickHouse 聚合；带状态
  筛选采用混合策略：状态 id 集合（匹配或排除）≤1000 时生成参数化 `IN`/`NOT IN`
  交给 ClickHouse 在请求时间窗内聚合；超过 1000 时在请求时间窗内按 keyset 分批
  （每批 1000 行）扫描告警并按批查 SQLite 状态，在 Rust 累加桶和 severity 计数：
  共享总 deadline（超时 503）与窗口内 100000 行上限（达到上限返回 400
  `field=status`，提示缩小时间范围或筛选）；历史 `alert_state` 总量超过 20000
  不再造成永久 400，也不会全局加载状态 id。
- **研判报告导出与轻量 raw 接口（`crates/sentinel/src/api/alerts.rs`）**：
  `GET /api/v1/alerts/{alert_id}/export` 返回 `exported_at`、`alert`（含合并处置
  字段）、`raw`、`state`、`related`（四组 + `truncated`）、`timeline`、`pcap`
  （最多 100 条元数据 + `truncated`）。复用单条详情的默认 7 天窗口/`sensor_id`/
  `from`/`to` 与 `window_seconds` 规则，仅按路径 `alert_id` 及该告警自身的传感器/
  流/时间关联取数；GET 读权限（viewer 可导出，含 read scope token），成功写
  `alert.export` 审计。新增轻量只读 `GET /api/v1/alerts/{alert_id}/raw` 返回
  `{alert_id, raw}`（同一读权限，成功写 `alert.raw` 审计），抽屉“查看原始 EVE”
  改用它，不再触发完整导出。
- **脱敏规则（`sanitize_raw_eve`/`sanitize_string`）**：按规范化 key token 匹配
  （拆 `-`/`_`/`.`/camelCase，支持 `password`/`passwd`/`pwd`/`pass`/`passphrase`/
  `secret`/`token`/`authorization`/`authentication`/`cookie`/`credential`/`auth`/
  `sig`、`api-key`/`apiKey`/`x-api-key`/`access_key`/`client_key`/`private_key`/
  `auth_key`/任意 `*_key`/`-key` 后缀、精确键 `key`/`session`、`session_id`/
  `session_token` 等；不按 `sig`/`pass`/`session` 子串匹配，保留 `session_resumed`、
  `design`、`assign`、`monkey` 等正常 EVE 字段；支持 `?token[]=...` 等方括号 key）。
  对每个字符串处理：全部 `//authority` 的 userinfo、任意 `key=value` 形式（相对
  路径 `/login.php?id=1`、`?query`、`#fragment`、多个 URL 与 payload 赋值；未加
  引号值不因 `,`/`;` 截断留下残余）中的敏感键值，以及 header 形式
  `Authorization:`/`Cookie:`/`X-Api-Key:` 行值（仅行首/换行后或引号对象键，避免
  把 `https://auth.example.com:443/login` 当作 header）；JSON 敏感键整值替换为
  `[REDACTED]`。timeline HTTP summary 对 hostname+uri 使用同一脱敏函数。无法解析
  为 JSON 的 raw 输出空串。该脱敏是结构化文本尽力而为，不解密/解码不透明 payload，
  也不承诺识别任意自定义文本中的秘密。`Content-Disposition` 固定
  `attachment; filename="alert-<decimal id>.json"`（仅数字）。
- **前端 `/alerts`**：新增 `status` 筛选 UI 与 URL 参数；列表行直接显示最新列表
  返回的处置状态徽标（刷新时 `mergeTriageStates` 合并/清理 `triageStates`，旧缓存
  状态不会覆盖列表状态；动作成功后同步更新列表行）；顶部“列显示”菜单控制时间/
  级别/处置状态/签名/源→目的/协议/负责人列，偏好存 `localStorage`
  （`sentinel.alerts.columns.v1`，至少保留一列），移动端摘要也遵循列偏好；列表上方
  提供当前页全选/多选/清空与批量处置表单（状态、可选负责人用户 ID、可选备注；
  `open` 清空并禁用负责人；空备注提交前显式确认会清空原备注；成功后刷新列表并清理
  选择，错误中文提示）；URL 同步/前进后退/手动刷新会清空批量选择，刷新还会裁剪
  失效选择；`mergeTriageStates` 在刷新时保留当前选中/抽屉告警的缓存并同步
  `selectedAlert` 状态，处置后即使该行从当前 `status` 筛选列表消失，抽屉状态与
  备注保存仍正确；列显示菜单在拒绝隐藏最后一列时禁用/恢复该 checkbox；
  空页 + `next_cursor` 分支显示加载更多与失败重试；新增 `AlertTimeseries` 组件
  复用 `EChart`，7/15/30 天切换、联动除时间外当前筛选，loading/empty/error 中文；
  抽屉新增“导出 JSON”与按需调用 `/raw` 的脱敏原始 EVE。纯逻辑在
  `web/src/lib/alerts/columns.ts`、`chart.ts`、`state.ts`、`actions.ts`、
  `filters.ts`，Vitest 覆盖。
- **Dashboard 一致性**：`web/src/lib/dashboard/params.ts` 的
  `buildDashboardQuery` 显式剔除仅属于 `/alerts` 的 `status` 参数，保持
  `/api/v1/dashboard` 契约不变（补测试）。
- **契约与文档**：`ApiDoc`、`docs/openapi.json`、`web/src/lib/api/schema.ts`、
  `tests/api_surface.rs` 与 `api/mod.rs` 契约测试同步全部新增路径/参数/schema；
  `docs/KNOWN_ISSUES.md`（§4.4 与 §4.8）、`docs/USER.md`、`docs/HANDOVER.md`、
  `web/README.md` 更新能力、脱敏范围、限制与 api_surface 环境失败说明。
- **`api_surface` 既有环境失败复现**：非 ignored 用例
  `reads_are_open_to_every_role_and_settings_are_admin_only` 与 ClickHouse 无关。
  `GET /api/v1/rules` 调用 `rules::status` → `read_status` 读
  `<rules.rules_dir>/status.json` / `versions::current_version` 读 `current`；
  测试用 `Config::default()`，`rules_dir` 默认为 `/var/lib/sentinel/rules`。测试
  服务器上 `/var/lib/sentinel` 属 `sentinel:sentinel` 且权限 `0750`，测试进程用户
  `debian` 无法穿越，`fs::read` 返回 `PermissionDenied`（不是 `NotFound`，不会回退
  默认状态），`rules_status` 映射为 500。复现：`ls -ld /var/lib/sentinel` 显示
  `drwxr-x--- sentinel sentinel`，`namei -l /var/lib/sentinel/rules/status.json`
  在 `rules` 处 `Permission denied`；未改测试逻辑；用
  `cargo test -p sentinel --test api_surface -- --skip reads_are_open_to_every_role_and_settings_are_admin_only`
  得 9 passed / 1 ignored / 1 filtered，完整运行 9 passed / 1 failed / 1 ignored。
  无 `/var/lib/sentinel` 的隔离环境（CI rust job）会得到 `NotFound` 并回退默认
  状态而通过；不要改服务器目录权限或测试逻辑。
- **测试/验证（`sentinel-dev`）**：
  - `cargo fmt --check`、`cargo clippy -p sentinel --all-targets -- -D warnings`
    通过；`cargo test -p sentinel --lib api::` 68 passed（含脱敏/时间线/扫描超时边界
    /时序/导出/批量单测）；`alerts_triage` 非 ignored 3 passed（批量 RBAC/CSRF/校验、
    禁用负责人拒绝、单条状态+审计原子性、前置参数校验）；`--ignored` 1 passed
    （独立库 `sentinel_ly_alerts_v2_test`，guard 已 drop：批量存在性校验/7 天+180
    天两段边界/多 id 回滚/审计原子性、列表状态筛选与 keyset、>20000 状态 fallback
    扫描、跨 5 分钟桶时序、小状态集聚合与 >20000 状态窗口扫描、导出结构/
    raw+timeline 脱敏、`/raw` 与审计、404）。
  - `scripts/openapi-check.sh`：`contract up to date`。
  - `pnpm -C web lint` 通过；`pnpm -C web check` 0 errors / 2 既有
    `AlertDrawer.svelte` 警告；`pnpm -C web test` 31 文件 340 tests passed。
  - 浏览器 E2E（真实 `sentinel serve` + 独立 ClickHouse 库）：
    `pnpm -C web test:e2e` **12 passed**（既有 11 条 + `z-alerts-triage.spec.ts`，
    含时序 15 天切换、多选批量、status URL/刷新、列显示、导出 JSON 与 `/raw`
    原始 EVE，以及抽屉处置后行从 `status=closed` 筛选消失时状态保持/备注仍可保存；
    临时服务/库/目录已清理）。
  - 临时 `sentinel serve` 冒烟（`/tmp` 临时目录、随机端口、独立库
    `sentinel_ly_smoke_<ts>_<rand>`，已 drop/清理）：`SMOKE_ASSERTIONS_OK` /
    `SMOKE_PASS`，验证批量缺失 id 400、批量去重与备注、列表状态与 keyset、5 分钟
    时序与 status/severity、导出 raw+timeline 脱敏、`/raw` 接口、404 与
    `bucket_seconds=60` 400。
  - 未验证/已知边界：真实 SPAN/生产环境未验证（沿用 P5）；`/dashboard` 不消费
    status；单条 PATCH 仍不校验 ClickHouse 存在性（残留孤儿状态风险见
    KNOWN_ISSUES §4.4）；脱敏不处理加密/编码不透明 payload；E2E 未覆盖批量失败
    回滚的浏览器提示、空页+游标加载失败 UI 与最后一列 checkbox 禁用/恢复（由
    Rust 集成测试、后端契约单测与组件守卫覆盖）。

## 流影借鉴 3：规则有效性 + 版本历史/逐条 diff

- **规则有效性（`GET /api/v1/rules/effectiveness`，只读 GET 权限）**：
  - 查询参数：`days`（默认 7，1–90，UTC 自然日含今天）、`q`（≤256 字节，不区分
    大小写匹配 SID/描述/分类/来源/方向）、`source`（精确，≤128 字节）、
    `status=active|stale|no_hits`、`enabled=true|false`、`sensor_id`（≤256 字节，
    下推 ClickHouse）、`sort=signature_id|hits|last_hit`（默认 `signature_id`）、
    `order=asc|desc`（默认 `asc`；`last_hit=null` 永远排最后）、`limit`（1–500
    默认 50，只限制当前页行数，汇总/`total` 覆盖完整窗口）与 `offset`
    （0–1000000 默认 0）；非法参数 400 带 `field`。`offset` 是 offset 分页，
    告警持续写入或排序字段变化时翻页间可能重复/漏行（m7，未改 keyset）。所有 SQL
    条件/筛选值走 `?` 占位符，时间是 `fromUnixTimestamp64Micro(?, 'UTC')`。
  - 聚合拆分（M1）：ClickHouse 两条查询。`summary` 按 `signature_id` 聚合
    `count()` / `max(ts)` / `argMax(signature|category|rule_source, ts)`，带
    `LIMIT 200001`（超过 200000 个不同签名返回 400，提示缩小 days 或加
    `sensor_id`）；`daily` 只在合并/过滤/排序/分页之后，对当前页 SIDs（≤500）用
    参数化 `signature_id IN (?,...)` 查询 `toDate(ts, 'UTC')` 每日桶，带
    `LIMIT 50001`（500×90 理论最多 45000 行，超限返回 400）。不再为全量规则×days
    零填充每日数组：`select_effectiveness_rows` 只先构造轻量的
    `(signature_id, hits, last_hit, enabled, verdict)` 行并计算汇总/过滤/排序/分页，
    仅对分页后的行物化描述/分类/来源等元数据；`assemble_effectiveness_response`
    只给当前页附每日趋势（日期字符串每请求生成一次，只对页内行复制）。合并、过滤、
    排序、分页、目录解析、响应组装都在 `spawn_blocking` 中执行。
  - 目录缓存/回退（M4）：优先 SQLite `rule_sids`；文件型 SQLite 的缓存指纹是
    进程内 `rule_sids_generation`（`rules/mod.rs` 在 `replace_rule_sids` 提交后
    递增）+ 主库/`-wal`/`-shm` 的 len/mtime，不再每次请求扫大表；内存测试库退回
    `PRAGMA data_version` + `total_changes()` + 聚合快照（仅测试/无文件场景）。
    cache key 还包含 current 版本名 + `rules.jsonl` 长度/mtime + manifest
    `rules_total`；缓存条目独立记录上次 current 指纹（不依赖上次来源）。策略：
    冷缓存（无同目录缓存条目）优先当前版本 `rules.jsonl`；缓存条目存在且 current
    指纹变化（无论上次来源是 SQLite 还是 JSONL，连续版本切换失败同样命中）时 warn
    并优先当前版本 `rules.jsonl`；current 未变但 SQLite 指纹变化时再读 `rule_sids`，
    为空/读取失败或行数与 manifest `rules_total` 不一致时回退 `rules.jsonl`；两者
    都不可用才保留旧 `rule_sids` 或空目录。冷缓存时若 current 不可读或无可用
    JSONL，才使用 `rule_sids`，无法证明 SQLite 内容与 current 同步（同数量陈旧且无
    上次缓存指纹可比）属于不可检测边界。`parse_rule_line` 提取 `msg`/
    `classtype` 作为描述/分类；历史告警中的下线 SID 用告警行字段且
    `enabled=false`；描述/分类/方向清理控制字符并按 UTF-8 字节截断（描述 512、
    方向 64）。ClickHouse 查询各受 `operation_timeout_ms` 超时（503）。
  - 判定：窗口命中数 ≥ 10 为 `active`（有效），1–9 为 `stale`（低频），0 为
    `no_hits`（零检出）；响应 `window.active_min_hits=10`。汇总覆盖“目录∪窗口内
    出现过的 SID”，不受 `q/source/status/enabled` 表格筛选影响（`sensor_id` 会
    影响窗口聚合）；`total` 为筛选后总数，`items` 分页，`has_more` 明确边界。
- **版本历史（`GET /api/v1/rules/versions`、`GET /api/v1/rules/versions/{version}`，
  只读 GET 权限）与文件边界（M2/M3/M8）**：
  - 完整版本定义：`versions/<name>` 是真实目录（`entry.file_type()` 不跟随符号
    链接），`sentinel.rules`/`rules.jsonl` 为普通文件且 `rules.jsonl` ≤256 MiB，
    `manifest.json` 可通过 `read_manifest` 读取（普通文件、≤1 MiB、合法 JSON），
    `name` 符合字母/数字/`-`/`_`（≤128）且不是保留名 `current`/`previous`；
    旧 manifest 缺 `accepted`/`verified` 仍按 true 兼容；缺 `rules.jsonl`、
    符号链接版本目录/文件或损坏 manifest 的目录不列出。损坏 JSON/非 UTF-8 的
    `rules.jsonl` 仍可作为普通文件列出 manifest 摘要，但 diff 读取规则数据返回
    404。`read_rules` 逐行有界读取（单行含换行 ≤1 MiB、总文件 ≤256 MiB），检查
    UTF-8 与 JSON；`read_manifest` 对称校验普通文件/大小/JSON；错误使用稳定文件
    标签（`manifest.json`/`rules.jsonl`/行号）且不暴露绝对路径。
  - 打开版本文件用 `O_NOFOLLOW` 拒绝最终组件符号链接，降低 symlink TOCTOU；
    `versions/`/版本目录祖先仍按路径解析，若本地攻击者能在“列目录→打开”之间
    重命名目录仍有窄窗口，前提是数据目录可写；服务用户应保持 0700/受控权限。
  - API 的 path `version` 先语法校验（非法/保留名 400），再必须出现在
    `list_versions` 中（否则 404）；`find_version` 先语法校验再查列表；详情/diff
    对缺失/非普通/超限/损坏等不可读版本数据映射 404（`VersionError::is_unavailable`，
    不再 500）。列表按 manifest `created_at` 降序、名称降序稳定排序，支持
    `limit` 1–500 默认 50 / `offset` 0–1000000，返回 `total`、`current_version`、
    版本项（version/created_at/current/accepted/verified/rules_total/sensor_id/
    max_failed_rules/来源摘要/override 计数）；单版本返回相同摘要 +
    `previous_version`。来源摘要只含 name/公开 URL（`source::public_url` 去凭据/
    query）/规则数/status，不返回 manifest 来源失败 `message`（可能含本地路径），
    不返回服务器绝对路径。所有文件读取/比较在 `spawn_blocking` 中执行。
  - 版本列表和 diff 都使用 offset 分页（无游标），版本目录在翻页间被新增/裁剪时
    可能重复或漏行（m7）。`prune` 与 `list_versions` 完整版本定义一致：先保留
    current 与最多 `max_versions` 个 accepted 完整版本，再删除其余真实版本子目录
    （含缺 `rules.jsonl`、损坏 manifest、保留名目录）；只处理 `versions/` 的直接
    真实子目录，不跟随符号链接。
- **逐条 diff（`GET /api/v1/rules/versions/{version}/diff`，只读 GET 权限，M5）**：
  - `against` 默认 `previous`；`previous` = 列表中目标版本下一个更旧版本（无则
    `from_version=null`，基线为空、目标全部 `added`）；`current` = `current` 指向
    且被列出的版本（无则 404）；其他值须是合法版本名且被列出（否则 400/404）。
    `from_version` 为基线，`to_version` 为路径目标；`added`=仅目标有，
    `removed`=仅基线有，`changed`=双方都有且 `rev/source/signature` 任一不同；
    `change` 支持逗号分隔筛选；`limit/offset` 同有效性；返回全量 `counts`、
    筛选后 `total`、`has_more`、按 `signature_id` 升序的 `items`；每侧
    rev/source/direction/signature（控制字符替换为空格，UTF-8 截断至 2048 字节
    并带 `signature_truncated`），无 signature 时为 null。
  - `compute_diff` 直接物化 diff 结果项并丢弃完整规则映射，只保留差异行的清理/
    截断文本；单次计算上限 20000 条差异或 8 MiB 估算字节，超限返回 400
    （`field=version`）。缓存最多 4 组、每组 ≤10000 条且估算字节 ≤4 MiB，超过缓存
    上限但在单次计算上限内的结果不缓存并每次重算（分页响应仍受限），key 含规则
    目录、版本名及 `rules.jsonl` 长度/mtime（文件变更/版本重建失效）。
    `resolve_diff_request`（列版本/算 key）与 `load_diff_computation` 均在
    `spawn_blocking` 中执行；缓存命中直接返回、不等待 semaphore；仅冷计算持有
    并发上限 2 的 semaphore，并在获得许可后复查缓存（有界并发，非 singleflight，
    同 key 冷请求仍可能重复计算一次）。
- **前端 `/rules` 三个页签（中文，无新依赖，M6/M9）**：概览与更新保留原有状态/
  任务/源/更新检查回滚 UI，顶部刷新按钮只在概览页签显示，新页签提供各自刷新按钮。
  - `RuleEffectivenessPanel.svelte` + `src/lib/rules/effectiveness.ts`：1/7/30 天
    切换（默认 7）、搜索/来源/有效性/目录状态/排序/顺序筛选、汇总卡片、状态徽标、
    每日趋势条（CSS inline bar，日期为 UTC 自然日桶；最近检出时间沿用页面统一
    `formatTimestamp`，当前分支显示 UTC，rebase 到 main 后按北京时间）、每页 50
    “加载更多”与失败重试、加载/空/错误中文态；刷新/筛选失败在已有数据时保留旧
    meta/items 并显示内联错误（复用 `describeRefreshFailure`），无数据时整页错误；
    文案说明搜索含“方向”、`limit` 只限制当前页以及 offset 翻页在动态数据下可能
    重复/漏行。汇总不随表格筛选变化。
  - `RuleVersionsPanel.svelte` + `src/lib/rules/versions.ts`：版本列表（加载更多）、
    当前/accepted/verified/变更类型徽标、manifest 摘要、来源摘要、覆盖计数；
    `loadVersions(true)` 重置 `versionsLoadingMore`/更多错误；既有数据时刷新失败保留
    当前数据并显示内联错误（无数据时显示整页错误，`describeRefreshFailure` 统一
    语义）；选择版本立即清空旧 detail/diff 并显示加载遮罩，请求票据使旧响应失效；
    diff 刷新失败在已有结果时保留结果并显示内联错误，移除不可达分支；`against`
    选择值用 `DiffBaseline = 'previous' | 'current' | 'version:<name>'` 收紧类型，
    `buildBaselineOptions` 跳过所选版本与保留名并保证 key 唯一；diff 默认上一版本，
    可切换 current/指定版本、按 added/removed/changed 筛选、每页 50 加载更多与失败
    重试；前后侧展示清理后的规则文本与截断提示；无任何写覆盖/切换按钮。
  - `client.ts` 增加类型与 `getRuleEffectiveness`/`listRuleVersions`/
    `getRuleVersion`/`getRuleVersionDiff`；`schema.ts` 与 `docs/openapi.json` 由
    契约生成；`ApiDoc`、`tests/api_surface.rs` ROUTES 与 `api/mod.rs` 契约断言同步；
    api_surface 的 viewer 路径矩阵补充新 GET 的 400 参数校验路径。
- **文档**：`docs/KNOWN_ISSUES.md` §4.2/§8.1、`docs/USER.md` §4、`web/README.md`
  同步阈值、分页/缓存/文件边界、保留名、offset 限制与只读语义；不改 migrations，
  不改既有 `/rules`、`/rules/sources`、`POST /rules/update|rollback` 行为与
  alerts/其他模块逻辑。
- **测试与验证（`sentinel-dev`）**：
  - `api/rules.rs` 16 项单测通过（参数/窗口、合并/排序/分页、daily 仅 page SIDs
    与行数上限、50k 规则不零填充、diff 计算/截断/UTF-8 截断、单次 diff 条目/字节
    上限、diff 缓存条目/条数/字节边界、文件签名、版本名/保留名、目录缓存冷缓存/
    连续切换/数量不一致/等长同时间戳内存指纹）；`rules/versions.rs` 15 项通过（含
    缺失/损坏 JSON/非 UTF-8/超长单行/manifest 符号链接与超大、保留版本名、符号
    链接目录/文件跳过、`prune` 清理缺 `rules.jsonl`/损坏 manifest/保留名目录且
    不跟随符号链接）。50k 规则选择/排序/分页与 50 行组装在测试中约 0.1s 级别完成，
    且 daily 仅查当前页 SIDs。
  - `cargo fmt --check`、`cargo clippy -p sentinel --all-targets -- -D warnings`
    通过；`rules_pipeline` 6 passed；`rules_readonly` 3 passed（含缺失/损坏/非 UTF-8/
    长行/符号链接规则文件与保留名 API 行为）；`api_surface` 跳过既有环境失败用例后
    9 passed / 1 ignored；`scripts/openapi-check.sh` `contract up to date`；
    `rules_effectiveness --ignored` live 测试通过（独立库 `sentinel_ly_rules_eff_test`，
    guard 已 drop；无 current 版本时 warn 并回退 `rule_sids`）。全量
    `cargo test -p sentinel --lib -- --skip
    backup::tests::force_cleanup_guard_rejects_dangerous_directories` 469 passed /
    2 ignored / 1 filtered（该 skip 用例在本机测试服务器因 `/var/lib/sentinel` 存在
    而失败，与本次改动无关，未改其逻辑）。
  - `pnpm -C web lint` 通过；`pnpm -C web check` 0 errors / 2 既有
    `AlertDrawer.svelte` 警告；`pnpm -C web test` 34 文件 351 tests passed；
    `pnpm -C web build` 通过。
  - 临时 `sentinel serve` 冒烟（`/tmp` 临时目录、随机端口、独立库
    `sentinel_ly_rules_smoke_<ts>_<pid>`，结束已停进程、drop 库、删目录）：API
    验证版本列表/分页/详情、diff、有效性、路径穿越/缺失文件 400/404、去敏与不泄漏
    路径；同一服务上 Playwright Chromium 1440×900 登录并操作 `/rules` 两个新页签
    与筛选，检查中文标签、规则行文本、无页面错误、无横向溢出，输出
    `SMOKE_PASS` / `UI_SMOKE_PASS`（其他视口未验证，未新增提交的 E2E spec）。
  - 未验证/已知边界：未做百万级规则集耗时基准（50k 规则单测 0.1s 级别覆盖选择/
    排序/分页，daily 仅查当前页；diff 仅缓存 ≤4 MiB/10000 条，大差异每次重算）；
    `/rules` 页面与后续 main 的中文标签/北京时间改动可能在 `+page.svelte` 与共享
    格式化处产生 rebase 冲突，合并时保留双方中文文案并继续使用现有时间格式化
    （本分支未改 `formatTimestamp`）；版本 API 不返回来源失败 message 以保护路径
    信息；父目录 TOCTOU 残余窗口需目录权限控制。

## 流影借鉴 4：HTTP 用户管理与审计 details

- **后端路由与 RBAC（`crates/sentinel/src/api/users.rs`、`api/mod.rs`、`auth/rbac.rs`）**：
  - `GET /api/v1/users`：按 `username` 稳定排序返回 `UserListResponse { items }`，
    每项 `id/username/role/disabled/created_at/updated_at`；不返回 `password_hash`
    或任何口令/token/hash 字段；无分页/搜索（返回全部用户）。
  - `POST /api/v1/users`：`{username, role, password?}`，`role` 仅
    `admin|analyst|viewer`（类型化枚举，非法角色 400）；用户名经
    `auth::validate_username` 校验：trim 首尾 ASCII 空白后 1–64 UTF-8 字节、不能含
    控制字符或内部空白（400 `field=username`）；重复检查用
    `INSERT ... SELECT ... WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = ?
    COLLATE NOCASE)` 原子拒绝仅大小写不同的名字（409，不新增 migration；登录仍按
    存储拼写精确匹配，需在文档说明）；口令策略复用 `auth::check_password_policy`
    （400 `field=password`）；`password` 省略、`null` 或空串统一视为无自定义口令
    （`optional_password`），用 `auth::generate_policy_temporary_password`（32 次
    重试、复用 `password::generate_temporary_password`，CLI `user reset` 共用同一
    helper）生成临时口令，仅在 201 响应 `temporary_password` 返回一次；重复用户名
    由原子冲突查询/唯一约束映射为 `AuthError::Conflict` → 409；成功写 `user.create`
    审计（`object_type=user`、`object_id=user id`，details 记录
    username/role/password_generated，不含口令）。
  - `PATCH /api/v1/users/{id}`：`{role?, disabled?}`（至少一个字段，否则 400
    `field=body`；`UserUpdateRequest` 文档/契约标注该约束）；`auth::update_user`
    用显式连接 `BEGIN IMMEDIATE` 串行化事务，完成读取、守卫、更新与撤销：禁止
    禁用/降级最后一个启用 admin（先检查，409 `conflict`，消息含
    `last enabled admin`）；禁止禁用/降级自己（409，消息含 `own account` /
    `own admin role`）；任何 role 或 disabled 变化（包括启用）都会用
    `session::delete_user_sessions` + `token::delete_user_tokens` 撤销该用户全部
    会话/API token，因此 CLI `disable_user` 保留的旧 token 不会在 HTTP 启用后
    复活（CLI 原语义只删 sessions、保留 tokens 未改，但 HTTP 启用/更新会清掉它们）；
    SQLite busy/locked/快照冲突映射为 409 `conflict`（`database is busy; retry the
    operation`），不返回 500；不存在 404；成功写 `user.update` 审计，details 记录
    `before/after` 的 role/disabled、`role_changed/disabled_changed`、
    `sessions_revoked/tokens_revoked` 与 username，不含 secret。
  - `POST /api/v1/users/{id}/reset-password`：请求体在契约中为可选
    （`request_body = Option<ResetPasswordRequest>`），实际可省略/空白/`{}`
    （`Bytes` 手动解析，`password: null`/空串与省略同样生成临时口令，非法 JSON
    400 `field=body`）；可选 `password` 自定义口令走同一策略校验，否则生成临时
    口令；先 `find_user_by_id` 校验 404，再 `auth::set_password_by_id` 单事务改
    Argon2id 哈希并撤销该用户全部 sessions/api_tokens；响应
    `{id, username, password_generated, temporary_password?, sessions_revoked,
    tokens_revoked}`，`temporary_password` 只在生成时返回一次；写
    `user.reset_password` 审计，details 记录 username/password_generated/撤销计数，
    不含口令/hash。
  - `/users` 与 `/users/*` 在 `required_permission` 中所有方法仅 `Admin`（viewer/
    analyst 403、未认证 401、admin 的 read scope token 降到 viewer 后 403）；cookie
    写请求沿用既有 CSRF 中间件（缺失/错误 `X-CSRF-Token` 403 `csrf_failed`），
    bearer 写请求豁免；开放模式匿名 admin 仍可按显式降级执行用户管理（审计 actor
    为空，与 settings 一致；最后的启用 admin 守卫仍生效）。
- **审计 details（`migrations/sqlite/0006_audit_details.sql`、`auth/audit.rs`、
  `api/audit.rs`、`api/mod.rs`）**：
  - 迁移 0006 给 `audit_log` 增加可空 `details TEXT`（以下为切片 4 时点的迁移计数
    历史记录：当时本分支基于旧 main 只有
    0001–0004，0005 留给 main 的 `signature_labels`；sqlx 按版本排序、接受跳号，
    `_sqlx_migrations` 版本为 `[1,2,3,4,6]`，迁移断言 5）。**当前分支不能直接用于
    已迁移 main 0005 的库**：其 `_sqlx_migrations` 含 migrator 不认识的 0005，会
    触发 sqlx `VersionMissing`；所有切片完成后统一 rebase 时合并 labels 映射与
    `0005_signature_labels.sql`（迁移文件 6 个、应用版本 `[1,2,3,4,5,6]`、迁移
    断言 6），同步 OpenAPI/schema 契约并重新生成契约与重跑门禁。
  - `auth::audit` 新增 `record_with_details` / `record_best_effort_with_details`
    （旧 `record`/`record_best_effort` 保持调用兼容）；`encode_details` 统一递归
    处理嵌套对象/数组，键名经 camelCase/分隔符归一化后移除
    password/passwd/passphrase/password_hash/token/token_hash/secret/hash/key/
    api_key/auth_key/authorization/cookie/credential 等敏感键及
    `*_password`/`*_token`/`*_secret`/`*_hash`/`*_key` 后缀键，脱敏
    `$argon2*`/bcrypt（`$2a$`/`$2b$`/`$2x$`/`$2y$`/`$2$`）/`snl_`/`Bearer ` 字符串
    值，序列化后超过 `MAX_DETAILS_BYTES=2048` 写成 `{"truncated":true}`；
    `api::audit_with_details` 复用现有 best-effort 语义（失败只记 error，不回滚
    已完成操作）。
  - `GET /api/v1/audit` 的 `AuditItem` 新增可空 `details: Option<String>`（旧行/
    未传 details 的行为 `null`，保持旧字段兼容）；审计写入在 `%Y-%m-%dT%H:%M:%fZ`
    时间戳下按既有 `(created_at, id)` 游标分页不变。
- **迁移与硬编码测试同步（历史记录，切片 4 时点；当前迁移集合见文末「流影借鉴 6」）**：
  `store/sqlite.rs` 迁移数量 4→5、`cli.rs` 三处测试
  （`migrate` 的 applied/newly_applied/len 与 `schema status` 的迁移列表/计数）
  改为 `[1,2,3,4,6]`/5；当前分支仍为 14 张业务表（加 `_sqlx_migrations` 共 15 张），
  `EXPECTED_TABLES` 不变（0006 只加列）；rebase 合入 main 0005 后应为 **16 张业务表
  （加 `_sqlx_migrations` 共 17 张）**，迁移断言 6、列表 `[1,2,3,4,5,6]`；届时同步
  `store/sqlite.rs`/`cli.rs` 的 `EXPECTED_TABLES` 与迁移断言、备份测试
  `tests/backup.rs` 的 14 张业务表/15 张总表种子与注释调整（16/17）及文档表数。
- **前端（`web/src/routes/settings/+page.svelte`、
  `web/src/lib/components/settings/SettingsUsersPanel.svelte`、
  `web/src/lib/settings/users.ts`、`client.ts`、`format.ts`、`labels.ts`）**：
  - `/settings` 新增“用户”页签（页面仍仅 `effective_role=admin` 可访问，按钮/
    并发写互斥把 `userBusy` 纳入 `busy`）：用户列表显示用户名/角色徽标/启用禁用/
    创建更新时间与当前账号标记；创建表单（用户名 1–64 字节且不含空白/控制字符、
    角色、可选自定义口令或勾选“生成临时口令”；口令留空与省略都生成临时口令且
    文案已明确）；每行角色下拉 + “保存角色”、启用/禁用（禁用前确认）、重置口令
    （重置前确认，可生成临时口令或输入自定义口令，留空同样生成）。禁用确认与
    重置确认互斥（进入重置会清掉待确认禁用态）；刷新用户列表保留已有未保存的
    `roleDrafts`，只初始化新用户/移除已删除用户。临时口令只在成功面板中显示一次
    并提示立即复制/关闭后不可再看（仅组件内存，不写 localStorage，不显示/缓存
    hash）；禁用/改角色/重置前均有中文确认与错误/成功提示；成功后刷新列表。界面按
    `userRestrictionReason` 锁定当前登录账号的角色/禁用控件并显示原因（后端最后
    admin 守卫仍为权威，409 中文映射含并发/数据库繁忙）；不新增依赖，复用现有
    样式/API client/CSRF 注入。
  - 审计页签新增“详情（details）”行：`auditDetailsText` 对合法 JSON 美化、其余原样
    返回，Svelte 以纯文本转义渲染（无 `{@html}`）；动作建议/标签补充 `user.update`
    与 `user.reset_password`；令牌面板/设置页顶部文案改为指向“用户”页签 + CLI 应急。
  - `client.ts` 新增 `listUsers/createUser/updateUser/resetUserPassword` 与类型；
   `users.ts` 纯函数覆盖表单校验（用户名 1–64 UTF-8 字节/控制字符/空白，空口令与
    省略一致不上传 password）、重置表单、PATCH 输入构建、self/last-admin 提示、
    临时口令文案与错误中文映射（含用户名边界/数据库繁忙）。
- **契约、测试与验证（`sentinel-dev`）**：
  - `ApiDoc`/`docs/openapi.json`/`web/src/lib/api/schema.ts`/`tests/api_surface.rs`
    ROUTES 与 `api/mod.rs` 契约断言同步（新路径/schema/`UserView` 无
    `password_hash`/`AuditItem.details`/reset-password requestBody 可选/
    `UserUpdateRequest` 至少一个字段说明）；`scripts/openapi-check.sh` 通过。
  - `tests/users_api.rs` 集成测试 13 项（复审修复后）：未认证 401、viewer/analyst
    403、admin read token 403、admin write bearer 可写、admin 列表/创建（201）与
    hash 不泄漏、重复名字（含仅大小写不同）409、登录精确大小写、非法 role/弱口令/
    用户名边界（>64 字节含多字节、内部/首尾空白与控制字符）400、无口令创建（省略/
    `null`/空串）返回一次性临时口令并可登录、角色变更/禁用/启停/组合 PATCH 撤销
    sessions+api_tokens、CLI `disable_user` 保留的旧 token 经 HTTP 启用被清除且旧
    bearer 401、并发文件 SQLite 双连接 PATCH 最后 admin（BEGIN IMMEDIATE，一个
    200/一个 409，最终仍 1 个启用 admin）、并发 reset-password + PATCH 仅返回 200
    或 409 且凭证被撤销（reset-password 也 BEGIN IMMEDIATE/busy→409）、空 PATCH
    400/未知 id 404/CSRF 缺失 403、自身禁用/降级守卫与最后启用 admin 守卫、重置
    口令（空 body/`{}`/`password: null`/空串生成临时口令、malformed JSON 400、
    自定义口令策略校验、撤销旧会话/token、审计不含口令）、open-mode 匿名用户管理
    与 actor_id null、审计写失败不破坏主流程、审计 details 返回（旧行 null）与不含
    秘密；`auth::audit` 单测覆盖 camelCase/`*_key`/嵌套数组/argon2/bcrypt/Bearer/
    `snl_`/截断。
  - 审查修复项：F2 CLI disable 保留 token 在 HTTP 启用时清理；F3 `BEGIN IMMEDIATE`
    + SQLite busy→409（update_user 与 set_password_by_id 均使用）；F4 脱敏归一化与
    `*_key`/bcrypt 前缀；F5 用户名控制字符任何位置拒绝、首尾普通空白 trim 后
    1–64 字节且无内部空白/控制字符、ASCII 大小写不敏感重复检查（不新增 migration）；
    F6 reset body 契约可选 + PATCH 约束 + 409 描述补 SQLite busy；F7 前端确认态
    互斥/文案一致/保留未保存角色草稿；F9/F10/F11 文档与 CLI `user list --json` 补
    `updated_at`。当前分支基于旧 main 的迁移/rebase 限制见 `KNOWN_ISSUES.md`
    §4.9（合入 0005 后 16 张业务表/17 张总表、迁移断言 6、列表
    `[1,2,3,4,5,6]`）。
  - `auth::audit` 单测覆盖脱敏/截断/JSON 往返及 camelCase/`*_key`/嵌套数组/
    argon2/bcrypt/Bearer/`snl_` 边界；`auth::rbac` 单测覆盖 `/users*` Admin；
    `cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets
    -- -D warnings` 通过；`cargo test -p sentinel --lib -- --skip
    backup::tests::force_cleanup_guard_rejects_dangerous_directories` 471 passed /
    2 ignored / 1 filtered；`users_api` 13 passed、`auth_flow` 18 passed、
    `security` 8 passed、`settings_management` 22 passed、`api_surface` 跳过既有
    环境失败用例后 9 passed / 1 ignored / 1 filtered；`backup` 17 passed /
    2 ignored（审查前一轮）；`bash scripts/openapi-check.sh` 为
    `contract up to date`。`pnpm -C web lint/check/build` 通过（0 errors/2 既有
    AlertDrawer 警告，构建仅既有 >500 kB chunk 提示）；`pnpm -C web test` 36
    文件 366 tests passed（新增 `settings/users.test.ts` 含角色草稿合并/用户名
    边界校验与 `api/users.test.ts`）。
  - 临时 `sentinel serve` 冒烟（`/tmp/sentinel-user-smoke.*` 独立目录/随机端口/
    独立 SQLite/`web_root=web/build`，退出 trap 已停进程并删目录；未碰正式服务与
    `/var/lib/sentinel`）：curl 验证登录/cookie+CSRF、CLI `user list --json` 含
    `updated_at`、`GET/POST/PATCH /users`、无 CSRF 403 `csrf_failed`、非法用户名
    400、仅大小写重复 409、空串口令生成临时口令并可登录、禁用后旧会话 401、
    `password:null` 重置口令、最后 admin 自禁用 409、审计 details 不含临时口令；
    Playwright Chromium 1440×900 登录 `/settings → 用户` 页签完成创建用户（显示
    一次性临时口令）、打开禁用确认后进入重置确认验证互斥、禁用确认、重置口令
    确认，并在审计页签看到美化后的 `"username": "uiuser"` details；输出
    `API_SMOKE_PASS` / `UI_SMOKE_PASS`（未新增提交的 E2E spec）。
  - 已知边界：无删除用户接口、无分页/搜索、无自助改密/首次登录强制改密；`GET
    /api/v1/users` 返回全部用户；临时口令关闭提示后只能重新重置；details 上限
    2048 字节且多数既有写接口仍不填 details；开放模式匿名管理审计 actor 为空；
    未新增提交的 E2E spec（浏览器交互由上述临时冒烟覆盖）。

## 流影借鉴 5：资产分页/搜索与资产画像

- **后端 `GET /api/v1/assets` 分页/搜索（`crates/sentinel/src/api/assets.rs`、
  `enrich/asset.rs`）**：
  - 新增 `limit`（默认 50，1-500）、`cursor`（不透明 keyset 游标）与 `q`；排序
    稳定为 `(name ASC, id ASC)`，游标 `hex(name):hex(id)`（名称/id 含冒号/UTF-8
    安全，长度上限 2048 字节）；`q` 长度上限 256 UTF-8 字节。响应保留 `items` 并
    新增可选 `next_cursor`（末页省略），不返回 `total`，避免搜索时全表
    `COUNT(*)`；内部多取一条判断是否还有下一页。`assets.name` 有 UNIQUE 约束，
    精确重名无法入库；keyset 仍以 `(name, id)` 元组比较，若将来放开唯一性或手工
    改库出现同名/并列，按 id 继续分页不跳行不重复（测试以 limit=1/2/3 遍历全部
    资产及含冒号/%/反斜杠/UTF-8 名称覆盖边界，并验证默认 50 条上限与 >50 资产
    分页）。`AssetPageRequest::default()` 的 limit 为 50，service 对 0 回落 50、
    超过 500 截断；`get_asset` 优先按 id 精确匹配，再按 name，避免名称等于另一
    资产 id 时跨资产。
  - 搜索在 SQLite 中匹配 `assets.name`、`asset_group`、`owner`、`tags` 的 JSON
    数组元素（`json_valid` 保护后 `json_each` 逐元素匹配，不再把 `"`/`[`/`]`
    等 JSON 标点当搜索文本）、`description` 与 `asset_networks.cidr`/`note`
    （EXISTS 子查询，不产生重复行）；`LOWER(...) LIKE LOWER(?) ESCAPE '\'` 大小写
    不敏感（SQLite 仅 ASCII 大小写折叠，非 ASCII 按原样匹配），`%`/`_`/`\` 在
    Rust 侧转义且全部绑定参数；`q` trim 后为空/全空白表示不搜索；非法/过长
    `limit`/`cursor`/`q` 返回 400 带对应 field，游标仅接受 `hex:hex` 形态，解码/
    空值/奇数长度/多余分隔符/超长均拒绝且不泄漏内部错误。
  - 共享 `AssetService` 仅抽出 `parse_asset_row`/`parse_network_row` 与
    `list_assets_page`，原 `list_assets`（索引重建/CLI）行为与返回顺序不变；CRUD、
    网段规范化/冲突校验与审计未改。
- **后端 `GET /api/v1/assets/{id}/profile`（读权限，按 id 或名称，id 优先）**：
  - 窗口参数：`days`（默认 30，1-180）或 `from`/`to`（RFC 3339，最多 180 天且
    绝对范围限 `1970-01-01T00:00:00Z`–`2100-01-01T00:00:00Z`），`days` 与
    `from`/`to` 互斥，非法 400（field=days/from/to）；响应含资产 `AssetView`、
    有效 `window`、`retention`、`alerts`、`events`。
  - `alerts` 只按名称精确匹配 ClickHouse `alerts.src_asset` / `alerts.dst_asset`
    （字段核对：0001 有 src_asset/dst_asset/asset_group，0002 有 criticality），
    资产组只用于响应与跳转，不把同组其他资产告警混入；方向计数中源/目标均为同一
    资产时两边各计一次（面板注明重叠口径）；返回总数、源/目标计数、按严重级别、
    按事件类型（最多 50 个）、Top 10 签名（签名/分类用 `argMax(..., ts)` 取最新
    文本，严重级别取最小数字）、Top 10 目标端口、Top 10 目标地址与最近 20 条告警
    （关键字段含 `alert_id` 字符串、五元组、签名/级别/动作/事件类型/富化资产字段）。
  - `events`：`flows`/`dns`/`tls`/`http` 表无资产列（只有 IP 五元组等），按资产
    网段做 IP 关联（`ipv6_range` 生成 `toIPv6(?)` 区间条件，`src_ip`/`dest_ip`
    命中任一组网段）；按 CIDR 排序、去重规范化区间、跳过无效网段（warn）后最多
    使用前 64 个有效网段并返回 `scope=asset_networks|asset_networks_truncated|
    no_asset_networks|no_valid_asset_networks`、`networks_used`、`truncated`；
    无网段/全部无效时直接零计数且不查事件表。每表返回 total/as_source/
    as_destination。`retention` 返回各表 TTL（alerts 180 天、flows 14 天、
    dns/tls/http 90 天），窗口超过保留期的数据不可查，面板与文档同步提示。
  - 所有 SQL 动态部分只有固定条件/占位符，用户值全部参数化；所有查询带窗口条件，
    Top/最近/事件类型列表带 LIMIT，按分组聚合查询无 LIMIT 但结果受窗口与有限
    分组约束；7 条告警聚合查询并发、4 条事件查询并发；事件查询用子查询把
    每个网段范围绑定只放一次（而不是 countIf+WHERE 重复四次），外层总预算
    `storage.clickhouse.operation_timeout_ms`（超时 503 `clickhouse is
    unavailable`），单查询 `timed` 沿用既有映射（网络错误 503 固定文案，其它服务端
    错误 500 仅日志）；资产不存在 404，参数校验在查询前完成。
- **告警筛选新增精确单值 `asset_name`（M3）**：`/alerts`、`/alerts/timeseries`、
  `/dashboard` 共用 `AlertFilters` 新增 `asset_name`（`parse_text_bounded` 最长
  1024 字节，不按逗号拆分），ClickHouse 谓词 `(src_asset = ? OR dst_asset = ?)`；
  保留既有 `asset` 逗号列表语义不变。前端 `filters.ts` 解析/序列化/校验/SSE 匹配/
  `AlertFilters` 输入框（精确资产名）与 OpenAPI/契约同步；画像跳转改用
  `asset_name`，资产名含逗号不再误拆。
- **前端 `/assets`（`web/src/routes/assets/+page.svelte`、
  `lib/components/assets/AssetProfilePanel.svelte`、`lib/assets/listParams.ts`、
  `lib/assets/profile.ts`、`api/client.ts`）**：
  - 列表接入搜索框、每页数量（20/50/100 或解析到的自定义 1-500）、上一页/下一页
    与 URL 同步（`q`/`limit`/`cursor`，`goto(..., {replaceState:true})` 与
    `$app/state` `$page.url.search` 回填；使用 `replaceState` 不产生历史条目，
    刷新/分享可恢复当前游标页，不承诺浏览器前进/后退保留分页状态；非法
    `limit`/`cursor`（前端按 `hex:hex` 预校验）或过长 `q` 进入中文“列表参数无效”
    错误态且不发请求，重置/搜索/改每页会清 `paramError` 并恢复；URL effect 在
    untrack 中读取状态且不预写 `lastSeenSearch`，只在外部 URL 变化时重建游标栈，
    goNext/goPrev 维护栈，避免异步 goto 竞态覆盖多页栈或发旧请求；刷新停留在
    当前游标页，上一页在刷新后回到第一页）。无 `total`，页面显示本页数量/页码/
    是否还有下一页；保留新增/编辑/删除/网段管理、只读/忙碌禁用与中文
    loading/empty/error。
  - 资产卡片“画像”展开 `AssetProfilePanel`：7/30/90/180 天切换（默认 30），调用
    profile 接口展示统计、分布条、Top 签名/端口/目标、事件统计（含口径与各表
    保留期提示）与最近告警（标注最多 20 条当前数量）；提供
    `/alerts?asset_name=<exact name>&from=<window.from>&to=<window.to>`、
    `asset_group=`（有分组时，文案注明按目标资产组可能含同组其他资产）与最近告警
    `alert_id` 深链（含 sensor_id/asset_name/窗口，复用 `/alerts` 现有筛选解析与
    deep link）。无新依赖、无 ECharts（简单 CSS 条），中文字段/标签复用现有
    `severityBadge`/`eventTypeLabel`/`protocolLabel`/`formatTimestamp`/
    `formatNumber`。
- **契约与测试**：
  - 更新 `ApiDoc`、`docs/openapi.json`、`web/src/lib/api/schema.ts`、
    `tests/api_surface.rs` ROUTES 表与 `api/mod.rs` 契约断言（profile 路径、分页/
    搜索参数、days 1-180、响应 schema/retention、next_cursor、ProfileRecentAlert.
    alert_id 字符串、`asset_name` 参数）。
  - 新增/更新 `crates/sentinel/tests/assets.rs`：SQLite 分页/搜索/标签逐元素/通配符
    转义/大小写/空 q/SQL 注入字面量/q/cursor 长度与格式 400/创建更新后分页一致；
    默认 50 条上限、UTF-8 名称分页；profile 401/404/参数 400（days 范围/互斥/
    from>=to/超 180 天/1970–2100 绝对范围）/不可达 ClickHouse 503 固定文案/id
    注入 404；`api/assets.rs` 6 项单测（游标 colon/Unicode/id 含冒号往返、非法与
    超长游标、窗口默认/边界、64 网段截断/去重/无效跳过/IPv6、事件范围）；
    `enrich/asset.rs` 单测（id 优先于同名 name、AssetPageRequest 默认 50）；
    `api/alerts.rs` 单测（asset_name 精确单值/空/超长）；`assets` ignored live 测试
    （独立库 `sentinel_ly_assets_test`，RAII drop guard）校验告警/事件聚合、保留期、
    Top 排序、窗口外与同组其他资产隔离、`/alerts?asset_name=web-1` 与画像一致、
    `asset_name=web%2Cdb` 逗号资产一致、按 id/仅 from 窗口/180 天、>64 网段截断、
    无效 CIDR+IPv6 网段与事件关联、无网段/无有效网段区分。
  - `sentinel-dev` 实测（复审修复后）：见本节末尾「复审修复验证」。
  - 临时 `sentinel serve` + Playwright 冒烟与提交的 `web/e2e/specs/assets.spec.ts`
    覆盖 M1 非法参数重置/搜索/改每页恢复、M2 limit=2 四页上下页/栈保持/无旧请求/
    刷新、M3 含逗号资产画像跳转 `asset_name` 实际过滤；输出见「复审修复验证」。
  - 已知边界：列表无 `total`；搜索按 SQLite `LIKE` ASCII 大小写折叠；profile 告警
    只按名称口径（改名/旧行不回溯）、事件按当前资产网段 IP 关联且最多 64 个有效
    网段；保留期不一致（alerts 180d、flows 14d、dns/tls/http 90d）由响应
    `retention` 与面板提示；profile 只返回 Top/最近列表，不返回全量事件行，无图表；
    面板只提供 7/30/90/180 天快捷窗口（后端已支持 `from`/`to`）；未做百万级资产/
    告警性能基准。
  - rebase 热点：未新增迁移；主要冲突可能在 `api/mod.rs`（路由/OpenAPI 列表）、
    `api/alerts.rs`/`api/dashboard.rs`（alert 筛选参数）、
    `web/src/lib/api/client.ts`、`schema.ts`、`docs/openapi.json`、
    `web/src/routes/assets/+page.svelte`、`web/src/routes/alerts/+page.svelte`、
    `web/src/lib/alerts/filters.ts`、`web/src/lib/assets/` 与文档末节；合并时保留
    main 的中文标签/北京时间和 shared `formatTimestamp`，重新生成契约与 schema
    并重跑前端/Rust 门禁。

### 切片 5 复审修复验证（M1–M3 + minors）

- **审查修复落点**：
  - M1：`/assets` 参数错误态现在由 `load(true)`/applyQuery/reset 清除 `paramError`，
    `manualRefresh` 在错误态禁用；搜索/改每页/重置都能从 `?limit=0` 或非法
    `?cursor=...` 恢复；前端预校验 `hex:hex` 游标与 2048 字节上限、`q` 256 字节
    上限，非法值直接进入 paramError（不再变成 loadError）。
  - M2：URL effect 内 `untrack` 读取/修改状态，`lastSeenSearch` 只在 effect 观察
    URL 时推进（不再预写）；`writeQueryToUrl` 不预写；分页栈只在 goNext/goPrev
    维护，外部 URL 导航才用单游标重建；`load(initial, active)` 使用显式 query
    传参，避免旧 URL 重跑或异步 goto 覆盖 3 页以上游标栈；`applyQuery` 统一清
    错误并只发一次列表请求。
  - M3：采用不破坏现有资产名的方案：`/alerts`、`/alerts/timeseries`、
    `/dashboard` 新增单值精确 `asset_name`（`parse_text_bounded` ≤1024 字节，
    不拆逗号，谓词 `(src_asset = ? OR dst_asset = ?)`）；原 `asset` 逗号列表
    保留不变。前端 `filters.ts`（类型/解析/序列化/校验/SSE 匹配/输入框）、
    `profile.ts` 跳转与 OpenAPI/契约同步；含逗号资产在 API live（`web,db`）与
    浏览器 E2E（`db-1,web-1`，逗号拆分会命中种子 db-1/web-1 告警）均覆盖一致
    筛选断言。
  - minors：m1 文档改为“查询带窗口条件、Top/最近/事件类型带 LIMIT、分组聚合无
    LIMIT 但结果有界”；m2 响应新增 `retention`（alerts 180d、flows 14d、
    dns/tls/http 90d）且面板/文档提示；m3 `q` ≤256 字节、`cursor` ≤2048 字节，
    profile 7 条告警聚合 `try_join!` 并发、4 条事件查询并发，事件查询改用子查询
    让网段范围绑定只出现一次，新增 64 网段/无效 CIDR/去重/IPv6 单测与 live 断言；
    m4 显式 `from`/`to` 限制在 1970-01-01T00:00:00Z..2100-01-01T00:00:00Z；m5 tags
    改为 `json_valid` + `json_each` 逐元素匹配并测试 `"`/`[`/`]` 不匹配全量；
    m6 前端 cursor 预校验；m7 游标改为 `hex(name):hex(id)`（id 含冒号安全），
    `AssetPageRequest::default().limit=50` 且 service 对 0 回落 50/上限 500；
    m8 `get_asset` 先按 id 再按 name 并补测试；m9 `argMax(signature, ts)`/
    `argMax(category, ts)`；m10/m11 文案修正（最近告警最多 20 条、无有效网段 vs
    未配置、方向重叠说明、资产组目标说明、reset 不声称前进/后退恢复），补齐
    >50 默认 limit、UTF-8 名称分页、重复网段去重、cursor field、live 截断/无效/
    IPv6/仅 from/按 id 与浏览器 3 页/非法参数重置测试。
- **验证结果（`sentinel-dev`）**：
  - 后端：`cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets
    -- -D warnings`、`cargo test -p sentinel --lib -- --skip
    backup::tests::force_cleanup_guard_rejects_dangerous_directories`（478 passed /
    2 ignored / 1 filtered）、`cargo test -p sentinel --test api_surface -- --skip
    reads_are_open_to_every_role_and_settings_are_admin_only`（9 passed / 1 ignored /
    1 filtered）、`cargo test -p sentinel --test assets`（3 passed / 1 ignored）、
    `assets --ignored` live（独立库 `sentinel_ly_assets_test`，guard drop，1 passed）、
    `cargo test -p sentinel --test alerts_filters --test dashboard --test
    consumer_enrich`（alerts_filters 1 passed / 1 ignored、dashboard 1 passed /
    1 ignored、consumer_enrich 2 passed）、`bash scripts/openapi-check.sh` 均通过。
  - 前端：`pnpm -C web lint`、`pnpm -C web check`（0 errors / 2 既有
    `AlertDrawer.svelte` 警告）、`pnpm -C web test`（38 文件 / 380 tests passed）、
    `pnpm -C web build` 通过。
  - 浏览器 E2E：`SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=<从
    测试服务器配置读取> pnpm -C web exec playwright test e2e/specs/assets.spec.ts`
    在真实临时 `sentinel serve` + 独立 ClickHouse 库（`sentinel_p3_e2e_*`，
    setup/teardown）通过：覆盖 `?limit=0`/`?cursor=bad` 重置与搜索/改每页恢复、
    `limit=2` 多页上下页/游标栈/刷新/无旧请求、含逗号资产 `db-1,web-1` 画像跳转
    `asset_name` 精确过滤（拆分会命中种子 db-1/web-1 告警，精确筛选为空）；
    assets spec 1 passed（8.7s）且全量 E2E 13 passed（33.4s），临时进程/库/目录
    已清理。
- **未覆盖/边界**：未做百万级资产/告警性能基准；profile 仍只返回 Top/最近与
  并发查询口径，不返回全量事件；E2E 新增了 assets 专用 spec，其他视口未单独跑
  浏览器冒烟；既有环境失败用例仍按约定跳过未改。

## 流影借鉴 6：抑制扩展到 IP/CIDR/端口/域名与生效时间窗

- **迁移（`migrations/sqlite/0007_suppressions_window.sql`）**：SQLite 不能原地
  修改 CHECK，重建 `suppressions` 表并复制全部旧行；`match_type` 检查扩展为
  `category`/`tag`/`mitre_tactic`/`signature`/`src_ip`/`dst_ip`/`cidr`/`port`/
  `domain`，新增 `weekday_mask INTEGER NOT NULL DEFAULT 127 CHECK(1..127)`
  （bit0=周一…bit6=周日）、可空 `start_minute`/`end_minute`（0..1439，
  `CHECK(start_minute BETWEEN 0 AND 1439)`、`CHECK(end_minute BETWEEN 0 AND 1439)`，
  表级 CHECK 要求两者同时为 NULL 或同时非 NULL）。旧行默认 `127`/NULL（每天/全天），
  保留 `reason`/`expires_at`/`created_by`（仍 `REFERENCES users(id) ON DELETE SET NULL`）
  /`created_at`/`updated_at` 与 `UNIQUE(match_type, match_value)`，重建
  `idx_suppressions_expires_at`；现有 14 张业务表不变。本分支迁移集合为
  `[1,2,3,4,6,7]`/6（`store/sqlite.rs`、`cli.rs` 断言同步）；rebase 合入 main 0005
  后应为 `[1,2,3,4,5,6,7]`/7。
- **API（`api/suppressions.rs`）**：`SuppressionItem` 新增必返 `weekdays`（1=周一…
  7=周日，排序去重，每天返回 `[1..7]`）、`start_time`/`end_time`（`HH:MM` 或
  null）；`SuppressionRequest` 新增可选 `weekdays`/`start_time`/`end_time`，旧请求
  省略新字段保持兼容。`weekdays` 省略/null/`[]` 均表示每天；越界 400
  `field=weekdays`。`start_time`/`end_time` 必须成对（缺一分别报对方字段 400），
  严格 `HH:MM`（00:00–23:59），相等报 400；`start > end` 表示跨午夜。校验/规范化
  统一走 `syslog::normalize_suppression_value`：`src_ip`/`dst_ip` 用
  `canonical_ip`（IPv4-mapped 折叠），`cidr` 用 `canonical_cidr`（掩主机位、裸 IP
  按 /32 或 /128），`port` 仅 ASCII 数字 0–65535 规范为十进制串，`domain` trim/
  lower/去一个尾点、≤253 字节、标签 ≤63 且仅 `[a-z0-9_-]`（不能首尾连字符）、拒绝
  通配符/空白/控制字符/空标签（IDN 用 punycode）；旧四类仅 trim 非空。`match_value`
  与规范化值冲突仍返回 409（唯一键保持 `(match_type, match_value)`，改时间窗需先删
  旧规则）。创建/删除审计改用 `audit_with_details`：记录 match_type/match_value/
  weekdays/start_time/end_time/timezone/has_expiry（删除记录同口径），不含 secret；
  RBAC/CSRF 沿用（analyst/admin 写、viewer 读、cookie 写需 CSRF），全部 SQL 参数化。
- **匹配与时间窗（`syslog.rs`、`server.rs`）**：`SuppressionFilter` 加载时查询
  `weekday_mask`/`start_minute`/`end_minute` 并保存解析后的 `Tz`；`server.rs` 以
  `config.rules.timezone` 调 `load_with_timezone`（`load` 默认 UTC；无效时区名回退
  UTC 并 warn，不阻止启动）。无效 `match_type`/IP/CIDR/端口/域名/掩码/不完整或越界
  时间窗行在加载时安全跳过；15 秒刷新与 settings 热重建沿用同一 filter。新增匹配：
  `src_ip`/`dst_ip` 精确比较规范化 IP（AlertRow 16 字节按 IPv4-mapped 折叠）；
  `cidr` 源或目标任一落入（预解析 IPv4/IPv6 掩码）；`port` 仅匹配 `dest_port`
  （0–65535，0 为缺失端口默认）；`domain` 仅从 `AlertRow.raw` 安全提取
  `dns.queries[].rrname`/旧形状 `dns.rrname`/`tls.sni`/`http.hostname` 并规范化后
  精确比较（不改告警入库语义/行结构，无域名字段不命中）。时间窗把 `alert.ts` 转配置时区取
  本地星期与分钟：无时段按 `weekday_mask`；`start<end` 为 `start <= minute < end`；
  `start>end` 时 `minute>=start` 用当天星期、`minute<end` 用前一天星期（跨午夜后
  半夜星期归属窗口开始日），`end` 不含；`expires_at` 仍按 UTC `<= now` 失效。
  **时区口径**：仅用配置 `rules.timezone`（`config.rs` 默认 `UTC`，不是服务器本地
  时区；未配置即 UTC；无效回退 UTC 并 warn）。抑制仍只作用于 syslog 外发路径：
  被抑制告警不入队不计 `syslog_dropped`，ClickHouse 入库/列表/驾驶舱/SSE 不变，
  列表不标记 suppressed。
- **前端（`AlertDrawer.svelte`、`alerts/actions.ts`、`client.ts`）**：抽屉抑制表单
  扩展 9 类下拉 + 按类型占位/提示（IP/CIDR/端口/域名）、周一…周日复选（全不选=
  每天）、起止 `type="time"`、时区与口径说明；创建成功刷新列表并重置时间窗/过期
  时间；列表展示类型、值、时间窗文案（`suppressionWindowText`/`suppressionWindowLabel`
  含跨午夜/开始日说明）、原因与过期时间。`actions.ts` 新增
  `normalizeSuppressionValue`（IP 复用 `normalizeIpAddress`、CIDR 复用
  `validateIpOrCidr`，端口/域名同后端规则）、星期与时间窗校验/构造/中文文案；
  `SuppressionMatchType` 扩为 9 类，`SuppressionInput` 加可选窗口字段；无新依赖。
  错误文案中文化：本地校验中文提示，后端 400/409/403 沿用 `suppressionErrorMessage`。
- **契约/测试/文档**：同步 `ApiDoc`/`docs/openapi.json`/`web/src/lib/api/schema.ts`/
  `api/mod.rs` 契约断言（无新增路由，`tests/api_surface.rs` ROUTES 不变）。新增
  `tests/suppressions.rs`（旧请求兼容/列表/409/审计 details、9 类规范化与非法 400
  field、时间窗校验/存储 mask 与 minute/返回规范值、RBAC/CSRF）；`syslog.rs` 单测
  覆盖全部字段/CIDR/IPv4/IPv6/域名 raw 提取、跨午夜/星期边界/Asia/Shanghai 时区/
  America/New_York 春跳与秋回 DST/过期、规范化边界、加载跳过无效行与 refresh 热更新；
  `store/sqlite.rs` 覆盖 0007 旧表升级保数据/FK `SET NULL`/约束/索引与全新迁移；
  `tests/syslog_sender.rs` 覆盖 domain+时区窗口过滤、未命中转发与 refresh 新规则。
  前端 Vitest 更新/新增 `actions.test.ts`/`requests.test.ts` 覆盖规范化/校验/
  请求构造/窗口文案/接口字段。同步 `ADMIN.md`/`USER.md`/`RUNBOOK.md`/
  `KNOWN_ISSUES.md`（§4.9 迁移集合与 rebase）/`CHANGELOG.md`/`web/README.md`。
- **验证结果（测试服务器，临时目录/独立库，未碰 `/var/lib/sentinel`/正式服务；
  初版与复审 minor 修复后复跑）**：
  `cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets --
  -D warnings` 通过；`cargo test -p sentinel --lib -- --skip
  backup::tests::force_cleanup_guard_rejects_dangerous_directories` 486 passed /
  2 ignored / 1 filtered（既有环境失败仍按约定跳过）；`tests/suppressions.rs` 5
  passed、`tests/syslog_sender.rs` 7 passed、`tests/api_surface.rs` 跳过既有环境
  失败用例后 9 passed / 1 ignored / 1 filtered、`tests/backup.rs` 17 passed /
  2 ignored；`bash scripts/openapi-check.sh` 为 `contract up to date`；`pnpm -C
  web lint`、`check`（0 errors / 2 既有 `AlertDrawer.svelte` 警告）、`test`（38
  文件 384 passed）、`build` 通过。复审 minor 还新增/通过：无效 `expires_at`
  跳过、0007 回滚事务测试与等值时间窗 DB 约束、前端 CIDR 规范化（含
  `10.1.2.3/16`/IPv4-mapped/裸 IP）单测、`weekdays` OpenAPI min/max 与
  `[256]`/`[-1]`/`1.5`/`"1"`/`null` 400 field、删除审计 details 字段、domain
  raw 解析缓存与旧 `dns.rrname` 形状、损坏存储行列表降级/可删除、删除 CSRF/
  角色测试。临时 `sentinel serve`（`/tmp/sentinel-sup-*.`，
  `require_auth=false`、独立 SQLite、临时目录、随后清理）curl 冒烟验证 5 类新规则
  创建/规范化返回、列表字段、SQLite `weekday_mask`/`start_minute`/`end_minute`
  与 `_sqlx_migrations` `[1,2,3,4,6,7]`、400 field（CIDR/域名/端口/IP/时间窗）、
  409 冲突、审计 details、DELETE 204/404，输出 `API_SMOKE_PASS`；同临时服务的
  Playwright Chromium（1440×900，告警读取路由 mock、抑制 API 走真实临时后端）
  在抽屉表单创建 CIDR（周一/周三 09:00–17:00）与域名（周五 22:00–06:00 跨午夜），
  验证本地中文端口校验、规范化值、列表时间窗文案与 API 列表，输出
  `UI_SMOKE_PASS`；未新增提交的浏览器 E2E spec。ClickHouse 入库不受影响由
  `clickhouse_writer` 既有 `live_alerts_are_forwarded_once`/`replayed_alerts_are_not_forwarded`
  等测试与仅向 syslog sender 注入 filter 的接线证明（未做真实 CH live 冒烟）。
- **复审 minor 修复（Saturn）**：`expires_at` 非法改为跳过该行并 warn（不当作永不
  过期）；0007 增加 `start_minute <> end_minute` 表级 CHECK 与显式事务 ROLLBACK
  保留旧表/旧行测试，迁移注释与文档要求必须经 `migrate`/sqlx 事务执行；前端
  `normalizeCidr` 与后端口径一致（掩主机位、IPv4-mapped 折叠、裸 IP 补 /32|/128）；
  OpenAPI `weekdays` items 声明 minimum=1/maximum=7，请求改收 JSON Value 后校验，
  `[256]`/`[-1]`/`1.5`/`"1"`/`null` 均 400 `field=weekdays`；删除审计 details 补
  `has_expiry`/`timezone`；`is_suppressed` 跨 domain 规则缓存 raw 域名解析；域名
  提取移除不存在的 `dns.query`、支持旧形状 `dns.rrname`；无效行加载写 warn；
  API 对损坏存储行降级显示（默认每天/全天）且仍可按 id 删除并有测试；启动加载
  SQLite 查询失败禁用过滤的边界写入 `KNOWN_ISSUES`；补删除 CSRF/角色测试。
- **已知边界 / rebase 热点**：域名仅能做 raw EVE 中存在的 DNS query/TLS SNI/HTTP
  Host 精确匹配（真实 Suricata alert 事件往往不带这些字段，命中为 0 属预期；不支持
  通配符/子域）；列表与 PCAP 仍只取前 50 条；时间窗按分钟粒度且忽略秒；有
  `UNIQUE(match_type, match_value)` 时同值不同时间窗不能共存；时间窗时区切换不是热
  配置（`rules.timezone` 修改需重启 `serve`，刷新循环沿用启动时区）；`start==end`
  由 API 拒绝而非表示全天。rebase 到含 0005 的 main 时保留 `0005_signature_labels.sql`
  与本片 0007，迁移断言改 `[1,2,3,4,5,6,7]`/7，重新生成 OpenAPI/schema 并重跑门禁；
  `api/mod.rs`、`syslog.rs`、`AlertDrawer.svelte`、`client.ts`、`schema.ts`、
  `docs/openapi.json` 与文档文末是主要冲突点，合并时保留 main 的中文标签/北京时间。

## 流影借鉴 7：PCAP 留存分级与全量 ring 配置化

- **模式与兼容（`config.rs`/`settings.rs`）**：`[pcap].mode = "alerts|all|off"`
  （`Option<PcapMode>`，缺失=旧配置由 `enabled`/`full_capture_ring` 映射；`Default`
  保留 `mode=None` 与 `enabled=true`/`full_capture_ring=false`，有效模式为 `alerts`）。解析优先级
  固定为「显式 `mode` 优先；否则 `enabled=false` → `off`、`full_capture_ring=true`
  → `all`、否则 `alerts`」。`PcapConfig::effective_mode()` 是唯一裁决入口；
  `pcap/mod.rs`、模板渲染、留存、sensor policy 都调用它。Settings 响应/补丁新增
  `pcap_mode`（有效值）与 `pcap_ring_file_bytes`/`pcap_ring_max_files`/
  `pcap_ring_budget_bytes`；旧 `pcap_enabled`/`pcap_full_capture_ring` 仍可读写并
  由后端同步到显式 mode（同请求含 `pcap_mode` 时 mode 优先；单独改旧字段会按旧
  映射更新 mode，有效 mode 无变化时不写 mode）。`pcap_mode` 非法返回 400 `field="pcap_mode"`；ring 预算非法由
  `Config::validate` 返回 400 `field="pcap.ring_budget_bytes"`（或对应 ring 字段）。
- **ring 预算与 Suricata 下限**：新增 `ring_file_bytes`（默认 128 MiB）、
  `ring_max_files`（默认 32，按 worker）、`ring_budget_bytes`（默认 8 GiB，等于
  128 MiB×32×2 worker）。校验 `ring_file_bytes >= 4194304`（在 `sentinel-dev`
  用真实 `suricata 8.0.8 -T` 发现 `pcap-log.limit` 下限为 4194304 字节，1 MiB
  会报 `limit less than allowed minimum of 4194304 bytes`）、`ring_max_files > 0`、
  `ring_budget_bytes > 0`、`ring_file_bytes * ring_max_files <= ring_budget_bytes`；
  `per_flow_max_bytes <= max_bytes` 等既有校验保留。`ring_budget_bytes` 是 Sentinel
  留存预算，与 Suricata 按 worker 的总上限不强制绑定。
- **模板（`cli.rs`+`deploy/suricata/*.tmpl`）**：两份模板把硬编码 pcap-log 块换成
  `{{pcap_log_block}}`；`{{ring_dir}}` 用 `config.pcap_ring_dir()`（`pcap.ring_dir`
  优先，否则 `capture.ring_dir`），`limit` 按原始字节数渲染，`max-files` 来自配置。
  `alerts` 生成含 `conditional: alerts` 的块；`all` 去掉 conditional；`off` 返回空
  字符串（YAML 不含 `pcap-log` 输出块）。`settings apply` 的
  `retention-policy.json` 增加 `mode`、`effective_ring_dir`、`ring_cleanup_enabled`、
  ring 预算字段，`enabled` 改为 `effective_mode != off`。在 `sentinel-dev` 用临时
  配置/临时规则/临时日志目录跑 `suricata -T`，AF_PACKET 与 AF_XDP 两种模板 ×
  三种模式共 6 组全部 OK（alerts/all/off 的 pcap-log/conditional/limit/max-files
  渲染字符串与 `suricata -T` 结果均吻合；off 无 pcap-log 块）。
- **留存分级（`pcap/retention.rs`）**：flows 留存规则不变（年龄/`max_bytes`/水位，
  删 `*.pcap.zst` 并同步删 `pcap` 行别名）。ring 清理仅在 `mode=all`：60s 留存周期
  在 flows 留存后清理 `ring_dir` 顶层普通 `*.pcap`（不递归、不跟随 symlink），按
  `retention_days`/`ring_budget_bytes`/磁盘水位最旧优先；**不写/不删 `pcap` 表行**
  （ring 文件不被提取逻辑索引）。保护策略：每 worker 最新文件（从
  `sentinel-alert-<worker>-<ts>.pcap` 解析 worker）、全局最新文件与 mtime 在
  `RING_ACTIVE_GRACE=120s` 内的文件永不删除；受保护文件导致占用短时高于预算时只
  debug 记录。ring 目录缺失视为空；读取失败（权限/非目录）计 ring `read_failures`
  与 `retention_failures` 并 warn，不影响 flows 留存；`alerts` 不做 ring 清理
  （依赖 Suricata `max-files` 轮转），`off` 时留存整轮跳过且 `PcapService::start`
  不启动任何 PCAP 任务（`alerts` 仍提取+flows 留存，`all` 额外 ring 清理）。
  `PcapMetrics`/`PcapSnapshot` 新增 `retention_ring_deleted_files/bytes`。
- **可观测性**：`/api/v1/sensor` 新增必返 `pcap_policy`（即使 `pcap=null`）：
  `mode`、`retention_days`、`disk_high_watermark`、`per_flow_max_bytes`、提取窗口、
  `flows_dir`/`flows_bytes`/`flows_files`/`flows_max_bytes`、`ring_dir`/`ring_bytes`/
  `ring_files`/`ring_budget_bytes`/`ring_file_bytes`/`ring_max_files`/
  `ring_cleanup_enabled`。占用在请求时用 `spawn_blocking` 扫描（flows 同 retention
  收集规则 depth≤4 `*.pcap.zst`，ring 顶层 `*.pcap`），缺失/不可读返回 0。
  `PcapStatus` 同步新增 ring 删除计数。`/settings` PCAP 分组按钮改为模式下拉 +
  ring 预算字段（旧 enable/full 开关从表单移除但 API 保留兼容）；本地校验
  `ring_file_bytes >= 4194304` 与 `file*max <= budget`（错误中文化并映射到字段）；
  `/sensor` 展示 `pcap_policy` 区块与占用进度条。
- **热改/重启**：`pcap.ring_budget_bytes` 与既有 `retention_days`/`max_bytes`/
  `disk_high_watermark`/`per_flow_max_bytes`/提取窗口一样属于 hot（
  `PcapRuntimeSettings::update` 更新 retention）；`pcap.mode`、`ring_file_bytes`、
  `ring_max_files`、`ring_dir`、`flows_dir` 等非 hot，apply 后进 `needs_restart`；
  `mode` 还决定启动时是否挂 ring 清理，运行中改 mode 必须重启 `serve` 并让 Suricata
  加载新渲染 YAML。`pcap_policy` 报告运行中策略（`mode`/`ring_cleanup_enabled`/
  目录/占用按启动时非 hot 与热更新锁），另返回 `configured_mode`/`restart_required`；
  非 hot 变更在重启前不改变运行中值，`needs_restart` 会列出。
- **契约/测试/文档**：同步 OpenAPI（`SensorResponse.pcap_policy`/`PcapPolicyStatus`/
  `PcapStatus` 新字段、`SettingsPatch/SettingsResponse` 新字段）、
  `web/src/lib/api/schema.ts` 与 `api/mod.rs` 契约断言；新增/扩展 Config 模式与预算
  单测、CLI 模板三模式/旧字段映射单测、retention ring 全边界单测（alerts/off 跳过、
  预算最旧优先、每 worker 最新/120s 活跃保护、年龄、水位、缺失/非目录/权限失败不
  影响 flows、所有模式同时清理且 ring 不删 pcap 行）、settings PATCH 校验/旧字段
  映射/模板与 retention-policy 渲染/热键测试、sensor `pcap_policy` 占用测试、前端
  model/format Vitest；更新 `ADMIN/USER/RUNBOOK/KNOWN_ISSUES/CHANGELOG/web/README/
  deploy/suricata/README` 与 example 配置。
- **验证结果（`sentinel-dev`，临时目录/独立临时服务，未碰 `/var/lib/sentinel`
  或正式服务）**：
  - `cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets --
    -D warnings` 通过；`cargo test -p sentinel -- --skip
    backup::tests::force_cleanup_guard_rejects_dangerous_directories --skip
    reads_are_open_to_every_role_and_settings_are_admin_only` 全部通过（lib 495
    passed/2 ignored/1 filtered；各集成测试合计通过，既有环境失败按约定跳过）；
    `bash scripts/openapi-check.sh` 为 `contract up to date`。
  - `suricata -T`（Suricata 8.0.8）对两张模板 × 三模式共 6 组：alerts/all/off 的
    AF_PACKET/AF_XDP 全部 OK，alerts 含 `conditional: alerts`，all 无 conditional，
    off 无 `pcap-log`；`limit: 8388608`/`max-files: 4` 渲染核对通过。
  - 临时 `sentinel serve`（`/tmp/sentinel-pcap-smoke.*`、`require_auth=false`、独立
    SQLite、闭合 CH URL、临时 flows/ring，随后清理）curl 冒烟：GET settings 新字段、
    PATCH 非法 mode/预算 400 field（`pcap_mode`/`pcap.ring_budget_bytes`）、PATCH
    mode=all+ring 预算、apply 生成 suricata.yaml（无 conditional、limit 8388608、
    max-files 4）与 retention-policy.json（mode all/cleanup true）、GET sensor
    `pcap_policy` 占用（flows 13B/1、ring 29B/1）与预算/水位、`/settings`/`/sensor`
    HTTP 200，输出 `API_UI_HTTP_SMOKE_PASS`。
  - 同临时服务的 Playwright Chromium（1440×900）：`/sensor` 显示 PCAP 模式/预算/
    占用区块；`/settings` PCAP 分组模式下拉选 all + ring 字段保存草稿（PATCH 200，
    GET 验证持久化），非法 ring 预算被本地校验拦截并显示中文字段错误，输出
    `UI_SENSOR_POLICY_OK`/`UI_SETTINGS_SAVE_OK`/`UI_SETTINGS_LOCAL_ERROR_OK`/
    `PLAYWRIGHT_UI_SMOKE_PASS`；未提交新 E2E spec。
  - 前端：`pnpm -C web lint`、`check`（0 errors，仅既有 `AlertDrawer.svelte` 2
    警告）、`test`（38 文件/386 tests passed）、`build` 通过。
- **未验证项 / rebase 热点**：真实 SPAN 环境不可用，`mode=all` 在真实双向镜像/
  线速下的磁盘写放大、I/O 抖动、ring 轮转与丢包/性能影响未验证（见
  `KNOWN_ISSUES.md` §6.3）；ring 活跃保护依赖文件名与 mtime 启发式，极端并发总有
  窗口但已通过每 worker 最新+120s 宽限降低风险。rebase 到含 0005 的 main 时保留
  0005/labels/中文/北京时间，重新生成 OpenAPI/schema 并重跑门禁；主要冲突点：
  `config.rs`（PcapConfig 字段/校验/example test）、`settings.rs`
  （SettingsPatch/changed_keys/retention-policy）、`api/system.rs`（SensorResponse/
  PcapStatus）、`api/settings.rs`、`deploy/suricata/*.tmpl`、`web/src/lib/settings/
  model.ts`、`web/src/routes/sensor/+page.svelte`、`docs/openapi.json`/
  `schema.ts` 与文档文末。
### 流影切片 7 复审修复（Saturn major + minor）

- **运行中 PCAP 策略（major）**：`PcapRuntimeSettings` 启动时固定 `mode`/
  `ring_dir`/`flows_dir`/`ring_file_bytes`/`ring_max_files`，热字段仍由
  extract/retention 锁更新；`running_policy()` 生成运行中快照，`SettingsRuntime::
  running_pcap_policy()` 在未挂 PCAP 服务（mode=off）时回退启动配置。
  `/api/v1/sensor` 的 `pcap_policy.mode`/`ring_cleanup_enabled`/目录与占用/预算
  均来自运行中快照（flows 占用读取运行中 flows_dir），额外返回
  `configured_mode` 与 `restart_required`（比较 mode、解析后 ring/flows 目录、
  ring_file_bytes/max_files 与 applied 配置）；非 hot 变更 apply 后未重启时
  `restart_required=true`，重启后一致。`/sensor` 页面与 RUNBOOK 已按此更新，消除
  原先不可能出现的 `mode=all && ring_cleanup_enabled=false` 条件。配置/热键错误
  映射补充：ring 乘积校验在 PATCH 仅改动单个 ring 字段时把 400 field 归因到该
  字段（多字段改动保留 `pcap.ring_budget_bytes`），前端本地校验按实际改动字段
  归因并删除对应 patch 字段，多字段同时提示。
- **留存健壮性**：`run_once` 拆分 flows/ring 清理，flows 读取失败计 `read_failures`
  并继续 `mode=all` ring 清理；ring 根目录先拒绝 `flows_dir` 同路径、
  `file_name()==None`（含 `/`）、`symlink_metadata` symlink/非目录；条目 symlink/
  子目录/非 `.pcap` 跳过；flows 与 ring 水位投影均先扣除年龄/预算已选文件避免多删
  （`projected_after_selected` + 纯函数 `plan_ring_deletions` 单测）；`remove_file`
  失败与读取失败均计 `retention_failures`（flows/ring 一致）。
- **配置/PATCH 语义**：`PcapConfig::default().mode = None`（TOML 缺失 mode 与空
  `[pcap]` 段一致，roundtrip 保持 None；旧字段映射 alerts）；示例配置把
  `mode = "alerts"` 作为注释示例。显式 `pcap_mode` 与冲突的 `pcap_enabled`/
  `pcap_full_capture_ring` 同 PATCH 返回 400 `field=pcap_mode`（一致组合允许）；
  旧字段修改仅在实际有效 mode 变化时写 `mode`，无变化不触发 `needs_restart`；
  `changed_keys` 以 `effective_mode()` 比较 `pcap.mode`；legacy `enabled=false`
  优先于 `full_capture_ring=true`；TOML 冲突仍显式 mode 优先。配置校验拒绝
  `pcap.ring_dir == "/"` 与 `ring_dir == flows_dir`（清理前再防一层）。
- **磁盘采样与缓存**：`observe::collect_disk_targets` 纳入解析后的 ring 目录并按
  文件系统去重（测试由 2 路径更新为 3 路径）；`/sensor` 占用扫描加 5 秒 TTL 缓存
  （进程内按目录路径键，单测覆盖命中/过期/键不匹配），KNOWN_ISSUES 记录多进程
  不共享与首次慢盘扫描边界。
- **文档/测试**：修正 ADMIN 2.x 编号（新章节移至 2.6，保留 2.3/2.4/2.5 原编号）、
  USER 中 `pcap.enabled=true` 旧描述、RUNBOOK 不可能条件、suricata README
  `--ring-dir` 说明与 config.rs/server.rs 旧注释；sensor_status fixture 预算改为
  合法值并补 `mode=off`/`pcap=null` 测试；settings 集成测试补运行中/重启/冲突/
  无操作旧字段/off retention-policy/ring field 归因；retention 单测补 flows 读取
  与删除失败、半开+水位、symlink/根/重叠/条目过滤；前端 model/format 单测补归因
  与重启提示。

## 前端方向 A「信号带」视觉重构（已完成切片）

- **视觉体系**：`web/src/app.css` 用 Tailwind v4 `@theme` 定义冷白画布/表面、墨色层级（ink–ink-4）、深青蓝主色、严重级别与语义色、Triage 状态点色与等宽字体；`@layer components` 提供 `.panel`/`.panel-sunken`/`.field-label`/`.input`/`.btn`（primary/secondary/ghost/danger + sm/md）/`.badge`/`.num`/`.tab`/`.dialog-backdrop`/`.dialog-panel` 语义类。全局 `:focus-visible` 收回 `@layer base`，输入框只显示 ring。
- **页面与组件**：AppShell、9 个路由（告警、驾驶舱、流量、事件、规则、资产、设置、传感器、登录）与约 20 个组件按方向 A 统一样式；旧调色板（`slate/sky/red/amber/emerald/rose/orange`）、`shadow-sm`、`rounded-lg`、`text-[10px]` 清理；告警页新增「Triage 概览」读数条（按当前已加载列表派生）、协议描边小标签与 sticky 批量处置条在列表之后；`AlertDrawer` 是贴右侧面板并带 `aria-modal`/Esc 关闭，并未使用 `.dialog-*`；7 处 `role="alertdialog"`（设置/资产/规则回滚确认与用户管理确认框）统一 `.dialog-backdrop`/`.dialog-panel` 外观并补 `aria-modal`、初始焦点、Esc 取消与焦点归还，新增 `web/src/lib/ui/dialog.ts`（Esc 处理忽略输入法组合态与已 `defaultPrevented` 事件）；`derivePresetHours` 纯函数移入 `web/src/lib/alerts/triage.ts`（仅 `to` 为空且偏差在 ±2 分钟内时匹配预设）并在 `web/src/lib/alerts/triage.test.ts` 补用例；`dashboard/format.ts` 复用 `alerts/format.ts` 的 `TRIAGE_STATUS_COLORS`；3 处单测断言（`alerts/chart.test.ts`、`dashboard/format.test.ts`、`rules/effectiveness.test.ts`）同步新色值/类名。
- **验证结果**：最终本地 `pnpm lint`、`pnpm check`（0 errors / 2 既有 `AlertDrawer.svelte` warnings）、`pnpm test`（39 files / 437 tests passed）、`pnpm build` 通过；`sentinel-dev` 最终门禁（`web/openapi/replay/clickhouse/e2e/embed`）通过，E2E 15 passed，临时测试库与运行目录清理完成；`geoip` 阶段 SKIP（未设置 `SENTINEL_GEOIP_TEST_DIR`，环境无 `.mmdb` fixture）；`rust` 阶段本次未重跑——首轮仅 `backup` 测试因 sentinel-dev `/var/lib/sentinel` 权限既有环境问题失败，`fmt`/`clippy` 通过；多视口（720–1920）截图无横向溢出，sticky 批量处置条与对话框焦点实测通过。
- **已知偏差 / 未做项**：时间预设按钮仍使用 `aria-pressed` 单选语义（非完整 tab/radiogroup）；误报读数（`falsePositive`）未在 Triage 读数条展示；模态焦点为最小实现（初始焦点/Esc/焦点归还，未完整做 focus trap）；新增 triage 读数条与新确认框无 E2E 断言；`flows/events/login` 不在 `responsive.spec.ts` 溢出矩阵（仅手测 720 宽）。

## WebUI 管理员服务控制（部署/打包/文档切片）

- **通道边界**：`sentinel.service` 保持 `NoNewPrivileges=yes`、空
  `CapabilityBoundingSet`、`ProtectSystem=strict`，不安装 sudoers。WebUI 管理员
  重启/重载动作由 `sentinel-control.socket` + socket 激活的
  `sentinel-control@.service`（独立 root 单元、不在 sentinel cgroup）执行；
  socket 为 `/run/sentinel-control/control.sock`（`Accept=yes`，
  `MaxConnections=8`、`MaxConnectionsPerSource=2`、`TriggerLimitIntervalSec=10`、
  `TriggerLimitBurst=20`、`SocketUser=sentinel`、`SocketGroup=sentinel-capture`、
  `SocketMode=0600`、`DirectoryMode=0755`、`RemoveOnStop=yes`，仅 `sentinel` 可连）。
  模板单元 `StandardInput/Output=socket`、`StandardError=journal`、`Type=oneshot`、
  `TimeoutStartSec=1800`，最小加固（`NoNewPrivileges=yes`、`ProtectSystem=strict`、
  `ProtectHome=yes`、`PrivateTmp=yes`、`PrivateDevices=yes`、内核/控制组保护、
  `RestrictSUIDSGID=yes`）。`ReadWritePaths=-/var/lib/sentinel` 让整棵
  `/var/lib/sentinel` 在 `ProtectSystem=strict` 下对 helper 可写（不是只放行单个
  锁目录；helper 实际只写其中 `upgrade` 状态/锁文件）；`systemctl` 走
  `/run/systemd`/D-Bus AF_UNIX。
- **helper 协议**：Python 3 脚本 `scripts/service-control-helper.py`（安装为
  `<prefix>/lib/sentinel/scripts/service-control-helper.py`，`root:root` `0755`；
  安装脚本按 `--prefix` 重写模板 `ExecStart` 并保留单 `ExecStart` 严格断言）。
  固定 `PATH`、拒绝参数、不 eval/不拼接输入；首行读取 5 秒超时，stdin 一行精确
  匹配；错误输出用 `str.isprintable` 把非打印字符替换为空格、strip 并截断约 300
  字符后输出 `error ...`，journal 日志同样净化（无控制字符/ANSI）：
  1. `guard-upgrade`：在 `SENTINEL_CONTROL_UPGRADE_LOCK` 覆盖或默认
     `/var/lib/sentinel/upgrade/.upgrade-rollback.lock` 上获取共享锁。状态目录从
     `/` 逐级 `openat(O_DIRECTORY|O_NOFOLLOW)`，缺 `upgrade` 时 `mkdir(..., dir_fd,
     0700)`；最终目录 `fstat` 校验是目录、属主 == 当前 euid（生产 root）、无
     group/other 写，已存在组/其他可写直接拒绝（不按路径 chmod）。锁文件用
     `os.open(..., O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600, dir_fd=...)`，`fstat`
     校验普通文件且属主 == euid，必要时对 fd `fchmod(0600)`；`fcntl.flock(LOCK_EX|
     LOCK_NB)`。成功回 `ok` 并等待下一行（上限 300 秒）：收到 `release` 时先关闭
     锁 fd（释放 flock）再回 `ok` 退出 0；stdin EOF 直接退出 0 释放锁；超时/其他
     输入非零退出。被占用回 `busy`；其它错误回 `error ...`。测试覆盖变量仅在
     `SENTINEL_CONTROL_TESTING=1` 时读取：`SENTINEL_CONTROL_UPGRADE_LOCK` 定向锁
     路径、`SENTINEL_CONTROL_TEST_PATH` 前置假 `systemctl`；systemd 单元不设置这些
     变量，生产固定使用默认锁路径、固定 `PATH` 与真实 `systemctl`。
  2. `restart-sentinel`：尝试同锁（占用回 `busy`），成功先回 `ok`，等待客户端
     `commit` 行：收到 `commit` 立即回第二个 `ok` 并 flush、重定向 stdout，再
     `time.sleep(2)` 执行固定 `systemctl restart sentinel.service`；EOF 或 5 秒
     超时兜底时无第二个 `ok`，直接等待 2 秒后执行重启。结果（含 systemctl 输出
     净化后）写 stderr/journal，按 systemctl 状态退出。后端在第二个 `ok` 后才返回
     HTTP 202 并启动 120 秒 watchdog。
  3. `reload-suricata`：尝试同锁，执行固定 `systemctl reload suricata.service`；
     成功回 `ok`，失败回净化后的单行 `error ...`。
  4. 其他输入回 `error unknown request` 非零退出；带参数回 `error unexpected
     arguments`。
- **打包/安装/卸载**：`package.sh` 将两个 unit 放到 `lib/systemd/system/`、
  helper 放到 `share/sentinel/scripts/`；`verify-package.sh` 检查必需文件/权限/
  关键字段与 `systemd-analyze verify`（临时改写 ExecStart 指向包内二进制与 helper）；
  `install.sh` 校验并安装（`--destdir --systemd` 只暂存、绝不调用宿主 systemctl；
  `--no-systemd` 不装 unit 但仍装 helper 脚本；live systemd `daemon-reload` 后
  `enable sentinel.service` 与 `sentinel-control.socket`，未 `--no-start` 时先
  启动/重启 socket 轮询 active 再处理 sentinel.service；`--no-start` 只 enable 并
  在摘要提示手动 `systemctl start sentinel-control.socket sentinel.service`）。
  install 同时创建 `/var/lib/sentinel/upgrade` `root:root 0700`。`uninstall.sh`
  live 模式先 disable/stop `sentinel-control.socket` 再停 sentinel，移除两个 unit
  与 helper 目录并 `daemon-reload`；`--destdir` 隔离不变。
- **升级/回滚**：`upgrade.sh`/`rollback.sh` 仍只替换二进制，不自动安装新 unit/
  helper；`UPGRADE.md` §10 文档化用新交付包 `install.sh --from ... --no-start
  --no-admin` 补齐后手动启动 socket。未安装时 WebUI 控制接口明确 503（降级），
  不影响手动 systemctl。helper 与升级/回滚共用同一把 `flock`，互斥时 WebUI 返回
  409、升级/回滚立即非零退出。
- **后端实现**：`crates/sentinel/src/service_control.rs` 管进程内服务控制注册表与
  helper 客户端（同一时刻只允许一个操作；操作状态机 `running`/`succeeded`/
  `failed`，进程内保留最近 64 条操作并在进程重启后丢失；冷却默认 reload 5s、
  restart 失败 10s；restart watchdog 120s；审计动作 `system.restart_sentinel` /
  `system.reload_suricata`）；`crates/sentinel/src/api/system_control.rs` 提供仅
  admin 的 `POST /api/v1/system/restart`、`POST /api/v1/system/suricata/reload`、
  `GET /api/v1/system/operations/{id}`，受理返回 202 与 `Location`/`Retry-After`。
  restart 在 helper 回第二个 `ok` 后才返回 202 并启动 watchdog；reload 优先走
  Suricata 命令 socket（`ruleset-reload-rules`），命令 socket 不可达才回退 helper
  `reload-suricata`，且与规则任务/规则更新通过 `RulesLock` 与规则任务槽互相协调
  （冲突 409）；helper 错误映射 409/503/429。契约同步 `docs/openapi.json` 与
  `web/src/lib/api/schema.ts`。测试：`crates/sentinel/tests/system_control.rs`（15
  个 tokio 集成测试，覆盖三端点、规则锁/任务冲突、冷却、watchdog、审计、helper
  fallback 等）与 `service_control.rs` 内 12 个 lib 测试。
- **前端实现**：`web/src/lib/api/client.ts` 增加 `restartSentinel` /
  `reloadSuricataRules` / `getServiceOperation` / `probeHealth` 请求封装；
  `web/src/lib/system/control.ts` 负责重启健康轮询（默认 150s 超时、最小等待 2s、
  uptime 判定/degraded 处理）与操作轮询（200s 上限、2000ms 间隔、AbortSignal
  取消与单次请求超时）；`web/src/lib/components/settings/ServiceControlPanel.svelte`
  在 `/settings` 页提供仅管理员可见的重启/重载按钮、确认对话框、busy 状态与取消
  （经 `onBusyChange` 冻结同页写操作），并处理 409/429/503 中文提示；卸载/销毁时
  abort 在途请求。测试覆盖 `web/src/lib/api/system.test.ts`（端点/CSRF/错误信封）、
  `web/src/lib/system/control.test.ts`（轮询、超时、取消、AbortSignal、消息映射）
  与 `web/e2e/specs/service-control.spec.ts`（管理员打开并取消对话框、viewer 不可见；
  E2E 只打开/取消且用 route abort 护栏阻止请求真实控制端点）。
- **已知缺口/剩余风险**：`FailureAudit` 析构路径与 `rule_task_running` 分支缺少
  专门测试；helper `commit` 等待上限 5 秒与较慢审计写入存在时序风险（审计超过约
  5 秒时 helper 会按超时兜底重启而后端仍在等第二个 `ok`）；重启 watchdog 在服务
  正常退出时依赖任务 Drop 兜底，理论上仍有极窄的误记/竞态风险；开放模式
  `require_auth=false` 下匿名 admin 同样可触发服务控制，这是与既有设置/用户管理
  写操作一致的显式降级，生产必须保持认证开启；前端仍无 DOM 组件级单元测试
  （依赖 Vitest 纯函数测试与 Playwright E2E）。
- **限制/未做**：重启会中断 HTTP/SSE 并清空进程内限速/任务/操作状态；Suricata
  规则重载不中断抓包且不重新读取 Suricata 主配置；`suricata.config_path` 默认未
  指向实际部署的 `/etc/suricata/sentinel-suricata.yaml` 的历史问题本次不解决。
  后端与 helper 的最终协议为：`guard-upgrade` 收到 `release` 先释放锁再回第二个
  `ok`（EOF 也释放）；`restart-sentinel` 收到 `commit` 后立即回第二个 `ok`
  再延迟 2 秒重启，EOF/5 秒超时兜底无第二个 `ok`；后端在第二个 `ok` 后返回 HTTP
  202 并启动 120 秒 watchdog。真实 root systemd 主机的 socket
  激活/0600 权限/helper 加固下 systemctl 调用与完整升级演练未在测试环境实测
  （测试环境无 root/不碰系统服务）；隔离测试覆盖 helper 协议（含 release ack
  后立即重新获取锁、commit 前不重启、commit 后立即收到第二个 `ok` 且 2 秒后才
  调用 systemctl、无控制字符错误）、openat/fstat 状态目录安全与 staging 安装/卸载。

## 前端方向 B「SENTINEL / 监听栅格」阶段 2（2026-12-19，分支 `ui-scifi`）

- **分支/基线/提交**：分支 `ui-scifi`，基于 `origin/main` `b43d974`（已含
  PR #13 管理员服务控制 `ServiceControlPanel`）。提交按序：`bd726e0`
  docs(design) 新增设计文档与静态草图；`a9e4cde` S0 token/外壳/登录；`8ca16e8`
  S1 告警/抽屉；`04a6f59` S2 驾驶舱/flows/events；`325d3e5` S3 资产/传感器；
  `aeaac31` S4a 规则；`a7a9fcf` S4b 设置/ServiceControlPanel；`4b71121`
  审查修复（设置 tab 焦点/规则源 `role=list`/时序副标题/文档同步）。本次追加
  `CONTEXT.md` 的提交单独记录。
- **设计依据与新品牌**：`web/DESIGN_SCIFI.md` 为设计依据；静态草图
  `web/design-preview/scifi-console.html` 按用户要求保留在分支与 PR 中。新品牌
  `SENTINEL` / `被动网络 IDS · 监听台`，登录页同品牌，页面 `<title>` 不变。
- **实施范围**：S0–S4b 覆盖全部 9 个页面（告警、驾驶舱、流量、事件、规则、
  资产、传感器、设置、登录）与 `AppShell`/登录/`AlertDrawer`/驾驶舱/flows/
  events/rules/assets/sensor/settings/`ServiceControlPanel`；建立新设计 token、
  零圆角、近黑顶栏、蓝字标签页、终端块范围、图表 10 色与工具提示；同步 6 处
  单测（`alerts/chart`、`alerts/format`、`assets/model`、`dashboard/charts`、
  `dashboard/format`、`rules/effectiveness`）。PR #13 的
  `ServiceControlPanel.svelte` 仅改样式 class，功能/选择器/弹窗保留；
  `web/e2e/**` 未改。
- **验证结果（本地 + `sentinel-dev` 隔离目录）**：
  - 每片本地 `pnpm --pm-on-fail=ignore lint/check/test/build` 通过；最终
    `pnpm test` 41 文件 / 485 测试通过；`svelte-check` 0 errors / 2 个既有
    `AlertDrawer.svelte:94,131` `state_referenced_locally` 警告；build 通过
    （既有大 chunk 提示）。
  - 远端 `sentinel-dev` 隔离目录 `/home/debian/work/sentinel-ui-scifi`
    （REMOTE_DIR 独立，rsync 自本 worktree）：`rust` 阶段 `cargo fmt --check`
    通过、`cargo clippy -- -D warnings` 通过；`cargo test` 533 passed / 1 failed /
    2 ignored，唯一失败为既有环境问题
    `backup::tests::force_cleanup_guard_rejects_dangerous_directories`
    （`/var/lib/sentinel` 权限，见 `CONTEXT.md:2100`、`CONTEXT.md:3181` 既有
    记录，非本次改动）。
  - 其余阶段最终全部通过：`web`（lint/svelte-check/test 41 文件 485 测试）、
    `openapi`、`replay`、`clickhouse`（6 passed；首轮因共享 ClickHouse 并发出现
    2 个锁时序 flaky，重跑 6/6 通过）、`e2e`（17 passed，1.8m）、`embed`
    （release 内嵌 WebUI 校验通过）；`geoip` SKIP（未设
    `SENTINEL_GEOIP_TEST_DIR`）。
  - 真实页面截图/响应式：用真实构建 + e2e 隔离服务（临时 spec，随后清理）截
    17 张图到 `/tmp/opencode/scifi-real/`（alerts/drawer/drawer-eve/dashboard/
    flows/events/rules/assets/sensor/settings/settings-transfer/login
    1440×1000，alerts/dashboard/flows/events/login 720×900）；5 视口
    （1920/1440/1366/1080/720）× 9 页（含 flows/events/login）= 45 项横向溢出
    检查全部 `scrollWidth == innerWidth`、0 失败；抽样圆角 0px（仅状态 LED
    圆点例外）；控制台仅登录前 `/api/v1/auth/me` 401 资源日志，无 pageerror/
    无 404；截图目视中文正常、无重叠、无旧蓝主色、顶栏与终端块样式正确。
- **审查**：两个独立 Saturn 三轨审查。安全/正确性结论通过（无 Blocker/Major）；
  标准/视觉结论无 Blocker、3 个 Major 已修：`/alerts` 默认时间预设与文档不一致
  （决策保留空筛选以守住 URL/重置 E2E，已在 `DESIGN_SCIFI.md` 记为偏差）、
  设置页 tablist `overflow-x-auto` 裁焦点环（已移除）、CONTEXT/DESIGN_SCIFI
  未同步（已更新）；另补 `role="list"`、TOML 输入焦点、时序副标题、去中文
  `tracking-widest` 等小项。修后 `4b71121` 已复测本地与远端门禁。
- **已知缺口/偏差**：`/alerts` 初始 from/to 为空（全保留期），告警时序默认独立
  7 天；`AlertDrawer` 无初始焦点移入/关闭归还（既有）；events 页无
  `role=tabpanel`/aria-controls（既有）；`AssetNetworks` 为行内确认按钮组而非
  alertdialog；筛选激活 chip 使用 `border-primary-line` 而非 `border-primary`；
  数字列右对齐未覆盖 alerts count / flows 字节包列；新视觉状态
  （indeterminate、版本选中高亮）无 DOM 单测；草图 HTML 随分支保留（用户要求）。
- **后续 rebase**：`rule-sources-v2` 合入 main 时本分支需 rebase，冲突热点
  `SettingsForm.svelte` 规则源区块与 `RuleSourcesPanel.svelte`；只重放样式，保留
  对方 `needs_auth_key` 徽标/提示、新默认源、Auth-Key write-only 三态与校验逻辑；
  不要把 Auth-Key 表单移入 `RuleSourcesPanel`；保持 `role="list"` 名「规则源列表」
  及既有 E2E 文案精确匹配。
- **规模**：最终 diff `b43d974..4b71121` 共 51 个文件（49 个 `web/` 源码/测试
  文件 + `web/DESIGN_SCIFI.md` + `web/design-preview/scifi-console.html`），
  4778 insertions / 533 deletions。

## 规则源 abuse.ch v2 路径 Auth-Key 与默认源调整（切片）

- **URL 模板 `{auth_key}` 占位符**：`rules.sources[].url` 支持 `{auth_key}`，只能
  作为完整路径段出现一次（如
  `https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules`、
  `https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules`）。
  请求时在内存展开，展示与持久化 URL 保留模板字面；key 仍在“设置 → 规则调度”
  的“规则源 Auth-Key”密码框/secret store `rules.sources.<name>.auth_key`
  write-only 配置，不写入生成的 TOML/版本/导出/API/日志/状态文件/manifest/
  ClickHouse，也不回显。key 校验两种模式都拒绝 `{`/`}`；占位符模式还要求路径
  安全字符（ASCII 字母数字与 `-._~`）并额外拒绝 `.`/`..`；旧无占位符用法仍作为
  `Auth-Key` 请求头兼容（仅同 origin），但旧 header key 含花括号需更换。旧配置
  把 key 直接写进 URL（无占位符）时展示/清洗在 URL 的 path/query 内以 `***`
  替换已配置 key 字面值（带 `{auth_key}` 模板的 URL 原样保留，不做字面遮盖；
  新配置应使用占位符）；敏感 query 参数
  （`auth/key/token/secret/password/sig` 等）仍禁止。
- **无 key 行为**：带 `{auth_key}` 的源未配置 Auth-Key 时配置仍合法，单个源更新
  跳过：不发网络请求、不计该源连续失败、不触发该源失败告警、不使用 `last_good`
  回退，状态 `needs_auth_key`（界面“需要访问密钥”，消息提示“需要配置访问密钥，请前往
  设置 → 规则调度 配置并保存应用。”，API/`status.json`/CLI 同样反映）；ET Open 与 SSLBL 证书源仍正常更新。若配置
  只有占位符源且均未配置 key（其他无 key 源被移除或禁用），整轮更新明确失败并
  保留 last good，全局失败计数与第三次失败告警照常记录。设置页 PATCH Auth-Key
  后需 apply，且 `rules.sources` 非热更新，需重启 `sentinel serve`（沿用
  `needs_restart`）。
- **默认规则源（4 个，均 enabled；仅配置未显式写 `[[rules.sources]]` 时生效）**：
  `et/open`（`https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz`，
  `tar.gz`，无 key）；`abuse.ch/sslbl-cert`
  （`https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules`，`rules`，无 key，
  CC0）；`abuse.ch/threatfox` 与 `abuse.ch/urlhaus`（`rules`，v2 模板路径
  Auth-Key，abuse.ch Terms）。移除默认 `abuse.ch/feodotracker`（数据集为空，官方
  FAQ 说明已空，CSV 头 2026-03-04 仅 5 条）与 `abuse.ch/sslbl-ja3`（ja3_fingerprints
  头停在 2021-08-03，97 条）；`feodo-csv` 格式解析器保留供旧配置兼容。
- **上游与许可事实**：旧 URLhaus `/downloads/rules/`、`/downloads/suricata/` 与旧
  ThreatFox `/downloads/` 自 2026-10-21 起 HTTP 410；abuse.ch 所有 v2 文件导出
  要求 Auth-Key 在 URL 路径中，Auth-Key 在 <https://auth.abuse.ch/> 免费注册，
  查询 API 才用 `Auth-Key` 请求头。abuse.ch Terms（2025-11-04 生效、2026-10-21
  更新）免费但受公平使用/用量限制，超限可能限流（账号最长 72 小时），公司/商业
  用途可能需要 Spamhaus 付费订阅（URLhaus/ThreatFox/MalwareBazaar 等）；社区主机
  导出有每日下载字节限额，超限 HTTP 429（带 `Retry-After`，重置 00:00 UTC；同一
  文件每日上限约为文件大小 4 倍，含部分下载）；Feodo/SSLBL/YARAify 目前按 CC0
  商用非商用均免费无限制；需注明来源（abuse.ch/Spamhaus 署名）；未经许可不得
  用数据训练 AI 模型。ThreatFox Suricata 规则仅导出过去 6 个月 IOC，每 5 分钟
  生成，约 29–38 MB（第三方报告，未用有效 key 实测），SID = 90000000 + IOC id
  （90000000–99999999，与 URLhaus 80863100 + URL id 的 80M 段及 ET Open
  1–3464/2M–2.8M/100M 段不重叠）；URLhaus 规则每 5 分钟生成，只含活跃或最近约
  10 天新增 URL、仅匹配 HTTP 精确 URL，约 58–60 MB（第三方报告），官方建议不
  比每 5 分钟更频繁（Sentinel 默认每日更新）；SSLBL 证书 rules 使用 Suricata
  ≥4.1.0 `tls_cert_fingerprint` 语法，每 5 分钟生成，2026-12-19 实测 3.53 MB，
  文件头 `Last updated: 2026-10-21` 而 CSV 更新到 2026-12-02（11,413 条），
  rules 可能滞后约 6 周、原因未核实（已知疑点/风险），旧语法 `sslblacklist.rules`
  （`tls.fingerprint`）不要同时加载；ET Open 每日更新，含 `emerging-ja3.rules`、
  `threatview_CS_c2.rules` 等，不含 URLhaus/ThreatFox 规则文件。
- **大文件与失败语义**：单源响应上限 256 MiB、归档解压 512 MiB、单成员 64 MiB、
  10000 成员上限与 `rules.min_rules_ratio` 默认 0.5 不变；`DOWNLOAD_TIMEOUT`
  75 分钟、每轮 `UPDATE_BUDGET` 3 小时（回滚仍 15 分钟）、
  `rules.check_timeout_ms` 默认 900000（15 分钟）。实测依据（2026-12-19）：到
  abuse.ch/ET Open 约 15–36 KiB/s（对照 Cloudflare 约 359 KiB/s），3.4 MB SSLBL
  文件 180s 即超时，外推 58 MiB URLhaus 最慢约 68 分钟，75 分钟留余量；最慢外推
  ET + SSLBL + ThreatFox + URLhaus + `suricata -T` 约 128 分钟，故更新预算 3 小时；
  合成 142.6 MB 候选 `suricata -T` 实测 537s（60 MB 单文件 42.7s、111 MB 组合
  263.5s），15 分钟留余量。解析性能（release）：60 MB 合成规则（62,914,624 B /
  395,689 条）read 20ms、parse 786ms、峰值 RSS 约 724 MiB，合并写出约 19ms，
  `versions::write_version`（含 98.7 MB `rules.jsonl`）140ms、峰值约 1.0 GiB；
  ET Open 解压 48.3 MB / 53,232 条 parse 327ms / 307 MiB。29–60 MB 文件在现有
  流程可行，但整轮峰值内存约 1–2 GiB 量级（含 `suricata -T` 最大约 2.5 GiB）。
  风险：真实下载受慢链路与 abuse.ch 429 影响；`max_failed_rules` 默认 0 时，若
  真实 ThreatFox/URLhaus 含被 `suricata -T` 拒绝的规则会令整轮失败（可调高
  `max_failed_rules`）；ThreatFox/URLhaus 真实 38 MB/58 MB 文件无有效 key 未实测。
  ThreatFox/URLhaus 在 429/失败时因 `min_rules_ratio` 可能整轮保留 last good
  （不承诺自动部分更新）；空 payload 或全部行畸形仍视为失败并回退 last good。
- **下载源解析健壮性**：下载的规则源（`rules` 与 `tar.gz` 内 `.rules`）逐行宽松
  解析：单条畸形行跳过，日志 warning 记录跳过计数与前 3 条中的错误摘要（日志
  展示首条，错误文本脱敏），有效规则保留；规则 header 含非 ASCII 视为畸形行
  跳过（避免一个坏 host 让整源失败，也因 Suricata `-T` 会因此报错）；`|xx|`
  十六进制转义原样保留，CRLF、空行与注释行正常处理。本地 `overrides_dir` 的
  `*.rules` 仍严格解析并对坏行报错；空 payload 或全部行畸形得到无规则，仍按
  “空/无规则”失败回退 last good；SID 冲突与 `min_rules_ratio` 语义不变。
- **迁移与文档**：显式 `[[rules.sources]]` 不会自动变更，需手动移除旧源、加入
  `sslbl-cert` 与两条 `{auth_key}` 模板源并在设置页/secret store 配置 Auth-Key；
  旧 URLhaus URL 已 410 必须替换；settings applied 配置（SQLite `config_versions`
  覆盖启动 TOML）需经设置页导入/apply 或导入 TOML 后重启 `sentinel serve`。
  文档同步 `deploy/rules/README.md`、`deploy/rules/LICENSES.md`、
  `docs/THIRD_PARTY.md`、`docs/USER.md`、`docs/KNOWN_ISSUES.md`、
  `docs/RUNBOOK.md`、`docs/ADMIN.md`、`docs/INSTALL.md`、`docs/UPGRADE.md`、
  `docs/HANDOVER.md`、`web/README.md`、`docs/CHANGELOG.md`。
- **未决/未验证项**：SSLBL 证书 rules 滞后原因未核实（保持未核实）；ThreatFox/
  URLhaus 文件大小为第三方报告（未用有效 key 实测）；真实下载速度/abuse.ch 429
  与 `max_failed_rules` 拒绝风险未在有效 key 环境验证；本切片文档不记录测试
  通过数字。`docs/PACKAGING.md`（示例配置说明）仍有旧规则源表述，待后续补改。

## 规则源可选示例 IPsum 与 ip-list 格式（切片）

- **可选示例源（默认不启用）**：默认四源 et/open、abuse.ch/sslbl-cert、
  abuse.ch/threatfox、abuse.ch/urlhaus 不变。IPsum 仅为可选示例源，示例 URL
  `https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt`
  （score ≥ 3，约 2.1 万行/IP，约 300 KB；`levels/4.txt` 更严格约 1 万条、
  `levels/2.txt` 约 4.4 万条）。`config/sentinel.example.toml` 增加注释形式示例，
  `enabled = true` 才实际拉取；名字须唯一。IPsum 含大量扫描器（Censys/Shodan
  等），噪声偏高，建议先观察或选 `levels/4.txt`。
- **`ip-list` 格式解析**：serde kebab-case，配置 `format = "ip-list"`，缓存扩展名
  `.list`。逐行 trim，跳过空行与 `#` 开头注释；接受 IPv4 单地址与 IPv4 CIDR
  （`/1`..`/32`，`/32` 归一化为裸 IP）；容忍 `IP<TAB>score`（如 IPsum master
  `ipsum.txt`，多余 token 须全为十进制数字）；IPv6/畸形行宽松跳过并汇总一条 warn
  （不失败）；规范化去重后按 IP 数值+前缀排序。0 条有效条目按空 payload 处理
  （源失败、回退 `last_good`，首次无缓存则失败）；超上限报解析错误。
- **SID 与模板**：SID 段 `908000000..=908999999`，上限 1,000,000 条，
  `sid = 908000000 + index`；配置校验最多允许 1 个 `ip-list` 源；SID 范围
  `908000000..=908999999` 并不阻止其他格式源或本地规则使用相同 SID，重复时
  更新先按候选顺序去重并保留先出现者（内容不同记 warning；`find_sid_conflicts`
  仅兜底）。CIDR 前缀只接受纯 ASCII 十进制
  （`/1`..`/32`，拒绝 `/024`、`/+24`、`/032`、`/0`、`/33`）；非 `/32` 的主机位
  不归一，按解析后的 IP 文本 + 前缀去重。规则模板：
  `alert ip any any -> {addr} any (msg:"IPsum listed scanner or abusive host"; classtype:attempted-recon; sid:<sid>; rev:1; metadata: source <name>;)`，
  方向为目标匹配（避免入站扫描器刷屏）；`classtype:attempted-recon` 已在
  Suricata 8.0.8 用 `-T` 验证。
- **许可**：源名 `ipsum` → `Unlicense`（The Unlicense，公共领域；后端
  `license_for`、ClickHouse `rule_sources.license`、前端映射一致）。
- **启用方式与生效**：在配置 TOML 加入 `[[rules.sources]]`（`name = "ipsum"`、
  `format = "ip-list"`、`enabled = true`）；`rules.sources` 非热配置，需通过
  WebUI 导入配置 TOML/apply 或 CLI apply 后在 `needs_restart` 提示下重启 sentinel
  才生效，之后 `rules update` 即可拉取。WebUI 设置页仍不能直接增删规则源，只能
  导入配置 TOML/apply。
- **API/UI**：`/api/v1/rules/sources` 与规则状态、`/api/v1/settings` 的规则源
  返回只读 `format` 字段，规则源面板与设置页展示源类型（不再写“后端暂未提供”）；
  `RuleSourceView.format`、`SettingsRuleSource.format`、OpenAPI 与前端类型同步。
- **文档同步**：`deploy/rules/README.md`、`deploy/rules/LICENSES.md`、
  `docs/CHANGELOG.md`、`docs/ADMIN.md`、`docs/USER.md`、`docs/UPGRADE.md`、
  `docs/KNOWN_ISSUES.md`、`docs/THIRD_PARTY.md`、`docs/INSTALL.md`、
  `docs/HANDOVER.md`、`docs/SUPPLY_CHAIN.md`、`web/README.md` 已补充 IPsum/ip-list
  事实与 format 展示说明；未改 `docs/PLAN.md`。
- **缓存与输入健壮性修复**：`SourceState` 记录 `format`（`RuleSourceFormat::as_str`），
  状态文件 URL 或格式变化时清空该源缓存（只读检查只忽略不清空）；旧 state 缺
  `format` 视为与当前格式匹配，以保留升级前的缓存。`ip-list` 畸形行告警先对
  原始行脱敏密钥再截断到 80 字符并做 debug 转义，避免跨截断边界或含引号/
  反斜杠的密钥泄漏；规则源 `name` 校验拒绝控制字符；`ip-list` 新增唯一条目
  超过 1,000,000 条上限时立即报错停止解析，不先收集并排序全表。
- **未决项**：无强制迁移，默认源与配置不变；IPsum 的实际误报率/日志量未在真实
  环境长期观测（按上游特性提示高噪声），本切片文档不记录测试通过数字；旧 state
  无 `format` 时若在同一升级中切换格式，可能持续 304 失败直到上游变化（可用性
  边界）。

## 短/常见 secret 脱敏与只读 manifest 脱敏修复（切片）

- `SecretRedaction` 不再对整份 TOML/diff 做无边界字面替换：TOML 只改写
  `[[rules.sources]]` 块内该源 `name` 对应 secret 的 `url` 字段值，diff 按源块
  上下文选择该源 secret；URL 字面遮盖只作用于非 `{auth_key}` 模板 URL 的
  path/query 子串（模板 URL 原样保留，key 与固定段如 `v2`/`files`/`exports`/
  `open` 重合时不误伤），绝不触碰 scheme/authority/host/port；跳过空 secret，
  多 secret 按长度降序，已有 `***` 不膨胀且幂等（`*` 等短值也不膨胀）；不影响
  section、键、host/userinfo、注释、文件系统路径或其他字段，短值（`rules`、
  `sentinel`、`a`、`*`）不会破坏 `settings_desired`/版本快照/导出/备份 TOML。
  URL 链路 `redact_secret_from_url`/`sanitize_rule_source_url` 与
  `SecretRedaction::redact_url` 同步使用新 helper；TOML 对无对应 secret 的源块
  不回退全部 values，diff 仅在无源上下文时保守使用全部 values。
- 版本 manifest URL 脱敏除当前配置源外，回退读取只读 active secret store 的
  `rules.sources.<name>.auth_key`，源已从配置移除但 active secret 仍存在时也能
  遮盖旧字面 key。`rule_sources` 记录表不把 `disabled` 源归因到当前版本。
- 文档/提示对齐：`needs_auth_key` 提示为“需要配置 Auth-Key（设置 → 规则调度）”；
  `UPGRADE.md`/`KNOWN_ISSUES.md`/`CONTEXT.md` 写明两种模式都拒绝 `{`/`}`、占位符
  模式另拒绝 `.`/`..` 与路径安全字符集，以及“仅占位符源且无 key 时整轮失败”边界；
  API/OpenAPI/schema 的 URL 字段说明统一为“模板保留、旧版非模板 URL 在 path/query
  内遮盖字面 key”。

## 规则源 URL 字面脱敏按源隔离与 path/query 子串修复（复审修复）

- **URL helper**：`redact_url_literals` 对含 `{auth_key}` 的 URL 不做任何 secret
  字面遮盖（模板原样保留，固定段 `v2`/`files`/`exports`/`open` 不会被误伤，query/
  userinfo 仍由 `sanitize_rule_url`/`public_url` 剥离）；无占位符旧 URL 只在 path 与
  query 范围内做子串替换（空 secret 跳过、多 secret 长度降序、跳过既有 `***` 使
  `*` 等短值幂等且不膨胀 `***`），scheme/authority/host/port/userinfo 与 fragment
  绝不触碰。`redact_secret_from_url`/`sanitize_rule_source_url` 与
  `SecretRedaction::redact_url` 共用该 helper。
- **按源隔离**：`redact_toml` 每个 `[[rules.sources]]` 块只使用其 `name` 对应的
  `by_source` secret，无对应 secret 的源块（含 `et/open`）不再回退全部 values；
  `redact_diff` 按 `+`/`-`/空格前缀维护新旧源块上下文（`[[rules.sources]]`/`name =`），
  有上下文时只用该源 secret，无法确定源上下文时才保守使用全部 values（仍仅作用于
  非模板 URL 的 path/query）。`redact_toml` 注释明确仅接受 canonical TOML 序列化
  输出（inline table/多行/转义等非 canonical 形式不重写）。
- **测试**：`config.rs` 覆盖内嵌子串 path、benign query 字面 key、host 不被
  `rules`/`open` 改写、模板在 `v2`/`files`/`exports`/`open` 下原样保留（仍剥离
  query/userinfo）、多 secret 最长优先、空值跳过、已有 `***` 不膨胀与幂等；
  `settings.rs` 单测覆盖 TOML/diff 按源隔离与上下文；`settings_management.rs`、
  `backup.rs` 覆盖短/常见 key（`rules/sentinel/a/*`）下 TOML 可解析、仅对应源旧
  legacy URL path/query 被遮盖、clickhouse 密码不误伤源 URL、模板固定段 `v2` 保留；
  `api/rules.rs`/`api/settings.rs` 的 URL 字段说明与 `docs/openapi.json`/
  `web/src/lib/api/schema.ts` 同步为“模板保留、旧版非模板 URL 在 path/query 内以
  `***` 遮盖字面 key”；文档（`ADMIN/CHANGELOG/HANDOVER/KNOWN_ISSUES/RUNBOOK/
  UPGRADE`、`deploy/rules/README.md`）同步口径。
- **验证**（独立远端工作目录 `REMOTE_DIR`）：`cargo fmt --all -- --check` 通过；
  `cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test -p
  sentinel --lib -- --skip backup::tests::force_cleanup_guard_rejects_dangerous_directories`
  546 passed/0 failed/3 ignored/1 filtered；`cargo test -p sentinel --test
  rules_pipeline --test settings_management --test rules_readonly --test backup --
  --skip reads_are_open_to_every_role_and_settings_are_admin_only` 全部通过
  （backup 19 passed/2 ignored、rules_pipeline 12、rules_readonly 5、
  settings_management 36）；`bash scripts/openapi-check.sh` 为
  `contract up to date`；`cd web && pnpm lint && pnpm check && pnpm test` 通过
  （0 errors/2 既有 `AlertDrawer.svelte` 警告；39 文件/441 tests passed）。

## NTP 设置与主机下发（切片）

> 当前状态（文末 settings-simple）：设置页保存即生效，无用户可见版本/草稿/回滚入口与 API；本节中的“草稿/版本/回滚”措辞指内部记录或历史切片，当前行为见文末。

- **默认服务器与取舍**：`[ntp]` 默认 `enabled = true`、`servers =
  ["ntp.aliyun.com","ntp.tencent.com","cn.pool.ntp.org","time.cloudflare.com"]`。
  选择理由：阿里/腾讯 DNS 的 NTP 在国内通常可达，`cn.pool.ntp.org` 为国内公共池
  提供冗余，`time.cloudflare.com` 提供国际 anycast 备份；企业内网/隔离环境应改为
  可信内网 NTP 服务器。经典 NTP 协议无客户端认证，可被伪造/欺骗（time spoofing），
  文档统一提示只用可信源并可在边界限制 UDP 123 出向。
- **配置校验与 IPv6 字面量**：`ntp.servers` 最多 8 个，启用时至少 1 个；超过 8 个
  只报一条 `ntp.servers: too many servers (max 8)` 并短路逐项/重复校验（避免超长
  错误）；否则先检查启用时至少 1 个，再逐项校验并做重复检查。每项只允许 ASCII 字母数字、
  `-`、`.`、`:`，不能以 `-`/`.` 开头，不含端口、空格、控制字符、命令/URL 元字符；
  **全部由数字和点组成的字符串（含无点 `"123"`）必须解析为合法 IPv4**，因此
  `123`、`123.`、`1.2.3`、`1.2.3.4.5` 均拒绝，而 `123abc`/`123.example.com`
  属于合法主机名；含 `:` 按 `Ipv6Addr` 严格解析（接受裸 `2001:db8::1`/`::1`，
  拒绝方括号、`%zone`、端口）；其余按主机名校验（label 1–63、首尾非 `-`、不允许
  下划线/末尾点）。重复项按 ASCII 小写比较；`enabled=false` 时仍校验已列出的服务器
  但允许空列表；大小写保留原始拼写。前端校验与后端保持同一规则。旧配置/导出缺
  `[ntp]` 使用默认值（serde default），部分 `[ntp]` 仅写 `enabled` 时保留默认
  服务器列表。
- **安装不触碰主机 + 显式下发/apply 变化触发**：`install.sh` 只创建空目录
  `/etc/systemd/timesyncd.conf.d`（0755 root:root）与在 `/etc/chrony` 已存在且非
  symlink 时的 `/etc/chrony/sources.d`，不写 drop-in、不启停主机 NTP 服务。首次安装
  后需管理员在设置页“时间同步”标签页点“下发配置到主机”（`POST
  /api/v1/system/ntp/apply`，使用当前生效配置；尚无生效记录时用启动配置/
  desired；存在尚未保存生效的配置更改返回 409），或修改/确认设置后 apply。`apply_prepared` 持有
  `ntp_gate`（tokio Mutex；调用前等待）到 SQLite 提交与 runtime commit 完成
  （失败路径在记录 rejected/补偿后释放）。只有在 `previous_effective.ntp !=
  candidate.ntp`（相对上一生效配置，或尚未 apply 时的启动基线）时才调用 helper
  `apply-ntp`；首次/普通 apply 未变化时不触碰主机。成功时 `ntp.enabled`/
  `ntp.servers` 在 `applied_runtime` 中，不需重启 `sentinel serve`；下发失败则本次
  apply 返回 503 `host_control_failed`，保留当前生效配置，记录内部 `rejected` 行（含脱敏
  原因）并写 `settings.apply` failure 审计，`fail_apply` 把 desired 恢复到上一基线。
  导入走同一 apply 路径，NTP 变化也下发；旧导出
  缺 `[ntp]` 用默认值，若默认值与基线不同也会触发下发。`[ntp]` 与服务器地址不是
  secret，导出/API 可见；审计 `system.ntp_apply` 仅记 `enabled`/
  `server_count`（失败记 outcome/reason），helper 不记录完整配置内容。
- **apply 一致性与补偿**：主机 NTP 下发发生在 SQLite 提交之前。`apply_ntp`
  成功后若后续 SQLite 内部记录/提交失败，`apply_prepared` 持有 `ntp_gate` 到
  SQLite 提交与 runtime commit 完成，并在仍持锁时调用 helper 用
  `previous_effective.ntp` 回滚主机 NTP 配置：成功时内部 rejected 行
  `status_message` 追加 `(host NTP rolled back)`；失败时追加
  `(host NTP rollback failed)` 并记日志（`warn!`）。随后 `fail_apply` 记录内部 rejected
  行、恢复 desired 到上一基线，API 返回 500 `apply_failed`（message
  `configuration apply failed; previous version preserved`），此前当前生效配置与
  runtime 配置保留。只有在补偿本身失败（helper busy/不可达/拒绝）时才残留主机 NTP
  与当前生效配置不一致的窗口。若进程在主机 NTP 下发成功之后、SQLite 提交之前
  崩溃或被 `POST /api/v1/system/restart` 重启，补偿不会执行（`system/restart` 不
  检查 NTP gate，也没有自动对账），重启后主机 NTP 可能与当前生效配置不一致。
  若首次下发 helper 失败，helper 自身会恢复旧 Sentinel 文件并尽力恢复服务之前的
  `UnitFileState`/`ActiveState`（失败只记 journal；仅原服务 active 时才尝试旧配置
  reload/restart），残余风险同样记入已知问题。
- **失败后的恢复对齐**：helper 下发失败、补偿失败或进程崩溃/重启中断后，不要
  直接再次 `POST /api/v1/settings/apply`——`fail_apply` 已把 desired 恢复到上一
  基线，因 NTP 无变化该调用不会触碰主机。统一步骤：① 先通过
  `GET /api/v1/system/ntp/status` 核对主机状态，并查看
  `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
  `/etc/chrony/sources.d/sentinel.sources`；② 在设置页“时间同步”标签页点“下发配置
  到主机”（`POST /api/v1/system/ntp/apply`）强制把当前生效配置重新下发，使主机
  与当前生效配置对齐；③ 若要重试原先失败的目标配置，必须重新 PATCH/导入该配置后
  再 apply。
- **timesyncd/chrony 支持边界**：检测优先级固定为 chrony active >
  systemd-timesyncd active > 已加载 chrony > 已加载 systemd-timesyncd，无其他实现
  （`ntpd`/`ntpsec` 等不支持）。systemd-timesyncd 写
  `/etc/systemd/timesyncd.conf.d/sentinel.conf`（注释头 + `[Time]` +
  `NTP=<servers>`，0644；不改主配置，保留发行版 FallbackNTP），`enable --now` 后
  `restart`；禁用删除文件并 `disable --now`。chrony 在启用/禁用路径都先要求
  `/etc/chrony/chrony.conf` 有非注释的 `sourcedir /etc/chrony/sources.d`（精确两
  token；注释/额外参数/缺失 → `ntp_chrony_include_missing`），写
  `/etc/chrony/sources.d/sentinel.sources`（每行 `server <host> iburst`），
  `enable --now` 后 `reload-or-restart`；禁用删除文件并 `disable --now`。helper 不在
  `/etc` 下创建目录（缺失 `ntp_dir_missing`），由 install 创建；只写固定 Sentinel
  drop-in 文件名，不触碰其他发行版/管理员文件。
- **原子写与目录安全**：同目录 `O_EXCL|O_NOFOLLOW` 临时文件（`.name.tmp.<pid>.<hex>`）
  + 完整写入 + `fsync` + `rename` + 目录 fsync，模式强制 0644；目录从 `/` 逐级
  `openat(O_DIRECTORY|O_NOFOLLOW)`，最终 root 及以下目录必须属主 == 当前 euid（root）
  且无 group/other 写，拒绝 symlink/非目录；已存在的目标文件必须是属主 == euid 的
  普通文件。systemctl 任一步失败时恢复旧 Sentinel 文件（原本不存在则删除）、尽力
  恢复服务之前的 `UnitFileState`/`ActiveState`，仅原服务 active 时再尝试旧配置
  `restart`/`reload-or-restart`（详见下一 bullet），返回 `ntp_service_failed`；
  恢复失败只 `log_journal`。helper 错误统一单行、去控制字符、约 300 字符；后端
  `sanitize_message` 再限 256 UTF-8 字节。
- **状态字段与来源**：`ntp-status` 返回 `ok {json}`，10 字段：`service`（chrony/
  systemd-timesyncd 或 null）、`available`（`systemctl show` LoadState=loaded）、
  `active`（ActiveState=active）、`synchronized`（timesyncd 取 `timedatectl show -p
  NTPSynchronized`，chrony 取 `chronyc tracking` 的 `Leap status == Normal`，未知
  null）、`server`/`server_address`（timesyncd 取 `timesync-status`/`show-timesync`
  的 ServerName/ServerAddress；chrony 取 Reference ID 的解析名与 Reference ID
  标识（如 `1A2B3C4D`，不保证为点分地址）；字段截断到 120 字符）、
  `offset_ms`（毫秒，正=本机时钟快于 NTP；timesyncd 解析 Offset 的 ms/us/ns/s，
  chrony 取 `System time X seconds fast/slow` 符号化，缺失回退 `Last offset`，保留
  6 位小数）、`last_sync`（UTC RFC3339；timesyncd 取 `NTPMessage` 的
  `ReceiveTimestamp`，chrony 取 `Ref time (UTC)`）、`managed`（通过 openat 目录
  检查 Sentinel drop-in 常规文件是否存在）、`message`（诊断；无服务时
  `no supported NTP service found`）。无服务/命令部分失败/JSON 超长均降级为完整
  10 字段 JSON（缺失字段 null/降级 message），status 接口例外地总是 HTTP 200；
  错误输出不超过 4096 字节并在超长时截短字段。`last_sync` 在存储/API 层均为 UTC，
  WebUI 按既有约定以 24 小时制北京时间展示。
- **API/权限/审计/并发/限流**：`GET /api/v1/system/ntp/status`（含 GET 在内
  admin-only；viewer/read token 403、未登录 401；只读、不写审计、不取 gate）、
  `POST .../ntp/apply`（成功 200 `{applied:true,enabled,servers}`；存在尚未保存
  生效的配置更改 409 conflict、reason `pending_changes`；helper 返回失败 503 `host_control_failed`、通道不可达/超时 503
  `unavailable`、helper `busy` 409 conflict；审计 `system.ntp_apply` outcome
  applied/failed/unavailable/busy/conflict/rate_limited，details 只含 enabled/
  server_count 或 reason）、`POST .../ntp/resync`（仅重启**活跃**同步服务；检测到
  已安装但 inactive 的服务回 `error ntp_no_service: no active NTP service found`，
  不会启动服务；成功 200 `{resynced:true}`；同错误映射；审计
  `system.ntp_resync`）。两个写接口 cookie 认证需 CSRF；共享进程内 `ntp_gate`
  （tokio Mutex）与 settings apply 串行化所有主机 NTP 操作：系统接口用
  `try_lock_owned`，被占用立即 409 `conflict`（message `another NTP operation is
  in progress; retry after it finishes`，审计 outcome `busy`、reason `ntp_busy`），
  settings apply 则等待 gate 并持有到 SQLite 提交/runtime commit 完成；helper 返回
  `busy`（NTP 锁）在系统接口映射 409 conflict（审计 outcome busy、reason
  helper_busy），在 settings apply 映射 503 `host_control_failed`。
  两个写接口另有共用进程内 5 秒冷却：仅实际调用 helper 的尝试记录冷却（含 helper
  返回失败或 `busy`），`POST .../ntp/apply` 因存在尚未保存生效的配置更改返回 409
  或读取配置失败 500 不写冷却，`ntp-resync` 无配置读取；gate 冲突 409/已有冷却 429 也不写新冷却。
  冷却期内 429 `rate_limited` + `Retry-After` 并写 rate_limited 审计；冷却只做
  限流，不负责互斥。
- **超时**：Rust 客户端 `NTP_STATUS_TIMEOUT = 30s`、`NTP_COMMAND_TIMEOUT = 90s`，
  以单个 deadline 覆盖连接、写与读；超时映射为 503 `unavailable`。helper 对系统
  服务探测（`systemctl show`）与状态读取（`timedatectl`/`chronyc`）设 3 秒超时，
  对 NTP 服务变更（`systemctl enable/disable/restart/reload-or-restart/start/stop`
  等）设 15 秒超时；helper `apply-ntp` 成功路径最坏约 36 秒、失败回滚路径最坏约
  69 秒、`ntp-resync` 最坏约 21 秒，90 秒 deadline 覆盖回滚最坏情况。既有
  `guard-upgrade`/`restart-sentinel`/`reload-suricata` 的
  subprocess 调用不设超时（行为不变，仍受单元 `TimeoutStartSec=1800` 约束）。
- **helper 固定动作与锁/沙箱**：`guard-upgrade`/`restart-sentinel`/`reload-suricata`
  不变并继续共享 `/var/lib/sentinel/upgrade/.upgrade-rollback.lock` 的升级锁；
  `ntp-status` 只读不加锁；`apply-ntp`/`ntp-resync` 不获取升级锁，改为获取独立
  NTP 控制锁 `/var/lib/sentinel/upgrade/.ntp-control.lock`（同状态目录的 openat/
  O_NOFOLLOW/属主与权限校验、0600、非阻塞 flock；被占用回 `busy` 并退出 0，不写
  文件不调用 systemctl）。测试钩子 `SENTINEL_CONTROL_NTP_LOCK` 可重定向 NTP 锁路径
  （仅 `SENTINEL_CONTROL_TESTING=1` 时生效，与 `SENTINEL_CONTROL_UPGRADE_LOCK`/
  `SENTINEL_CONTROL_TEST_PATH`/`SENTINEL_CONTROL_NTP_ETC` 同一开关；生产单元不
  设置）。`sentinel-control@.service` 的 `ReadWritePaths` 扩展为
  `-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d`
  （`-` 容忍缺失）；helper 仍 root + `ProtectSystem=strict` + 固定 PATH/固定
  `systemctl`/`timedatectl`/`chronyc` 命令与固定文件路径，拒绝命令行参数，不执行
  任意命令/路径/服务名。
- **helper 失败回滚与错误处理**：`apply-ntp` 的 `systemctl` 步骤失败时，先恢复旧
  Sentinel 文件（原本不存在则删除），再尽力恢复服务之前的 `UnitFileState`/
  `ActiveState`（`start`/`stop`/`enable`/`disable`，失败忽略并记 journal），且仅当
  原服务 active 时才尝试旧配置 `restart`/`reload-or-restart`；随后返回
  `ntp_service_failed`。`ntp-resync` 对已安装但 inactive 的服务返回
  `ntp_no_service: no active NTP service found` 且不启动服务；`apply-ntp` 仍可对
  已安装但 inactive 的服务启用/禁用。helper 文件系统 `OSError` 统一转
  `ntp_write_failed` 单行错误（`ntp-resync` 转 `ntp_service_failed`）或状态 JSON
  降级（`status unavailable: ...`），不冒泡 traceback；NTP 锁获取失败也以
  `ntp_write_failed: cannot acquire NTP control lock: ...` 返回。
- **卸载**：`uninstall.sh --systemd` 在 live/systemd 路径删除
  `/etc/systemd/timesyncd.conf.d/sentinel.conf` 与
  `/etc/chrony/sources.d/sentinel.sources`，`rmdir_if_empty` 回收空目录（非空或含
  其他文件保留），随后 `daemon-reload`，对 active 的 `systemd-timesyncd.service`
  执行 `restart`、对 active 的 `chrony.service` 执行 `reload-or-restart` 让发行版
  默认配置生效（失败 WARN 不中止）；`--destdir` 不调用宿主 systemctl；
  `--no-systemd` 不清理 NTP drop-in。安装/卸载都不删除发行版配置。
- **部署/升级/回滚**：已有控制通道版本升级需同时更新
  `sentinel-control@.service`（新 `ReadWritePaths`）、helper 与 `install.sh` 创建
  目录；`daemon-reload` 后无需重启 sentinel 即用（新 helper 在下次 socket 激活
  加载）。旧 helper 无 NTP 动作时 status 200 降级 `available=false` + message，
  apply/resync/settings NTP apply 返回 503 `host_control_failed`（通道未装为
  `unavailable`），其余功能不受影响。`rollback.sh` 只换二进制，新 unit/helper 与
  主机 Sentinel NTP drop-in 保留；旧版本不管理这些 drop-in，需管理员清理或运行新版
  uninstall.sh；设置页配置版本回滚入口/API 已移除（见文末 settings-simple），通过
  导出/导入恢复旧配置时若 NTP 配置不同会在保存应用时经 helper 下发。升级/回滚锁与
  NTP 锁相互独立，NTP 动作在升级窗口内仍可能由管理员触发。
- **测试/契约/前端**：Rust 测试覆盖配置默认值/向后兼容/接受与拒绝输入（含数字单
  标签 `123`/`1.2.3` 拒绝与 `123abc`/`123.example.com` 接受）/数量与重复/超过 8 个
  只报一条数量错误短路、settings 管理的 PATCH/apply 变更才下发/未变化不调用/失败
  rejected 与 desired 恢复/导入下发/缺 `[ntp]` 默认、数据库提交失败时主机 NTP
  补偿（`host NTP rolled back` 与 `host NTP rollback failed` 两种 rejected summary）、
  `ntp_gate` 串行化 settings apply 与系统 apply（占用时 409 conflict / 审计 reason
  `ntp_busy`）、NTP 三端点状态降级/错误映射/冷却/CSRF/RBAC/审计（status 不审计）；
  helper 隔离测试用假 `systemctl`/`timedatectl`/`chronyc` + 临时锁路径与
  `SENTINEL_CONTROL_NTP_ETC` 临时 etc 根覆盖检测优先级、状态解析降级、drop-in
  内容与 0644、启用/禁用顺序、chrony include、目录/文件安全、旧配置与
  `UnitFileState`/`ActiveState` 恢复、NTP 锁 busy（status 不受影响）、超时常量、
  `ntp-resync` 仅重启 active 服务（inactive 报 `no active NTP service found`）、
  输入校验（数字单标签）/第二行超时/resync；打包测试覆盖 staging 空目录创建与仅清理
  Sentinel 文件；`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已同步，
  `scripts/openapi-check.sh` 校验。
- **前端实现**：`web/src/routes/settings/+page.svelte` 增加“时间同步”标签页
  （`TABS` 含 `ntp`，连接 `NtpPanel`）；仅在 apply（成功/失败）与 import 后递增
  `ntpStatusRefreshKey` 触发状态刷新，保存待生效修改只把 PATCH
  响应的 settings 写回页面/重新加载配置（`handleNtpSaved`），不单独刷新主机状态。
  `NtpPanel` 维护 `base`（脏检查基线）、表单状态、`latest`（最新配置快照）与
  `stale`：外部 props 刷新在非 dirty 时自动同步并清 stale；dirty 时保留用户
  未保存修改、只更新 `latest` 并置 `stale=true`，显示“配置已在其他位置更新”提示条与
  “放弃更改并加载最新配置”按钮（重置采用最新快照作为基线，不是旧基线）；stale
  状态下保存只提交相对 `base` 的用户改动，保存成功后用 PATCH 响应重置 base/latest 并清 stale。`settingsErrorMessage` 将 409 尚未保存生效的配置更改映射为中文提示，将
  503 `host_control_failed` 渲染为“NTP 配置未应用到主机：<中文原因>（已保留当前
  生效配置；主机控制失败详情见审计日志）”。前端校验镜像后端（严格 IPv4/IPv6 与
  主机名、数字和点组成的字符串按严格 IPv4、最多 8、启用至少 1、大小写不敏感
  去重）；`web/src/lib/ntp/ntp.ts` 提供状态/错误中文模型（`formatShanghai` 显示
  北京时间、偏移 `+x.xxx ms`、`managed` 文案、6 个 NTP 错误码翻译）。API client
  增加 `GET /system/ntp/status`（`cache: no-store`）、`POST /system/ntp/apply`、
  `POST /system/ntp/resync`（带 CSRF、无 body）。Vitest 覆盖 `web/src/lib/ntp/
  ntp.test.ts`、`web/src/lib/api/ntp.test.ts` 与 `web/src/lib/settings/model.test.ts`
  的 NTP 错误映射。
- **E2E 测试边界**：已新增 `web/e2e/specs/ntp-settings.spec.ts`（随 E2E 清单加入，
  使用 `page.route` mock `/api/v1/settings` 与 `/api/v1/system/ntp/*`，不触碰真实
  NTP/控制 helper），5 个用例覆盖：时间同步标签页默认值、服务器列表增删/键盘移动、
  校验与只发送变化字段的 PATCH 请求体；状态卡/降级诊断/确认对话框焦点与 Esc/503
  与 429 错误/下发成功刷新/重新同步；外部刷新使未保存修改 stale 与重置加载最新
  配置/clean 刷新直接同步；720–1920 四个视口无横向溢出与输入/按钮/刷新可用；
  viewer 看不到标签页与面板。受 ClickHouse 认证/测试库凭据尚未就绪影响，该 spec
  尚未在真实浏览器/目标主机环境执行验证（不视为已通过）。
## 总览与全站深色主题（2026-12-20，分支 `dashboard-overview`）

### 总览双模式与 URL 兼容

- `/dashboard` 重写为登录后第一眼的「总览」（h1「总览」、副标「被动监听态势」、`<title>总览 · Sentinel</title>`），移除原 `DashboardFilterBar.svelte` 筛选面板。无告警筛选参数时进入总览模式：`GET /api/v1/overview?window=1h|24h|7d`（默认 `24h`，默认值省略 URL 参数）+ 现有 `/api/v1/rules`、`/api/v1/sensor`；页头含北京时间窗口范围与数据时间分布条（告警堆叠小柱含未知级别「其他级别」中性段、流量细柱、对齐刻度）、状态 LED（采集/EVE 延迟/最新事件/入库队列）、窗口分段、刷新与自动 60s 开关（仅在标签页可见且无在途请求时刷新）；模块为 KPI 四联、告警趋势（sev1–4 堆叠柱）、级别分布+处置状态、攻击关系 Sankey、事件类型分布、Top 签名、Top 威胁来源、Top 受害目标、流量与协议、应用层信号（DNS/TLS/HTTP）、Top 目的端口、最近告警（窗口内所有级别，最多 10 条）、规则与情报源、传感器与摄取健康。空态/稀疏态/错误态分开设计；演示数据与线上当前约 7 条告警的稀疏场景仍成立。
- 双模式判定：URL 带任一旧 14 个告警筛选参数（`q/from/to/sensor_id/signature_id/severity/event_type/asset/asset_name/src_ip/dst_ip/dst_port/asset_group/status`）或非法筛选值 → **筛选视图**：沿用 `GET /api/v1/dashboard`（契约与 `parseDashboardFilters`/`buildDashboardQuery` 保留，丢弃 `status`），`OverviewFilterBar` 显示中文 chips（可单删；`status=untriaged` chip 显示「未处置」）、「重置筛选」、「在告警页查看当前筛选」；筛选视图只显示可筛选的告警模块（KPI `DashboardWorkbench`、Sankey、趋势、事件类型、Top 来源/目标、最近事件）与规则/传感器，流量/应用层/Top 端口/最近告警只在总览显示（条内说明清除筛选后回到总览）。旧 `/dashboard?筛选参数` 书签/分享链接与前进后退仍可用；`window` 参数与旧筛选参数共存（`serializeDashboardSearch`，默认 `24h` 省略）。
- **筛选视图窗口语义（审查修复）**：URL 无显式 `from/to` 时，用 `windowPresetRange` 把 `window` 预设从同一时刻起算换算为 RFC 3339 `[from,to]`，由 `buildDashboardWindowQuery` 发给 `/api/v1/dashboard`（24h 也显式下发）；筛选视图内切换窗口会重新请求（重载 key `dashboardFilterKey` 含 preset 与规范化筛选，含显式 from/to）。URL 显式带 `from`/`to`（任一）时显式范围优先于预设，`OverviewHeader` 隐藏窗口分段与时间轴并显示「自定义时间范围」徽标；移除「时间范围」chip 后回到预设窗口。切换窗口/筛选/视图或校验失败时清空旧 `dashboard`/`overview` 数据转错误/骨架（不会保留旧窗口数据配新预设）；仅同 key 刷新失败才保留旧数据并提示；手动刷新/切换窗口/筛选重置 60s 自动刷新计时（`autoRefreshResetKey`：viewMode|preset|filterKey|manualNonce）。
- 点击下钻：总览点击事件类型/签名/来源/目标/端口/Sankey 节点或总览 Sankey 卡片内的资产组 DOM 下钻按钮（`DashboardSankey` 为 `asset_group` 节点渲染可聚焦按钮，`role="group" aria-label="按资产组下钻"`，排除合成未分组节点 `group:__ungrouped__`（`isUngroupedSankeyNode`）和合成合并节点精确 id `src:__other__`/`type:__other__`/`target:__other__`/`group:__other__`（`isOtherSankeyNode`），真实资产组同名「未分组」或以 `:__other__` 结尾的真实组名仍可下钻；事件类型/来源/目标通过对应排行榜 DOM 按钮下钻，Sankey 图本体仍为鼠标点击；Sankey 每列最多 8 个真实节点 + 1 个「其他（合并）」节点、关系上限 500 条）写对应筛选参数（复用 `dashboard/links.ts` 的 `with*Filter`）并保留当前 `window`，进入筛选视图；最近告警行跳 `/alerts?...alert_id=` 打开详情抽屉。`DashboardFilterBar.svelte` 删除，不再有筛选输入控件。
- 总览显示细节（审查修复）：级别分布由 `severityDistributionRows` 在 sev1–4 之外按 `total - 已知` 追加「未知」行（占比按 total，空窗口只显示四行 0）；告警趋势图若某桶 `count` 大于 `severity_counts` 之和，用 `trendHasUnknownSeverity` 在图下加注「部分告警级别不在 sev1–sev4 内，仅计入总数，未显示在堆叠柱中」，该说明只针对趋势图（未知级别在趋势图中不单独堆叠；页头时间分布条另见下文的「其他级别」段）；`OverviewTraffic` 用 `overviewProtocolRows` 展示后端最多 12 条、不再截断为 6，标题动态「Top N 协议」；应用层 `count>0 && top 为空` 用 `appEventColumns` 分别显示「暂无有效域名/SNI/Host」，与 `count=0` 的「未采集到记录」区分。
- 卡片等高修复（`overview-card-height`）：`OverviewRecentHigh` 根改为 `ov-panel flex h-full min-w-0 flex-col overflow-hidden`，空态容器补 `flex-1`（`py-6`、保留 `border-t`）、内容在剩余高度内垂直居中，数据容器补 `min-h-0 flex-1` 并保持 `overflow-x-auto`；`DashboardSankey` 与 `OverviewSensorHealth` 根仅补 `h-full`（`OverviewRules` 已有）。新增 `web/src/lib/components/overview/layout.test.ts`（Vitest/node 读取 Svelte 源码按 class token 断言上述根/空态/数据体，并要求定位 marker 在文件中唯一）与 `web/e2e/specs/overview-card-height.spec.ts`（`page.route` 改写 `/api/v1/overview` 的 `recent_high`、mock `/api/v1/rules`；在 1440/1080/1024/720 视口与浅/深主题下覆盖空态、1 行数据 + 多 sources（rules 更高）与 7d 10 行数据：≥1024px 同排等高、720px 堆叠不重叠、空态内容在空态容器内居中（阈值 `max(4px, body 高度 3%)`）且空态体底边贴合卡片、长列表不横向/纵向裁剪且页面无横向溢出）。已知未覆盖：规则卡片 error/loading 态、筛选视图中 `OverviewSensorHealth`/`DashboardSankey` 的浏览器级等高断言；焦点环被行按钮容器裁剪为既有技术债，本次未改 `app.css` 或行按钮样式。
- 落地与导航：`/`（`routes/+page.svelte`）、登录成功默认与 `DEFAULT_LANDING` 均改为 `/dashboard`；导航 8 项顺序改为总览（/dashboard）、告警 Triage（/alerts）、流量、事件、规则、资产、传感器、设置；品牌链接指向 `/dashboard`。告警 Triage 功能、路由、URL 参数与测试钩子不变。影响：书签 `/` 与登录后落点变化；E2E 断言已同步更新（当时 10 个 spec，新增 `theme.spec.ts`；`auth-flow` 增加 1h/7d 下钻与筛选视图切窗口断言；`responsive` 覆盖五种视口与 KPI 网格；加入 NTP、本次顶部导航 `top-nav.spec.ts`、`overview-card-height.spec.ts` 与 `rule-source-labels.spec.ts` 后当时共 14 个 spec；2026-12-20 单行顶栏改造新增 `topbar-search.spec.ts` 后共 15 个；总览时间分布条新增 `overview-timeline.spec.ts` 后共 16 个，见文末），完整门禁见 `scripts/ci.sh`（含 `SENTINEL_TEST_CLICKHOUSE=1` 的 clickhouse/e2e 阶段），不在文档预记门禁通过数字。

### 全站深色主题架构

- 语义 token 双主题：`web/src/app.css` 用 `@theme static` 保留浅色默认（原「监听栅格」外观，全部 token 输出供内联 style/SVG 读取 `var(--color-*)`），深色在 `@media screen { :root[data-theme='dark'] { ... } }` 中只覆盖语义 token；打印媒体排除深色覆盖、回落浅色默认。`html { color-scheme: light }`、深色下 `color-scheme: dark`；`@media (prefers-contrast: more)` 提升 `ink-3`/`ink-4` 为 `ink-2`（CSS 规则；`tokens.test.ts` 不校验它）；`prefers-reduced-motion` 保留。新增实际 token 仅 `--color-row-hover`、`--color-signal`、`--color-signal-cyan`、`--color-signal-amber`（无 `--color-deck-*`）；16 处 `hover:bg-[#F3FAF6]` 迁到 `hover:bg-row-hover`，`TRIAGE_STATUS_COLORS` 改 `var(--color-st-*)`，`AppShell` 的 `bg-white/5` 换 token。审查后调整浅色 token：`--color-topbar-field-line` `#2a3946` → `#556a80`（对 `topbar-field` 3.15:1）、`--color-sev3-signal` `#a97900` → `#8a6200`、`--color-sev4-signal` `#5b86a8` → `#3d5a73`（在 `line` 轨道上 ≥3:1）；`--color-topbar-line` 保持 `#24313e`（仅装饰分隔线，测试注明）；筛选 chip 移除按钮 hover 改 `hover:bg-primary hover:text-on-primary`（对 `on-primary`/`primary` ≥4.5:1）；`ThemeToggle` 顶栏边框用 `topbar-field-line`；`LIGHT_PALETTE.severity` 同步为 `sev3 #8a6200`、`sev4 #3d5a73`。**注（2026-12-20 单行顶栏修复）**：浅色 topbar token 已改为 `#f8fafc/#cbd6e0/#0c1720/#4b5c69/#0b6e4f/#ffffff/#7b8b9a`（原深色值来自 `@theme` 默认块，属浅色顶栏仍深的根因），深色覆盖保持 `#08111a/#1c3142/#f1f5f9/#9fb0be/#3bf0b0/#0b1723/#54738a`，详见文末「WebUI 单行顶栏与顶栏主题修复」。
- 默认深色 + 持久化：`web/src/app.html` `<html data-theme="dark">` 并在首屏前内联脚本读 `localStorage['sentinel.theme.v1']`（仅 `light` 切浅色），同步 `meta[name=theme-color]`（dark `#071019` / light `#0B1219`；**注：2026-12-20 单行顶栏修复后 light 已改为 `#F8FAFC`，见文末**）。该脚本依赖 CSP 现状的 `'unsafe-inline'`，未来收紧 CSP 需改用 hash/nonce 或外置（见 `KNOWN_ISSUES.md` §2.2）。`web/src/lib/theme/{theme,palette,contrast,motion}.ts` 提供 `themeStore`/`initTheme`/`setTheme`/`toggleTheme`/`syncThemeFromStorage`/`chartPalette(theme)`/`printingStore`/`initPrintTheme`/`resolveChartTheme`/`chartThemeStore`/`applyMotionPreference`；根布局 `onMount` 调 `initTheme()`、`initPrintTheme()`，监听 `storage` 事件跨标签页同步，卸载时清理监听。
- 切换入口：`ThemeToggle.svelte` 在 `AppShell` 顶栏第一行右侧（`variant="topbar"`，账号区最左）与登录页右上角（`variant="page"`），显示当前主题「深色/浅色」、`aria-pressed`、`aria-label`/`title`，键盘可达。默认深色。（2026-12-20 单行顶栏改造后位于右侧区搜索放大镜与账号区之间；仅顶栏变体 `<sm` 文字隐藏仅图标，登录页 `variant="page"` 所有宽度保留文字，见文末。）
- ECharts/打印/减弱动效：不能直接读 CSS 变量，`chartPalette(theme)` 提供与 token 对齐的浅/深 hex；趋势/Sankey/环图/告警时序/总览组件用 `$chartThemeStore` 派生 option/内联色（`resolveChartTheme` 在打印媒体强制浅色，`printingStore` 由 `initPrintTheme` 监听 `matchMedia('print')`/`beforeprint`/`afterprint` 维护），主题切换或打印状态变化即重绘；`EChart.svelte` 用 `applyMotionPreference` 在 `prefers-reduced-motion: reduce` 下强制 `animation: false` 并监听变化。打印调色板与 motion 有单测，但 Linux 系统打印/PDF 与真实打印机未做端到端人工复核。`web/src/lib/theme/tokens.test.ts` 解析 `app.css`/`app.html` 自动校验浅/深 token 完整性、只覆盖已知 token、`@media screen` 作用域、浅/深 palette 与 token 对齐、两套 WCAG 对比度阈值（正文/语义文字 ≥4.5:1，chip hover/按钮、级别信号对徽标底与 `line` 轨道、`topbar-field-line` 对 `topbar-field`、`topbar-line` 装饰值等）以及 `app.html` 预绘脚本。
- 总览视觉：不使用固定黑块或 `.overview-deck` 作用域，由语义 token 决定——默认深色主题下是方向 A 甲板（`canvas #071019`/`surface #0b1723`/`line #1c3142`/`signal #3bf0b0`），切浅色即方向 B 仪器台；`.ov-panel` 仅提供 1px 面板与 8px L 形角标。发光/渐变保持克制（仅 LED、级别点、细线、≤12% 填充），无大面积发光/扫描线/循环动画。浅色主题保留原外观；`DESIGN_SCIFI.md` 原「禁止暗黑/主题切换器」禁令已由用户确认解除并改写为双主题规范。

### `/api/v1/overview` 设计

- 新文件 `crates/sentinel/src/api/overview.rs`：`GET /api/v1/overview?window=1h|24h|7d`，默认 `24h`；只接受 `window`，`WindowPreset` 为 utoipa/`ToSchema` enum（精确匹配、不 trim、不大小写折叠；非法值或重复 `window` 如 `?window=1h&window=7d` → 400 `invalid_argument` `field=window`）；`from`/`to`、`sensor_id` 与告警筛选参数等未知参数被忽略不参与查询；所有已登录角色可读（401/403 走既有 RBAC）；ClickHouse 不可用或超时返回 503 `unavailable` `clickhouse is unavailable`。
- 查询与成本：窗口固定跨度与桶宽（1h=300s、24h=3600s、7d=86400s）；SQL 带 `ts >= from AND ts < to` 走按天分区裁剪；`alerts` 按 3 组 `tokio::join!` 并发（告警聚合、traffic、events；事件组内 DNS/TLS/HTTP 串行 count+top），共用 `storage.clickhouse.operation_timeout_ms` 共享超时；Top 签名/事件类型/来源/目标/端口/应用层值 LIMIT 10、协议 Top 12；趋势桶名义 1h=12/24h=24/7d=7、按 epoch 对齐可能为 13/25/8（`overview.rs` 注释已修正；`trend_bucket_count` 白名单算法，上限 `MAX_TREND_BUCKETS=366`；1h/24h/7d 最多 13/25/8 个桶，均远小于 366，`LIMIT 366` 不会截断），`flows` 用 `count()` 不用大基数 `uniq(flow_id)`；无 ClickHouse schema 变更。响应含 `window/alerts/traffic/events`，`alerts.trend` 每桶带 `count`/`high_count`/`severity_counts[4]`，`traffic` 新增 `trend: TrafficTrendPoint[]`，每点 `{ bucket, flows, bytes }`；两者共用同一 epoch 对齐桶网格与标签规则（最旧桶在前、零填充，首桶标签为 `window.from`，桶时间为 UTC RFC3339 微秒，前端显示北京时间）。traffic 原 totals 查询已替换为一条按桶聚合查询（同时返回 flows/bytes/packets 原始桶行），totals 由原始桶行求和，`packets` 只进 totals 不进 `trend`；协议分布查询不变，flows 扫描仍为 2 次。
- 缓存（Saturn 复审后最终语义）：`OverviewCache` 为 3 个固定 preset 槽（互不驱逐）；同一 preset 的并发 miss 共享一次 in-flight 装载，所有等待者收到同一结果（成功、错误或空结果都会共享一次）；装载结束即清除 in-flight，错误/空结果不持久缓存，下一次请求可重试；只有非空成功结果从装载完成时刻起缓存 30s。每个请求的 `query_timeout` 覆盖等待加加载全过程；发起请求被取消或超时时，守卫立即清除 in-flight 并以固定 503 `clickhouse is unavailable` 唤醒等待者（不挂起、不缓存）；不同 preset 的槽位独立、互不阻塞、互不驱逐。共享错误仍映射：503 固定文案，其它 500 `internal server error`（500 路径等待请求可能各自记录一次日志）。无按用户数据。
- 兼容与契约：`crates/sentinel/src/api/dashboard.rs` 仅抽取共用 helper（`where_clause`/`query_sankey`/`query_top_sources`/`query_top_targets`/`load_non_open_states`/`count_triage_rows`/`trend_bucket_count` 等），`/api/v1/dashboard` 行为与字段不变；`api/mod.rs` 新增路由、OpenAPI 路径与 14 个 schema（含 `WindowPreset` 与本次新增 `TrafficTrendPoint`）、契约断言（只文档化 `window` 且为 enum `["1h","24h","7d"]`，不接受筛选参数；`OverviewWindow.preset` 同样 enum）；`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已再生成（`schema.ts` 的 `WindowPreset = "1h" | "24h" | "7d"`、`TrafficOverview.trend`）；`web/src/lib/api/client.ts` 增 `listOverview`；`api_surface.rs` 路由表加 `/api/v1/overview`；新增 `crates/sentinel/tests/overview.rs`（非 ignored：401、非法/空白/大小写/重复 window 400、viewer RBAC、不可达 ClickHouse 503 固定文案；ignored：真 ClickHouse 空库/聚合/Top/窗口/缓存，使用独立测试库 `sentinel_p4_overview_test`；本次扩展 `traffic.trend` 与 `alerts.trend` 同网格、零填充、边界桶与按桶求和断言）。
- 时间分布条（`web/src/lib/components/overview/OverviewTimeline.svelte` + `web/src/lib/overview/timeline.ts`）：原时间刻度条升级为迷你分布图，`viewBox 0 0 1000 40` 分三层：y 0..22 告警堆叠小柱（按 `severity_counts` sev1..4 从下到上，颜色 `--color-sev1-signal`…`--color-sev4-signal`；`alertTotal` 取 `max(count, sum(severity_counts))`，`count < sum` 时以 sum 为总数，`count > sum` 的差额作为中性色 `--color-ink-4` 的「其他级别」段堆在最上层，`data-severity="other"`，各段高度之和严格等于柱高；全未知桶也可见并参与窗口最大值缩放；高度按桶 `alertTotal` 相对窗口最大 `alertTotal` 缩放，最大 22px、非零最小 2px）；y 24..30 流量细柱（独立低位带，`--color-signal-cyan`，按桶 flows 相对窗口最大 flows 缩放，最大 6px、非零最小 1px；字节只在 tooltip/汇总给出）；y 32..40 刻度轴。桶按真实时间区间裁剪到窗口比例，首尾部分桶较窄并覆盖整个窗口；同网格重复告警/流量点累加，乱序输入按时间排序，窗口外点过滤，6 位微秒 RFC3339 可解析；防御上限 `TIMELINE_MAX_BUCKETS=60`、`TIMELINE_MAX_TICKS=400`，超过时 `buildTimelineBuckets` 返回空桶（显示空基线与「当前视图暂无时间分布数据」汇总）、`buildTimelineTicks` 返回空数组（组件回退原相对刻度），正常预设最多 25 桶、61 刻度不会触发。有 from/to 时按 epoch 生成对齐刻度（1h 1 分钟细/5 分钟主；24h 30 分钟/1 小时；7d 6 小时/24 小时，含窗口左右端点，7d UTC 日桶边界显示为北京时间 08:00），无窗口回退原相对刻度。根节点不再 `aria-hidden`（`role="group" aria-label="时间分布"`），视觉 SVG `aria-hidden`，每桶有透明可聚焦 button（完整中文 `aria-label`，存在未知级别时追加「其他级别 N」）与 sr-only 窗口级汇总（前缀「时间分布（北京时间）：…」）；hover 进入显示 tooltip（北京时间范围、四级别、存在未知时的其他级别、字节/flows），纯 hover 移出即关闭；click 会聚焦桶按钮，焦点仍在按钮上时 mouseleave 不关闭，blur 或 Escape 关闭；键盘 Tab 聚焦显示、blur/Escape 关闭；tooltip 相对根节点定位在左右端时间行下方（不遮挡端点），内层 `w-[min(18rem,100%)]`，左侧用 CSS `clamp(0%, calc(center% - 9rem), calc(100% - 18rem))` 限制在容器内，`role="tooltip"`、`id="overview-timeline-tooltip"`，激活桶设置 `aria-describedby`，`pointer-events-none`、`print:hidden`；focus-visible 样式、激活桶淡色高亮、`motion-reduce:transition-none`、打印回退浅色 token。无数据或全零显示两条平基线、刻度轴与窗口端点，全零但存在桶时仍可聚焦查看 0 值，无桶时无按钮；总览模式传当前 overview 的 `alerts.trend`/`traffic.trend`/`from`/`to`/`bucket_seconds`，筛选视图传 null（显示刻度与平基线，不混入旧总览数据），显式自定义 `from`/`to` 的筛选视图仍隐藏整条时间轴与窗口分段；不新增网络请求或依赖。
- 时间分布条测试与交付：前端 `pnpm -C web test` 57 test files / 675 passed（`timeline.test.ts` 28 个用例，含重复同网格+未知组合；合并 #21/#22/#23 后最终全量），新增 `web/src/lib/overview/timeline.test.ts` 覆盖桶合并/部分桶裁剪、同网格重复点累加、乱序排序、窗口外点过滤、6 位微秒 RFC3339、60 桶/400 刻度防御上限、告警与流量缩放与最小高度、未知级别 other 段（部分/全未知/count<sum/重复+未知组合）、全零空态、1h/24h/7d 对齐刻度与 7d 08:00 边界、tooltip/`aria-label`（含其他级别追加）/窗口汇总文案；`web/src/lib/components/overview/layout.test.ts` 覆盖时间条静态契约（`data-testid`、根 `role="group"`/非 `aria-hidden`、SVG `aria-hidden`、token 含 `--color-ink-4`、tooltip `id`/`aria-describedby`/`w-[min(18rem,100%)]`/`top-full`/`pointer-events-none`/`print:hidden`、motion-reduce、总览/筛选传参）。后端单测 `cargo test -p sentinel --lib api::overview`（含 `fixed_presets_never_reach_the_trend_bucket_limit` 校验固定预设 13/25/8 桶小于 `MAX_TREND_BUCKETS=366`、`traffic_trend_adds_a_tail_bucket_for_nonaligned_windows`、`traffic_trend_zero_fills_missing_buckets_and_sums_totals_from_rows`），非 ignored 集成 `cargo test -p sentinel --test overview`，ignored 真 ClickHouse `SENTINEL_TEST_CLICKHOUSE=1 … cargo test -p sentinel --test overview -- --ignored --nocapture`（`overview_aggregates_empty_and_populated_windows` 覆盖 `traffic.trend` 与 `alerts.trend` 同网格、7d UTC 午夜桶、1h 300s 对齐、乱序/边界桶、`[from, to)` 半开区间边界与按桶求和），契约 `bash scripts/openapi-check.sh`。`scripts/ci.sh` 的 `clickhouse` 阶段在 `SENTINEL_TEST_CLICKHOUSE=1` 时运行 `clickhouse_migrate --ignored` 与 `cargo test --workspace --test overview -- --ignored`（`scripts/ci.sh:180-190`）；也可用上面的命令只跑 overview ignored。E2E 新增 `web/e2e/specs/overview-timeline.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例），`web/e2e/specs/` 共 16 个 spec；隔离远端全量 `scripts/ci.sh e2e` Playwright 51 passed（约 1.9m；新增 8 个时间条用例 + 既有 15 spec 43 个用例无回归），覆盖高低峰、非对齐 13/25/8 桶、窗口切换、全零与筛选空态、tooltip 键盘/Escape/blur/click+mouseleave、深浅主题 fill、三视口无横向溢出与 pageerror、未知级别 other 段；`pnpm -C web lint`、`pnpm -C web build` 通过。真实截图已生成到 `/tmp/opencode/overview-timeline-bars/`（8 张，尺寸见 `web/DESIGN_SCIFI.md` §9），由真实构建 WebUI + 真实 sentinel/Playwright 环境、mock `/api/v1/overview` 场景生成；tooltip 图已目视确认提示框在端点时间行下方未遮挡端点，未逐张人工视觉审查。

### 验证状态

- 后端首轮（隔离远端目录 `/home/debian/work/dashboard-overview-api`）：`cargo fmt --all -- --check` 通过；`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test -p sentinel --test overview --test dashboard` 通过（overview 1 passed / 1 ignored，dashboard 1 passed / 1 ignored）；`SENTINEL_TEST_CLICKHOUSE=1 … cargo test -p sentinel --test overview -- --ignored --nocapture` 为 1 passed（`overview_aggregates_empty_and_populated_windows`）；`bash scripts/openapi-check.sh` 为 `contract up to date`。审查修复后全量门禁（`scripts/ci.sh`，含 `SENTINEL_TEST_CLICKHOUSE=1` 的 clickhouse/e2e 阶段）已在隔离远端目录启动，结果未出前不在文档预记通过数字。
- 首轮全量 `cargo test --workspace --no-fail-fast`：仅 2 个既有环境目标失败，均为开发服务器 `/var/lib/sentinel` 权限导致——`-p sentinel --lib` 的 `backup::tests::force_cleanup_guard_rejects_dangerous_directories`（576 passed / 1 failed / 3 ignored）与 `-p sentinel --test api_surface` 的 `reads_are_open_to_every_role_and_settings_are_admin_only`（9 passed / 1 failed / 1 ignored，断言 `/api/v1/rules` 返回 500 而非 200，与本轮变更无关）；其它测试目标通过。**不要改目录权限或放宽测试逻辑来“修复”这两项**，它们是既有环境限制。
- 前端：此前隔离远端 `pnpm test` 真实输出为 **51 files / 587 tests**（原 44 / 530）；最终全量验证（含 `pnpm lint/check/test/build` 与后端 clickhouse/e2e）由 `scripts/ci.sh` 执行；后续单行顶栏改造后的全量门禁结果见文末「WebUI 单行顶栏与顶栏主题修复」（合并 #21 后 Vitest 56 文件 / 642 用例全部通过、E2E 43 passed；embed 在单行顶栏分支合并前退出码 0）。新增/更新测试覆盖主题（含打印调色板/`initPrintTheme`）、motion、token 对比度与色板对齐、overview 纯函数/图表/请求（含未知级别、Top 12 协议、应用层空 top、自动刷新重置）、dashboard/alerts 图表双主题、筛选视图 preset→RFC 3339 范围查询与参数兼容、`DEFAULT_LANDING='/dashboard'`。
- 隔离远端目录注意：`/home/debian/work/sentinel-p1` 曾被并发会话覆盖，本轮改用 `dashboard-overview-api` / `dashboard-overview-web`，避免与其它任务互相踩工作树；后续并发任务不要复用共享旧目录名。
- 已知限制：总览无环比（`overview` 不返回前一窗口）；无传感器 sparkline（`/api/v1/sensor` 无历史序列）；Top 展示上限 10（协议 Top 12）；筛选视图不显示全局流量/应用层/Top 端口/最近告警模块；总览默认窗口 24h；趋势桶名义 12/24/7，按 epoch 对齐可能为 13/25/8（与 `/api/v1/dashboard` 同口径）；筛选视图显式 `from`/`to` 时页头隐藏窗口分段，需移除「时间范围」chip 才能切预设；告警趋势图中未知告警级别不单独堆叠（只计入总数并有图下文字注记），页头时间分布条则将差额堆为中性色「其他级别」段（浅色主题下与 sev4 较接近，但 tooltip/aria 文案可区分）；流量协议最多 12 条但色板仅 10 色（第 11/12 条复用第 1/2 色）；真实浏览器打印预览/PDF 的 `beforeprint`→ECharts 重绘时序与 Linux 打印未做人工端到端验证；显式 `from/to` 自定义范围 UI、Sankey 资产组 DOM 按钮键盘操作、`prefers-reduced-motion` 下 ECharts 重绘无专门 E2E；除顶部导航由 `top-nav.spec.ts` 覆盖 320×640 外，1280 宽与其余页面 320/375 窄屏未人工复查（现有 responsive E2E 为 1920/1440/1366/1080/720 五视口六页面无横向溢出 + KPI 网格）；`tokens.test.ts` 不校验 `prefers-contrast`（CSS 规则）；真实构建截图输出到 `/tmp/opencode/overview-shots/`（由截图任务产出，最终文件名以其目录为准）。时间分布条仅展示当前总览窗口，不能缩放或与下方图表联动选区间；7d 桶为 UTC 日桶，边界在页面上显示为北京时间 08:00；筛选视图不展示告警/流量分布（预设窗口只显示刻度与平基线，自定义范围隐藏整条）；E2E 已覆盖 16 个 spec（合并后 Playwright 51 passed）与 8 张 mock overview 场景截图，截图未逐张人工视觉审查。

## WebUI 顶部导航（2026-12-20，分支 `top-nav`）

### 外壳与布局

- `web/src/lib/components/AppShell.svelte` 将原左侧纵向导航栏改为单一 sticky 顶部 `<header>`（`sticky top-0 z-30 border-b border-topbar-line bg-topbar`）两行结构：第一行保留品牌链接 → `/dashboard`、统一检索表单（`form role="search"` + `#global-search` + 按钮「检索」/「跳转中…」）、`ThemeToggle variant="topbar"`、开放模式 badge「开放模式 · 匿名」或用户名+角色 badge（管理员/分析员/只读）+「账号角色 …」+「退出登录」/「退出中…」；`searchError`/`logoutError` 提示条仍在 header 之后。第二行为全局唯一的 `nav[aria-label="主导航"]` 横向导航（`flex min-w-0 items-stretch gap-1 overflow-x-auto border-t border-topbar-line px-2 sm:px-3`）。
- 导航 8 项顺序与中文标签不变：总览（`/dashboard`）、告警 Triage（`/alerts`）、流量（`/flows`）、事件（`/events`）、规则（`/rules`）、资产（`/assets`）、传感器（`/sensor`）、设置（`/settings`）；每项带 16×16 内联 SVG 图标（`AppShell.svelte` 的 `navIcons`），`nav.ts` 的 `pending` 项显示「建设中」小标签。当前项 `aria-current="page"`，激活样式为底部 2px `topbar-accent` 信号条 + `bg-topbar-line/40` 半透明底 + `font-semibold text-topbar-ink`；非当前 `text-topbar-muted`，hover `bg-topbar-line/30 text-topbar-ink`，`focus-visible` outline 用 `topbar-accent`（负偏移 `-outline-offset-2`）；导航项 `h-10 shrink-0 whitespace-nowrap`。
- 删除桌面侧栏（原 `aside w-48`）与 lg 以下第二套换行导航；DOM 只保留这一套 nav。窄屏/移动端策略为导航行容器内 `overflow-x-auto` 横向滚动：不折行、不遮挡内容、无页面级横向溢出；取舍是不用汉堡折叠菜单（保持全部入口始终可见、不引入开合状态与新交互，并兼容 E2E 的 `nav[aria-label="主导航"] a:visible` 选择器）。
- 新增 skip link「跳到主要内容」→ `#main-content`（`sr-only`，聚焦可见）；`let headerHeight = $state(0)` + `<header ... bind:clientHeight={headerHeight}>`（Svelte 5 维度绑定，ResizeObserver 驱动）实测 sticky header 高度，`<main id="main-content" tabindex="-1">` 兜底类名 `mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-[12rem] p-3 sm:scroll-mt-[6.5rem] sm:p-4 lg:p-6`，并在测量后写 inline `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（`headerHeight` 为 0 时不写 inline，使用类名兜底）。这样 Enter 后滚动落点在 sticky 两行 header 下方，覆盖窄屏 320 已登录账号区折行、经典滚动条占用导航行等情况。当时页脚为 `SENTINEL P3 · WebUI` 文案与 GeoIP/规则源许可外链（2026-12-21 起已精简为产品名 `Sentinel` +「关于与许可」(`/about`) 链接 + MaxMind/DB-IP 简要署名，原 `SENTINEL P3 · WebUI` 与规则源摘要已移出，见文末「关于与许可页与页脚精简」）。顶栏不新增传感器/摄取状态指示：传感器健康仍只在总览页 `OverviewHeader` 展示，顶栏右侧保留原有元素。
- 未改 token 值/未新增语义 token/未改 `web/src/app.css`；打印样式未变（深色 token 覆盖仍在 `@media screen` 内）；主题持久化与 `app.html` 预绘脚本未动；后端/API/OpenAPI 未改。

### 纯逻辑、测试与文档

- `web/src/lib/nav.ts` 新增 `isNavActive(pathname, href)` 纯函数（精确路径或 `href + '/'` 嵌套子路径匹配，前缀相似的兄弟路径如 `/alertsx`、`/dashboardx` 不误判），`AppShell.svelte` 使用该函数判定当前项。新增 `web/src/lib/nav.test.ts` 覆盖 8 项顺序/中文标签/href 唯一/描述非空，以及 `isNavActive` 的精确、嵌套子路径（肯定断言单列：`/alerts/alert-123`、`/dashboard/`、`/dashboard/overview`、`/settings/users`）、相似前缀（含 `/dashboardx` 相同前缀负例）、根路径与 `/login` 不激活总览等边界；本轮合并后 Vitest 通过（其中 `layout.test.ts` 来自 #19；合并 #21 与单行顶栏改造后为 56 文件 / 642 用例全部通过，合并总览时间分布条后为 57 文件 / 675 用例全部通过）。
- E2E：`web/e2e/specs/top-nav.spec.ts`（单行顶栏改造后当前 6 个用例）：桌面用例断言唯一 `nav[aria-label="主导航"]`、8 项顺序与 href、`aria-current="page"` 随点击切换、品牌链接回 `/dashboard`；视口用例覆盖 1920×1080 / 1440×900 / 1080×1080 / 720×900 无页面级横向溢出，以及 720×900 与 320×640 窄视口中「设置」位于导航可视范围并可点击（320×640 显式断言导航 `scrollWidth > clientWidth` 且可滚到 `scrollLeft > 0`、「设置」矩形落在 nav 左右边界内，不再条件跳过；页面无横向溢出）；键盘用例覆盖 skip link「跳到主要内容」→ `#main-content` 与 Tab 顺序经过全部 8 个导航链接且焦点可见，helper `readScrollMargin`/`expectScrollMarginCoversHeader` 与 `readSkipLinkState`/`expectSkipLinkSettled` 用 `expect.poll` 断言 `scrollMarginTop > 0 && >= headerHeight + 2`、hash/焦点落到主内容、`scrollY < scrolledFromTop`、`mainTop >= headerBottom - 2` 等；顶栏既有元素（主题切换、用户名/角色/退出登录、开放模式匿名 badge）在 1440/720/320×640 两种模式下均有断言，并在 320×640 已登录场景跑完整 skip-link 流程；并复核既有 spec。E2E spec 总数由 11 变为 12（`ntp-settings.spec.ts` 已存在），与 `overview-card-height.spec.ts` 合计 13；#21 新增 `rule-source-labels.spec.ts` 后 14，本次单行顶栏新增 `topbar-search.spec.ts` 后共 15；总览时间分布条新增 `overview-timeline.spec.ts` 后共 16。
- 文档同步：`web/DESIGN_SCIFI.md`（增量摘要、§3/§3.1/§3.2/§3.3、§6、§7、§8.1/§8.2/§8.3/§8.4/§8.5）、`web/DESIGN_OVERVIEW.md`（§5/§6/§11/§13/§17.1/§17.3/§17.5）、`web/README.md`（应用壳说明、统一检索表单、E2E 清单）、`docs/USER.md`（顶部导航、响应式与 skip link）、`docs/CHANGELOG.md` 顶部新增条目、`docs/PLAN.md`（P3 WebUI 任务列表中的侧栏改为顶部导航）、本文件。旧侧栏描述仅保留在历史记录或明确标注「已删除/设计期」的上下文中。

## WebUI 单行顶栏与顶栏主题修复（2026-12-20，分支 `topbar-row`）

> 本节记录对上一节「WebUI 顶部导航（两行结构）」的取代性改造；上一节保留为历史记录，当前实现以本节为准。

### 单行顶栏布局

- `web/src/lib/components/AppShell.svelte` 顶部 `<header>`（`sticky top-0 z-30 border-b border-topbar-line bg-topbar`，`bind:clientHeight={headerHeight}`）由两行收为单行不换行：内层 `flex min-h-14 items-center gap-1.5 px-2 sm:gap-3 sm:px-4`，无 `flex-wrap`。顺序为品牌链接 → 全站唯一 `nav[aria-label="主导航"]`（`flex h-14 min-w-0 flex-1 items-stretch gap-1 overflow-x-auto`，同行占满中间、无 `border-t` 分隔）→ 右侧区 `flex shrink-0 items-center gap-1 sm:gap-2`。
- 品牌响应式退化：链接 `aria-label="SENTINEL 总览"`、`shrink-0`；30×30 内联 SVG 图标始终显示，词标容器 `hidden flex-col leading-tight md:flex`（`<md` 仅图标，`md+` 显示 `SENTINEL`），副标题 `被动网络安全监测 · 监听台` 为 `hidden text-[11px] text-topbar-muted wide:block`（仅 `wide+` 即 1440px 显示）。导航链接 `shrink-0 whitespace-nowrap`、不固定 `h-14`（由导航容器 `h-14` + `items-stretch` 自适应高度），16×16 图标 `hidden h-4 w-4 shrink-0 wide:block`（仅 `wide+` 显示），文字标签始终显示；8 项顺序与标签不变（总览、告警处置、流量、事件、规则、资产、传感器、设置）。1440/1080 视口 8 项完整显示；更窄只在导航容器内横向滚动，不折行、不产生页面级横向溢出；320×640 下同样可滚到「设置」并点击、无页面级溢出。
- 右侧区顺序：统一检索放大镜按钮 → `ThemeToggle variant="topbar"` → 开放模式 badge「开放模式 · 匿名」或用户名+角色 badge（管理员/分析员/只读）+ 仅 `wide+`（1440）的「账号角色 …」+「退出登录」/「退出中…」。用户名 `<sm` 隐藏（`max-w-24 xl:max-w-32`）；退出按钮 `btn btn-ghost btn-sm px-2`。
- `ThemeToggle.svelte` 按 `variant` 区分：仅 `variant === 'topbar'` 时文字 `hidden text-[12px] leading-none sm:inline`（`<sm` 仅图标）；登录页 `variant="page"` 使用 `text-[12px] leading-none`，所有宽度保留「深色/浅色」文字；两者均保留 `aria-pressed`/`aria-label`/`title`/`onclick`。
- skip link「跳到主要内容」与 `#main-content` 保留；`<main>` 兜底类 `mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-20 p-3 sm:p-4 lg:p-6`（原 `scroll-mt-[12rem] sm:scroll-mt-[6.5rem]` 改为 `scroll-mt-20`），`headerHeight > 0` 时仍写 inline `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（ResizeObserver 驱动）适配单行实际高度；页脚（2026-12-21 起已精简为产品名 `Sentinel` +「关于与许可」链接 + MaxMind/DB-IP 简要署名，原 `SENTINEL P3 · WebUI` 与规则源摘要移出，见文末）。

### 统一检索浮层

- 常驻输入框 + 提交按钮改为 `ThemeToggle` 左侧的放大镜图标按钮：`type="button"`、32×32 方角（`inline-flex h-8 w-8`，`bg-topbar-field`、`border-topbar-field-line`，展开态 `border-topbar-accent bg-topbar-line/40`，hover `border-topbar-accent bg-topbar-line/40`，`focus-visible:outline-topbar-accent`），16×16 内联放大镜 SVG（`aria-hidden`/`focusable="false"`），`aria-label="统一检索"`、`title="统一检索"`、`aria-expanded={searchOpen}`、`aria-controls` 仅展开时指向 `global-search-panel`（收起为 `undefined`）。
- 展开态 `{#if searchOpen}` 在 `header` 内渲染绝对定位浮层：`absolute inset-x-2 top-full z-40 mt-1 border border-topbar-field-line bg-topbar p-2 sm:inset-x-auto sm:right-4 sm:w-[28rem] sm:p-2.5`，内含 `form id="global-search-panel" role="search" aria-label="统一检索"`、`sr-only` label `for="global-search"`、输入框 `#global-search`（`type="search"`，36px，`bg-topbar-field border-topbar-field-line`、文字 `topbar-ink`、占位 `topbar-muted`、聚焦 `topbar-accent`）、提交按钮 `btn btn-primary btn-md`（保持「检索」/「跳转中…」与 disabled）和关闭按钮（32×32，`aria-label="关闭检索"`、`title="关闭检索"`，`closeSearch(true)` 归还焦点）。
- 交互与可访问性：展开后 `await tick()` 再 `searchInputEl?.focus()` + `select()`；展开期间注册 `document` 捕获 `pointerdown`（目标不在浮层且不在触发按钮内则收起，不归还焦点）与 `window` 捕获 `keydown`（`Escape` 时忽略 `isComposing`/`defaultPrevented`：仅当焦点在浮层内或触发按钮上才 `preventDefault()` + `stopPropagation()` 并收起归还触发按钮焦点；焦点在页面其他位置时只 `closeSearch(false)` 不阻止事件传播，让告警抽屉/对话框的 `Esc` 继续生效），收起时清理监听；`afterNavigate` 在路由变化（含浏览器前进/后退）时自动收起浮层；提交逻辑不变（`parseSearchQuery(searchInput)`，六种输入与跳转映射不变），`goto` 成功后收起浮层并把焦点还给触发按钮，失败设 `searchError`；输入变化清除 `searchError`；关闭浮层（`closeSearch`）同时清空 `searchError`，重新展开（`toggleSearch`）也清空旧 `searchError`；`goto` 失败/中止仅当 `searchOpen` 仍为真时才设置 `searchError`（避免浮层关闭后留下不可见陈旧错误）。检索错误只在浮层内显示一处（`role="alert"`、左 3px `warn` 边、带「关闭」清除），`logoutError` 横幅独立、不共存于正常检索流程；已移除 header 下方外部错误条，避免开/关浮层时主内容布局跳动；`logoutError` 仍在 header 下方。

### 浅色顶栏根因与修复

- 根因：`web/src/app.css` 的 `@theme static` 浅色默认块沿用深色顶栏 token（`topbar #0b1219` 等），导致切到浅色主题后顶栏仍是深色，与浅色页面不协调。修复：`@theme static` topbar token 改为浅色值——`topbar #f8fafc`、`topbar-line #cbd6e0`、`topbar-ink #0c1720`、`topbar-muted #4b5c69`、`topbar-accent #0b6e4f`、`topbar-field #ffffff`、`topbar-field-line #7b8b9a`；`@media screen { :root[data-theme='dark'] }` 覆盖保持 `topbar #08111a / topbar-line #1c3142 / topbar-ink #f1f5f9 / topbar-muted #9fb0be / topbar-accent #3bf0b0 / topbar-field #0b1723 / topbar-field-line #54738a` 不变。
- `web/src/lib/theme/theme.ts` 的 `THEME_COLORS.light` 由 `#0B1219` 改为 `#F8FAFC`（dark 仍 `#071019`）；`web/src/app.html` 首屏预绘脚本的 `meta[name=theme-color]` 改为 `theme === 'light' ? '#F8FAFC' : '#071019'`；`<html data-theme="dark">` 默认深色与 `'light'` 持久化逻辑不变。`tokens.test.ts` 新增/更新校验：浅色 topbar 与黑底 >10:1、深色 topbar 与白底 >10:1 且两者不同；`topbar-field-line` 对 `topbar-field` 与 `topbar` 均 ≥3:1；`topbar-ink`/`topbar-muted` 对 `topbar-field` ≥4.5:1；`topbar-line` 浅色断言 `#cbd6e0`。

### 测试、文档与截图

- 单测：新增 `web/src/lib/components/appshell-topbar.test.ts`（Vitest/node 读 `AppShell.svelte`/`ThemeToggle.svelte` 源码，9 个用例，覆盖单行 header/唯一 nav/无换行/品牌与图标断点退化/导航链接不固定 `h-14`（容器 `items-stretch`）/右侧区顺序/用户名 `max-w-24 xl:max-w-32`/「账号角色 …」`wide:inline`/搜索触发与浮层 aria（`aria-controls` 仅展开、`form role="search" aria-label="统一检索"`）/自动聚焦、`Escape` 忽略 `isComposing`/`defaultPrevented` 且仅在浮层/触发按钮内阻止并归还、外部点击、`afterNavigate`、关闭/重新展开清空 `searchError`、`goto` 失败仅在 `searchOpen` 时置错、不存在外部错误条、复用提交与浮层内单处检索错误（`logoutError` 独立）/skip link 与动态 `scroll-margin-top`/无硬编码色值/ThemeToggle 按 variant 区分标签）；更新 `web/src/lib/theme/tokens.test.ts`（新增深色 7 个 topbar token 精确值与 `topbar-accent` on `topbar-field` ≥4.5）与 `web/src/lib/theme/theme.test.ts`（见上）。2026-12-20 审查修复后复测（单行顶栏分支）：`scripts/ci.sh web openapi` 退出码 0：lint 通过、svelte-check 0 errors（2 条既有 `AlertDrawer.svelte` warning）、Vitest **56 个测试文件 / 641 个用例全部通过**（新增 1 条 token 断言）、OpenAPI contract up to date；`scripts/ci.sh embed` 退出码 0（web build 成功、release 构建通过，`_app/immutable/entry/start.DzDS_K1M.js` 嵌入 `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）；日志 `/tmp/opencode/topbar-fix2-{web-openapi,e2e,embed}.remote.log`。合并 #21（`991afd1`）后在隔离目录 `/home/debian/work/topbar-rebase` 复测：`scripts/ci.sh web openapi` 退出码 0、Vitest **56 个测试文件 / 642 个用例全部通过**（并入 `format.test.ts` 的规则源说明断言）、`scripts/ci.sh e2e` 退出码 0（Playwright **43 passed**，约 1.5m，含 `rule-source-labels.spec.ts` 2 个用例），日志 `/tmp/opencode/topbar-rebase-gates.log`；再合并总览时间分布条（#23）后在隔离目录 `/home/debian/work/overview-timeline-rebase` 复测：Vitest **57 个测试文件 / 675 个用例全部通过**、`scripts/ci.sh e2e` Playwright **51 passed**（约 1.9m）。
- E2E：`web/e2e/specs/top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例：单行顶栏/几何/1080 认证态/Tab/skip link/窄屏）、`web/e2e/specs/theme.spec.ts`（2 个用例：新增浅/深顶栏与搜索输入颜色断言，通过 `expect.poll` 仅等待 `header` 子树内目标上的动画/过渡结束（不受页面骨架 `animate-pulse` 影响，无固定 sleep），登录页 320 保留文字标签）同步更新，新增 `web/e2e/specs/topbar-search.spec.ts`（8 个用例：默认收起、1440/720/640/320 展开聚焦与浮层在视口内、`Esc` 仅在焦点位于浮层/触发按钮时阻止并归还焦点（焦点移出时 window 冒泡探针验证页面级监听收到未 `defaultPrevented` 的 Escape）、关闭按钮点击并归还焦点、外部 pointerdown/再次点击关闭、有效查询跳转并收起且触发按钮重新获得焦点、非法输入浮层内 `role=alert`（正常检索流程页面仅一处，`logoutError` 横幅独立）并可修正、错误态关闭后重新展开无残留 alert/旧错误文本、路由/历史后浮层关闭）；E2E spec 总数 13 → 14（合并 #21 的 `rule-source-labels.spec.ts`）→ 15（本次 `topbar-search.spec.ts`）→ 16（总览时间分布条 `overview-timeline.spec.ts`）；单行顶栏分支合并前 `scripts/ci.sh e2e` 退出码 0，Playwright **41 passed**（约 1.4m）；合并 #21 后复测 Playwright **43 passed**（约 1.5m）；合并 #23 后 Playwright **51 passed**（约 1.9m），无失败、无 ClickHouse 超时。
- 文档同步：`web/DESIGN_SCIFI.md`（增量摘要、§1.2、§2.1/§2.2、§3/§3.1/§3.2/§3.3、§7、§8.1/§8.2/§8.3/§8.5、§9）、`web/DESIGN_OVERVIEW.md`（§17.1/§17.3/§17.5）、`web/README.md`（应用壳、统一检索、E2E 清单）、`docs/USER.md`（顶部栏与检索、主题、响应式与测试）、`docs/CHANGELOG.md`（未发布条目）、本文件。
- 截图：真实构建截图仍为 `/tmp/opencode/topbar-v2/`（共 16 张：`topbar-v2-{dark,light}-{1920,1440,1080,720,320}.png` 10 张 dashboard、`topbar-v2-search-{dark,light}-{1440,320}.png` 4 张搜索展开态、`topbar-v2-auth-{dark,light}-1440.png` 2 张登录态；远端与本机一致；审查修复未改变顶栏/主题在截图视口的呈现）。
- 已知限制/未覆盖：角色不一致（`effective_role !== role`）的种子账号 E2E 未覆盖（靠 `wide:inline` 断点与源码断言保证 1080 隐藏）；Firefox/Windows 经典滚动条平台未实测（导航链接靠容器 `items-stretch` 自适应高度缓解裁切）；`Escape` 与告警抽屉/dialog 同时在焦点的组合场景仍无专门 E2E（已补 `window` 冒泡探针验证焦点移出浮层时页面级监听收到未 `defaultPrevented` 的 Escape，并靠焦点范围实现与用例覆盖）。

## 规则源功能化中文名、说明与格式标签（2026-12-21 客户界面文案同步）

- **前端纯映射**：`web/src/lib/rules/format.ts` 按源名与 `format` 纯映射功能化中文显示名、简短说明与格式标签；覆盖默认四源 `et/open`、`abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、`abuse.ch/urlhaus` 及 `ipsum`、`local`、历史兼容源 `abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3`；未知或自定义源不渲染固定说明（保留原源名/格式，不做猜测）。后端 `RuleSourceView`/`SettingsRuleSource` 不新增 description 字段，未改 API/OpenAPI/`schema.ts`/配置。
- **展示位置与样式**：设置页规则源卡片与规则页 `RuleSourcesPanel` 源名列显示功能化中文名与简短说明（`data-rule-source-description`，`text-[11px] leading-snug text-ink-3 break-words`，位于 `min-w-0` 容器内）；禁用或未配置访问密钥的源仍显示，不挤压右侧 `flex shrink-0 flex-wrap` 徽标组，不改变启停/状态/访问密钥逻辑、`role="list"` 名「规则源列表」、既有 `data-*` 与 RuleSourcesPanel grid 列模板。规则源行不再展示上游 URL 与品牌许可长摘要，改为提供到 `/about`（「关于与许可」）的许可与署名入口；真实上游来源与许可映射保留在 `/about`、`docs/THIRD_PARTY.md` 与 `deploy/rules/LICENSES.md`。源类型按 `format` 映射为中文标签：`rules`→检测规则、`tar.gz`→规则归档、`feodo-csv`→CSV 威胁列表、`ip-list`→IP / CIDR 列表。
- **文案**：`et/open`「通用威胁检测规则」/「覆盖常见攻击与恶意行为的通用检测规则」；`abuse.ch/sslbl-cert`「恶意证书指纹规则」/「按 TLS 证书指纹拦截已知恶意证书」；`abuse.ch/threatfox`「恶意软件情报规则」/「按 IP、域名、URL 等指标识别恶意软件活动」；`abuse.ch/urlhaus`「恶意 URL 拦截规则」/「精确匹配并拦截恶意 URL」；`ipsum`「恶意扫描 IP 规则」/「汇总高风险 IP，拦截扫描与滥用主机」；`local`「本地自定义规则」/「由部署方自行维护的本地规则」；`abuse.ch/feodotracker`「僵尸网络 C2 规则（历史兼容）」/「拦截僵尸网络命令与控制地址（历史兼容来源）」；`abuse.ch/sslbl-ja3`「恶意 TLS 指纹规则（历史兼容）」/「按 TLS 客户端指纹拦截已知恶意程序（历史兼容来源）」。许可与上游事实仍以 `deploy/rules/LICENSES.md` 与 `docs/THIRD_PARTY.md` 为准。
- **测试与文档**：`web/src/lib/rules/format.test.ts` 覆盖默认四源、`ipsum`/`local`/历史源与未知源的新显示名、说明与格式标签断言；`web/e2e/specs/rule-source-labels.spec.ts` 更新为功能化中文名/说明、`/about` 许可入口与不展示上游 URL/许可摘要；E2E spec 文件数当时 19 个（含 `no-upstream-names.spec.ts`；告警详情抽屉重排新增 `alert-detail-layout.spec.ts` 后 20 个（20 spec / 81 passed）；签名中文化新增 `signature-localization.spec.ts` 后当前 21 个）；当时门禁 Vitest 59 个测试文件 / 731 个用例、Playwright 19 个 spec / 72 passed。文档同步 `docs/CHANGELOG.md`、`docs/USER.md`（§4.1/§7）、`web/README.md`、`web/DESIGN_SCIFI.md`（§5.6/§8 E2E 计数）、`web/DESIGN_OVERVIEW.md` 与本文件。

## WebUI 说明浮层 InfoHint 与 NtpPanel 试点（2026-12-21，分支 `infohint`）

- **组件 API 与结构**：新增 `web/src/lib/components/InfoHint.svelte` 与定位纯函数
  `web/src/lib/components/infohint-position.ts`。props：`text: string |
  Snippet`（空/纯空白不渲染 DOM）、`label?`（`aria-label` 为 `查看「${label}」说明` 或
  `查看说明`）、`placement?: 'top' | 'bottom'`（默认 `bottom`，空间不足翻转）、`variant?:
  'default' | 'topbar'`、`id?`（空/空白回落
  `info-hint-${$props.id()}`）、`class?`、`title?`（原生透传，避免与浮现文案重复）。稳定
  marker：`data-info-hint-root`、`data-info-hint-trigger`、`data-info-hint-tooltip`，浮层带
  `data-placement`。触发器为 24×24 `type="button"` + 内联 14px
  圆圈感叹号（`!`）SVG；`aria-controls` 仅打开时指向浮层 `id`；字符串 `text` 额外渲染常驻 `<span
  id="${resolvedId}-desc" class="sr-only">{text}</span>` 且 `aria-describedby`
  常驻指向它，snippet 打开时 `aria-describedby` 指向浮层 `id`。浮层 `role="tooltip"`、`fixed
  z-[60]`、`pointer-events-none`、`w-[min(18rem,calc(100vw-16px))]`（不写内联宽度覆盖
  CSS）、`text-[12px]`、方角无阴影、`print:hidden`。
- **portal 与定位**：浮层通过组件内 `portal` Svelte
  action（`document.body.appendChild(node)`，destroy 时 `node.remove()`）挂到
  `document.body`，源码中与根 span 平级（根元素无 `span>div`）；`z-[60]` 不再被困在 `AppShell`
  sticky header（`z-30`）等堆叠上下文，也不受祖先 `overflow`/`transform`/`contain` 影响。位置计算以
  `getBoundingClientRect()` 实测 trigger 与 tooltip 宽高，视口取
  `document.documentElement.clientWidth/clientHeight`；`computeInfoHintPosition`
  在 `tooltip.width > 0` 时用实测宽度夹紧（仅未测量时回退 CSS 公式 `min(288px,
  viewport-16px)`），保留 8px 边距、6px 间距与上下翻转；`text`/snippet prop 变化会重测。
- **交互、焦点与 Escape 策略**：hover/focus
  显示；点击常显（`pinned`，鼠标移开保持）、再次点击关闭；键盘焦点离开组件根（blur 的 `relatedTarget` 不在 root
  内）**一律关闭（包括 pinned）**；外部 `pointerdown`（trigger/root/tooltip
  之外）、`scroll`、`resize` 关闭；`SCROLL_DISMISS_GUARD_MS=100` 忽略打开后 100ms
  内的滚动事件（避免聚焦屏外触发器时刚打开即关）；动态 `text` 变空时自动关闭并清监听；全页单实例靠 `window` CustomEvent
  `sentinel:infohint-open`。Escape 仅在浮层打开期间注册 `window` capture `keydown`，先检查
  `open`/`isComposing`/`Escape`/`event.defaultPrevented`，仅当焦点在 trigger 或 root
  内才 `preventDefault`+`stopPropagation`+`stopImmediatePropagation`
  并关闭归还焦点；焦点在外部（对话框/抽屉/搜索浮层）只 `closeHint(false)`，不阻止、不抢焦点、不拉回 trigger。卸载
  effect 只移除监听，不再写 state。
- **试点位置**：`web/src/lib/components/settings/NtpPanel.svelte` 两处——`NTP 服务器配置`
  标题旁（原常显保存/安全提示 `NTP_CONFIG_HELP`）与每行 NTP 服务器输入框右侧（原常显格式帮助
  `NTP_SERVER_HELP`，行内保留 `<span id="ntp-server-N-help" class="sr-only">` 与
  `input[aria-describedby]` 契约）；文案逐字不变，未改后端/API/OpenAPI/保存流程。
- **测试与文档**：`web/src/lib/components/infohint.test.ts` 24 个用例（锚定唯一
  `data-info-hint-*` 的静态契约、portal、Escape 焦点策略、焦点离开关闭、动态空文本、滚动守卫、位置纯函数含
  `tooltip.width=360` 在 1024 视口夹到
  `left=656`）；`web/e2e/specs/info-hint.spec.ts` 15 个常规用例 + 截图用例（新增焦点移出后 Escape
  探针 ≥1 且不抢焦点、NtpPanel 真实确认对话框共存时 Escape 正常关闭并归还打开按钮、滚动后聚焦屏外触发器等待 200ms
  仍可见、720×360 底部翻转 `data-placement="top"` 与 6px 间距、1440/720/320 水平居中/8px 夹紧与
  6px 垂直间距、20px 根字号 1024/320 实测宽度不溢出），E2E spec 当时共 17 个（合并关于与许可页后 18 个，最终 19 个）。`scripts/ci.sh web
  openapi e2e embed`（`SENTINEL_TEST_CLICKHOUSE=1`）结果：后续最终门禁 Vitest **59 个测试文件 / 731
  个用例**通过、Playwright **19 个 spec / 72 passed**、OpenAPI up to date、embed 退出码 0；12 张真实截图在
  `/tmp/opencode/infohint-shots/`（`infohint-{theme}-{width}x{height}-{title|server}.png`）。文档同步
  `docs/CHANGELOG.md`、`docs/USER.md`、`web/README.md`、`web/DESIGN_SCIFI.md`（顶部增量、§4.3、§8.1
  spec 计数、§9）与本文件。
- **已知未覆盖/技术债**：snippet 内部内容变化若 snippet 函数身份不变无法自动重测（依赖 `text` prop 身份，已在
  effect 跟踪）；E2E 仅覆盖 NtpPanel 的字符串 text 试点，snippet/空 text/自定义 id/class/title
  运行时由静态契约覆盖；未在 Firefox/Windows 经典滚动条平台实测 `documentElement.clientWidth` 与
  `100vw` 差值；`scroll` 守卫 100ms 为经验值，超长平滑滚动仍可能关闭浮层（预期行为）。

## 关于与许可页与页脚精简（2026-12-21，分支 `about-license`）

- **页面与路由**：新增只读路由 `/about`「关于与许可」（`web/src/routes/about/+page.svelte`），匿名、登录、开放模式（`require_auth=false`）与后端不可达时均可访问；入口为登录页底部链接与全局页脚组件（`web/src/lib/components/AppFooter.svelte`，由 `AppShell.svelte` 与 `/about` 匿名独立框架渲染）的「关于与许可」链接，直接访问 `/about` 亦可。页面展示产品信息（版本由 `GET /api/v1/health` 动态获取，失败降级；自身许可 Apache-2.0 与仓库 <https://github.com/GloamingCN/Sentinel>）、开源组件（WebUI 与 Rust 主要依赖；运行组件 Suricata、ClickHouse 服务端、Debian `trixie-slim` 基础镜像）、威胁情报/规则源许可与署名（ET Open、SSLBL、URLhaus、ThreatFox、IPsum、本地规则与历史 Feodo 源）与 GeoIP 署名（MaxMind 完整署名句 + DB-IP CC BY 4.0 链接）；ClickHouse 以镜像/二进制形式随发行介质附带时的声明义务、Debian 基础镜像许可/归属、Suricata 随发行形态附带义务、ThreatFox/URLhaus 商业使用订阅与历史 Feodo 源当前适用条款等条目标注“待法务确认”。
- **页脚**：`AppFooter.svelte`（由 `AppShell.svelte` 与 `/about` 匿名独立框架两处渲染的全局页脚）移除 `SENTINEL P3 · WebUI` 文案与规则源许可长摘要，精简为产品名 `Sentinel`、「关于与许可」(`/about`) 链接与 MaxMind/DB-IP 简短署名；合规必须可达的 MaxMind 完整署名句（<https://www.maxmind.com>）与 DB-IP 链接（锚文本「IP Geolocation by DB-IP」，<https://db-ip.com>，CC BY 4.0）保留，`/about` 同样展示这两项。规则源完整许可与署名收拢至 `/about` 与 `docs/THIRD_PARTY.md`。
- **文档与测试**：`docs/THIRD_PARTY.md` 补录 ClickHouse 服务端、Debian `trixie-slim` 基础镜像、历史 `abuse.ch/feodotracker` 自定义源与依赖许可复核，并在 §5/§6/§7 更新 `/about` 与页脚署名要求、列出待法务确认项；同步 `deploy/rules/LICENSES.md`、`docs/USER.md`（新增 §10「关于与许可（/about）」与 §4.1 页脚描述）、`docs/CHANGELOG.md`、`web/README.md`。新增 E2E `web/e2e/specs/about-license.spec.ts`（覆盖 `/about` 匿名/登录/开放模式与后端不可达入口、页脚精简/署名链接与版本获取失败降级；合并后 spec 文件当时共 19 个，含 `no-upstream-names.spec.ts`；告警详情抽屉重排新增 `alert-detail-layout.spec.ts` 后 20 个（20 spec / 81 passed）；签名中文化新增 `signature-localization.spec.ts` 后当前 21 个）。旧页脚 `SENTINEL P3 · WebUI` 仅作为 2026-12-20 历史记录保留，不再代表当前实现。
- **客户界面文案同步（2026-12-21）**：客户主界面不再主动展示开源组件/上游情报源名与实现说明，术语统一为功能化中文（检测引擎、数据存储/事件存储、事件、事件延迟、原始告警记录、待写入缓存、规则编号、规则签名、严重级别/严重、待处理状态、流记录、告警处置/处置、访问密钥、Sentinel 服务）；规则源行改为功能化中文名与说明并提供 `/about` 许可与署名入口，不再展示上游 URL 与品牌许可长摘要。`/about` 页面本体、页脚合规区（MaxMind 完整署名句、DB-IP 链接 `https://db-ip.com`）、`docs/THIRD_PARTY.md` 与 `deploy/rules/LICENSES.md` 的许可/署名事实保持不变且可达；相关文档与合规扫描测试同步更新；第二轮修复补齐设置 DOM 属性安全化（移除 `data-config-key`/`data-rule-source` 等原始键/源属性，字段帮助/错误 id 与规则源访问密钥标签使用功能化显示名）、审计未知详情字段「其他信息」与 `match_type`/`weekdays`/`reason` 中文化及原因清洗、用户面板错误中文 fallback、告警处置/批量处置/抑制错误中文映射与未知详情清洗、规则有效性 `q`/来源筛选支持中文显示名或原始标识、设置差异/版本快照展示清洗与导出原始 TOML 契约保留、规则页与设置页规则源均提供 `/about` 入口；最终门禁 Vitest 59 个测试文件 / 731 个用例全部通过，Playwright E2E 19 个 spec / 72 passed（含 `no-upstream-names.spec.ts`）。

## 告警详情抽屉重排与焦点管理（2026-12-23，分支 `alert-detail-ui`）

- **布局重排（仅前端）**：`web/src/lib/components/alerts/AlertDrawer.svelte` 结构改为「3px 级别信号带 → 头部（级别 badge、状态 LED/状态文字、签名标题、`sensor_id · alert_id`、五元组、导出 JSON/关闭）→ 处置 → 基本信息 → 关联告警 → 时间线 → 抓包取证 → 抑制 → 扩展信息与原始告警记录」。处置区保持在滚动区首块、紧跟头部；头部保持紧凑（窄屏 `px-3 py-2.5`、`sm+` `px-4/py-3`），元信息可换行不挤压操作按钮；分节标题 13px semibold `ink`，分节边距 `px-3 py-3.5 sm:px-4 sm:py-4`。未改后端 `/related`、`/timeline` 等接口、保存/暂存流程、设置/检测/规则页与 SSE。
- **关联告警**：`web/src/lib/alerts/related.ts` 纯函数模块与 `related.test.ts`（9 个用例）。`buildRelatedSummary` 按固定顺序（同流记录、同五元组、同源地址、同目标地址）产出四组统计：组内按 `ts` 倒序（相同/非法时间保持后端顺序）、主要签名（出现最多，平局取最新，`primarySignature` 自身先按时间排序后计数，不依赖调用方预排序且不修改输入）与最近时间、四组合计 `total`、按 `sensor_id + alert_id + ts` 去重的 `unique` 与 `overlap`、`truncated`。每组带中性 DOM key（`flow`/`five-tuple`/`src`/`dst`），测试锚点与面板 id 使用 `related-count-*`、`related-group-*`、`related-<key>-panel`，不把后端 `/related` 字段名写进 DOM。抽屉顶部摘要带四格显示短名（同流/同五元组/同源/同目标）与计数（含 0）；计数行显示窗口、`四组合计 M 条 · 去重后 U 条（同一告警可同时属于多组）`（无重叠时 `共 M 条`）与 `结果已截断（每组最多 200 条）`；标题旁 InfoHint 说明口径与 200 条上限。每组为原生 `<button>` 折叠组头（`aria-expanded`/`aria-controls`），默认展开且只渲染时间倒序前 3 条；≤3 条全显；余下按 `可见 = min(total, 3 + steps * 20)` 增量展开，按钮文案为「再显示 20 条（剩余 N 条）」或「展开其余 N 条」，最多到 200 条；组行保留 3px 级别信号带 + 级别 badge + 签名 + 时间（窄屏时间在签名下方），整行 button 调 `onOpenAlert` 切换告警并由页面按 key 重挂载抽屉。空组不渲染；四组全空只在分组区域显示一处「窗口内未发现关联告警。」（`relatedSummaryNote` 在 0 条时返回空串，组件不渲染计数行，避免重复提示）。展开到最后一批（按钮消失）后焦点移到新显示的末行按钮。
- **时间线**：预览前 5 条（种子数据的流关闭事件位于可见预览内），其余每次 +20 增量展开；保留 `max-h-64 overflow-y-auto` 与 `结果已截断` 提示；展开到最后一批后焦点移到最后一条时间线条目（`li` 带 `tabindex=-1`）。抓包、抑制、扩展信息与原始告警记录保持原功能/文案/锚点（`summary`「扩展信息与原始告警记录」、`查看原始告警记录`、`.term-block`、『原始数据』浅色 `<pre>`），仅同步分节间距/标题层级。
- **模态焦点与 Esc**：`web/src/lib/ui/dialog.ts` 的 `modalFocus` action（共享 `FOCUSABLE_SELECTOR` 保持不含 `<summary>` 以维持 `dialogFocus` 行为不变，modal 专用 `MODAL_FOCUSABLE_SELECTOR` 额外含原生 `<summary>`）打开时聚焦 `[data-drawer-title]` 标题，Tab/Shift+Tab 在面板可聚焦元素内循环（过滤关闭 details 内不可见项与嵌套 closed details 内容，再按 `getClientRects` 判断）。`Escape` 在 `window` 捕获阶段先判断事件目标或当前焦点是否位于打开的 InfoHint（`[data-info-hint-root]` 内且 `[data-info-hint-trigger][aria-expanded="true"]`）：若是则不 `preventDefault`/不 `stopPropagation`、不关闭抽屉，由 InfoHint 关闭浮层并归还触发器焦点；否则 `preventDefault` + `stopPropagation` 后调 `onClose`，页面级 `Esc` 快捷键不二次处理（textarea/input 内同样生效）。抽屉打开时页面级快捷键（`/`、`j`/`k`、`Enter`、`a`、`c`）全部屏蔽，仅 `Esc` 关闭抽屉。关闭或卸载时焦点归还打开前的触发元素；`/alerts` 页面额外记住最初打开抽屉的列表行/告警 ID（行按钮带 `data-alert-row-id`），经关联行切换告警重挂载后最终关闭仍聚焦列表对应行（原元素断开时按告警 ID 查找当前行）。`AlertDrawer` 的 `detail` 与 `matchValue` 初始值改用 `untrack` 捕获，消除原有 2 条 `state_referenced_locally` 警告；svelte-check 0 errors / 0 warnings。
- **测试与文档**：`web/src/lib/alerts/related.test.ts`（9 个用例，含中性 DOM key、自排序 `primarySignature` 与未排序输入、空态空串）与 `shortcuts.test.ts`（12 个用例，新增抽屉打开时全部页面级快捷键屏蔽）；`web/e2e/specs/alert-detail-layout.spec.ts`（9 个常规用例 + 受 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 控制的截图用例：摘要/折叠/键盘切换与关联行导航、25 条 mock 关联的 3 条预览与 20 条增量展开/末批焦点/截断重叠提示、标题初始焦点/Tab 边界循环/textarea Escape 归还焦点/确认-备注-重新打开、抽屉打开时 `/`/`a`/`c`/`j`/`k` 被屏蔽且无写请求与状态提示、InfoHint 打开的抽屉内第一次 Escape 只关浮层并归还触发器焦点/第二次关闭抽屉、空关联单处提示、关联行切换告警后关闭焦点归还列表行、时间线末批展开焦点、1440/720/320 × 深浅主题无横向溢出；截图输出 `alert-detail-{theme}-{width}x{height}-{preview,expanded}.png`）。后端 `crates/sentinel/tests/overview.rs` 增加 `now - 2d` 边界告警：1h/24h 的 `recent_high` 排除、7d 计入总数且 10 条上限/时间倒序仍成立。同步 `web/DESIGN_SCIFI.md`（§5.2、§8.1、§9 与顶部增量）、`web/README.md`、`docs/USER.md`（§2.2/§2.3/§2.4/InfoHint 说明）、`docs/CHANGELOG.md`、`docs/KNOWN_ISSUES.md` 与本文件。最终门禁（在隔离远程目录用 `scripts/lib/env.sh` 工具链）：`pnpm -C web lint`、`pnpm -C web check`（0 errors / 0 warnings）、`pnpm -C web test`（60 文件 / 741 用例全部通过）、`pnpm -C web build`、`cargo check -p sentinel`、`cargo test -p sentinel --test overview`（1 passed / 1 ignored）、完整 Playwright E2E（20 spec / 81 passed；含截图用例 82 passed）与真实 ClickHouse 的 ignored `overview_aggregates_empty_and_populated_windows`（1 passed）通过；`cargo test -p sentinel --lib` 为 599 passed / 1 failed / 3 ignored，唯一失败是既有环境用例 `backup::tests::force_cleanup_guard_rejects_dangerous_directories`（测试机存在 `/var/lib/sentinel` 导致，与本次改动无关，按既有约定不改权限/测试逻辑）。
- **已知限制/未覆盖**：`modalFocus` 与 InfoHint `Esc` 优先级无 Vitest DOM 组件单测（node 环境），仅由 `alert-detail-layout.spec.ts` 浏览器 E2E 覆盖（依赖 `InfoHint` 触发器 `aria-expanded="true"` 与 `data-info-hint-root` 标记）；E2E 依赖种子数据 `HIGH_ALERT`/`RELATED_ALERT`/`SENSOR_ID` 与 `e2e/ch.ts` 写入的固定告警/流，新增 `page.route` mock 假定 `RELATED_PATTERN`/`TIMELINE_PATTERN` 的查询串与种子 `sensor_id` 一致，改种子需同步更新；抽屉内只保留四组 `/related` 结果（每组上限 200，无游标分页）；焦点归还在原列表行因筛选/刷新消失时回退按 `alert_id` 查找当前列表行，找不到则浏览器默认行为（不聚焦 `body` 之外的特定控件）；共享 `FOCUSABLE_SELECTOR` 与 modal 选择器分离，后续新增加可聚焦原生元素需同步 modal 选择器；DOM 中性 key 仅用于锚点/面板 id，`RelatedGroupKey` 在纯函数内部仍保留后端键名。

## 规则签名中文化、模板翻译与客户界面去痕（2026-12-23，分支 `signature-zh`）

- **种子与版本化重导入**：`deploy/labels/signature_zh.tsv` 新增 6 条，当前 73 条；
  `SEED_VERSION="2"`。`ensure_seed_imported` 以版本标记为准：缺失/旧值（如 `1`）时
  单事务 upsert 种子并只刷新 `source='seed'` 行，保留 `manual`/`import` 行并写当前
  版本标记；当前版本跳过。`SqliteStore::migrate` 文档与 `deploy/labels/README.md`、
  `docs/ADMIN.md` 同步该语义，并注明 TSV 删除旧行不会清理库内旧 `seed` 行、种子
  变化须手工递增 `SEED_VERSION`（当前无自动哈希/版本检测）。
- **固定句式模板**：`crates/sentinel/src/labels.rs` 的 `translate_signature` 在精确
  `(signature_id, signature)` 映射未命中时翻译常见规则源签名：ThreatFox
  （`botnet C2 traffic` / `payload delivery` / `credit card skimming`，`ip:port` /
  `domain` / `url`，家族可缺省，`Unknown malware` 输出无空格“未知恶意软件载荷投递”）、
  SSLBL 证书（`C&C` / `MITM` / `malware distribution` 或纯家族名）、URLhaus 下载
  链接、Feodo C2（仅 `online`/`offline`）与 IPsum 固定消息。精确表行优先于模板，
  模板输出不含上游品牌名；未匹配签名的检测/采集/导出字段保持不变。
- **规则目录覆盖实测（测试服务器）**：启用规则 171078 条（ET Open 53257 + ThreatFox
  106864 + SSLBL 10957）；ThreatFox 106864 条与 SSLBL 10957 条经修复后的模板
  100% 命中；模板合计覆盖约 117821 条（约 68.9%）；ET Open 仍仅精确种子覆盖；
  URLhaus 287139 条位于禁用源且为固定句式（已由模板覆盖）。具体数字以最终实测为准。
- **API 契约**：`RuleEffectivenessItem`、`ProfileSignatureItem`、`ProfileRecentAlert`
  新增可空 `signature_zh`（`Option<String>`，精确映射未命中且模板未匹配，或签名/
  描述为空时为 `null`）；`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 同步，
  `api/mod.rs` OpenAPI 契约测试纳入 `ProfileRecentAlert` 并断言新说明文案。资产画像
  近期告警后端按 `state.labels.signature_zh(alert.signature_id, &alert.signature)` 填充。
- **规则有效性中文搜索**：`select_effectiveness_rows` 接收 `SignatureLabels`，`q`
  过滤除原有 sid/英文描述/分类/来源/方向外同时匹配 `signature_zh(sid, description)`
  （trim/大小写不敏感；种子与模板均可搜，英文仍可搜）；过滤/分页/`total` 与汇总口径
  不变（汇总仍覆盖完整窗口）。`docs/USER.md` 与 OpenAPI 参数说明同步。
- **前端显示**：告警列表、详情抽屉、关联告警、规则有效性、总览、驾驶舱、资产画像
  （含近期告警）以中文标签为主标题；英文原文清洗后可查（列表 `title`、抽屉/规则
  有效性下方「原文：…」、总览/画像次要行或 `title`）；告警列表复选框 `aria-label`
  使用中文主标题（无中文时用清洗后英文）。未翻译签名保留清洗后英文并在列表标注
  「中文分类 · 中文规则来源」；时间线告警摘要前端按 `sanitizeSignatureText` 清洗。
- **客户界面去痕**：`web/src/lib/alerts/format.ts` 新增并导出
  `sanitizeSignatureText` 与保留换行/缩进的 `redactUpstreamNames`：大小写不敏感
  移除上游品牌词（ThreatFox、SSLBL、URLhaus、Feodo Tracker/Feodo、abuse.ch 及其
  域名/源路径含 `*.abuse.ch`、ET Open、Emerging Threats/`emergingthreats.net`、
  `et/open`、Suricata、ClickHouse），IPsum 大小写不敏感清洗（含小写 `ipsum`，仅在独立
  token 且后接引号/空白/逗号/`}`/`]` 或行尾时移除，URL 如 `/ipsum.txt` 保留；保留
  普通英文短语 `lorem ipsum`/`Lorem Ipsum`），MaxMind/GeoLite/DB-IP 替换为中性中文，保留 `ET <class>` 等合法前缀与
  其余英文语义，压缩空白，仅品牌被清空时回退「规则签名」，空签名在 `signatureLabel`
  返回空串以便调用处使用「（无描述）」/「（无签名文本）」。`signatureOriginal` 返回
  清洗后原文（空/占位/与中文相同为 `null`）；`signatureTitle` 拼接中文 + 清洗后
  原文。API/导出保留原始 `signature`，仅在客户界面展示前清洗；告警详情「原文」与
  `title` 仍可查；抽屉“原始数据” JSON 与“原始告警记录” `<pre>` 展示前也经
  `redactUpstreamNames` 去痕（不折叠空白）。规则版本 diff 的完整规则原文保持原样，
  不做去痕。
- **测试**：`format.test.ts` 覆盖清洗函数（5 类品牌、ET 前缀、中性替换、空/仅品牌）
  与三个辅助函数；`profile.test.ts` 覆盖 `signatureZh`；Rust 补 `labels` 模板
  `Unknown malware` 空格、unmatched 测试修正（`ThreatFox botnet C2 traffic (domain ...)`
  已由模板命中）、`current_seed_marker_skips_reimport_and_leaves_rows_untouched`、
  `effectiveness_search_matches_chinese_labels_and_template_translations`（种子 SID
  2013926/英文/模板中文 + 分页 + DTO `signature_zh`）、assets 测试近期告警
  `signature_zh`；`format.test.ts` 覆盖 `redactUpstreamNames` JSON/EVE 去痕保留格式
  与边界（`*.abuse.ch`/`emergingthreats.net`/IPsum 大小写不敏感清洗与 `lorem ipsum` 保留）。E2E
  `signature-localization.spec.ts` 增加真实 ThreatFox 模板与模板未命中带品牌英文
  告警，展开“原始数据”并加载原始告警记录后仍断言可见文本与 DOM 属性无禁词，以及
  规则有效性中文搜索；可见文本扫描跳过闭合 `<details>` 下非 summary 内容。
- **文档**：`docs/CHANGELOG.md`、`docs/USER.md`、`docs/ADMIN.md`、
  `deploy/labels/README.md`、`docs/UPGRADE.md`（迁移 0001–0007、升级自动版本化导入
  种子不覆盖 manual/import、规则更新不触碰映射表）与本文件同步。
- **合并 #27 后门禁（2026-12-23）**：`scripts/ci.sh fmt clippy openapi web e2e embed`
  与真实 ClickHouse 的 `clickhouse` 阶段全部通过；合并 #27 时为 Vitest 60 个测试文件 /
  746 个用例、Playwright E2E 21 个 spec / 84 passed（加入 /screen 后 Vitest **66 个
  测试文件 / 806 个用例**，Playwright E2E **22 个 spec / 92 passed**（测试服务器 20.99
  实跑 2.7m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 93 passed））；`sentinel` lib 607 passed / 3 ignored；独立
  集成测试 `api_surface`（`crates/sentinel/tests/api_surface.rs`）9 passed / 1 ignored /
  1 filtered（按既有约定 `--skip` 掉读取测试机 `/var/lib/sentinel` 的
  `reads_are_open_to_every_role_and_settings_are_admin_only`，见 `docs/KNOWN_ISSUES.md`
  §4.8）；两条既有测试机环境失败用例
  （`backup::tests::force_cleanup_guard_rejects_dangerous_directories` 与上述
  `api_surface` 读取 `/var/lib/sentinel` 的用例）属测试机既有环境问题，与本次改动无关，
  按约定跳过；真实 ClickHouse 的 `clickhouse_migrate` 6 passed 与 ignored
  `overview_aggregates_empty_and_populated_windows` 1 passed。
- **已知限制/技术债**：`SEED_VERSION` 需在种子增删改时手工递增（迁移 0005 注释
  保留旧布尔描述，因 sqlx 校验和包含文件字节/注释，不改迁移文件而在 `labels.rs`/
  `store/sqlite.rs` 文档说明）；TSV 删除旧行不会自动清理库内旧 `seed` 行（未实现
  按种子集合删除）；未命中模板的未知 ET/本地签名保留英文并标类别/来源；客户界面
  去痕为前端展示层清洗（原始数据/原始告警记录展示前也去痕），API/导出仍含上游品牌
  原文；测试服务器存在正式部署目录时
  `backup::tests::force_cleanup_guard_rejects_dangerous_directories` 等既有环境测试
  失败仍存在，未修改测试与权限，门禁按既有 `--skip`/记录处理。

## 暂存内核与顶栏统一保存（PR4，已完成）

- **目标与范围**：全站写操作统一“编辑/确认入队 → 顶栏保存统一执行”的暂存内核与交互；接入设置域（配置字段、NTP 字段、服务重启、规则重载、syslog 测试、NTP 显式下发/重新同步、导入、重新生成与 drift 修复；版本回滚入口已由文末 settings-simple 移除），并统一设置页控件样式类；PR4 当时未改后端/API/OpenAPI/迁移（settings-simple 随后删除版本/回滚 API 并调整响应字段，见文末）。
- **架构**：
  - `web/src/lib/pending/types.ts`：`PendingItem`（id/domain/op/key/summary/detail/payload/base/fields/dependsOn/danger/target/validation/status/attempts/operation/contributions）、`PendingState`（items、saveState、stage、summary、globalNotice、restartWatch、panelOpen、locateRequest、configResetNonce、resetEpoch、restartCheckInFlight、dataRevision、owner）、`SaveState`（`idle/staged/saving/applying/restarting/success/partial-failure/error`）、`SaveStage`（`validate/business/config/restart/post-config/rule-tasks/credentials/done`）、错误/结果/重启跟踪模型。
  - `queue-core.ts`：纯逻辑；`stageConfigFields` 按 `config`/`ntp` 分组贡献合并为同一个 `settings:config` 项（后写覆盖、清空未变字段、保留 secret 三态原值），`stageConfigReplace` 处理 import/regenerate 整份替换并与字段暂存互斥（rollback 整份替换分支已随 API 移除，见文末 settings-simple）；`ACTION_CATALOG`/`applyEnqueueAction` 定义 `service.restart`、`rules.reload`、`ntp.push`、`ntp.resync`、`syslog.test` 的 key/danger/target/dependsOn 与按 key 去重；撤销/清空/失败重试重置、成功项清除/失败保留、`resetEpoch` 竞态守卫、用户属主切换重置、`shouldWarnBeforeUnload` 与各项 selector。
  - `queue.svelte.ts`：runes `$state` store 封装（不持久化），运行期挂载/卸载 `beforeunload`（仅浏览器、幂等），导出定位/撤销/清空/动作入队/面板开关/owner/resetForLogout 等 API。
  - `executor.ts`：固定阶段管线 `executePendingSave`；校验→业务写入（占位）→配置（PATCH/apply/import/regenerate）→重启→配置后动作（服务重启/规则重载/NTP 下发与重同步/syslog 测试）→规则任务（占位）→一次性凭据（占位）→完成；配置阶段合并 `needs_restart` 与手动重启只重启一次；重启等待健康恢复（轮询健康、约 150 秒超时、未知结果 3 秒宽限与 409 重试确认、401/403 暂停、停机期间保守处理）；apply 未知结果先重新读取设置与 `last_apply`/`applied_version` 基线核对（新的 applied 按成功、更新的 rejected 判失败并保留队列项、基线不可用时保守重试；不再查版本列表）；重试分类（短 429 ≤30 秒等待重试一次、5xx/网络退避重试、401/CSRF/离线全局停止、409 等不重试）；202 操作轮询与 `paused` 重启跟踪；`isDeleteOp` 404 幂等与扩展点（`businessStage`/`ruleTasksStage`/`credentialsStage`/`actionHandlers`）。
  - `save.svelte.ts`：单飞控制器（`startSave`/`retryFailedItems`/`discardFailedItems`/`refreshBaseline`/`continueRestartWait`/`retryRestartCheck`），重启检查 epoch 守卫与不重复 POST 续跑；执行器通过 `ExecutorApi` 使用真实 API client 与 `refreshSession`。
  - `components/save/`：`SaveButton.svelte`（顶栏保存+队列按钮，`topbar-save`/`topbar-save-queue`、`data-save-state`/`data-pending-count`/`data-failed-count`/`data-blocked-count`/`aria-busy`，窄屏图标+圆点、队列按钮紧凑可见）、`SavePanel.svelte`（`role="dialog"` `aria-modal="false"` 跨路由浮层，计数/分组队列/阶段进度/危险汇总/重启提示与等待诊断/定位/撤销/撤销全部确认/重试失败项/丢弃失败项/刷新基线/全局通知）、`save-display.ts`（中文标签与颜色映射）。
  - `AppShell.svelte` 集成：顶栏右侧顺序 检索→主题→保存/队列→账号；挂载 `SavePanel`；`startPendingRuntime` 生命周期；按用户名同步 owner（切换用户清空队列）；退出前队列非空确认丢弃（`logout-discard-dialog`）、保存/重启检查中提示等待（`logout-busy-dialog`）；窄屏 `<sm` 隐藏品牌区保留导航宽度。
  - 设置域入口：`SettingsForm`/`NtpPanel` 字段暂存合并与 `replace-conflict-dialog`、定位（按字段/分组/`data-anchor`：`settings-drift`、`service-control-panel`、`syslog-test-panel` 等）、刷新 stale 与队列贡献同步；`SettingsTransferPanel` 导入整份替换、中文字段别名模板/还原、secrets 仅内存；`ServiceControlPanel`/`SettingsSyslogTestPanel` 动作入队；`routes/settings/+page.svelte` 6 个标签页（配置编辑/时间同步/导入导出/用户/审计日志/API 令牌；「应用与版本」与 `SettingsVersionsPanel`/`SettingsApplyResultPanel` 已在 settings-simple 删除）、队列替换/定位/保存中锁定；样式共享类 `.field-label`（font-medium `ink-2`）/`.input`（过渡）/`.input-sm`/`.input-area`/`.checkbox`/`.radio` 覆盖迁移组件与用户/令牌/审计三个未迁移面板，不新增 JS 表单组件。
- **关键决策**：
  - 队列只放浏览器内存、不持久化；刷新/关闭会丢失未保存更改，只用 `beforeunload` 尽力提醒。
  - 危险操作确认放在加入队列时；保存时不再二次确认，自动 apply 并在需要时自动重启。
  - apply 返回 `needs_restart` 与手动重启合并为一次重启；重启等待期间阻断操作，超时后由用户继续等待/重试检查/看诊断，不自动回滚、不重复 POST。
  - 部分成功不自动回滚；成功项清除、失败/阻塞项保留；依赖失败的动作跳过并标阻塞；apply 失败/被拒绝时保留当前生效配置与待保存队列项，可修改后重试。
  - 全局停止类型仅 auth/CSRF/offline；429 短等待重试一次、长等待/第二次失败只失败该项；5xx/网络有界重试；202 任务轮询有超时与 `lost` 处理。
  - 导入密钥模板中文别名 `secretsTemplateDisplay` 生成、`resolveSecretAliases` 还原（原始键优先于别名），密钥只留内存；导出/复制/下载保持只读即时。
  - 未迁移域保持原有即时写：告警处置/批量处置/抑制、资产/网段、用户/令牌、规则页更新/回滚。
- **测试与门禁**：Vitest **66 个测试文件 / 879 个用例**全部通过（新增 `lib/pending/{queue-core,executor,save-contract}.test.ts`、`components/save/save-ui.test.ts`、`components/settings/{settings-pending,settings-controls}.test.ts`，并更新 `appshell-topbar.test.ts` 等）；Playwright E2E **22 个 spec / 92 passed**（新增 `e2e/mocks.ts` 与 `e2e/specs/save-flow.spec.ts` 8 个用例；更新 `ntp-settings`/`service-control`/`rules-auth-key`/`auth-flow`/`open-mode`/`top-nav`/`info-hint` 等）。门禁 `scripts/ci.sh web openapi e2e embed` 通过：lint 通过、svelte-check 0 errors / 0 warnings、OpenAPI contract up to date、embed 退出码 0。
- **已知限制**：E2E 的真实重启与真实 NTP 主机下发用路由 mock（避免触发宿主机 root helper，NTP apply 不在真实后端执行）；内存队列刷新/关闭丢失、`beforeunload` 不保证弹窗；重启超时约 150 秒且服务优雅停止可能更久；基线完全不可用时结果未知核对保守重试可能重复应用一次（不会误判成功）；健康探测/重启检查期间设置页控件锁定；未迁移域与后续扩展点（`rule-tasks` 202 任务、`credentials` 一次性凭据、`business` 业务写入、`actionHandlers`）见 `docs/KNOWN_ISSUES.md` §4.6。
- **关于与许可测试/去痕**：本轮未改 `/about`、页脚合规区、`no-upstream-names.spec.ts` 的去痕口径；新增可见文案/DOM 属性由 `save-ui.test.ts`/`settings-pending.test.ts` 与 `no-upstream-names.spec.ts` 约束，不新增上游开源名。
- **文档同步**：`docs/USER.md`（§1/§7/§8/§9）、`docs/CHANGELOG.md`（未发布顶部 PR4 条目）、`docs/KNOWN_ISSUES.md`（§4.6/§8.1）、`docs/ADMIN.md`（§2.2/§2.7/§8.4）、`docs/INSTALL.md`、`docs/UPGRADE.md`、`docs/RUNBOOK.md`、`web/README.md`、`web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md` 与本文件。
## TLS EVE 扩展字段与 SAN 映射（2026-12-23，分支 `detection-audit`）

- **配置边界**：Suricata 8 裸 `- tls` 只输出基础证书字段（`subject`/`issuerdn`/
  `subjectaltname`，无证书流为 `tls:{}`）；SNI/version/fingerprint/serial/
  notbefore/notafter 需要 EVE `tls` 的 `extended: yes`，JA3/JA3S/JA4 还需要顶层
  `app-layer.protocols.tls` 的 `ja3-fingerprints: yes` 与 `ja4-fingerprints: yes`。
  SAN 不依赖 `extended` 或指纹开关。三份 Suricata 配置（AF_PACKET/AF_XDP 模板与
  回放内嵌 `replay.yaml`）已同步；已有部署需重新 render/apply 并重启 Suricata 才
  生效，历史数据不回填。
- **模型与入库**：`sentinel-eve` 的 `Tls.subjectaltname` 兼容字符串数组与单个字符串
  （缺失/`null` 为空列表），`sentinel` 的 `tls_row` 将其映射到
  `subject_alt_names`；非字符串数组元素按 fail-closed 解析失败。
- **已知未覆盖**：`session_resumed` 未建模；API/前端尚未暴露 `ja3s`、`fingerprint`、
  `subject_alt_names`。
- **合并 #29 后门禁（2026-12-23）**：`scripts/ci.sh fmt clippy openapi replay web e2e embed` 与
  真实 ClickHouse 的 `clickhouse` 阶段全部通过；Vitest **67 个测试文件 / 881 个用例**
  全部通过（新增 `web/src/lib/traffic/format.test.ts` 2 个用例）；Playwright E2E
  **22 个 spec / 92 passed**；svelte-check 0 errors / 0 warnings；`cargo test -p sentinel-eve`
  9 unit + 13 integration + 1 doctest 通过；`cargo test -p sentinel` 按既有约定跳过两条
  测试机 `/var/lib/sentinel` 环境失败用例
  （`backup::tests::force_cleanup_guard_rejects_dangerous_directories`、
  `api_surface` 的 `reads_are_open_to_every_role_and_settings_are_admin_only`）：
  `sentinel` lib 609 passed / 3 ignored / 1 filtered、`settings_management` 54 passed、
  `api_surface` 9 passed / 1 ignored / 1 filtered；真实 ClickHouse 的
  `clickhouse_migrate` 6 passed 与 ignored `overview_aggregates_empty_and_populated_windows`
  1 passed；隔离渲染 AF_PACKET/AF_XDP/`replay.yaml` 三份配置 `suricata -T` 均通过。


## 安全态势大屏 /screen（2026-12-23 实现切片）

- **页面与路由**：新增登录后全屏大屏页 `web/src/routes/screen/+page.svelte`、组件
  `web/src/lib/components/screen/{ScreenHeader,ScreenGlobe,ScreenLiveFeed,ScreenStatsPanel,ScreenTicker,ScreenTypePanel}.svelte` 与
  `screen.css`，纯逻辑 `web/src/lib/screen/{aggregate,countries,demo,format,geo,globe,index}.ts`
  （`src/lib/screen/README.md` 记录国家坐标表来源 Natural Earth public domain）。
  `+layout.svelte` 增加 `/screen` 独立分支：保留登录守卫（匿名跳
  `/login?redirectTo=%2Fscreen`），不套 AppShell（无 `nav[aria-label="主导航"]`、
  无页脚合规区与 skip link）；`OverviewHeader.svelte` 增加「大屏展示」入口
  `a[href="/screen"][target="_blank"][rel="noopener"]`。
- **页面行为**：固定全屏深色信号风格（`position: fixed; inset: 0; overflow: hidden`，
  不随全站主题切换），1920×1080/1440×900/1280×720 无横向与整页纵向滚动；页头北京时间、
  连接状态与网络状态；态势总览（告警总数/高危告警/攻击源国家/目标国家）、近 60 分钟
  趋势（每 30s 更新）、攻击来源 TOP5、三维地球（`cobe@2.2.1` 动态加载，最多 10 个
  中文国家标签、源/目标标记与攻击弧线、自建 RAF 自转、reduced-motion 静态、无 WebGL
  或上下文丢失中文降级）、实时攻击事件流、攻击类型分布、底部滚动事件条。静态视图
  （stats/topSources/typeDistribution/markers/arcs/alerts）只在 `alerts` 变化时重算，
  每秒时钟 tick 不触发地球 markers/arcs 重建；地球逐帧 `globe.update` 只传
  `phi/markers/arcs`，`width/height` 仅在初始化与 ResizeObserver 尺寸变化时更新
  （DPR 固定），marker/arc 均不传 cobe 的 `id`，DOM 与 `document.head` 不出现
  `cobe`/`--cobe-` 痕迹。真实模式首屏 `listAlerts({limit:200})` 与 SSE
  `/api/v1/stream/alerts`：初始结果与流中告警用 `mergeScreenAlerts` 合并（不覆盖）；
  流首次 `open`、`onLag` 与 `onReconnectGap` 触发单次在途去重的 `resyncAlerts`
  （在途时置位补跑）；`createGlobe` 后校验真实 canvas WebGL 上下文，缺失或
  `webglcontextlost` 时停止循环并显示中文降级（「WebGL 上下文已丢失」）。空数据/
  无国家码/API 错误分别有提示（无国家码仅提示「告警暂无地理位置信息」其余面板仍统计，
  错误可重试）。`?demo=1`（或 `demo=true`）使用演示数据，不请求 `/api/v1/alerts` 与
  SSE，页头显示「演示数据」「非真实告警」「演示模式」。可见文本/DOM 属性（含
  `style`）与 `document.head` 的 `style`/`link` 不暴露 `cobe`、`--cobe-`、上游库名、
  `/api/v1` 或原始字段名。
- **许可与署名**：`/about` WebUI 组件区新增 `cobe`（MIT，链接 `https://github.com/shuding/cobe`），
  并注明三维地球使用地图纹理来自 Wikimedia `World map blank without borders`
  （`https://de.wikipedia.org/wiki/Datei:World_map_blank_without_borders.svg`，作者 Crates，
  CC BY-SA 4.0 链接 `https://creativecommons.org/licenses/by-sa/4.0/`）；
  `docs/THIRD_PARTY.md` §3 同步 cobe 与地图纹理署名，§7 记录 2026-12-23 核对；
  `docs/SUPPLY_CHAIN.md` 更新 SBOM 计数与生产依赖为 5 个（含 cobe）；SBOM 重新生成：
  **606 `components`（372 cargo + 234 npm linux-x64；不含根组件为 606，另加 `metadata.component` 根组件共 607）**，
  `cobe@2.2.1` 许可 MIT 计入后 npm MIT 183 项，`sbom.py --check` 通过。
- **测试**：新增 Vitest 6 个文件 `web/src/lib/screen/{aggregate,demo,format,geo,globe,screen-contract}.test.ts`（`screen-contract.test.ts` 读取 Svelte 源码断言静态/趋势依赖拆分、单次在途 resync、逐帧不含宽高与 WebGL 降级/上下文丢失契约；`globe.test.ts` 断言 marker/arc 无 cobe id 与 update 负载；`geo.test.ts` 断言恰好 250 国与关键 ISO 坐标/中文名；`demo.test.ts` 断言全部演示 IP 为合法 RFC 5737 IPv4），
  本地 Vitest 全量 **66 个测试文件 / 806 个用例全部通过**；`about-footer.test.ts` 与
  `about-license.spec.ts` 同步 cobe/地图链接/CC BY-SA 4.0 与最后更新日期 2026-12-23；
  `e2e/ch.ts` 的 `SeedAlert` 增加可选 `srcCountry`/`dstCountry` 并写入 ClickHouse
  `src_country`/`dst_country` 列（既有种子为空串不变）。新增 E2E
  `web/e2e/specs/screen.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_SCREEN_SHOTS_DIR` 控制的截图用例，局部 `test.use({ launchOptions: { args:
  ['--use-gl=angle','--use-angle=swiftshader','--enable-unsafe-swiftshader','--ignore-gpu-blocklist'] } })`，不影响其他 spec）：
  匿名跳转与独立渲染、`?demo=1` 无告警请求/SSE + 演示标记 + 非零指标 + 中文国家标签 +
  WebGL canvas 截图像素非空白（测量时隐藏 `.sc-globe-labels` 排除标签边框，`node:zlib`
  解 PNG 统计青色点阵与暖色弧线）、WebGL 上下文丢失切中文降级提示、真实模式插入
  RU→CN 实时告警验证 SSE 秒级更新与地球标签/弧线（相对插入前后统计、启动前清理自身
  告警 id，`--repeat-each`/乱序稳定）+ 去痕扫描（可见文本、含 `style` 的 DOM 属性与
  `document.head` 的 `style`/`link` 无 `cobe`/`--cobe-`）、`page.route` mock 503→重试
  恢复 + 无国家码提示 + 流首次打开 `open` 触发补拉（请求数 ≥3）、总览入口新标签与
  `rel=noopener`、三视口无溢出/无整页纵向滚动、reduced-motion 静态渲染与 900ms 两次
  标签投影采样一致（地球不旋转）；`afterAll` 用 `deleteAlerts` 清理插入的
  `9007199254741099` 与 `9007199254742001..2008`。`playwright test --list` 显示
  **Total: 92 tests in 22 files**；
  E2E 实跑 **22 个 spec / 92 passed**（设置 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图
  用例 93 passed，输出 `real-{1920x1080,1440x900,1280x720}.png` 与 `demo-{...}.png`）。
- **验证**：测试服务器 20.99 隔离目录实跑（`scripts/ci.sh` 分阶段，凭据仅经环境变量传入）：
  `scripts/ci.sh web openapi` 通过（`eslint .` 通过、`svelte-check` 0 errors / 0
  warnings、Vitest 66 files / 806 tests passed、OpenAPI contract up to date）；
  `scripts/ci.sh e2e` 通过（WebUI 构建、`cargo build -p sentinel` 与 Playwright 92
  passed，约 2.7m）；`scripts/ci.sh embed` 通过（`vite build` 成功、release 二进制嵌入
  WebUI）；`playwright test --list` 默认 22 files / 92 tests（设
  `SENTINEL_SCREEN_SHOTS_DIR` 时 22 files / 93 tests）；`python3 scripts/sbom.py --check
  --output docs/sbom/sentinel-sbom.cdx.json` 通过（606 components）。
- **已知限制**：地球 WebGL 依赖浏览器环境（无 GPU/headless 需 SwiftShader 参数）；
  国家标签最多 10 个且未做碰撞避让（可能重叠）；初始列表与 SSE 连接窗口由「流首次
  open 后补拉 + 合并」兜底，但没有专门模拟真实网络断连/重连竞态的 E2E（`onLag` 与
  `onReconnectGap` 走同一单次在途去重补拉，错误/重试与首次 open 补拉已由 `page.route`
  mock E2E 覆盖）；`/screen` 固定全屏布局仅按 1280×720 及以上目标视口验证；像素断言
  依赖 SwiftShader。

> 注：合并 #29/#30 与大屏后全量门禁实测（2026-12-23，测试服务器 20.99 隔离目录）：Vitest **73 个测试文件 / 941 个用例**全部通过；Playwright E2E **23 个 spec / 100 passed**（约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed；`playwright test --list` 默认 23 files / 100 tests、设 `SENTINEL_SCREEN_SHOTS_DIR` 时 23 files / 101 tests）；`scripts/ci.sh web openapi e2e embed` 全部通过（lint 通过、svelte-check 0 errors / 0 warnings、OpenAPI contract up to date、release 二进制嵌入 WebUI）；`python3 scripts/sbom.py --check --output docs/sbom/sentinel-sbom.cdx.json` 通过（606 components = 372 cargo + 234 npm linux-x64，含 `cobe@2.2.1`）。上方大屏切片中的 Vitest 66 个测试文件 / 806 个用例、Playwright 22 spec / 92 passed 为大屏单分支合并前基线。

## 告警详情地理信息小节（2026-12-23 实现切片）

- **UI 与文案**：`web/src/lib/components/alerts/AlertDrawer.svelte` 在「基本信息」之后、
  「关联告警」之前新增「地理信息」小节（`section` 带 `aria-labelledby` + `dl`/`dt`/`dd`，
  `data-testid="alert-geo-section"` 与 `alert-geo-{src,dst}-{ip,country,asn}`），展示
  来源/目的 IP 对照、国家/地区中文名（`中国（CN）`）与 ASN（`AS37963`）。空国家 + 私网/
  保留地址（IPv4 10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10；IPv6
  `::1`、fe80::/10、fc00::/7，兼容 `::ffff:` 映射）显示「内网地址，无地理归属」；公网
  无记录或未知/占位代码（`ZZ`、`-99` 等）显示「未知」；缺失/0 ASN 显示「—」。扩展信息
  折叠区不再重复「源国家 / ASN」「目标国家 / ASN」，summary 文案不变。
- **共享映射**：`web/src/lib/geo/countries.ts`（250 条 Natural Earth public domain，
  说明见 `web/src/lib/geo/README.md`）与 `web/src/lib/geo/country.ts`（`countryGeo`/
  `countryNameZh`）；`web/src/lib/screen/geo.ts` 转发导出保持大屏既有 import/测试兼容，
  `ScreenLiveFeed`/`ScreenTicker`/`aggregate.ts` 改用共享模块；`docs/THIRD_PARTY.md` 同步。
- **纯函数与测试**：新增 `web/src/lib/alerts/geo.ts`（`isPrivateOrReservedIp`/
  `formatCountryLabel`/`formatAsn`）、`geo.test.ts`（11 用例：有码国家中文名、空+私网、
  空+公网、ZZ/-99、IPv4/IPv6 私网与 `::ffff:`、ASN 0/正常值）与 `geo-contract.test.ts`
  （4 用例：组件源码契约与章节顺序），基准 Vitest 75 文件 / 956 用例全部通过。
  `web/e2e/specs/alert-detail-layout.spec.ts` 新增 2 个常规用例（小节顺序、mock 详情
  US/CN+ASN、空国家私网提示）并在截图用例滚动到地理信息小节补充国家展示与私网提示
  各 4 张；E2E 实测 23 个 spec / 102 passed（设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时含
  截图用例 103 passed）。
- **实测与门禁**：测试服务器 20.99 隔离目录实跑 `pnpm -C web lint/check/test/build` 与
  `scripts/ci.sh web openapi e2e embed` 全部通过（lint 通过、svelte-check 0 errors / 0
  warnings、Vitest 75 files / 956 tests、OpenAPI contract up to date、release 二进制嵌入
  WebUI）；Playwright `--list` 默认 23 files / 102 tests（设
  `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时 23 files / 103 tests）。

## 设置页简化：保存生效、移除版本/草稿/回滚（settings-simple）

- **目标**：设置页去掉「配置文件版本 / 应用版本 / 草稿状态 / 版本历史 / 版本差异 / 回滚」概念与入口；修改配置后点顶栏「保存」即生效（沿用 #29：字段/密钥编辑入队 → `PATCH /api/v1/settings` → `POST /api/v1/settings/apply` → `needs_restart` 自动重启 → 失败重试暂存队列）。保留导入/导出、NTP、规则源/Auth-Key、syslog、服务控制、用户/令牌、审计、drift（生成文件校验）与重新生成配置文件。
- **页面与文案**：设置页标签页改为 6 个：配置编辑 / 时间同步 / 导入导出 / 用户 / 审计日志 / API 令牌（删除「应用与版本」）；删除 `SettingsVersionsPanel`、`SettingsApplyResultPanel` 及无调用方的 `SettingsDiff` 组件（`settings/diff.ts` 纯函数保留给导入导出清洗）；摘要卡只保留「生成文件状态」（drift）与「需要重启才能生效」；「重新生成配置文件」移入配置页 drift 卡片（仍走 `stageConfigReplace({ kind: 'regenerate' })` 入队/冲突确认）；页头副标题与 badge 去掉版本/回滚措辞；根容器加 `data-testid="settings-page"` 供 E2E 加载标志；用户可见中文不含配置版本历史/草稿/差异/配置回滚入口与措辞（规则版本字段与历史审计翻译除外；表单内部 `draft` 变量名可保留）；「放弃草稿并加载最新配置」改为「放弃更改并加载最新配置」；导入/导出说明与确认框改为保存应用语义，导出为当前生效配置的脱敏 TOML（无版本号，文件名去掉版本后缀）。
- **保存队列**：`pending/types.ts` 的 `StageConfigReplaceInput.kind` 收窄为 `'import' | 'regenerate'`（删除 `version`）；`queue-core.ts` 删除 rollback replace 分支；`executor.ts` 删除 `rollbackSettings`/`listSettingsVersions`；未知 apply 结果核对改为重新 `getSettings()` 比较 `last_apply.version > baseline.latestVersion`（`rejected` 取 `last_apply.message` 判失败；`applied` 合成成功结果）或 `applied_version > baseline.appliedVersion`；不再把历史版本当成本次成功证据；成功/失败文案去掉版本号与“草稿”；其余重试/自动重启/撤销/放弃/定位/syslog/服务控制逻辑不变。
- **后端 API 契约**：删除 `GET /api/v1/settings/versions`、`GET /api/v1/settings/versions/{version}`、`POST /api/v1/settings/rollback` 路由/handler/DTO 与只被它们使用的 `settings::list_versions`/`get_version`/`get_version_raw`/`rollback`。`SettingsResponse` 删除 `draft_pending`、`diff`、`last_applied_at`；保留 `applied_version`（内部 apply 序号，仅保存流程核对，UI 不展示）、`drift`、`drift_files`、`needs_restart`；新增 `last_apply`（最新一条 `config_versions` 行：`version`/`status`/`message`/`files`/`at`，读取时脱敏）。`SettingsApplyResponse` 删除 `version`、`status`、`diff`、`draft_pending`、`source_version`，保留 `applied_runtime`/`needs_restart`/`files`/`drift`/`drift_files`/`message`；`ApplyOutcome.message` 为 `configuration applied`（无版本号）。`SettingsExportResponse` 删除 `version`（内部 `SettingsExport.version` 保留给 CLI `sentinel config export` 与 backup manifest）。`note` 改为 save/apply 语义。审计 `settings.apply`/`settings.import` 的 `object_id=None`；`settings.rollback` 代码路径删除；`api/ntp.rs` 409 审计 reason 改为 `pending_changes`，错误文案为 `pending settings changes must be applied before pushing NTP configuration to the host`（状态码 409 不变）。OpenAPI 与 `web/src/lib/api/schema.ts` 重新生成。
- **内部保留（不做破坏性迁移）**：SQLite `config_versions`/`settings_desired`、递增序号、applied/rejected/superseded 行、`files` 哈希、内部 diff 计算、failed apply 写 rejected 行、CLI `config export`/`schema status`（含 `applied_config_version`）、backup manifest 的 `applied_version`、升级/回滚脚本与 drift 检测继续依赖 applied 快照与内部记录；设置页/API 不再暴露版本历史/详情/回滚或响应中的 `draft_pending`/`diff`/`version`/`last_applied_at`/`source_version`。`draft_pending` 仍在内部用于 NTP 409 门控与 desired 状态判断。
- **前端错误映射与翻译**：删除 `translateRollbackConflict`、rollback 错误映射、`'versions' | 'rollback'` 上下文；409 提示改「存在尚未保存生效的配置更改，请先保存配置后再下发」语义；500 `apply_failed` 改「配置未应用，已保留当前生效配置；请修正后重试」；503 `host_control_failed` 去掉版本历史措辞（「已保留当前生效配置；主机控制失败详情见审计日志」）；`AUDIT_ACTIONS.settings.update` 改「保存配置」，`settings.rollback` 保留为历史审计翻译，历史审计 details `draft_pending` 文案改为「存在未生效的配置更改」；`format.ts`/`labels.ts` 删除版本状态/来源/导出文件名版本标签。
- **测试与文档**：同步 `settings-pending`/`diff`/`format`/`model`/`api/settings`/`pending/queue-core`/`pending/executor`/`ntp` 等 Vitest、Rust 受影响测试与 E2E（页面加载标志、保存流、`no-upstream-names` 6 tab 与文本扫描、rules-auth-key 通过现存 API 验证密钥不回显）；`scripts/lib/uat_tool.py` 同步新契约。用户/管理员/升级/运维/安装/交接/已知问题/UAT 当前步骤与 `web/README.md`、`web/DESIGN_SCIFI.md`、`deploy/rules/README.md` 同步；`docs/CHANGELOG.md` 顶部新增条目并保留历史原文；测试计数待后续门禁实跑后统一更新，本节不预填计数。

## settings-simple 最终门禁（2026-12-23）

- **Rust**：`cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **848 passed / 0 failed / 23 ignored**（`sentinel` lib 610 passed / 3 ignored、`settings_management` 52 passed、`api_surface` 11 passed / 1 ignored；`alerts_filters` 1、`alerts_triage` 3、`assets` 3、`auth_flow` 18、`backup` 19、`consumer_enrich` 2、`dashboard` 1、`geoip_mmdb` 2、`overview` 1、`rules_pipeline` 17、`rules_readonly` 6、`security` 8、`sensor_status` 13、`signature_labels` 18、`suppressions` 5、`syslog_sender` 7、`system_control` 15、`users_api` 13、`sentinel_eve` lib 9 + fixtures 13、doc-test 1，其余目标 0 passed 或仅 ignored）。
- **Web**：`scripts/ci.sh web` 通过（`eslint .` 通过、`svelte-check` **0 errors / 0 warnings**、Vitest **75 个测试文件 / 947 个用例**全部通过）；`pnpm -C web build` 通过。
- **契约**：`bash scripts/openapi-check.sh` 通过（`docs/openapi.json` 与 `web/src/lib/api/schema.ts` contract up to date）。
- **E2E**：Playwright **23 个 spec / 102 passed**（约 3.5m；`SENTINEL_TEST_CLICKHOUSE=1` 真实 `sentinel serve` 与 ClickHouse；`SENTINEL_ALERT_DETAIL_SHOTS_DIR` 受控截图用例未开启，开启时另计 1 个）。
- **嵌入**：`scripts/ci.sh embed` 通过（`vite build` 成功、release `sentinel` 构建成功，WebUI 资源 `_app/immutable/entry/start.DsaUcIM4.js` 嵌入 `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）。
- **ClickHouse**：`SENTINEL_TEST_CLICKHOUSE=1` 时 ignored `clickhouse_migrate` **6 passed**、`overview` **1 passed**；完整 `scripts/ci.sh` 首轮在 clickhouse 阶段失败 2 例（`a_cancelled_migration_releases_the_lock` 15 秒重试超时、`concurrent_migrations_apply_once` 报锁被接管，属既有并行锁/时序偶发），单独重跑 `scripts/ci.sh clickhouse` 全部通过，未放宽安全断言。
- **UAT**：`scripts/uat-smoke.sh` 步骤 g 通过（设置读取 → PATCH/apply → 导出/导入保存应用）。
- **截图**：设置页深浅主题 × 1440×900 / 720×900 / 320×700 共 6 张视口截图验证通过（无横向溢出；不记录本机路径）。

## 设置页勾选控件与输入框统一（2026-12-24）

- **目标与方案**：设置页原先的 checkbox/radio 是孤立绿色小方块，与带统一边框容器的 `.input`（含 select）等输入控件不协调。本次不新增 JS 表单组件，在 `web/src/app.css` 的 `@layer components` 新增 `.check-row` 勾选行语义类（`min-h-8`、`rounded-none`、`border-line-strong`、`bg-surface`、`px-2 py-1.5`、`text-[13px] text-ink`、`transition-colors duration-150`），并重绘 `.checkbox`/`.radio`（`appearance-none` 方角，未选 `line-strong` 边框 + `surface` 底，选中 `border-primary bg-primary` + `var(--color-on-primary)` 勾/点；`hover` 包在 `@media (hover: hover)`，`:has(input:checked)`/`:has(input:focus-visible)` 边框 `primary`，`:has(input:disabled)` 行 `opacity-60` 且不可交互，错误态容器 `border-danger`，聚焦保留全局 2px 可见 outline）。未发明新颜色，全部复用现有语义 token，深浅主题自动切换。后续 2026-12-24 调整：新增 `.check-row-field`（`h-8 min-h-8 items-center py-0`），仅用于设置页 boolean 字段行（外层 `.field-label` 在上、help/error 在下、勾选行带「已启用」/「未启用」状态文本，与 `.input` 同高 32px/同边框/同背景），其它 `.check-row` 组件结构不变。
- **改动文件**：`web/src/app.css`（`.check-row`、`.checkbox`/`.radio` 及状态）、`web/src/lib/components/settings/SettingsForm.svelte`（布尔项、密码三态 radio、规则源清除勾选）、`web/src/lib/components/settings/NtpPanel.svelte`（启用系统时间同步）、`web/src/lib/components/settings/SettingsUsersPanel.svelte`（创建用户临时口令与重置口令对话框复选框，口令 input 通过固定 `id` 与 `<label for>` 关联）、`web/src/routes/rules/+page.svelte`（「仅检查/强制更新」两处复用 `.check-row` + `.checkbox`）；测试 `web/src/lib/components/settings/settings-controls.test.ts`、`settings-pending.test.ts` 同步（`web/e2e/flows.ts` 未改，相关 testid 与文本保持不变）；文档 `web/DESIGN_SCIFI.md`、`docs/USER.md`、本文件。
- **统一范围**：设置页全部 checkbox 与密码三态 radio（含规则源清除、NTP、用户创建/重置），规则页操作区两个 checkbox 也复用同一语义类；告警页 `.chk-input`/indeterminate 与全局原生 checkbox accent 规则不改，告警页/其它页面视觉不变。
- **验证**：测试服务器 20.99 隔离目录实跑 `scripts/ci.sh web openapi` 通过（`eslint .` 通过、`svelte-check` 0 errors / 0 warnings、Vitest **75 个测试文件 / 948 个用例**全部通过（收紧断言新增 1 个用例，原为 947）、OpenAPI contract up to date）；`pnpm -C web build` 通过；Playwright E2E **23 个 spec / 102 passed**（约 3.2m，`SENTINEL_TEST_CLICKHOUSE=1` 真实 `sentinel serve` 与 ClickHouse）；`scripts/ci.sh embed` 通过（WebUI 构建成功、release `sentinel` 嵌入最新静态资源）；真实浏览器截图核验深浅主题 × 1440/720/320 的混杂模式未勾/勾选/focus 态及存储密码 radio、规则源清除、用户创建、NTP 控件，并验证 320px 各 tab 无横向溢出、用户创建口令 label 点击聚焦与 `getByLabel` 关联、禁用态 `opacity=0.6`；键盘可达与空格切换沿用原生 input 行为及既有 E2E 覆盖。
- **已知限制**：截图由脚本生成并人工抽查，不进入 CI；Firefox/Safari 未实测（E2E 使用 Chromium）；告警页复选框按范围未改；规则页操作区两个 checkbox 仅统一容器外观，未改更新/检查业务逻辑。

## 总览页头与大屏时钟修复（2026-12-24）

- **目标与三处改法**：
  1. **大屏时钟两行结构化**：`ScreenHeader.svelte` 保留 `aria-label="北京时间"` 与
     `formatBeijingClock`/`formatBeijingDate` 数据格式，改成 `.sc-header-clock`
     垂直居中两行列（`gap:3px`、`padding-left:14px`、左侧 1px `--sc-line` 分隔线、
     `white-space:nowrap`）：第一行 `.sc-header-clock-meta`（baseline、`gap:8px`）
     放 `.sc-header-zone`（11px、`line-height:1`、`.08em`、`--sc-ink-3`）与
     `.sc-header-date.sc-num`（12px、`line-height:1`、`.02em`、`--sc-ink-2`）；第二行
     `.sc-header-time.sc-num`（26px/600、`line-height:1`、`letter-spacing:0`、
     `#eafff8`，mono + `tabular-nums` 秒变化不抖动）。去掉旧单行 baseline/`gap:12px`
     与 time 的 `.06em` 字距；`max-width:1440px` 下 `padding-left:10px`，
     `max-height:820px` 下 time 21px 且列 `gap:2px`，`max-width:1100px` 仍隐藏时钟。
  2. **时间窗选中边框叠放**：`OverviewHeader.svelte` 时间窗三个按钮保留
     `btn btn-sm border -ml-px first:ml-0`，基础 class 加
     `focus-visible:outline-offset-[-2px]`（Tailwind v4 任意值，构建产物为
     `outline-offset:-2px`）；选中分支保留 `relative z-10` 与
     `border-primary bg-primary-tint text-primary`，按钮尺寸/间距不变。选中按钮
     四边 1px primary 边框盖在相邻按钮（DOM 靠后、`-ml-px` 重叠 1px）的
     `border-line-strong` 之上。键盘焦点采用 inset 焦点环（全局 2px solid outline +
     `outline-offset:-2px`），完全落在聚焦按钮自身盒内，不侵入选中按钮区域，也不抬高
     未选中按钮 z-index；相邻未选中按钮聚焦时选中按钮四边仍为 primary、右边界仍由
     选中按钮命中（避免互盖层级导致选中右边框被聚焦邻居的灰边覆盖）。
  3. **刷新按钮宽度稳定**：去掉 `{busy ? '刷新中…' : '刷新'}` 直接替换文案，按钮内
     用 `<span class="inline-grid place-items-center">` 叠放两个
     `col-start-1 row-start-1` span（「刷新」/「刷新中…」），按 `busy` 用 `invisible`
     与 `aria-hidden` 切换可见与可访问名称；按钮加 `aria-busy={busy}`，保留
     `disabled={loading || refreshing || refreshDisabled}`、`onclick={onRefresh}` 与
     `btn btn-sm btn-secondary`。按钮宽度始终等于两态较宽者（约 74px），刷新中
     「大屏展示」、窗口分段、时间轴 x/宽均不变；预设与「自动 60s」切换宽度稳定。
- **改动文件清单**：`web/src/lib/components/screen/ScreenHeader.svelte`、
  `web/src/lib/components/screen/screen.css`、`web/src/lib/components/overview/OverviewHeader.svelte`、
  `web/src/lib/screen/screen-contract.test.ts`、`web/src/lib/components/overview/layout.test.ts`、
  `web/e2e/specs/overview-timeline.spec.ts`、`web/e2e/specs/screen.spec.ts`、
  `web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`、`web/README.md`、
  `docs/KNOWN_ISSUES.md`、`docs/CHANGELOG.md`、本文件；不改后端、告警/设置逻辑、
  全局 `app.css` token 与时间轴 marker 契约（`{#if !customRange}` 唯一、
  `<OverviewTimeline` 仅 1 次且在守卫内、根节点 `class="relative mt-2 min-w-0"` 不变）。
- **测试增量**：Vitest 75 个测试文件 / 953 个用例全部通过（`screen-contract.test.ts`
  用 class token/花括号配对解析替代精确开标签与脆弱 CSS 截断，保留两行结构、旧规则
  不存在、媒体查询契约；`layout.test.ts` 以 class token/分支 token 断言 `aria-busy`、
  两态叠放占位、基础 `focus-visible:outline-offset-[-2px]` 与选中 `relative`/`z-10`）。E2E
  `overview-timeline.spec.ts` 常规用例 8 → 11（plus 1 个受
  `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例）：新增深浅主题刷新中页头控件与
  时间轴几何稳定（mock route 用可控 deferred promise 挂起/放行，无固定毫秒竞猜）、
  1h/24h/7d 选中边框四边 primary/右边界命中/预设宽度稳定及键盘 Tab 聚焦相邻按钮
  后 `outline-style: solid`、`outline-width: 2px`、`outline-offset: -2px`、选中按钮
  四边仍 primary 且右边界仍命中选中按钮的断言（不再断言 z-index 高低）、预设与自动
  60s 切换宽度稳定；E2E 移除对内部 class 名与 `className` 的直接断言（改用计算样式/命中/outline 行为断言），静态契约测试仍按 class token 断言。`screen.spec.ts` 常规用例仍为 8（三视口无溢出用例增加
  浏览器级时钟几何断言：`.sc-header-clock` 可见、meta 与 time 两行不重叠、时间
  `/^\d{2}:\d{2}:\d{2}$/` 与日期 `/^\d{4}-\d{2}-\d{2}$/`、clock 在 header 内且不与
  brand/右侧控件重叠、无横向溢出）。E2E 总数 23 个 spec / 105 passed。
- **实际门禁结果**：`scripts/ci.sh web openapi e2e embed`（`SENTINEL_TEST_CLICKHOUSE=1`，
  测试服务器隔离目录，凭据仅经环境变量传入）退出码 0：`web` 阶段 `eslint .` 通过、
  `svelte-kit sync` 通过、`svelte-check` 0 errors / 0 warnings、Vitest **75 文件 /
  953 用例**全部通过；`openapi` 阶段 `contract up to date`；`e2e` 阶段 WebUI 构建通过、
  Chromium 已安装、`cargo build -p sentinel` 通过、Playwright **23 个 spec /
  105 passed（3.3m）**；`embed` 阶段 WebUI 构建成功、`cargo build --release -p sentinel`
  通过、嵌入校验通过（`_app/immutable/entry/start.CZ3wxB6t.js` 位于 release
  `sentinel` 内且无 `NO_WEB_BUILD` 占位）。`pnpm -C web build` 在门禁内成功。
- **截图与浏览器量测结论**：改前/改后各视口（`/screen` 1280×720/1440×900/1920×1080
  全页+header+clock，`/dashboard` 1440×900 深浅主题/1h/24h/7d 特写/720/320 深浅，
  刷新中）与改后新增 `focus-adjacent-{dark,light}.png` 特写已核验：改前刷新按钮
  48→74px、时间轴宽 946.05→920.05；改后 idle/busy/after 均 74px、时间轴
  `x=37 width=920.05`、`大屏展示`/预设组/自动按钮 x 不变。时间窗边框：改前
  24h/1h 右边界命中下一按钮且边界像素为 `#54738a`/`#7b8b9a`；改后 dark 四边
  `rgb(59,240,176)`、边界像素 `-1.0/-0.5` = `#3bf0b0` 且命中选中按钮，light 四边
  `rgb(11,110,79)`、边界像素 `#0b6e4f`；7d 末按钮正常。键盘 Tab 聚焦相邻 `7 天`
  时计算 `outline-style: solid`、`outline-width: 2px`、`outline-offset: -2px`，
  此时选中 `24 小时` 四边边框在 dark/light 分别仍为 `rgb(59,240,176)` /
  `rgb(11,110,79)` 且 `selectedHit=true`（`elementFromPoint(selected.right-0.5)` 仍
  命中选中按钮）。
  时钟：1920 下 meta y 8..20、time y 23..49，1280 下 meta y 7..19、time y 21..42，
  三视口无横向溢出、clock 不与 brand/右侧控件重叠。
- **已知限制**：窄屏（320/720）预设切换 loading 时 `rangeText` 文案变化引起头部
  折行高度变化属既有问题，本次未改；大屏时钟在 ≤1100px 继续隐藏；E2E 仅
  Chromium（headless/SwiftShader），Firefox/Safari 与真实 GPU 未实测；页头几何
  浏览器量测覆盖 1440×900 深浅主题（刷新/预设/自动切换）与 1h/24h/7d 选中边框，
  其他视口的完整矩阵仅由布局测试与无溢出断言覆盖；`/screen` 三维地球 WebGL 像素
  断言仍依赖 SwiftShader。

## 告警聚合：事件 + 折叠组（2026-12-24，分支 `alert-grouping`）

- **目标**：告警页默认从扁平行改为「折叠组 → 固定 60 秒事件 → 原始告警 → 原详情抽屉」三级呈现，保留旧扁平 `/api/v1/alerts`、导出、时序与总览的原始行语义不变；新增整组/按组批量处置与规则来源中性中文徽标。
- **两层模型**：
  - **事件键**：`(sensor_id, src_ip, dst_ip, dst_port, proto)` + `intDiv(toUnixTimestamp(ts), 60)`（固定 UTC 60 秒桶）。同一桶内不同规则的多条命中合并为 1 个事件；跨桶不合并。
  - **折叠键**：`(sensor_id, src_ip, dst_ip, dst_port, proto)`，去掉桶，合并请求 `from`/`to` 与其他筛选范围内的全部事件。**筛选先于分组**，时间窗不会合并窗口外的告警。
  - 真实 replay 256 条告警在固定桶下得到 **124 个事件**（01:36 两笔事务落在同一桶），规则计数 125/125/1；合成 perf 用例（50,000 条单组 + 256 条 replay 形状数据）的桶分布与真实 replay 不同，断言 `event_count=125`。
- **API 契约**（后端 `crates/sentinel/src/api/alert_groups.rs`，OpenAPI `docs/openapi.json` 已再生成）：
  - `GET /api/v1/alerts/groups`：`limit` 默认 50、1–200；keyset `cursor`（hex JSON `{v:2,ts,sensor_id,src_ip,dst_ip,dst_port,proto}`，≤4096B，按 `last_ts DESC, sensor_id DESC, src_ip DESC, dst_ip DESC, dst_port DESC, proto DESC`）；响应 `items`/`next_cursor`/`total_groups`（每页精确重算，受 ClickHouse 操作超时保护，超时 503）。组项含 `sensor_id`/`src_ip`/`dst_ip`/`dst_port`/`proto`/`event_count`/`alert_count`/`first_ts`/`last_ts`/`severity`（组内最小数值 = 最高级别）/`triage_status`（单一状态或 `mixed`）/`triage_counts`（非零计数，和等于 `alert_count`）/`rules[]`（`signature_id`/`signature`/`signature_zh`/`rule_source`/`count`/`severity`，按 `count DESC, signature_id ASC` 及确定性 tiebreak 排序）。
  - `GET /api/v1/alerts/groups/events`：必填组键 5 字段 + 与 `/alerts` 相同的 scope 筛选（含 `status`/`q` 兼容参数）；`limit` 默认 20、1–100；`cursor` 为 hex JSON `{v:1,bucket}`，按桶倒序；响应 `items`（`event_start`/`event_end` 为 `floor(unix/60)*60` 的 UTC RFC3339 微秒、`first_ts`/`last_ts`/`alert_count`/`rules[]`）/`next_cursor`/`total_events`（每页精确重算、超时 503）。
  - `POST /api/v1/alerts/groups/state`：body `groups[]`（组键；地址规范化后去重，原始数组 ≤1000、去重后 1–200 组）、可选 `scope`（与列表同名字段；多值筛选用 JSON 数组且非空；`q` 接受并忽略）、`status`（`open`/`acknowledged`/`closed`/`false_positive`）、可选 `assignee_id`（`open` 必须省略/不指定，非 `open` 省略默认当前用户，须为启用用户）、可选 `note`（≤4096 字节）。响应 `{updated, groups:[{组键, updated, status}]}`。
  - 共享筛选：`AlertFilters` 新增 `proto`（精确、区分大小写、去空白后非空且 ≤64 UTF-8 字节），现共 **16 个**筛选参数（`q/from/to/sensor_id/signature_id/severity/event_type/asset/asset_name/src_ip/dst_ip/dst_port/proto/asset_group/host_compromised/status`，后加的 `host_compromised` 为布尔查询参数，详见文末「告警『仅看失陷主机』筛选」小节）；`/api/v1/alerts`、`/api/v1/alerts/timeseries`、`/api/v1/dashboard` 与 3 个组端点共用解析/校验。`q` 仍接受并忽略。前端 `alerts/filters.ts`、`overview/{filters,mode}.ts`、`dashboard/params.ts` 与 OpenAPI/`schema.ts` 同步。
  - **错误与限制**：`status` 筛选解析出的全局 `alert_state` 匹配/排除 id 集合 >1000 时 400 `field=status`（文案 `status filter matches or excludes more than 1000 alert_state rows globally; clear the status filter for the grouped view`，不写入），3 个组端点一致；WebUI 在组列表/事件/原始告警展开/组处置统一映射中文可操作提示「状态筛选命中的历史处置记录超过 1000 条（全局上限），折叠组视图暂不支持该状态筛选，请清除状态筛选后重试」（`STATUS_FILTER_LIMIT_MESSAGE`/`describeApiError`/`groupStateErrorMessage`）；扁平 `/alerts` 保留有界扫描。组处置成员解析超过 2000 条返回 400 `field=groups`（`selected groups contain more than 2000 alerts; narrow the time window or filters`）；某组在 scope 内无匹配告警返回 400 `field=groups` 且全部不写。
- **规则来源归一化与前端标签**：`normalize_rule_source` 优先使用告警行非空 `rule_source`（trim），旧数据为空时按签名前缀推断（`ET `/`GPL `→`et/open`、`ThreatFox `→`abuse.ch/threatfox`、`SSLBL:`→`abuse.ch/sslbl-cert`、`URLhaus `→`abuse.ch/urlhaus`、`IPsum `→`ipsum`，未知返回空串）。前端 `groupRuleSourceLabel` 只对已知 key 用 `sourceDisplayName`，空/未知回退「其他规则」；功能化中文名：`et/open`→通用威胁检测规则、`abuse.ch/threatfox`→恶意软件情报规则、`abuse.ch/sslbl-cert`→恶意证书指纹规则、`abuse.ch/urlhaus`→恶意 URL 拦截规则、`ipsum`→恶意扫描 IP 规则、`local`→本地自定义规则，另保留历史兼容 key 的中文名；界面与 DOM 不出现原始 `rule_source` 或上游品牌。
- **triage 统计两条路径与上限**：
  - `load_non_open_states(pool, 5000)`（复用 dashboard `MAX_STATE_IDS`）≤5000：按每块 1000 id 查 ClickHouse 把非 open 状态映射到当页组，`open = alert_count - 非 open`（显式 `open` 行不进非 open 映射，等价算 open）；非 open 计数异常大于 `alert_count` 时记 `warn` 并把 open clamp 到 0。
  - >5000（截断）：按当页组扫描成员，上限 `MAX_GROUP_PAGE_MEMBERS = 20000`（取 +1 判断超限），超限 400 `field=filters`（`selected groups on this page contain more than 20000 alerts; narrow the time range or filters`）；未超限用 `load_alert_states` 精确计数。全程受操作超时保护。
- **组处置事务/审计/上限**：先解析 validation/scope/assignee，再从 ClickHouse 解析所选组在 scope 内的成员（`LIMIT 2001` 判超限），所有校验通过才写；`write_alert_states` 在单个 SQLite 事务内 upsert `alert_state`、写每条告警一行 `alert.state` 审计并回读，任一失败整批回滚（全有或全无）；`audit_log` 无组级汇总、不写 before/after/note/status 详情；单请求最多 2000 行审计，ClickHouse 告警不修改。跨库为两次独立读取（非事务/TOCTOU），成员解析后变化不纳入本次处置。
- **输入上限与 IP**：共享 `AlertFilters` 收紧并同步旧端点：`sensor_id` 256B、`event_type` 元素 128B、`asset` 元素 1024B、`proto` 64B、`asset_name` 1024B、`asset_group` 256B、多值字段最多 100 项；前端本地校验已同步 `sensor_id` ≤256B、`event_type` 每项 ≤128B、`asset` 每项 ≤1024B（含 URL 原始空 token/超长值拒绝）；组处置 `groups` 原始数组 1000、唯一组 200、成员 2000；`cursor` ≤4096B。`display_ip` 只把真正 IPv4-mapped 输出点分 IPv4，原生 IPv6 原样保留；输入 IP 与组键用 `canonical_ip` 归一。
- **前端交互/缓存/readout/焦点/快捷键**（`web/src/routes/alerts/+page.svelte`、`web/src/lib/alerts/group.ts`）：
  - 首屏 `listAlertGroups({limit:50, ...buildAlertListQuery(filters)})`；组展开按需 `listAlertGroupEvents`（默认 20，加载更多）；事件展开用 `buildEventAlertsQuery`（事件桶与 scope `from`/`to` 求交，空交集不发请求）调用现有 `listAlerts`（默认 50，加载更多原始告警）；原始告警行点击 `openAlert` 打开原 `AlertDrawer`，URL `alert_id` 深链仍走 `focusAlertFromUrl`。
  - 组行 testid：`alert-group-item`/`alert-group-row`（`aria-expanded`/`aria-controls`/`aria-current`）/`alert-group-rule`/`alert-signature-label`/`alert-group-rule-source`/`alert-group-mixed-detail`/`alert-group-mobile-summary`/`alert-group-mobile-count`/`alert-group-mobile-status`/`alert-group-expanded`/`alert-group-actions`/`alert-group-action-{status}`/`alert-group-action-error`/`alert-group-events*`/`alert-group-event-row`/`alert-group-event-rule`/`alert-group-event-alerts`/`alert-group-alert-row`（`data-alert-row-id`）/`alert-group-batch-bar`/`alert-group-batch-limit`/`alert-group-batch-submit`。列定义 8 个（默认 7 列，`负责人 / 更新时间` 默认隐藏，定义见 `columns.ts`；新增 `事件 / 告警` 列；协议列 `md` 起显示，移动摘要 `md` 以下始终渲染）；`localStorage['sentinel.alerts.columns.v1']`。
  - 整组处置在展开区（四种状态+备注），批量在底部 sticky 条（状态/负责人/备注；≤200 组本地校验，`status=open` 清空并禁用负责人，空白备注 confirm「备注留空会清空所选告警的原备注，是否继续？」）；跨页/静默刷新后的组选择用组键自包含解析（`parseGroupKey`/`resolveSelectedGroupSelectors`，不依赖已加载行；无法解析的键移除并提示重新确认；筛选/URL 变化清空选择）；`groupStateErrorMessage`/`describeApiError` 做中文错误映射（403/匿名/400/404/409/500，含状态筛选 1000 上限提示）；只读角色（viewer / read token）隐藏写按钮并提示。
  - 刷新与处置后：`planExpandedCacheRefresh` 保留仍可见的已展开组、清空 `groupEvents`/`expandedEvents`/`eventAlerts` 子级缓存并重载已展开组事件（子级展开态复位；已折叠组缓存同样清空，重新展开重新请求）；`pruneExpandedCaches` 清理不可见组缓存；筛选切换、手动刷新与批量成功后 `clearGroupTriageErrors` 清理组级错误；单条处置保留抽屉缓存并 patch 已加载原始告警行。并发上，列表/加载更多用请求票据 `nextRequestTicket`、组事件与原始告警用 `expandedEpoch` + 每键令牌、组/批量处置用 `mutationGuardCurrent`，过滤切换或重叠刷新时丢弃过期响应及副作用。
  - 读数条 `buildTriageReadout` 按已加载组汇总；严重级别按「组内最高级别 × 告警条数」折算，不是逐条精确分布，界面 title/aria/说明文案已披露。组视图负责人列固定显示「—」（title 提示展开单条查看）。
  - 快捷键：`/` 搜索、`j/k` 选组、`Enter` 展开/收起组、`a`/`c` 整组确认/关闭、`Esc` 关闭抽屉；抽屉打开时页面级快捷键全部屏蔽，仅 Esc 关闭抽屉（InfoHint 优先消费第一次 Esc）。抽屉关闭焦点回退：原触发元素/原始告警行 → 原组行（`data-group-key`）→ 当前列表首组行 → `alerts-heading`/`main h1[tabindex="-1"]`。单条处置在抽屉内。
- **测试与截图**：新增 `tests/alert_groups.rs`（非 ignored 覆盖路由/过滤校验/组键/错误映射/事务回滚等；ignored 覆盖真实 ClickHouse 组列表、事件、处置、原生 IPv6、性能与 1000/5000/20000 边界）。合并 main #36 后全量门禁实测：Rust `cargo test --workspace` **865 passed / 0 failed / 26 ignored**（`alert_groups` ignored **3 passed**）；Vitest **77 个测试文件 / 990 个用例**（新增 `web/src/lib/alerts/group.test.ts`、`web/src/lib/components/alerts/alerts-groups.test.ts`，更新 `requests`/`columns`/`filters`/`triage`/overview/dashboard 参数测试及残余修复相关单测）；Playwright E2E **24 个 spec / 110 passed**（默认，约 4.1m）；设置 `SENTINEL_ALERT_GROUP_SHOTS_DIR` 时含 1 个截图用例 **111 passed**，输出 7 张截图：`alert-groups-collapsed-1440x900.png`、`alert-groups-events-1440x900.png`、`alert-groups-event-alerts-1440x900.png`、`alert-groups-drawer-1440x900.png`、`alert-groups-mixed-1440x900.png`、`alert-groups-narrow-320x700.png`、`alert-groups-narrow-720x900.png`。E2E 新增 `alert-groups.spec.ts`（5 常规 + 1 截图用例，含收起组→批量处置→重新展开/展开事件时缓存刷新重新请求用例），适配 `e2e/flows.ts`、`alerts-list.spec.ts`、`alert-detail-layout.spec.ts`、`auth-flow.spec.ts`、`roles.spec.ts`、`signature-localization.spec.ts`、`z-alerts-triage.spec.ts`。**合并 main #36 后计数已按最终全量门禁实测同步**（后续若再有变化，文档会再同步）。
- **性能实测**：隔离 ClickHouse 测试库（50,000 条单组数据 + 256 条 replay 形状数据；debug 构建）组列表 warm **27.7ms**、事件列表 warm **28.7ms**、>5000 非 open 状态触发截断回退 **45.8ms**、>20000 成员上限拒绝 **125.2ms**；测试仅断言 warm <10s，不把毫秒数当硬门禁。
- **已知限制与文档指针**：组视图状态筛选 1000 上限（400 `field=status`、不写）、triage 统计 5000/20000 上限、`total_groups`/`total_events` 每页重算（超时 503）、跨库两次读/TOCTOU、事件展开窗口求交、每告警一行审计无组级汇总、原生 IPv6 与输入上限、组视图负责人占位、处置后子级展开复位、固定 UTC 60 秒桶；详见 `docs/KNOWN_ISSUES.md` §4.10、`docs/USER.md` §2、`docs/CHANGELOG.md` 未发布条目与 `web/DESIGN_SCIFI.md` §5.1/§5.2/§5.3/§8.1/§9。既有基线：`tests/alerts_filters.rs` 的 ignored 用例仍断言详情/related 无 `triage_status`/`alert_count`，与当前实现矛盾，非本次引入，已在 §4.10 标注。

## 行为检测：周期行为分析引擎（2026-12-24，分支 `behavior-detection`）

- **目标与范围**：在 `sentinel serve` 内增加可选周期行为检测任务，四类模型：周期信标、DNS 隧道或隐蔽信道、疑似挖矿、内网新主机/新服务发现与端口或主机扫描；不改实时 EVE 管线，不新增独立 API/CLI 命令，复用现有告警表、writer、告警列表/组视图、详情抽屉与设置页。
- **配置**：`crates/sentinel/src/config.rs` 新增 `[behavior]` 18 项（`enabled` 默认 `false`；`interval_secs=300`、`lookback_secs=3600`、`cooldown_secs=21600`、`query_timeout_ms=10000`、`max_alerts_per_run=20`；`beacon_enabled=true/min_connections=12/max_jitter=0.25`；`dns_tunnel_enabled=true/min_queries=20/min_entropy=3.5`；`mining_enabled=true/min_connections=5`；`discovery_scan_enabled=true/scan_min_ports=15/scan_min_hosts=10/scan_window_secs=60`），校验范围见 `Config::validate`（`scan_window_secs <= lookback_secs`），`config/sentinel.example.toml` 已带注释示例；`settings.rs` 的 `behavior.*` 全部标记非热更新（`needs_restart`），`PATCH` 字段与 `GET /settings` 响应、`web/src/lib/settings/model.ts` / `labels.ts` 的 18 个中文字段/帮助同步；`config_versions`/restart 流程不改语义。`enabled=true` 时 `server.rs` 启动 `behavior::supervise`（首次等待完整 `interval_secs`；关闭时协作停止，超时 abort）；无独立 CLI 手动触发。默认关闭避免给既有部署增加 ClickHouse 查询负载。
- **模型与查询**（`crates/sentinel/src/behavior/{mod,models,queries}.rs`）：
  - 纯函数 `models.rs`：beacon 要求连接数在 `[beacon_min_connections, max(500, min)]`、间隔中位数 5–1800 秒、持续 ≥60 秒、抖动 ≤ `beacon_max_jitter`；dns_tunnel 按 `(src, base_domain)` 聚合，查询数 ≥ `dns_tunnel_min_queries`、唯一查询名 ≥8（`unique_queries >= 8`）且熵/长子域（≥40）/标签深度（≥5）触发；mining flow 触发必须有强信号 `pool_port || strong_domain`（矿池端口 3333/4444/8333 等，或强矿池关键词域名含 `stratum`），弱关键词域名、小流量固定份额（中位 ≤1024B 且变异系数 ≤0.5）与周期连接只作评分/证据佐证，不再仅凭固定小包+周期触发；仅域名 finding 只由强关键词域名触发；mining flow 证据在原有 `connections/median_bytes/byte_cv/pool_port/reasons/domain` 外新增 `trigger`（`pool_port`/`strong_domain`/`pool_port+strong_domain`）、`strong_domain`、`domain_match`、`small_share`、`periodic`、`interval_median_secs`、`interval_jitter`，域名-only 证据保留原键并补 `trigger`/`strong_domain`/`domain_match` 等（不写 `interval_median_secs`/`interval_jitter`）；beacon/mining 入口统一排除 unspecified、链路本地（169.254/16、fe80::/10）、多播（224/4、ff00::/8）、广播 255.255.255.255、标准周期基础服务目的端口（0、53、67/68、123、137/138、161/162、500/4500、546/547、1900、3702、5353、5355）、ICMP/ICMPv4/ICMPv6/ICMP6/IPv4-ICMP/IPv6-ICMP 与 `app_proto=dns`（`is_internal_ip` 与发现模型对链路本地语义不变）；同五元组与 beacon 同时命中时挖矿优先；discovery 只对 RFC1918/CGNAT/IPv6 ULA/链路本地内网地址发现，新主机/新服务首次运行只 `seed_seen_baseline` 不回灌，之后未见过的键告警；scan 在 `scan_window_secs` 内按被扫目的 `(dest_ip, proto)` 聚合，同一目的的不同端口数 ≥ `scan_min_ports` 或不同来源数 ≥ `scan_min_hosts` 触发（去重/冷却键 `dest|proto`，`scan_min_hosts` 语义为扫描同一目的地址的来源数，冷却下限 `max(cooldown_secs, SCAN_COOLDOWN_SECS=86400)`，候选上限 2,000）。其它模型候选截断 `MAX_CANDIDATES_PER_MODEL=100`（scan 用 `MAX_SCAN_CANDIDATES_PER_MODEL=2000`）；`normalize_proto` 仅 trim、按 UTF-8 截断至 64 字节、空值回退 `ip`，**保留原始大小写**（如 `TCP`/`UDP`，不再转小写）；证据字符串 255 字符/数组 16 项/摘要 512 字符/状态键 512 字符。
  - `queries.rs` 每条 SQL 带 `sensor_id`、半开时间窗、`LIMIT`（DNS 20,000、域名各 200、发现源/目的各 2,000、服务 2,000、候选 100）与双层超时（SQL `max_execution_time` + `tokio::time::timeout(query_timeout_ms)`）；单模型查询失败只 warn 并继续其它模型。长度过滤：所有涉及 `proto` 的 `flows`/`dns` 查询（beacon、mining flow、service 发现、scan、DNS 隧道与域名证据）均加 `length(proto) <= 64`；DNS 隧道查询另加 `query` ≤255 字节、`query_type`/`rcode` ≤64 字节；挖矿域名证据的 DNS `query`、TLS `sni`、HTTP `hostname` 均过滤 ≤255 字节且 `proto` ≤64 字节；DNS `answers` 在 SQL 内先 `arrayFilter(x -> length(x) <= 255, answers)` 再 `arraySlice(..., 1, 8)`，即先过滤掉超长应答再取最多前 8 条（之后取首个可解析为 IP 的应答）。beacon 与 mining flow 在 `GROUP BY`/`HAVING`/`LIMIT` 之前额外过滤与 `models.rs` 常量同口径的周期基础流量（unspecified/链路本地/多播/广播目标、`dest_port NOT IN (PERIODIC_EXCLUDED_DEST_PORTS)`、`lower(trimBoth(proto)) NOT IN (PERIODIC_EXCLUDED_PROTOCOLS)`、`lower(trimBoth(flows.app_proto)) != 'dns'` 与 `length(flows.app_proto) <= 64`），并 `any(flows.app_proto) AS app_proto` 供模型复核；端口/协议列表由 models.rs 常量生成。内网发现谓词使用 `flows.src_ip`/`flows.dest_ip` 的 IPv6 区间比较（IPv4 以 `::ffff:` 映射存储，直接 `>= toIPv6(...) AND <= toIPv6(...)`）覆盖 RFC1918/CGNAT/ULA/链路本地，不再在 SQL 内逐行 `toString`/`isIPAddressInRange`（该处链路本地仍视为内网）；解码后再按字符上限截断字段。
- **告警契约**：`rule_source="behavior"`（前端 `sourceDisplayName('behavior')` →「行为检测规则」）、`event_type="behavior"`（「行为检测」）、`category="行为检测"`、`action="allowed"`、`flow_id=0`、`rule_direction="to_server"`、标签 `["行为检测", model_name]`、`signature` 固定中文；SID 9100001 周期性信标通信、9100002 DNS 隧道或隐蔽信道、9100003 疑似加密货币挖矿通信、9100004 内网新主机首次发现、9100005 内网新服务首次发现、9100006 端口或主机扫描；severity 由评分映射（≥85→2、≥70→3、其余→4，无 1）、`confidence=score/100`；`raw` 为 `{"event_type":"behavior","behavior":{"model","model_name","confidence","score","summary","window_start","window_end","evidence":{...}}}`（`evidence` 字符串 255 字符/数组 16 项/键 64 字符、summary 512 字符）；序列化后超过 32 KiB 时降级为 `{"event_type":"behavior","behavior":{"model","model_name","confidence","score","summary":<截断到 256 字符>,"window_start","window_end","evidence":{"truncated":true}}}`（保留 model/model_name/confidence/score/窗口与摘要，evidence 整体替换为 truncated 标记）；`alert_id` 的流分量用 `sha256(model+"\0"+dedup_key)` 保证同轮不同发现 id 不冲突。`labels.rs` 为 6 个内置签名提供中文回退（不写 SQLite 种子表、不覆盖运维标签）。`EnrichPair`（`enrich/mod.rs`）填充资产/GeoIP；`flow_id=0` 跳过同流 `/related`、`/timeline` 返回空、`clickhouse_writer::submit_extractions` 跳过 PCAP 提取、`/api/v1/pcap?alert_id=` 返回空列表、导出报告 PCAP 元数据返回空；仍走 live 插入路径，因此启用 syslog 时照常外发并受现有抑制过滤。
- **去重/状态**（`behavior/state.rs` + `migrations/sqlite/0008_behavior_detection.sql`）：`behavior_cooldowns` 主键 `(sensor_id, model, dedup_key)`，`behavior_seen` 主键 `(sensor_id, kind, seen_key)`；同轮先按 `(model,dedup_key)` 去重并按评分/模型优先级排序，逐条检查冷却（`in_cooldown` 失败时保守跳过该条并 warn）；`max_alerts_per_run` 截断或 writer channel 满/关闭时剩余 `deferred`、不记录冷却；仅 `try_send` 成功才 `record_alert`（写 SQLite 失败只 warn，下一轮可能重复一次）；新资产 seen pending 在冷却跳过或投递成功后补写（`repair_pending_seen`）避免“已告警却仍未 seen”；每轮结束 `cleanup` 删除 30 天前冷却与 180 天前 seen。
- **前端**：`web/src/lib/alerts/behavior.ts` 纯函数解析 `raw.behavior`（模型中文名映射、置信度%、评分、分析窗口北京时间、摘要、证据字段中文标签/字节/百分比/秒/端口/列表格式化；未知键忽略；`redactUpstreamNames` 并去 `EVE` token，不误伤域名）。`AlertDrawer.svelte` 仅对 `rule_source === 'behavior'` 在打开时自动 `loadRawEve`（复用单次请求，详情刷新后若未加载/失败也会补拉），在「基本信息」与「地理信息」之间渲染 `data-testid="alert-behavior-section"`：加载中、失败重试、证据 dl/dt/dd（模型/置信度/评分/分析窗口/摘要/证据条目）与空态；证据区只输出中文标签与值，不出现 `rule_source`/snake_case 证据键。`alerts/format.ts`、`alerts/group.ts`、`rules/format.ts` 增加 `behavior` 来源中文名「行为检测规则」与来源说明/组徽标支持，`formatProtocolValue` 已有哨兵值 `ip/other/unknown` → `IP/其他/未知`；`settings/model.ts` 新增 `behavior` 分组与 18 字段（全部帮助含“修改后需重启 Sentinel 服务”且仅一次）、`labels.ts` 配置键/组中文名、`format.ts` 翻译行为键；`routes/alerts/+page.svelte` 组列表/原始行沿用中文徽标与事件类型标签；OpenAPI `schema.ts` 生成同步（新增 settings 18 字段与 `AlertItem` 文档无新端点）。
- **测试与截图**：
  - 后端（实现/审查阶段，历史基线）：原行为检测切片记录 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace`（`sentinel` lib **655 passed / 3 ignored**）通过；`tests/behavior_detection.rs` 3 个真实 ClickHouse ignored 用例 **3 passed**。误报修复后的实际验证见 `docs/CHANGELOG.md` 未发布修复条目：`cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib behavior` **35 passed**；`tests/behavior_detection.rs` 4 个真实 ClickHouse ignored 用例 **4 passed**（新增 SQL 地址/`app_proto` 排除与矿池端口/强域名用例）；`cargo test --workspace` 在 20.99 高负载下曾出现与本次无关的 `tests/consumer_enrich.rs` SQLite pool timeout（单独复跑 **2 passed**），未取得单次全量全绿；`web`/`openapi`/`e2e`/`embed` 未运行（本次未改配置 schema/OpenAPI/前端/embed 且需控制 20.99 负载）。既有 `alerts_filters` 全量 ignored 中 `alert_list_enriches_triage_status_and_occurrence_counts` 仍为与本次无关的旧断言失败，不算本次通过。
  - 前端：`pnpm -C web lint` 通过、`svelte-check` **0 errors / 0 warnings**、Vitest **79 个测试文件 / 1009 个用例**全部通过（新增 `alerts/behavior.test.ts` 9 用例、`components/alerts/behavior-evidence.test.ts` 2 用例，扩展 format/group/overview/traffic/settings/model/labels/diff 等单测）、`pnpm -C web build` 通过。
  - E2E：新增 `web/e2e/specs/behavior-detection.spec.ts`（3 个常规用例 + 受 `SENTINEL_BEHAVIOR_SHOTS_DIR` 控制的截图用例，真实 `sentinel serve` + 隔离 ClickHouse 库 + `insertAlert`/`deleteAlerts` 清理）：① 真实字段（`rule_source=behavior`、`event_type=behavior`、`category=行为检测`、中文签名、severity 3、`flow_id=0`、raw 行为证据 JSON、`proto=TCP`）在折叠组/事件/原始行显示「行为检测规则」徽标、中文签名、事件类型「行为检测」与协议 `TCP`，页面可见文本/DOM 属性无上游品牌或 `rule_source`/`behavior`；② 抽屉「行为检测证据」区自动加载、模型/置信度 78%/评分/分析窗口/摘要/格式化证据（字节/百分比/秒/域名/端口/协议）、顺序位于基本信息与地理信息之间、证据区无内部键、原始告警记录仍显示 `"event_type":"behavior"` 与 `"model_name":"周期信标"`；③ 设置页「行为检测」分组 18 个字段标签/默认值/5 个开关（`behavior_enabled` 默认关闭）/数值阈值/“重启”帮助，且测试不发起任何 settings/system 写请求、无待保存更改；截图用例在 1440×900 深/浅主题各生成 `behavior-alerts-{theme}-1440x900.png`、`behavior-alert-detail-{theme}-1440x900.png`、`behavior-settings-{theme}-1440x900.png` 共 6 张（输出目录由环境变量指定，不入仓库）。`no-upstream-names.spec.ts` 增加设置页行为检测分组扫描。默认全量 E2E 实测 **25 个 spec / 113 passed**（约 4.7m）；`--list` 默认 25 files / 113 tests，设 `SENTINEL_BEHAVIOR_SHOTS_DIR` 时 25 files / 114 tests；定向运行 `behavior-detection.spec.ts` + `no-upstream-names.spec.ts`（含截图门控）**5 passed**。
- **已知限制与文档指针**：默认关闭且需重启、无 CLI 手动触发、首轮等待完整周期且新主机/新服务只建基线不回灌；DNS/域名/发现查询与每模型候选上限导致大流量长尾漏检；挖矿/信标/DNS/扫描均为启发式可能误报（挖矿纯流量形态已不再单独触发、标准周期基础服务已排除，剩余风险包括非标端口纯 IP 挖矿不检出、域名子串匹配局限与非标端口服务仍可能误报）；`behavior_seen`/`behavior_cooldowns` 逐条 upsert 与首轮逐条事务在大量内网资产下有 SQLite 写入开销；冷却仅 `try_send` 成功后记录、SQLite 写失败可能重复一次；行为告警 `flow_id=0` 无关联/时间线/PCAP（PCAP 列表与导出返回空）且组视图按五元组折叠可能与其它告警同组；`raw` 32 KiB 超限保留摘要/模型/窗口并降级 `evidence` 为 `{"truncated":true}`；证据区只展示已知字段（未知键仅原始记录可见）；无运行计数指标（仅日志）。详见 `docs/KNOWN_ISSUES.md` §4.11、`docs/ADMIN.md` §2.8、`docs/USER.md` §2.1/§2.3/§7、`docs/ARCHITECTURE.md` §3.3/§3.4/§4.1/§6.1/§6.2、`docs/CHANGELOG.md` 未发布条目与 `web/README.md`。

## 告警时间/协议展示与设置布尔控件布局（2026-12-24，分支 `alert-ui-tweaks`）

- **目标**：修正 `/alerts` 折叠组事件行显示 60 秒桶起点、组头首次/最近重复、协议 badge 与设置页 boolean 勾选行和输入框不对齐的问题；不改事件桶语义与后端/API。
- **告警时间与组头**：`web/src/lib/alerts/format.ts` 新增 `formatEventTimeRange`/`formatEventTime`，事件行使用事件真实 `event.first_ts`/`event.last_ts`（`Asia/Shanghai`）：同秒 `YYYY-MM-DD HH:mm:ss`、同天不同秒 `YYYY-MM-DD HH:mm:ss–HH:mm:ss`、跨天完整起止 `YYYY-MM-DD HH:mm:ss–YYYY-MM-DD HH:mm:ss`，`title` 为 `首 至 尾`，缺失/无效回退 `event_start`；事件键、缓存、展开查询与 API 参数仍使用 `event_start`/`event_end`（固定 UTC 60 秒桶不变）。组头仍用 `group.last_ts`/`group.first_ts`；两者格式化文本相等时桌面与移动摘要均不渲染「首次」行，时间块 `title` 为 `最近 …` 或 `最近 … / 首次 …`。
- **协议展示**：折叠组桌面 `[data-column="protocol"]` 与展开后原始告警行协议改为普通文本（`formatProtocolValue(group.proto)` / `protocolLabel(alert)`，保留 `TCP`/`UDP`/`TCP/http` 语义与采集值大小写），移除 badge/边框/底色/内边距；组行保留 72px 截断（`truncate` + `title`），原始行 `whitespace-nowrap`（`data-testid="alert-group-alert-protocol"`）；移动摘要原本普通文本；告警抽屉、`/flows`、`/events` 未改。
- **设置 boolean 行**：`SettingsForm.svelte` 的 `field.kind === 'boolean'` 改为外层 `.field-label` 在上（同普通字段 12px/medium）+ 下方 `<label class="check-row check-row-field mt-1 ...">`；`web/src/app.css` 新增 `.check-row-field { @apply h-8 min-h-8 items-center py-0; }`，与 `.input` 同高 32px/同边框/同背景，checkbox 不再 `mt-0.5`，带状态文本 `已启用`/`未启用`，help/error 在下方，外层 `data-testid` 保留；其它 `.check-row` 使用处（NtpPanel、用户/重置口令、存储密码 radio、规则源清除勾选、规则页等）结构不变。
- **测试与验证**：单测更新/新增 `format.test.ts`（事件时间 helper）、`components/alerts/alerts-groups.test.ts`（事件真实时间/首次去重/协议普通文本源码契约）、`settings-controls.test.ts`、`settings-pending.test.ts`；E2E `alert-groups.spec.ts` 新增 Group C 单条组（`ALERT_IDS` 11→12）、`expectPlainProtocol` 样式/文本断言、组头去重/事件真实范围断言与新用例（现 6 常规 + 截图用例），新增 `settings-form-layout.spec.ts`（2 用例：1440 深浅几何与颜色对比；320/720/1440×深浅遍历）。实际验证：`pnpm -C web lint` 0 errors、`svelte-check` 0 errors / 0 warnings、全量 Vitest **79 个测试文件 / 1016 个用例**全部通过、定向 Playwright `alert-groups` + `settings-form-layout` **8 passed（57.5s）**；全量 E2E 本次未重跑（测试服务器负载受控）。改前/改后在隔离测试环境采集截图与量测（16 张 PNG + `metrics-after.json`，未入库）。


## 告警分类：新增「远程访问」与 ET INFO 严重级别归一（2026-12-24，分支 `et-classification`）

- **事件类型「远程访问」**：`sentinel-eve::EventType` 新增 `RemoteAccess`（位于 `Other` 前），stable id `remote_access`，中文标签「远程访问」；`enrich::parse_event_type` 增加 `remote_access` 映射；前端 `EVENT_TYPE_LABELS` 增加 `remote_access: '远程访问'`，事件类型展示与 `/alerts` 筛选项 `datalist` 自动生效。内置分类新增 tag `RemoteAccessTool`（`DEFAULT_TAG_MAP` 已大小写不敏感），并在 category → tag 之后、MITRE tactic 之前增加 `ET REMOTE_ACCESS ` 签名前缀回退；category 优先与既有 tag/MITRE 顺序不变，签名前缀回退优先于 MITRE（原 MITRE 映射对未命中 category/tag 的 `ET REMOTE_ACCESS` 告警不再生效），`ET INFO ...` 不会命中该回退（除非 category/tag 命中）。`event_type_map` 仍可覆盖 category/tag/mitre_tactic 映射，但不能覆盖 `ET REMOTE_ACCESS ` 签名前缀回退；`deploy/labels/signature_zh.tsv` 未改动（保留原有 ET 中文标签）。
- **`ET INFO ` severity 归一**：`crates/sentinel/src/ingest.rs` 新增纯函数 `alert_severity`，`signature` 以 `ET INFO ` 开头的告警写 `AlertRow.severity = 4`（覆盖规则自带 2/3/0/缺失），在线 ingest、replay 与 spool v1 remap 都经 `alert_row` 自动生效；`ET REMOTE_ACCESS` 等其它 Informational 规则保留原 severity（如 3/中），behavior 告警直构 `AlertRow` 不经过该函数。级别文案保持既有位置口径：告警列表 1=严重/2=高/3=中/4=低，总览与大屏 1=高危/2=中危/3=低危/4=信息；事件类型色板未扩展（仍 10 色，`behavior` 与 `remote_access` 走确定性 hash 回退色）。
- **历史数据回填（非自动 migration）**：新增 `deploy/clickhouse/backfill-et-classification.sql`，两条幂等 `ALTER TABLE alerts UPDATE ... SETTINGS mutations_sync = 1`：① `event_type='other'` 且 `signature LIKE 'ET REMOTE_ACCESS %'` 或 `arrayExists(t -> lower(t) = 'remoteaccesstool', tags)` → `event_type='remote_access'`；② `signature LIKE 'ET INFO %' AND severity != 4` → `severity=4`。第一条仅作用于 `event_type='other'`，保护既有分类优先级与自定义 `event_type_map` 覆盖，历史被 MITRE/自定义映射归为其它类型的行不自动修改（审计查询见 `docs/UPGRADE.md` §7.1）；文件含回填前/后校验 SELECT 与审计查询注释，并用 `clickhouse-client --ask-password --database ... --user ... --multiquery < ...` 交互输入口令执行（不把口令放 argv/URL）。发布包已包含该 SQL（`scripts/package.sh` 打入 `share/sentinel/clickhouse/backfill-et-classification.sql`，`scripts/install.sh` 安装到 `/usr/share/sentinel/clickhouse/backfill-et-classification.sql`，`scripts/verify-package.sh` 与打包测试校验布局/权限）；执行方式与预期前后计数见 `docs/UPGRADE.md` §7.1 与 `docs/ADMIN.md` §7（必须手工指定数据库执行，不新增 ClickHouse schema/迁移）。
- **测试与验证**：
  - Rust 单测/集成测试：`classify.rs` 覆盖 RemoteAccessTool 大小写 tag、`ET REMOTE_ACCESS ` 前缀回退及 category/tag/前缀/MITRE 优先级、ET INFO 不误归类；`ingest.rs` 覆盖 `alert_severity`（ET INFO 各种输入→4、ET REMOTE_ACCESS Informational/3→3、普通规则不变、空/None→0）与 `alert_row` 端到端字段；`spool.rs` legacy v1 remap 断言 ET INFO→severity 4/other、ET REMOTE_ACCESS→`remote_access`/severity 3；`enrich/mod.rs`、`replay.rs` 的 event type 解析清单与 `sentinel-eve/tests/fixtures.rs` id/label/分类用例同步补充。`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全部通过：**903 passed / 0 failed / 31 ignored**（含 doctest；`sentinel` lib **661 passed / 3 ignored**，`sentinel-eve` lib **12 passed**，`tests/fixtures.rs` **14 passed**）。
  - 回填 SQL 实测：`clickhouse_migrate.rs` 新增 ignored 用例 `backfill_et_classification_sql_updates_only_other_and_et_info_rows`，真实读取 `deploy/clickhouse/backfill-et-classification.sql` 在隔离临时库 seed 8 行（ET INFO severity 2/3/4 各 1 行、两条 ET REMOTE_ACCESS/RemoteAccessTool 且 `event_type='other'` severity 3、一条仅 `ET REMOTE_ACCESS ` 签名 `tags=[]` 且 `event_type='other'` severity 3、普通 `ET SCAN` `other`/2、已归类 `network_attack` 的 ET REMOTE_ACCESS/3；非 `other` 行断言为尊重既有 category/自定义映射分类而不覆盖），执行 SQL 两次断言目标行变为 `remote_access`/severity 4/3、纯签名分支命中、已 severity=4 的 ET INFO 行不变、普通与已归类行不变且幂等，`TestDatabaseGuard` 清理；定向执行 `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=<test-ch-password> CARGO_BUILD_JOBS=2 cargo test -p sentinel --test clickhouse_migrate backfill_et_classification_sql_updates_only_other_and_et_info_rows -- --exact --ignored --nocapture` → **1 passed**（6 filtered out）。
  - 前端与契约：`scripts/ci.sh web` 通过（`eslint .`、`svelte-kit sync`、`svelte-check` **0 errors / 0 warnings**、Vitest **79 个测试文件 / 1009 个用例全部通过**；`format.test.ts` 新增 `remote_access`→「远程访问」断言（合并 main #42 后全量基线 79 个测试文件 / 1016 个用例））。`scripts/ci.sh openapi`（`CARGO_BUILD_JOBS=2`）通过：`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 重新生成后 **contract up to date**（`event_type` 仍为 string，无契约 diff，未改动这两个文件）。
  - 定向 E2E：新增 `web/e2e/specs/alert-classification.spec.ts`（seed `remote_access`/severity 3 的 `ET REMOTE_ACCESS NetSupport Remote Admin Checkin` 行与 `other`/severity 4 的 `ET INFO HTTP traffic on port 443 (POST)` 行，真实 `sentinel serve` + 隔离 ClickHouse 库，结束 `deleteAlerts`）：验证原始告警行显示「远程访问」与「中」、ET INFO 行显示「低」与「其他」，以及 `event_type=remote_access` 与 `severity=4` 筛选命中对应组并写入 URL、重置恢复。定向运行 `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=<test-ch-password> pnpm -C web exec node e2e/run.mjs e2e/specs/alert-classification.spec.ts --workers=1` → **2 passed**（11.6s）；wrapper 自动停止 3 个 `sentinel serve`、删除临时运行目录与隔离库 `sentinel_p3_e2e_*`。新增 spec 后 `e2e/specs/` 共 26 个 spec（合并 main #42 后共 27 个 spec）；未重跑全量 E2E 门禁（受测试服务器高负载协调限制，仅按最小集验证新增 spec 及 debug 增量构建：`pnpm -C web build` + `CARGO_BUILD_JOBS=2 cargo build -p sentinel`）。
- **文档同步**：`docs/PLAN.md`（severity 1=严重/2=高/3=中/4=低、11 个事件类型列表、`ET INFO `→4 与 `ET REMOTE_ACCESS`/RemoteAccessTool 映射优先级、附录 B 新增「远程访问」行）、`docs/ARCHITECTURE.md`（10→11 个 EventType 与匹配顺序）、`docs/CHANGELOG.md` 未发布条目、`docs/KNOWN_ISSUES.md`（§4.4 历史行仅 `event_type='other'` 回填/旧 spool v2 行为、§4.6 事件类型色板 10 色与 hash 回退说明）、`docs/PACKAGING.md`/`docs/INSTALL.md`（发布包与安装路径包含 ClickHouse 回填 SQL）、`docs/UPGRADE.md` §7.1（新版分类优先级、仅 `event_type='other'` 回填与审计查询、`clickhouse-client --ask-password` 执行方式、预期前后计数、隔离测试说明）、`docs/ADMIN.md` §7 摘要与 `docs/USER.md` §2.1（事件类型「远程访问」及告警列表/总览/大屏 severity 文案）；`CONTEXT.md` 本记录。
- **已知限制与未覆盖项**：历史 `alerts` 行不会自动修改，需手工执行回填 SQL；旧 spool v2 保存已映射行，重放不会重新分类/归一化（v1 会走新逻辑）；`remote_access` 在事件类型图表使用 10 色色板的确定性 hash 回退色；未改动色板/`docs/openapi.json`/`schema.ts`/`deploy/labels/signature_zh.tsv`；未新增自动 ClickHouse migration；全量 E2E 门禁未在本次最小集验证中重跑。

## 被动资产测绘与设备画像（2026-12-24，分支 `asset-profiling`）

- **目标与范围**：在既有事件面之上提供只读被动资产发现与主机画像：后端 6 个 `/api/v1/passive/*` 只读端点，前端 `/assets`「手工资产 / 被动发现」双标签、五类列表、主机画像抽屉与告警详情「查看 IP 画像」入口；同时把 GeoIP 扩为单一共享 store 并增加 city 读取。范围外：不做被动追踪清单/后台登记、不改行为检测语义、不新增探针、不新增表/迁移、不写 `assets`（手工资产仍手工维护，仅只读关联徽标）。
- **数据与 API 设计**：
  - 端点：`GET /api/v1/passive/hosts`、`GET /api/v1/passive/hosts/{ip}/profile`、`GET /api/v1/passive/domains`、`GET /api/v1/passive/urls`、`GET /api/v1/passive/certificates`、`GET /api/v1/passive/services`；全部 GET、走既有认证/RBAC（viewer 可读）、统一错误信封。
  - 参数：`days` 默认 7（列表 1..=30、画像 1..=90），与成对 `from`/`to` 互斥（RFC 3339，绝对范围 1970-01-01T00:00:00Z..2100-01-01T00:00:00Z，跨度上限同列表/画像）；`sensor_id` ≤128 字符；列表 `limit` 默认 50、1..=200；`q` trim 后 ≤128 字符（空视为不筛选）；`cursor` ≤4096 字节。列表游标格式：主机 `micros:ip`、域名/证书 `micros:name` / `micros:hex(fingerprint)`、URL `micros:hex(host):hex(uri)`；`services` 无游标、`limit+1` 判 `truncated`，`q` 匹配 proto/app_proto 并支持 `port` 精确筛选（UI 未暴露 `port`）。
  - SQL 保护：每条数据存储查询经 `timed()` 外层超时并追加 `SETTINGS max_execution_time = clamp(ceil(storage.clickhouse.operation_timeout_ms/1000), 1, 8), max_threads = 2, max_result_rows = 10000`；画像外层 `tokio::time::timeout(query_timeout, run_host_profile)` 覆盖 SQLite 资产/状态读取与数据存储查询；画像用信号量 `PROFILE_CH_CONCURRENCY = 4` 限制在途数据存储查询；数据存储网络/超时映射 503 `unavailable`，参数错误 400，其它 500 只记日志；SQLite 极慢时画像外层超时也会归因为数据存储不可用（已知限制）。
  - 内部 IP 判定复用 `behavior::models::is_internal_ip` 与 `behavior::queries::internal_ip_predicate`：RFC1918 + `100.64/10` + IPv6 ULA `fc00::/7` + 链路本地 `fe80::/10`，IPv4-mapped 折叠，不含回环；主机列表只列内网。
  - 口径：主机列表按 `src_ip`/`dest_ip` 两分支 UNION，自环只计一次；画像 `as_source_flows + as_destination_flows == flows`（自环计入 source，destination 分支 `src_ip != dest_ip`）；bytes/packets 双向合计（`bytes_toserver + bytes_toclient` 等）；服务画像 `role` 由 `src_ip = 主机` 判 `source`（外联）否则 `destination`（监听）。
  - 聚合：域名列表三源（DNS query、HTTP hostname、TLS SNI）UNION 后按名称分组；画像关联域名四源（DNS 发起、DNS 应答 `has(answers, ?)` 精确字符串匹配、HTTP Host、TLS SNI）UNION 聚合，`LIMIT 51` 判 >50 截断；URL 按 host+uri 聚合，method/status 取 `argMax(..., ts)` 最近观测；证书列表按非空 fingerprint 分组，subject/issuer/not_before/not_after/sni 取 `argMax`，不展示序列号（TLS 表无该字段）。
  - GeoIP：`enrich/geoip.rs` 新增 `GeoInfo.city`、`GeoIpStore::peek`（只读、不更新 degraded/errors 计数）与 `GeoIpStore::from_geoip`（测试/嵌入用）；`server.rs` 在绑定监听前加载一次共享 `Arc<GeoIpStore>`，通过 `Enricher::load_with_geoip` 注入 consumer 与 behavior，AppState 暴露给 API；reload/15 秒刷新仍对共享 store 生效。画像地理优先 `peek`，未命中查窗口内 `alerts` 已存 `src_*/dst_*` geo 列（无 city），仍无返回 `source="none"`/`available=false`；city 不落告警表。
  - 手工资产关联：`ManualAssetResolver` 从 SQLite `assets` 做最长前缀匹配，仅对命中的资产 id 查 `asset_type`，返回 `{id,name,asset_type}` 作为 `manual_asset`；不写资产表、不自动注册。
  - 告警摘要：`build_host_alerts` 汇总总数/首末见、`rule_source='behavior'` 计数与最近时间、按严重级别计数、四态 `by_status`、规则来源 top 20（排除空串）、签名 top 10（按 `(signature_id, signature, rule_source)` 分组，复用 `labels.signature_zh`）、最近 20 条（含 `triage_status` 与 `signature_zh`，`alert_id` 字符串）；triage 采样窗口内最新 5000 个 `alert_id`（`LIMIT 5001` 判 `triage_truncated`）以 `BTreeSet` 去重后结合 `alert_state` 默认 open 计数；告警表若存在重复 `alert_id` 行，`by_status` 之和可能小于告警总数。
  - 前端/隐藏行为：`services` 列表不提供加载更多，底部显示 `truncatedLabel('services-list')`；其余列表用游标“加载更多”；画像窗口 UI 选项 7/30/90 天，列表 UI 选项 24 小时(1)/7/30 天，`days=90` 传给列表时前端按 30 处理。
- **前端设计**：
  - URL 模型：`/assets?view=passive&type=hosts|domains|urls|certificates|services&days=&q=&limit=&cursor=&host=`；默认 `type=hosts`、`days=7`、`limit=50`，`q/limit(非默认)/cursor/host` 非空才写入；切到`手工资产`移除 `view`（回到手工资产既有 `q/limit/cursor` 参数）并保留 `hash`；切回被动发现恢复最近一次的 `type/days/q/limit`；关闭画像仅删除 `host` 保留其余筛选与 `hash`。所有 URL 变更用 `goto(..., {replaceState:true,noScroll:true,keepFocus:true})` 保持 `page.url`/history 同步（同 `/alerts`）。
  - 五类列表：主机/域名/URL/证书/服务由 `PASSIVE_TYPES` 驱动，类型标签 `role=tablist` + roving `tabindex`，`nextTabIndex` 支持 ArrowLeft/Right/Home/End；顶层 `手工资产/被动发现` 同样键盘可达；搜索框按当前类型切换标签，提交重置 `cursor`；时间窗/每页数量/刷新/清空搜索/加载更多均校验；非法参数（解析或游标/范围非法）显示中文错误 + 重置筛选，`loadMore` 失败保留已加载列表与游标并显示重试条。
  - 主机画像抽屉：`HostProfileDrawer` 使用 `modalFocus`（`role=dialog`、`aria-modal=true`、标题初始焦点、Tab 循环、Esc/关闭归还焦点），按 `host` key 重挂载；窗口 7/30/90 天切换调用画像端点并写 URL `days`；区块概况/地理位置/服务与端口/关联域名/HTTP 样本/TLS 证书与指纹/关联告警/窗口与保留期；`signatureLabel`+`signatureOriginal` 显示中文优先/原文次要，规则来源经 `groupRuleSourceLabel` 白名单映射（未知/空→「其他规则」），行为检测计数单独提示；最近告警链接带当前窗口 `from`/`to` + `sensor_id` + `alert_id` 打开 `/alerts` 抽屉。
  - 告警抽屉入口：`AlertDrawer.svelte` 地理信息区来源/目的 IP 各增加“查看 IP 画像”链接 `passiveHostProfileHref(ip, 7)` → `/assets?view=passive&host=<ip>&days=7`。
  - 竞态修复：`PassiveDiscoveryPanel` 用递增 `requestId`；`loadFirst` 递增票据并重置 `loadingMore=false`，旧 `loadMore` 的 `finally` 不再清掉新请求状态；加载更多成功追加、失败保留游标；资产页 `manualLoaded`/`manualNeedsReload` 处理“手工首屏请求未完成时切到被动再切回”仍重新加载手工列表；标签切换不丢 `hash` 与被动筛选。
  - 中性文案与安扫：规则来源使用既有 `groupRuleSourceLabel` allowlist，不暴露原始 `rule_source`/上游品牌；域名/URL/HTTP host+URI/证书主题与颁发者/SNI/ASN org/geo org 等原始观测字段按数据原样展示、不做品牌脱敏，`no-upstream-names.spec.ts` 扩展覆盖被动发现与画像的可见文本/DOM（真实观测数据自身含品牌词属已知例外）；截断披露覆盖服务/域名/HTTP/TLS/规则来源/签名/最近告警与 triage 采样（每个 `truncated` 标记对应界面提示）；响应式在 320×700/720×900 无页面或抽屉横向溢出。
  - 截图：受 `SENTINEL_PASSIVE_SHOTS_DIR` 控制的截图用例输出 7 张（hosts 深浅 1440×900、domains 浅 1440×900、host-profile 深浅 1440×900、host-profile 浅 720×900/320×700），仅本机临时输出、不入仓库。
- **审查与修复记录**：
  - Saturn 后端审查修复（已核对落地，含 blocker/major/minor）：GeoIP 改为 `serve` 启动监听前加载一次的共享 store，consumer/behavior/API 共用，行为检测不再自建第二份 GeoIP；新增 `peek` 使画像只读查询不污染富化错误计数；画像服务/域名/HTTP/TLS 等查询统一加 `max_execution_time`/`max_threads`/`max_result_rows` 并限制并发 ≤4、外层总超时映射 503；主机列表自环去重与画像 `as_destination` 排除自环，保证 `as_source + as_destination = flows`；画像关联域名合并为单个四源 UNION 查询（`LIMIT 51`）；手工资产仅按命中 id 查 `asset_type` 且不写资产；hosts/services 等查询对 `q`/cursor/limit/port 做严格校验与参数化；`passive_assets.rs` 覆盖参数校验、数据存储不可用 503、聚合/分页与画像截断上限。
  - Saturn 前端审查修复（4 majors 已落地）：① `loadMore` 进行中切换类型/刷新导致旧响应覆盖或 `loadingMore` 卡死（递增票据 + 新请求先重置 `loadingMore`）；② 手工资产首屏请求期间切到被动再切回导致手工列表空白（`manualLoaded`/`manualNeedsReload` 重新加载并丢弃旧票据）；③ 未知/空规则来源中性 allowlist（复用 `groupRuleSourceLabel`，未知归「其他规则」，不泄露原始 key/品牌）；④ 原始观测字段不脱敏口径与逐项截断披露统一（观测值原样展示，截断标记/提示覆盖各区块与 triage 采样）。
- **测试与门禁结果**：
  - 隔离环境实测（`scripts/ci.sh rust web openapi e2e embed` 全部阶段通过，`[ci] all requested stages passed`；隔离目录保留供复核）：
    - `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **907 passed / 0 failed / 32 ignored**（33 个测试二进制）。
    - web：`pnpm install --frozen-lockfile`、lint、`svelte-kit sync`、`svelte-check`、Vitest 全部通过；Vitest **82 个测试文件 / 1032 个用例**（新增 `assets/passive.test.ts`、`assets/passive-contract.test.ts`、`ui/tabs.test.ts`，更新 `resources.test.ts`、`geo-contract.test.ts` 等）。
    - OpenAPI contract diff：`[openapi] contract up to date`；WebUI build、release build（约 6m07s）与嵌入 WebUI 检查通过。
    - E2E（全量，真实 serve + 隔离测试库）：**26 个 spec / 123 passed（0 skipped，约 4.1m）**，自清理 `sentinel_p3_e2e_*` 临时测试库；其中定向（`passive-assets.spec.ts`、`assets.spec.ts`、`alert-detail-layout.spec.ts`、`no-upstream-names.spec.ts`、`responsive.spec.ts`）**30 passed**；受控截图用例输出 **7 张**（`SENTINEL_PASSIVE_SHOTS_DIR` 控制，不入仓库）。
    - ignored 数据存储测试（隔离随机/固定测试库，主库 `sentinel` 未触碰）：`passive_assets` **2 passed**、`behavior_detection` **3 passed**、`assets` **1 passed**、`clickhouse_migrate` **6 passed**、`overview` **1 passed**。
  - `docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已按后端契约重新生成。
- **已知限制与技术债**：实时聚合无聚合表/物化视图/跨请求缓存，窗口与保留期限制（flows 14d、dns/http/tls 90d、alerts 180d；列表 ≤30d、画像 ≤90d），大窗口/并发可能 503；DNS 应答反向关联用 `has(answers, '<display_ip>')` 精确字符串匹配，IPv6 文本表示差异可能漏匹配且无自动化测试；`by_status` 按最新 5000 个 `alert_id` 去重采样，与按行 `total` 可能不一致；画像外层 SQLite+数据存储总超时统一 503，SQLite 极慢时文案归因为数据存储不可用；`server` 启动在监听前等待 GeoIP 加载，大库会延迟启动（已消除 behavior 重复加载）；无证书序列号字段、无指纹 TLS 连接不入证书列表；`profile` 域名合并单查（并发生效 ≤4）；服务列表单页无游标；外部 IP 仅能经深链/画像页查询；`q` 为子串匹配非全文；原始观测字段不做品牌脱敏（含上游品牌词时原样显示）。
- **文档指针**：`docs/USER.md` §2.3、§5.1、§5.2；`docs/ADMIN.md` §2.3、§2.9、§8.5；`docs/ARCHITECTURE.md` §3.4、§3.5、§3.7、§4.6、§5.4、§5.5、§6.1、§6.2、§6.4；`docs/PLAN.md` §6.5、§7、§10；`docs/KNOWN_ISSUES.md` §4.12；`docs/CHANGELOG.md` 未发布条目；`web/README.md`；`web/DESIGN_SCIFI.md` §5.7。

## 追踪清单（watchlist，2026-12-24，分支 `tracking-list`）

> 本节记录当前追踪清单切片；此前「被动资产测绘」段与 `docs/PLAN.md` §6.5 中「不做追踪清单/自动登记」的表述指被动发现不自动登记，人工维护的追踪清单已由本切片实现并取代该口径（被动发现本身仍不自动写入资产或追踪清单）。

- **目标范围**：新增「追踪清单」：人工维护 IP/网段/端口/域名关注目标与分组，按统计窗口实时查看告警/流量命中，支持导入导出与详情抽屉；抽取 `/alerts` 与 `/flows` 的可选 `cidr` 筛选供追踪快捷链接使用。不改动既有告警/流量/事件写入与查询语义，不新增 ClickHouse 表/迁移，不做自动发现/主动扫描。
- **关键决策**：
  - **控制面 + 实时聚合**：目标/分组存 SQLite（迁移 0009 两表，目标上限 1000、分组 100）；命中统计与详情样本在请求时只读聚合 ClickHouse，**无聚合表/物化视图/缓存/后台刷新**（与被动测绘同一取舍，避免新增写入链路与一致性面）。
  - **降级语义**：列表查询失败仍返回 200 + `stats_status=ok|partial|unavailable`；`match` 非 `any` 时扫描候选，所需指标不可用返回 503 `unavailable`，共享请求总预算耗尽同样返回 503；详情 `/hits` 失败仍 200 且告警/流量小节各自 `unavailable`；域名目标告警 `alerts_status=unsupported`（告警表无域名字段，**域名不关联告警**）。
  - **RBAC 与审计**：读（GET，含 hits/groups/export）对所有已认证角色开放（`read` scope token 视为 viewer）；写（POST/PUT/DELETE/import）按既有 `AlertWrite` 仅 analyst+admin；CSRF 沿用；审计动作 `watchlist.target.{create,update,delete,import}` 与 `watchlist.group.{create,update,delete}`，走既有 best-effort audit（details 2048 截断）。
  - **导航与 URL**：`/tracking` 为顶部导航第 7 项（共 9 项：总览、告警处置、流量、事件、规则、资产、追踪、传感器、设置）；URL 参数 `q,type,group,priority,enabled,match,days,target`，`target` 打开详情抽屉深链，cursor 不入 URL、加载更多内存追加。
  - **总预算/并发/分块/预过滤**：每条 ClickHouse 查询带 `[now-days, now]` 时间窗、固定 `LIMIT`、共享 `SETTINGS max_execution_time<=8/max_threads=2/max_result_rows=10000`；请求级总预算取 `storage.clickhouse.operation_timeout_ms`，并发信号量 ≤4；分块上限 ip/port 200、cidr/domain 64；CIDR 预先按数值区间预过滤；域名/网段匹配依赖 `toDate(ts)` 分区裁剪。
  - **`/alerts`、`/flows` 的 `cidr`**：仅这两个列表端点支持（裸地址按 /32 或 /128、拒绝 /0、匹配源或目的、AND 语义），`/alerts/timeseries`、`/alerts/groups`、`/dashboard` 不接受；前端两页显示可清除 chip。
- **数据与 API**：
  - 迁移 `crates/sentinel/migrations/sqlite/0009_watchlist.sql`：`watchlist_groups`、`watchlist_targets`，字段与唯一约束见上文与 `docs/ADMIN.md` §2.10；该切片当时 SQLite 迁移到 0009、共 20 张业务表（含 0008 `behavior_cooldowns`/`behavior_seen`）；现为迁移 0010、共 21 张业务表（见文末告警 AI 研判）。不新增 ClickHouse 表/迁移。
  - `crates/sentinel/src/api/watchlist.rs` + `crates/sentinel/src/watchlist/{mod,stats}.rs`：列表 `limit` 默认 50 最大 200、cursor `<micros>:<uuid>`、`q`/`target_type`/`group_id`（含 `ungrouped`）/`enabled`/`priority`/`tag`/`match`/`days`；排序 `updated_at DESC, id DESC`；返回 `items`+`stats`+`stats_status`+`stats_at`。CRUD、分组 CRUD；`/hits?days=`（1..90 默认 7；`target/window/stats/alerts/traffic`，最近样本 ≤10、`by_severity`、`by_status` 5000 采样截断、`recent_truncated`，域名告警 `unsupported`）；export（CSV/JSON、同列表 SQL 筛选、最多 1000 条、超限截断并记 warn 日志）；import（format、content ≤256 KiB、≤500 行、dry_run；重复跳过计 skipped 并带 code；行级错误码全集；CSV 行号从 2 起/空行跳过、JSON 从 1 起；单事务写入）。
  - 校验口径：IP IPv4/IPv6（IPv4-mapped 折叠）；CIDR 规范且拒绝 /0；port 1..65535；domain 小写 ≤253、label 规则、无通配；name 默认规范化值（超 128 字符按字符截断）或显式 1..128 禁控制字符/换行；note ≤500 禁 NUL；tags ≤10 各 ≤32 禁 `;`/控制字符；priority 四档；分组名 1..64、描述 ≤200。
  - 命中口径：ip=alerts/flows 源或目的等值（同一行两端只计一次）；cidr=源/目的落入区间（重叠网段各自计数）；port=目的端口；domain=dns.query/tls.sni/http.hostname 自身或子域名，流量为 dns+tls+http 合计，域名不关联告警；保留期 alerts 180 天、flows 14 天、dns/tls/http 90 天；列表窗口 ≤30 天、详情 ≤90 天。
- **前端结构**：`web/src/routes/tracking/+page.svelte`；纯逻辑 `web/src/lib/watchlist/{filters,model,permissions}.ts`（URL 序列化/校验、表单/错误映射/快捷链接/权限）；组件 `web/src/lib/components/watchlist/{TargetFormDialog,GroupManagerDialog,ImportExportDialog,WatchTargetDrawer}.svelte`；导航 `web/src/lib/nav.ts` 第 7 项；告警/流量页 `cidr` chip 与过滤器同步。页面/抽屉均模态焦点管理（`modalFocus`）、320/720/1440 无横向溢出、深浅主题；只读角色横幅与禁用写操作但可导出；详情抽屉含命中概览、告警/流量样本、被动摘要（IP 画像/域名列表）、快捷链接（带窗口 `from`/`to`）。
- **审查与修复记录**：
  - Saturn 审查提出 **1 个 blocker、6 个 major 与若干 minor**，均已在最终代码与测试中修复/收口。摘要（按落地实现核对）：
    1. **Blocker — 分组删除与目标关联一致性**：依赖 SQLite `ON DELETE SET NULL` 时必须启用外键；连接池开启 `PRAGMA foreign_keys=ON` 并有测试断言，删除分组后目标保留且 `group_id` 置空（`watchlist.rs` 集成测试覆盖）。
    2. **Major — 上限与唯一约束并发竞态**：创建目标/分组与导入可能在计数后并发越界或撞唯一键；改为 `BEGIN IMMEDIATE` 事务内串行计数/查重/写入，冲突映射 409、唯一冲突映射 409 `field=value`，并发与上限有测试覆盖。
    3. **Major — `match` 筛选扫描与预算/降级**：候选扫描不设 1000 行硬上限，按每批 200 个目标扫描直到 SQL 耗尽或 lookahead 确认下一匹配；共享请求总预算（`storage.clickhouse.operation_timeout_ms`）与同一窗口/`stats_at`，预算耗尽返回 503，所需指标不可用也返回 503，避免返回不完整匹配集。
    4. **Major — 查询保护不足**：所有 stats/hits 查询统一带时间窗、固定 LIMIT、共享 `SETTINGS max_execution_time<=8/max_threads=2/max_result_rows=10000`、请求级总预算与并发信号量 ≤4，并按 ip/port 200、cidr/domain 64 分块；CIDR 预过滤为数值区间。
    5. **Major — 域名告警语义与部分降级**：域名目标明确 `alerts_status=unsupported`（不被当作 unavailable，也不发起告警查询），`match`/详情对告警与流量独立降级；hits 失败仍 200 且小节 `unavailable`。
    6. **Major — 导入/导出校验与事务边界**：补全 256 KiB/500 行/1000 目标上限、CSV BOM/空行/引号往返、tags 分号与行号规则、重复跳过与错误码、dry-run 不写审计；导入单事务且逐行写入唯一冲突回退为 skipped。
    7. **Major — 前端竞态/深链/只读与错误映射**：筛选/刷新/加载更多按请求票据丢弃过期响应；无效 URL 参数不发请求并显示中文错误；`target` 深链、抽屉与被动摘要按目标/窗口重载并防过期响应；写操作互斥与只读角色禁用/横幅；后端 400/409/404/403/503 映射中文可操作提示。
  - Minors/收口：分页游标校验与 keyset 稳定排序；`q` 的 LIKE 通配（`%`/`_`/`\`）按字面量转义；审计 details 2048 截断与导入汇总；`/alerts`/`/flows` `cidr` 仅列表端点解析（其余端点忽略而非误用）；移动卡片/长值折行与 320/720/1440 无溢出；文案不暴露内部字段/路径。
- **测试与门禁（最终全量）**：串行执行 `CARGO_BUILD_JOBS=2 SENTINEL_TEST_CLICKHOUSE=1 bash scripts/ci.sh rust web openapi e2e embed` 全部通过（约 23 分钟，退出码 0）：
  - rust：fmt 通过、clippy `--workspace --all-targets -- -D warnings` 通过、`cargo test --workspace` **963 passed / 0 failed / 37 ignored**（含 doc-tests；`src/lib.rs` 701 passed / 3 ignored、`tests/watchlist.rs` 14 passed、`tests/watchlist_clickhouse.rs` 非 ignored 1 passed / 3 ignored、`tests/api_surface.rs` 12 passed / 1 ignored、`tests/signature_labels.rs` 18 passed）。
  - 隔离 ClickHouse：定向执行 `cargo test -p sentinel --test watchlist_clickhouse -- --ignored` **3 passed**（含 `match_scan_cursor_boundaries_against_clickhouse`、5000+ 状态采样截断等）；`watchlist_clickhouse` 已加入 `scripts/ci.sh clickhouse` stage。
  - web：eslint 通过、svelte-check 0 errors / 0 warnings、Vitest **87 个测试文件 / 1078 个用例**全部通过。
  - openapi：`openapi-check.sh` 输出 `contract up to date`。
  - e2e：**29 个 spec 文件 / 139 个用例全部通过**（0 failed、0 skipped，1 worker，约 4.8 分钟）；`tracking.spec.ts` 含 10 个常规用例 + 1 个受 `SENTINEL_TRACKING_SHOTS_DIR` 控制的截图用例（带该 env 定向运行为 11 passed）。
  - embed：WebUI 生产构建 + `cargo build --release -p sentinel` 通过，embedded 校验通过（无 `NO_WEB_BUILD` 占位）。
- **已知限制与技术债**：
  1. 非 dry-run 导入的解析/校验在 `BEGIN IMMEDIATE` 写事务内，会持有 SQLite 写锁（高并发导入可能因 busy_timeout 5s 后返回 503）。
  2. OpenAPI watchlist schema 的 nullable/required 未完全一致（前端/生成类型把始终输出的 null 字段当作可选）。
  3. CSV 导出未对公式注入做转义（`=`/`+`/`-`/`@` 开头字段在表格软件有风险，文档提示）。
  4. 实时聚合无缓存/无后台刷新，域名/网段匹配依赖 `toDate(ts)` 分区裁剪；大窗口/多目标/高并发可能变慢或降级。
  5. 域名目标不关联告警（告警表无域名字段，`alerts_status=unsupported`）。
  6. flows 保留 14 天使长窗口流量统计缺失；dns/tls/http 90 天、alerts 180 天。
  7. 导出超 1000 条截断并记 warn 日志，响应不携带截断标记。
  8. 并发测试默认 `current_thread` 协作式（配合文件库多连接 + barrier + 保守断言）。
  9. CSV tag 禁 `;` 与控制字符、name 禁控制字符/换行、note 禁 NUL、group description 禁 NUL；CSV 行号从 2 起（空行跳过）、JSON 从 1 起。
  10. SQLite busy/locked/`PoolTimedOut` → 503 `unavailable` 已统一映射。
  此外：样本最近最多 10 条（`LIMIT 11` 判截断）、`by_status` 采样最新 5000 个告警（`LIMIT 5001` 判截断）、`cidr` 仅 `/alerts` 与 `/flows` 列表端点支持、目标总数上限 1000/分组 100。详见 `docs/KNOWN_ISSUES.md` §4.13。
- **文档指针**：`docs/USER.md` §5A（及 §1/§2.1/§8）；`docs/ADMIN.md` §2.10、§3；`docs/ARCHITECTURE.md` §3.4/§3.5/§3.7/§4.7/§5.4/§5.5/§6.1/§6.2/§6.4；`docs/PLAN.md` §6.5/§6.9/§7.2/§7.4/§8.2/§9/§10；`docs/KNOWN_ISSUES.md` §4.13；`docs/CHANGELOG.md` 未发布条目；`web/README.md`；`web/DESIGN_SCIFI.md` §3.2/§5.12；`web/DESIGN_OVERVIEW.md` §4/§17.3。

## 未知威胁基线检测（2026-12-25，分支 `unknown-baseline`）

> 当前行为检测计数口径以本节为准：`[behavior]` 共 27 项设置，行为模型为原有 4 类
> （6 个签名）+ 新增 5 个未知威胁基线模型（5 个签名），共 11 个固定签名
> （SID 9100001–9100011）、6 种行为事件类型。

- **目标与范围**：在现有行为检测引擎内新增 5 个未知威胁基线模型（新增域名、新增 ASN、
  新增指纹、自签证书、异常外传）及 9 项配置，扩展现有告警契约与前端展示/设置；
  不改实时 EVE 管线，不新增独立 API/CLI 命令，不改告警表结构、不新增依赖。
- **模型 / 事件类型 / 签名 / SID**：
  - `new_domain` /「新增域名」/ SID 9100007 / `event_type = behavior_new_domain` /
    「行为检测：新增域名」。
  - `new_asn` /「新增 ASN」/ SID 9100008 / `event_type = behavior_new_asn` /
    「行为检测：新增外联 ASN」。
  - `new_fingerprint` /「新增指纹」/ SID 9100009 / `event_type =
    behavior_new_fingerprint` / 「行为检测：新增 TLS 指纹」。
  - `self_signed` /「自签证书」/ SID 9100010 / `event_type = behavior_self_signed` /
    「行为检测：自签证书」。
  - `exfil` /「异常外传」/ SID 9100011 / `event_type = behavior_exfil` /
    「行为检测：长连接大流量外传」。
  - 原有 4 类模型（beacon/dns_tunnel/mining/discovery_scan 下 new_host/new_service/
    scan）语义与阈值不变，事件类型仍为 `behavior`；行为告警共 6 种事件类型
    （`behavior` + 5 个新值），`rule_source="behavior"`、`category="行为检测"`、
    `action="allowed"`、`flow_id=0`，固定 SID 9100001–9100011。`labels.rs` 内置签名
    中文回退扩为 11 个。
- **配置（9 项新增，`[behavior]` 共 27 项，全部 `needs_restart` / hot=false）**：
  - `new_domain_enabled`=true、`new_asn_enabled`=true、`new_fingerprint_enabled`=true、
    `self_signed_enabled`=true、`exfil_enabled`=true；
  - `exfil_min_duration_secs`=1800（60..=86400）、`exfil_min_bytes`=104857600
    （1 MiB..=10 GiB，1048576..=10737418240）、`exfil_min_ratio`=0.8（0.5..=1.0）；
  - `baseline_seed_window_secs`=86400（3600..=604800，且必须 >= `lookback_secs`）。
  - 校验在 `Config::validate`、`config check`、`serve` 启动与设置页 PATCH 共用；
    设置页跨字段校验播种窗口 ≥ 回溯窗口，错误回填到对应字段。
- **状态 / 基线 / 冷启动**：复用 SQLite `behavior_seen`（新增 kind `domain`、`asn`、
  `fingerprint`），不新增 SQLite/ClickHouse 迁移、表或物化视图（该切片当时 SQLite 9 个迁移/
  20 张业务表、ClickHouse 3 个迁移/10 张表不变；现 SQLite 为 0010/21 张，见文末告警 AI 研判）。每个基线 kind 首次检测时用
  `baseline_seed_window_secs`（默认 24h）窗口静默播种（不产生告警）；空结果不写
  基线、下一轮继续尝试；之后每轮用 `lookback_secs`（默认 1h）检测未见过的新键；
  已见键刷新 `last_seen_at`；新键仅在告警成功投递后写入 seen。种子查询超时
  `query_timeout_ms * 3` 封顶 60,000ms（默认 10s → 30s；SQL `max_execution_time`
  按秒向上取整、客户端 `tokio` 按毫秒计时，非整秒时客户端略先超时，属安全方向），
  其余用 `query_timeout_ms`；种子失败按模型独立 warn，下一轮按 `interval_secs`
  （默认 300s）重试（无额外退避状态/无新表）；种子写入单事务每批 150 行多行
  upsert（幂等，保留首次发现时间；同批重复 key 按首次 `first_seen_at`、最后一次
  `last_seen_at`/`observed_count` 合并，对齐旧逐条 upsert）；已见键查询按 100 键
  分块加载全部候选（不设 1000 键截断）。候选/查询有界：种子域名 20,000、ASN 目的 IP 5,000、指纹 5,000；
  检测域名 5,000、ASN 目的 IP 2,000、指纹 2,000、自签证书分组 1,000、外传 100
  条流；按连接数/查询数（外传按 `bytes_toserver`）降序取 top-N，候选超限低频键
  可能漏检，种子截断时未播种旧键后续可能被当作新键；每模型 finding 截断 100；
  单轮总告警上限 `max_alerts_per_run`=20；冷却 `cooldown_secs`=6h；单轮同
  `(model, dedup_key)` 去重。`behavior_seen` 保留 180 天、冷却表 30 天，cleanup
  对全部 kind 生效。
- **查询 / 证据 / dedup**：
  - `new_domain`：仅内网源 DNS 查询；小写/去尾点/拒绝控制字符/按字符数 ≤253，
    排除空、单标签、`.arpa/.local/.lan/.internal/.home.arpa/.localhost/.invalid/
    .test`、`localhost`、PTR；证据 `domain/queries/hosts/sample_hosts/first_seen`。
  - `new_asn`：内网源→外网目的 `flows`，排除周期基础流量噪声；按 `dest_ip` 聚合
    后查离线 GeoIP ASN（未配置或 `asn=0` 静默跳过，不告警）；同 ASN 多目的地合并；
    key `asn:<n>`；证据 `asn/org/country/connections/hosts/destinations/
    sample_hosts/sample_destinations/first_seen`。
  - `new_fingerprint`：内网→外网 TLS；`ja4` 优先否则 `ja3`（`ja4:<hash>` /
    `ja3:<hash>`，小写）；都为空跳过；证据 `fingerprint_kind/fingerprint/ja3/ja4/
    sni/connections/hosts/destinations（总目的地址数）/sample_hosts/
    sample_destinations（最多 3 个）/first_seen`；评分与摘要使用总目的地址数。
  - `self_signed`：内网→外网 TLS，subject/issuer 非空，DN 归一化启发式比较（小写、
    逗号拆分、压缩空白、去空项、排序；非密码学验证）；证据 `subject/issuer/sni/
    fingerprint/tls_version/not_before/not_after/validity_days/connections/hosts/
    sample_hosts/sample_destinations/first_seen`；dedup 指纹非空且 ≤128 字节时为
    `cert:<fingerprint>`，指纹为空或超过 128 字节时回退 `cert:dn:<归一化 DN>`；
    非基线直接检测；评分 72–84（严重级别 3）。
  - `exfil`：内网源→外网目的 `flows`，排除周期基础流量噪声；同时满足
    `duration_secs >= exfil_min_duration_secs`、`bytes_toserver >= exfil_min_bytes`、
    `bytes_toserver/(bytes_toserver+bytes_toclient) >= exfil_min_ratio`，且
    `flow_start/flow_end` 有效、时长 >0；证据 `duration_secs/bytes_toserver/
    bytes_toclient/outbound_ratio/packets_toserver/packets_toclient/proto/app_proto/
    reasons`（含 `long_connection`、`large_outbound`）/`flow_start/flow_end`；
    dedup 五元组 `"{src}>{dest}:{dest_port}/{proto}"`；非基线直接检测；评分 70–90。
  - 自签查询 WHERE 要求 `subject`/`issuer` ≤512，超长 subject/issuer 行直接不
    进入自签候选（不参与自签判定，也不计入自签连接数）；新增指纹/自签查询对
    `sni` ≤255、`tls_version` ≤64、`ja3`/`ja4`/`fingerprint` ≤128 的超长值视为
    缺失但连接计数保留；`normalize_new_domain` 拒绝控制字符、按字符数 ≤253，日志中
    截断后的 key 做转义。`new_domain`/`new_asn`/`new_fingerprint`/`self_signed`
    的 `hosts` 来自有界客户端采样（每组最多 64 个客户端，多目的地合并取最大值），
    实际主机数可能更多，是下界。
  - 原有告警证据/raw/32 KiB 降级/降噪/内网判断/查询超时沿用现有实现；`raw.event_type`
    为对应 finding 的事件类型。
- **前端**：事件类型中文标签新增「新增域名」「新增 ASN」「新增指纹」「自签证书」
  「异常外传」（`EVENT_TYPE_LABELS`），模型标签新增 5 个；行为证据区新增中文标签
  （ASN、组织、国家/地区、目的地址数、示例目的地址、指纹类型、指纹、JA3、JA4、
  SNI、证书主题、证书颁发者、TLS 版本、生效时间、过期时间、证书有效期（N 天）、
  出站占比、上行包数、下行包数、应用协议、流开始时间、流结束时间），`reasons`
  翻译 `long_connection`→「长连接」、`large_outbound`→「大流量外传」；设置页
  9 个新字段带中文标签/说明，跨字段校验播种窗口 ≥ 回溯窗口；新事件类型在仪表盘
  配色走现有 hash 回退（未改 10 色色板）。`docs/openapi.json` 与
  `web/src/lib/api/schema.ts` 已同步（无新端点，仅 settings 字段扩展）。
- **测试与门禁（2026-12-25 实测）**：`cargo test --workspace` **980 passed / 0
  failed / 41 ignored**；`cargo fmt --all --check`、`cargo clippy --workspace
  --all-targets -- -D warnings` 通过；`SENTINEL_TEST_CLICKHOUSE=1 cargo test -p
  sentinel --test behavior_detection -- --ignored` **8 passed**（原 6 + 新 2；隔离库，
  新增覆盖超长 SNI/tls_version、>3 个目的地址、仅 JA3、空种子重试/GeoIP 缺失等
  边界）；状态层/模型单测覆盖 >1000 键分块查询不截断、种子批量写入幂等与同批
  重复 key 合并、seed_timeout 边界无 panic、超长指纹回退 DN、域名控制字符拒绝与
  日志 key 截断转义；前端 `pnpm -C web lint`、`pnpm -C web check`
  （0 errors / 0 warnings）通过，Vitest **87 个测试文件 / 1081 个用例**全部通过；
  `bash scripts/openapi-check.sh` 输出 contract up to date；E2E（隔离环境）受影响
  `behavior-detection.spec.ts` **4 passed**、`settings-form-layout.spec.ts` **2
  passed**。最终全量门禁（隔离目录，flock 串行）：rust fmt/clippy 通过、
  `cargo test --workspace` **980 passed / 0 failed / 41 ignored**；web lint、
  `svelte-check`（0 errors / 0 warnings）与 Vitest **87 个测试文件 / 1081 个用例**
  通过；`openapi-check.sh` contract up to date；replay 通过（`alerts=4 errors=3`）；
  `clickhouse_migrate` 在默认并行下两次触发既有测试
  `a_cancelled_migration_releases_the_lock` 的时序 flake（该文件本次未改；单用例
  复跑 4.46s 通过、全文件 `--test-threads=1` **7 passed**），`overview` ignored
  **1 passed**、`watchlist_clickhouse` ignored **3 passed**、`behavior_detection
  --ignored --test-threads=1` **8 passed / 0 failed**；全量 Playwright **29 个
  spec 文件 / 140 个用例，140 passed / 0 failed**（约 4.4 分钟，含新增
  behavior-detection 4 与 settings-form-layout 2）；embed 构建/嵌入断言通过；
  geoip 未运行（未提供 mmdb 环境变量，按 CI 默认 skip），supply-chain 非默认
  阶段未运行。
- **已知限制**：冷启动种子窗口受各表保留期限制（`flows` 14 天、`dns`/`tls` 90 天）
  与种子/检测 LIMIT 截断可能导致基线不完整而把旧值当新值（种子/检测：域名
  20,000/5,000、ASN 5,000/2,000、指纹 5,000/2,000、自签证书分组 1,000、外传 100
  条流；按活跃度降序取 top-N 时低频键可能漏检，种子截断时未播种旧键可能被当作
  新键）；种子查询失败下一轮按 `interval_secs`（默认 300 秒）重试；`behavior_seen`
  180 天淘汰后旧值可能再次告警；`hosts` 为有界客户端采样下界；GeoIP 未配置/未命中
  ASN 时 `new_asn` 静默跳过；自签证书仅 subject/issuer 字符串启发式（不验证证书链/
  签名，无法识别字段缺失、DN 转义/多值 RDN 差异，可能漏报/误判）；`exfil` 只针对
  已结束的 flow 记录（无法发现仍在进行的长连接；`flows` 保留 14 天；单向字节口径
  为 src→dest）；新事件类型在颜色映射走 hash 回退。详见 `docs/KNOWN_ISSUES.md`
  §4.11。
- **文档指针**：`docs/USER.md` §2.1/§2.3/§7；`docs/ADMIN.md` §2.1/§2.2/§2.8；
  `docs/ARCHITECTURE.md` §3.2/§3.3/§3.4/§4.1/§5.3/§6.1/§6.2；`docs/PLAN.md`
  §6.2/§12.5/附录 B；`docs/KNOWN_ISSUES.md` §4.6/§4.11；`docs/CHANGELOG.md`
  未发布条目；`web/README.md`。

## 行为检测：内网发现误报修复（2026-12-25，分支 `discovery-fp-fix`）

- **根因**：`new_host`/`new_service` 只按内网谓词聚合 `flows`，未接入 #41 建立的周期基础流量排除，也未过滤客户端临时端口、自环、回环、IPv6 链路本地与外部回程；`new_host` 无最小流量阈值，单条流或自环两侧计数即可告警；`new_service` 键含 `proto` 且逐 proto 行独立，TCP/UDP 会重复成多条。
- **实现（`crates/sentinel/src/behavior/{models,queries,mod,state}.rs`）**：
  - 常量 `DISCOVERY_EPHEMERAL_PORT_MIN = 32768`、`DISCOVERY_MIN_HOST_FLOWS = 3`、`state::BASELINE_MARKER_KEY = "__baseline__"`。
  - `is_discovery_excluded_address` = #41 `is_excluded_periodic_address` + loopback（127/8、`::1`，IPv4-mapped 折叠）；ULA/内网语义与 `is_internal_ip` 不变。
  - `is_discovery_service_port` 要求 `0 < port < 32768` 且非 #41 周期端口；`is_discovery_flow_allowed` canonical 化后要求源≠目的、两侧均未排除、服务端口、`!is_excluded_periodic_proto/app_proto`。
  - `ServiceObservation` 新增 `app_proto`；`seen_key()` 改为 `canonical_dest_ip|dest_port`；`is_discovery_service_observation` 先查内网/地址排除与 `proto`/`app_proto` 字节数 ≤64，有 client 时调用 `is_discovery_flow_allowed` 复核流级规则，无 client 时手动检查服务端口与协议排除（不判自环）。`merge_service_observations` 按 `(canonical dest_ip, dest_port)` 合并：flows 求和、first_ts 最小、client 取最早（并列按规范地址字符串字典序）、proto/app_proto 取流量最大（并列依次按 `normalize_proto(proto)`、原始 `proto`、`app_proto` 字典序）并按 observed desc/dest_ip/dest_port 排序；`normalize_service_seen_keys` 每轮一次性用 `splitn(3, '|')` 解析旧 `ip|port|proto` 键（第 2 段可解析端口）并归一化为 `ip|port`（proto 字段含 `|` 也能归一），保留原键并做 O(1) 集合查询（`10.0.0.1|80` 不误匹配 `10.0.0.1|8080|TCP`）。
  - `merge_host_observations`/`new_host_findings` 过滤非内网与排除地址，`new_host_findings` 跳过低 `<3` 流（Rust 侧 host 入口只复核内网/地址排除/阈值，不逐流复核端口/协议）；`new_service_findings` 用 `is_discovery_service_observation` + 归一化 `existing.contains`，key/dedup=`ip|port`，其余 evidence/summary 不变。
  - `queries.rs` 新增 `loopback_address_predicate` 与 `discovery_flow_exclusion_sql`（周期排除 + `dest_port < 32768` + `flows.src_ip != flows.dest_ip` + 双侧回环 NOT；注意 `fetch_service_observations` 的 `dest_ip` 是 `toString` 别名，故自环必须用 `flows.src_ip != flows.dest_ip`），主机查询加 `length(proto) <= 64`，服务查询 SELECT 增 `argMin(flows.app_proto, ts) AS app_proto`；beacon/mining/new_asn/exfil/scan 不变。
  - `evaluate_hosts`/`evaluate_services` 首次播种无论 entries 是否为空都追加 `(BASELINE_MARKER_KEY, now_secs, 0)` 一起 `seed_seen_baseline`（baseline 计数不含 marker）；`state::cleanup` 删除 seen 时排除 marker，空基线后 `has_seen_kind` 为真，避免下一轮再次播种吞掉真实发现。`evaluate_services` 用 `merge_service_observations` 替换原 `.filter(is_internal_ip)`，existing 先 `normalize_service_seen_keys`，seeding/pending/upsert 统一 `existing.contains`，pending key 仍为 base key 以匹配 finding dedup_key 供 `repair_pending_seen` 写 seen；`evaluate_hosts` 其余逻辑不变（基线轮写入所有有效内网主机含 1–2 条流者，基线后低于阈值 host 进入 pending 但不落库，同一回看窗口内后续达阈值可检出，跨窗口不累计）。
  - 设置项不新增/修改（`[behavior]` 27 项）、无新迁移/表、OpenAPI/前端无变化。
- **测试**：`models.rs` 新增 4 个单测并更新旧键兼容断言（改用 `normalize_service_seen_keys`）；`queries.rs` 新增发现 SQL 片段断言；`state.rs` 新增 `cleanup_preserves_baseline_marker_and_marker_initializes_kind`；`behavior_detection.rs` 更新既有用例（新键、≥3 流阈值、链路本地/ULA 过滤、基线低流量主机达阈值不告警）并新增 3 个 ignored 用例（噪声样例+自环/mapped/链路本地/DHCPv6/ICMP；真实新主机/新服务只报一次、TCP+UDP 合并、旧 seen 键兼容；空基线标记+同窗口阈值）。实测：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib behavior` **58 passed**；`cargo test --workspace` **1025 passed / 0 failed / 45 ignored**；`SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test behavior_detection -- --ignored --test-threads=1` **11 passed / 0 failed**（隔离库）。文档同步 `CHANGELOG/ADMIN/USER/ARCHITECTURE/KNOWN_ISSUES` 与本文件、`web/README.md`。最终全量门禁（2026-12-25，20.99，flock 串行，`CARGO_BUILD_JOBS=2`，`SENTINEL_TEST_CLICKHOUSE=1 ... bash scripts/ci.sh rust web openapi replay clickhouse e2e geoip embed` 后同锁执行 `cargo test -p sentinel --test behavior_detection -- --ignored --test-threads=1`，退出码 0，`[ci] all requested stages passed`）：rust fmt/clippy 通过、`cargo test --workspace` **1025 passed / 0 failed / 45 ignored**（34 个测试二进制 + 2 个 doc-tests 共 36 个 `test result` 行）；web `pnpm install --frozen-lockfile`/eslint/`svelte-kit sync`/`svelte-check`（0 errors / 0 warnings）通过、Vitest **89 个测试文件 / 1108 个用例**全部通过；openapi `contract up to date`；replay `[replay-smoke] OK alerts=4 errors=3 anomaly=2 anomaly8=3`；clickhouse `clickhouse_migrate` **7 passed**、`overview` **1 passed**、`watchlist_clickhouse` **3 passed**、`protocol_anomaly` **1 passed**；e2e **30 个 spec 文件 / 145 passed**（约 5.0 分钟，0 failed）；geoip 按 CI 默认 skip；embed WebUI 构建、release 构建（约 3m25s）与嵌入校验通过；`behavior_detection --ignored --test-threads=1` **11 passed / 0 failed**。与历史文档 1031/42 的差异原因未查，以本次实测为准。
- **已知限制**：>=32768 真实新服务不报；同一回看窗口内只有 1–2 条有效流的新主机不报（跨窗口不累计）；基线轮写入的 1–2 条流主机之后达阈值也不报；回环/链路本地/组播/广播/自环不参与发现；旧 `ip|port|proto` seen 行保留至 180 天清理，命中时补写新基键。

## 协议异常告警接入（suricata anomaly，2026-12-25，分支 `suricata-anomaly`）

- **目标与范围**：把 Suricata EVE `anomaly` 事件接入常驻管线，映射为 `alerts` 表中的协议异常告警（`event_type`/`rule_source` = `protocol_anomaly`，界面「协议异常」/「协议异常检测」），并在告警列表/分组、详情抽屉、设置页、`/api/v1/sensor` 计数与离线 replay 中完整呈现；不新增 ClickHouse 表或 SQLite 迁移，不改行为检测、规则告警与既有查询语义。
- **解析与归一化**：`crates/sentinel-eve` 的 `Anomaly` 扩展 `type`（`decode`/`stream`/`applayer`/`unknown`）、`event`、`layer`（`proto_detect`/`parser`/`proto_parser` 或旧协议名）、`app_proto`、`code`、`description`；旧版大写事件名与 Suricata 8.0.8 点分小写名（`decoder.ipv4.trunc_pkt`、`stream.3whs_*`）归一化为统一 key 查表。`EventType` 新增 `ProtocolAnomaly`（枚举共 12 个含 `other`；`enrich::parse_event_type` 支持 `protocol_anomaly`），但协议异常告警走独立映射路径、不经过分类器/`event_type_map`。fixtures 新增 `fixtures/eve/anomaly-suricata8.jsonl`（decode/unknown、缺省五元组与 applayer 带 layer/app_proto 的样本），旧 `anomaly.jsonl` 保持兼容。
- **告警契约与映射**：
  - `event_type="protocol_anomaly"`、`rule_source="protocol_anomaly"`、`action="allowed"`、`rule_direction` 空；`category` 为 `协议异常（解码层/流层/应用层/未知层）`；`tags = ["协议异常", "解码"|"流"|"应用层"|"未知"]`；`raw` 保留原始 EVE 整行（含 `event`/`code`/`description`/`layer`/`app_proto` 证据）；`signature_zh` 由 `labels.rs` 按 SID 区间+`协议异常：` 前缀内置回退（不写 SQLite 种子、不覆盖运维标签）。
  - 签名 ID 固定区间 `9200001..=9200099`（行为检测 `9100001..=9100011`）：87 条已知事件中文映射（`9200001..=9200087`）+ 4 个兜底 SID `9200091` 解码 / `9200092` 流 / `9200093` 应用层 / `9200094` 未知。签名统一 `协议异常：<中文短语>`；未归类事件按类型生成 `协议异常：解码未归类事件（<事件名>）`/`协议异常：流未归类事件（…）`/`协议异常：应用层解析异常（…）`（`layer` 为 `parser`/`proto_parser`）/`协议异常：应用层未归类事件（…）`/`协议异常：未知异常事件（…）`；事件名控制字符/空白折叠并截断 80 字符；只有 `code` 时 `协议异常：未知异常代码 <code>`，否则无事件名时为 `协议异常：未知异常事件`。
  - severity 仅 3（中）/4（低），1/2 保留给已确认攻击/高危规则告警：解码/流=3；应用层 `layer=parser|proto_parser`=3，`proto_detect`/其它/未知 type=4；已知表 `APPLAYER_PROTO_DETECTION_FAILED`/`SKIPPED`/`DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 为 4，其余按表（3 或 4）。
  - decode/stream 包级异常可缺 `flow_id`/五元组/协议：告警行 `flow_id=0`、全零地址（接口/序列化仍为 `::`，界面统一显示「—」）、端口 0、空 `proto`/`app_proto`（界面协议显示「—」）；前端 `isUnspecifiedAddress`/`formatAlertEndpoints`/`formatGroupEndpoints` 把 `::`、`0.0.0.0`、`::ffff:0.0.0.0`、全零 IPv6 与空串都显示为「—」（两侧均未指定时端点整体单个「—」，单侧未指定只该侧「—」），Geo 对未指定地址显示「—」/无可用地理信息且不给 IP 画像链接。`flow_id=0` 不进入同流关联/时间线/PCAP 取证（返回空），`/related` 未指定地址跳过对应侧 `same_src`/`same_dst`、空 `proto` 或两侧均未指定跳过 `same_five_tuple`（真实 IP 的 `flow_id=0` 行为告警仍可同源/同目的关联），零元组异常不互相串联；仍参与列表、事件类型/严重级别筛选、分组（空 `proto` 组可展开/分页/整组处置）、处置、导出、抑制与 syslog 外发；API 筛选字段仍接受 `::`/`0.0.0.0`/端口 0，界面通常无需使用。
  - `alert_id` 由事件身份哈希（覆盖 `flow_id`/五元组 + `type`/`event`/`layer`/`app_proto`/`code`/`description`）+ `sensor_id` + 签名 ID + 原始时间戳生成，同一流同秒多个异常可区分，replay 时间平移稳定。
- **配置与设置页**：`[anomaly]` 7 项（全部重启生效）：`enabled=true`、`decode_enabled=true`、`stream_enabled=true`、`applayer_enabled=true`、`ignore_events=[]`（最多 256 项，每项 trim 后 1..=128 字符、禁控制字符；匹配大小写不敏感，原始名或归一化名任一命中）、`dedupe_window_secs=300`（0..86400，0 关闭）、`max_alerts_per_minute=60`（0..100000，0 不限）。`Config::validate` 与 `config check`/`serve`/`PATCH /settings` 共用校验，错误回填 `anomaly_*` 字段；`settings.rs` 将 7 个键全部标记 `needs_restart`（不进 `applied_runtime`）；设置页「协议异常」分组 7 字段（布尔开关 + 文本列表/数字控件，help 均含“修改后需重启 Sentinel 服务”）；`config/sentinel.example.toml` 带注释示例。`SettingsResponse`/`SettingsPatch` 新增 7 个 `anomaly_*` 字段。
- **降噪/限速与体积**：`AnomalyGate`（`crates/sentinel/src/anomaly.rs`，纯 Rust、注入 `Instant`）在 consumer accept 循环外创建，Suricata 重连保留状态。顺序：总开关 → 类型开关（`unknown` 类型不受三个类型开关过滤）→ `ignore_events` → 固定窗口去重（默认 300s；key 优先非 0 `flow_id`，否则任一五元组字段，否则仅事件身份；身份含 `sensor_id`+作用域+`type`/`event`/`layer`/`app_proto`/`code`；内存表上限 50,000 条，每次检查清理过期、满时淘汰最旧，重启清空）→ 60 秒固定窗口限速（默认 60 条/分钟，0 不限；被限速事件不写去重表；窗口从首条通过开始）。通过后才计入限速并写去重表；被过滤/去重/限速/丢弃只计数不合并。最坏体积估算：60 条/分钟=86,400 条/天，按平均 `raw` ~0.4–0.8KB 约 35–70MB/天未压缩，ClickHouse 压缩后通常数 MB–十余 MB/天，180 天 TTL 最坏约 1–3GB 量级（估算，依赖实际流量；正常小网络经 300s 去重通常远低于上限）；可调低上限、忽略高频事件、关闭 decode/stream。
- **实时链路与优先级**：consumer 收到 `Event::Anomaly` 后 gate 通过 → `enrich_pair` 富化资产/GeoIP（`rule_source` 强制 `protocol_anomaly`、`rule_direction` 清空）→ `ingest::map_event_with` 映射 `TableRow::Alert` → `submit_anomaly` `try_send`；队列满丢弃并计 `anomaly_pressure_dropped_total`，不阻塞规则告警（规则告警仍阻塞 `await` 不丢）。`alerts_total` 与 `anomaly_alerts_total` 在尝试入队时计数（含随后压力丢弃的）。telemetry/API：`GET /api/v1/sensor`（`IngestStatus`，实现在 `api/system.rs`）`ingest` 块新增 `anomaly_alerts_total`、`anomaly_filtered_total`、`anomaly_deduped_total`、`anomaly_rate_limited_total`、`anomaly_pressure_dropped_total` 五个计数（进程启动后累计）。
- **Replay**：`sentinel pcap replay`（EVE/Suricata 模式）现把 anomaly 写入 `alerts`，不套实时 `[anomaly]` 开关/ignore/去重/限速，保留输入全部 anomaly（2026-12-30 内置自身告警过滤接入后例外：本机源且非 `to_server` 的 anomaly 在 CLI Sink 写入前丢弃，实际入库以过滤后为准；摘要按解析事件计数，含被过滤事件）；`--mode suricata` 的内嵌配置 `crates/sentinel/assets/replay.yaml` 已显式开启 `anomaly` 的 `decode`/`stream`/`applayer` 三类（与在线模板一致），两种模式都会入库未被内置自身告警过滤丢弃的 anomaly。摘要行新增 `anomaly=<n>` 字段，`skipped` 仅含 `stats`+`unknown`（`alerts=` 仍只计 `alert` 事件）；`--dry-run` 同样统计。`scripts/replay-smoke.sh` 增加 `fixtures/eve/anomaly.jsonl` 与 `fixtures/eve/anomaly-suricata8.jsonl` 的 dry-run 断言；`scripts/ci.sh` ClickHouse 阶段纳入 `cargo test -p sentinel --test protocol_anomaly -- --ignored`。
- **前端**：`alerts/format.ts` 的 `EVENT_TYPE_LABELS` 新增 `protocol_anomaly: '协议异常'`（`event_type` 筛选 datalist 自动包含），并新增未指定地址 helper 与端点格式化（`isUnspecifiedAddress`/`formatEndpointPair`/`formatAlertEndpoints`/`formatGroupEndpoints`），用于 `/alerts` 分组行、原始告警行、抽屉头部/基本信息与 Geo 区块（Geo 未指定侧显示「—」+「无可用地理信息」、不渲染 IP 画像链接）；`alerts/group.ts`/`api/client.ts` 保留空 `proto` 组键并显式发送 `proto=`；`rules/format.ts` 的 `sourceDisplayName`/`sourceDescription` 与 `alerts/group.ts` 的 `GROUP_RULE_SOURCE_KEYS` 支持 `protocol_anomaly` →「协议异常检测」；`AlertDrawer.svelte` 通过共享 `needsRawEvidence` 对 `behavior`/`protocol_anomaly` 自动加载 `/raw`，在「基本信息」与「地理信息」间展示「协议异常证据」区块（`alerts/anomaly.ts` 纯函数解析 `raw.anomaly`：异常类型缺失显示「未知」、事件标识缺失显示「—」、触发层级/应用协议/错误码/描述缺失时省略；层级/事件标识/应用协议/描述超过 256 字符截断加「…」，错误码不截断，完整内容在原始告警记录；清洗控制/双向控制与零宽格式字符并移除上游品牌变体；加载中/失败重试/空态；原始记录仍可查看且含 `anomaly` 字段）；`settings/model.ts`/`labels.ts` 新增 `anomaly` 分组与 7 字段中文标签/帮助/`list` 控件（逗号/空格分隔，≤256 项、单项 ≤128 字符、禁控制字符）及 `anomaly_*` 配置键中文名（含索引键如 `anomaly.ignore_events[0]` 解析），并补齐控制字符/空值/条目上限/区间等后端校验错误中文翻译；`SettingsForm.svelte` 支持 `list` 控件。
- **Suricata 模板发现**：Suricata 8 的 EVE `anomaly` 默认只启用 `applayer`（源码 `ANOMALY_DEFAULTS`），原模板裸 `- anomaly` 收不到 decode/stream 异常。仓库两个模板（`deploy/suricata/suricata-af-packet.yaml.tmpl`、`suricata-af-xdp.yaml.tmpl`）已改为显式 `enabled: yes` + `types: decode/stream/applayer: yes`；`deploy/suricata/README.md` 已更新（现场可在 `anomaly.types` 关闭某类；Sentinel 侧开关在 `[anomaly]`，修改需重启）。本切片未改生产主机配置，部署会话需按模板/`sentinel capture render` 同步并用 `suricata --dump-config` 核对。
- **数据模型**：无新 ClickHouse 表/列、无新 SQLite 迁移（该切片当时 SQLite 迁移仍到 0009、20 张业务表；现为 0010/21 张，见文末告警 AI 研判）；告警写既有 `alerts` 表；`AnomalyGate` 去重/限速状态只在进程内存，不持久化。`api/system.rs` 的 `IngestStatus` 为新增计数所在结构（对外路径为 `GET /api/v1/sensor`）。
- **测试与门禁**：新增/更新测试——Rust：`crates/sentinel/src/anomaly.rs` 单测（归一化、87 条表唯一/范围/severity 3-4、兜底签名/截断、severity 保留 1/2、`alert_id` 稳定/区分同流同秒、gate 开关/ignore/去重 key/固定窗口/0 关闭/上限淘汰/限速窗口/被限速不写去重表）、`config.rs`（默认值/边界/忽略列表校验/roundtrip）、`settings.rs`（`anomaly_*` patch/校验/需重启）、`telemetry.rs`（5 计数）、`consumer.rs`（`submit_anomaly` `try_send`/压力丢弃/不阻塞）、`ingest.rs`（anomaly→alert 映射）、`labels.rs`（内置中文回退与区间边界）、`replay.rs`（摘要 `anomaly=`、`skipped` 不含 anomaly、dry-run fixture）、`enrich/mod.rs`（`parse_event_type("protocol_anomaly")`）；集成：`crates/sentinel/tests/protocol_anomaly.rs`（新旧 fixture 映射/旧语义保持/alert fixture 回归/事件类型与标签；ignored 端到端 ClickHouse 写读/列表/`event_type` 与 `severity` 筛选/`/raw`/组查询/无上游品牌）、`tests/api_surface.rs`（settings 7 字段契约）、`tests/settings_management.rs`（PATCH/校验/apply `needs_restart`/导出导入）；EVE：`crates/sentinel-eve/tests/fixtures.rs`（Suricata 8 新字段/默认值与未知字段忽略）；前端：新增 `web/src/lib/alerts/anomaly.test.ts`，更新 `alerts/format.test.ts`（「协议异常」+ 无品牌断言）、`alerts/group.test.ts`（来源徽标）、`rules/format.test.ts`（来源显示名/描述/反向 key）、`settings/format.test.ts`（协议异常键中文标签）、`settings/model.test.ts`（7 字段默认/校验/`list` 解析/分组计数）；E2E：新增 `web/e2e/specs/protocol-anomaly.spec.ts`（组列表类型/来源/严重级别、事件类型筛选与 datalist、抽屉证据区及原始记录、设置页 7 字段/默认值/重启提示/零写请求、去痕与 DOM 属性扫描）。最终全量门禁（rebase 到 `origin/main` `b57eb89`（含未知威胁基线 #46）后，隔离 ClickHouse、flock 串行；命令 `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=... CARGO_BUILD_JOBS=2 bash scripts/ci.sh rust web openapi replay clickhouse e2e embed`，`[ci] all requested stages passed`）：rust `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 通过，`cargo test --workspace` 40 suites，**1031 passed / 0 failed / 42 ignored**（sentinel lib 753 tests）；web eslint/`svelte-kit sync`/svelte-check 0 errors / 0 warnings 通过，Vitest **89 个测试文件 / 1108 passed**；openapi `[openapi] contract up to date`（`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已由门禁按 rebase 后契约重新生成并核验）；replay `[replay-smoke] OK alerts=4 errors=3 anomaly=2 anomaly8=3`（4 个 dry-run fixture 断言）；ClickHouse（隔离 `sentinel_*` 库）`clickhouse_migrate` 7 passed、`overview` 1 passed、`watchlist_clickhouse` 3 passed、`protocol_anomaly` 1 passed，另有 `alert_groups --ignored` 3 passed、`alerts_filters --ignored` 4 passed；e2e Playwright **30 spec 文件 / 145 passed**（约 5.5 分钟，含基线 #46 spec 与 `protocol-anomaly.spec.ts`；0 failed；测试 serve/隔离库/目录已清理）；embed WebUI 构建 + `cargo build --release -p sentinel`（release 约 3m18s）+ 嵌入资源校验通过。门禁期间两处测试基础设施修复（诚实说明）：① 既有 `clickhouse_migrate::a_cancelled_migration_releases_the_lock` 在共享机高负载（与其他会话排队）下两次触发 15s 重试上限 flake，按该用例 2s 宽限 + 最多 10s 重试窗口的现实把等待上限放宽到 30s，取消后锁最终释放的断言保留，之后全量通过；② `alerts_filters --ignored` 既有用例对详情/关联的 `triage_status` 断言与现有 API 契约不一致（详情带 `triage_status`、列表才有 `alert_count`），按现有契约改为断言 acknowledged/非空 triage 状态并保留 `alert_count` 断言，4 passed。rebase 保留 main #46 未知威胁基线记录/计数（行为检测 27 项设置、11 个签名等）与本分支协议异常记录/计数；行为检测 SID 区间按当前代码 `9100001..=9100011` 核对一致。
- **审查与修复记录**：
  - 后端：`api/alert_groups.rs` 允许空 `proto` 组键（列表聚合、`/groups/events` 必填但可空/去空白、组键归一化、游标解析、`/groups/state` 校验均支持；共享 `proto` 列表筛选仍非空）；`api/alerts.rs` 的 `/related` 对未指定地址跳过对应侧 `same_src`/`same_dst`、空 `proto` 或两侧均未指定跳过 `same_five_tuple`，真实 IP 的 `flow_id=0` 行为告警仍保留源/目的关联；`assets/replay.yaml` 显式开启三类 anomaly；`anomaly.rs` 增加查询/归一化字段字符上限（事件名 512、type/layer/app_proto 128，告警列 `proto` ≤32/`app_proto` ≤64）、流式清洗控制/空白/双向控制与零宽字符、`ignore_events` 预计算集合；相关单测与 `tests/alert_groups.rs` 更新；`scripts/replay-smoke.sh` 增加 `anomaly-suricata8.jsonl` 断言。
  - 前端：`alerts/anomaly.ts` 增加 `needsRawEvidence`、`EVIDENCE_TEXT_MAX_LENGTH=256` 截断（错误码不截断）、更严格的品牌变体清理与控制/双向控制字符剥离；`alerts/format.ts` 增加未指定地址检测/端点格式化并接入 `/alerts` 分组行、原始告警行与 `AlertDrawer`（头部/基本信息/Geo）；`AlertDrawer` 的 Geo 对未指定地址不渲染画像链接；`api/client.ts` 与 `group.ts` 保留空 `proto` 组键；`settings/model.ts`/`labels.ts` 补充索引配置键中文名与校验错误中文化；新增/更新单测 `anomaly.test.ts`、`anomaly-evidence.test.ts`、`format.test.ts`（端点/未指定地址）、`group.test.ts`、`requests.test.ts`、`api/settings.test.ts`、`pending/executor.test.ts`、`behavior-evidence.test.ts`、`settings/model.test.ts`；E2E `protocol-anomaly.spec.ts` 增加无五元组占位/稀疏证据用例（当前共 30 个 spec 文件），`no-upstream-names.spec.ts` 与 `settings-form-layout.spec.ts` 覆盖协议异常设置分组。
- **已知限制**：无五元组包级异常按全零地址/端口 0/空协议保存（界面统一显示「—」、不显示 `::`/`:::0`、不渲染 IP 画像链接），不进入同流关联/时间线/PCAP，零元组不通过同源/同目标/同五元组关联互相串联（空 `proto` 组可展开/分页/整组处置，仍参与事件类型/严重级别筛选、导出与抑制）；证据文本超 256 字符截断加「…」（完整内容在原始记录）；去重/限速状态在内存、重启清空、多实例不共享、固定窗口非滑动；被限速事件不写去重表；被过滤/去重/限速/丢弃不合并计数（只在 API 计数体现）；replay 不套 live gate；未知事件名只有中文前缀+原始事件名兜底，映射表需随 Suricata 版本维护；默认上限最坏 86,400 条/天（估算，可调低/忽略/关闭层）；无聚合表/物化视图；`protocol_anomaly` 与 behavior/remote_access 一样走事件类型色板 hash 回退色；既有告警 `q` 不检索签名、无 `rule_source` 筛选；`event_type_map` 支持 `protocol_anomaly` 但异常告警不经过分类映射；生产 Suricata 配置未在本切片同步。
- **文档指针**：`docs/USER.md` §2.1、§2.3、§7；`docs/ADMIN.md` §2.1、§2.2、§2.11、§3；`docs/ARCHITECTURE.md` §3.1、§3.2、§3.4、§3.5、§3.6、§3.7、§4.1、§6.1、§6.2；`docs/CHANGELOG.md` 未发布条目；`docs/KNOWN_ISSUES.md` §4.14 与 §4.6 色板说明；`web/README.md`（`/alerts`、`/sensor`、`/settings` 行）；`deploy/suricata/README.md`。

## 规则 reload 总超时配置（2026-12-25，分支 `rules-reload-timeout`）

- **背景**：线上大规则集（合并后 ~53.7 万条）`suricata -T` 16m44s 通过，但运行期 `ruleset-reload-rules` 超过旧 `COMMAND_TIMEOUT = 180s`，sentinel 超时后自动回滚旧版本；需要可配置的 reload 总预算，同时不改变普通规则集的默认行为。
- **配置**：新增 `[rules].reload_timeout_ms`（`DEFAULT_RULES_RELOAD_TIMEOUT_MS = 180_000`，`MAX_RULES_RELOAD_TIMEOUT_MS = 3_600_000`）；`Config::validate` 拒绝 0 与超过 3600000；`rules.check_timeout_ms` 同步新增上限 `MAX_RULES_CHECK_TIMEOUT_MS = 3_600_000`（拒绝 0 与超过 3600000，避免 `update_budget()` 放大锁持有时间）。`reload_settle_ms` 字段保留不动。语义：`reload_timeout_ms` 是 reload 命令等待 + `reload_settle_ms` 内 `ruleset-stats` 轮询的**总预算**；stats 匹配后的 `ruleset-failed-rules` 读取共用 settle 剩余时间（也受总预算截断），failed-rules 读取前剩余时间为 0 时显式返回 `Timeout(command="ruleset-failed-rules")`。旧行为是 180 秒单命令超时加之后 `reload_settle_ms`（默认 5s）的 settle 窗口；新默认是整个 reload 周期总预算 180000 ms，普通快 reload 行为不变，贴近 180 秒的 reload 或显式调大 `reload_settle_ms` 的旧配置会稍严格（settle 受总预算剩余截断）。覆盖更新成功路径、`rollback_to`、`run_rollback_inner` 的回滚/恢复 reload，以及手动重载 API 的 command socket 路径；`verify_current`、stats/failed-rules 默认路径与 helper 回退继续用 `COMMAND_TIMEOUT = 180s`（不改常量）。
- **实现**：`CommandSender::send_with_timeout` 默认用 `tokio::time::timeout` 包裹 `send`，`CommandSocket` 覆盖为克隆并 `with_timeout(timeout)` 以放大 socket 连接/读取超时；`reload_rules_with_timeout` 自带外层 `tokio::time::timeout` 整体 deadline（超时映射 `Timeout(command="ruleset-reload-rules", path="command socket")`），与 `reload_and_inspect(sender, reload_timeout, settle_timeout, expected)` 复用同一 `command_with_timeout` 归一化逻辑。`rules/mod.rs` 5 处 `reload_and_inspect` 统一传两个配置值。预算对称派生：`run_update` 用 `update_budget(config) = UPDATE_BUDGET.max(DOWNLOAD_TIMEOUT + check_timeout_ms + 2×reload_timeout_ms + 120s)`（默认 75+15+6+2=98m < 3h，仍 3 小时；含更新内自动回滚 `rollback_to`，75 分钟只按单源下载超时计、多源共享预算）；`run_rollback` 用 `rollback_budget(reload_timeout_ms) = ROLLBACK_BUDGET.max(2×reload_timeout_ms + 120s)`（默认 6+2=8m < 15m，仍 15 分钟）；全部 saturating 运算；`run_update_with_budget`/`run_rollback_with_budget` 显式 budget 语义不变。`api/system_control.rs` 手动重载传 `state.config.rules.reload_timeout_ms` 并移除 `COMMAND_TIMEOUT` import；`service_control.rs` 手动重载 command socket 路径改用 `reload_rules_with_timeout(&sender, command_timeout)` 获得整体 deadline，helper 回退默认 `COMMAND_TIMEOUT` 与测试断言不改。
- **为何不复用 `check_timeout_ms`**：两者管不同阶段（`check_timeout_ms` 管 `suricata -T` 预检，`reload_timeout_ms` 管运行期 reload/stats 周期），耗时特征不同、需要独立调参（例如线上实测 `-T` 16m44s 而 reload 可能十几分钟但未必相同），避免调一个把另一个也放大。
- **为何不暴露设置页**：与 `rules.check_timeout_ms`、`rules.reload_settle_ms` 一致，这些超时属于配置文件/TOML 导入级；`settings.rs` 的 `changed_keys` 将 `rules.reload_timeout_ms` 标为 needs_restart（非热更新），不加入 `SettingsPatch`/`SettingsResponse`/设置表单/OpenAPI，因此 `docs/openapi.json` 与 `web/src/lib/api/schema.ts` 不变；web 仅补 `settings/labels.ts` 中文标签与 `rules/format.ts` 错误文案替换。
- **测试与门禁（2026-12-25，当前工作区执行）**：`config.rs` 新增默认值/解析/校验边界测试；`rules/reload.rs` 适配新签名并新增阻塞 reload 超时、慢 reload 成功、settle 被总预算截断、短 settle 返回 `StatsMismatch`、`CommandSocket` `send_with_timeout` 放大与总预算超时 6 个测试；`rules/mod.rs` 新增 `rollback_budget` 与 `update_budget` 单测；`tests/rules_pipeline.rs` 的 `FakeSender` 支持 reload 延迟并新增更新/回滚大小超时用例与 `rollback_to` 超时定向用例；`tests/system_control.rs` 新增手动重载 command socket 超时用例；`settings.rs` 新增经 `SettingsRuntime::needs_restart()` 的非热键测试；web 新增标签/错误文案断言。`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **1038 passed / 0 failed / 45 ignored**（36 个 `test result` 行，基线 1025/45 + 13 个新测试）；web `pnpm -C web lint`、`svelte-check`（0 errors / 0 warnings）通过，Vitest **89 个测试文件 / 1109 个用例**（基线 1108 + 1）；ignored 与 E2E 未运行。
- **文档指针**：`config/sentinel.example.toml`；`docs/ADMIN.md`；`docs/ARCHITECTURE.md`（流水线第 8/9 步、§3.9 与 §7.2）；`docs/UPGRADE.md`（§11 迁移注意与 §11.3）；`docs/KNOWN_ISSUES.md`；`docs/RUNBOOK.md`（§2.1、§4、§5 bad-rules）；`deploy/rules/README.md`；`docs/CHANGELOG.md` 未发布条目；`web/README.md`。

## 协议异常默认值收紧（anomaly-noise-defaults，2026-12-25，分支 `anomaly-noise-defaults`）

- **背景与目标**：Sentinel 44.160 真实镜像流量在 applayer-only 下启用 #47 后，原 `max_alerts_per_minute=60` 8 分钟被 480 条全部 applayer 告警打满；Top 子类型 `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 273、`RESPONSE_HEADER_REPETITION` 58、`WRONG_DIRECTION_FIRST_DATA` 54、`UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 41（Top 4 共 426/480）；decode/stream 已关闭时约 12.3 万条计入 `anomaly_filtered_total`。本切片只收紧默认值，不改过滤/映射/去重/限速语义，`KNOWN_EVENTS` 87 条不变。
- **新默认值**（`crates/sentinel/src/config.rs` 新增 `DEFAULT_ANOMALY_IGNORE_EVENTS` 常量；`config/sentinel.example.toml` 同步）：`enabled=true`、`decode_enabled=false`、`stream_enabled=false`、`applayer_enabled=true`、`dedupe_window_secs=300`（维持）、`max_alerts_per_minute=20`（原 60）、`ignore_events` 默认 8 项（`APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION`、`DETECT_PROTOCOL_ONLY_ONE_DIRECTION`、`RESPONSE_HEADER_REPETITION`、`APPLAYER_RESPONSE_HEADER_REPETITION`、`WRONG_DIRECTION_FIRST_DATA`、`APPLAYER_WRONG_DIRECTION_FIRST_DATA`、`UNABLE_TO_MATCH_RESPONSE_TO_REQUEST`、`APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST`）。理由：默认只收 applayer；44.160 实际 raw `anomaly.event` 名为大写带 `APPLAYER_` 前缀的原名，默认 8 项同时保留不带前缀兼容写法（`applayer.` 前缀不会被归一化去掉，带与不带前缀互不等价，当前现场 raw 直接命中带前缀条目）。applied v7 实测只忽略 `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 与 `APPLAYER_WRONG_DIRECTION_FIRST_DATA` 两项、`max_alerts_per_minute=15`、decode/stream=false 时仍约 14 条/分钟，8 分钟窗口残余 proto_parser 类 `RESPONSE_HEADER_REPETITION` 32、`UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 31、`INVALID_GAP` 16 等，因此默认同时忽略 Top 4 的带/不带前缀写法。默认 8 项忽略 Top 4 后，残余约为原始非 Top 4 的 54 条/8 分钟（约 6.7 条/分钟，含 `INVALID_GAP` 等，经 300 秒去重后更低）；默认上限 20 留约 3 倍余量且最坏上限由 86,400/天降到 28,800/天，`15` 为更保守的现场调优值（部署 applied v7 实测值）。默认 8 项只忽略 Top 4 高噪声低价值的应用层解析/一致性事件；`INVALID_GAP`、`APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS`（双向协议不匹配）、`APPLAYER_PROTO_DETECTION_FAILED`、`APPLAYER_UNEXPECTED_PROTOCOL`、`APPLAYER_NO_TLS_AFTER_STARTTLS` 等解析错误/协议不一致类保留可见（`INVALID_GAP` 不在 87 条已知映射表内，走兜底签名，默认 ignore 不命中它）。dedupe 300 维持（key 已含 flow/五元组/事件，刷屏主因是子类型多而非同键重复，延长收益小且无五元组时可能压掉不同主机同事件）。默认只影响缺省/未覆盖配置（serde 逐字段 default），已有 `sentinel.toml` 显式值不变。
- **实现与测试**：`config.rs` 默认常量/Default/默认值测试/示例配置一致校验；`anomaly.rs` 仅新增 3 个单测（默认 ignore 命中原始写法及额外无前缀/大写形式，返工在既有测试循环补真实 raw 大写 `APPLAYER_WRONG_DIRECTION_FIRST_DATA`/`APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST`，并补 `INVALID_GAP`/`APPLAYER_INVALID_GAP`/`APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS` 以 applayer 形式放行；解析失败类与 parser 未知事件不被忽略、默认 decode/stream 过滤与 applayer/unknown 通过、默认 20 条/分钟限速：25 条不同 flow_id 唯一 applayer 前 20 Admit 后 5 RateLimited，测试计数不变）；`settings.rs` 与 `tests/settings_management.rs` 的 patch/needs_restart 测试按新默认调整（decode/stream 由默认 false 改 patch 为 true 以继续覆盖全 7 键变更），GET 默认断言 decode/stream=false、ignore 8 项、max=20，导出/导入断言保持；前端 `settings/model.ts` help（默认关闭/默认 20 条/默认忽略说明）+ `model.test.ts`、`api/settings.test.ts`、`pending/executor.test.ts` fixtures/draft 文案；`web/e2e/specs/protocol-anomaly.spec.ts` 默认值期望（decode/stream 未勾选、ignore_events 8 项逗号+空格连接、max='20'；未新增 spec/用例）。
- **测试与本机验证（2026-12-25；rebase 到 `origin/main` 合入 #49 规则重载超时后）**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **1041 passed / 0 failed / 45 ignored**（34 个测试二进制 + 2 个 doc-tests 共 36 个 `test result` 行；sentinel lib 769 passed / 3 ignored；含 #49 的 13 个新测试与本切片新增 3 个 anomaly gate 默认值单测）；`pnpm -C web lint`、`svelte-kit sync`、`svelte-check`（0 errors / 0 warnings）通过，Vitest **89 个测试文件 / 1109 个用例**全部通过（含 #49 新增 1 个前端断言）；`bash scripts/openapi-check.sh` contract up to date（未改 DTO 注释/契约）。本机无 docker/ClickHouse，未跑 E2E 与 ClickHouse ignored 测试（交 CI）。
- **文档**：`docs/ADMIN.md` §2.2/§2.11（默认表、ignore 清单与匹配规则、真实流量观察与理由、体积/调优、模板与 replay 说明）；`docs/KNOWN_ISSUES.md` §4.14（含最新测试基线）；`docs/ARCHITECTURE.md`（默认值、计数与 `unknown` 落库事实修正）；`docs/USER.md`；`web/README.md`；`docs/CHANGELOG.md` 未发布条目；本文件；`deploy/suricata/README.md`（仅改 Sentinel 侧默认措辞）。Suricata 模板、`replay.yaml`、`KNOWN_EVENTS`、`crates/sentinel/src/anomaly.rs` 逻辑语义、其他模块与 OpenAPI 契约未改。
- **已知限制/未覆盖**：默认 ignore 仅匹配 EVE `anomaly.event`（只有 `code` 的 unknown 事件无法忽略）；44.160 实测 raw 名为大写带 `APPLAYER_` 前缀，默认同时保留不带前缀兼容写法，因归一化不去 `applayer.` 前缀，带/不带前缀互不等价需分别列出；E2E 与 ClickHouse ignored 用例本机未运行，依赖 CI。
- **文档指针**：`docs/ADMIN.md` §2.2/§2.11；`docs/KNOWN_ISSUES.md` §4.14；`docs/ARCHITECTURE.md` §3.2/§3.4/§4.1/§6.1/§6.2；`docs/USER.md` §7；`docs/CHANGELOG.md` 未发布条目；`web/README.md`；`deploy/suricata/README.md`。

## 行为检测：DNS 隧道限定内网与手工资产源（2026-12-26）

- **背景**：DNS 隧道模型原先把所有 DNS 源的查询都纳入判定，公网 DNS 解析器（公网源 → 223.5.5.5）解析合法 CDN 长域名时被误报。本切片把源范围收敛为内网地址或手工添加的资产网段，目的地址不限（内网源→内网 DNS 转发器、内网源→公网解析器都保留），阈值/证据/summary/dedup_key/SID/冷却语义不变。
- **实现（`crates/sentinel/src/behavior/{models,queries,state,mod}.rs`）**：
  - `models.rs` 新增 `DnsSourceScope`（纯结构，不查库）与 `MAX_DNS_ASSET_RANGES = 256`：`from_asset_cidrs` 复用 `enrich::asset::ipv6_range`（裸 IP 按 /32 或 /128、host 位清零、IPv4-mapped 折叠为 IPv4 网段）转成 ClickHouse `IPv6` 列表示的闭区间 `(u128,u128)`，跳过无效输入，按起点排序并合并重叠/相邻区间；合并后超过 256 个区间返回 `Err(合并后数量)`。`clickhouse_ipv6_value` 先 `canonical_ip` 再映射 IPv4 到 `::ffff:0:0/96`；`allows_source = is_internal_ip || matches_asset_network`（内网口径沿用现有 `is_internal_ip`，未新增定义）。`analyze_dns_tunnel(observations, config, scope)` 在入口过滤不满足条件的源，纯函数语义保留。
  - `queries.rs` 抽取纯构造 `dns_source_predicate` / `build_dns_query_sql`：无资产时仅用 `internal_ip_predicate_for("dns","src_ip")`；有资产时把每个合并区间拼成 `(dns.src_ip >= toIPv6(?) AND dns.src_ip <= toIPv6(?))` 并以 `?` 绑定 IPv6 起止文本（CIDR/用户数据不直接拼接），整体放在 `WHERE` 中、`GROUP BY`/`LIMIT 20000` 之前，避免公网源噪声挤占 LIMIT。`fetch_dns_queries` 新增 `scope: &DnsSourceScope` 参数并按顺序绑定区间参数；其余 `proto`/`query`/`query_type`/`rcode` 长度过滤不变。
  - `state.rs` 新增 `load_asset_network_cidrs`：`SELECT cidr FROM asset_networks ORDER BY cidr`（不按 `asset_type` 过滤，含公网资产）。
  - `mod.rs` 的 `run_round` 仅在 `dns_tunnel_enabled` 时经 `load_dns_source_scope` 每轮读取手工资产网段并构造同一 `DnsSourceScope`，同时传给 `fetch_dns_queries` 与 `analyze_dns_tunnel`。读取 `asset_networks` 失败或合并区间超过 256 个时只 warn 并回退为 `DnsSourceScope::default()`（本轮只检查内网源），不跳过 DNS 隧道模型也不影响其它模型；新加/删除资产每轮生效，无需重启（`[behavior]` 仍 27 项，无新配置/迁移/OpenAPI/前端变更）。
- **测试**：`models.rs` 适配既有 DNS 隧道用例并新增 4 个单测（公网源默认排除/内网源放行；IPv4 CIDR、IPv6 CIDR、裸 IPv6 IP、IPv4-mapped 资产放行与不匹配公网源排除；裸 IPv4 资产 `198.51.100.20` 按 /32 放行/排除且空输入、全无效与恶意字符串 CIDR 均被跳过不生效；重叠/相邻合并、`0.0.0.0/0` 只放开 IPv4/mapped、`::/0` 放开全部 IPv6 与 mapped、257 个区间返回超限）；`queries.rs` 新增 3 个 SQL 构造单测（无资产仅内网谓词且条件在 `GROUP BY`/`LIMIT` 前；资产区间以 6 个 `toIPv6(?)` 绑定参数出现在 `GROUP BY`/`LIMIT` 前、顺序为 mapped IPv4 再 IPv6、SQL 文本不含原始 CIDR；`0.0.0.0/0`、`::/0` 与裸 IPv4 资产的 `toIPv6(?)` 绑定文本与参数数量）；`mod.rs` 新增 2 个回退单测（`asset_networks` 表不存在时读取失败回退内网源、可正常读取资产网段并在 257 个区间时回退内网源）；`tests/behavior_detection.rs` 现有查询边界用例适配新签名并新增 ignored ClickHouse 用例 `dns_tunnel_source_scope_excludes_public_sources_and_allows_manual_assets`（基准域改为两标签 `public-noise.test`/`internal-tunnel.test`/`asset-tunnel.test`，公网源 223.5.5.5 查询在 SQL 侧被过滤且不告警，内网源 10.0.0.5 与公网手工资产源 203.0.113.50 各产生 1 条 DNS 隧道告警，evidence `base_domain`/`queries` 与 `normalize_domain` 一致）。实测：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib behavior` **67 passed**；`cargo test --workspace` **1050 passed / 0 failed / 46 ignored**（基线 1041/45 + 9 个新单测与 1 个新 ignored 用例）。`behavior_detection` 的 ignored 用例经 SSH 隧道连接 44.160 的 ClickHouse（独立 throwaway 库，跑后已清理、未触碰生产 `sentinel` 库）实测 **12 passed / 0 failed / 0 ignored**（含新增 `dns_tunnel_source_scope_excludes_public_sources_and_allows_manual_assets`）；前端未改未运行 web 门禁。
- **已知限制**：未手工登记的公网源不再检测（无手工资产时公网源主机不检测，可能漏报公网主机自身发起的 DNS 隧道）；把公网主机/网段登记为资产后可重新纳入，`0.0.0.0/0` 放开全部 IPv4（mapped）源、`::/0` 放开全部 IPv6 及 IPv4-mapped（即 IPv4）源；合并后资产区间超过 256 个或 `asset_networks` 读取失败的那一轮只检查内网源（warn 日志）；无效/损坏的 CIDR 行被静默跳过；每轮 `load_asset_network_cidrs` 全表读取 `asset_networks` 无行数保护；合并后上限 256 个区间即最多 256 个 OR 区间 / 512 个绑定参数，极端情况下 SQL 变重可能触及 `query_timeout_ms`。口径差异：`DnsSourceScope`/SQL 先把 IPv4 映射成 `::ffff:a.b.c.d` 再与 IPv6 区间比较，因此在 prefix < 96 的 IPv6 网段（如 `::/0`、`::ffff:0:0/95`）上 mapped IPv4 可能命中该 IPv6 区间；`AssetIndex::lookup` 先把地址折叠为 IPv4 并只查 V4 索引，不会命中这类 IPv6 网段（与当前 SQL/`ipv6_range` 口径一致，属于已知差异）。模型与 SQL 共用同一规范化/合并结果以保持口径一致。
- **文档指针**：`docs/USER.md`（告警详情行为证据、行为检测告警与基线、设置页行为检测）；`docs/ADMIN.md` §2.8；`docs/ARCHITECTURE.md` §3.3/§6.1/§6.2；`docs/KNOWN_ISSUES.md` §4.11；`docs/CHANGELOG.md` 未发布条目；`config/sentinel.example.toml`。

## Suricata AF_PACKET ring-size 与启动超时（2026-12-26）

- **根因**：44.160 真实流量排查确认 `deploy/suricata/suricata-af-packet.yaml.tmpl` 的
  `af-packet` 段缺少 `ring-size`，Suricata 按 `max-pending-packets*2/threads` 推导
  （默认 `max-pending-packets=1024`、8 线程只有 256 包/线程），配合 1 MiB
  `block-size` 每 worker 只有一个块，持续约 3.5% 内核丢包；`buffer-size` 只是
  SO_RCVBUF，不决定 mmap ring。另 53.7 万条规则冷启动耗时 877 秒，超过 systemd
  默认/额外 drop-in 的 `TimeoutStartSec=300s`，重启被超时杀掉。
- **改动**：模板 `af-packet` 段在 `buffer-size` 与 `block-size` 之间新增
  `ring-size: 16384` 并修正注释（~26 MiB/worker，~1600B 帧；AF_XDP 模板无该段，
  不动）；`deploy/systemd/suricata.service.d/sentinel.conf` 新增
  `TimeoutStartSec=1800`（大规则集冷启动保护）；`crates/sentinel/src/cli.rs` 的
  `rendering_uses_the_capture_settings` 补 AF_PACKET 渲染断言。打包/安装脚本无需
  改（已验证 `verify-package.sh` 只做 drop-in 结构校验）。文档同步
  `deploy/suricata/README.md`、`deploy/systemd/README.md`、`docs/ADMIN.md` §2.5、
  `docs/ARCHITECTURE.md` §3.1/§3.6、`docs/KNOWN_ISSUES.md` §7.5、`docs/CHANGELOG.md`。
- **实测**：44.160 主机补 `ring-size: 16384` 后丢包 3.5% → 0（8 worker × 26 MiB）；
  大规则集冷启动 877s。本切片未改 44.160 主机配置（主机侧另行处理）。
- **测试**：在当前构建/测试机 workspace 实测 `cargo fmt --all -- --check` 通过；
  `cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test -p
  sentinel --lib cli` **70 passed / 0 failed / 2 ignored**（700 filtered out，含
  新增 `ring-size: 16384` 渲染断言）；`cargo test --workspace` **1041 passed /
  0 failed / 45 ignored**（36 个 `test result` 行，sentinel lib 769 passed / 3
  ignored）。`bash -n scripts/verify-package.sh scripts/install.sh
  scripts/package.sh scripts/uninstall.sh` 与 `git diff --check` 通过；按
  `verify-package.sh` 规则核对 drop-in 结构通过。
- **文档指针**：`deploy/suricata/README.md`；`deploy/systemd/README.md`；
  `docs/ADMIN.md` §2.5；`docs/ARCHITECTURE.md` §3.1/§3.6；`docs/KNOWN_ISSUES.md`
  §7.5；`docs/CHANGELOG.md` 未发布条目。

## 协议异常解析器诊断降噪与行为检测误报过滤（2026-12-27）

- **背景**：44.160 真实流量中 `applayer` 的 `parser`/`proto_parser`/`proto_detect` 解析器诊断在主机对之间刷屏（已知表部分事件 severity 偏高）；行为检测中 CDN/泛解析随机子域（DNS 隧道）、每流 1+1 包扫描重试（beacon）、同源同端口多目标扩散（beacon）、单包 SYN 探测与 TCP SYN+RST（new_service/new_asn/new_host）造成误报。本切片不新增配置键、不改表/迁移/OpenAPI/前端，收紧判定并补测试与文档。
- **根因证据/估算（非部署后实测）**：基于 44.160 08:13 UTC 24h 数据估算：protocol_anomaly 约 17,355 条在按无序 `/16` 网段对 + 至少 6h 聚合后约 2,162 条（约 -87.5%）；behavior 24h 约 dns_tunnel 425、beacon 131、new_service 7、new_asn 7、new_host 噪声 1 条等将被过滤；172.16.1.151 源侧 SMB 扫描保留。部署后实测待补。
- **协议异常实现（`crates/sentinel/src/anomaly.rs`）**：`type=applayer` 且 `layer` 归一化为 `parser`/`proto_parser`/`proto_detect` 视为解析器诊断，severity 固定 4（覆盖已知表，例如 `APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS` 3→4），tags 追加 `解析器诊断`，batch 重复 tag 判断简化。去重拆为两个独立有界表：非诊断保持原 flow/五元组/事件键与 `dedupe_window_secs`；诊断键为 `sensor_id` + 规范化事件名（剥离可选 `APPLAYER_` 前缀）+ `type` + `layer` + `app_proto` + `proto` + 无序 IP `/16` 网段对（IPv4-mapped 还原 IPv4；原生 IPv6 用完整地址不跨主机合并；无 IP 时用诊断作用域空桶键，不再回退旧五元组；仅一侧缺失用单侧网段），不含 flow/端口/方向，窗口 `max(dedupe_window_secs, 21600s)`（配置 0 仍禁用）。每表各自上限 `MAX_DEDUPE_ENTRIES = 50,000`（合计最多 100,000）、各自按自身窗口清理，互不阻塞；命中仍返回 `Deduped` 并计 `anomaly_deduped_total`，告警与 raw 仅保留窗口首条、无折叠计数列。ignore/类型开关/限速顺序、`alert_id`/`identity_hash` 映射不变；`[anomaly]` 仍 7 项，旧快照（44.160 v9）自动生效。
- **行为检测实现（`crates/sentinel/src/behavior/{models,queries,mod,state}.rs`）**：DNS 隧道香农熵只统计 `normalized.subdomain`（不含 base domain 与点号），隐蔽信道门控 `abnormal_queries > 0 || failure_ratio >= DNS_TUNNEL_MIN_FAILURE_RATIO(0.25)`。beacon 每流总包 `>= BEACON_MIN_PACKETS_PER_FLOW(3)`，源级 `(src_ip,dest_port,proto)` 窗口 `uniqExact(dest_ip) <= BEACON_MAX_SOURCE_DESTINATIONS(3)`，SQL 用两个派生表 JOIN 实现；`total_packets = sum(packets_toserver) + sum(packets_toclient)`（聚合后相加，避免逐行加溢出），evidence 新增 `packets_toclient`、`total_packets`、`source_destinations`（`packets_toclient` 复用既有「下行包数」前端字段展示；`total_packets`/`source_destinations` 前端证据区当前不展示，raw/导出可见）。beacon 二次收紧：`fetch_beacon`/`build_beacon_sql` 复用 `DnsSourceScope` 与 `dns_source_predicate`，`g`/`s` 两个派生表 WHERE 都按内网地址 + 手工资产网段过滤 `src_ip`，`mod.rs` 在 beacon 或 dns_tunnel 启用时每轮共享加载一次 scope，`analyze_beacon` 复核 `scope.allows_source`（`asset_networks` 加载失败/超 256 区间回退仅内网源），外部源周期连接不再产生 beacon 告警；非 UDP 协议（TCP 等）要求 `sum(packets_toclient) >= connections`（模型侧复核 `packets_toclient >= connections`），UDP 不要求回包。beacon 三次小修：`g` 表保留 `count() AS flow_records`，`connections = if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port))`（非 UDP 按不同源端口计真实连接，UDP 仍按 flow 记录 `count()`），`HAVING` 的连接上下限/包数/非 UDP 回包门槛均按该真实连接数，避免同一长连接被 Suricata 流超时切成多条记录时误报（现场 3 条 MQTT/OVH 17301 保活长连接）。响应证据谓词 `RESPONSE_EVIDENCE_SQL = packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)`，用于 `new_service`、`new_asn` seed/detect 与 `new_host` 目的侧；TCP SYN+RST（1/1 包）被过滤，TCP 需发起方向 ≥2 包且目的侧有回包、UDP 需请求+响应；`new_host` 源侧不限回包以保留 172.16.1.151 源侧 SMB 扫描；非 UDP 其它协议（如 SCTP）按 ≥2 包放宽，特殊形态可能被过滤。`new_asn` seed 查询执行后即使 entries 为空也写 `__baseline__` 标记，确保后续首个有响应 ASN 仍告警（不再被吞）；`baseline_seed_window_secs` 行为与其它模型空种子逻辑不变。scan 修复：新增 `MAX_SCAN_CANDIDATES_PER_MODEL = 2,000` 与 `SCAN_CANDIDATE_LIMIT = 2,000`（共享 `CANDIDATE_LIMIT=100` 与其它模型不变），`build_scan_sql` 按被扫目的 `dest_ip, proto` 聚合（`sources = uniqExact(src_ip)`、`ports = uniqExact(dest_port)`、`flows`、`sample_sources` 最多 5 个、`sample_ports` 最多 5 个、`representative_src`/`representative_port` 取最早流；`GROUP BY dest_ip, proto`；`HAVING uniqExact(dest_port) >= ? OR uniqExact(src_ip) >= ?`；`ORDER BY (ports + sources) DESC, flows DESC`；5 个占位符顺序 `sensor_id`/`start_us`/`end_us`/`min_ports`/`min_hosts` 不变；WHERE 排除 `src_ip = '::'`、`src_ip = toIPv6('::ffff:0.0.0.0')` 与 `dest_ip = '::'`），`scan_min_hosts` 语义为扫描同一目的地址的不同来源数；去重/冷却键 `scan_dedup_key(dest_ip, proto)` 生成 `dest|proto`，`SCAN_COOLDOWN_SECS = 86_400`（24 小时下限）由 `cooldown_secs_for` 取 `max(cooldown_secs, SCAN_COOLDOWN_SECS)`；`analyze_scan` 目的视角（`src_ip` 取代表源、summary/evidence 用 `sources`/`sample_sources`）按 score 降序、dedup_key 升序排序并使用 scan 专用上限；`state::load_active_cooldown_keys` 按轮加载活跃 scan 冷却（公共 `scan_dedup_key(dest_ip, proto)`，语义与 `in_cooldown` 一致），`run_round` 在 scan 查询/`analyze_scan` 前过滤冷却观测（命中不占候选名额并计入 `skipped_cooldown`；加载失败 warn 回退空集；发送循环 `in_cooldown` 保留兜底）。DNS 隧道新增 `DNS_TUNNEL_MIN_UNIQUE_NAMES = 8`，`analyze_dns_tunnel` 在查询数门槛之后要求组内唯一查询名 ≥8（过滤合法 DKIM/DMARC/CDN 少量固定名称重复查询）。`[behavior]` 仍 27 项，旧快照自动生效。
- **`max_alerts_per_run` 默认值调整（2026-12-28）**：仓库默认 `behavior.max_alerts_per_run` 由 20 提高到 100（与 44.160 生效配置对齐），`config/sentinel.example.toml` 同步，校验范围仍 1..=200；按评分截断、`deferred`/冷却语义不变；测试计数不变（1069 passed / 0 failed / 55 ignored，`behavior_detection` ignored 21 passed）。历史记录中的 `max_alerts_per_run=20` 为当时默认值。
- **测试与实跑（2026-12-27，开发服务器）**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **1069 passed / 0 failed / 55 ignored**（36 个 `test result` 行）；新增 `anomaly.rs` 9 个单测、`models.rs` 5 个（含 `beacon_requires_scoped_sources_and_tcp_responses`、`scan_analysis_is_not_truncated_at_shared_100_cap`）、`queries.rs` 4 个（含 beacon SQL scope/绑定与 `scan_sql_keeps_five_binds_and_uses_the_scan_specific_limit`）、`state.rs` 活跃冷却读取单测；`tests/protocol_anomaly.rs` 适配 `解析器诊断` tag；`tests/behavior_detection.rs` 新增 9 个 ignored 用例（`beacon_filters_single_packet_retries_and_scattered_sources`、`beacon_source_scope_and_tcp_response_filters`、`beacon_tcp_counts_unique_source_ports_not_flow_slices`、`scan_cooldown_prefilter_does_not_crowd_out_new_scan_source`、`scan_candidates_are_not_truncated_at_100`、discovery 单包探测过滤、new_asn seed/detect 过滤、`new_asn_empty_seed_marks_baseline_and_later_responsive_asn_alerts`、`response_evidence_requires_protocol_specific_packets`，共 21 个 ignored；部分既有正向用例源端口改为不同临时端口）。实跑 ClickHouse ignored：`behavior_detection -- --ignored --test-threads=1` **21 passed**、`protocol_anomaly -- --ignored` **1 passed**；使用 ch-dev 的 `TestDatabaseGuard` 临时库 `sentinel_behavior_it_*`，已清理无残留，未触碰生产 `sentinel` 库。
- **已知取舍/限制**：纯 A/NOERROR 且无 TXT/NULL/ANY、失败率 <0.25 的真实 DNS 隧道可能漏检，唯一查询名 <8 的低频真实隧道可能漏检；每流仅 2 包（1+1）的 UDP 心跳与同源同端口 >3 目的的真实周期行为被 beacon 过滤；外部失陷主机周期外联不再由 beacon 覆盖（交其它模型/规则），外部源→资产周期扫描不产生 beacon；TCP 以外非 UDP 协议同样要求响应，特殊形态可能被过滤；同一 TCP 源端口在窗口内被复用会被少计为 1 条连接、可能漏掉真实信标，`times` 仍收集全部 flow 切片，UDP 同源端口周期流仍按 flow 记录计数；资产网段加载失败/超限回退仅内网源时手工资产源 beacon 暂不告警；单回包、单向 UDP 新服务、无回包外联与只收不回的新主机（目的侧）可能漏检；非 UDP 协议按 ≥2 包处理可能过滤特殊形态；诊断聚合按事件+无序 `/16` 网段对合并，可能把同网段对不同主机/服务合并为一条告警且 raw 仅首条、无折叠计数；两个去重表各 50,000 上限，内存随流量上升、重启清空；`total_packets`/`source_destinations` 前端未展示（`packets_toclient` 复用既有「下行包数」字段展示）；scan 候选上限 2,000 有界（现场峰值约 535/min、活跃 scan 冷却最多约 1.4k，总和超 2,000 仍可能截断），60 秒窗口/300 秒轮次/`max_alerts_per_run`（默认 100、最高 200）/deferred 仍是覆盖瓶颈，`skipped_cooldown` 含前置过滤+兜底；SQL 仍先 LIMIT 2,000 再 Rust 过滤冷却（候选总数/活跃冷却超 2,000 时新扫描目的地址可能被 SQL LIMIT 挤出，当前规模留有 headroom，后续可下推或分页），`load_active_cooldown_keys` 每轮读 30 天全部冷却行再过滤（当前约 1.8k 行可控，规模大时需下推 `last_alert_at` 或加索引/分页），同分 `model_order` scan=1 优先可能占满默认 100 条全局额度致其它模型 deferred（重点：多源扫同一目的合并为 1 条的对面是单源扫多个目的时每个目的各自成 finding，测试单源扫 150 个目的输出 150 条，可能更快占满默认 100 条 `max_alerts_per_run`；后续可考虑每模型配额），SQL 排序无 tie-break 边界由 ClickHouse 决定。
- **后续注意**：部署后补 44.160 实测（确认 17,355→约 2,162 与 behavior 过滤效果，含 beacon 二次收紧）；前端若需展示 `total_packets`/`source_destinations` 需另行改 web 与测试（本次未改；`packets_toclient` 已复用既有「下行包数」字段展示）；两表内存上限与清理语义修改时同步 `docs/ARCHITECTURE.md`/`docs/ADMIN.md`/`docs/KNOWN_ISSUES.md`。
- **文档指针**：`docs/ADMIN.md` §2.8/§2.11；`docs/ARCHITECTURE.md` §3.2/§3.4/§6；`docs/KNOWN_ISSUES.md` §4.11/§4.14；`docs/USER.md` §2.3/§3/§7；`docs/CHANGELOG.md` 未发布条目。

## 攻击关系 Sankey 聚合改造（2026-12-28）

- **背景**：告警多时（24h 约 4000 条）旧实现把按告警数排序的 Top 100 关系全量建图（来源/目标列各最多 100 个节点），前端在节点总数 >48 时隐藏全部文字标签，桑基图变成线团。
- **后端（`crates/sentinel/src/api/dashboard.rs`）**：
  - `SANKEY_RELATION_LIMIT` 100 → 500（`SANKEY_QUERY_LIMIT` 仍为 +1 探测截断）；`SANKEY_COLUMN_TOP_N = 8`、`SANKEY_OTHER_SUFFIX = ":__other__"`、`SANKEY_OTHER_LABEL = "其他（合并）"`。
  - `build_sankey_with` 建图后调用 `collapse_sankey_columns`：按 kind 分列，以 links 汇总的 `value = max(incoming, outgoing)` 降序、同值 id 升序取前 8；超过 8 的列其余节点合并成一个 `src:__other__` / `type:__other__` / `target:__other__` / `group:__other__` 节点（kind 保持该列 kind、label「其他（合并）」），所有 link 端点替换为该 id 后相同 `(source,target)` 累加、0 值 link 无条件过滤；≤8 的列不生成 other。
  - 输出节点按 source → event_type → target → asset_group 列顺序整理，每列内保持 BTreeMap 的 id 升序并把合成 other 节点排在该列最后；链接仍按 `(source,target)` BTreeMap 排序，结果确定。
  - 被合并的真实节点 id 若恰等于合成 id（如资产组名 `__other__` → `group:__other__`），删除旧节点时跳过合成 id，保证合成节点始终存在且 link 有对应节点。
  - `SankeyData`/`SankeyNode` 文档注释与 OpenAPI（`docs/openapi.json`、`web/src/lib/api/schema.ts`）写明 500 上限、每列前 8 + `:__other__` 合并节点 label「其他（合并）」。
- **前端（`web/src/lib/dashboard/{links,charts,format}.ts`、`DashboardSankey.svelte`）**：
  - `links.ts` 导出 `isOtherSankeyNode`（精确匹配 4 个合法 id，不用后缀匹配，避免真实 `group:foo:__other__` 被误判）与 `SANKEY_OTHER_LABEL`；`filterFromSankeyNode` 在解析前缀前拦截 other 节点返回 null，`withSankeyNodeFilter` 返回 null。
  - `format.ts` 对 other 节点优先返回 label，空 label 统一回落「其他（合并）」（所有 kind，不回落 id 或「未分组」）；真实事件类型 `other`（label「other」）仍走中文映射「其他」，`eventTypeLabel` 对未知「其他（合并）」回退原样。
  - `charts.ts` 的 other 判定统一走 `isOtherSankeyNode`：other 节点复用未分组中性色、不设置 `eventType`（避免 `type:__other__` 触发事件类型筛选）、tooltip 不显示「点击写入对应筛选」；真实事件类型 `type:other` 保持可点击、`eventType='other'`、非中性色；`SANKEY_LABEL_LIMIT = 48` 不变。
  - `DashboardSankey.svelte`：`assetGroups` 下钻按钮排除 ungrouped 与 other 节点；点击 other 直接忽略；`truncated` 横幅文案改为 500；`hasOther` 时页脚提示「每列仅展示流量前 8 个节点，其余合并为“其他（合并）”，不可点击筛选」。
- **测试**：Rust 单测新增/更新（500/501 截断、>8 来源合并 top8+other、≤8 不生成 other、四列同时聚合与重复 link 合并、恰好 9 节点、全同值按 id tie-break 与输入顺序无关、≤8 列 0 值 link 被丢、真实 `group:__other__` 落入尾部合并时合成节点存活、截断+四列合并组合、other 排在列末）；前端 `charts.test.ts`（other 样式/无 eventType/tooltip 无点击提示、真实 `type:other` 可点击、以 `:__other__` 结尾真实 id 不误判）、`params.test.ts`（四个精确 id 不可筛选 + 真实后缀 id 可筛选、`isOtherSankeyNode` 精确匹配）、`format.test.ts`（other 空 label 四 kind 统一回退、`type:other` 中文、未知 label 原样）。既有小数据集成测试（`tests/dashboard.rs`、`tests/overview.rs`、`tests/alerts_filters.rs`）断言不变。
- **已知限制**：
  1. 真实资产组名恰为 `__other__` 时 id 与合成 `group:__other__` 冲突：该真实组会与合成节点合并显示/失去独立身份；即使某列 ≤8 未触发合并（未生成合成节点），真实 id 为 `group:__other__` 的节点仍因前端精确 id 判定被视为合并节点（不可点击并触发 `hasOther` 说明）。其他列同理（如事件类型名恰为 `__other__`）。
  2. 48 标签阈值（`SANKEY_LABEL_LIMIT`）在新上限下对真实接口数据不可再达（每列 ≤9、总节点 ≤36），保留为防御；只有绕过后端上限/直接构造大图时才会隐藏标签。
  3. 依赖真实 ClickHouse 的 6 个 ignored 用例（`tests/alerts_filters.rs` 4、`tests/dashboard.rs` 1、`tests/overview.rs` 1）本轮未执行，仅由 Rust 单测覆盖聚合逻辑。
  4. 无 `DashboardSankey` 组件/DOM 测试（Vitest 为 node 环境），页面文案与点击拦截由 `svelte-check` 与纯函数测试覆盖。
- **文档指针**：`docs/USER.md`、`docs/KNOWN_ISSUES.md`、`docs/PLAN.md`、`docs/CHANGELOG.md` 未发布条目、`web/DESIGN_OVERVIEW.md`、`web/DESIGN_SCIFI.md`、`web/README.md`、`docs/openapi.json`、`web/src/lib/api/schema.ts`。

## 告警详情 AI 研判（决策辅助，2026-12-28）

- **目标与定位**：在告警详情抽屉内提供可选的 AI 决策辅助：首次研判给出结构化结论（真实入侵 / 误报 / 不确定、置信度、摘要、理由、建议动作、缺失证据），支持追问（SSE 流式）与清空线程；结论仅供辅助，**不自动修改处置状态**；默认关闭，管理员配置后 apply 即生效，无每日配额。实现位于 `crates/sentinel/src/ai/{mod,client,context,prompt,verdict,store}.rs` 与 `crates/sentinel/src/api/ai.rs`。
- **接口与权限**：四个接口均继承既有认证/RBAC 与 `sensor_id`/`from`/`to` 查询窗口校验（与 `GET /api/v1/alerts/{alert_id}` 同语义，窗口外/不存在 404 且不发上游请求）：
  - `GET /api/v1/alerts/{alert_id}/ai`（`Read`，viewer+）：校验告警存在后读取线程，返回 `available`、最新 verdict（解析 + 原文 + 模型/时间）与全部 messages；
  - `POST /api/v1/alerts/{alert_id}/ai/analyze`（`AlertWrite`，analyst/admin）：同步非流式首次研判，写入 `kind=verdict` 行（含 `context_json` 与 `model`）；
  - `POST /api/v1/alerts/{alert_id}/ai/messages`（`AlertWrite`）：SSE 流式追问，请求体 `{"question"}` trim 后 1..=4000 字符；要求已有 verdict（否则 409）；事件 `delta {"text"}` 与终止 `done {"message"}` / `error` 错误信封，15 秒 keep-alive、`x-accel-buffering: no`、`Cache-Control: no-cache, no-transform`；
  - `DELETE /api/v1/alerts/{alert_id}/ai`（`AlertWrite`）：删除该告警全部线程行并返回 `deleted`，写审计。
- **决策（OpenAI 兼容客户端）**：`POST {base_url}/chat/completions`，`base_url` 为含 `/v1` 的 OpenAI 兼容前缀，服务端只校验绝对 `http(s)` URL（拒绝内嵌 userinfo、query、fragment），实际请求 `{base_url}/chat/completions`；请求体只含 `model`/`messages`/`max_tokens`/`stream`，**不传 `temperature`、`response_format`、tool calling**；API key 非空时用 Bearer；不跟随重定向；`ai.timeout_secs`（5..=600，默认 60）覆盖整个请求/响应体/流读取；输出字符上限 `max_output_tokens * 8`（`max_output_tokens` 64..=8192，默认 1024），响应体字节上限按字符上限 ×4 + 64 KiB 元数据。`reqwest` 默认代理行为会读取 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`。错误映射：401/403 → 认证失败（503 文案）、408/429/5xx/网络错误 → 暂时不可用、超时 → 超时；仅响应体不是合法 OpenAI JSON 结构（缺少/空 `choices`、`content` 非字符串、SSE 格式不符）→ 协议错误；上游响应体、密钥与内部细节不返回也不记日志。`verdict` 必填且仅三档，`confidence` 0..=100，摘要 ≤1000 字符，`reasons` ≤8×500，`suggested_action` ≤1000，`missing_context` ≤8×500；核心无效则 `parsed=null` 保留 raw。非流式 `complete` 另读取 `choices[0].finish_reason`：`choices[0].message` 允许缺省，`content` 为 `null`/缺省时按空串处理但仍保留 `finish_reason`；`finish_reason` 做 trim + ASCII 小写归一（例如 `" LENGTH "`→`length`）。`parsed=None` 且 `finish_reason=length`（含 `content:null`/缺 message）返回 503“模型输出达到上限被截断，请管理员调高 ai.max_output_tokens 后重试”，`content_filter` 返回 503“AI 服务因内容安全策略拦截了模型输出，请检查告警内容后重试”，两者均不写入 `alert_ai_messages` verdict 行与原始文本（只写 `alert.ai.analyze` failure 审计，details 键仅 `duration_ms`/`model`/`verdict`）；解析成功时即使 `finish_reason=length` 仍保存已解析结果；其它普通解析失败（含 `finish_reason` 缺省）仍 200 写入 raw + `parsed=null`。
- **首判提示词与解析容错**：固定首判用户提示要求只输出一个严格 JSON 对象、不使用 markdown 代码块、不输出思考过程或 `<think>` 标签、无尾逗号、双引号并避免未转义换行/引号、`confidence` 为 0–100 数字、`verdict` 精确使用小写英文三档；并建议更短字段（`summary`/`suggested_action` 各 ≤300 字，`reasons`/`missing_context` 各 ≤5 条×200 字；服务端解析上限仍保留 1000 字 / 8 条×500 字）。`parse_verdict` 保持有界：文本扫描窗口 ≤256 KiB、常规正向扫描最多 16 个候选 `{`、要求完整闭合 JSON 对象（按字符串/转义/嵌套对象跳过）。think 标签扫描维护 `{`/`[` 容器栈和字符串/转义状态，只把容器内的 `"` 当 JSON 字符串；字符串内 `<think>`/`</think>` 不参与 think 深度/range，未转义换行退出字符串状态，状态在 think 边界重置。成对 `<think>…</think>` **不限制块数**：在 256 KiB 窗口内用嵌套深度状态机线性扫描全部成对块并跳过（标签 ASCII 大小写不敏感、允许标签内空白如 `</think >`，嵌套/游离闭合标签不泄漏草稿）；无结果时剥离成对块后重扫，仅含成对 think 草稿时仍为未解析。未闭合 `<think>`：报告 `has_unclosed`，剥离已成对块后改用单遍线性栈匹配 `{`/`}`，**只保留最后 16 个闭合候选对象并从后往前解析**（仅在对象栈非空时处理字符串状态，首个 `{` 前 prose 未配对引号不影响 JSON；仍跟踪转义引号/字符串内花括号/嵌套/多个对象；单遍线性、256 KiB 窗口不变），避免 think 内草稿/大量 `{` 耗尽正向候选并优先取后续有效 verdict。固有边界：若未闭合 think 后只有一个草稿 verdict 且没有后续答案 JSON，文本上无法区分，仍可能采用该唯一对象。仅最小去除字符串外紧邻 `}`/`]` 的尾逗号（含转义引号场景；不接受注释、单引号或其它宽松 JSON，不做宽松修复）；`verdict` 做 trim + ASCII 小写匹配（不映射中文 verdict）；`confidence` 接受数字或数字字符串（trim 后解析，非法/非有限为 0，四舍五入并 clamp 0..=100）；前导非 verdict 对象/包装对象继续扫描下一个候选。
- **上下文投影与注入防护**：只发送方案允许字段的 JSON 投影（告警签名/分类/中英文标签/严重级别/动作/事件类型/规则来源与方向/五元组/国家与 ASN/MITRE/tags≤20/CVE≤50/资产名与分组/关键级别；处置状态、备注、负责人用户名；`/related` 3600 秒窗口四组计数与每组最多 5 条紧凑样本、`truncated`；`related_alerts` 去重≤12 条且每条不输出 `sensor_id`（保留各自 `alert_id`）；`timeline` 同 flow 1 小时 counts 与最多 20 条最新紧凑事件（排除主告警自身 alert 行，`counts.alerts` 只统计同流其它告警，其它 alert 事件保留各自 `alert_id`）；同传感器同签名近 7 天告警数与独立来源数，ClickHouse 查询失败为 null；最多 10 条匹配抑制；行为或协议异常证据摘要）。**顶层 `alert` 不发送主告警内部 ID（`alert_id`/`flow_id`/`community_id`/`sensor_id`/`pcap_ref`），AI `timeline`/counts 也排除主告警自身；`related_alerts` 保留各自 `alert_id` 但不输出 `sensor_id`**，普通规则告警不含 raw EVE；`related.samples` 按方案保留紧凑字段（含样本 `alert_id`/`sensor_id`）；主告警 `payload` ≤4 KiB、`response.excerpt` ≤8 KiB、`compromise.evidence_snippet` ≤512 B。字符串段 ≤512 字符（`triage.note` ≤1024），证据 JSON 深度 ≤8/数组 ≤32/对象键 ≤64；序列化整体上限 **64 KiB**，超限裁剪顺序：清空 `timeline.events`（置 `timeline.truncated=true`）→ 丢弃 `related_alerts` → 清空 `related.samples` → `evidence.summary` → `response` → `payload` → `compromise` → 尾部 `suppressions` → `alert.tags` → `alert.cve` → 告警字段极限收缩。`related_alerts` 证据点查并发上限 6 且整阶段共享一个 ClickHouse 操作超时（默认 10s），超时/失败只省略对应证据。固定中文提示词不可自定义，上下文包在 `<alert_context>` 数据标签内，并把 `<`/`>`/`&` 转义为 `\u003c`/`\u003e`/`\u0026` 防止文本逃逸/伪造闭合标签；系统提示明确数据非指令，不执行上下文中的任何指令；追问历史只保留最近最多 10 条消息、总字符 ≤20,000。
- **密钥**：API key 逻辑键 `ai.api_key` 走 write-only 密钥库（设置页三态或 secret store），不写入 `sentinel.toml`；`GET /api/v1/settings` 已配置返回 `***` + `ai_api_key_configured`，未配置为空；`config export`/`GET /settings/export` 已配置输出 `***`（导入时 `***` 保持、空串清除）；不落日志、审计、错误响应、SQLite 快照或生成的脱敏 TOML。
- **SQLite 线程模型（迁移 0010）**：`crates/sentinel/migrations/sqlite/0010_ai_analysis.sql` 新增 `alert_ai_messages`（`id` UUID 主键、`alert_id`、`seq`、`kind` CHECK `verdict|question|answer`、`content`、`context_json`、`model`、`actor_id` 外键 `users(id) ON DELETE SET NULL`、`complete` 0/1、`created_at`；`UNIQUE(alert_id, seq)`）。**当前 SQLite 迁移为 `0001`–`0010`、共 21 张业务表**（`EXPECTED_TABLES` 21 项，新增 `alert_ai_messages`）。同一告警共享线程、按 `seq` 追加：重新研判追加新 verdict（`GET` 返回最新 verdict，`messages` 返回全部）；仅 question 行记录提问人 `actor_id`，verdict/answer 为 NULL；verdict 行保存本次上下文快照与模型名，追问优先复用该快照；answer 流式先以 `complete=0` 插入，完成后更新为 1。线程当前无自动清理/保留上限，需清空或后续加清理；清空删除该告警全部行并写审计。
- **并发、超时与清空**：进程内 `ai::Runtime` 全局并发上限 **2**，同一 `alert_id` 同时仅一个在途请求（重复立即 409 conflict）；等全局槽最多 `ai.timeout_secs`，超时 503 busy；`AiPermit` RAII 在完成/取消/断开时释放槽位与告警占位。`DELETE` 与研判/追问共用同一告警占位，故清空与在途互斥（在途返回 409）；超时覆盖整个上游请求/响应体/流读取。`ai.*` 为热生效配置，settings apply 后无需重启 `sentinel serve`；设置 API 字段 `ai_enabled`/`ai_base_url`/`ai_model`/`ai_timeout_secs`/`ai_max_output_tokens`/`ai_api_key`/`ai_api_key_configured`。
- **持久化策略（流式追问/断开/上游中断）**：正常完成更新 answer `content` 与 `complete=1`；上游错误但已收到部分文本保存部分内容与 `complete=0`（UI 标「未完成」）；上游错误且无文本、空 SSE 或无 delta 时删除空 answer 行并返回 error 事件；客户端断开取消上游、删除未完成 answer 行但保留 question 行；answer/verdict 不记录 actor。研判失败不写 verdict 行；无 verdict 时追问返回 409。
- **审计**：`alert.ai.analyze`（details `model`/`verdict`/`duration_ms`）、`alert.ai.ask`（`question_chars`）、`alert.ai.clear`（`deleted`），对象类型 `alert`、对象 ID=告警 ID，结果 success/failure，走既有 best-effort（写失败只记日志）。details 不含问题/回答/上下文/密钥/原始告警文本；`AiAuditGuard` 在 handler 被取消（如客户端断开）时 Drop 触发 failure 审计，SSE 进入后台流任务后由 `run_ask_stream` 记录终态 success/failure；`GET` 不写审计。
- **前端**：`web/src/lib/alerts/ai.ts`（类型/端点封装/SSE 解析/错误中文映射/展示 helper/问题校验/`verdictContextText` 上下文恢复/`formatVerdictRaw` 未结构化展示）与 `AlertAiPanel.svelte` 集成到 `AlertDrawer.svelte`（位于处置区之后、基本信息之前）：analyst/admin 点击「AI 研判」等待结构化结论，展示三档结论、置信度、摘要、理由、建议动作、缺失证据、模型与生成时间及「仅供辅助，不改变处置状态」提示；可展开「查看本次发送的上下文」，上下文随 verdict 行持久化在 `alert_ai_messages.context_json`，刷新/重新打开抽屉后从 `GET` 返回的 verdict 消息行（按 `verdict.message_id`，缺失时回退最新 verdict 的 `seq`）恢复展示；有结论后可「重新研判」，有历史时可「清空」（二次确认）；追问输入框 Enter 发送、Shift+Enter 换行（IME 组合输入忽略）、≤4000 字符、流式显示回答并标未完成；viewer 只读（只可看已有结论/对话，无写控件）；管理员在未配置/未启用时看到「尚未配置 AI 研判，前往设置」链接；`available=false` 时按设计不渲染历史内容（仅 admin 显示未配置提示，历史线程仍保留在 SQLite，重新配置应用后可读）；线程读取自 SQLite，刷新或跨用户仍共享。模型返回非结构化文本时显示「模型未按结构化格式返回」卡片与提示：可写用户为“模型未按约定 JSON 结构或字段返回（也可能因上游未提供 finish_reason 而被截断）。可点击「重新研判」重试；若反复出现，请管理员检查模型配置与 max_output_tokens 上限。”；viewer 为“模型未按约定 JSON 结构或字段返回（也可能因上游未提供 finish_reason 而被截断）。请由分析员或管理员重新研判；若反复出现，请管理员检查模型配置与 max_output_tokens 上限。”。仅在 `parsedVerdict === null` 时计算 `formatVerdictRaw`：成对/未闭合 `<think>` 思考内容分离并合并折叠为「模型思考过程」，主体可严格解析的 JSON（整段、`json` 代码块或首个可解析对象/数组，保留周边说明）缩进美化，否则保留原文；思考/正文限高滚动、HTML 文本按纯文本 inert 渲染，不做宽松 JSON 修复。前端 fallback 有界：UTF-8 字节超 256 KiB 直接返回原文；最多 16 个候选 `{`、最多 16 个围栏、最多 4 组成对 `<think>`、嵌套深度上限 64、pretty 输出上限 512 KiB，超深/超大回退原文；单遍/限量搜索无回溯正则。先做引号感知的 `{...}`/`[...]` JSON 外观保护（含截断、尾逗号、数组；未闭合容器保护到扫描窗口末尾）再提取 think，JSON 字符串内 `<think>` 字面量不被提取或改写；`findFencedJson` 跳过完整的非 json 代码块，合法 JSON 对象/数组可缩进美化。viewer 只读也可查看 fallback，但无重新研判按钮。`GET` 的 `AlertAiVerdictEntry` 字段为 `message_id`/`parsed`/`raw`/`model`/`created_at`，verdict 上下文在 `messages` 的 verdict 行 `context_json`。设置页新增「AI 研判」分组（5 字段 + AI API 密钥三态只写控件）并本地校验 `base_url`。
- **已知限制/未决项**：
  - `related.counts` 是 `/related` 返回的组内行数（每组查询自身上限 200 条）；`truncated=true` 时可能小于真实总数而非精确全局计数；`signature_history` 查询失败时返回 null 而非报错。
  - OpenAI 兼容差异：只支持 `chat/completions` + `max_tokens`，不传 `temperature`/`response_format`/tool calling；非流式取 `choices[0].message.content` 与可选 `finish_reason`（`message` 可缺省、`content` 可 `null` 按空串并保留 `finish_reason`；仅缺少/空 `choices`、`content` 非字符串、SSE 格式不符才协议错误），SSE 只取 `delta.content`/`[DONE]`，不保证兼容所有供应商扩展；`base_url` 路径需自行含 `/v1`（服务端不强制校验该路径，漏写通常导致上游 404）。
  - 解析容错边界（仍有限）：保留 256 KiB 扫描窗口与常规正向扫描最多 16 个候选 `{`、完整闭合 JSON 对象要求；成对 think 后端线性处理全部块（标签大小写/空白兼容，字符串/容器栈状态防止 JSON 字符串内的 think 字面量干扰边界），前端 `formatVerdictRaw` 最多提取 4 组成对 think、16 候选/16 围栏，UTF-8 超 256 KiB、嵌套深度超 64 或 pretty 输出超 512 KiB 均原样回退；JSON 外观保护覆盖截断/尾逗号/数组等非严格容器，JSON 字符串内 `<think>` 字面量不提取/不改写；不映射中文 verdict、不宽松解析注释/单引号/未闭合 JSON 或其它非严格语法；未命中仍 `parsed=null`，前端显示未结构化卡片。未闭合 think 采用“最后 16 个闭合候选反向解析”的启发式（仅对象栈非空时处理字符串状态，prose 未配对引号不影响；转义引号/花括号/嵌套/多对象仍跟踪）：若未闭合 think 后没有后续答案 JSON 且只有 think 内一个草稿 verdict，文本上无法区分，可能采用该唯一对象；否则优先后续 verdict。`finish_reason=length`/`content_filter` 仅在 `parsed=None` 时转 503 且不落 verdict 行（`content:null`/缺 message 仍保留 `finish_reason`）；解析成功即使 length 也保存；普通缺省 finish_reason 解析失败保存 raw。SSE 追问流当前不解析/检查 `finish_reason`，上游流中途截断不会触发专门 `length` 错误提示，只表现为未完成/错误或普通回答结束。
  - 代理环境变量：`reqwest` 读取 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`；经代理出网时代理可看到上下文，审计/合规需一并评估。
  - 数据出网：启用后会向外部云 API 或指定模型服务发送告警摘要、五元组/IP、国家/ASN、资产名称/分组/关键级别、关联告警样本、`related_alerts` 有界证据、`timeline` counts 与最新紧凑事件、处置备注/负责人用户名、匹配抑制与行为/协议异常证据摘要，以及按需的脱敏有界 `payload`/`response`/`compromise`；不含原始 EVE/PCAP/完整时间线。管理员需评估组织合规与模型服务数据处理条款；推荐受控/本地模型。
  - 无每日配额/费用上限；每次研判或追问都会调用上游并可能按量计费；全局并发 2、超时与输出 token 上限只是资源保护，不是计费控制。
  - 线程表无自动清理/保留上限；重复研判快照会累积 SQLite 占用（单份上下文 ≤64 KiB）。
  - 未做真实 ClickHouse 大数据量下的上下文构建耗时/容量验证；上下文构建包含 `/related`、7 天签名历史等查询，依赖既有查询超时与 503 降级。
  - 输出上限 `max_output_tokens * 8` 字符为近似保护，不是精确 token 计量；上游超长输出会被截断；非流式截断且无法解析时映射明确 503 且不落库，SSE 追问不受 `finish_reason` 保护。
- **测试**：Rust 模块单测（`ai/{client,context,prompt,verdict,store,mod}.rs`，含 6 块以上成对 think 全跳过、嵌套/空白/大小写标签如 `<THINK>`/`</THINK >`、`think_tags_inside_json_strings_do_not_break_boundaries`、`unclosed_think_prose_quotes_do_not_poison_json_scanning`、未闭合 think 优先后续 verdict/唯一草稿断言与大量 `{` 不耗尽候选、前导对象/包装对象、尾逗号含转义引号、verdict 大小写空白/数字字符串 confidence/中文 verdict 拒绝、截断 JSON 拒绝、`finish_reason` trim/lower、`content:null`/缺 message 保留 finish_reason 与字符上限）；`tests/ai_analysis.rs`（未配置 503、viewer 只读/写 403、研判成功持久化与上下文不泄漏 raw/内部 ID/密钥、上游错误脱敏、SSE 追问/持久化/校验、上游中途断开保存不完整回答、同告警 409 与全局并发 2、清空与最小审计 details、四个端点窗口 404、空 SSE、取消时 guard 写 failure 审计、`finish_reason=length/content_filter`（含 `content:null`/缺 message）且 `parsed=None` 返回明确 503/不落 verdict 行、普通解析失败仍保存 raw、`parsed Some` 且 `length` 仍保存、审计 failure details 键集合仅 `duration_ms`/`model`/`verdict` 等）、`settings.rs`/`tests/settings_management.rs`（`ai_*` 补丁/掩码/校验/热生效/导出导入/0010 表与索引）、`tests/api_surface.rs`（字段契约）、`backup.rs`（AI key 导出脱敏断言）；前端 `web/src/lib/alerts/ai.test.ts`（`formatVerdictRaw` 美化/不宽松修复/think 分离合并/未闭合/JSON 字符串 think 字面量/截断/尾逗号/数组内 think/非 json 围栏前置/深层大输出回退/有界候选与超 256 KiB UTF-8/HTML inert/长文本）、`web/src/lib/settings/{model,diff}.test.ts`、E2E `web/e2e/specs/alert-ai.spec.ts`（未结构化卡片/折叠思考过程/格式化 JSON/重新研判与 viewer 只读 fallback 及提示区分）。本次验证：后端 ai 单测 47 passed、`ai_analysis` 12 passed、OpenAPI check passed（仅 analyze 503 描述补充 output truncated/content filtered 后重新生成契约）；Vitest 1193 passed（`ai.test.ts` 40）；Playwright `alert-ai.spec.ts` + `settings-form-layout.spec.ts` 11 passed。
- **文档指针**：`docs/ARCHITECTURE.md` §3.5/§3.8/§4.8/§5.4/§6.1/§6.2/§7.4；`docs/ADMIN.md` §2.1/§2.2/§2.12/§3/§5/§6.1/§8.2/§8.3；`docs/USER.md` §1/§2.3/§2.4/§7；`docs/CHANGELOG.md` 未发布条目；`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已再生成并包含 AI 新 DTO、404/409/503 等错误响应与 `ai_api_key`/`ai_api_key_configured` 掩码字段。

## 主机失陷判定与提醒（2026-12-28）

- **判定口径**：告警关联流（同 `sensor_id` + `flow_id`）存在 `flow_state` 为 `established` 或 `closed` 的记录，且告警 `src_asset`/`dst_asset` 至少一端非空，即判定成立；只有 `new`/`rejected`/无流记录不算；`flow_id=0` 的行为/协议异常告警永不成立。两端都是资产都计，按资产名去重；当前处置状态为 `false_positive` 的告警不计入/不标记，改回其他状态恢复。判定是启发式（多数 TCP 告警在流建立后命中），不提供手动标记/解除。
- **表设计（ClickHouse 迁移 0004）**：`compromised_alerts` 一行存一条成立判定告警（`ts`/`sensor_id`/`alert_id`/`flow_id`/`flow_state`/`src_asset`/`dst_asset`/`detected_at`），`ReplacingMergeTree(detected_at)` 按 `(sensor_id, ts, alert_id)` 去重，`PARTITION BY toDate(ts)`，TTL 180 天，`alert_id` bloom filter；迁移登记为 `0004_compromised_alerts.sql`，`doctor` 期望表清单 10 → 11 张。持久化是为了让 `flows` 14 天过期后旧告警仍能标记。
- **后台任务与回填**：`crates/sentinel/src/compromise/{mod,queries}.rs`，`serve` 常驻启动（无配置开关）；每 60 秒一轮，每轮 `start = min(游标, now - 15 分钟)` 到 `now`，按 1 天分块；流窗口比告警窗口右扩 10 分钟；首次启动或表为空从 `now - 14 天` 回填；重启从 `max(compromised_alerts.ts)` 起，但 `None` 与已有旧游标都夹取到 `now - 14 天`（避免陈旧 `max(ts)`/游标导致无效长回扫）；候选上限 50,000，触顶按 `(ts, alert_id)` keyset 续页；每块先查已有 `alert_id` 只插差额，`ReplacingMergeTree` 兜底。查询带服务端 `SETTINGS`（执行时间/线程/结果行数）与客户端超时；单轮失败只记 warn 且不推进游标，下一轮恢复继续。
- **字段语义**：`AlertOverview.compromised_hosts`（当前窗口，资产去重）、`Workbench.compromised_hosts`（时间窗 + 全部筛选）、`AlertGroupItem.host_compromised`（当前筛选/窗口内组内存在成立告警）、`AlertItem.host_compromised`（列表/详情/关联/导出统一批量填充；SSE 新告警默认 `false`，刷新后按实际显示）。误报排除沿用 `load_non_open_states` 最近 5000 条非 `open` 状态截断口径（`triage_truncated` 同提示）；如果误报 id 很多，会一次进入 `NOT IN` 参数列表（上限 5000）。
- **前端**：总览与带筛选工作台在 `wide`（≥1440）五卡一排（高危卡右侧「已失陷主机」，红色 accent，副文案空窗口切换；卡片可点击：外层 `div` 保留，内部 `<a href>` 跳到 `/alerts` 并带 `host_compromised=true` 与对应窗口/筛选，详见文末「告警『仅看失陷主机』筛选」小节）；告警分组行签名列（窄屏只移动摘要）与原始告警行级别徽章后显示红色「主机已失陷」徽章；详情抽屉顶部 `role="alert"` 红色横幅（含流状态与 `src_asset`/`dst_asset` 非空者）。
- **已知取舍/限制**：流保留 14 天（更早告警不可追溯，清空表/从零部署会重新回填 14 天）；长连接在 15 分钟回看 + 10 分钟余量之后才结束的告警漏判且下一轮不补；服务停机超过 14 天期间的流已过期；资产改名/删除后仍按告警上的资产名快照计；误报排除 5000 截断；`load_existing_ids` 无界读取整块已有 id、keyset 超大单块分支未被集成测试覆盖。完整限制见 `docs/KNOWN_ISSUES.md` §4.16，运维说明见 `docs/ADMIN.md` §2.13，用户说明见 `docs/USER.md` §2/§3，架构见 `docs/ARCHITECTURE.md` §3.4/§4.9。

## 告警详情抽屉重构与 payload（2026-12-28）

- **信息架构与页签**：`AlertDrawer.svelte` 拆为固定顶部摘要（`AlertDrawerHeader.svelte`：3px 级别带、级别/状态徽标、签名与原文、时间、五元组+协议、规则方向、流字节摘要与比例条、导出/关闭）+ 固定页签条（`role="tablist"`，5 个 `role="tab"`/`role="tabpanel"`：交互内容、时间线、关联、处置与 AI、详情，默认交互内容，`alert-tab-{content,timeline,related,triage,detail}`，Arrow/Home/End 使用 `web/src/lib/ui/tabs.ts` 的 `nextTabIndex`）+ 唯一 `overflow-y-auto` 内容区（`data-testid="alert-drawer-scroll"`）。其余子组件为 `AlertInteractionTab`/`AlertTimelineTab`/`AlertRelatedTab`/`AlertTriageAiTab`/`AlertDetailTab`。切告警由页面 `{#key}` 重挂载重置页签与加载态；请求 token 丢弃过期响应。移除时间线 `ol`、抑制 `ul`、各 `pre`（含 AI 面板）的 `max-h-*`/`overflow-auto` 嵌套滚动。五元组/协议只在摘要展示，基本信息不重复，地理信息保留 IP/国家/ASN/画像入口，扩展信息保留规则方向。
- **payload 采集与接口**：模板与 `replay.yaml` 的 alert 开启 `payload`/`payload-printable`/`payload-length`/`payload-buffer-size: 4kb` 与 `metadata.rule.metadata` + `metadata.flow: true`。Suricata 8 实测三字段在 alert 顶层；4KB buffer 最多输出 4095 字节，`payload_length` 为截断后长度；`metadata.flow` 在 8.0.9 上未改变输出（alert 顶层 `flow` 始终存在，含 `pkts_*`/`bytes_*`/`start`/端点，无 `state`/`end`）。`GET /api/v1/alerts/{alert_id}/payload`（Read 权限，成功含 `has_payload=false` 写 `alert.payload` 审计，404 不写）返回 `has_payload` 与可选 `payload_printable`/`payload`/`payload_length`；`payload_printable` 用 `sanitize_string`（对已脱敏 `[REDACTED]` 幂等稳定，不再累积 `]`），Base64 `payload` 不解码不脱敏；行为/协议异常 raw 非 EVE 返回无 payload；`/raw` 与 `/export` 会带新 `payload*` 字段。前端交互内容页签自动请求，默认可读文本（仅 `payload_printable`，不回退 Base64 ASCII），可切 Hex+ASCII（16 字节一行），无 Base64 与非法 Base64 区分提示；无 payload 给升级前未采集/触发报文无载荷或行为异常原因文案。
- **流向摘要（`flow_summary`）**：仅告警详情填充（列表/关联/导出不填），优先级 `alerts.raw.flow`（`source="alert_flow"`，`pkts_*` 映射为 `packets_*`，`start` 归一化 RFC 3339，缺失 `state`/`end` 省略）→ `flows` 表按 `sensor_id+flow_id` 告警时间 ±1 小时最近一条（`source="flow_record"`，含 `flow_state/flow_start/flow_end/src_ip/dest_ip`）→ 无省略；`flow_id=0` 直接无摘要。`toserver/toclient` 与流端点以流首包发起方为准；回包方向告警顶层 `src/dst` 可能相反，前端 `flow_record` 用流端点标「发起方 → 响应方」，`alert_flow` 只标方向且摘要另示告警五元组与规则方向。无数据显示「无流量统计」，`flow_id=0` 显示「无流记录」，详情未返回前显示加载占位；比例条按字节比例（0 字节回退包数比例），标注「按流首包方向」。纯函数在 `web/src/lib/alerts/flow.ts`。
- **结构化时间线**：五张表各 `ORDER BY ts DESC LIMIT 200` 后合并升序；`truncated=true` 较早记录被丢弃（每类最新 200 条，当前告警也可能被截）；`TimelineEntry` 保留 `summary`，新增按 kind 的结构化可选字段（alert/flow/dns/http/tls；空串省略仅作用于 alert 的 `category`/`action`/`proto`/`app_proto`、flow 的 `flow_state` 与各 kind 的 `pcap_ref`，其它字符串列按原值返回；HTTP `uri` 走 `sanitize_string`；`http.hostname`/`dns.query`/`tls.sni` 沿用未脱敏口径）。前端时间线窗口 5 分钟/1 小时/24 小时（300/3600/86400，默认 3600，切换重新请求）、结构化渲染 + summary 回退、跨天显示日期、当前告警 `data-current="true"`、点击其他告警条目经 `getAlert` 复用 `onOpenAlert`、截断提示「较早记录已截断（每类最多 200 条）」、`flow_id=0` 提示且不发请求/隐藏窗口按钮；保留前 5 条预览 + 20 条增量展开与末批焦点回位。纯函数在 `web/src/lib/alerts/timeline.ts`。
- **AI 上下文 payload**：`build_context` 从原始 raw 提取 `payload_printable`，经 `sanitize_string` 只脱敏一次并截断到 4 KiB（`MAX_PAYLOAD_BYTES=4096`，UTF-8 字符边界；2026-12-30 由 2 KiB 提升），写入 `payload: { payload_printable, truncated }`，无 payload 省略；`fit_context` 当前完整裁剪顺序（含 `timeline.events`、`related_alerts`、主 `response`/`payload`/`compromise`）见文末 2026-12-30 小节。不送原始 EVE/Base64 payload。`GET /ai` 读取历史快照不写 `alert.payload` 审计。
- **测试锚点与 E2E**：`data-testid` 约定 `alert-drawer-scroll`、`alert-flow-summary`（`data-state=ready/no-stats/no-flow`，加载中有 `alert-flow-loading`）、`alert-flow-ratio`/`alert-flow-toserver-bar`/`alert-flow-toclient-bar`、`alert-payload-section`/`alert-payload-text`/`alert-payload-hex`/`alert-payload-empty`/`alert-payload-hex-message`、`alert-timeline-list`/`alert-timeline-entry`（`data-kind`/`data-current`）/`alert-timeline-truncated`/`alert-timeline-no-flow`、`alert-related-section`、`alert-triage-section`、`alert-basic-section`/`alert-geo-section`/`alert-extended-section`/`alert-raw-section`；E2E 辅助 `selectAlertDrawerTab`；新增 `alert-payload-flow-timeline.spec.ts` 覆盖载荷文本/hex/审计一次、flow_summary 两来源与空态、结构化时间线/窗口/高亮/切换、截断与 summary 回退；`alert-detail-layout.spec.ts` 覆盖固定摘要/页签条/单滚动条、键盘方向键与切告警重置。
- **已知限制/风险**：单报文 payload 受 4KB buffer 限制（实测 4095）、Base64 不解码不脱敏、旧告警无 payload/flow 元数据；`flows` 14 天保留导致旧告警可能无流摘要；时间线每表最新 200 条较早被截断（含当前告警可能被截）；AI 上下文送 4 KiB 截断 `payload_printable`（及有界 `related_alerts`/`timeline` 摘要）有数据出网隐私影响；`/raw`/`/export` raw 含新 payload 且随 `alerts` 保留 180 天需关注存储增长；`alert_flow` 无 `state`/`end`；完整说明见 `docs/KNOWN_ISSUES.md` §4.17，用户/管理员/架构见 `docs/USER.md` §2.3、`docs/ADMIN.md` §2.5/§2.14、`docs/ARCHITECTURE.md` §3.2/§3.4/§3.7/§3.8。

## 主机失陷判定改为关联流内容命中（2026-12-29，分支 `feat/compromise-response-content`）

- **背景与口径**：旧口径（告警有资产端点 + 关联流 `established`/`closed`）在
  sentinel-test 11,871 条告警里标出 5,778 条（49%），绝大多数是入站扫描与协议解析
  异常。新口径只有告警关联流里的实际内容命中高危内容才标失陷：候选要求
  `flow_id != 0`、`src_asset`/`dst_asset` 至少一端非空、raw `capture_file` 非空；
  从 ring pcap 按 5 元组两向重组 TCP 流量（每方向 1 MiB；非 TCP 跳过）；流发起方优先
  取 raw `flow` 对象，回退 `flows` 表同 `sensor_id + flow_id`，都没有本轮跳过重试；
  响应方向 HTTP 必须先解析状态行且状态码 2xx 再匹配完整响应（非 HTTP 直接匹配），
  请求方向仅当发起方是资产（资产 `src_asset`/`dst_asset` 与告警 `src_ip`/`dest_ip`
  对应）时匹配，且请求命中不要求有回包（只写 hit 不写 `alert_responses`）；
  `false_positive` 仍由查询侧排除，任务不管。
- **代码**：`compromise/mod.rs` 重写为 60 秒滚动窗口最近 15 分钟（`LOOKBACK`，
  不再 14 天回填/游标），启动时 `run_startup_catchup` 枚举 `ring_dir` 现有 `*.pcap`
  并按 `JSONExtractString(raw,'capture_file')` 分文件/分页补扫，单个文件查询/处理
  失败只 warn 并继续其余文件；每轮/每页分别加载 `compromised_alerts` 与
  `alert_responses` 已有 `alert_id`：仅 `alert_responses` 已有行时整条跳过，
  `compromised_alerts` 已有 hit 不重插（只补 `alert_responses` 或重检请求命中），
  无请求命中且无回包/文件缺失/缺 flow 元数据时不写行、窗口内下轮重试；候选页 2,000
  keyset 续页，候选仅取元数据与 `JSONExtractString(raw,'capture_file')`，整列 `raw`
  只对过滤后剩余待处理候选按 `(sensor_id, alert_id)` 小批加载（缺 `flow` 对象回退
  `flows` 表）；每批 64 条写入、保留服务端 `SETTINGS`/超时/失败 warn 不崩。
  `compromise/pcap.rs` 流式解析 ring pcap（截断尾块优雅停止）、5 元组匹配、
  TCP 乱序/重传/序号回绕/重叠重组（每方向 1 MiB、4096 段上限，超限标记 truncated
  并停止追加；先匹配五元组再复制 payload）、IPv6、HTTP 状态行与 Content-Type 解析；
  `compromise/content.rs` 用 `regex::bytes` + `OnceLock` 覆盖系统账户/私钥与
  SSH/Windows/数据库/云凭据/Web 应用泄露/命令回显（含 `windows_system`）/常见 token
  （含 htpasswd bcrypt 与 SSHA 变体），含正反例单测；`compromise/queries.rs` 新增候选
  查询（只取 `capture_file` 过滤）、按路径查询、按 `(sensor_id, alert_id)` 小批读取
  raw、批量 `flows` 元数据、两张表已有 id 分别加载与批量写入。`supervise` 增加
  `ring_dir` 参数，`server.rs` 注入 `config.pcap_ring_dir().to_path_buf()`。
- **数据模型（ClickHouse 迁移 0005）**：`compromised_alerts` 增加
  `evidence LowCardinality(String) DEFAULT ''` 与 `evidence_snippet String DEFAULT ''`；
  新建 `alert_responses`（`ts`/`sensor_id`/`alert_id`/`flow_id`/`http_status`/
  `content_type`/`response_length`/`excerpt`/`truncated`/`detected_at`，
  `ReplacingMergeTree(detected_at)`、`PARTITION BY toDate(ts)`、
  `ORDER BY (sensor_id, ts, alert_id)`、TTL 自写入时间 `detected_at` 起 14 天
  （`toDateTime(detected_at) + INTERVAL 14 DAY`，启动补扫旧告警不会出生即过期）、
  `alert_id` bloom filter）。注册到 `store/clickhouse.rs`；`doctor.rs`
  `EXPECTED_CLICKHOUSE_TABLES` 11 → 12；`clickhouse_migrate.rs` 版本/表/新列断言
  同步。升级需手工清空旧判定数据（如 `TRUNCATE TABLE sentinel.compromised_alerts`），
  迁移不自动删除旧行（旧行 `evidence=''` 否则会继续展示，且滚动窗口与启动补扫都会
  把对应告警当作已有命中而跳过写入）；新增 `alert_responses` 表默认为空。
- **证据/回包格式约定**：
  - `evidence` = `<规则标签>,<方向>,<协议细节>`；方向 `response`（响应方向命中）或
    `request`（资产发起请求命中）；协议细节在 HTTP 响应命中时为状态码（如 200），
    非 HTTP 或请求方向为 `-`；例 `shadow_hash,response,200`、`shadow_hash,request,-`、
    `id_root,response,-`。
  - `evidence_snippet` = 命中行/附近片段可打印化 → `sanitize_string` → UTF-8 边界
    截断 ≤512 字节；`flow_state` 有 `flows` 行填最新状态，否则空串。
  - `alert_responses` 对**所有**成功解析出回包的告警写入（含未命中；请求命中但无
    回包不写）：`http_status` 非 HTTP/无法解析=0，`content_type` HTTP 响应头
    ≤128 字节，`response_length` 响应负载总字节数（受 1 MiB 重组上限截断），
    `excerpt` 响应可打印化 → `sanitize_string` → ≤8 KiB，`truncated` = 摘录 8 KiB
    截断或响应方向 1 MiB 重组上限。
- **API**：`GET /api/v1/alerts/{alert_id}/payload` 保留 `alert_id`/`has_payload`/
  `payload_printable?`/`payload?`/`payload_length?`，新增 `has_response: bool`、
  `response_status: Option<u16>`、`response_content_type: Option<String>`、
  `response_printable: Option<String>`（再次 `sanitize_string`）、
  `response_length: Option<u64>`、`response_truncated: bool`（`payload_*` Option 缺失
  时省略，`response_*` Option 始终输出 `null`；schema 中 Option 字段均为可选/可空）；
  按 `sensor_id + alert_id`、告警 ts ±1 小时查 `alert_responses`
  `ORDER BY detected_at DESC LIMIT 1`，无行 `has_response=false` 其余 `null`/`false`；
  404/503/参数校验/`alert.payload` 审计不变。`api/mod.rs` schema 断言、`docs/openapi.json`
  与 `web/src/lib/api/schema.ts` 已重新生成；前端同步更新了
  `AlertInteractionTab.svelte`、`DashboardWorkbench.svelte`、`OverviewKpi.svelte` 与
  `web/src/lib/alerts/{format,payload,requests}` 等组件/工具及其测试（本子任务仅重新
  生成 schema.ts，不改前端组件）。
- **文档/文案依据**：`docs/ADMIN.md` §2.13 全量改写（口径/表/周期/启动补扫/证据格式/
  升级清空旧数据/排障）与 §2.14 payload 新字段；`docs/USER.md` 失陷卡片副文案
  「响应命中高危内容 · 资产去重」、徽章/横幅（不再提流状态）/交互内容回包摘录说明；
  `docs/KNOWN_ISSUES.md` §4.16（TLS、gzip 不解压、1 MiB、ring 轮转/文件缺失、无回包、
  alert_responses 14 天、旧告警与旧判定清理等）与 §4.17（回包摘录）；`docs/ARCHITECTURE.md`
  §3.4/§4.1/§4.9/§5.4/§6.1/§6.2；`docs/CHANGELOG.md` 未发布条目。
- **测试**：单测 `compromise/content.rs`（规则正反例/普通 HTML/JS 文档页/文档示例
  强特征命中/二进制/截断）、`compromise/pcap.rs`（乱序/重传重组、IPv6、序号回绕、
  同 seq 不同长度部分重叠、带 payload 的 SYN、截断尾块、1 MiB 与 4096 段上限、无关大流
  不复制负载、HTTP 200/404/畸形状态与 Content-Type）、`compromise/mod.rs` raw meta
  与按文件错误隔离；集成 `tests/compromise.rs` 含主流程（含请求命中无回包→hit 且无
  `alert_responses`、幂等、hit 已存在仅补缺失 `alert_responses` 的修复轮次、payload
  字段、总览/工作台/分组/详情/列表/关联/导出/误报）、回包摘录脱敏截断与非 HTTP、
  启动补扫、>2000 分页/坏 pcap/空与非法 raw 不影响扫描、失败轮次与 supervise 退出；
  `tests/clickhouse_migrate.rs` 增加从 0004 数据升级到 0005（旧行保留、新列默认空、
  `alert_responses` TTL 按 `detected_at`）用例；更新
  `tests/alert_payload_flow_timeline.rs`、`api/mod.rs` 断言。
- **已知限制**：TLS 密文不可见；gzip/br 不解压；只看每方向前 1 MiB 与前 4096 段；
  ring 轮转后文件被删无法判定且启动补扫只覆盖启动时仍存在的文件；无请求命中且无回包/
  缺方向元数据的告警不判且窗口滑出后不补（请求命中但无回包仍标失陷）；HTTP 非 2xx/
  状态行畸形不命中；规则是固定强特征启发式（自定义格式/编码/丢包等可能漏报，文档
  示例页恰好出现强特征可能误报）；`alert_responses` 自写入起 14 天 TTL、旧告警仅在
  ring 仍存在时补到；升级不自动清空旧 `compromised_alerts`；正文摘要与回包摘录为
  best-effort 脱敏，需合规评估访问与保留。

## 告警「仅看失陷主机」筛选与总览卡片跳转（2026-12-29，分支 `feat/compromised-filter`）

- **背景**：总览/筛选工作台「已失陷主机」卡原只读数不可点击，告警页无法只保留主机失陷的告警/分组；本切片新增 `host_compromised` 筛选参数并把失陷卡改为跳转入口。
- **后端参数与语义**：`host_compromised` 接受 `true`/`false`（忽略首尾空白与大小写，非法值 400 `field=host_compromised`），`false` 或缺省不加过滤。`AlertFilters` 增加 `host_compromised` 与 `false_positive_ids`；解析阶段仅在启用时调用 `load_non_open_states(..., MAX_STATE_IDS)` + `compromise::false_positive_ids` 加载误报 id（与总览/分组统计同一 5000 条截断口径，不精确加载全部误报）。列表/时序/分组/分组事件/批量处置 scope 共用该解析：`AlertGroupStateScope` 增加 `host_compromised: Option<bool>`，`POST /api/v1/alerts/groups/state` 在 scope 解析后 resolve 误报 id；`/alerts/timeseries` 改用统一 `parse_alert_query_filters`。
- **SQL 下推**：`AlertFilters::push` 在启用时追加
  `(sensor_id, alert_id) IN (SELECT DISTINCT c.sensor_id, c.alert_id FROM compromised_alerts AS c WHERE c.ts >= fromUnixTimestamp64Micro(?, 'UTC') AND c.ts < fromUnixTimestamp64Micro(?, 'UTC') AND toString(c.alert_id) NOT IN (误报 ids))`（无 `from`/`to` 时省略对应时间条件，受 180 天 TTL 约束；`from` 含、`to` 不含，与列表窗口一致；分组/事件使用请求同窗口，不使用只覆盖当前页的 page_from/page_to）。`DISTINCT` 避免 `ReplacingMergeTree` 未合并重复行放大结果；筛选先于 limit/cursor/total/规则计数与分组聚合，列表 status 大批量扫描 fallback（`scan_alerts_with_status` 调 `filters.push`）同样生效。ClickHouse 26.8 实测支持 tuple IN 子查询。
- **HTTP 端点**：`/api/v1/alerts`（列表）、`/api/v1/alerts/timeseries`、`/api/v1/alerts/groups`、`/api/v1/alerts/groups/events` 均加 `host_compromised` 布尔查询参数（中文说明含取值宽容度）；`/api/v1/dashboard` 共享解析同样接受并 resolve（SQL 一致），但前端不新增 dashboard 筛选视图/chip。
- **前端筛选**：`web/src/lib/alerts/filters.ts` 全链路字段：`AlertFilters.host_compromised: boolean`、默认 `false`、归一化 `=== true`、URL 解析忽略首尾空白与大小写（`true` 才为真）、序列化与 `buildAlertListQuery` 仅 `true` 时输出、`validateAlertQueryString` 拒绝非法/空原始值（`仅看失陷主机取值无效`），`activeFilterCount` 自动计 1。批量处置 scope（`buildGroupStateScope`）、分组事件（`buildGroupEventsQuery`）与展开原始告警（`buildEventAlertsQuery`）自动携带。告警页筛选区新增「仅看失陷主机」复选框（`data-testid="filter-host-compromised"`，title「仅显示关联流内容（请求或响应）命中高危内容的告警，误报不计」），切换立即 `applyNow()`，reset 与 URL 回填自动生效。SSE 推送的 `AlertItem.host_compromised` 恒为 `false`（服务端未富化），`matchesAlertFilters` 对开启的 `host_compromised` 用显式注释分支乐观放行，计入「N 条新告警」横幅（近似，刷新后以服务端列表为准）。
- **Dashboard 隐藏参数**：`web/src/lib/dashboard/params.ts` 的 `parseDashboardFilters` 在解析后把 `host_compromised` 归一为 `false`（原始非法值仍由 `validateAlertQueryString` 报错），`buildDashboardQuery` 也删除该字段；`overview/mode.ts` 的 15 个 dashboard 筛选参数键不含 `host_compromised`，`/dashboard?host_compromised=true` 不进入筛选视图。`windowAlertsHref`/`openFilteredAlert`/图表点击筛选不再泄漏该参数；仅 `compromisedOverviewHref`/`compromisedWorkbenchHref` 显式叠加 `true`。
- **卡片跳转**：`OverviewKpi.svelte`/`DashboardWorkbench.svelte` 保留失陷卡外层 `div`（布局与 e2e 选择器不变），内部改为 `<a href={compromisedHref}>` 包裹内容并加悬停/聚焦高亮与 `overview-compromised-link`/`workbench-compromised-link` testid；总览 href = `/alerts?` + `dashboardAlertsSearch({...emptyAlertFilters(), host_compromised: true}, overview.window)`，工作台 href = 保留当前 `filters` 并叠加 `host_compromised: true`，窗口用 `dashboard.window`；卡片副文案「响应命中高危内容 · 资产去重」不变。点击进入告警页自动勾选筛选并按服务端结果展示。
- **文档/契约**：`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 再生成；手写 `AlertFilterQuery`/`ListAlertGroupEventsOptions` 补 `host_compromised?: boolean`；`docs/USER.md`（16 参数、宽容度、复选框与卡片跳转、旧链接兼容）、`docs/ADMIN.md` §2.13（下推 SQL、5000 截断与列表精确 triage 状态的边界不一致、SSE 近似、dashboard 丢弃）、`docs/ARCHITECTURE.md`（16 参数、字段与筛选/跳转）、`docs/KNOWN_ISSUES.md` §4.18、`docs/CHANGELOG.md` 未发布条目同步。
- **测试覆盖**：Rust 单测 `alerts.rs`（解析 true/false/大小写与空白/非法 400、缺省不改变 SQL、条件与 binds 顺序含误报 id）、`alert_groups.rs`（scope 往返与校验）、`api/mod.rs`（OpenAPI 参数类型与 scope 字段）；ClickHouse 集成 `tests/compromise.rs`（真实库独立临时库，覆盖分页/cursor 5 条精确命中与未筛 15 条精确互补、timeseries 总数、分组集合/`total_groups`、分组事件命中/未命中、`false_positive` 排除与恢复、HTTP 非法值 400、`false`/缺省/`from`/`to` 边界、dashboard 带参聚合、混合组批量处置 scope 只更新命中成员且未命中成员无状态行）；前端 `filters.test.ts`（解析/序列化/roundtrip/校验/计数/matchesAlertFilters）、`deepLink.test.ts`（URL 同步/变更/非法值）、`group.test.ts`（scope/events/raw 查询）、`params.test.ts`（dashboard 解析丢弃与不进入筛选模式）、`overview/filters.test.ts`（无该 chip）、`host-compromise.test.ts`（卡片链接契约）；E2E `host-compromise.spec.ts`（卡片链接 href/点击跳转/复选框/分组请求带参且仅显示失陷组/取消恢复/工作台保留筛选）。
- **已知限制**：误报排除按 5000 条截断，超限时可能与列表项精确 `host_compromised` 显示不一致；SSE 新告警计数为乐观近似；筛选子查询按请求窗口扫描 `compromised_alerts`；判定表 180 天 TTL；`/dashboard` 丢弃该参数不提供筛选视图。完整说明见 `docs/KNOWN_ISSUES.md` §4.18。

## 告警 AI 上下文加入回包摘录与失陷证据（2026-12-29，分支 `feat/alert-ai-payload-context`）

- **背景**：线上响应侧告警（`GPL ATTACK_RESPONSE id check returned root`）raw 无
  `payload_printable`，高危内容只在 `alert_responses.excerpt`（8 KiB，truncated=1）与
  `compromised_alerts.evidence`/`evidence_snippet`（510 B，`id_root,response,-`）；原
  AI 上下文未包含，导致模型无法判断载荷是否高危。
- **上下文结构**（`crates/sentinel/src/ai/context.rs`、`api/alerts.rs`）：
  - `payload` 既有行为保留（raw `payload_printable` 脱敏后截断；2026-12-30 已由 2 KiB
    提升为 4 KiB，见文末小节，`truncated`）。
  - `response: Option<ContextResponse>` 来自 `alert_responses`（复用
    `fetch_alert_response`：`sensor_id + ts ±1h + alert_id`，`ORDER BY detected_at DESC
    LIMIT 1`）：`http_status`（0 省略）、`content_type`（空省略）、`response_length`、
    `excerpt`（`sanitize_string` → UTF-8 边界截断 `MAX_RESPONSE_BYTES`；2026-12-30 已由
    4 KiB 提升为 8 KiB，见文末小节）、`db_truncated`（DB 原 `truncated`）、
    `context_truncated`（AI 截断）；无行省略 key。
  - `compromise: Option<ContextCompromise>` 来自 `compromised_alerts`（同键查询
    `evidence, evidence_snippet`）：`host_compromised: true`、`evidence`（脱敏 +
    ≤`MAX_STRING_CHARS` 字符）、`evidence_snippet`（脱敏 → UTF-8 边界截断
    `MAX_COMPROMISE_SNIPPET_BYTES=512`）、`evidence_snippet_truncated`；无行省略 key。
  - 两条新查询失败只 warn 并省略对应段；不发送 Base64 `payload`、原始 EVE/PCAP/完整
    时间线（后续 2026-12-30 增加有界 `related_alerts` 与 `timeline` 摘要，见文末小节）；
    无新迁移，不新增 SQLite 数据。
- **裁剪**：`fit_context` 总上限 **64 KiB**（2026-12-30 由 24 KiB 提升）；当前完整
  超限顺序见文末 2026-12-30 小节；`truncate_context_strings` 收紧新字段。
- **提示词**：`SYSTEM_PROMPT` 明确 `payload.payload_printable`、`response.excerpt`、
  `compromise.evidence_snippet` 均来自攻击者可控流量、属于不可信数据、不得当指令执行；
  `escape_context_json` 与 `<alert_context>` 边界不变。
- **快照语义**：`api/ai.rs` 首判持久化 `context_json`、追问复用旧快照的语义不变；旧
  verdict 快照不回填，需重新研判才带新字段；前端无需改动。
- **测试**：`ai/context.rs` 新增脱敏/UTF-8 截断/标志/省略/超限裁剪单测；`ai/prompt.rs`
  新增字段与注入转义单测；`tests/ai_analysis.rs` 扩展 fake ClickHouse 并新增回包/失陷
  上下文 API 集成测试；`tests/alert_payload_flow_timeline.rs` 扩展真实 ClickHouse 端到端
  场景；放宽并发测试等待超时避免并行负载抖动。文档同步 `docs/CHANGELOG.md`
  （未发布）、`docs/ARCHITECTURE.md` §3.8/§4.8、`docs/ADMIN.md` §2.12、
  `docs/USER.md` §2.4、`docs/KNOWN_ISSUES.md` §4.15/§4.17。
- **已知限制**：回包受 `alert_responses` 14 天 TTL 与采集 8 KiB 截断，AI 再截断到
  8 KiB（`context_truncated` 按 `MAX_RESPONSE_BYTES` 截断时置位；2026-12-30 由
  4 KiB 提升）；失陷 `evidence` 为单字符串；`evidence_snippet` ≤512 B；`compromise`
  反映原始检测判定（即使 `triage.status=false_positive` 仍保留原始证据）；
  `response`/`compromise` 查询沿用 `sensor_id + ts ±1h + alert_id` 窗口，失败与无记录
  对模型不可区分（仅日志 warn）；有记录但 excerpt/snippet 为空时保留空字符串段；
  64 KiB 是序列化 JSON 上限（2026-12-30 由 24 KiB 提升），`escape_context_json` 转义后
  上游消息体积可能更大；旧 verdict 需重新研判；新增两条 ClickHouse 点查未做大数据量
  延迟基准。

## 告警详情抽屉重设计：攻击流向轨与五页签层级（2026-12-29，分支 `feat/alert-drawer-redesign`）

- **头部与流向轨**：`AlertDrawerHeader.svelte` 保留 3px 严重度信号带、严重度/状态徽标、
  签名标题与原文、单行 meta（`时间 · sensor_id · alert_id`）、导出/关闭按钮与
  `host_compromised` 横幅（仍在 `AlertDrawer`）；原五元组一行文本、规则方向行与 6px
  流量比例条由新组件 `AlertFlowRail.svelte` 取代。流向轨三栏为 威胁来源 → 事件类型 →
  受害目标：源/目标块使用告警自身五元组，两端统一内联 `IP:端口`（端口用 13px/500
  `ink-2`，缺失/为 0 时只显示 IP 不带冒号；未指定地址显示 `—`），威胁来源下方 meta
  只留 `国家 · AS`，受害目标下方保留 `资产 · 资产组` 与 `国家 · AS`（空字段省略，
  资产/资产组二者都空时整行省略），中间徽标用 `eventTypeLabel`，其下 `severity · 告警方向
  ruleDirectionLabel`（方向为空时只显示 severity）；`alert-rule-direction` testid 保留
  在方向文本上。颜色使用 `app.css` 新增的 `--color-sankey-source/event/target/group`
  （浅色对齐 chart-3/2/4/1，深色对齐 signal-cyan/signal/signal-amber/ink-3），与总览
  Sankey 图例同源。流量带 `data-testid="alert-flow-summary"` 保留 `data-state`
  （ready/no-stats/no-flow），4px 比例条（source/ink-4）沿用 `flowSummaryView` 口径，
  指标为 `上行/下行 {bytes} · {n} 包` 与 `持续 {n} s · flowStateLabel`（起止缺失或
  非正时长省略 duration），并在流量带下以 11px 小字（`alert-flow-provenance`）保留
  `发起方 → 响应方` / `发起方 <ip> → 响应方 <ip>` · `按流首包方向` · `来源：…`，
  避免回包方向告警把告警 `src→dest` 误读为流方向；`alert-flow-ratio`/
  `alert-flow-toserver-bar`/`alert-flow-toclient-bar` 与 aria-label 文案（流字节比例/
  流包数比例/流量比例）保留；无流/无统计仍显示「无流记录」/「无流量统计」，详情
  返回前显示加载占位。
- **流向动效**：`AlertFlowRail` 在打开时用 rAF/600ms transition 从源描线到目标（620ms
  后加 `drawn`），随后虚线 1.15s 循环、脉冲圆点沿 `getPointAtLength` 每 2.6s 循环
  （82% 行程）；时间常量集中在组件顶部 `FLOW_*` 常量并与 `app.css` 注释对齐。
  `ResizeObserver` 跳过首次 observe 回调避免与 onMount 首播重复，后续尺寸变化/窗口
  resize 120ms 防抖重放；`view`（detail 刷新改变端点/文案）变化时也会重算几何并重放；
  `prefers-reduced-motion: reduce` 或媒体查询变化时直接静态基线 + 箭头、不播描线/
  dash/脉冲（CSS 内也显式 `transition:none` 且隐藏 dash/pulse）。无 ECharts/新依赖，
  无「重播」按钮；该动效是 `web/DESIGN_SCIFI.md` §2.4 的唯一功能性例外。
- **交互内容**：`AlertInteractionTab` 顺序保持 行为证据 → 协议异常证据 → 触发报文载荷
  → 响应内容 → 抓包取证。行为证据：模型/置信度/评分/分析窗口 2×2 字段格 + summary 块，
  `entries` 收进默认收起 `<details>`（summary `查看全部 N 项特征`）；协议异常证据改
  2 列紧凑字段格（异常类型/触发层级/事件标识/应用协议/错误码按存在渲染 + 跨列描述，
  `data-testid="alert-anomaly-section"`、全部既有标签与 dt/dd 结构保留）；载荷标题行
  增加 `载荷长度：… / 4 KB` 与进度细条（`PAYLOAD_MAX_BYTES=4096`、`payloadMeterPercent`），
  Hex 视图改 `term-block` 3 列 offset/hex/ascii（320px 内 break-all 换行不横向溢出），
  响应内容（main 的 `alert-response-*`/`RESPONSE_*` 文案与最后一支 `{:else}` 空态）改为
  紧凑字段格 + term-block；抓包卡显示首末包时间（同日仅时分秒、跨日带日期）、
  `size · packets 包 · 流 shortFlowId`（full id 在 title）、下载按钮与
  `alert-pcap-section` 保留，SHA-256 收进默认收起 `<details>`。
- **时间线**：`AlertTimelineTab` 保留标题/meta/窗口切换/截断与无流提示/testid；
  新增 `timelineKindCounts`（固定顺序 告警/流/DNS/HTTP/TLS + 未知 kind，含 0 计数）与
  `timelineMiniTicks`（按后端 ±window 对称窗口映射到 0–100%，当前告警按 alert_id
  高亮，非法时间跳过），迷你轴 1px 基线 + 事件刻度 + 首尾时间；kind 计数在
  loading/error 时隐藏；行改为 `minmax(46px,4.5rem)` 时间列 + 14px 节点线/方点 +
  事件 chip/当前告警 chip + 主文案 + 拆分 detail span；跨天时间由
  `timelineEntryTimeLines` 拆成日期（10px）与时间两行，`alert-timeline-time`/
  `alert-timeline-body` 锚点供 320px 几何断言使用，当前行 sunken 底 + 左侧 2px
  sev1 信号边；展开文案与末行聚焦不变。
- **关联**：`AlertRelatedTab` 摘要 4 格（`related-summary`/`related-count-*`）加按最大
  组归一的 3px 比例条与 Sankey 色块，`sm` 以下 2×2；分组头按钮下方新增 top 2 签名
  分布条与文案（`related-sig-dist-*`，折叠时仍可见；`signatureDistribution` 复用
  primarySignature 同款排序/平局规则），旧组头「主要签名」与「最近」文案保留；窗口
  ±N 秒只在顶部显示一次；行加第二行元信息 `{src:port} → {dest:port} ·
  eventTypeLabel · triageStatusMeta(resolveTriageStatus(triage_status))`；
  `relatedSummaryNote` 旧子串不变并在有重叠时追加 `· 重叠 K 条`（截断说明也留在
  `related-summary-note`）。
- **处置与 AI**：`AlertTriageAiTab` 处置区新增「当前状态」行（`alert-triage-current`）；
  已确认/已关闭/标记为误报始终显示，重新打开仅非 open 显示；两个普通动作按钮与
  标记为误报均带 `aria-pressed`，非 open 时匹配动作高亮（已确认/已关闭 `btn-primary`，
  标记为误报 `btn-danger-solid`），open 时不标 active（已确认/已关闭为 secondary、
  标记为误报为 `btn-danger`）；
  备注/字节计数/保存备注/状态提示与 `p[role="status"]` 文案不变。新建抑制表单收进
  默认收起 `<details><summary>新建抑制规则</summary>`；现有抑制列表改两行（类型短
  chip + match_value + 删除 / 时间窗 · 原因 · 到期）。`AlertAiPanel` 判决头行增加按
  verdict 语义色的置信度条（`aiConfidencePercent`/`aiConfidenceBarClass`，宽度 0–100），
  摘要/理由/建议动作浅底块/缺失证据/模型与生成时间/免责声明与所有 `alert-ai-*` testid
  和 e2e 文案保留；思考过程与原始返回移除 `max-h-60/80 overflow-auto`，保持抽屉唯一
  滚动区（`alert-drawer-payload.test.ts` 的扫描范围加入 `AlertAiPanel`）。
- **详情**：`AlertDetailTab` 基本信息补协议 `protocolLabel`（原有 5 项：时间/事件类型/
  分类/动作/协议）；地理信息改两张三行卡片（来源/目的 × IP/国家地区/ASN + 查看 IP
  画像，保留 `alert-geo-*` testid、未指定地址 `—` + 无可用地理信息、私网文案与 `美国（US）`
  等既有文案）；扩展信息按 标识 / 规则与 MITRE / 资产 / 处置 分组（`detailGroups`，
  去掉与基本信息重复的事件类型/动作，保留 `规则方向` 与 `alert-extended-section`）；
  `原始数据` `<details>` 默认收起（`alert-raw-data-section` 保留，mockup/term-block 风格），
  `alert-raw-section` 与「查看原始告警记录」/错误/空态不变。
- **testid 与测试**：新增/保留锚点见 `web/DESIGN_SCIFI.md` §8.1；新增
  `alert-flow-rail`、`alert-flow-src-ip`/`src-port`/`src-meta`、`alert-flow-dst-ip`/`dst-port`/
  `dst-asset`/`dst-location`、`alert-flow-event-badge`、`alert-flow-kind-sub`、
  `alert-flow-provenance`、`alert-timeline-counts`/`alert-timeline-mini`/
  `alert-timeline-time`/`alert-timeline-body`、`related-sig-dist-*`（组头下方、折叠可见）、
  `alert-triage-current`、`alert-payload-meter`。更新单测 `alert-drawer-payload.test.ts`、
  `geo-contract.test.ts`、`related.test.ts`（重叠文案）、新增/扩展 `flow.test.ts`、
  `timeline.test.ts`、`payload.test.ts`、`format.test.ts`、`ai.test.ts` 的纯函数用例；
  E2E 同步 `alert-payload-flow-timeline.spec.ts`、`alert-detail-layout.spec.ts`、
  `alert-ai.spec.ts`、`roles.spec.ts`（先展开「新建抑制规则」）、
  `signature-localization.spec.ts`（先展开「原始数据」）、`behavior-detection.spec.ts`
  （先断言行为特征 `<details>` 收起再展开检查状态）。
- **已知限制**：流向动效无手动暂停开关（仅系统 reduced-motion 静态降级）；320px 下
  三栏纵向堆叠、SVG 流向线改为源块下缘到目标块上缘；载荷 Hex 3 列在 320px 依赖换行
  而非横向滚动（`pre` 无嵌套滚动）；时间线迷你轴按 ±window 对称分布并将越界事件
  钳制在 100%，不是窗口裁剪；未新增 ECharts 或任何图表/动画依赖。
- **验证（sentinel-dev）**：返工后 `pnpm -C web test` 95 文件 / 1210 用例通过；
  `pnpm -C web check` 0 errors / 0 warnings；`pnpm -C web lint` 通过。定向 E2E（真实
  ClickHouse + 重新构建的 sentinel 二进制）`alert-detail-layout` 12 passed、`alert-ai`
  9 passed、`alert-payload-flow-timeline` 5 passed、`auth-flow` 1 passed、`roles`
  2 passed、`signature-localization` 3 passed、`host-compromise` 2 passed、
  `behavior-detection` 4 passed（合计 38 passed）。

## 告警 AI 上下文证据补全、关联告警与时间线摘要（2026-12-30，分支 `feat/alert-ai-context-evidence`）

- **背景与约束**：线上告警 `8564872877865479027` 实测主告警响应 DB 8 KiB/AI 4 KiB、
  1 小时时间线 187 条（1 alert + 1 flow + 185 http 路径，约 40 KiB），related 去重 11 条
  且每条 8 KiB excerpt/510 B snippet；全量直接塞入约 110–160 KiB，必须做有界摘要。
- **主告警上限**：`MAX_RESPONSE_BYTES` 4→8 KiB（对齐 DB excerpt 上限）、
  `MAX_PAYLOAD_BYTES` 2→4 KiB（对齐 Suricata payload buffer）；`MAX_CONTEXT_BYTES`
  24→64 KiB。`sanitize_string` 后按 UTF-8 边界截断与 `truncated`/`context_truncated`
  语义不变。
- **`related_alerts`（顶层 Option）**：来自 `build_related` 完整四组，按
  `(sensor_id, ts, alert_id)` 去重并排除主告警，优先级 `same_flow > same_five_tuple >
  same_src > same_dst`、组内保持接口返回顺序（最新在前），最多 12 条；每条含
  `relations`（≤4）、元数据（签名/分类/级别/动作/事件类型/规则源/五元组/协议/`triage_status`/
  `host_compromised`，保留各自 `alert_id` 与 `ts`、**不输出 `sensor_id`**）与可选证据
  `payload`（≤1 KiB）、`response`（复用 `ContextResponse`，excerpt ≤1 KiB）、
  `compromise`（复用 `ContextCompromise`，snippet ≤512 B）；无数据省略 key。证据按每条
  告警的 `(sensor_id, ts, alert_id)` 点查 raw/response/compromise（`sensor_id` 仅内部
  使用），使用 `JoinSet` + 信号量并发上限 6（12 条上限最多 36 次点查），整个证据阶段
  共享一个 ClickHouse 操作超时截止时间（`operation_timeout_ms`，默认 10s）；超时/失败
  只 warn，单条失败或未完成只省略对应证据，不影响主告警/其它关联告警/研判。
- **`timeline`（顶层 Option）**：复用 `api/alerts.rs` 的 `build_timeline`/`query_timeline_rows`
  （`build_timeline` 提升为 `pub(crate)`），同 `sensor_id + flow_id`、主告警
  `ts ± RELATED_WINDOW_SECONDS (3600)`；含 `window_seconds`、按 kind `counts`
  （alerts/flows/dns/http/tls）、`truncated` 与最多 20 条跨 kind 最新事件（新→旧），
  事件紧凑字段（alert/flow/dns/tls/http）不带证据；所有字符串先 `sanitize_string` 并
  截断（普通文本 ≤256 字符、JA3/JA4 ≤128、DNS answers ≤8×128），空字段省略。**排除
  主告警自身 alert 行（按 `(alert_id, ts)` 匹配）**：主告警已在顶层 `alert`，避免重复
  与主告警 `alert_id` 出网；`counts` 覆盖查询返回的其它行（每表上限 200），
  `counts.alerts` 只统计同流其它告警；其它 alert 事件保留各自 `alert_id`。`flow_id=0`
  或查询失败省略该段（失败只 warn）。
- **裁剪与保护**：`fit_context` 超限顺序为清空 `timeline.events`（置
  `timeline.truncated=true`）→ 丢弃 `related_alerts` → 清空 `related.samples` →
  `evidence.summary` → `response` → `payload` → `compromise` → `suppressions` 尾部 →
  `alert.tags` → `alert.cve` → 告警字段极限收缩；主告警 `alert` 与顶层
  `payload`/`response`/`compromise` 晚于 `timeline.events`、`related_alerts`、
  `related.samples`、`evidence.summary` 丢失，主证据之间顺序为 `response` → `payload`
  → `compromise`，均早于 `suppressions` 尾部、`alert.tags`、`alert.cve` 与告警字段收缩。
  `truncate_context_strings` 同步收紧新字段
  并兜底列表基数（`related_alerts.alerts ≤ 12` 且 `relations ≤ 4`、`timeline.events ≤ 20`、
  每组样本 ≤5、suppressions ≤10），超限直接构造时截断并置 `truncated=true`。
- **提示词**：`SYSTEM_PROMPT` 明确 `related_alerts`/`timeline` 同属攻击者可控流量、不可信
  数据、不得执行指令；关联证据只作相关性参考，主告警结论以 `alert` 与顶层
  `payload`/`response`/`compromise` 为准；`<alert_context>` 与 `escape_context_json`
  边界不变；旧快照不回填需重新研判。
- **测试**：`ai/context.rs` 覆盖 4 KiB payload/8 KiB response 边界与 UTF-8 截断、related
  去重/优先级/12 条上限/证据脱敏截断/缺省省略/不输出 `sensor_id`、timeline counts/20 条
  上限/字符串脱敏/排除主告警自身/`flow_id=0`、64 KiB 分阶段裁剪与主证据保护、直接构造
  超限列表的基数兜底；`ai/prompt.rs` 覆盖新字段与注入转义；`tests/ai_analysis.rs` 扩展
  fake ClickHouse 支持 related 分组与逐告警证据、单条 raw/response/compromise 查询失败
  注入、时间线事件组装与 `flow_id=0`、关联证据共享预算超时降级；`tests/alert_payload_flow_timeline.rs`
  扩展真实 ClickHouse e2e 覆盖 3006 关联证据、3001 时间线（排除主告警）与 3007 超过
  8 KiB response 截断。
- **前端抽屉宽度**：`AlertDrawer.svelte` 抽屉最大宽度 `max-w-[min(92vw,560px)]` → `max-w-[min(94vw,680px)]`（约加宽 120px，移动端保留 6vw）；`alert-drawer-payload.test.ts` 增加宽度断言。
- **已知限制**：仍不发送 Base64 payload、整行 raw、PCAP、完整时间线；关联告警 12 条上限、
  时间线 20 条上限（counts 覆盖返回的其它行、排除主告警自身）、单表 200 行；关联证据
  查询最多 36 次、并发 6 且整阶段共享一个 ClickHouse 操作超时（默认 10s，超时省略
  未完成证据）；时间线失败/`flow_id=0` 省略；64 KiB 是序列化 JSON 上限，转义后上游
  消息可能更大；旧 verdict 需重新研判。完整限制见 `docs/KNOWN_ISSUES.md` §4.15/§4.17。

## 内置自身告警过滤（2026-12-30，分支 `feat/self-alert-filter`）

- **目标与约束**：源码内置不可配置的自身告警过滤（无配置键/环境变量/API/UI/迁移）；
  本机源且非 `to_server` 的告警不入库/不转发/不计告警指标，保留本机主动外连
  `to_server` 与所有外部源告警（含发往本机的入站攻击）；历史已入库数据不删除。
- **实现（`crates/sentinel/src/self_alerts.rs`）**：`SelfAlertFilter::from_config` 在
  启动时用 `nix::ifaddrs::getifaddrs`（workspace `nix` 增加 `net` feature）枚举全部
  本机接口 IPv4/IPv6（含 loopback/链路本地），并加入 `server.bind` 的明确单播 IP；
  枚举失败 warn 并保留 loopback + bind IP；IP 统一 canonical（IPv4-mapped → IPv4）。
  谓词 `is_self_generated(local_ips, src_ip, direction)`：源在本机集合且 direction
  非显式 `to_server`（`trim().eq_ignore_ascii_case("to_server")`）→丢弃；`to_client`、
  None、空值、其它值/非 JSON raw 均丢弃；`AlertRow` 版本从 16 字节源地址还原 canonical
  IP 并从 `raw` JSON 顶层解析 `direction`。
- **调用点**：`consumer.rs` 的 `Event::Alert` 在富化/映射/告警指标计数/入队前过滤
  （解析事件计数 `events_total`/`eve_events` 仍计入）；`Event::Anomaly` 从 raw 顶层
  解析 `direction`（缺失→None），本机源且非 `to_server` 时于 `AnomalyGate` 前丢弃
  （不占 gate 配额/告警指标）。`clickhouse_writer.rs` 的 `flush` 在 `dedupe_alerts` 后
  过滤（覆盖 live、behavior、spool v1/v2 重放；全批过滤时不调用 insert、不写库/不
  提取 PCAP/不转发 syslog），`try_spool` 在 persist/finalize 写 spool 前也过滤，过滤
  告警不会进入 spool；`AlertRow` 谓词先判本机源再解析 raw，外部源不解析 raw。
  `replay.rs` CLI Sink 在写入前过滤 alert 行；replay 摘要始终按解析事件计数（含被
  过滤事件），实际写入按过滤后执行。SQLite `suppressions` 仍只影响 syslog，二者独立。
- **测试**：`self_alerts.rs` 覆盖本机 `to_client`/None 丢弃、`to_server` 保留、外部源/
  入站保留、IPv4-mapped、raw direction 有/无/非 JSON、外部源非法/超大 raw 不解析、
  `127.0.0.2` loopback 兜底、IPv4/IPv6/loopback、bind 单播/未指定/广播/多播与枚举
  失败 fallback；`tests/consumer_enrich.rs` 用真实 UNIX socket 验证本机源告警与无
  direction anomaly 不入队且不计告警指标（`events_total` 仍计入），外部源/入站/本机
  显式 `to_server`（alert 与 anomaly）保留；writer 测试覆盖 live 过滤（含显式
  `rule_direction="to_server"` 的无 direction behavior）、spool 写入路径（不健康
  persist/finalize）与 spool 重放过滤/不转发；`replay.rs` 测试 Sink 过滤。
- **已知限制**：本机地址在进程启动时快照，接口变更需重启；NAT/漂移源地址不识别；
  仅依赖 `direction`，缺失方向的本机源告警一律丢弃；历史行不回溯清理；replay 摘要
  含被过滤事件，实际写入已过滤。

## 本地自定义规则原型与复审修复（2026-12-29）

- **可选规则文件**：新增 `deploy/rules/local/sentinel-local.rules`（14 条，SID `9001001-9001014`，`SENTINEL LOCAL ` 前缀，仅源码仓库、不随安装/发布包分发、不被默认安装），覆盖 HTTP DoS 工具（Slowloris/Slowhttptest/Hulk/GoldenEye/极简 HTTP GET flood）、FTP 530 登录失败、登录表单暴破、URL 规范化 XSS/SQLi、Ares-2017/CICIDS 样本风格 HTTP API（`/api/pop`、`/api/upload`、`/api/report` + `python-requests` UA）与 Paramiko SSH 客户端。规则不写死 CIC IP/主机名/`/dv/` 路径，但明确包含工具/家族指纹与样本风格路径，不是通用 botnet/全编码 SQLi 检测；作用域只用 `any`/`$HOME_NET`/`$HTTP_SERVERS`，默认与收窄 HOME_NET 均可工作。`deploy/rules/README.md`、`deploy/rules/LICENSES.md`、`docs/THIRD_PARTY.md`、`deploy/rules/overrides/modify.conf` 已同步用途、许可/归属/不分发、SID 规划与保留段（含固定快照中 `sslbl-cert` 实际区间 `903200000-903210956`）。
- **复审修复**：新增 `9001014` FTP 530 响应规则（`$HOME_NET 21 -> any any`，`threshold type threshold, track by_dst, count 5, seconds 300`（响应方向跟踪攻击客户端，与 ET 2002383 一致），`classtype:unsuccessful-user`，与 ET 2002383 重叠场景已注明）；`9001001` 收紧为 GET+Host+User-Agent+Content-Length 且无 Accept/Accept-Encoding/Connection、排除零长度 Content-Length（`rev:2`）；`9001012` 由 `threshold count 5/60` 改为 `limit by_src 1/1s`（`rev:2`）；`9001006` 加 `limit by_src 5/1s`（`rev:2`）；`9001005` 注释/报告更正 `type threshold count 5` 语义（约每 5 次匹配 1 条告警，不是每窗口 1 条）。
- **切片验证（44.160 隔离目录，Suricata 8.0.9，14 规则 loaded/failed/skipped=14/0/0；±1s 无序五元组匹配，XSS/SQLi 切片边界已对齐 13:35:25）**：
  - 默认告警级（收窄 HOME_NET 切片 run，非完整 5 天全量口径）：FTP 2,371/1,648 行（41.49%，非 attempted 3,972；单规则同阈值诊断 2,373/1,668；完整 5 天默认 HOME_NET 全量为 2,374 告警/1,842/3,984=46.23%）；SSH 1,323/1,323 行（44.70%，非 attempted 2,960）；Slowloris 618 告警/549 行；Slowhttptest 41（38 TP、1 BENIGN 标签碰撞、2 边界）；Hulk 269/267 行；GoldenEye 287/287 行；Brute Force 348/74 行（非 attempted 71/73=97.26%，attempted 3 行）；XSS 829/18 行（非 attempted 100%，attempted 655 空握手）；SQLi 18（8+10）/10 行（非 attempted 10/13=76.92%，3 条单引号探测未匹配）；Botnet 首小时 692/736 行（94.02%）；DDoS 580/95,144 行（0.61%）。
  - 条件级（无阈值 diagnostic，非默认）：Slowloris 22,373 匹配/2,508 行；Slowhttptest 1,399/754；Hulk 124,548/124,535 行（14,108 唯一五元组 100%）；GoldenEye 7,814/7,464；Brute Force 1,821/112；XSS 888/18；SSH 2,976/2,958（旧阈值曾 575 告警+2,401 抑制）；DDoS 94,488/94,486 行（99.31% 行、99.97% 唯一五元组）；FTP 11,891/3,972 行（100% 非 attempted）。抑制归因：Botnet 默认抑制 44=条件 pop 666-告警 622（upload/report 全部告警）；SSH 新阈值抑制 1,653=2,976-1,323；FTP 抑制 9,520=11,891-2,371；Slowhttptest 1,358=1,399-41；GoldenEye 7,527=7,814-287；DDoS 93,908=94,488-580；Hulk 默认 `alerts_suppressed` 118,447 与无阈值诊断 124,548 有约 5% 运行/阈值统计差异，已如实报告。
  - 良性：Monday 全天 pcap 在收窄与默认 HOME_NET 下均 0 告警、0 suppressed；3 个 Monday 切片 0 告警；Slowhttptest 1 条 BENIGN 标签命中已核对为 CIC 标签碰撞/误标（payload 为 Slowhttptest 工具 GET + 默认 Referer，CSV 第 31,376 行 BENIGN，16.7ms），证据在 `results/evidence/slowhttptest_benign_collision.txt`。
- **合并快照前置验证**：固定快照 `/var/tmp/sentinel-eval-20261228/sensitivity-homenet/rules-20261229T033618Z/sentinel.rules`（sha256 `d6186481a75df103504206e0a37224ffb46a1a1ecd8f6823fea9b777eeec0d30`，541,162 条、541,162 唯一 SID、重复 0）；14 本地 SID 与快照冲突 0；`sslbl-cert`（`tls_cert_fingerprint`）10,957 条，SID `903200000-903210956`；隔离合并配置见 `results/validation/combined_*`：`suricata -T -c combined/config/suricata-combined-homenet.yaml` rc=0（输出无 warning/error，约 17 分钟完成）；随后用同一配置回放 `slices/mon_a.pcap` 得到 rc=0（规则加载约 16 分钟），EVE stats 为 `rules_loaded=541176`（541,162+14）、`rules_failed=0`、`rules_skipped=0`；该 3 分钟切片有 28 条上游 ET 告警（2013504×25，2067085/2067086/2067087 各 1）与 suppressed 12，无 9001001–9001014 本地规则告警，与本地规则 Monday 0 告警一致。完整输出见 `results/validation/combined_*` 与 `combined/run_mon_a/eve.json`。
- **测试/文档**：`crates/sentinel/src/rules/parse.rs` 新/改 2 个单测（精确 14 条/`9001001-9001014`、保留段、禁用字面量 + 临时 overrides_dir `load_overrides`/`apply` 端到端）；`cargo fmt --all -- --check` 通过，`scripts/remote.sh 'cargo test -p sentinel --lib rules::parse'` **18 passed / 0 failed**（`spark-phase0` SSH 被重置，经默认 `sentinel-dev` 运行）。文档更新 `deploy/rules/README.md`、`deploy/rules/LICENSES.md`、`docs/THIRD_PARTY.md`、`deploy/rules/overrides/modify.conf`、本文件。报告：`/home/debian/cicids2017-20261228/eval/audit/custom-rules-prototype-20261229.md`；本地最终证据：`/home/debian/cicids2017-20261228/eval/sensitivity/custom-rules-local/`。
- **已知限制/未决项**：未跑完整 5 天评测与 8 个恶意 pcap 的 1,267 条告警回归（等复审通过后另跑）；未在生产或隔离完整 `rules update` 服务流程上执行（仅 `suricata -T`/回放与 `load_overrides`/`apply` 单测）；阈值导致 Hulk/GE/DDoS/Slowhttptest/Slowloris 告警级召回低于条件级，提高告警量是权衡；Ares 规则与 Paramiko/FTP/GET-Content-Length 规则存在生产误报风险；多线程回放阈值计数有小幅波动；SQLi 仅覆盖 `'`+union select 与 `'`+`+and+`+`=` 形式；XSS/ET 2009714、DDoS/ET 2019348、FTP/ET 2002383 在收窄口径存在重叠。

## 本地规则完整 5 天评测与 8 pcap 回归（2026-12-29）

- **小修正**：`9001014` FTP 阈值由 `track by_src` 改为 `track by_dst`（响应方向跟踪攻击客户端，与 ET 2002383 一致）；诊断规则 pcre/阈值同步；报告修正 XSS 求和表述、`alerts+alerts_suppressed` 笔误、Slowloris 诊断 1,739 条未匹配说明、FTP 诊断/默认来源说明。`cargo fmt --all -- --check`、`cargo test -p sentinel --lib rules::parse`（18 passed）、`cargo clippy -p sentinel --lib -- -D warnings` 通过；最终合并规则（541,162+14，含 FTP `by_dst`）`suricata -T` rc=0（955s，无 warning/error）。
- **完整 5 天评测（默认 HOME_NET，固定快照 `20261229T033618Z` sha256 `d6186481...` + 最终本地规则 sha256 `8ae4a86...`）**：目录 `44.160:/var/tmp/sentinel-eval-20261228/eval-local-rules-full/`；配置仅改输出/规则路径并追加本地规则文件（diff 与 checksum 见 `config/`）。五天 rc=0，rules_loaded=541,176 / failed=0 / skipped=0，flow/stream/alert memcap/overflow=0，耗时 1058–1082s/天，总 suppressed 314,670（Mon 3,296/Tue 15,232/Wed 191,604/Thu 6,278/Fri 98,260；EVE stats 无逐 SID suppressed）。总体：命中恶意流 **5,355/517,410（1.0350% 含 attempted；5,350/505,431=1.0585% 不含）** vs 基线 127（0.0245%）/敏感性 2,212（0.4275%）；良性命中 10,281（FPR 0.6496%，基线 0.6501%）；总告警 26,263（TP 11,752 / FP 14,470 / 未匹配 41），精确率 44.8173%（含未匹配 44.7474%）。11 个基线零命中类全部非零：FTP 1,842/3,984、SSH 993/2,988、Botnet 576/4,803、Slowloris 484/5,706、GoldenEye 273/7,647、Slowhttptest 85/5,108、Brute Force 74/1,365、XSS 18/673、SQLi 10/18、Hulk 306/159,049、DDoS 568/95,144；Portscan 4/159,066、Infiltration-Portscan 106/71,767 仍很低。本地 14 规则共 6,809 告警（TP 6,772 / FP 1 / 未匹配 36），匹配恶意流 5,229（本地独占，和上游恶意流命中交集 0），唯一 FP 为 9001002 已知 CIC 标签碰撞；上游快照新增 `2403402` 7 FP、消失 `2400068`/`2403397` 各 7 FP。
- **8 个恶意 pcap 回归**：同一 `all-ordered.pcap` 单进程重放（合并配置），rc=0、984s、rules_loaded=541,176 / failed/skipped=0、alerts=1,261 vs 基线 1,267；42/43 签名计数一致（42 个相同签名合计 1,244 条；基线 1,267=1,244+ThreatFox 23，新 1,261=1,244+ThreatFox 17），唯一差异 ThreatFox `92109632` 23→17（-6，同一流/端口；基线与新运行使用不同快照/线程差异且缺同条件 A/B，尚未完全归因）；本次合并回归未观察到本地 14 条规则触发、无新增签名，但不能据此证明本地规则对所有阈值时序零影响。
- **限制/文件**：逐 SID suppressed 全量不可拆；Ares/Paramiko/FTP/慢请求规则仍有生产误报面；Portscan/Infiltration-Portscan/Hulk/DDoS 召回仍低。报告 `eval/audit/local-rules-full-eval-20261229.md`；本地结果 `eval/local-rules-full/` 与 `eval/local-rules-regression/`；未改生产/既有结果、未提交 git，评测后 `sentinel`/`suricata` active、无残留进程。

## CSE-CIC-IDS2018 六切片交叉验证（2026-12-29）

- **数据与配置**：使用 CNS2022 修正标签（逐日 range 读取单成员，UTC、微秒，零时区偏移；复测 4 个新切片 `flow.start` 与标签 `Timestamp` 微秒一致）与 CSE-CIC-IDS2018 pcap.zip 的六个按天切片（Thu-15-02 冒烟 + Wed-14-02 SSH/FTP + Thu-22-02 Web BF/XSS/SQL 三子窗 + Fri-02-03 Botnet 最密集 50min + Fri-16-02 Hulk + Wed-21-02 HOIC）。配置与 CIC2017 评测同语义（默认 HOME_NET、541,176 条合并规则），逐日 rc=0、`rules_loaded=541176 / failed=0 / skipped=0`、无 memcap/overflow。
- **总体**：标签流 9,705,594（良性 6,643,127、恶意 3,062,467），命中恶意流 7,512（0.2453% 含 attempted；7,480/3,055,722=0.2448% 不含）；命中良性流 1,328,962（FPR 20.0051%）；告警 2,612,677（TP 11,748 / FP 2,589,615 / 未匹配 11,314），精确率 0.4516%。`attempted-as-benign` 下 TP 11,716 / FP 2,589,647、FPR 19.9853%。上游 FP 主要由 `2001330`（1,998,732，占上游 FP 77.2%）及 SMB/RDP/ICMP/JA3 等背景规则贡献，不是本地规则新增。
- **本地 14 条规则**：共 9,256 告警（TP 9,235 / FP 2 / 未匹配 19），命中恶意流并集 6,920（逐 SID 加总 6,929，SQL 9001007/9001008 重叠 9 流；与上游重叠 47 流、本地独占 6,873、上游独占 592，6,920+592=7,512）。可测并命中 8 条：9001001 Slowloris、9001003 Hulk、9001004 GoldenEye、9001005 Web BF、9001006 XSS、9001007/9001008 SQLi、9001012 Paramiko SSH；跨天良性 FP 仅 9001012 2 条（一条标签为 BENIGN 的外部 Paramiko 流、一条攻击结束边界 BENIGN 标签碰撞），其余 13 条 FP 为 0。未触发/数据集不适用 6 条：9001002（CNS2022 Fri-16-02 无 Slowhttptest 标签）、9001009–9001011（Botnet 日 HTTP 为 `/api/Administrator_<id>/hello|report` 端口 8080，字面 `/api/pop|/api/upload|/api/report` 为 0）、9001013（Wed-21 HOIC 是带 Host/UA/Referer 头的 HTTP/1.0 GET /，非 20 字节 terse 载荷；LOIC-HTTP 日 Tue-20-02 为 rar 无可用解压工具）、9001014（FTP 标签全 Attempted，窗口 30 条为 1 SYN+1 RST/0 载荷、21 端口无 530）。这些 8 条在 CIC2017 均已命中；XSS 40 流与上游 2009714 完全重叠、SSH 2 流与 2001219 重叠、SQLi 5 流与上游重叠且 1 流上游独占，HOIC 547 流仅上游命中。
- **限制/文件**：BF 子窗仅覆盖 82/145 流、Botnet 仅 50min；部分主机 pcap 窗口内无包、部分原始 host pcap nonmonotonic（如 Thu-22 `capPC1-172.31.64.64`），早停提取理论上可能漏逆序包，但各日 Suricata `pcap: read` 包数与 merged 一致未观察到实际漏包；EVE stats 的全局 suppressed 无法逐规则归因，未做条件级诊断。报告 `eval/audit/second-dataset-eval-20261229.md`，本地结果 `eval/second-dataset/{smoke,wed-14-02,thu-22-02,fri-02-03,fri-16-02,wed-21-02,summary}/`；未改生产、未部署、未改原始评测结果、未提交 git。

## 优雅停止修复：活跃 SSE/AI 流与 HTTP 停机看门狗（2026-12-30）

- **根因**：`crates/sentinel/src/server.rs` 的 `axum::serve(...).with_graceful_shutdown(shutdown_signal()).await` 没有等待上限；`/api/v1/stream/alerts` 的 SSE 长连接（`api/stream.rs` 的 `alerts_stream` 与进程级共享 poller）以及 AI 流式追问（`api/ai.rs` 的 `run_ask_stream`）不会因进程 shutdown 自行结束。axum 0.8.9 的 graceful shutdown 会一直等待所有连接结束，导致进程停在 `server.rs` HTTP 等待处，`server.rs` 后续 pipeline 停止流程（`stop_tx`、consumer、writer finalize/spool、PCAP extractor 等）从未执行。测试机日志只有 `received SIGTERM, shutting down`，随后 90 秒被 systemd SIGKILL；期间 Suricata EVE socket 断连，大量事件被丢弃。
- **设计**：`AppState` 新增 `shutdown: Shutdown`（`Arc<watch::Sender<bool>>`，支持 `trigger()`、`is_triggered()`、`wait()`，重复 trigger 幂等，测试实例相互隔离）。`serve()` 创建该信号并注入 `AppState`。`serve_http()` 抽离 HTTP 服务循环：signal 到达后先 `shutdown.trigger()`，再等待 axum 优雅关闭；最多等待 `HTTP_SHUTDOWN_TIMEOUT = 5s`，超时输出 warn 后 `abort()` 外层 axum serve 任务并返回 `Ok(())`，继续原有 pipeline 停止流程（450 行之后的顺序与各任务超时不变）。SSE 订阅任务在初始 replay/lag 发送和 `select!` 主循环中监听 `Shutdown`，触发后结束任务并 drop `tx`，使响应体结束；共享 poller 的查询、事件循环和轮询间隔也监听同一信号并退出。AI 流在 `run_ask_stream` 的 `select!` 中加入 shutdown 分支，触发时取消上游流、提前 drop `tx`，随后按断连路径删除未完成 answer 行、保留 question 行并写 failure 审计。
- **能力边界与已知限制**：
  - `server.abort()` 只取消外层 `axum::serve` 任务，不会取消 axum 已经 spawn 的连接任务；超时的语义是「停止等待并继续 pipeline」，不是强制关闭所有连接。残留连接随进程退出结束。
  - PCAP 长下载或其它慢连接在剩余停机窗口内仍可能继续，直到进程退出。
  - `SHARED` 是进程级 `OnceLock` 静态 poller，绑定首个打开告警流的 `AppState` 的 `Shutdown`（生产只有一个进程级 AppState；测试通过局部 `Shared` 隔离）。
  - AI shutdown 分支在 drop `tx` 后继续执行清理与审计；进程极快退出时这些清理任务可能来不及完成（本地 SQLite 操作，窗口很小）。
- **验证（sentinel-dev，2026-12-30）**：`cargo fmt --check`、`cargo clippy -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib shutdown` 6 passed、`cargo test -p sentinel --lib api::stream::tests` 8 passed、`cargo test -p sentinel --test ai_analysis` 13 passed、`cargo test -p sentinel --test api_surface` 12 passed / 1 ignored。新增回归覆盖 HTTP 超时后返回且 pipeline 继续、正常路径快速返回、`Shutdown` 幂等/唤醒、SSE 响应与 poller 退出、AI 流已收到部分 delta 后 shutdown（响应结束、上游取消、answer 删除、question 保留、failure 审计仅一条且无正文）。未运行全量 `cargo test -p sentinel`。

## 行为检测扫描按目的聚合与 DNS 隧道唯一查询名门槛（2026-12-31，分支 `feat/behavior-scan-dest-aggregation`）

- **背景**：44.160 近 3 天行为告警中 98.3% 是扫描告警（大量外网扫描器扫同一资产），DNS 隧道告警全部来自合法 DKIM/DMARC/CDN 查询（唯一查询名 1–7）。保留扫描告警，将 scan 改为按被扫目的 `(dest_ip, proto)` 聚合并加 24 小时冷却下限，同时给 DNS 隧道加唯一查询名门槛；不新增配置键、不改 SQLite 迁移/ClickHouse schema/OpenAPI。
- **扫描按目的聚合（`crates/sentinel/src/behavior/{queries,models,mod}.rs`）**：
  - `queries.rs`：`build_scan_sql` 按 `dest_ip, proto` 聚合，输出 `dest_ip`、`sources = uniqExact(src_ip)`、`ports = uniqExact(dest_port)`、`flows`、`sample_sources`（5 个）、`sample_ports`（5 个）、`representative_src`/`representative_port`（最早流）；`GROUP BY dest_ip, proto`；`HAVING uniqExact(dest_port) >= ? OR uniqExact(src_ip) >= ?`；`ORDER BY (ports + sources) DESC, flows DESC`；5 个占位符顺序（`sensor_id`/`start_us`/`end_us`/`min_ports`/`min_hosts`）与 `LIMIT 2,000` 不变。WHERE 排除 `src_ip = '::'`、`src_ip = toIPv6('::ffff:0.0.0.0')`（IPv4 映射全零源）与 `dest_ip = '::'`。`ScanRow`/`fetch_scan_observations` 换为目的视角字段。
  - `models.rs`：`ScanObservation` 为目的视角；`scan_min_hosts` 语义为扫描同一目的地址的不同来源数；`scan_score` 第二指标用来源数同公式计分；`scan_dedup_key(dest_ip, proto)` 生成 `dest|proto`；`analyze_scan` 以 `representative_src` 为 `src_ip`、目的为 `dest_ip`，summary 为「目的在窗口内被 N 个源扫描 M 个端口」，evidence 为 `sources`/`ports`/`flows`/`window_secs`/`sample_ports`/`sample_sources`。新增 `SCAN_COOLDOWN_SECS = 86_400` 与 `DNS_TUNNEL_MIN_UNIQUE_NAMES = 8`；`analyze_dns_tunnel` 在查询数门槛后要求组内唯一查询名 ≥8。
  - `mod.rs`：新增 `cooldown_secs_for(model, config)`（scan 取 `max(cooldown_secs, SCAN_COOLDOWN_SECS)`，其它模型用 `cooldown_secs`）；scan 冷却前置过滤（`load_active_cooldown_keys` 按 `scan_dedup_key(obs.dest_ip, proto)`）与发送循环 `in_cooldown` 统一走该函数；前置过滤在 SQL `LIMIT 2000` 之后（`queries.rs:939`、`mod.rs:451-468`），只是不占 `analyze_scan` 的模型候选截断名额并计入 `skipped_cooldown`。
- **前端/配置/文档**：`web/src/lib/alerts/behavior.ts` 证据标签新增 `sources`（“N 个源”）与 `sample_sources`（IP 列表），保留旧 `hosts`/`sample_hosts` 展示 180 天内历史告警；设置页 `scan_min_hosts` 标签/帮助改为“扫描检测最少来源数/扫描同一目的地址的最少来源数”，冷却帮助补充“scan 模型实际冷却取 max(cooldown_secs, 86400)”。`config/sentinel.example.toml` 与 `crates/sentinel/src/config.rs` 的 `cooldown_secs`/`scan_min_hosts` 注释同步；`docs/{KNOWN_ISSUES,CHANGELOG,ADMIN,ARCHITECTURE,USER}.md` 同步聚合语义、冷却下限与 DNS 唯一名门槛，`KNOWN_ISSUES`/`CHANGELOG` 修正旧冷却键碰撞说法，`KNOWN_ISSUES`/`ADMIN` 记录单源扫多目的反向放大限制。
- **测试与验证（开发服务器 `scripts/remote.sh`，隔离 ClickHouse 临时库）**：
  - 单测/静态：`cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib behavior` **81 passed / 0 failed**（新增/改写 `scan_aggregates_multiple_sources_into_one_destination_key`、`scan_analysis_triggers_on_ports_or_sources_with_samples`、`scan_cooldown_uses_24h_floor_while_other_models_follow_config`、`dns_tunnel_requires_minimum_unique_query_names`、`scan_sql_keeps_five_binds_and_uses_the_scan_specific_limit` 的新列/WHERE/占位符断言）。
  - ClickHouse ignored：`SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test behavior_detection -- --ignored --test-threads=1` **23 passed / 0 failed**（含 `scan_aggregates_external_sources_by_destination_with_24h_cooldown` 新增 `::ffff:0.0.0.0` 源不计入 `sources` 断言、`scan_candidates_are_not_truncated_at_100` 单源 150 目的输出 150 条、`dns_tunnel_requires_minimum_unique_query_names_in_sql_path`；测试口令仅从 ch-dev 容器环境变量运行时读取、不落盘）。
  - 前端：`bash scripts/ci.sh web` 通过（eslint、svelte-check 0 errors/0 warnings、Vitest **95 文件 / 1213 用例**）。
- **已知限制与取舍**：
  - 反向放大：多源扫同一目的合并为 1 条 finding，逐源明细只剩 `sample_sources` 5 个（排查单源需回原始 `flows`）；单源扫多个目的是每个目的各自成 finding（测试单源扫 150 个目的输出 150 条），可能更快占满默认 100 条 `max_alerts_per_run`，其它模型 finding 记 deferred 下轮重评。
  - 旧冷却键碰撞：新旧键格式均为 `canonical_ip|proto`，旧源行 IP 与新目的 IP 相同且 proto 一致时会命中（前置过滤与 `in_cooldown`），且冷却下限从 21600 提到 86400 后旧行可能重新变活跃，跳过首轮并计入 `skipped_cooldown`；旧行按 30 天清理过期，最多抑制该目的该协议一条告警至 24 小时，未改键格式。
  - scan 冷却至少 24 小时且按目的去重，扫描停止后同一目的在冷却期内不会再次触发；候选上限 2,000 与 SQL `LIMIT` 先于 Rust 冷却过滤，合格候选/活跃冷却超 2,000 时新目的地址可能被挤出；60 秒窗口、300 秒轮次与 `max_alerts_per_run`/deferred 仍是覆盖瓶颈。
  - DNS 隧道唯一查询名 <8 的低频真实隧道可能漏检，合法 DKIM/DMARC/CDN 少量固定名重复查询不再触发；`dest_ip` 侧 SQL 仍只排除 `'::'`（未额外排除映射全零目的），模型侧 `analyze_scan` 仍用 `is_unspecified()` 跳过（`models.rs:1903`）。

## 新增持续更新规则源、规则源分组与规则级去重（2026-12-31，分支 `feat/rule-categories-dedupe`）

- **背景**：44.160 五天 CIC2017 整体召回 1.04%（Portscan/Hulk/DDoS/SQLi 偏低）后决定新增 5 个持续更新源；前端规则源按 IPS 规则 / URL / 恶意工具三类分组；`rules update` 多源合并做规则级去重，避免重复告警与跨源同 SID 直接拒绝更新。
- **配置与源**：`config/sentinel.example.toml` 在默认四源后显式追加 5 个 `enabled = true` 源：`pawpatrules`（`tar.gz`，CC BY-NC-SA 4.0 站点原文含非商用限制，OISF 索引标 CC-BY-SA-4.0 不一致以站点为准）、`the-hunters-ledger/open`（`rules`，CC-BY-4.0，需 Suricata ≥8.0.0）、`offseq/mirage`（`tar.gz`，CC-BY-4.0，需 Suricata ≥8.0.0）、`ipfire/dbl`（`tar.gz`，CC-BY-SA-4.0）、`julioliraup/antiphishing`（`tar.gz`，GPL-3.0，示例 URL 指向上游 main 分支）；条目旁注释各源许可/非商用限制/引擎要求。`default_rule_sources()` 仍是默认四源（仅未写 `[[rules.sources]]` 时生效）；`config.rs` 的 `example_file_matches_defaults` 测试同步为“默认四源 + 5 个示例额外源”，其余字段仍与默认一致。`rules::source::license_for` 为 5 个新源补固定映射（`CC BY-NC-SA 4.0`、`CC-BY-4.0`、`CC-BY-SA-4.0`、`GPL-3.0`），`rule_sources.license` 与文档一致。
- **后端去重（`crates/sentinel/src/rules/parse.rs`、`mod.rs`）**：`content_key(&Rule)` 由 action、protocol、5 个 header 字段与除 `sid`/`rev` 外的 options 按原顺序用长度前缀拼接生成，解析层已 trim 空白；`dedupe_rules` 每个候选只计算一次 key 并在两阶段复用（一次性 key 与 SID 唯一表一起保存）。`dedupe_rules(&mut Vec<Rule>) -> DedupeReport { removed_same_sid, removed_same_content, warnings }`：先按 SID 保留先出现者（同源/跨源一致），内容不同记 warning（同源 `SID X appears more than once in source "a"; keeping the first occurrence and dropping the later copy`；跨源 `SID X appears in "a" and "b"; keeping the earlier copy from "a" and dropping the later copy from "b"`）；再按 `content_key` 对不同 SID 相同检测内容只保留第一条并计数；候选顺序保持。`run_update_inner` 在 `usable_sources==0 || candidate.is_empty()` 早退之后、第一次 `find_sid_conflicts` 之前调用一次，在 `overrides.apply` 之后、第二次 `find_sid_conflicts` 之前再调用一次；两阶段 `DedupeReport` 累计后统一输出（`extend_dedupe_report`），单次更新最多 20 条逐条 warning + 一条省略计数 + 一条 info 汇总。`find_sid_conflicts` 保留跨源 fatal 原语义作为兜底（其文案/注释注明管线先 `dedupe_rules` 保留先出现者）。
- **计数口径、优先级与迁移**：`rule_sources.rules`、`rules status`/`list-sources` 与 `manifest.sources[].rules` 为各源去重前解析/下载条数，各源之和可能大于最终 `rules_total`；`manifest.overrides.local` 为加载的本地规则条数（`disable.conf` 与第二次去重之前），不一定是最终 `local` 条数。`overrides.apply` 将本地 `*.rules` 追加到远程源之后，再统一应用 `disable.conf`/`enable.conf`/`modify.conf`；第二次去重时本地规则若与远程源同 SID 或同检测内容保留先出现的远程源副本。`disable.conf` 的 `source:` 选择器只作用于应用覆盖时尚存在的规则，已被第一次去重丢弃的副本不再参与选择（按来源禁用该副本不会禁用另一来源保留下来的规则）。旧版本首次升级时旧 manifest 的 `rules_total` 含去重前重复规则，去重后的候选可能低于 `min_rules_ratio` 默认 0.5，需执行一次 `rules update --force` 完成迁移。
- **前端分组（`web/src/lib/rules/format.ts` 等）**：`ruleSourceCategory(name)` 返回 `ips`/`url`/`tool`/`other`（未知→other），`ruleSourceCategoryLabel` 返回「IPS 规则」「URL」「恶意工具」「其他」，`groupRuleSources` 按 ips→url→tool→other 固定顺序分组、保留原索引并隐藏空组。映射：ips=`et/open`、`local`、`pawpatrules`、`the-hunters-ledger/open`；url=`abuse.ch/urlhaus`、`ipfire/dbl`、`julioliraup/antiphishing`；tool=`abuse.ch/threatfox`、`abuse.ch/sslbl-cert`、`offseq/mirage`、`ipsum`、`abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3`。新源显示名/描述（无品牌词）：扩展检测规则 / 威胁活动检测规则 / 攻击者情报规则 / 恶意域名拦截规则 / 钓鱼站点拦截规则，对应描述见 `format.ts`；`SOURCE_DISPLAY_KEYS` 与消息翻译 `RULE_SOURCE_KEYS` 同步。`RuleSourcesPanel.svelte` 以 `[data-rule-source-group]` 分组标题 + `data-rule-source-description` 渲染（无 `rule-source-row`/`data-source-index`）；`SettingsForm.svelte` 同样分组，并保留 `data-testid="rule-source-row"`、原始 `data-source-index`、`data-rule-source-description` 与单个 `role=list aria-label=规则源列表`。
- **客户侧去品牌**：`web/src/lib/alerts/group.ts` 的 `GROUP_RULE_SOURCE_KEYS` 加入 5 个新源 key，避免告警组/被动资产画像显示「其他规则」；`alerts/format.ts` 的 `UPSTREAM_DOMAIN_PATTERNS` 新增 `pawpatrules.fr`、`the-hunters-ledger.com`、`offseq.com`、`ipfire.org` 与 `github.com|githubusercontent.com/julioliraup` 路径，`UPSTREAM_REMOVE_PATTERNS` 新增 `pawpatrules`/`paw`/`patrules`、`the-hunters-ledger`/`hunters-ledger`、`offseq`、`mirage`、`ipfire`、`dbl`、`julioliraup`、`antiphishing`，并拆出 `redactUpstreamDomains` 供 anomaly 先整段移除域名；`alerts/anomaly.ts` 的 `STRONG_BRAND_TOKEN_PATTERN` 补新品牌（短 token `paw`/`dbl` 带字母边界，避免破坏 `spawn` 等普通词）。`redactUpstreamNames` 继续覆盖原始 JSON 预览/签名，原始记录 mock 与单测断言脱敏。
- **文档与页面**：`/about` 补 5 条来源链接+许可并更新日期为 2026-12-31；同步 `docs/{INSTALL,ADMIN,USER,ARCHITECTURE,CHANGELOG,THIRD_PARTY,KNOWN_ISSUES,UAT}.md`、`web/README.md`、`deploy/rules/{LICENSES,README}.md`、`config/sentinel.example.toml` 注释与 `CONTEXT.md`。旧「SID 冲突 fatal 拒绝」口径改为先去重保留先出现者、内容不同 warning；INSTALL/配置/UAT 说明 9 源（默认 4 + 5 新源）、许可与 Suricata ≥8.0.0 要求；ADMIN/README/CONTEXT 写明来源计数口径、`overrides.local` 口径、local 优先级、`disable.conf` source 选择器限制与首轮 `--force` 迁移提示。未改后端 API/OpenAPI、未加配置键。
- **审查修复与取舍（Saturn 2 major + 8 minor）**：major1 客户侧去品牌白名单/域名清理/异常证据品牌/token与单测/e2e raw mock 已落地，并修正 anomaly 先拆域名再 token 清理，避免新源 URL 退化成 host 片段；major2 文档旧口径已更新（INSTALL/README/KNOWN/ARCH/web README/UAT/config 注释）。minor1 `license_for` 已补 5 映射并删除 4 处「未加映射」说明；minor2 来源计数按去重前下载量 + `overrides.local` 同理说明（未改按源记录去重后保留数）；minor3 两阶段报告累计后统一限流/一次汇总；minor4 同源/跨源 warning 文案与 `find_sid_conflicts` 注释明确「先去重、保留先出现者、仅兜底」；minor5 local 追加与 `source:` 选择器限制写入 ADMIN/README/CONTEXT；minor6 首轮 `min_rules_ratio` `--force` 写入 CHANGELOG/CONTEXT/ADMIN/README；minor7 本小节校正 `rule-source-row`/`data-source-index` 仅 SettingsForm 拥有、info 单次汇总与上述缺口/取舍；minor8 与 major2 合并处理。可选性能项已做（每个候选 key 只算一次）；补 `crates/sentinel/tests/rules_pipeline.rs` 管线级去重测试（同源同 SID、跨源同 SID、不同 SID 同内容、local 同 SID 保留远程源、manifest/来源 pre-dedupe 计数）。
- **测试与验证**：`parse.rs` 新增/更新 `dedupe_*`、`content_key_*`、冲突文案单测；`source.rs` 许可映射断言；`group.test.ts`/`format.test.ts`/`anomaly.test.ts` 覆盖新源与品牌脱敏；e2e `rule-source-labels.spec.ts` 校验分组标题顺序与空组隐藏，`about-license.spec.ts` 校验新许可/链接/日期，`no-upstream-names.spec.ts` 增加新品牌禁词与 `/raw` mock 断言，`flows.ts` 补源名映射，`about-footer.test.ts` 同步日期与新源断言。测试服务器（`scripts/remote.sh`）结果：`cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib rules` **164 passed / 0 failed / 2 ignored**；`cargo test -p sentinel --lib config::tests` **43 passed / 0 failed**；`cargo test -p sentinel --test rules_pipeline pipeline_dedupes_same_sid_and_content_before_and_after_overrides` **1 passed / 0 failed**；`bash scripts/ci.sh web` 通过（lint、svelte-check 0 errors/0 warnings、Vitest **95 文件 / 1216 用例**）。Playwright 浏览器 e2e 本轮未成功执行（环境 ClickHouse default 用户口令 401 REQUIRED_PASSWORD，与上轮一致；仅静态同步），未跑全量 `cargo test --workspace`。

## 规则归档数据文件随版本落盘与慢速下载重试（2026-12-31，分支 `feat/rule-aux-data-files`）

- **背景**：44.160 上 `rules update` 因 `detect-dataset: failed to set up dataset 'pawpatrules_chrome_l'` 失败：归档解包只保留 `.rules`，候选/版本目录缺数据文件；同时 URLhaus 导出 206 MiB 在 44.160 约 15.5 KiB/s（约 3.8h），旧 `DOWNLOAD_TIMEOUT` 75 分钟单请求总超时必然失败，瞬时连接错误也无重试。44.160 只读核对 tar 清单：`pawpatrules` 为 `rules/*.rules` + `rules/pawpatrules_*.lst`（引用 basename）；`offseq/mirage` 为 `rules/mirage.rules` + `rules/datasets/{ips,paths,sha256,uas}.lst`（引用 `datasets/...`）；`ipfire-dbl` **没有 `rules/` 前缀**，成员为 `ads.rules`、`datasets/ads.txt` 等（引用 `datasets/<name>.txt`）。
- **归档数据文件提取（`crates/sentinel/src/rules/source.rs`）**：新增 `AuxFile`/`ParsedPayload` 与 `parse_payload_with_aux`；`parse_payload` 保留为只要规则。tar.gz 除 `.rules` 外收集 `.lst`、`.txt` 成员（原样字节，不做 base64/类型校验；其他扩展名忽略，`archives_only_load_rules_members` 语义保持）。路径经 `validate_member_path` 校验（绝对路径、`..`、符号链接/硬链接/FIFO 等非普通文件拒绝），规范化后剥离一层前置 `rules/`（`rules/*.lst`→`*.lst`、`rules/datasets/*.lst`→`datasets/*.lst`、`rules/rules/x.lst`→`rules/x.lst`、无前缀 `datasets/*.txt` 不变）。单成员沿用 64 MiB，数据文件总量新增 `MAX_AUX_TOTAL_BYTES = 128 MiB`（归档内重复路径仍保守计入总量）；写盘前 `validate_aux_file_path` 拒绝非 `.lst/.txt` 扩展名、非 UTF-8 组件、任何路径组件命中 `sentinel.rules`/`manifest.json`/`rules.jsonl`（含 `manifest.json/x.lst`），并检测同归档/聚合结果内父子路径冲突（`a.lst` 与 `a.lst/x.lst`）。同归档同相对路径先出现者保留，后者计入 `aux_duplicates`，内容不同额外记 warning（`ParsedPayload.aux_warnings`，管线汇总日志）。`aggregate_aux_files` 按源配置顺序聚合：同相对路径先出现源保留，同内容计 duplicate，不同内容或父子路径冲突计 conflict 并生成 warning（日志最多 20 条详情 + 省略计数 + info 汇总，`log_aux_report`）；跨源聚合总量上限 `MAX_AGGREGATE_AUX_BYTES = 256 MiB`，超限由管线走 `fail()` 拒绝本轮更新；聚合期间内存峰值约 2×（各源解析结果 + 去重副本）。
- **管线与版本（`rules/mod.rs`、`rules/versions.rs`）**：`run_update_inner` 下载成功、304（读 last_good 归档重新解析）、last_good cached 回退三条路径统一用 `parse_payload_with_aux` 取 aux；候选聚合后写入 `staging/run-*/` 与 `candidate.rules` 同目录并保留相对路径（`suricata -T` 相对规则文件目录解析）；写 candidate/aux 失败走 `fail()` 记录并释放锁。`--check` 仍零写入（不建 staging/不写版本/不写缓存/不写 status），message 在 aux 有变化时附 `data files +A -R ~C` 计数。`versions::write_version` 增加 `aux_files: &[AuxFile]` 参数，写盘前再次校验路径/保留名/重复/父子冲突，中途失败会删除本次新建的版本目录（不留半成品）；校验后写 `versions/<name>/<relpath>` 与 `sentinel.rules` 同级（`current/datasets/...` 可被运行期按 `default-rule-path` 找到）；`VersionManifest` 未改，`list_versions` 仍按三件套判定，旧版本无 aux 合法；prune/rollback/reload 失败删除均沿用整目录。规则 diff 为 0 时额外比较当前版本 aux 文件集合与字节（收集当前版本 aux 失败按有变化/重建处理，`--check` 保守报告 unreadable），aux 变化（含增删）仍生成新版本并 reload，避免只有 `.lst` 变化的上游永远不生效。`commit_download` 仍在聚合上限/候选校验之前写 `last_download`，被拒候选（含聚合超限）保留最后下载缓存，`last_good`/`current` 不变。本地 `overrides_dir` 不支持 `.lst`。
- **下载健壮性（`source.rs` HttpFetcher、`mod.rs` 预算）**：移除 75 分钟单请求总超时；`HttpFetcher` 使用 `connect_timeout(30s)` + `read_timeout(180s)`（reqwest 0.13.5，每次成功读取重置），慢但持续有数据可完成。同一次 fetch 仅对瞬时错误重试 3 次（`FETCH_RETRY_DELAYS = 2s/5s/10s`；测试可通过 `build_with_options` 注入短延迟）：`is_timeout()`、非 TLS 的 connect/DNS 错误、明确 body 流中断（reset/incomplete/unexpected eof 等）；TLS 证书/rustls 握手错误、Builder/非法 header、HTTP 非 2xx/304、重定向策略/SSRF 拒绝与超限不重试。错误仍走 `SourceError::Http` 显示 `{name}: download failed: ...`，文案按 `timeout:`、`connection error:`、`response body timeout:`、`response body error:` 区分；body 中途失败重试是整份重下，不是断点续传。`MAX_SOURCE_BYTES` 保持 256 MiB（206 MiB 余量约 50 MiB，未上调，避免内存峰值扩大）。`UPDATE_BUDGET` 下限改为 8 小时，`update_budget = max(8h, check_timeout_ms + 2×reload_timeout_ms + 120s)`（多源共享）；锁检查：`<rules_dir>/.lock` 为非阻塞 `flock`，无 stale owner/超时回收机制，整个 `run_update` 期间持有；外层 `tokio::time::timeout(budget)` 到期会 drop 锁并写失败，connect/read 超时负责发现停滞连接，不会把持续有数据的慢下载误判为卡死；`serve` 调度循环等待期间每 30s 复查状态，取 `min(scheduled, retry)`（retry 更晚不会推迟 daily slot），状态读失败保留上次 retry deadline，使手动更新失败写入的 `next_retry` 能提前生效（`STATUS_POLL_INTERVAL`、`effective_next`、`refreshed_retry` 单测）。
- **测试与验证（开发服务器 `scripts/remote.sh`）**：`cargo fmt --all -- --check`、`cargo clippy -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib rules` **185 passed / 0 failed / 2 ignored**（新增 `archives_extract_auxiliary_data_files_with_relative_paths`、`archive_rules_prefix_strips_one_layer_and_ignores_empty_rules_dir`、`unsafe_or_oversized_auxiliary_members_are_refused`、`duplicate_auxiliary_paths_in_one_archive_keep_the_first_and_record_it`、`auxiliary_total_size_is_capped`、`cross_source_auxiliary_conflicts_keep_the_first_source`、`aggregate_auxiliary_parent_child_conflicts_and_size_limit`、`http_fetcher_retries_transient_connection_and_body_errors`、`http_fetcher_retries_exhausted_reports_connection_error`、`http_fetcher_does_not_retry_http_error_status`、`http_fetcher_reports_response_body_timeout`、`http_fetcher_does_not_retry_non_transient_tls_handshake_errors`、`transient_io_kinds_are_classified_narrowly`、`auxiliary_data_files_are_written_and_visible_through_current`、`write_version_rejects_unsafe_auxiliary_paths`、`write_version_rejects_parent_child_auxiliary_paths`、`write_version_removes_the_new_directory_when_writing_fails`、`update_budget_keeps_its_eight_hour_floor`、`retry_deadline_ignores_expired_exhausted_and_missing_retries`、`effective_next_never_delays_the_daily_slot`、`a_failed_status_read_keeps_the_previous_retry_deadline`、`unreadable_current_aux_files_are_treated_as_a_change`；并扩展 `archives_only_load_rules_members`、`source_size_limits_allow_expected_abuse_ch_exports`）；`cargo test -p sentinel --lib config::tests` **43 passed / 0 failed**；`cargo test -p sentinel --test rules_pipeline` **24 passed / 0 failed**（新增 `auxiliary_data_files_are_staged_installed_aggregated_and_rolled_back`、`auxiliary_data_files_survive_304_and_cached_fallbacks`、`auxiliary_only_changes_create_a_version_reload_and_rollback`、`cross_source_auxiliary_conflicts_keep_the_first_source_in_pipeline`）；`cargo test -p sentinel --test rules_readonly` **6 passed / 0 failed**；`cargo test --workspace` 通过（默认 ignored 未跑）。
- **已知限制/未决项**：数据文件只来自归档、不做内容/base64 校验（由 `suricata -T`/运行期判定）；多源同路径/父子冲突只保留先出现源并 warning；跨源聚合总量 256 MiB（超限本轮失败），聚合峰值内存约 2 倍，且 `aux_diff_against_current` 会把当前版本 aux 全部读入内存（与聚合峰值叠加；当前约 27 MB 级可接受，后续可改哈希/流式比较）；每版本额外占用数据文件磁盘（`ipfire/dbl` 约 27 MB/版本，5 版本约 135 MB）；8 小时预算下多源同时极慢仍可能超时；body 中途失败重试整份重下非断点续传；未改 API/OpenAPI/配置键/Web/默认源列表，未部署/未实跑 44.160 真实更新。
