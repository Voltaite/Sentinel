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
- **abuse.ch Auth-Key 不进 URL**：`[[rules.sources]]` 用独立 `auth_key`
  发送 `Auth-Key` 请求头；`SourceState`、`status.json`、manifest、
  `rule_sources`/`rule_updates`、`--json` 和日志里的 URL 一律去掉 query（以及
  `user:pass@`），只保留公开 URL。URL 里出现 `?auth-key=`/`?api_key=` 之类
  参数会 warn。`RuleSourceConfig` 的 Debug 把 URL 脱敏、key 显示为 `***`；
  `Serialize` 省略 `auth_key`，所以 `config check` 的回写不会带出 key。HTTP
  自动重定向已关闭，改为手动最多 5 跳，只有同 scheme+host+port 才保留
  `Auth-Key`；HTTP 错误 body 截到 200 字符并去掉 URL query。2026-10-21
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
  域名解析后再校验一次；`Auth-Key` 仍只对同 origin 发送。`rules.sources[].url`
  的 query 含 `auth/key/token/secret/password/sig` 类参数在运行时直接报错并
  提示改用 `auth_key`（尚未前移到配置校验）。
- **CH 写入超时与总预算**：`ClickHouseStore` 的查询/插入统一用
  `tokio::time::timeout(operation_timeout_ms)` 包住（迁移锁查询与
  `insert_row` 都在内）；`run_update`/`run_rollback` 外层 15 分钟总预算，超时
  先释放 `.lock` 再记失败。
- **`rule_sids` 整集合一个 SQLite 事务**：upsert 与 stale SID 删除在同一次
  commit（原分块删已移除）。
- **解压上限**：所有 tar 成员（含被跳过的）先按 header size 预检累计 512 MiB
  与 10000 成员上限，gzip 实际解压输出再由计数 reader 限制（单成员 64 MiB）。
- **`--check` 真正只读**：`load_state(read_only=true)` 遇损坏状态文件只 warn 不
  改名 `.bad`；URL 变化只读路径不清缓存；不取锁、不写状态/CH/版本。
- **`verify_current` 取非阻塞 `RulesLock`**，被占用就跳过记 debug；`run_update`
  已持锁时走内部 locked 版本。回滚失败切回 current 后用 current manifest 的
  `rules_total` 作 reload 期望条数。
- **`reload_and_inspect`** 的 `ruleset-stats`/`ruleset-failed-rules` 都套
  `reload_settle_ms` 剩余预算，不再各吃 180s 命令超时。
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
- **应用壳与路由**：浅色驾驶舱（中文优先、顶部栏 + 侧栏 + 窄屏换行导航，
  无横向滚动）；`/` 重定向 `/alerts`；`/alerts` 只调用真实 `listAlerts`，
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
  PCAP。快捷键 `/` 聚焦搜索、`j/k` 切换选中（抽屉打开时同步切换详情）、
  `Enter` 打开详情、`a` 确认、`c` 关闭、`Esc` 关闭抽屉；输入框焦点下屏蔽
  其余快捷键，但抽屉打开时 `Esc` 在 textarea/input/select 中仍关闭抽屉。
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
  - 列表不显示未打开告警的持久 triage 状态；状态缓存只来自已打开抽屉或
    已执行处置动作的告警。
  - 抽屉内抑制列表与 PCAP 列表都只请求前 50 条；抑制列表有截断提示，PCAP
    列表未做“加载更多”。
  - svelte-check 有 2 个 `state_referenced_locally` 警告（详情组件按
    `selectedKey` 重挂载，初始捕获是有意行为）。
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
  标签兜底“未分组”，超 48 节点隐藏文字标签，`truncated=true` 提示仅 Top 关系）；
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
  本地覆盖/自定义规则读写接口；`RuleSourceView` 无独立源类型字段；任务状态
  为进程内状态，重启丢失。
- **资产页 `/assets`**：`GET /api/v1/assets` 一次返回全部资产（后端无分页
  参数），按后端顺序展示名称、类型、关键级别、group/owner/tags/description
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
  spool、存储/PCAP 分组展示，提供总体健康徽标（storage/schema/ingest/eve）、
  `eve_connected`、ClickHouse 与 schema 徽标、队列与 spool 占用进度条、累计
  计数器告警着色、`pcap=null` 空态；全部原始响应折叠为 JSON。支持手动刷新
  与 3/5/10 秒可选自动轮询（默认关闭），`$effect` 清理 interval，组件销毁
  废弃在途请求；旧数据刷新失败保留当前内容并显示错误条。页面在渲染前对
  `capture`/`ingest`/`spool`/`storage`（以及非 null 的 `pcap`）做最小存在性
  判断，异常响应显示结构异常提示与原始 JSON 而不整页崩溃；`formatTimestamp`
  对空/无效时间显示为“—”。指标格式、结构检查与健康判定纯函数在
  `web/src/lib/sensor/format.ts`。
- **传感器契约缺口（页面显式标注）**：后端未提供瞬时 pps、带宽、EVE 延迟、
  磁盘剩余空间字段；页面“平均包速率”由累计 `kernel_packets` ÷
  `capture.uptime_seconds` 推算，丢包占比同样基于累计计数；磁盘只展示 spool
  `bytes/max_bytes` 与 `files/max_files` 预算占用。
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

- **desired 与版本表**：`settings_desired` 是单行（`id=1`）的脱敏 TOML（`config_toml`）、已配置密钥键名 JSON（`secret_keys`）与更新者/时间；首次 PATCH/导入/启动 seed 时从配置文件初始化（`ensure_initialized`），未初始化的 GET 直接以文件配置作为 desired 只读视图且不写库。`config_versions` 每次 apply/rollback/import 尝试递增 `version`：成功行 `status='applied'` 并把旧 `applied` 改为 `superseded`，成功后 `settings_desired` 对齐到该版本；校验/生成/提交失败记录 `status='rejected'`（`status_message` 为摘要），并把 `settings_desired` 与 pending secret 恢复到上一 applied 基线。版本行包含 `diff`、`config_toml`（脱敏快照）、`secret_keys`、`files`（路径+SHA-256）、`source_version`、`actor_id`/`actor_username`；列表按 `version DESC`，`limit` 1–500（默认 50）。
- **PATCH/PUT 与 apply**：`PATCH /api/v1/settings`（PUT 别名）按 `SettingsPatch` 字段部分合并到 desired、校验 `Config::validate` 并落库，不生成文件也不激活；`POST /api/v1/settings/apply` 再校验配置、生成运行时文件、以临时文件+rename 原子替换、记录版本、提交 pending secrets 并激活热更新项；`?regenerate=true` 即使无草稿变更也重生成文件，作为 drift 修复入口。rejected 记录时机需要区分：`PATCH` 的字段/配置校验失败直接返回 400，不写 `config_versions`；`rollback` 目标状态不符或无快照的 409（以及版本不存在的 404）在进入 apply 前返回，也不产生 rejected 行；`import` 的 TOML 解析、大小（≤256 KiB）/secrets 条数（≤128）、密钥键、bootstrap 与候选配置校验都在进入 `apply_locked` 前返回 400，不产生 rejected。只有 `apply` 的候选 `Config::validate`/bootstrap 校验失败（先 `fail_apply` 记录 rejected 并把 desired/pending secret 恢复到上一 applied 基线，再返回 400），以及 `import`/`rollback` 已写入 desired 并进入 apply 流程后的校验、生成文件、写入文件、secret 提交或 SQLite 版本事务失败才记录 rejected 版本。校验类错误统一 400 `invalid_argument`（带 `field`，`config_validation_error` 取第一条问题冒号前的键，多个问题用 `; ` 拼接）；校验通过之后的生成文件/写入/secret 提交/事务失败才返回 500 `code=apply_failed` 固定文案 `configuration apply failed; previous version preserved`，具体详情只写日志。进入 apply 流程后的失败保留上一版本并留 rejected 版本供查看。
- **bootstrap 键不可改**：`paths.{data_dir,log_dir,run_dir,pcap_dir}`、`server.bind`、`server.web_root`、`storage.sqlite.path`、`suricata.{binary,eve_socket,socket_group,command_socket,config_path,reload_command}`、`doctor` 由 `ensure_bootstrap_unchanged` 在 apply 与 import 时拒绝修改（400 `invalid_argument`，`field` 为该键）；PATCH schema 本身不暴露这些键。`GET /api/v1/settings` 也不返回 bootstrap 字段，只返回可编辑摘要与规则源摘要。
- **secret 存储与掩码语义**：secret 值不写入 SQLite、版本快照、diff、导出、日志或审计。活动值在 `paths.data_dir/secrets/active`（目录 0700/文件 0600，可用 `SENTINEL_SECRET_DIR` 重定位），草稿值在 `secrets/pending`（`*.clear` 标记显式清除），只读回退可读 `$CREDENTIALS_DIRECTORY`。PATCH/import 省略或 `"***"` 保持、`""` 清除、其他值设置；只有成功 apply 才把 pending 提交到 active 并清空 pending，apply 失败回滚 pending。GET 仅返回 `storage_clickhouse_password="***"`（或空串）+ `storage_clickhouse_password_configured`，规则源只返回 `auth_key_configured` 与脱敏 URL。diff 只出现 `# secret <key>: configured / updated (***) / cleared` 注释；回滚只恢复非 secret 配置，当前已保存的 secret 值保留（`apply_secrets` 用当前 keys），diff 带 `# rollback restores non-secret configuration only; stored secret values are kept`。
- **生成文件与 drift**：每次 apply 生成 5 个文件：`<paths.run_dir>/suricata.yaml`、`<paths.data_dir>/generated/rules-include.yaml`、`retention-policy.json`、`syslog.json`、`sentinel.toml`（脱敏）。写入前校验目标位于受控目录、拒绝符号链接/非普通文件，保留旧内容以便失败回滚；每版本记录文件路径与 SHA-256。GET/apply 后按 `drift_for_files` 比较磁盘实际哈希，文件缺失或内容不同即 `drift=true` 并在 `drift_files` 列出（expected/actual/exists）；修复入口是 `POST /api/v1/settings/apply?regenerate=true`。
- **热改 vs 需要重启**：`changed_keys` 把 `syslog.*` 与 `pcap.{retention_days,max_bytes,disk_high_watermark,per_flow_max_bytes,extract_before_sec,extract_after_sec}` 标为 hot，其余（采集、ingest、storage、auth、rules、geoip、`pcap.enabled/ring_dir/flows_dir/full_capture_ring` 等）非 hot。hot 键只有在对应 runtime hook 已挂载（syslog forwarder/service、PCAP runtime）时才进 apply 响应的 `applied_runtime`（syslog 重建 sender 并优雅关闭旧实例，PCAP 更新 runtime）；`needs_restart` 按进程启动配置与当前 applied 快照的差异计算（不限于本次 apply），GET 与 apply 都返回，必须重启 `sentinel serve` 才生效。
- **错误摘要化与校验**：`SettingsError::InvalidField`/`InvalidConfig` 映射 400 并带 `field`（配置校验取第一条消息冒号前的键，例如 `capture.threads`，多个问题以 `; ` 拼接）；`ApplyFailed`/`Internal` 只回固定摘要，详情写 tracing error；404/409 分别用于不存在的版本与不可回滚版本（仅 `applied`/`superseded` 且有快照可回滚）。diff 构建上限 512 KiB / 2000 行 / 1e6 LCS 单元，超出时省略或截断并写中文/英文注释；读取版本时再次 sanitize 快照与 diff 中的 URL 凭据。
- **导入导出**：`GET /settings/export` 取最新 applied 快照（无则当前文件配置），`export_toml` 把已配置 ClickHouse 密码替换为 `"***"` 并列出 `secrets_configured` 键名；`POST /settings/import` 限制 TOML ≤256 KiB、secrets ≤128 项，校验 TOML、bootstrap、支持密钥键（`storage.clickhouse.password`、`rules.sources.<name>.auth_key`），内联密码/auth_key 与 `secrets` 覆盖使用同一 `***`/空串/新值语义，移除规则源时清理其 auth_key；先写 desired 再 apply，校验失败 400 保留旧 desired。
- **审计与令牌**：settings 相关审计 `object_type='settings'`：`settings.update`（成功/失败）、`settings.apply`（成功 `object_id`=新版本号）、`settings.rollback`（`object_id`=目标版本号，成功/失败都记）、`settings.export`、`settings.import`（成功 `object_id`=新版本号）、`settings.syslog_test`（`object_id='syslog'`）；不记录任何 secret 值。`/api/v1/audit*` 与 `/api/v1/settings*` 读写都仅 admin（analyst/viewer 403 forbidden），`/audit` 为 `created_at DESC, id DESC` keyset 游标分页并支持 `action`/`actor_id` 精确过滤。`POST /settings/syslog/test` 用当前 applied config 构造 throwaway sender，`syslog.enabled=false` 回 409，收集端失败回 503。令牌：`GET /auth/tokens` 返回调用者名下令牌（任意已认证角色）；`POST /auth/tokens` 仅 admin（open 模式匿名回 403 `anonymous`），明文只在创建响应出现一次；`DELETE /auth/tokens/{id}` admin 可删任意、其他角色仅删自己的，成功 204；本地用户管理仍只有 CLI，无 HTTP 接口。

## P3 S6 前端设置页（S6，已完成切片）

- **路由与权限**：`/settings` 替换占位页，`nav.ts` 去掉 `pending` 标记；页面按 `effective_role === 'admin'` 判定权限（viewer/analyst 显示“仅管理员可访问配置管理”、角色说明与返回 `/alerts` 链接，不渲染表单也不发配置请求）。开放模式匿名身份（`effective_role=admin`）可查看配置，但令牌创建被禁用并显示匿名限制说明。所有请求经 `client.ts` 统一客户端（CSRF、Bearer、401 epoch、ApiError 字段保持原语义）。
- **配置编辑**：字段目录与中文标签在 `web/src/lib/settings/model.ts`，按采集与传感器、PCAP 提取、ClickHouse 存储、syslog 外发、GeoIP、规则调度、认证安全 7 组切换，覆盖当前 `SettingsPatch` 全部可编辑字段；`rule_sources` 只读展示（PATCH 无规则源字段），bootstrap 键列表只读说明（GET 不返回）。表单保存时只提交相对初始快照有改动的字段并做本地中文校验（含 pcap 单流上限 ≤ 总容量预算联合校验、ClickHouse URL 仅接受小写 http/https、syslog 主机 ≤255 字符、URL 模板 ≤4096 字符、导入 TOML ≤256 KiB / secrets ≤128 条）；ClickHouse 密码以“保持不变（省略）/设置新值/清除（发送空串）”三态处理，已配置值绝不回填，新密码拒绝空串与 `***`；导入/确认框不显示 secret 值。服务端 400 的扁平字段名（如 `capture_threads`）、点分键（`capture.threads`）、组合字段（`syslog.tls_cert and syslog.tls_key`）映射到表单字段，bootstrap/`body`/`config_toml`/`secrets` 作为页级或导入字段错误；修改字段或密码模式时清除该字段旧 server error；错误文案按上下文中文映射（含后端 `0.9 must be in (0.0, 1.0]` 形式、导入 262144 字节/128 条上限、回滚 409 的 rejected/无快照原因、403/404/409/500 apply_failed/503 syslog 等）。手动刷新成功后若无未保存草稿则 remount 表单显示最新 desired；有草稿则保留并提示表单基于旧快照，“重置更改”与横幅按钮都会放弃草稿并 remount 最新配置。编辑 `syslog_tls_key`/`syslog_tls_cert` 任一字段会同时清除两者的旧组合 server error。
- **Diff、应用、漂移与版本**：`web/src/lib/settings/diff.ts` 解析后端 `--- applied/+++ desired`、`#` 注释、`+/-/ ` 行，输出新增/删除/未变/备注中文标签、字段中文标签与计数（滚动区、折行，无横向滚动）；PATCH 后展示 `draft_pending` 与 diff 提醒需 apply。apply 结果展示响应字段 `version`/`status`/`message`、`applied_runtime` 热生效键、`needs_restart` 待重启键（附中文标签）、生成文件哈希与 diff（`applied_version` 是 GET /settings 摘要字段，不是 apply 响应字段）；drift=true 时列出文件（期望/实际哈希/缺失）并提供一键 `regenerate=true` 修复。版本历史展示时间、操作人（用户名/用户 ID/CLI）、状态徽标（applied/superseded/rejected）、来源版本、摘要、文件数；默认 `limit=50`，页面提供 50/100/200/500 条选择（契约上限 500，无更高分页，超过所选条数的历史需调大 limit 或直接按版本号查询详情）；详情按需 `GET /settings/versions/{version}` 展示 diff、`config_toml` 快照、secret 键名与文件哈希；回滚仅对 applied/superseded 提供两步确认，成功后提示并刷新，明确说明 secret 值保留当前、不随版本恢复；失败后刷新以便看到 rejected 记录。版本加载（loadAll/loadVersions）用独立票据避免并发写状态，标签切换与其它写操作在 saving/applying/rollingBack/导入/令牌写/syslog 测试进行中被禁用。
- **导入导出与 syslog 测试**：导出调用 `GET /settings/export` 展示格式/时间/版本/已配置密钥键名/脱敏 TOML，可复制或下载 `sentinel-settings-v<version>.toml`；导入粘贴 `config_toml` 与可选 `key=value` secrets 行（`***` 保持、空串清除、其他新值），校验并展示两步确认摘要（TOML 字节数、secret 键名与动作标签，不显示值），确认后 `POST /settings/import` 并立即刷新结果；bootstrap 只读键与 `***`/空串语义在页面明示，400/500 中文错误展示。syslog 测试卡片调用 `POST /settings/syslog/test`，展示目标 host:port/protocol 或 409/503 中文提示。
- **审计与令牌**：审计标签页按 `GET /audit` 的 `limit`/`cursor`/`action`/`actor_id` 查询（每页 20/50/100/200）；点击“查询”时记录实际提交的 `{limit, action, actor_id}` 快照，“加载更多”只用该快照加 `next_cursor`，若筛选输入与快照不一致则禁用加载更多并提示先重新查询，首屏错误与加载更多错误分离；展示时间、操作者、动作中文标签、对象、结果徽标、来源 IP 与行 ID，不展示未返回的敏感细节。令牌标签页列出当前账号令牌（列表加载与创建后刷新用 requestId 防竞态）、创建表单（name/scope/ttl_days 1–3650 校验）、创建成功后高亮一次性明文并提示只显示一次（可复制，关闭后不可再查看）、吊销两步确认（204 才成功，404 提示并刷新）。页面顶部（所有标签页可见）和令牌面板都说明本地用户管理仅通过 CLI `sentinel user add/reset/...`、无 HTTP 用户接口；令牌列表只含本人令牌。后端 RBAC 现状：GET /auth/tokens 与 DELETE /auth/tokens/{id}（仅本人）对任意已认证角色可用，POST /auth/tokens 仅 admin、DELETE 允许 admin 删任意（open 模式匿名写返回 403 `anonymous`）；前端 `/settings` 页面只对 admin 展示，非 admin 看不到令牌区域。
- **测试与已知缺口**：新增 `settings/model.test.ts`（表单映射、dirty 只传改动字段、本地校验含 pcap 联合/URL 小写/syslog 长度、secret 三态与边界、分组计数、权限/匿名令牌限制、错误字段映射、范围/导入上限/回滚 409 中文映射）、`settings/diff.test.ts`（diff 解析、标签、注释本地化、计数）、`settings/format.test.ts`（版本/审计/令牌格式化、导入 secrets 解析与动作、导出文件名/模板、导入字节/条数上限、令牌表单输入构建）、`api/settings.test.ts`（settings/apply/versions/rollback/export/import/syslog/audit/tokens 端点 URL、query、body、CSRF、204/400/409/401 epoch）。`ci.sh web` 全通过且 `svelte-check` 0 errors（仅保留原有 `AlertDrawer.svelte` 2 个警告），`pnpm -C web build` 通过；Vitest 仍为 node 环境，未做 DOM/浏览器 E2E 与 1920/1440/1080/720 视觉验收，未对测试服务器 running `sentinel serve` 做真实交互冒烟。契约与已知缺口：本地校验只是前置提示，后端配置校验仍是最终裁决，部分约束（URL 完整语法/端口/跨字段关系等）以后端 400 field 映射与中文文案为准；导入 TOML 字节数按 trim 后的文本估算（后端最终校验原始请求体）；GET /settings 不返回 bootstrap 字段；PATCH 不包含规则源；审计行无独立 details 字段；令牌列表不返回他人令牌；无 HTTP 用户管理接口；导入 secrets 文本行首尾空白会被忽略（不适合需要保留首尾空白的密钥）；版本历史无翻页、单次最多取 limit=500。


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
    `group:__ungrouped__` 无筛选值返回 null）。驾驶舱点击 Top 来源/目标行与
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
  `SENTINEL_TEST_CLICKHOUSE_PASSWORD=sentinel-dev-clickhouse` 提供）：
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


## P3 S8 端到端测试、全量门禁与文档收口（已完成切片）

- **G3 对应实现**：登录/session/CSRF/401 见 S1（后端认证/RBAC 见 P2）；告警
  triage（筛选进 URL、SSE、详情抽屉、确认/关闭/备注/抑制、PCAP 下载、快捷键、
  角色只读）见 S3，`flow_id`/`alert_id` 字符串化与共享筛选参数见 S9；驾驶舱
  统计模块与点击筛选联动见 S5/S9；规则/资产/传感器页见 S7；设置页（查看/编辑/
  脱敏/apply/rollback/版本/导入导出/审计/令牌）见 S4 后端与 S6 前端。响应式与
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
  - 用例（11 个，workers=1 顺序执行）：`auth-flow.spec.ts` 覆盖未登录跳转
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
    （目录 0700/文件 0600，`SENTINEL_SECRET_DIR` 可重定位），草稿在
    `secrets/pending`，只读回退读 `$CREDENTIALS_DIRECTORY`；不实现系统
    keyring/Secret Service（headless 守护进程无桌面 session bus，systemd
    credentials 只读挂载无法作为可写主存储）。见 `crates/sentinel/src/settings.rs`。
  - **流量/事件页面未做 UI**：后端已有 `GET /api/v1/flows`、`GET /api/v1/events/{event_type}`
    （字符串 `flow_id` 已对齐），WebUI 没有 `/flows`、`/events` 页面入口；当前
    只在告警详情时间线/扩展字段中消费部分流与事件信息。
  - **规则页契约缺口**：无版本历史列表/可回滚版本查询接口；逐条规则 diff 明细/
    规则级历史只有 `last_update` 的 `rules/added/removed/changed` 计数与
    `task.message` 摘要；无本地覆盖/自定义规则读写接口；`RuleSourceView` 无独立
    源类型字段；任务状态只在进程内，重启丢失。
  - **传感器页契约缺口**：后端未提供瞬时 pps、带宽、EVE 延迟、磁盘剩余空间字段；
    页面“平均包速率”等由累计计数 ÷ uptime 推算并注明；`/api/v1/sensor` 的
    u64 计数器按 JSON number 传输，超过 2^53 浏览器会丢精度；空/无效时间统一
    显示“—”。
  - **资产与告警筛选**：`GET /api/v1/assets` 无分页参数，页一次返回全部资产；
    `GET /api/v1/alerts` 的 `q` 接受但忽略（页面已注明）；没有按 triage 状态
    筛选的参数（S9 已补 `src_ip`/`dst_ip`/`dst_port`/`asset_group`）；列表不显示
    未打开告警的持久 triage 状态；关联分组只有同流/同五元组/同源/同目标四组
    （无同手法分组），每组上限 200；详情接口不返回原始 EVE，抽屉的“原始数据”
    展示 API 告警 JSON；抑制与 PCAP 列表只取前 50 条。
  - **审计与用户/令牌**：审计行无独立 `details` 字段（只有 id/actor/action/
    object/result/source_ip/created_at）；本地用户管理仅 CLI
    `sentinel user add/reset/passwd/disable`，无 HTTP 用户接口；`/auth/tokens`
    后端 RBAC：GET 任意已认证只返回本人令牌，POST 仅具名 admin（开放模式匿名
    403 `anonymous`），DELETE admin 可删任意、其他角色仅删本人（匿名 403），
    read scope 令牌按 viewer 上限处理；前端 `/settings` 仅 admin 展示，匿名身份
    可查看配置但不能创建令牌。
  - **设置页/前端测试**：版本历史无翻页、单次最多 `limit=500`；导入 TOML 字节数
    本地按 trim 后估算；PATCH 不包含规则源，GET 不返回 bootstrap 字段；本地
    校验只是前置提示、后端仍是权威裁决；`svelte-check` 保留 `AlertDrawer.svelte`
    的 2 个 `state_referenced_locally` 警告；Vitest 仍是 node 环境，没有组件级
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
    `filterFromSankeyNode` 等）及后端 `crates/sentinel/tests/dashboard.rs` 覆盖；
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
