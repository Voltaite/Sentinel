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
- `warn` 是「能用但生产前应处理」：promiscuous 未开（P1 尚未抓包）、`rmem_max`/`netdev_max_backlog` 偏低、目录权限允许 group/other 写、路径尚未创建但父目录可写、非 root 且没有 `CAP_NET_RAW` 等。
- 「全绿」指 **0 fail**；warn 数量不参与退出码，但报告会逐条列出。P1 验收里为达到 0 fail 做的主机准备：
  - `net.core.rmem_max`、`net.core.netdev_max_backlog` 调到检查阈值以上；
  - 抓包网卡（验收用 `lo`）打开 promiscuous；
  - 以 root（或带 `CAP_NET_RAW`）运行 `doctor`，并让数据/日志/运行/PCAP 目录可写；
  - ClickHouse 在 `127.0.0.1:8123` 可达，`sentinel` 库已迁移。

## P1 明确不做

- 认证与鉴权、会话/API token 落地（表结构已在 SQLite，但无接口）。
- SSE 告警流。
- PCAP 提取与 `pcap_ref` 填充（列留空）。
- 资产表、GeoIP、规则来源（`rule_source` 等列留空）。
- `stats` / `anomaly` / 未知类型入库：只计数，不写表。

## 延期到 P2 的已知债

- `storage.clickhouse.flush_interval_ms` 只有配置与校验，没有定时 flush：回放按 `flush_max_rows` 或结束时落盘。
- EVE 行长没有上限；也没有针对超长行的 clone 优化。
- keyset 查询的 `SELECT` 用不到 `ORDER BY` 前缀优化（当前数据量与排序已够用）。
- `rule_sources` 的分区语义尚未确定（目前按 PLAN 建表，P1 不写）。
- `schema_migrations` 的并发去重未做：多进程同时迁移理论上可能重复应用。
- 仓库缺 `LICENSE` 文件（Cargo 元数据已声明 Apache-2.0）。
