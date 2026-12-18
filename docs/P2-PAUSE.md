# P2 暂停状态（2026-12-14）

P2 核心 IDS MVP 在门禁 G2 基本成立的节点暂停，未开 PR、未合并 main。本文件记录暂停时的实际状态，供几天后接着做。

> **2026-12-15 已恢复**，下面的「未完成 / 已知问题」是暂停时的快照。恢复后的补审修复、
> `/sensor` pcap 指标接线、P2 尾巴四项取舍已写进 `CONTEXT.md` 的「P2 补审收口」一节；
> 审查覆盖缺口已补两路独立三轨审查并修复 8 个 blocker 与一批 major。

## 分支与提交

- 分支 `p2-mvp`，HEAD `f45d65c`，已推送 `origin/p2-mvp`；`main` 仍是 `7ba1a5c`（P1 骨架）。
- 提交序列：

| 提交 | 内容 |
|---|---|
| `9ae1f83` | 采集模板 + EVE 摄取 + CH 写入 + spool + `sensor_stats` |
| `2c6a555` | 事件富化（资产 LPM / GeoIP / rule_sids / event_type_map）+ 数据面加固 |
| `6899c55` | 规则管理（四源、`suricata -T`、reload、回滚、5 版）+ 数据面二轮加固 |
| `ce7b3e5` | 采集配置收口（`capture render`、socket 属组与 `SO_PEERCRED`）+ 告警 PCAP 留存 |
| `d61ee48` | 规则管理按审查加固（第三轮） |
| `f45d65c` | 认证/RBAC + syslog 外发 + HTTP 接口面（`api/` 目录）+ 规则第三轮收尾 |

**已知瑕疵**：`ce7b3e5` 单独 checkout 可能编译不过（`cli.rs` 的 `capture render` 在 `d61ee48` 里，按整文件拆分导致）。`f45d65c` 是完整状态。

## G2 六条状态

| G2 条件 | 状态 | 证据 | 限制 |
|---|---|---|---|
| 采集：对指定网卡启动采集、模板可用、有 pcap 证据 | 通过（`lo` + AF_PACKET） | `scripts/suricata-dev.sh start --mode auto` 自动从 AF_XDP 回退，`/var/lib/sentinel/pcap/ring/sentinel-alert-<worker>-<epoch>.pcap` 有数据 | 真实 SPAN/物理网卡与 AF_XDP 硬件路径未验证（本机无镜像口，AF_XDP 在 `lo` 上建 0 个 worker） |
| 告警链路：EVE→归一化→富化→CH | 通过 | 流量发出到 `/api/v1/alerts` 可查 709 ms；资产/GeoIP/rule_source/rule_direction/criticality 落库非空；spool v2 重放保留富化值 | 300 Mbps × 1 小时丢包未测 |
| 规则：下载、`suricata -T`、reload、回滚 | 通过 | ET Open 53220 条 → 合并 53223 → `rules_loaded=53323 failed=0`；回滚与 5 版保留可用；坏候选被 `-T` 拦下并写 `rule_updates` 失败行 | urlhaus 已改为需 Auth-Key（410），只验证了「失败保留 last good」；带 key 的真实源未测 |
| PCAP：告警条件化留存 + 提取下载 | 通过 | `zstd -dc | tcpdump -r` 读出 `127.0.0.1:54592 > 127.0.0.1:7777`；同 flow 两告警共用一份文件；`GET /api/v1/pcap/{flow_id}` 下载并拦掉路径穿越 | `alerts.pcap_ref` 恒空，关联靠 `(sensor_id, flow_id, ts)` |
| syslog：外发可用 + 对端接收证据 | 通过 | TCP/TLS/UDP 三种均收到 RFC 5424 + JSON；PRI `<130>/<131>/<132>` 对应 severity 1/2/3；spool 重放不外发（接收端 0 帧） | mTLS 未实测；只经 replay 入 CH 的告警不外发（at-most-once，已记 CONTEXT） |
| `ci.sh` 全阶段退出 0 + fmt/clippy/test 干净 | 通过（含 2 个 SKIP） | `bash scripts/ci.sh` 退出 0：rust/web(lint+test)/openapi/replay/embed 全 OK；`clickhouse`、`geoip` 仅因未设环境变量 SKIP（设上后各自通过） | 未证明的是「设环境变量后的全量一次跑」，但两段单独跑过 |

`cargo test --workspace`：363 用例，354 passed / 9 ignored / 0 failed（ignored 全是需要真实 ClickHouse 的集成测试）。

## 未完成 / 已知问题

按优先级，恢复后第一件应做的事是补审，不是继续加功能。

1. **审查覆盖缺口（最重要）**：`f45d65c` 里的认证、syslog、HTTP 接口面三片只有实现方自证 + 一次全量 CI，**没有独立的 Saturn 三轨审查**。规则第三轮同样只经过第二轮审查、第三轮未复审。
2. ~~`/api/v1/sensor` 的 `pcap` 字段返回 `null`~~（已解决）：`server::serve` 启动 `PcapService` 后调用 `api::system::install_pcap_metrics()`，`pcap.mode` 为 `alerts`/`all`（PCAP 服务运行）时返回 `PcapStatus`，`off` 时仍为 `null`。
3. 缺 `GET /api/v1/dashboard`；`PATCH /api/v1/settings` 返回 501（配置热改/`config_versions` 未实现）。
4. 写接口无 CSRF 校验；cookie 无 `Secure`；登录无限速；未知用户名不做 dummy 哈希（有时序差异）。`require_auth=true` 下现有 WebUI 两页会 401，登录页属 P3。
5. `pcap.full_capture_ring` 配置保留但未实现（启动只 warn）。
6. PCAP 保留策略：CH 不可用时先删行再删文件，可能留孤立 `pcap` 行；磁盘超水位不暂停提取（CONTEXT 已记）。
7. `min_rules_ratio` 需要 `--force` 才能接受合法的大幅减量；单源第三次失败告警有单测，未端到端等 3 次真实失败。`rule_updates` 无 severity 列，告警行用 `status=error`。
8. 既有债：无 `LICENSE`；前端无 `svelte-check`；keyset 查询的 `(sensor_id, ts)` 前缀优化只做了局部（`/alerts` 支持 `sensor_id` 过滤）。

## 恢复时的顺序

1. 补审 `f45d65c` 三片 + 规则第三轮（Saturn 三轨），修 blocker。
2. ~~接线 `/sensor` pcap 指标（`install_pcap_metrics`）~~（已完成）。
3. 有真实 SPAN 镜像口时做硬件采集验证：AF_XDP 优先、回退路径、300 Mbps × 1 小时丢包统计（PLAN G0 的性能门）。
4. 收 P2 尾巴：dashboard、设置热改（或明确推迟到 P4）、CSRF。
5. 再进 P3（WebUI 登录与 triage）。

## 验证入口（恢复后先跑一遍确认基线）

```bash
scripts/remote.sh 'bash scripts/ci.sh'
scripts/remote.sh 'SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=<pw> bash scripts/ci.sh clickhouse'
scripts/remote.sh 'SENTINEL_GEOIP_TEST_DIR=<dir> bash scripts/ci.sh geoip'
```

## 环境状态（暂停时）

- 开发服务器 `sentinel-dev`（192.168.20.99，`hostname` 显示 `CodeServer`）：`ch-dev` 容器在跑；无 `sentinel`/`suricata` 残留进程（清理前有一个 11:45 起跑的 root daemon Suricata，已 kill）；systemd 单元都是 inactive/disabled。
- ClickHouse 只剩 `default` / `sentinel` / `system` / `information_schema`；14 个测试库已 drop。`sentinel` 主库保留 G2 验收数据（alerts 47、flows 531、http 6513、rule_updates 74 等），要留还是清由下次决定。
- `/var/lib/sentinel/pcap/ring/` 已空（目录保留），`spool/` 空，`sentinel.db` 表结构齐但数据空。
- `/tmp/p2-*` 与 `/tmp/p2-enrich*` 已删；`/home/debian/work/sentinel-p2-*` 四个 rsync 目标目录仍在（未删，未确认是否有人用）。
- git remote `origin` 仍指向旧地址 `GloamingCN/Sentinel`，GitHub 会 301 到 `Voltaite/Sentinel`；未改配置。
