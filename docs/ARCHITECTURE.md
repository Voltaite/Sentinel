# Sentinel 目标架构

本文是 Sentinel 的权威架构说明，描述当前已落地的实现、各模块边界、关键数据流与后续演进路径。代码与本文冲突时以代码为准，并应同步修订本文；架构层面的取舍与阶段背景见 `docs/PLAN.md`，P1 的刻意取舍与已知债见 `CONTEXT.md`。

## 1. 文档定位与状态口径

### 1.1 状态图例

全文对每项能力使用以下四类标注：

| 状态 | 含义 |
|---|---|
| **已实现** | 代码已在当前分支落地并有对应测试/配置；文档描述即为当前行为 |
| **进行中** | 已有明确设计并在并行开发会话中实现，但当前分支尚未包含；文中会注明本分支现状 |
| **规划** | 方向已定但尚未进入实现，没有对应代码；不属于已承诺交付 |
| **待定** | 仅在 `docs/PLAN.md` §16 或架构讨论中登记，尚未决定是否做、如何做 |

补充约定：

- 「当前分支」指本文所在仓库分支；并行开发的告警分组与大屏细节改动（#36）均已合入当前分支，状态以当前分支为准。
- 文中引用的文件路径均为仓库相对路径或部署后的绝对路径；部署路径（`/etc/sentinel/...`、`/var/lib/sentinel/...`）不是构建路径。
- 本文不记录易失的测试数量或构建产物大小；验收与环境相关的已知问题以 `docs/KNOWN_ISSUES.md` 为准。

### 1.2 与其它文档的关系

| 文档 | 角色 |
|---|---|
| `docs/ARCHITECTURE.md`（本文） | 目标架构与模块边界，作为后续开发的依据 |
| `docs/PLAN.md` | 全周期交付方案，含阶段计划与 §16 待定事项 |
| `CONTEXT.md` | 实现取舍、数据面语义与已知债 |
| `README.md` | 定位、快速入口与状态摘要 |
| `docs/RUNBOOK.md` / `docs/ADMIN.md` / `docs/USER.md` | 运维、管理与使用说明 |
| `docs/UPGRADE.md` / `docs/INSTALL.md` | 部署、升级与回滚操作 |
| `docs/KNOWN_ISSUES.md` | 已知问题与限制 |

### 1.3 维护原则

- 架构变更先改本文并把状态标清楚，再改代码；代码与文档同步在同一变更中完成。
- 新能力必须归入第 3 章的某一逻辑层，并明确它是否引入新的进程、数据库或外部依赖。
- 规划项进入实现前，先在本文把它从「规划/待定」改为「进行中」，并写明本分支现状。

## 2. 定位与原则

### 2.1 项目定位

Sentinel 是**被动式网络 IDS**：通过旁挂 SPAN 采集流量，只做检测与告警，不参与转发、不做阻断。README 的定位一句话是：SPAN 采集、Suricata 检测、Rust 控制面、ClickHouse 存储、WebUI 运营。

项目状态：v1.0.0 定版，P1–P5 验收交付材料已备齐；UAT 真实环境执行与签字待完成，未验证项不视为通过。

### 2.2 核心原则

- **单机优先、单二进制**：默认部署形态是一台主机；同一个 `sentinel` 二进制同时提供 CLI 与常驻服务，并内嵌 WebUI 静态产物。
- **逻辑分层、不盲目分布式**：架构按七层划分职责，但除 Suricata（抓包检测引擎）和 ClickHouse（列式分析数据库）外，接入、解析、富化、存储适配、API 与 WebUI 都运行在同一个 `sentinel serve` 进程的多个后台任务中，不拆成多节点服务。
- **单一事实源**：事件面以 ClickHouse 为事实源，控制面以 SQLite 为事实源，两者不互相复制业务状态；详见 3.5 节。
- **可解释**：告警带中文签名标签、资产与 GeoIP 富化、只读关联与时间线，便于值班人员判断。
- **可运维**：提供 `doctor`、`sensor status`、健康检查、备份/恢复、升级/回滚脚本与演练脚本。
- **可回滚**：规则版本可回滚；升级失败自动回滚旧二进制；设置应用失败按 rejected 回退文件、secret 与运行时状态。
- **够用优先**：在 8C/16G 单机规模下选择依赖最少、运维面最小的方案；需求增长时按第 6 章演进。

### 2.3 术语速览

- **Rust workspace / crate**：Rust 的工程组织方式；workspace 是多个 crate（库或二进制包）的集合。本项目 `crates/sentinel` 是主程序，`crates/sentinel-eve` 是纯 EVE 解析模型库。
- **Suricata**：独立运行的网络检测引擎，负责抓包、协议解析和基于规则的检测，并把事件以 EVE JSON 输出。
- **ClickHouse**：列式分析数据库，适合大批量事件写入与按时间/维度聚合查询，本项目用作事件面存储。
- **SQLite**：嵌入式关系数据库，单文件、无需独立服务进程，本项目用作控制面存储。
- **SvelteKit + adapter-static**：前端框架及其静态站点适配器；构建产物是纯静态文件，由 Rust 服务内嵌并提供。
- **systemd unit / socket activation / drop-in**：Linux 的服务管理单元、按连接触发服务的套接字激活机制，以及覆盖单元配置的附加片段。

## 3. 逻辑分层与组件边界

层次划分如下，括号内为总体实现状态：

1. 采集/解码层（已实现）
2. 事件接入与解析层（已实现）
3. 检测与分析层（规则检测已实现；行为分析规划中）
4. 融合/事件层（富化、关联、triage、抑制、审计、事件模型、告警聚合/折叠组已实现）
5. 存储层（已实现）
6. 控制/服务层（已实现）
7. 展示层（已实现）

### 3.1 采集/解码层（Suricata）—— 已实现

**职责**：从 SPAN 网卡抓包、解码协议、执行 Suricata 规则并输出 EVE 事件；维护短时 PCAP 环形缓冲。

**关键位置**：`deploy/suricata/suricata-af-packet.yaml.tmpl`、`deploy/suricata/suricata-af-xdp.yaml.tmpl`、`crates/sentinel/src/cli.rs`（`capture render` 与模板渲染）、`crates/sentinel/src/config.rs`、`deploy/suricata/README.md`。

#### 配置渲染与抓包模式

- 模板由 `sentinel capture render` 渲染到 `paths.run_dir/suricata.yaml`（默认 `/run/sentinel/suricata.yaml`），**不写** `/etc/suricata`。
- 渲染实现（`crates/sentinel/src/cli.rs` 的 `resolve_engine`）：`capture.mode = auto`（默认）与 `af-packet` 渲染 AF_PACKET 模板；`capture.mode = af-xdp` 或显式 `--engine af-xdp` 渲染 AF_XDP 模板，不降级。配置注释仍保留「auto 优先 AF_XDP、失败回退」的旧口径（`config/sentinel.example.toml:31`、`crates/sentinel/src/config.rs:52,572`）；能力探测与失败回退的尝试只属于开发辅助脚本 `scripts/suricata-dev.sh --mode auto` 的用法。部署 README 已按当前渲染行为描述（`--engine auto` 跟随 `capture.mode`，仅 `af-xdp` 渲染 AF_XDP）。
- AF_PACKET 模板的 `af-packet` 段显式设置 `ring-size: 16384`（每线程包数，~26 MiB/worker）：`buffer-size` 仅是 SO_RCVBUF，mmap ring 由 `ring-size` 与 `block-size` 决定；不设置时 Suricata 按 `max-pending-packets * 2 / threads` 推导，8 线程仅 256 包/线程（单个 1 MiB 块），持续流量下会内核丢包。升级模板后需重新 render 并用 `suricata --dump-config` 核对 `af-packet.0.ring-size`。
- Suricata 以独立 systemd 服务运行（见 3.6 节），Sentinel 进程不抓包，因此不持有抓包 capability。

#### EVE 输出

- `filetype: unix_stream`，`filename: {{eve_socket}}`（默认 `/run/sentinel/eve.sock`），开启 `community-id: yes`。
- 事件类型：`alert`（含规则 metadata）、`flow`、`http`、`dns`、`tls`（extended、JA3/JA4）、`anomaly`、`stats`。两个模板在 `anomaly` 下显式开启 `types: decode/stream/applayer: yes`（Suricata 8 默认只启用 `applayer`，裸 `- anomaly` 不会输出 decode/stream 异常；说明见 `deploy/suricata/README.md`）。
- command socket 默认 `/var/run/suricata/suricata-command.socket`，供规则重载与规则集统计使用。

#### PCAP 环形缓冲

- `pcap.mode = off | alerts | all`，默认 `alerts`；旧配置键 `enabled` / `full_capture_ring` 有兼容映射。
- ring 目录 `/var/lib/sentinel/pcap/ring`；代码默认 `capture.threads = 2`、`ring_file_bytes = 128 MiB`、`ring_max_files = 32`（每个 worker）、`ring_budget_bytes = 8 GiB`（校验单文件不小于 4 MiB 且乘积不超过预算）；8 核部署推荐 `capture.threads = 4` + `ring_max_files = 16`，两种组合都是 `2 × 32 × 128 MiB = 4 × 16 × 128 MiB = 8 GiB`。
- 文件名模式 `sentinel-alert-%n-%t.pcap`。`alerts` 模式下 Suricata 只写触发告警的包（`conditional: alerts`），由 Suricata `max-files` 轮转；`all` 模式下由 Sentinel 的清理任务按预算/水位清理，保护每个 worker 最新文件及 120 秒内的文件。

#### 规则源

- 默认规则源由 `crates/sentinel/src/config.rs` 的 `default_rule_sources()` 定义，共四个：`et/open`、`abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、`abuse.ch/urlhaus`，默认全部 `enabled = true`。
- `config/sentinel.example.toml` 在上述四源之后额外显式列出 5 个持续更新源：`pawpatrules`、`the-hunters-ledger/open`、`offseq/mirage`、`ipfire/dbl`、`julioliraup/antiphishing`（均 `enabled = true`）；`default_rule_sources()` 保持不变，仅未写 `[[rules.sources]]` 时生效。许可见 `deploy/rules/LICENSES.md`、`docs/THIRD_PARTY.md` 与 `/about`。
- ThreatFox / URLhaus 需要 `auth_key`（URL 模板占位 `{auth_key}`）；缺 key 时状态为 `needs_auth_key`，跳过且不发请求、不计失败。
- 可选 `ip-list` 源（IPsum 格式，默认不启用，最多 1 个，SID 段 `908000000..=908999999`）。
- 前端规则源按三类分组展示：IPS 规则（`et/open`、`local`、`pawpatrules`、`the-hunters-ledger/open`）、URL（`abuse.ch/urlhaus`、`ipfire/dbl`、`julioliraup/antiphishing`）、恶意工具（`abuse.ch/threatfox`、`abuse.ch/sslbl-cert`、`offseq/mirage`、`ipsum`、旧兼容源），未知归「其他」；固定顺序 ips → url → tool → other，空组不显示（`web/src/lib/rules/format.ts` 的 `ruleSourceCategory`）。
- 本地规则与覆盖目录 `/etc/sentinel/rules/overrides`（`disable.conf` / `enable.conf` / `modify.conf` 与本地 `*.rules`，来源名 `local`，SID >= 1,000,000）。
- 默认列表已移除 feodotracker / sslbl-ja3；`feodo-csv` 解析器保留用于兼容旧配置。
- 每日调度总开关 `rules.enabled` 默认 `false`（`config/sentinel.example.toml`）；关闭时仅不启动每日任务，手动 `sentinel rules update` 与 API 触发的更新不受影响。`daily_at` 默认 `03:00 UTC`，抖动 300 秒，失败重试 15 分钟 / 1 小时 / 6 小时，连续 3 次失败记 error。
- 规则源列表（含 `auth_key`）不是热配置，apply 后需重启 `sentinel serve`。

#### 规则更新 9 步流水线（`crates/sentinel/src/rules/mod.rs`）

1. 下载：初始 URL 在配置校验时拒绝非 HTTPS（除非显式允许）以及内嵌凭据的 userinfo / 敏感 query 参数；仅重定向目标额外拒绝回环、私有、链路本地地址。单文件 64 MiB、单源 256 MiB（206 MiB URLhaus 导出余量约 50 MiB）；无单请求总超时，改用连接超时 30 秒 + 读取/空闲超时 180 秒（每次成功读取后重置），同一次 fetch 仅对瞬时网络错误（超时、非 TLS 的 connect/DNS、明确的 body 流中断）重试 3 次（2s/5s/10s，整份重下非断点续传），TLS 证书/Builder/非法 header/HTTP 非 2xx/重定向拒绝与超限不重试；错误文案保留 `download failed:` 前缀并区分 timeout/connection/response body。
2. 计算并记录 SHA-256，并安全解包：解压上限 512 MiB、最多 10000 成员（未见与上游摘要/签名比对）；归档中的 `.lst`/`.txt` 成员作为 Suricata `dataset` 数据文件保留（原样字节，保留相对路径并剥离一层前置 `rules/` 目录，单成员 64 MiB、单归档总量 128 MiB；路径安全校验同规则成员，额外拒绝非 UTF-8、任意组件保留名和父子路径冲突，同归档重复路径保留先出现者并计数/warning）。
3. 解析与去重：候选顺序即优先级（`rules.sources` 配置顺序、源内文件顺序，先出现者保留）；同源/跨源同 SID 保留先出现者，内容不同记 warning；不同 SID 但检测内容完全相同（忽略 `sid` 与 `rev`）只保留第一条并计数；`find_sid_conflicts` 保留为兜底。辅助数据文件同样按源顺序聚合：同路径或父子路径冲突保留先出现源，同内容去重，不同内容记 warning 并统计/限流；跨源聚合总量上限 256 MiB（超限整轮失败），聚合峰值内存约 2 倍。
4. 应用覆盖项与本地规则（应用后再次去重；本地 `overrides_dir` 不加载 `.lst` 数据文件）。
5. 合并候选集；候选规则与辅助数据文件一并写入 `staging/run-*/`（与 `candidate.rules` 同目录，数据文件保留相对路径）。
6. `suricata -T -S <candidate> -l <tmplog>` 预检（`rules.check_timeout_ms` 默认 900000 ms，即 15 分钟，上限 3600000 ms；相对路径 `dataset` 由 Suricata 按规则文件目录优先解析；失败或超时不触碰线上）。
7. 原子切换 `rules/current` 符号链接。
8. 经 command socket 执行 `ruleset-reload-rules` 重载（`rules.reload_timeout_ms` 默认 180000 ms、上限 3600000 ms，覆盖 reload 命令等待与 `reload_settle_ms` 内 stats 轮询；其他命令仍用 `COMMAND_TIMEOUT` 180 秒）。
9. 读取 `ruleset-stats`（settle 上限 `rules.reload_settle_ms` 默认 5000 ms，受总预算截断）与 `ruleset-failed-rules`（共用 settle 剩余时间）；失败规则超阈值则回滚并重载；保留最近 `rules.max_versions`（默认 5）个版本并写 `rule_updates`。

流水线约束：

- 互斥：`<rules_dir>/.lock` 上 `flock`（文件锁）。
- 预算：规则更新（含更新内自动回滚 `rollback_to`）`max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`，手动回滚 `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`；`min_rules_ratio` 默认 0.5（`--force` 跳过）。
- 版本落盘：`versions/<version>/` 除 `sentinel.rules`/`manifest.json`/`rules.jsonl` 外，把聚合后的辅助数据文件写到对应相对路径（如 `datasets/uas.lst`），`current` 指向版本目录后运行时按 `default-rule-path` 找到；写入中途失败会删除本次新建目录；回滚/reload 失败删除/prune 都操作整目录，旧版本无数据文件仍合法；数据文件变化而规则文本不变也会生成新版本。`--check` 只下载、解析并输出 diff（含 `data files +A -R ~C`），不写任何文件、不切换。
- 去重：`parse::dedupe_rules(&mut Vec<Rule>) -> DedupeReport` 在候选组装后与 `overrides.apply` 后各调用一次；同 SID 保留先出现者并在内容不同时 warning（日志限制逐条条数并汇总总数，info 输出统计）；不同 SID 相同 `content_key` 只留第一条并计数；`find_sid_conflicts` 仍做兜底检查。
- 规则状态记录：ClickHouse `rule_updates`（TTL 180 天）保存每次更新历史；`rule_sources`（ReplacingMergeTree 快照，无 TTL）保存各源当前状态，查询当前状态用 `FINAL` 或按 `ts` 取最大；SQLite `rule_sids` 保存当前生效版本的 SID 元数据。
- 版本目录与 `current`、last_good/last_download 缓存、未验证 current 的补标等细节见 `CONTEXT.md`。

#### 签名中文标签

- SQLite `signature_labels`（seed / manual / import 三种来源）与 `signature_label_meta`。
- 内置种子 `deploy/labels/signature_zh.tsv` 编译进二进制（`SEED_VERSION = 2`）；运行期每 15 秒热刷新。
- 对 ThreatFox / SSLBL / URLhaus / Feodo / IPsum 来源的签名使用固定模板翻译。
- CLI：`sentinel labels import|list|clear`。

### 3.2 事件接入与解析层 —— 已实现

**职责**：可靠接收 Suricata 的 EVE JSON 流并解析为强类型事件模型，供后续富化与入库。

#### EVE socket 接入（`crates/sentinel/src/consumer.rs` 等）

- Sentinel 先绑定 `/run/sentinel/eve.sock`（权限 0660，属组 `suricata.socket_group`，默认 `sentinel-capture`）；Suricata 作为客户端连接，socket 不存在时重试。同一时刻一个连接，断开后重建。
- `ingest.accept_uids` 非空时通过 `SO_PEERCRED` 校验客户端 uid，拒绝其它 uid。
- 内置不可配置自身告警过滤（`crates/sentinel/src/self_alerts.rs`）：启动时通过 `nix::ifaddrs::getifaddrs` 枚举全部本机接口 IPv4/IPv6（含 loopback/链路本地，并存 `server.bind` 的明确单播 IP；枚举失败 warn 并保留 loopback + bind IP），IP 规范化为 canonical（IPv4-mapped IPv6 → IPv4）。谓词：源 IP 属于本机地址集合且 EVE `direction` 不是显式 `to_server`（去空白、大小写不敏感）→丢弃；本机源显式 `to_server`（本机主动外连）保留；外部源（含发往本机的入站攻击）一律保留。`Event::Alert` 在富化/映射/入库/告警指标计数/转发前过滤；`Event::Anomaly` 从 raw 顶层解析 `direction`（缺失→None），本机源且非 `to_server` 时于 `AnomalyGate` 之前直接丢弃（不占 gate 配额/告警指标）；解析事件计数 `events_total`/`eve_events` 仍计入被过滤事件。`AlertRow` 谓词先规范化源地址并判断是否本机，再解析 raw，外部源不解析 raw。无配置键、环境变量、API 或 UI；writer/Sink 用同一 `AlertRow` 谓词兜底 behavior 与 spool/replay（spool 写入前同样过滤）。
- 逐行读取，行长上限 `ingest.eve_max_line_bytes` 默认 1 MiB（超长行排空丢弃并计数）；解析错误计数并记录前 20 条 warn。
- 有界队列 `ingest.queue_capacity` 默认 8192。规则告警事件（通过自身告警过滤后）用阻塞发送（`await`）确保不丢；`anomaly` 事件（本机源且非 `to_server` 先丢弃）经 `AnomalyGate` 过滤/去重/限速并富化后用 `try_send`（队列满丢弃并计 `anomaly_pressure_dropped_total`，不阻塞规则告警）；其它非告警事件用 `try_send`，队列满则丢弃并计数。

#### 解析模型 crate（`crates/sentinel-eve`）

- 纯解析模型库：不接触 socket、spool 或 ClickHouse，便于独立测试与复用。
- 输出 `Alert` / `Flow` / `Dns` / `Http` / `Tls` / `Stats` / `Anomaly` / `Unknown` 类型，并保留原始 JSON 行 `raw`。Suricata 8 告警顶层 `payload`（Base64）/`payload_printable`/`payload_length`/`direction` 与 `alert.flow` 内嵌流端点（`src_ip`/`dest_ip`/`src_port`/`dest_port`）在模型中为可选字段；`payload` 为触发规则的单报文载荷，不做整条会话提取。
- `Anomaly` 字段含 Suricata 8 的 `type`（`decode`/`stream`/`applayer`/`unknown`）、`event`、`layer`（`proto_detect`/`parser`/`proto_parser` 或旧协议名）、`app_proto`、`code`、`description`；缺失字段为 `None`，未知字段忽略。
- 对未知 `event_type`、未知字段宽容处理；坏 JSON 或缺时间戳报错；时间兼容多种 ISO-8601 形式。
- 告警分类到 12 个 EventType（含 `protocol_anomaly` 与 `other`）：按 category > tag > `ET REMOTE_ACCESS ` 签名前缀 > MITRE tactic 顺序匹配，内置映射表加 SQLite `event_type_map` 可叠加。行为检测引擎告警不走该映射，直接写入 6 种行为 `event_type` 字符串（`behavior` 与 5 个 `behavior_*`）；`protocol_anomaly` 已可解析/映射，但协议异常告警由下方映射路径直接写入，不经过分类器。
- JSONL fixture 契约位于 `fixtures/eve/*.jsonl`（新增 `anomaly-suricata8.jsonl`）。

#### 协议异常接入（`crates/sentinel/src/anomaly.rs`）—— 已实现

- consumer 对 `Event::Anomaly` 先过纯 Rust 的 `AnomalyGate`（在 accept 循环外，重连保留状态），顺序：总开关 → `decode`/`stream`/`applayer` 类型开关（默认仅 `applayer` 开启，`decode`/`stream` 默认关闭；`unknown` 类型不受这三个开关过滤）→ `ignore_events`（构造时预计算小写原始名/归一化名集合，大小写不敏感，原始/归一化名任一匹配；默认忽略 4 类高噪声应用层事件带/不带 `APPLAYER_` 前缀共 8 项，匹配前 trim 且仅按 EVE `anomaly.event`）→ 固定窗口去重（默认 300s；非诊断与诊断使用两个独立有界表，各自上限 `MAX_DEDUPE_ENTRIES = 50,000` 条（合计最多 100,000 条），每次检查按各自窗口清理过期项、满时淘汰最旧，重启清空。非诊断 key 优先 `flow_id`，无流标识用五元组，均无用事件身份；应用层解析器诊断 `applayer` + `parser`/`proto_parser`/`proto_detect` 使用粗粒度 key：事件名（剥离可选 `APPLAYER_` 前缀）+ type + layer + `app_proto` + `proto` + 无序 IP `/16` 网段对（IPv4-mapped 还原 IPv4，原生 IPv6 用完整地址不跨主机合并；无 IP 时按诊断作用域空桶键，不回退旧五元组键），不含 flow/端口/方向，窗口取配置与 21600s 的较大值，配置 0 时关闭）→ 60 秒固定窗口限速（默认 20 条/分钟，0 不限；被限速事件不写去重表）。通过后 `ingest::map_event_with` 把 `Event::Anomaly` 映射为 `TableRow::Alert`（`rule_source` 强制 `protocol_anomaly`），经 `enrich_pair` 富化资产/GeoIP 后 `try_send`。
- 映射：`event_type`/`rule_source` 均为 `protocol_anomaly`、`action=allowed`、`rule_direction` 空；固定签名 ID 区间 `9200001..=9200099`，87 条已知事件中文映射 + `9200091..=9200094` 四类兜底（解码/流/应用层/未知），签名格式 `协议异常：<中文短语>`（未知事件带清洗后原始事件名，≤80 字符，折叠控制/空白/双向控制与零宽格式字符；仅 `code` 时 `协议异常：未知异常代码 <code>`）；`category` 按层 `协议异常（解码层/流层/应用层/未知层）`，`tags = ["协议异常", 解码/流/应用层/未知]`，应用层解析器诊断（`applayer` 且 `layer` 为 `parser`/`proto_parser`/`proto_detect`）额外追加 `解析器诊断`；`raw` 保留原始 EVE 整行（诊断聚合时只保留窗口内首条）；查询归一化字段设字符上限（事件名 512、type/layer/app_proto 各 128），告警列 `proto` ≤32、`app_proto` ≤64 字符；severity 仅 3（中）或 4（低），1/2 保留给高危（解码/流=3，应用层解析器诊断 `parser`/`proto_parser`/`proto_detect` 固定 4 并覆盖已知表，其它应用层异常按已知表（3 或 4）、表外与未知类型=4，已知表协议识别类事件为 4）；旧版大写与 8.0 点分小写事件名均归一化兼容；decode/stream 可无五元组（`flow_id=0`、全零地址接口为 `::` 但界面统一显示「—」、端口 0、空协议显示「—」）。`alert_id` 以事件身份哈希 + `sensor_id` + 签名 ID + EVE 原始时间戳生成，重放时间平移稳定。
- telemetry/API：`GET /api/v1/sensor` 的 `ingest` 块新增 `anomaly_alerts_total`、`anomaly_filtered_total`、`anomaly_deduped_total`、`anomaly_rate_limited_total`、`anomaly_pressure_dropped_total` 五个计数（进程启动后累计）；`alerts_total` 也计入协议异常告警。被过滤/去重/限速/队列满丢弃不写告警表、不做合并计数。
- `sentinel pcap replay` 把 anomaly 事件写入 `alerts`，不套实时 gate/默认忽略/去重/限速，但 CLI Sink 与 writer 使用同一内置自身告警过滤（本机源且非 `to_server` 的 alert 行不写入 ClickHouse；replay 摘要始终按解析事件计数（含被过滤事件），实际写入按过滤后执行）；`--mode suricata` 内嵌配置 `crates/sentinel/assets/replay.yaml` 显式开启 `anomaly` 的 `decode`/`stream`/`applayer` 三类，EVE 与 Suricata 两种模式都会入库（未被自身过滤的）anomaly。摘要行新增 `anomaly=<n>`，`skipped` 仅含 `stats` 与 `unknown`（`alerts=` 仍只计 `alert` 事件）。`scripts/replay-smoke.sh` 增加新旧 anomaly fixture dry-run 断言。
- 配置：`[anomaly]` 7 项（`enabled`/`applayer_enabled` 默认 true，`decode_enabled`/`stream_enabled` 默认 false；`ignore_events` 默认 8 项高噪声应用层事件（4 类带/不带 `APPLAYER_` 前缀），最多 256 项每项 ≤128 字符；`dedupe_window_secs=300`（0..86400，0 关闭）；`max_alerts_per_minute=20`（0..100000，0 不限）），全部需重启生效；默认只影响缺省/未覆盖配置（serde 逐字段 default），诊断分层/严重级别/6 小时聚合窗口为内置行为、无新增配置键，旧显式配置快照自动生效；设置页「协议异常」分组 7 字段、设置 API `anomaly_*` 7 字段。不新增表或迁移。

### 3.3 检测与分析层

#### 规则检测 —— 已实现

以 Suricata 规则检测为主：上游规则源、本地规则与覆盖项经 3.1 节流水线生成规则集，Suricata 按规则产出 `alert` 事件。

#### 行为分析引擎 —— 已实现

`sentinel serve` 内可选启动的周期行为检测任务（`crates/sentinel/src/behavior/`），默认关闭（`[behavior].enabled = false`），配置修改需重启 `serve` 生效。每轮在 `lookback_secs` 回看窗口内按 `sensor_id` 与时间窗查询 ClickHouse，运行原有四类纯函数模型与新增五个未知威胁基线模型（`models.rs`）：

- **周期信标**：`flows` 按 `(src, dst, dest_port, proto)` 聚合，源范围与 DNS 隧道共用 `DnsSourceScope`（内网地址或手工资产网段；`build_beacon_sql` 两个派生表 WHERE 均带 `dns_source_predicate`，`analyze_beacon` 入口用 `scope.allows_source` 复核；`run_round` 在 beacon 或 dns_tunnel 启用时每轮只加载一次 scope，`asset_networks` 读取失败或合并区间超 256 个时回退仅内网源）。排除 unspecified/链路本地（`169.254/16`、`fe80::/10`）/多播（`224/4`、`ff00::/8`）/广播目标、标准周期基础服务目的端口（DNS 53、DHCPv4 67/68、NTP 123、NetBIOS 137/138、SNMP 161/162、IKE 500/4500、DHCPv6 546/547、SSDP 1900、WS-Discovery 3702、mDNS 5353、LLMNR 5355、0）、ICMP/ICMPv4/ICMPv6/ICMP6/IPv4-ICMP/IPv6-ICMP 协议与 `app_proto=dns`；门槛含每流总包均值 `>= BEACON_MIN_PACKETS_PER_FLOW(3)`、同 `(src_ip, dest_port, proto)` 窗口内不同目的数 `<= BEACON_MAX_SOURCE_DESTINATIONS(3)`，以及非 UDP 协议（TCP 等）每连接至少 1 个回包 `packets_toclient >= connections`（UDP 不要求回包）；`g` 表保留 `count() AS flow_records`，`connections` 为 `if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port))`（非 UDP 按真实连接/不同源端口计数，UDP 仍按 flow 记录 `count()`，避免长连接被 Suricata 流超时切片后误报；同一 TCP 源端口窗口内复用会被少计为 1 条连接，`times` 仍收集全部 flow 切片）；阈值最少连接数、中位间隔 5–1800 秒、持续 ≥60 秒、抖动（标准差/均值）≤配置值；证据含 `packets_toclient`、`total_packets`、`source_destinations` 等（`packets_toclient` 复用既有「下行包数」前端字段展示；`total_packets` 与 `source_destinations` 前端证据区不展示，仅 raw/导出可见）；评分综合连接数、规律性与持续时长。
- **DNS 隧道 / 隐蔽信道**：只分析源为内网地址（RFC1918/CGNAT/ULA/链路本地）或命中手工资产网段（`asset_networks`，含公网网段，不按资产类型过滤）的 `dns` 查询，目的地址不限；SQL 在 `GROUP BY`/`LIMIT` 前下推内网谓词与资产网段 IPv6 区间（`?` 参数绑定），模型入口用同一 `DnsSourceScope` 复核，未登记的公网源不产生 finding。`dns` 查询按 `(src, base_domain)` 聚合，最少查询数、组内唯一查询名 ≥8（`DNS_TUNNEL_MIN_UNIQUE_NAMES`）且香农熵/长子域（≥40 字符）/标签深度（≥5）任一触发；统计唯一名称、TXT/null/Any 异常类型、失败比例与示例查询。低频真隧道（唯一查询名 <8）可能漏检。手工资产网段每轮从 SQLite 读取，合并重叠/相邻区间后最多 256 个区间；读取失败或超限时本轮只 warn 并回退为只检查内网源。
- **疑似挖矿**：`flows` 聚合候选 + `dns`/`tls`/`http` 域名证据；仅矿池端口或强矿池关键词域名强信号触发，弱关键词域名、小流量固定份额与周期连接只作评分/证据佐证；仅域名 finding 只由强关键词域名触发；证据在原有键外记录 `trigger`/`strong_domain`/`domain_match`/`small_share`/`periodic`/`interval_median_secs`/`interval_jitter`（`interval_median_secs` / `interval_jitter` 仅 flow finding 输出，域名-only finding 不含这两个键）；与信标同五元组命中时挖矿优先。
- **内网发现与端口/主机扫描**：内网地址（RFC1918、CGNAT、IPv6 ULA/链路本地）新主机与新服务按首次基线发现（首次运行只建基线不回灌，空基线也写入 `__baseline__` 标记且清理保留，之后未见过的键告警）；发现 SQL 在聚合/LIMIT 前排除周期基础流量（与 beacon/mining 同口径：unspecified/链路本地/多播/广播、标准周期服务端口、ICMP 族、`app_proto=dns`），并额外排除回环（`127/8`、`::1`）、自环（canonical 后源等于目的，SQL 用 `flows.src_ip != flows.dest_ip`）、客户端临时端口（目的端口 `>= 32768`，`DISCOVERY_EPHEMERAL_PORT_MIN`）；Rust 侧 `new_service` 入口用 `is_discovery_flow_allowed` 复核流级规则与字段上限，`new_host` 聚合观测只复核内网、地址排除与最小流量阈值；基线建立后，未见过的 `new_host` 须在同一回看窗口内达到 3 条有效流（`DISCOVERY_MIN_HOST_FLOWS`）才告警，1–2 条流当轮跳过且不写 seen，跨窗口不累计；`new_service` 按 `(canonical dest_ip, dest_port)` 合并 TCP/UDP 等多协议观测（`observed_flows` 求和、代表客户端取最早且并列按规范地址字符串字典序、`proto`/`app_proto` 取流量最大且并列依次按归一化协议、原始协议、`app_proto` 字典序），seen/dedup 键为 `ip|port`，每轮用 `normalize_service_seen_keys` 兼容旧 `ip|port|proto` seen 键；服务查询与 `new_host` 目的侧在 SQL 内要求协议区分的响应证据（`RESPONSE_EVIDENCE_SQL`：`packets_toclient > 0` 且 TCP/非 UDP 发起方向 ≥2 包、UDP ≥1 包，过滤单包 SYN 与 TCP SYN+RST），`new_host` 源侧不限回包；`is_internal_ip` 与内网谓词不变；`scan_window_secs` 窗口内按 `(dest_ip, proto)` 聚合（`uniqExact(src_ip)` 为来源数、`uniqExact(dest_port)` 为端口数），端口数或来源数触发扫描模型（`scan_min_hosts` 语义为扫描同一目的地址的不同来源数）；扫描查询 `build_scan_sql` 保留 5 个占位符顺序、`HAVING` 与 `ORDER BY (ports + sources) DESC, flows DESC`，仅 `LIMIT` 用 scan 专用 `SCAN_CANDIDATE_LIMIT = models::MAX_SCAN_CANDIDATES_PER_MODEL = 2,000`（共享 `CANDIDATE_LIMIT = 100` 与其它模型不变）；去重/冷却键为 `dest_ip|proto`（公共 `scan_dedup_key(dest_ip, proto)`），扫描告警的 evidence 用 `sources`/`sample_sources`（最多 5 个样例源，`src_ip` 取最早流代表源），summary 为目的视角；scan 冷却取 `max(cooldown_secs, SCAN_COOLDOWN_SECS = 86,400)`（24 小时专用下限，其它模型仍用 `cooldown_secs`）。`run_round` 在 scan 查询/`analyze_scan` 前用 `state::load_active_cooldown_keys` 加载活跃 scan 冷却 `dedup_key` 并过滤观测，冷却命中不占候选名额并计入 `skipped_cooldown`，加载失败 warn 回退空集，发送循环 `in_cooldown` 保留兜底；`analyze_scan` 使用 scan 专用上限并按 score 降序、dedup_key 升序确定性排序。取舍：scan 候选上限 2,000 有界（现场峰值约 535/min、活跃 scan 冷却最多约 1.4k，总和超过 2,000 时仍可能截断）；按目的聚合后，多个扫描源扫同一目的地址只产生一条 finding，逐源明细只保留 5 个样例源，仍需逐源线索时依赖原始 `flows`；60 秒采样窗口、300 秒轮次、`max_alerts_per_run`（默认 100，最高 200）与 deferred 仍是覆盖瓶颈；`skipped_cooldown` 含前置过滤与兜底两部分。SQL 仍先 `LIMIT 2,000` 再在 Rust 侧过滤活跃冷却，若候选总数或活跃冷却目的地址超过 2,000，新扫描目的地址仍可能被 SQL LIMIT 挤出（当前 44.160 峰值约 535/min、冷却约 1.4k，2,000 留有 headroom；后续可下推冷却过滤或分页拉取）；`load_active_cooldown_keys` 每轮读取该 sensor/model 全部 30 天冷却行再在 Rust 按 `last_alert_at` 过滤（当前约 1.8k 行可控；长期大量源需下推过滤或加索引/分页）；SQL 排序无最终 tie-break，2,000 边界候选由 ClickHouse 决定，模型内部按 `dedup_key` 确定性排序；scan 高分 finding 占用全局每轮额度（按 score 降序，同分 `model_order` scan=1 优先于 beacon/dns_tunnel 等；按目的聚合后多个扫描源扫同一目的只出 1 条 finding，但单源扫多目的时每个目的各自成 finding，反向放大仍可能占满默认 100 条 `max_alerts_per_run` 额度，其它模型 deferred 下轮重评，后续可考虑每模型配额）。
- **未知威胁基线（新增 5 个模型）**：`new_domain` 内网源 DNS 查询按归一化域名（小写、去尾点、拒绝控制字符、按字符数 ≤253，排除保留后缀/单标签/PTR）比对 `behavior_seen`（kind `domain`）；`new_asn` 内网→外网 `flows` 的种子与检测查询均要求协议区分的服务器响应证据（`packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)`），按目的 IP 聚合后查离线 GeoIP ASN（缺库或 ASN=0 跳过），同 ASN 合并（kind `asn`，key `asn:<n>`）；`new_fingerprint` 内网→外网 TLS 取 JA4 优先否则 JA3（kind `fingerprint`，key `ja4:<hash>`/`ja3:<hash>`），证据含总目的地址数 `destinations` 与最多 3 个 `sample_destinations`；三者首次按 `baseline_seed_window_secs` 静默播种，之后每轮在 `lookback_secs` 内对未见过的键告警；`new_domain`/`new_fingerprint` 空种子不写基线并在下轮重试，`new_asn` 种子查询执行后即使无条目也写 `__baseline__` 标记，避免首个有响应的 ASN 被吞。`self_signed` 内网→外网 TLS 对 subject/issuer 做 DN 归一化启发式比较（非密码学验证），dedup 指纹非空且 ≤128 字节时为 `cert:<fingerprint>`，指纹为空或超过 128 字节时回退 `cert:dn:<归一化 DN>`，证据含 `hosts` 与 `first_seen`，不依赖基线直接告警（72–84 分，级别 3）；`exfil` 内网→外网已结束 `flows` 同时满足时长、上行字节与出站占比阈值（排除周期基础流量噪声），dedup 为五元组 `"{src}>{dest}:{dest_port}/{proto}"`，不依赖基线直接告警（70–90 分）。自签查询 WHERE 要求 `subject`/`issuer` ≤512，超长行直接不进入自签候选（不参与判定也不计入自签连接数）；`sni` ≤255、`tls_version` ≤64、`ja3`/`ja4`/`fingerprint` ≤128 超长值视为缺失但连接计数保留。四个基线/自签模型的 `hosts` 来自有界客户端采样（每组最多 64，多目的地合并取最大值），为实际主机数下界。5 个新模型事件类型分别为 `behavior_new_domain`/`behavior_new_asn`/`behavior_new_fingerprint`/`behavior_self_signed`/`behavior_exfil`，固定 SID 9100007–9100011；原有四类模型事件类型仍为 `behavior`（SID 9100001–9100006），共 6 种行为事件类型、11 个固定签名。评分映射、原始证据 255 字符/16 项/64 键与 32 KiB 降级沿用现有实现；日志中的截断 key 做转义。

查询在 `queries.rs` 中统一带 `sensor_id`、半开时间窗、行数 `LIMIT`（DNS 20,000、域名各 200、发现各 2,000、每模型候选 100、scan 专用候选 2,000；新模型种子：域名 20,000、ASN 目的 IP 5,000、指纹 5,000；检测：域名 5,000、ASN 目的 IP 2,000、指纹 2,000、自签证书分组 1,000、外传 100 条流；均按连接数/查询数（外传按 `bytes_toserver`）降序取 top-N，每模型 finding 仍截断 100（scan 用独立上限 2,000））与双层超时（SQL `max_execution_time` + `tokio::time::timeout`；普通查询用 `query_timeout_ms`，3 个基线种子查询用 `query_timeout_ms * 3` 并封顶 60,000ms，默认 10 秒 → 30 秒；SQL `max_execution_time` 按秒向上取整、客户端 `tokio` 按毫秒计时，非整秒时客户端略先超时，属安全方向；种子失败按模型独立记 warn，下一轮按 `interval_secs` 默认 300 秒重试，无额外退避状态/新表）；所有涉及 `proto` 的 `flows`/`dns` 查询（beacon、mining flow、service 发现、scan、DNS 隧道与域名证据）过滤 `proto` ≤64 字节，DNS 隧道另过滤 `query` ≤255 字节、`query_type`/`rcode` ≤64 字节，挖矿域名证据对 DNS `query`/TLS `sni`/HTTP `hostname` 过滤 ≤255 字节且 `proto` ≤64 字节，DNS `answers` 在 SQL 内过滤掉每条 >255 字节的应答后取最多前 8 条；beacon 与 mining flow 在 `GROUP BY`/`HAVING`/`LIMIT` 前还应用与 `models.rs` 常量同口径的周期基础流量排除（unspecified/链路本地/多播/广播目标、标准周期基础服务目的端口、ICMP 族协议、`app_proto != 'dns'` 与 `app_proto` ≤64 字节），模型入口用 `is_excluded_periodic_flow` 复核；内网发现的主机/服务查询在同一排除口径上再应用 `discovery_flow_exclusion_sql`（额外排除回环地址、自环 `flows.src_ip != flows.dest_ip` 与目的端口 `>= 32768`），主机查询另补 `length(proto) <= 64`，服务查询取 `argMin(flows.app_proto, ts)`；服务模型入口用 `is_discovery_service_observation`/`is_discovery_flow_allowed` 复核流级规则，主机入口只复核地址排除/内网/阈值。host/service 首次播种均追加 `__baseline__` 标记且 cleanup 排除该键。内网发现谓词直接在 `flows.src_ip`/`flows.dest_ip` 的 IPv6 列上用区间比较（IPv4 以 `::ffff:` 映射）覆盖 RFC1918/CGNAT/ULA/链路本地，不再逐行 `toString`/`isIPAddressInRange`。DNS 隧道查询在 `WHERE`（`GROUP BY`/`LIMIT 20000` 之前）下推内网源谓词或手工资产网段区间（每轮从 SQLite `asset_networks` 读取、`ipv6_range` 规范化并合并，参数绑定 `toIPv6(?)`，超过 256 个合并区间或读取失败时记 warn 并只保留内网源），模型入口用 `DnsSourceScope` 对源地址复核，过滤只影响源侧、目的地址不限；beacon 复用同一 `DnsSourceScope` 与 `dns_source_predicate`（`g`/`s` 两个派生表都下推并重复绑定区间参数），`run_round` 在 beacon 或 dns_tunnel 启用时共享加载一次 scope，外部源周期连接不再产生 beacon 告警。`run_round` 对候选去重、按评分排序，应用 SQLite 冷却与基线状态（`behavior_cooldowns` / `behavior_seen`，复用迁移 0008；`behavior_seen` kind 含 `host`/`service`/`domain`/`asn`/`fingerprint`，已见键分块查询全部候选（不设 1000 键截断），种子写入单事务每批 150 行多行 upsert（幂等；同批重复 key 按首次 `first_seen_at`、最后一次 `last_seen_at`/`observed_count` 合并，对齐旧逐条 upsert），新键仅在告警成功投递后写入），按 `max_alerts_per_run` 截断后构造告警（`rule_source="behavior"`、`category="行为检测"`、`flow_id=0`，`event_type` 为 `behavior` 或 5 个 `behavior_*` 之一，固定 SID 9100001–9100011），经 `EnrichPair` 富化资产/GeoIP 后交给现有 writer channel；channel 满时本轮剩余顺延且不记录冷却。冷却行保留 30 天、seen 行保留 180 天，每轮结束清理（对各 kind 生效）。本轮不新增 SQLite/ClickHouse 迁移、表或物化视图。告警 `proto` 经 `normalize_proto` 仅 trim、按 UTF-8 截断至 64 字节、空值回退 `ip`，保留原始大小写；`raw` 保存 `{"event_type":<该 finding 的事件类型>,"behavior":{model,model_name,confidence,score,summary,window_start,window_end,evidence}}`（evidence 字符串 255 字符/数组 16 项/键 64 字符、summary 512 字符；序列化后超过 32 KiB 时保留 model/model_name/confidence/score/窗口与截断到 256 字符的摘要，`evidence` 整体替换为 `{"truncated":true}`），详情抽屉据此展示「行为检测证据」。

`flows_1m` 表已由迁移创建（`AggregatingMergeTree`，TTL 90 天），仍**没有写入方、也没有物化视图**，行为查询目前直接读取原始 `flows`。协议异常接入见 §3.2/§3.4（`anomaly` EVE 事件已落 `alerts` 表，不再只计数）；模型启发式、查询上限、状态表逐条 upsert 与误报/长尾限制见 `docs/KNOWN_ISSUES.md` §4.11。

### 3.4 融合/事件层

#### 告警富化 —— 已实现

仅对告警事件执行（`crates/sentinel/src/enrich/`）：

- **资产**：最长前缀匹配；`/32`、`/128` 精确映射优先，`/0` 合法，同一 CIDR 唯一；未命中为空。资产组（asset_group）与关键级（criticality）按目的资产优先、否则源资产取值。资产 `tags` 是自由标签，目前只用于资产搜索，不参与告警富化或匹配。
- **GeoIP**：离线 `.mmdb` 库，默认目录 `/var/lib/sentinel/geoip`（城市库 + ASN 库），输出源/目的 country、ASN、org；不读旧 `.dat`，不做在线 API 查询。更新方式为 `sentinel geoip show|reload` 或 15 秒后台刷新检测文件变化；当前无 HTTP 上传或自动下载接口。`serve` 启动时在监听前加载一次单个共享 `GeoIpStore`（`ArcSwap`），consumer、行为检测与被动资产画像 API 共用同一实例（通过 `Enricher::load_with_geoip` 与 `state.geoip`），避免重复读取与重复内存；reload/文件变化刷新对共享 store 生效。城市名只在内存查询结果中返回给被动画像（`GeoInfo` 的 `city` 字段经 `peek` 读取），告警表只存 country/ASN/org，不写入 city；被动画像未命中本地库时回退窗口内告警已存的地理列（无 city）。
- **规则元数据**：从 SQLite `rule_sids` 取 `source` / `direction`。

告警富化字段：`rule_source`、`rule_direction`、`src_asset`、`dst_asset`、`asset_group`、`criticality`，GeoIP 字段为 `src_country`、`src_asn`、`src_org`、`dst_country`、`dst_asn`、`dst_org`（API 告警侧为 `src_country`、`src_asn`、`dst_country`、`dst_asn`）。`pcap_ref` 列已定义但当前未填充（恒为空），告警与 PCAP 的关联见 4.3 节。

行为检测告警复用同一告警表与 `EnrichPair` 富化（资产、关键级、GeoIP），固定 `rule_source="behavior"`、`category="行为检测"`、`action="allowed"`、`flow_id=0`、`rule_direction="to_server"`；`event_type` 为 `behavior`（原有四类模型）或 `behavior_new_domain`/`behavior_new_asn`/`behavior_new_fingerprint`/`behavior_self_signed`/`behavior_exfil`（新增五个模型）；`raw` 保存行为证据 JSON。`flow_id=0` 表示不是真实流：`/related` 跳过同流组、`/timeline` 返回空、PCAP 提取跳过、`GET /api/v1/pcap?alert_id=` 与导出报告 PCAP 元数据对 `flow_id=0` 返回空，`flow_id=0` 告警不进入同流关联；它们仍通过 writer 的 live 插入路径进入 ClickHouse 与 syslog 外发，先经内置 `self_alerts` 过滤（本机源且 raw 非 `to_server` 的行为告警会被丢弃），再受现有 syslog 抑制规则过滤。详情抽屉对 `rule_source=behavior` 的告警按需读取 `/raw` 解析展示中文证据区（内部 snake_case 证据键不出现在可见文案）。

协议异常告警复用同一 `alerts` 表与 `EnrichPair` 富化（`rule_source` 强制 `protocol_anomaly`），固定 `event_type="protocol_anomaly"`、`category` 为层名中文、`action="allowed"`、标签 `["协议异常", <层>]`，应用层解析器诊断（`applayer` 且 `layer` 为 `parser`/`proto_parser`/`proto_detect`）额外追加 `解析器诊断`；`raw` 保留原始 EVE 整行（含 `anomaly` 证据字段）；无流标识的告警 `flow_id=0`，同流关联跳过、`/timeline`/PCAP 返回空。`/related` 对未指定地址（`::`、`0.0.0.0`、IPv4-mapped 零、空串）跳过对应侧 `same_src`/`same_dst`，对空 `proto` 或两侧均未指定跳过 `same_five_tuple`，零元组异常不会互相串联；真实 IP 的 `flow_id=0` 行为告警仍按同源/同目的关联。详情抽屉对 `rule_source=protocol_anomaly` 的告警自动加载 `/raw`，展示「协议异常证据」区块（异常类型缺失显示「未知」、事件标识缺失显示「—」、触发层级/应用协议/错误码/描述缺失时省略；层级/事件标识/应用协议/描述超过 256 字符截断追加「…」，错误码不截断，完整内容在原始告警记录查看；无数据空态、失败可重试），不展示内部字段名或上游品牌；Geo 区块对未指定地址显示「—」/无可用地理信息且不给 IP 画像链接。告警写入走 live writer 与 syslog 外发，写入前先经内置 `self_alerts` 过滤（本机源且 raw 非 `to_server` 的协议异常或其它告警会被丢弃），再受现有 syslog 抑制过滤；不做聚合表/物化视图。

#### 告警聚合（事件 + 折叠组）—— 已实现

目标：同一事件命中多个规则库时合并展示，并折叠重复事件，减少同一攻击被多个规则同时命中的告警噪声。

- 告警页默认折叠组视图：`GET /api/v1/alerts/groups`，按 `(sensor_id, src_ip, dst_ip, dst_port, proto)` 折叠，筛选先于分组；组行展示固定 UTC 60 秒事件桶数、原始告警条数、逐条规则命中与来源中文徽标、处置状态（单一或混合状态）。协议为空的零元组协议异常组独立存在：`/groups/events`、分页游标与 `/groups/state` 均接受空 `proto` 组键（前端请求显式携带 `proto=`）；行内未指定地址显示为「—」（两侧均未指定时整体单个「—」），协议为空显示「—」。
- 两级展开：`GET /api/v1/alerts/groups/events` 列出事件（固定 60 秒桶），展开事件复用 `GET /api/v1/alerts` 列出原始告警并打开原详情抽屉；整组/按组批量处置用 `POST /api/v1/alerts/groups/state`（≤200 组、≤2000 条告警，SQLite 单事务写状态+逐条审计，不修改 ClickHouse 告警行）。
- 共享筛选新增 `proto` 与 `host_compromised`（共 16 个参数：`q/from/to/sensor_id/signature_id/severity/event_type/asset/asset_name/src_ip/dst_ip/dst_port/proto/asset_group/host_compromised/status`；`host_compromised` 在列表/时序/分组/分组事件/批量处置 scope 下推 ClickHouse，`/dashboard` 前端解析丢弃不进入筛选视图）；既有 ClickHouse writer 的 `alert_id` 幂等去重与只读关联查询（见下）仍保留，但它们是不同机制，不是事件折叠。限制见 `docs/KNOWN_ISSUES.md` §4.10 与 `CONTEXT.md` 文末告警聚合小节。

#### 主机失陷判定与提醒 —— 已实现

- **判定任务（`crates/sentinel/src/compromise/{mod,queries,pcap,content}.rs`）**：
  `sentinel serve` 常驻启动（无配置开关），每 60 秒扫描最近 15 分钟（无 14 天回填/
  游标），启动时枚举 `pcap.ring_dir` 现有 ring 文件做一次分文件/分页补扫。候选告警
  要求 `flow_id != 0`、`src_asset`/`dst_asset` 至少一端非空且 `raw.capture_file`
  非空；按 raw `flow` 对象（无则回退 `flows` 表同 `sensor_id + flow_id` 端点）确定
  流发起方，从 ring pcap（只读 ring 目录下存在的普通文件）解析 5 元组双向 TCP 负载
  （每方向最多 1 MiB 且最多 4096 段，先按五元组过滤再复制匹配方向负载，`pcap.rs`）；
  响应方向（HTTP 响应须状态行 2xx）与资产发起的请求方向用 `content.rs` 的字节正则
  高危内容规则匹配（系统账户/私钥/Windows/数据库/云凭据/Web 泄露/常见 token）。
  命中的 `evidence` 为
  `<规则标签>,<response|request>,<协议细节>`（HTTP 响应为状态码，否则 `-`），
  `evidence_snippet` 为脱敏 ≤512 字节命中片段。请求命中不要求有回包（仍写 hit，但
  无回包不写 `alert_responses`）。所有成功解析出回包的告警（含未命中）写
  `alert_responses`（`http_status`/`content_type`/`response_length`（受 1 MiB 重组
  上限截断）/脱敏 ≤8 KiB `excerpt`/`truncated`）。每轮分别加载两张表已有 `alert_id`：
  只有 `alert_responses` 有行才整条跳过，`compromised_alerts` 已有 hit 不重插（补写
  缺失的 `alert_responses`）；无请求命中且无回包/缺元数据下轮重试；候选页 2,000 触顶
  按 `(ts, alert_id)` keyset 续页，候选只取元数据与 `capture_file`，整列 `raw` 仅对
  剩余待处理候选小批加载；每批 64 条写入；查询带服务端 `SETTINGS`（执行时间/线程数/
  结果行数）与客户端超时；单轮/补扫失败只记 warn，不崩任务（启动补扫按文件隔离，
  单文件失败继续其余文件）。`compromised_alerts`（迁移 0004，0005 加
  `evidence`/`evidence_snippet`，TTL 180 天）与 `alert_responses`（迁移 0005，
  TTL 自写入时间 `detected_at` 起 14 天）均为 `ReplacingMergeTree(detected_at)` 按
  `(sensor_id, ts, alert_id)` 去重。
- **API 查询与字段（`api/compromise.rs`，无新路由）**：`AlertOverview.compromised_hosts`
  与 `Workbench.compromised_hosts`（时间窗/全部筛选内资产去重数，误报不计）、
  `AlertGroupItem.host_compromised`（当前筛选/窗口内组内存在成立告警）、
  `AlertItem.host_compromised`（列表/详情/关联/导出统一批量填充，SSE 默认 `false`）；
  `GET /api/v1/alerts/{alert_id}/payload` 额外按 `sensor_id + alert_id`（告警 ts
  ±1 小时）取 `alert_responses` 最新一行返回 `has_response`/`response_status`/
  `response_content_type`/`response_printable`/`response_length`/`response_truncated`。
  误报排除沿用 `load_non_open_states` 的 5000 条截断口径；4 个新查询均带服务端
  `max_execution_time`/`max_threads=2`/`max_result_rows=10000`。
- **筛选与跳转**：`/alerts`、`/alerts/timeseries`、`/alerts/groups`、
  `/alerts/groups/events` 及分组批量处置 `scope` 支持 `host_compromised=true|false`
  （忽略首尾空白与大小写，非法值 400 `field=host_compromised`；`false`/缺省不过滤）；
  `true` 时在 SQL 层用 `(sensor_id, alert_id) IN (SELECT DISTINCT c.sensor_id,
  c.alert_id FROM compromised_alerts AS c WHERE c.ts >= from AND c.ts < to AND
  toString(c.alert_id) NOT IN (5000 条截断误报 ids))` 下推，筛选先于分页/游标/总数/
  规则与分组聚合，列表 status 大批量扫描 fallback 同样生效；无 `from`/`to` 时不加
  时间条件（受 180 天 TTL 约束）；`AlertGroupStateScope.host_compromised` 与前端
  筛选模型/URL/校验/计数/批量处置 scope/分组事件查询同步。SSE 推送告警未富化，
  筛选开启时前端「N 条新告警」计数按乐观匹配近似。`/dashboard` 不新增筛选视图/chip，
  前端解析时丢弃该参数，图表筛选与「查看告警」不会泄漏。
- **前端**：总览默认与带筛选工作台在 `wide` 断点（≥1440）五卡一排，高危告警右侧新增
  「已失陷主机」卡（`formatNumber(compromised_hosts)`、副文案「响应命中高危内容 ·
  资产去重」、随空窗口切换；外层 `div` 保留，内部为可点击 `<a href>` 链接：总览用
  `overview.window` + `host_compromised=true`，筛选工作台保留当前筛选/有效窗口并
  叠加该标记，点击跳 `/alerts` 自动勾选「仅看失陷主机」）；告警页筛选区有「仅看
  失陷主机」复选框（`data-testid=filter-host-compromised`，title 说明关联流内容
  请求或响应命中高危内容、误报不计），折叠组签名列（窄屏改为移动摘要）与展开后的
  原始告警行级别徽章后显示红色「主机已失陷」徽章（同一组行只显示一枚），详情抽屉
  顶部显示 `role="alert"` 红色横幅（内容命中高危内容，涉及 `src_asset`/`dst_asset`
  非空者，不再提流状态；交互内容页签展示 payload 接口返回的回包摘录）。
  边界与已知取舍见 `docs/KNOWN_ISSUES.md` §4.16/§4.18 与 `CONTEXT.md` 文末。

#### 关联告警 —— 已实现

- `GET /api/v1/alerts/{alert_id}/related`：返回四组结果 `same_flow`（同流，按 `flow_id` 分组；`community_id` 仅展示，不参与分组）、`same_five_tuple`、`same_src`、`same_dst`。`flow_id=0` 跳过同流组；未指定地址跳过对应侧源/目的组，空 `proto` 或两侧均未指定跳过五元组组，避免零元组协议异常互相串联；真实 IP 的 `flow_id=0` 行为告警仍可按源/目的地址关联。
- 窗口默认 3600 秒、最大 86400 秒；每组上限 200（`RELATED_GROUP_LIMIT`）。
- 只做分组展示，不做攻击链推断。
- `GET /api/v1/alerts/{alert_id}/payload`：复用告警点查与 `alerts.raw` JSON 解析，返回顶层 `payload_printable`（经 `sanitize_string` 同套脱敏）、`payload`（Base64 原样）与 `payload_length`；无 payload/旧告警/行为与协议异常 raw/解析失败返回 `has_payload=false`；同时查询 `alert_responses`（`sensor_id + alert_id`、告警 ts ±1 小时、`ORDER BY detected_at DESC LIMIT 1`）返回 `has_response`/`response_status`/`response_content_type`/`response_printable`（再次脱敏）/`response_length`/`response_truncated`，无行时 `has_response=false`、其余 `null`/`false`；`Read` 权限，成功（含 `has_payload=false`）写 `alert.payload` 审计。
- 告警详情 `AlertItem.flow_summary`（仅详情填充，列表/关联/导出不填）：优先取 `alerts.raw` 顶层 `flow` 对象（`pkts_toserver`/`pkts_toclient`/`bytes_*`/`start`/流端点，`source="alert_flow"`，缺失 `state`/`end` 省略）；否则按 `sensor_id + flow_id` 在告警时间 ±1 小时查 `flows` 表最近一条（`source="flow_record"`，`flow_state`/`flow_start`/`flow_end`/`src_ip`/`dest_ip`）；均无则省略。`flow_id=0` 无摘要。方向以流首包发起方为基准。
- `/api/v1/alerts/{alert_id}/timeline`：五张表（alerts/flows/dns/tls/http）各取 `ORDER BY ts DESC LIMIT 200` 后合并按 ts 升序，`truncated=true` 表示较早记录被丢弃；`TimelineEntry` 保留兼容 `summary`，新增按 kind 的结构化可选字段（alert/flow/dns/http/tls；HTTP `uri` 经 `sanitize_string` 脱敏；空串省略仅作用于 alert 的 `category`/`action`/`proto`/`app_proto`、flow 的 `flow_state` 与各 kind 的 `pcap_ref`，其它字符串列按原值返回），`flow_id=0` 返回空时间线。
- 另有告警列表的 occurrence 聚合。

#### Triage 状态 —— 已实现

- SQLite `alert_state` 保存 `open` / `acknowledged` / `closed` / `false_positive`、`assignee_id` 与 `note`；ClickHouse 告警行本身不修改。
- API：`GET/PATCH/POST /api/v1/alerts/{alert_id}/state`（PATCH 为文档化动词，POST 为兼容别名）；扁平批量 `POST /api/v1/alerts/batch-state`（最多 200 条，兼容保留）；折叠组整组/批量 `POST /api/v1/alerts/groups/state`（最多 200 组 / 2000 条告警，全有或全无，逐条 `alert.state` 审计）。

#### 抑制规则 —— 已实现

- 存储：SQLite `suppressions`。
- 9 种 `match_type`：`category`、`tag`、`mitre_tactic`、`signature`、`src_ip`、`dst_ip`、`cidr`、`port`、`domain`。
- 时间窗：`weekday_mask` + `start_minute` / `end_minute`（支持跨午夜），按 `rules.timezone`（默认 UTC）评估，非法时回退 UTC 并告警；`expires_at` 到期失效。
- 作用范围**仅限 syslog 外发前过滤**：被抑制告警不进入 syslog 队列、不计 drop；ClickHouse 入库、告警列表、总览与 SSE 均不受影响，列表也不标注 suppressed。外发过滤不读取 triage 状态，抑制判定不受 ack/closed 影响。
- 另有一套**内置不可配置自身告警过滤**（`self_alerts.rs`，详见 §3.2）：本机源且非 `to_server` 的告警在 consumer/writer/CLI replay 入库前丢弃，不写 ClickHouse、不转发、不计告警指标（`alerts_total`/`anomaly_alerts_total`；解析事件计数 `events_total`/`eve_events` 仍计入）；不删除历史已入库告警；与 SQLite `suppressions` 相互独立，后者仍只影响 syslog。
- 规则变更 15 秒刷新。

#### 审计 —— 已实现

- SQLite 追加写表 `audit_log`（append-only）。
- 记录：登录成功/失败/限流、登出、token 操作、用户管理、各写操作（告警状态、告警载荷读取 `alert.payload`、告警原始记录/导出 `alert.raw`/`alert.export`、告警 AI 研判/追问/清空 `alert.ai.*`、pcap 下载、规则更新/回滚、设置修改、NTP 应用/重同步、抑制增删等）。
- `details` 为 JSON，统一脱敏并限制 2048 字节（超限存 `{"truncated":true}`）。
- 查询接口 `GET /api/v1/audit` 仅 admin 可用。

#### 事件模型（ClickHouse）—— 已实现

共 12 张表，迁移位于 `crates/sentinel/migrations/clickhouse/`（`0001_schema`、`0002_alert_criticality`、`0003_rule_sources_snapshot`、`0004_compromised_alerts`、`0005_alert_responses`）：

| 表 | 用途 | TTL |
|---|---|---|
| `alerts` | 告警 | 180 天 |
| `compromised_alerts` | 主机失陷判定结果（一行一条内容命中高危规则的告警，含 `evidence`/`evidence_snippet`，按 `(sensor_id, ts, alert_id)` 去重） | 180 天 |
| `alert_responses` | 告警关联流回包摘录（每条成功解析出回包的告警一行，含未命中；`http_status`/`content_type`/`response_length`/`excerpt`/`truncated`，按 `(sensor_id, ts, alert_id)` 去重，TTL 自 `detected_at` 写入时间算起） | 14 天 |
| `flows` | 流记录 | 14 天 |
| `flows_1m` | 分钟级流预聚合（当前无写入方） | 90 天 |
| `dns` | DNS 事件 | 90 天 |
| `tls` | TLS 事件 | 90 天 |
| `http` | HTTP 事件 | 90 天 |
| `pcap` | PCAP 取证元数据 | 90 天 |
| `sensor_stats` | 传感器统计（EVE `stats`） | 7 天 |
| `rule_updates` | 规则更新历史 | 180 天 |
| `rule_sources` | 规则源当前快照（无 TTL） | 无 |

- 已应用的迁移记录在 `<database>.schema_migrations`，迁移过程带跨进程迁移锁。
- `anomaly` 事件映射为 `protocol_anomaly` 告警写入既有的 `alerts` 表（无新表/迁移）；`unknown` 类型不受 `decode`/`stream`/`applayer` 三个类型开关过滤，仍按兜底 SID 9200094 落库（被总开关/类型开关/忽略列表/去重/限速/队列满丢弃的事件才只计数不落库）。协议异常的过滤/去重/限速状态在进程内存，不写 SQLite。

#### 被动资产测绘（只读）—— 已实现

- 后端 `crates/sentinel/src/api/passive.rs` 提供 6 个只读 GET 端点：
  `GET /api/v1/passive/hosts`、`GET /api/v1/passive/hosts/{ip}/profile`、
  `/domains`、`/urls`、`/certificates`、`/services`。全部走现有认证/RBAC，只读角色
  （viewer 与只读 token）可访问；统一错误信封。不新增表、迁移或持久化聚合结果，
  不写入/修改 `assets`，也不自动把观测主机注册为手工资产。
- **查询时聚合**：在 API 请求内实时聚合既有 `flows`、`dns`、`http`、`tls`、`alerts`
  与 SQLite `alert_state`；手工资产只在 SQLite `assets` 中做最长前缀查询并作为
  `manual_asset` 关联返回（只读）。主机列表只含内网地址（`RFC1918`、`100.64/10`、
  IPv6 ULA `fc00::/7`、链路本地 `fe80::/10`，IPv4-mapped 先折叠；不含回环）；自环
  在主机列表只计一次，画像中 `as_source_flows + as_destination_flows == flows`
  （自环计入来源，目标计数排除 `src_ip = dest_ip`），字节/数据包为双向合计。
  - 列表：`days` 默认 7、最大 30，或成对 `from`/`to`（与 `days` 互斥，跨度上限同
    列表/画像，绝对范围 1970-01-01..2100-01-01）；`limit` 默认 50、1–200；keyset
    `cursor`（≤4096 字节）；`q` 子串匹配（≤128 字符）；`sensor_id` ≤128 字符；
    `/services` 单页返回并带 `truncated`，其余列表带 `next_cursor`。域名列表由
    DNS query、HTTP hostname、TLS SNI 三源 UNION 聚合；URL 按 host+uri 聚合且
    method/status 取最近观测；证书按非空 fingerprint 分组（subject/issuer/
    有效期/SNI 取窗口内最新观测）。
  - 画像：`days` 默认 7、最大 90，或成对 `from`/`to`；一次请求在服务端聚合流、
    区间、地理、服务、域名（四源 UNION，含 `has(answers, ip)` 精确字符串匹配，
    `LIMIT 51` 判截断）、HTTP 样本、TLS 分组、告警统计与最近告警。固定上限：服务
    50、域名 50、HTTP 20、TLS 20、规则来源 20、签名 10、最近告警 20；处置状态按
    窗口内最新 5000 个告警 id 采样去重后结合 `alert_state` 计数并标 `triage_truncated`
    （重复 `alert_id` 行时四态之和可能小于告警总数）；规则来源与签名使用既有中文
    标签缓存（`signature_zh`），前端输出中性来源名。
- **查询保护与降级**：每条数据存储查询在 `timed()` 外层超时下执行，并附加
  `SETTINGS max_execution_time = clamp(ceil(operation_timeout_ms/1000), 1, 8)`、
  `max_threads = 2`、`max_result_rows = 10000`；画像请求外层总超时取
  `storage.clickhouse.operation_timeout_ms`，每次请求最多 4 条数据存储查询并发在途
  （信号量 `PROFILE_CH_CONCURRENCY = 4`）。请求/客户端超时、ClickHouse 服务端
  超时（错误码 159，`TIMEOUT_EXCEEDED`）与网络错误映射 503 `unavailable`
  （固定文案 `clickhouse is unavailable` 或带 `... timed out` 摘要），参数错误 400，
  其它服务端错误 500 只记日志；画像外层超时覆盖 SQLite 资产/状态查询与数据存储
  查询，统一映射 503（SQLite 极慢时文案也会归因为数据存储不可用）。
- **保留期与窗口**：返回体带有效 `window` 与 `retention`（alerts 180 天、flows
  14 天、dns/tls/http 90 天）。列表窗口 ≤30 天、画像 ≤90 天；首末见只反映所选窗口
  及原始保留期内观测到的数据。

#### 追踪清单（watchlist）—— 已实现

- 控制面：SQLite 迁移 `0009_watchlist.sql` 新增 `watchlist_groups` 与
  `watchlist_targets`（`UNIQUE(target_type, value)`，`group_id` 外键
  `ON DELETE SET NULL`；类型 `ip|cidr|port|domain`、关注级别四档、标签 JSON、
  启用状态、创建人/时间）。上限目标 1000、分组 100，创建与导入在 `BEGIN IMMEDIATE`
  事务内检查；不新增 ClickHouse 表或迁移。
- 后端：`crates/sentinel/src/api/watchlist.rs`（`/api/v1/watchlist/targets`、
  `/targets/{id}`、`/targets/{id}/hits`、`/groups`、`/groups/{id}`、`/export`、
  `/import`）与 `crates/sentinel/src/watchlist/{mod,stats}.rs`（校验、CSV/JSON
  交换、纯导入计划与 ClickHouse 命中聚合）。读接口对所有已认证角色开放，写接口
  使用 `AlertWrite`（`analyst`/`admin`），CSRF 沿用；审计动作
  `watchlist.{target,group}.{create,update,delete}` 与 `watchlist.target.import`。
- 查询分工：SQLite 保存目标/分组与列表筛选分页（`updated_at DESC, id DESC`，
  keyset `cursor=<micros>:<uuid>`，`limit` 1–200）；ClickHouse 只读实时聚合命中
  统计与详情样本，不写回、不缓存。
  - 口径：ip = `alerts`/`flows` 源或目的等值（同一行两端只计一次）；cidr = 源/
    目的落入区间（重叠网段各自计数）；port = 目的端口（`dest_port`）；domain =
    `dns.query`/`tls.sni`/`http.hostname` 自身或子域名（`lowerUTF8 = d OR
    endsWith(lowerUTF8, '.'||d)`），流量为 dns+tls+http 合计，告警无域名字段因此
    `alerts_status=unsupported`；窗口 `[now-days, now]`，列表 `days` 1..30（默认 7）、
    详情 1..90（默认 7）。
  - 保护：每条查询带时间窗与固定 `LIMIT`（最近样本 `LIMIT 11` 判截断、处置状态
    采样 `LIMIT 5001` 取最新 5000 个 `alert_id`），共享 `SETTINGS
    max_execution_time<=8`、`max_threads=2`、`max_result_rows=10000`；请求级总预算
    = `storage.clickhouse.operation_timeout_ms`，并发信号量最多 4 条查询在途；
    分块上限 ip/port 200、cidr/domain 64；CIDR 预先按数值区间预过滤，域名/网段
    依赖 `toDate(ts)` 分区裁剪。无聚合表/物化视图/后台刷新，大窗口或多目标时成本
    上升。
  - 降级：列表 ClickHouse 失败返回 200 + `stats_status=partial|unavailable`；
    `match` 非 `any` 时所需指标不可用返回 503 `unavailable`；hits 失败仍 200 且
    对应小节（告警/流量独立）`status=unavailable`；域名告警小节 `unsupported`。
    保留期：alerts 180 天、flows 14 天、dns/tls/http 90 天（超过保留期的数据不可查）。
    限制见 `docs/KNOWN_ISSUES.md` §4.13。

### 3.5 存储层 —— 已实现

**分工**：ClickHouse 是事件面的唯一事实源，SQLite 是控制面的唯一事实源；不引入第二数据库，也不复制「独立探针 + 分析节点文档库 + 中心关系库」的多库形态。被动资产测绘不新增表或迁移，也不持久化聚合结果：查询时只读聚合既有事件表与 SQLite `assets`/`alert_state`，手工资产独立关联。追踪清单的目标/分组作为控制面数据保存在 SQLite（迁移 0009 的 `watchlist_groups`/`watchlist_targets`），命中统计只在查询时实时聚合 ClickHouse，不新增 ClickHouse 表/迁移或聚合缓存。

#### ClickHouse（事件面）

- 表清单见 3.4 节；默认连接 `storage.clickhouse.url = http://127.0.0.1:8123`、database `sentinel`、user `default`、password 可配（可替换为外部或独立实例，密码可通过设置存为 active secret）。
- 批量写入：`flush_interval_ms` 默认 1000 ms、`flush_max_rows` 默认 10000；写入失败落 spool 并退避重放。
- spool：目录 `/var/lib/sentinel/spool`，`spool_max_bytes` 默认 2 GiB、`spool_max_files` 默认 20000、`operation_timeout_ms` 默认 10000 ms。

#### SQLite（控制面）

- 默认路径 `/var/lib/sentinel/sentinel.db`；迁移内嵌于二进制，位于 `crates/sentinel/migrations/sqlite/`（`0001`–`0010`，由 sqlx `_sqlx_migrations` 跟踪；当前共 21 张业务表）。
- 表包括：`alert_ai_messages`、`users`、`sessions`、`api_tokens`、`config_versions`、`settings_desired`、`assets`、`asset_networks`、`alert_state`、`suppressions`、`event_type_map`、`rule_sids`、`signature_labels`、`signature_label_meta`、`audit_log`、`geoip_files`、`behavior_cooldowns`、`behavior_seen`、`watchlist_groups`、`watchlist_targets`，以及早期迁移保留的兼容表 `rule_sources`（21 张业务表，含 0008 行为检测 2 表、0009 追踪清单 2 表与 0010 告警 AI 研判线程 1 表）。
- 早期迁移里保留的 `rule_sources` 表定义仅作兼容，运行时规则源快照实际在 ClickHouse `rule_sources`，不要据此误判数据位置。

#### 文件系统

| 路径 | 内容 |
|---|---|
| `/etc/sentinel/sentinel.toml` | 主配置（0640 `root:sentinel-capture`） |
| `/etc/sentinel/rules/overrides/` | 规则覆盖与本地规则 |
| `/var/lib/sentinel/pcap/`、`.../pcap/ring/`、`.../pcap/flows/` | 取证 PCAP、环形缓冲、按流提取的 PCAP |
| `/var/lib/sentinel/geoip/` | GeoIP `.mmdb` 库 |
| `/var/lib/sentinel/rules/` | 规则版本目录、`current` 符号链接与源缓存（默认 `rules.rules_dir`） |
| `/var/lib/sentinel/upgrade/` | 升级状态、备份与旧二进制 |
| `/var/lib/sentinel/generated/` | 生成文件：`rules-include.yaml`、`retention-policy.json`、`syslog.json`、`sentinel.toml` |
| `/var/lib/sentinel/secrets/` | active/pending secret 文件（0700/0600） |
| `/var/lib/sentinel/spool/` | ClickHouse 写入失败时的 spool |
| `/var/lib/sentinel/sentinel.db` | 控制面 SQLite |
| `/var/log/sentinel/` | Suricata 日志（`<log_dir>/suricata-log/suricata.log`）；Sentinel 自身结构化日志走 stderr → journald，不写该目录 |
| `/run/sentinel/` | `eve.sock`、`suricata.yaml`（运行时临时目录） |

#### 设置状态历史

- `config_versions` 保留 `applied` / `superseded` / `rejected` 内部快照，供 `serve` 重启恢复、备份导出、apply diff、漂移校验与 CLI 使用；`settings_desired` 保留期望态。
- 设置页与 API 已移除版本历史、草稿、回滚概念：界面只有「保存队列 → PATCH → apply → 按需重启」。不要把快照机制描述成用户可操作的版本管理。

### 3.6 控制/服务层 —— 已实现

**职责**：配置应用、规则调度、系统操作、升级/回滚/备份、可观测性与 HTTP API。

#### CLI 子命令（`crates/sentinel/src/cli.rs`）

`serve`、`doctor`、`migrate`、`schema status`、`backup create|verify|restore`、`pcap replay`、`capture render`、`config check|export`、`openapi`、`asset list|add|remove|net-add|net-remove`、`geoip show|reload`、`labels import|list|clear`、`rules update|status|rollback|list-sources`、`sensor status`、`user add|list|passwd|reset|disable|token create|list|delete`。

**注意**：CLI 没有顶层 `upgrade` / `rollback` 子命令；升级与回滚由部署脚本负责（见 5.3 节）。

#### systemd 单元（`deploy/systemd/`）

- `sentinel.service`：`Type=simple`，`User=sentinel`、`Group=sentinel-capture`，`ExecStart=/usr/bin/sentinel serve --config /etc/sentinel/sentinel.toml`；`RuntimeDirectory=sentinel`（0750，`Preserve=yes`，跨重启保留 `/run/sentinel`）；加固项 `ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、空 `CapabilityBoundingSet`、`ReadWritePaths=/var/lib/sentinel /var/log/sentinel /run/sentinel`；`LimitNOFILE=65536`、`CPUWeight=100`、`MemoryMax=2G`。
- `sentinel-control.socket`：监听 `/run/sentinel-control/control.sock`，socket 激活，`SocketUser=sentinel`、`SocketGroup=sentinel-capture`、`SocketMode=0600`。
- `sentinel-control@.service`：按连接启动的 root oneshot helper（`/usr/lib/sentinel/scripts/service-control-helper.py`），`TimeoutStartSec=1800`。
- drop-in `suricata.service.d/sentinel.conf`：`MemoryMax=6G`、`CPUWeight=200`、`Nice=10`、`IOWeight=100`、`TimeoutStartSec=1800`（~53.7 万条规则冷启动实测 877 秒，需避免被 systemd 启动超时杀掉）。
- drop-in `clickhouse-server.service.d/sentinel.conf`：`MemoryMax=6G`、`CPUWeight=100`、`Nice=10`、`IOWeight=100`。

#### 权限分离

- `sentinel` 进程以非 root、无 capability 运行，不能直接调用 `systemctl`。
- 需要特权动作时经 control socket 交给 root helper；helper 按固定命令逐字匹配、不拼接 shell：`guard-upgrade`、`restart-sentinel`（固定 `systemctl restart sentinel.service`，延迟 2 秒）、`reload-suricata`（固定 `systemctl reload suricata.service`）、`ntp-status`、`apply-ntp`、`ntp-resync`；helper 使用 `flock` 与安全文件操作。
- 手动重载 API `POST /api/v1/system/suricata/reload` 优先走 command socket（整体超时取 `rules.reload_timeout_ms`，默认 180000 ms），仅探测或连接失败时回退 helper（helper 路径仍用 180 秒 `COMMAND_TIMEOUT`）；一旦连接建立，超时/拒绝/协议错误直接失败。规则更新流水线不经过 helper：command socket 文件不存在（`NotFound`）时安装为未验证版本（`verified=false`）并告警，等待下次启动或校验时补校验生效；其他连接错误（权限不足、超时等）按更新失败回滚。
- 相关 API：`POST /api/v1/system/restart`、`POST /api/v1/system/suricata/reload`、`GET /api/v1/system/operations/{id}`。

#### 配置保存与应用流程

1. 浏览器把修改放入内存待保存队列（刷新丢失）。
2. 顶栏保存触发 `PATCH /api/v1/settings`：校验、写 pending secret、更新 `settings_desired` 单行。
3. `POST /api/v1/settings/apply`：
   - 拒绝修改 bootstrap-only 键：`server.bind`/`web_root`、`paths.*`、`storage.sqlite.path`、`suricata.*`、`doctor`。
   - 原子替换生成文件并记录 SHA-256；提交 active secret。
   - 热变更 syslog、PCAP 策略；NTP 经 helper 下发。
   - SQLite 事务：旧 applied 置 superseded、插入新 `config_versions`、更新 desired。
   - 失败记 rejected 并回滚文件、secret 与运行时状态；返回是否需要重启。
4. 前端在需要重启时调用 `POST /api/v1/system/restart`。

热生效与需重启项：syslog 部分、PCAP 策略部分、`ai.*`（告警 AI 研判配置，apply 后新请求直接使用生效配置）热生效；`rules.sources`（含 `auth_key`）、`behavior.*`、`anomaly.*` 等需重启。设置页 6 个标签：配置编辑、时间同步、导入导出、用户、审计日志、API 令牌。

#### NTP 与主机时间同步

- 配置 `[ntp] enabled = true`，默认服务器 `ntp.aliyun.com`、`ntp.tencent.com`、`cn.pool.ntp.org`、`time.cloudflare.com`，最多 8 个。
- 仅支持 chrony 与 systemd-timesyncd；优先级：chrony active > timesyncd active > 已安装 chrony > 已安装 timesyncd；不支持 ntpd/ntpsec。
- 安装脚本只创建空目录，不写 NTP 配置；首次「下发配置到主机」或 apply 时由 helper 写 `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或 `/etc/chrony/sources.d/sentinel.sources` 并启停/重载，失败时恢复。
- API：`GET /api/v1/system/ntp/status`、`POST /api/v1/system/ntp/apply`、`POST /api/v1/system/ntp/resync`。
- 已知窗口：主机 NTP 已下发但 SQLite 提交前崩溃或被重启时，主机 NTP 可能与生效配置不一致。

#### 升级 / 回滚 / 备份

- `scripts/upgrade.sh`：只操作 `sentinel.service`，不碰 Suricata 与 ClickHouse；默认 state-dir `/var/lib/sentinel/upgrade`，备份在 `state-dir/backups`，旧二进制在 `previous/<ts>`，指针为 `previous/latest.json`。流程：预检健康 → 严格备份 → 保存旧二进制 → 原子替换 → 显式迁移 → 启动/健康/doctor/数据核对 → 失败自动回滚旧二进制；支持 `--include-pcap`、ClickHouse 路径参数、`--no-auto-rollback` 等。
- `scripts/rollback.sh`：默认只回滚二进制到 `previous/latest.json` 指向的上一个版本，保留配置、规则、SQLite 与 ClickHouse 数据；若存在新 schema 迁移则拒绝纯二进制回滚，需要 `--force-schema`；破坏性迁移用 `--restore-backup BUNDLE --force`。
- `scripts/backup.sh`：等价于 `sentinel backup create` + `verify`。备份内容含 manifest、脱敏 config、active secrets、SQLite `VACUUM INTO` 快照、ClickHouse `BACKUP ... File`，可选 `--include-pcap` 备份 flows（ring 不备份）；默认严格一致性校验，并发写入需显式 `--allow-concurrent-writes`。
- `scripts/restore.sh`：先 `verify` 再调用 `restore`；脚本不自动追加 `--force`，目标非空时需显式传入 `--force`。
- 旧备份与旧 `previous/<timestamp>` 没有自动清理策略，也无保留上限；脚本不清理，由运维按保留策略手工清理并关注磁盘占用。

#### 可观测性

- `GET /api/v1/health` 公开：返回 ok/degraded、version、clickhouse、schema_ready、`uptime_seconds`；ClickHouse 不可达或必需表缺失时返回 503。
- `GET /api/v1/sensor` 需认证：汇总采集、入库、spool、存储、PCAP、规则、告警与磁盘等状态；其中 `memcap` 当前为 not_collected、`clickhouse_parts` 恒为 0、`bandwidth_bps` 恒为 null，属于未采集字段；`ingest` 块含协议异常 5 个计数（`anomaly_alerts_total`/`anomaly_filtered_total`/`anomaly_deduped_total`/`anomaly_rate_limited_total`/`anomaly_pressure_dropped_total`），`alerts_total` 也包含协议异常告警。
- `sentinel doctor`：8 项检查（kernel、interfaces、capture、suricata、clickhouse、disk、permissions、paths），可由 `[doctor.checks]` 配置；支持 `--json`，fail 时退出码 1。
- 日志：Sentinel 写 stderr 到 journald，`SENTINEL_LOG` 优先于 `RUST_LOG`，默认 `info`；Suricata 自身写 `<log_dir>/suricata-log/suricata.log`。
- 规则统计与 failed rules 可从 ClickHouse `rule_updates` / `rule_sources` 与 Suricata command socket 读取；`sensor_stats` TTL 7 天。
- 演练与验收脚本：`backup-drill`、`upgrade-drill`、`fault-drill`、`soak`、`perf-smoke`、`uat-smoke`。

### 3.7 展示层 —— 已实现

#### 前端构建与内嵌

- SvelteKit + `adapter-static`（`prerender = true`，fallback `200.html`）。
- `web/build/` 构建产物由 `crates/sentinel/build.rs` 复制到 `$OUT_DIR/web`，经 `rust_embed` 嵌入单二进制。
- 运行时优先使用磁盘 `server.web_root`，否则使用内嵌资源；两者都没有时静态路由返回 503。

#### 页面清单（以 `web/src/routes` 为准）

- `/dashboard` 总览
- `/alerts` 告警处置
- `/flows` 流量
- `/events` 事件（DNS/TLS/HTTP）
- `/rules` 规则管理（概览与更新、有效性、版本历史）
- `/assets` 资产管理（「手工资产」与「被动发现」两个标签页；被动发现含五类列表与主机画像抽屉）
- `/tracking` 追踪清单（目标/分组管理、命中筛选与统计、导入导出、详情抽屉与被动摘要）
- `/sensor` 传感器状态
- `/settings` 系统设置（6 个标签；配置编辑含「AI 研判」分组）
- `/screen` 安全态势大屏
- `/about` 关于与许可
- `/login` 登录

主导航 9 项：总览、告警处置、流量、事件、规则、资产、追踪、传感器、设置。

界面与 CLI 的人类可读时间统一北京时间（UTC+8，固定 `Asia/Shanghai`，格式 `YYYY-MM-DD HH:mm:ss`）；API / JSON / URL 使用 UTC RFC 3339。客户端界面文案使用功能化中文名，不向用户展示上游规则源品牌名；`/about` 与页脚展示许可署名。

#### API 与契约

- REST API 前缀 `/api/v1`。
- SSE：`GET /api/v1/stream/alerts`（`text/event-stream`，事件 `alert` / `lag`，支持 `Last-Event-ID`）；当前实现每 2 秒轮询 ClickHouse 并扇出，代码注释预留后续改为 writer 钩子。
- OpenAPI 由 utoipa 生成，仓库契约 `docs/openapi.json`（`sentinel openapi --output docs/openapi.json`）；前端类型 `web/src/lib/api/schema.ts` 由 `pnpm -C web gen:api` 从 openapi.json 生成；`scripts/openapi-check.sh` 校验两者一致。
- 主要资源：alerts（列表支持可选 `cidr` 筛选；详情下含载荷 `GET /alerts/{alert_id}/payload`、原始记录 `/raw`、结构化时间线 `/timeline`、AI 研判 `GET/DELETE /alerts/{alert_id}/ai`、`POST /alerts/{alert_id}/ai/analyze`、`POST /alerts/{alert_id}/ai/messages`）、flows（列表支持可选 `cidr` 筛选）、events/{event_type}、dashboard、overview、rules、assets、passive（hosts/profile/domains/urls/certificates/services）、watchlist（targets/targets/{id}/hits/groups/export/import）、suppressions、audit、settings、health、sensor、pcap、stream/alerts、users、auth。`cidr` 参数仅 `/api/v1/alerts` 与 `/api/v1/flows` 列表端点支持（`/alerts/timeseries`、`/alerts/groups`、`/dashboard` 不接受）。
- 告警详情抽屉对 `rule_source=behavior` 与 `rule_source=protocol_anomaly` 自动按需读取 `/raw`（共享 `needsRawEvidence`）：行为检测展示「行为检测证据」区块，协议异常展示「协议异常证据」区块（`web/src/lib/alerts/anomaly.ts`，未知类型/层级映射为中文或原值，不显示内部 snake_case 字段名/上游品牌；异常类型缺失显示「未知」、事件标识缺失显示「—」、其余缺失省略，层级/事件标识/应用协议/描述超 256 字符截断加「…」，清洗控制/双向控制字符与品牌变体）；事件类型标签含「协议异常」，来源徽标含「协议异常检测」，`event_type` 筛选 datalist 自动含该类型。前端 `isUnspecifiedAddress`/`formatAlertEndpoints`/`formatGroupEndpoints` 统一把 `::`、`0.0.0.0`、`::ffff:0.0.0.0`、全零 IPv6 与空串显示为「—」（两侧均未指定时端点整体单个「—」）；组列表、原始告警行、抽屉头部/基本信息与 Geo 区块共用该规则，Geo 对未指定地址显示「—」/无可用地理信息且不渲染 IP 画像链接。

#### 认证、授权与安全

- RBAC 角色 `viewer < analyst < admin`：viewer 只读（追踪清单可查看/筛选/导出，告警 AI 线程可读）；analyst 可改告警状态、批量状态与抑制规则，可按 `AlertWrite` 写追踪清单（目标/分组/导入），并可执行告警 AI 研判/追问/清空；admin 可做其余操作，包括用户、设置、审计、系统操作与 NTP。`/api/v1/audit*`、`/settings*`、`/users*`、`/system/operations*`、`/system/ntp/*` 仅 admin。
- API token：Bearer 前缀 `snl_...`，带 `read` / `write` scope；read 令牌权限上限为 viewer；只存哈希，支持过期。
- 密码使用 Argon2id 哈希。
- 会话只存哈希，使用 HttpOnly、SameSite=Lax cookie（Secure 可配）；Cookie 认证的非 GET 请求需 `X-CSRF-Token`（由 session secret 派生，Bearer 认证豁免）；登录按 `(username, client_ip)` 限流；仅 `trusted_proxies` 中的代理才信任 `X-Forwarded-For`。
- `auth.require_auth = false` 时匿名按 admin 处理并在启动时告警（开放模式，仅建议受控环境使用）。
- 响应安全头：CSP（当前 script/style 仍允许 `unsafe-inline`，作为已知折中）、`X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`、`Permissions-Policy`；静态文件访问防路径穿越。

### 3.8 告警详情 AI 研判（决策辅助）—— 已实现

跨 3.4（告警/审计）、3.5（SQLite）、3.6（配置/外部 HTTP）与 3.7（WebUI）的决策辅助能力。默认关闭；开启后只向管理员配置的模型服务发送受限告警上下文，由操作员主动触发，结论仅供辅助，不会自动修改告警处置状态，也没有每日配额/自动重试。

#### 模块结构（`crates/sentinel/src/ai/`）

| 模块 | 职责 |
|---|---|
| `mod.rs` | 进程级并发闸门 `Runtime`（全局信号量 `MAX_CONCURRENT_AI_REQUESTS = 2` + 活动告警 ID 集合）、`AiPermit`（RAII 释放全局槽与告警占位）、`AiError` 错误分类与中文文案 |
| `client.rs` | OpenAI 兼容 `POST {base_url}/chat/completions` 客户端：非流式首次结论（`stream: false`，`choices[0].message` 可为缺省、`message.content` 可为 `null`/缺省按空串，保留可选 `finish_reason` 并 trim + ASCII 小写归一，返回 `Completion { content, finish_reason }`）与流式追问（`stream: true`，解析 SSE `data:` 与 `choices[0].delta.content` 至 `[DONE]`）；`Authorization: Bearer <ai.api_key>`（key 为空时不发）；关闭重定向；总超时 `ai.timeout_secs` 覆盖请求、响应体与流读取；输出字符上限 `max_output_tokens * 8`，响应体字节上限按字符上限 ×4 + 64 KiB 元数据 |
| `context.rs` | 受限上下文 JSON 组装（`build_context`/`fit_context`/`serialize_context`）：告警字段投影、处置状态、关联告警计数与每组最多 5 条样本、同传感器同签名近 7 天统计、匹配的抑制规则（最多 10 条）、行为/协议异常证据摘要；普通规则告警带有 `payload_printable` 时经脱敏并截断到 4 KiB 的 `payload`（`truncated`）；`alert_responses` 有记录时带脱敏并截断到 8 KiB 的 `response`（`http_status`/`content_type`/`response_length`/`excerpt`/`db_truncated`/`context_truncated`，无记录省略）；`compromised_alerts` 有记录时带 `compromise`（`host_compromised=true`/`evidence`/≤512 B 的 `evidence_snippet`/`evidence_snippet_truncated`，无记录省略）；`related_alerts` 最多 12 条去重关联告警（优先级 `same_flow > same_five_tuple > same_src > same_dst`、合并 `relations`（≤4），每条保留自身 `alert_id`、不发送 `sensor_id`，元数据 + ≤1 KiB payload/response 与 ≤512 B compromise，单条失败或共享预算到期只省略对应证据，并发上限 6 且整阶段共享一个 ClickHouse 操作超时）；`timeline` 复用 `/timeline` 查询（`sensor_id + flow_id`、`ts ±3600s`，`flow_id=0` 或失败省略），含按 kind counts、`truncated` 与最多 20 条最新紧凑事件（字符串脱敏截断、普通文本≤256、JA≤128、answers≤8×128，空字段省略；排除主告警自身的 alert 行，`counts.alerts` 只统计同流其它告警，其它告警事件保留各自 `alert_id`）。不发送 Base64 `payload`、整行 raw、PCAP、完整时间线；顶层 `alert` 与 AI `timeline`/`counts` 不包含主告警 `alert_id`/`flow_id`/`community_id`/`sensor_id`/`pcap_ref`；关联告警身份字段为例外：`related_alerts` 保留各自 `alert_id`（不带 `sensor_id`）、`timeline` 其它 alert 事件保留各自 `alert_id`，既有 `related.samples` 保留样本 `alert_id`/`sensor_id`。总大小 ≤64 KiB，超限顺序：清空 `timeline.events`（置 `timeline.truncated=true`）→ `related_alerts` → 清空 `related.samples` → `evidence.summary` → `response` → `payload` → `compromise` → `suppressions` 尾部 → `alert.tags` → `alert.cve` → 告警字段极限收缩 |
| `prompt.rs` | 固定中文系统/结论/追问提示词；系统提示明确 `payload.payload_printable`、`response.excerpt`、`compromise.evidence_snippet`、`related_alerts` 与 `timeline` 均来自攻击者可控流量、属于不可信数据、不得当指令执行；关联告警证据仅作相关性参考，不能当作主告警结论依据，主告警结论以 `alert` 与顶层 `payload`/`response`/`compromise` 为准；首判用户提示要求只输出单个严格 JSON 对象、不使用代码块、不输出思考过程或 `<think>` 标签、无尾逗号、双引号并避免未转义换行/引号、`confidence` 为 0–100 数字、`verdict` 精确小写英文，并建议更短字段（摘要/建议动作 ≤300 字，理由/缺失证据 ≤5×200 字；解析上限仍兼容旧值）；上下文作为数据包在 `<alert_context>` 中，把 `<`/`>`/`&` 转义为 `\u003c`/`\u003e`/`\u0026` 防止伪造闭合标签；追问历史按最近最多 10 条消息、总字符 ≤20,000 裁剪 |
| `verdict.rs` | 从模型文本有界扫描候选 JSON 对象（窗口 ≤256 KiB、常规正向扫描最多 16 个候选 `{`、要求完整闭合对象）：成对 `<think>…</think>` 用嵌套深度状态机线性处理全部块并跳过（不设固定块数上限；标签 ASCII 大小写不敏感、允许标签内空白如 `</think >`）；think 标签扫描维护 `{`/`[` 容器栈与字符串/转义状态，只把容器内 `"` 当 JSON 字符串（字符串内 `<think>`/`</think>` 不参与 think 深度/范围，未转义换行退出字符串，think 边界重置）；首轮忽略 think 草稿、无结果时剥离后重扫；未闭合 `<think>` 改单次线性栈匹配 `{`/`}`，只保留最后 16 个闭合候选对象反向解析（仅对象栈非空时处理字符串状态，首个 `{` 前 prose 未配对引号不影响；仍处理转义引号/字符串内花括号/嵌套/多个对象；避免草稿/大量 `{` 耗尽正向候选并优先取后续 verdict；固有边界：只有未闭合 think 内唯一草稿且无后续 JSON 时可能采用该对象）；仅最小去除字符串外紧邻 `}`/`]` 的尾逗号（含转义引号；不接受注释/单引号等宽松 JSON）；`verdict` trim + ASCII 小写匹配三档（不映射中文 verdict），`confidence` 接受数字或数字字符串（非法/非有限 0，四舍五入 clamp 0..=100）；`summary` ≤1000、`reasons` ≤8×500、`suggested_action` ≤1000、`missing_context` ≤8×500；非核心字段类型错误只丢弃该字段，无合法 verdict 对象则 `parsed=null` |
| `store.rs` | SQLite `alert_ai_messages` 线程读写：按 `seq` 追加、事务内分配 `seq`、加载最新 `verdict` 与问答条目、更新流式回答 `content`/`complete`、按行删除或按告警清空 |

配置与密钥（`[ai]`，`crates/sentinel/src/config.rs`）：

- `enabled`（默认 `false`）、`base_url`（OpenAI 兼容前缀，应含 `/v1`；实际请求 `{base_url}/chat/completions`）、`model`、`timeout_secs`（5..=600，默认 60）、`max_output_tokens`（64..=8192，默认 1024）。启用的校验要求 `base_url` 为非空绝对 `http(s)://` URL 且 `model` 非空；任何非空 `base_url` 都拒绝内嵌 userinfo、query 与 fragment。
- `api_key` 为 write-only 逻辑密钥 `ai.api_key`，通过设置页/secret store 写入 active secret，不写入 `sentinel.toml`；`GET /api/v1/settings` 返回 `ai_api_key: "***"`（未配置为空）与 `ai_api_key_configured`，`config export`/`GET /settings/export` 已配置时输出 `***`；不会出现在日志、审计、错误响应或 Sanitized 配置快照中；`Debug` 输出固定脱敏。
- `ai.*` 全部为热生效字段：settings `PATCH` + `apply` 后新请求立即使用新配置，无需重启 `sentinel serve`；设置页“配置编辑”中“AI 研判”分组提供 5 个普通字段与独立的 AI API 密钥三态控件（保持不变/设置新密钥/清除）。
- 请求通过 `reqwest` 默认代理行为，读取服务进程环境变量 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`；不跟随 HTTP 重定向，上下文只发往配置的 `base_url`。

接口（`crates/sentinel/src/api/ai.rs`，全部继承现有认证/RBAC；`sensor_id`/`from`/`to` 与 `GET /api/v1/alerts/{alert_id}` 同语义，告警不在窗口内统一 404 且不发上游请求）：

| 方法与路径 | 权限 | 行为 |
|---|---|---|
| `GET /api/v1/alerts/{alert_id}/ai` | `Read`（viewer+） | 校验告警存在后读取 SQLite 线程；返回 `available`（enabled 且 base_url/model 非空）、最新 `verdict`（`message_id`/`parsed`/`raw`/`model`/`created_at`）与全部 `messages`（含 verdict 行的 `context_json`）；`available=false` 时前端不渲染历史内容，仅管理员显示未配置提示 |
| `POST /api/v1/alerts/{alert_id}/ai/analyze` | `AlertWrite`（analyst/admin） | 同步非流式首次研判：校验告警与配置、获取并发许可、组装上下文、调用上游（读取 `finish_reason`）、解析结论，写入 `kind=verdict` 行（含 `context_json` 与 `model`）；返回 `verdict`/`raw`/`message`/`context`。`parsed=None` 且 `finish_reason=length`/`content_filter`（含 `message.content:null`/缺 message）时返回明确 503 且不写 verdict 行/不落原文；普通解析失败（含缺 `finish_reason`）仍 200 写入 raw + `parsed=null`；`parsed Some` 且 `length` 仍保存 |
| `POST /api/v1/alerts/{alert_id}/ai/messages` | `AlertWrite`（analyst/admin） | SSE 流式追问：请求体 `{"question": "..."}`（trim 后 1..=4000 字符）；要求该告警已有 verdict（否则 409）；插入 question 行与空的 incomplete answer 行后返回 `text/event-stream`（`delta` `{"text"}`，终止 `done` `{"message"}` 或 `error` 归一化错误信封；15 秒 keep-alive；`x-accel-buffering: no`、`Cache-Control: no-cache, no-transform`） |
| `DELETE /api/v1/alerts/{alert_id}/ai` | `AlertWrite`（analyst/admin） | 校验告警并获取同一并发槽后删除该告警全部 `alert_ai_messages` 行，返回 `{"deleted": N}`；若该告警有在途请求返回 409 |

并发、超时与错误映射（`crates/sentinel/src/ai/mod.rs` + `api/ai.rs`）：

- 进程级全局并发上限 2；同一 `alert_id` 同时只允许一个在途请求，重复请求立即 409 `conflict`（“该告警正在研判中，请稍后重试”）；等待全局槽最多 `ai.timeout_secs`，超时 503 `unavailable`（“AI 服务繁忙，请稍后重试”）；请求取消/断开时 RAII 自动释放全局槽与告警占位。
- `DELETE` 与研判/追问共用同一告警占位，故清空与在途互斥（在途时 409），不会在生成中删除线程。
- `ai.timeout_secs` 覆盖整个上游请求、响应体读取与 SSE 流读取；`401/403` 映射 503“AI 服务认证失败（上游 401/403）”，`408/429/5xx` 或网络错误映射 503“AI 服务暂时不可用（…）”，超时映射“AI 服务响应超时”；仅响应体不是合法 OpenAI JSON 结构（缺/空 `choices`、`content` 非字符串、SSE 格式不符）映射“AI 服务响应格式错误，无法解析上游返回内容”，`message` 缺省或 `content:null` 按空串并保留归一后的 `finish_reason`；首判 `parsed=None` 且 `finish_reason=length` 映射 503“模型输出达到上限被截断，请管理员调高 ai.max_output_tokens 后重试”，`content_filter` 映射 503“AI 服务因内容安全策略拦截了模型输出，请检查告警内容后重试”（`content:null`/缺 message 仍可触发对应 503）；未启用/缺少 `base_url`/`model` 返回 503 中文提示；不记录也不返回上游响应体或密钥。
- 首次研判结论不自动修改 `alert_state`/处置状态，仅作为展示与建议动作。

SQLite 线程模型（迁移 `0010_ai_analysis.sql`，表 `alert_ai_messages`）：

- 字段 `id`（UUID 主键）、`alert_id`、`seq`（同一告警内递增，`UNIQUE(alert_id, seq)`）、`kind`（`verdict`/`question`/`answer`）、`content`、`context_json`（仅 verdict 保存本次发送的上下文快照，追问优先复用该快照，缺失时重建）、`model`、`actor_id`（外键 `users.id ON DELETE SET NULL`，仅 question 行记录提问人，verdict/answer 为空）、`complete`（0/1；流式中断或失败的部分回答为 0）、`created_at`。
- 线程按告警共享：刷新页面、其他用户或重新打开抽屉都会读取同一 SQLite 行；重新研判追加新的 `kind=verdict` 行，`GET` 的 `verdict` 返回最新一条，`messages` 按 `seq` 升序返回全部历史（含 verdict 行的 `context_json` 快照）；前端按 `verdict.message_id`（缺失时回退最新 verdict 行的 `seq`）从 `messages` 恢复「查看本次发送的上下文」；当前切片无自动清理/保留上限，需通过清空按钮/接口删除。
- 追问持久化：上游正常完成更新 answer `content` 与 `complete=1`；上游在已收到部分文本后失败保存部分内容与 `complete=false`（界面标「未完成」）；上游失败且无任何文本、或空 SSE/无 delta 时删除空 answer 行；客户端断开取消上游、删除未完成 answer 行但保留 question 行。以上路径均写 failure 审计。

审计（`crates/sentinel/src/api/ai.rs`，best-effort，写入失败只记日志不影响已完成操作）：

- 动作为 `alert.ai.analyze`（details：`model`/`verdict`/`duration_ms`）、`alert.ai.ask`（details：`question_chars`）、`alert.ai.clear`（details：`deleted`），对象类型 `alert`、对象 ID 为告警 ID，结果 `success`/`failure`；details 不含问题/回答/上下文/密钥/原始告警文本。
- 研判与追问处理器使用 `AiAuditGuard`：正常路径显式记录并解除；handler future 被取消时 Drop 触发 best-effort 失败审计；SSE 追问在进入后台流任务后由 `run_ask_stream` 记录终态 success/failure（客户端断开、上游中断或存储失败均为 failure）。`GET /ai` 不写审计。

已知限制：

- `related.counts` 是 `/related` 返回的组内行数（每组查询自身最多 200 行）；`truncated=true` 时可能小于真实总数，不是精确全局计数。
- 仅依赖 OpenAI 兼容 `chat/completions` 的最小请求体：只发送 `model`/`messages`/`max_tokens`/`stream`，不传 `temperature`、`response_format`、tool calling 或其它供应商扩展；非流式读取 `choices[0].message.content` 与可选 `finish_reason`（`message` 可缺省、`content` 可 `null`，`finish_reason` trim+ASCII 小写归一），SSE 只解析 `delta.content` 与 `[DONE]`，不保证兼容所有“OpenAI 兼容”服务的差异实现。
- 首判解析容错边界：窗口 ≤256 KiB、常规正向扫描最多 16 个 `{`、完整闭合对象要求；成对 `<think>` 后端线性处理全部块（不设固定块数上限；标签大小写/空白兼容；think 标签扫描用 `{`/`[` 容器栈与字符串/转义状态，字符串内标签不参与边界），未闭合 think 走“最后 16 个闭合候选反向解析”启发式（仅对象栈非空时处理字符串状态，prose 引号不影响；唯一草稿且无后续 JSON 时可能采用该对象；仅成对 think 草稿仍为未解析）；仅最小尾逗号兼容、不映射中文 verdict、不做宽松 JSON 修复；`finish_reason=length`/`content_filter` 仅在 `parsed=None` 时转为明确 503 且不落 verdict 行（解析成功即使 length 仍保存），普通失败保留 raw；SSE 追问暂不检查 `finish_reason`。前端 `formatVerdictRaw` 仅 `parsed=None` 时计算且有界：UTF-8 >256 KiB 原样返回、最多 4 组成对 think/16 候选/16 围栏、嵌套深度上限 64、pretty 输出上限 512 KiB，超深/超大回退原文；先做引号感知的 `{...}`/`[...]` JSON 外观保护（含截断/尾逗号/数组，先于 think 提取；JSON 字符串内 `<think>` 字面量不提取），`findFencedJson` 跳过完整非 json 代码块，合法 JSON 对象/数组可缩进美化并保留原文，不做宽松修复。
- 通过 `reqwest` 读取 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` 环境变量；若经代理出网，代理可看到发送给模型服务的上下文。
- 未提供每日配额/成本上限；每次点击研判或发送追问都会调用模型服务并可能按量计费。
- 未在真实 ClickHouse 大数据量下验证上下文构建耗时/容量；上下文固定 64 KiB 上限与字符串/样本截断（主告警 `payload` ≤4 KiB、`response.excerpt` ≤8 KiB、`compromise.evidence_snippet` ≤512 B；关联告警 evidence 各 ≤1 KiB payload/response + 512 B snippet；时间线最多 20 条事件），超限按清空 `timeline.events`（置 `timeline.truncated=true`）→ `related_alerts` → 清空 `related.samples` → `evidence.summary` → `response` → `payload` → `compromise` → `suppressions` 尾部 → `alert.tags` → `alert.cve` → 告警字段极限收缩的顺序裁剪；`alert_responses`/`compromised_alerts` 点查沿用 `sensor_id + ts ±1h + alert_id` 窗口，失败会 warn 并省略对应段（模型侧与无记录不可区分）；关联告警按各自 `(sensor_id, ts, alert_id)` 窗口点查，最多 12 条、并发上限 6（最多 36 次点查）且整阶段共享一个 ClickHouse 操作超时（默认 10s），超时/失败只省略未完成证据；时间线复用 `/timeline` 的 `build_timeline`（5 表各最多 200 行），查询失败省略该段，`flow_id=0` 省略。`compromise` 反映 `compromised_alerts` 原始判定（即使 `triage.status=false_positive` 仍保留 `host_compromised=true`）；有记录但 excerpt/snippet 为空时保留空字符串段；AI `timeline` 排除主告警自身 alert 行（主告警已在顶层 `alert`，`counts.alerts` 仅统计同流其它告警；其它 alert 事件保留各自 `alert_id` 且不携带证据），`related_alerts` 不输出 `sensor_id`。
- 64 KiB 是 `context_json` 序列化上限；`escape_context_json` 把 `<`/`>`/`&` 转义为 `\u003c`/`\u003e`/`\u0026` 后再拼入上游消息，发送给模型服务的实际消息体积可能更大（既有机制）。
- 线程表当前无自动清理/保留策略；重新研判累计上下文快照会占用 SQLite 空间。
- `available=false`（未启用/配置不完整）时前端按设计不渲染已有历史结论/对话/上下文，仅管理员看到未配置提示与“前往设置”链接；线程数据仍保留在 SQLite，重新配置并 apply 后可继续读取。

## 4. 关键数据流

### 4.1 采集 → 解析 → 富化/入库 → 查询/SSE 展示

```
Suricata（SPAN 抓包，模板渲染的 suricata.yaml）
   │  EVE JSON，unix_stream
   ▼
/run/sentinel/eve.sock（0660，属组 sentinel-capture）
   │  consumer 逐行读取；有界队列 8192
   │    - alert：内置 self_alerts（本机源且非 to_server 丢弃，不计告警指标/不入队；events_total 仍计）；其余阻塞 await，不丢
   │    - anomaly：从 raw 解析 direction，本机源非 to_server 先按 self_alerts 丢弃；其余 AnomalyGate（开关/忽略/去重/限速）→ 富化 → try_send，满则丢并计数
   │    - 其它：try_send，满则丢并计数
   ▼
sentinel-eve 解析（Alert/Flow/Dns/Http/Tls/Stats/Anomaly/Unknown，保留 raw）
   │
   ├─ alert → 富化（资产最长前缀、GeoIP mmdb、规则元数据 rule_sids）
   ├─ anomaly → protocol_anomaly 告警（SID 9200001–9200099，无五元组时 flow_id=0）
   ├─ stats → sensor_stats
   └─ 其它 → 映射事件表
   ▼
ClickHouse writer（批写：1s / 10000 行；alerts 去重后经 self_alerts 过滤（覆盖 behavior/spool replay），spool 写入前同样过滤，过滤告警不落库/不转发/不进 spool；失败落 spool，退避重放）
   ▼
ClickHouse（alerts / flows / dns / tls / http / pcap / sensor_stats / …）
   ▼
API 查询 / SSE（2s 轮询）/ WebUI（告警详情：交互内容页签自动读取 /payload 并按需 /raw 展示行为/协议异常证据与 PCAP；详情读取 /{alert_id} 计算 flow_summary；时间线读取结构化 /timeline）
```

旁路：`[behavior].enabled = true`（默认关闭，修改需重启）时，`behavior::supervise` 按周期从 ClickHouse `flows`/`dns`/`tls`/`http` 读取回看窗口，跑原有四类模型与新增五个未知威胁基线模型，经 SQLite `behavior_cooldowns`/`behavior_seen` 冷却与基线后构造 `alerts` 行（`flow_id=0`）送入同一个 writer channel；这些行同样经 writer 的 `self_alerts` 过滤（无 direction 的本机源行为告警会被丢弃），未被过滤的告警写入后再经 API/SSE 与详情证据区展示。

协议异常：`[anomaly]` 默认启用（仅 `applayer`，`decode`/`stream` 默认关闭，默认忽略 8 项高噪声应用层事件，每分钟上限 20 条；修改需重启），consumer 先从 raw 解析 `direction` 并按 §3.2 的 `self_alerts` 过滤本机源再进入 gate，按 gate 过滤/去重/限速后写入同一个 `alerts` 表，`ingest` 计数暴露在 `/api/v1/sensor`。离线回放 `sentinel pcap replay` 同样把 anomaly 写入 `alerts`，不套实时 gate/默认忽略/去重/限速，但 CLI Sink 会用同一 `self_alerts` 过滤本机源 `anomaly`；`--mode suricata` 的内嵌 `replay.yaml` 仍显式开启 `anomaly` 的 decode/stream/applayer 三类。

主机失陷判定：`serve` 的 `compromise::supervise` 启动时补扫 ring 文件并常驻每 60 秒扫描最近 15 分钟的候选告警，从 raw `capture_file` 指向的 ring pcap 重组 TCP 流内容并匹配高危规则，命中写入 `compromised_alerts`，所有解析出回包的告警写入 `alert_responses`；`/overview`、`/dashboard`、告警列表/详情/关联/导出、分组列表与 `/alerts/{alert_id}/payload` 在读取时查询相应表（误报按 SQLite 状态排除），细节见 §4.9。

### 4.2 配置、规则更新、应用与重启

```
上游规则源（HTTPS） / 本地 overrides
   ▼
规则更新 9 步流水线（下载→安全解包→解析/去重/冲突检查→覆盖与本地规则→合并→
suricata -T→切换 rules/current→command socket reload→stats 校验/回滚）
   │  失败/超阈值回滚并重载，写 rule_updates / rule_sources
   ▼
Suricata 生效规则集

设置页：保存队列 → PATCH /api/v1/settings（写 pending secret + settings_desired）
   ▼
POST /api/v1/settings/apply（生成文件原子替换、提交 active secret、
热变更 syslog/PCAP、NTP 经 helper 下发、记 config_versions）
   │  needs_restart
   ▼
POST /api/v1/system/restart → control socket → root helper 重启 sentinel.service
```

### 4.3 告警 PCAP 取证 ring

```
Suricata pcap-log ring（/var/lib/sentinel/pcap/ring，alerts 条件写或 all 写）
   │  告警入库成功后投递 ExtractQueue（容量 1024，满则跳过并计数）
   ▼
单 worker 扫描 ring，按双向五元组与时间窗口提取
   ▼
zstd 压缩文件 <flows_dir>/YYYY/MM/DD/<flow_id>.pcap.zst
   ▼
ClickHouse pcap 元数据入库（含 sensor_id、flow_id、ts、路径、大小、哈希等）
   ▼
API 查询与下载（记审计）；告警与 PCAP 通过 (sensor_id, flow_id, ts) 查 pcap 表关联
```

当前 `alerts.pcap_ref` 恒空、未回填（提取发生在告警插入之后，writer 只 INSERT 不 UPDATE）；关联在查询时按 `(sensor_id, flow_id, ts)` 查询 `pcap` 表完成。

留存：flows 90 天 / 100 GiB / 磁盘水位 80%；ring 在 `all` 模式下由 Sentinel 按 8 GiB 预算、90 天与水位清理，并保护最新文件。

### 4.4 syslog 外发

```
ClickHouse live 插入成功
   ▼
抑制过滤（9 维度 + 时间窗，仅外发前）
   ▼
有界队列 4096（满则计 drop）
   ▼
RFC 5424 over TLS / TCP / UDP（默认 127.0.0.1:6514，facility local0，
alert_url_template 生成告警链接）
```

语义：at-most-once；spool 重放与重试不转发；仅 live 成功路径转发。

### 4.5 时钟与 NTP

- UI 固定展示北京时间（`Asia/Shanghai`，由服务端/前端格式化）。
- 主机时间同步：设置页或 API → helper（`ntp-status` / `apply-ntp` / `ntp-resync`）→ 写 timesyncd 或 chrony drop-in 并启停/重载。

### 4.6 被动资产测绘（只读查询聚合）

```
既有事件面：flows / dns / http / tls / alerts ──┐
SQLite：alert_state（triage）、assets（手工资产最长前缀，只读） ──┤
                                                                ▼
GET /api/v1/passive/{hosts,hosts/{ip}/profile,domains,urls,certificates,services}
  │ 查询时实时聚合（无新表/迁移/缓存/写入）
  │ 每条查询带 max_execution_time ≤8s、max_threads=2、max_result_rows=10000
  │ 画像外层总超时 = operation_timeout_ms；最多 4 条数据存储查询并发
  ▼
响应 {items/profile, window, retention(+truncated 标记)}
  ├─ 失败：参数 400；超时/数据存储不可用 503；其它 500
  └─ 画像地理：共享 GeoIpStore（serve 启动监听前加载一次，peek 只读）→
       未命中回退窗口内 alerts 已存 country/asn/org（无 city）→ 仍无用 none
  ▼
WebUI /assets「被动发现」标签页（五类列表、主机画像抽屉、告警详情深链）
```

- 手工资产与被动观测相互独立：手工 `assets` 只读关联为 `manual_asset`，被动发现
  不写 `assets`、不新增探针、不做主动扫描；查询窗口受原始保留期约束（flows 14 天、
  dns/tls/http 90 天、alerts 180 天），列表 ≤30 天、画像 ≤90 天。
- GeoIP 由单一共享 `GeoIpStore` 提供：consumer、behavior 与 API 读取同一实例，
  city 只在被动画像响应中返回，不落告警表；GeoIP 目录较大时会延迟启动（在监听前
  加载完成）。

### 4.7 追踪清单（SQLite 控制面 + ClickHouse 只读命中聚合）

```
SQLite watchlist_groups / watchlist_targets（迁移 0009，人工维护，上限 1000/100）
   │  GET /api/v1/watchlist/targets（筛选/keyset 分页）、POST/PUT/DELETE、groups、import/export
   ▼
/api/v1/watchlist/* ──► 请求级总预算 + 并发信号量 ≤4 + 分块（ip/port 200、cidr/domain 64）
   │                       每条 ClickHouse 查询带 [now-days, now]、LIMIT、
   │                       SETTINGS max_execution_time<=8 / max_threads=2 / max_result_rows=10000
   ▼
ClickHouse 实时只读聚合（alerts/flows/dns/tls/http；无新表/迁移/缓存/后台刷新）
   ├─ 列表：返回 items + stats_status(ok|partial|unavailable) + stats_at；
   │        match 非 any 扫描候选，所需指标不可用 → 503 unavailable
   ├─ 详情 /hits?days=1..90：target/window/stats/alerts/traffic；失败仍 200，
   │        对应小节 unavailable；域名告警 unsupported；样本 ≤10、by_status 采样 5000
   └─ 保留期：alerts 180d、flows 14d、dns/tls/http 90d（超期不可查）
   ▼
WebUI /tracking（导航第 7 项/共 9 项，URL 参数 q/type/group/priority/enabled/match/days/target）
   ├─ 列表/卡片、新建编辑删除、分组管理、导入导出（CSV/JSON，256KiB/500 行/1000 上限）
   └─ 详情抽屉：命中概览、告警/流量样本、被动主机/域名摘要、快捷链接（/alerts?cidr=、
      /flows?ip=|cidr=、/events?type=dns&domain=、/assets?view=passive...）
```

- 写操作走 `AlertWrite`（analyst/admin），读（含 hits/groups/export）对所有已认证角色
  开放；`watchlist.target.*`/`watchlist.group.*` 审计走既有 best-effort（details 2048
  截断）。域名目标不关联告警（告警表无域名字段）；`flows` 只保留 14 天，长窗口流量
  统计缺失属预期；查询失败只降级受影响指标/小节，不回写 ClickHouse。

### 4.8 告警详情 AI 研判（上下文构建、上游调用与 SSE 追问）

```
告警详情抽屉
  ├─ GET /api/v1/alerts/{alert_id}/ai
  │    fetch_alert（ClickHouse，按 sensor_id/from/to 校验窗口，404 优先）
  │    → SQLite load_thread(alert_ai_messages) → {available, verdict, messages}
  │
  ├─ POST /api/v1/alerts/{alert_id}/ai/analyze
  │    fetch_alert 窗口校验 → 检查 ai.* 配置 → Runtime.acquire(alert_id, timeout)
  │    → context::build_context：
  │         fetch_alert + fetch_alert_raw（sanitize_raw_eve）
  │         + alert_responses（sensor_id + ts ±1h + alert_id；≤8 KiB 脱敏 excerpt）
  │         + compromised_alerts（同键；evidence + ≤512 B 脱敏 evidence_snippet）
  │         + /related（3600s，每组计数与 ≤5 样本）+ related_alerts（去重≤12，不输出 sensor_id，证据每项≤1 KiB/512 B，并发≤6，共享预算）
  │         + timeline（build_timeline，flow_id 非 0；counts + 最新≤20 事件，排除主告警自身 alert 行）
  │         + signature_history（同传感器同签名近 7 天）
  │         + alert_state/users（处置状态、备注、负责人用户名）
  │         + matching_suppressions（≤10 条）
  │         + behavior/protocol_anomaly 证据摘要（普通告警不含 raw EVE）
  │       → fit_context/64 KiB 上限裁剪 → 固定 system prompt + 转义后的 <alert_context> 数据消息
  │    → client::complete POST {base_url}/chat/completions（stream=false, max_tokens, Bearer；读取 finish_reason）
  │    → verdict::parse_verdict（think 扫描含容器栈/字符串状态；成对 think 全跳过；未闭合 think 走最后 16 个闭合候选反向启发式）
  │      parsed=None 且 finish_reason=length/content_filter（含 content:null/缺 message）→ 503（不落 verdict 行）
  │      否则 SQLite INSERT verdict(context_json, model)（解析成功即使 length 也保存；普通解析失败保存 raw + parsed=null）
  │    → 响应 verdict/raw/message/context + alert.ai.analyze 审计
  │
  ├─ POST /api/v1/alerts/{alert_id}/ai/messages（SSE）
  │    窗口校验 + question 1..=4000 校验 → 检查配置 → acquire(alert_id)
  │    → load_thread（必须已有 verdict）→ 复用 verdict.context_json（缺失则重建）
  │    → prompt::answer_messages（verdict 文本 + 最近 ≤10 条/≤20k 字符历史 + 新问题）
  │    → SQLite INSERT question + incomplete answer → spawn run_ask_stream（持有 permit）
  │    → client::stream SSE → 转发 delta 事件 → done/error
  │    → 完成更新 answer(complete=1)；部分失败保存 complete=0；空失败删除 answer；断开取消上游并删除未完成 answer
  │    → alert.ai.ask 审计（success/failure）
  │
  └─ DELETE /api/v1/alerts/{alert_id}/ai
       窗口校验 → acquire(alert_id)（同告警在途则 409）→ SQLite delete_thread
       → {deleted} + alert.ai.clear 审计
```

- 模型服务只收到 `context_json` 投影（告警摘要/签名/分类/严重级别/五元组/GeoIP 国家与 ASN/资产名称与分组/关键级别/MITRE/tags/CVE、处置状态与备注/负责人用户名、关联告警样本/related_alerts 有界证据（不含 `sensor_id`）、时间线 counts 与最新≤20 条紧凑事件（排除主告警自身；其它告警保留 `alert_id`）、签名历史计数、匹配抑制、行为或协议异常证据摘要，以及按需的脱敏有界 `payload`/`response`/`compromise`）以及固定提示词、模型名、上下文的 `max_tokens` 与 `stream` 参数；不发送原始 EVE、PCAP、完整时间线、主告警内部 ID 或 `pcap_ref`。
- 上游响应只取 `choices[0].message.content` 或 SSE `delta.content`；错误映射为统一错误信封并隐藏上游响应体、密钥与内部细节。

### 4.9 主机失陷判定任务（周期扫描与查询）

```
serve 启动 compromise::supervise（常开，无配置；ring_dir = config.pcap_ring_dir()）
  ├─ 启动补扫：枚举 ring_dir 现有 *.pcap 文件
  │    逐文件/逐页查 alerts（sensor_id、flow_id!=0、资产非空、
  │      JSONExtractString(raw,'capture_file') IN 文件路径）→ 跳过已有 response 行 →
  │      小批取 raw 并处理；单文件失败 warn 并继续其余文件
  ├─ 每 60s（立即开始）：窗口 [now - 15m, now)（不维护游标、无 14 天回填）
  │    分别加载窗口内 compromised_alerts / alert_responses 已有 alert_id
  │    查候选 alerts（同上条件，LIMIT 2000，触顶按 (ts, alert_id) keyset 续页；
  │      只取元数据与 JSONExtractString(raw,'capture_file')）
  │    仅 alert_responses 已有行才跳过；其余候选按 (sensor_id, alert_id) 小批取 raw
  │    每候选：
  │      raw.flow 端点（无则查 flows 表同 sensor_id+flow_id）→ 无则跳过等下一轮
  │      capture_file 必须是 ring_dir 下存在可读普通文件，否则跳过
  │      解析 ring pcap（TCP 5 元组两向，每方向最多 1 MiB/4096 段）→
  │        响应为空时仅做资产发起请求方向匹配
  │      响应方向：HTTP 须状态行 2xx 才匹配；非 HTTP 直接匹配
  │      请求方向：仅当流发起方对应资产端点时匹配（无回包也命中）
  │      命中且 hit 尚不存在 → compromised_alerts（已有 hit 不重插）
  │      有响应 → alert_responses（无论是否命中；无回包不写）
  │    每 64 条批量写；失败 warn/返回错误，下轮补齐缺失的那张表
  ▼
ClickHouse compromised_alerts（TTL 180d，按 (sensor_id, ts, alert_id) 去重）
        alert_responses（TTL 自 detected_at 起 14d，同上键）
  ▼
API 查询：overview/dashboard 计数（uniqExact 资产，排除误报 id）
          groups 页面组键匹配（页面时间边界）
          alerts 列表/详情/关联/导出 attach（triage_status=false_positive 强制 false）
          payload 接口附带回包摘录（has_response/response_*）
          SSE 新告警默认 host_compromised=false
```

- 查询侧误报 list 来自 `load_non_open_states` 最近 5000 条非 `open` 状态；所有查询受 `operation_timeout_ms` 与服务端 `SETTINGS` 约束，后台任务失败不影响 HTTP 服务。旧口径（flows established/closed）行 `evidence=''`，升级时需清空 `compromised_alerts`（见 `docs/ADMIN.md` §2.13）。

## 5. 部署形态与规格

### 5.1 当前部署形态

- 单台 8C/16G 主机运行 Suricata、`sentinel.service` 与单机 ClickHouse（默认 `127.0.0.1:8123`，database `sentinel`）。
- ClickHouse 可替换为外部/独立实例（修改 url、database、user、password）；仓库不编排 ClickHouse 与 Suricata 的容器，仅提供可选的 Sentinel 容器打包。
- 仓库 systemd drop-in 给出了 ClickHouse 的 `MemoryMax=6G`；若 ClickHouse 以 Docker 运行，需给容器设内存上限（如 `--memory=6g --memory-swap=6g` 启动或 `docker update --memory=6g --memory-swap=6g <容器>`），并以容器自身资源限制为准，仓库不强制该限制。

### 5.2 用户、目录与权限

- 用户 `sentinel`（nologin）；组 `sentinel-capture` 供 Sentinel 与 Suricata 共享 EVE socket 与 ring。
- 目录权限：
  - `/etc/sentinel`：0750 `root:sentinel-capture`
  - `/var/lib/sentinel`：0750 `sentinel:sentinel`
  - `/var/lib/sentinel/upgrade`：0700 `root:root`
  - `/var/lib/sentinel/pcap`：0750；`pcap/ring`：0770
  - `/var/log/sentinel`：0750
  - `/run/sentinel`：0750 `sentinel:sentinel-capture`
  - config `/etc/sentinel/sentinel.toml`：0640 `root:sentinel-capture`
  - PCAP flows 目录：0700，属主 sentinel；`sentinel-capture` 组不可读，离线取证需 sentinel 或 root 权限。
- 安装路径：二进制 `/usr/bin/sentinel`，脚本 `/usr/lib/sentinel/scripts`，模板 `/usr/share/sentinel/{rules,suricata}`，文档 `/usr/share/doc/sentinel`。

### 5.3 升级、回滚与备份

见 3.6 节：`scripts/upgrade.sh`、`scripts/rollback.sh`、`scripts/backup.sh`、`scripts/restore.sh`。要点：升级仅操作 `sentinel.service`；失败自动回滚旧二进制；回滚默认保留数据与配置；schema 迁移阻止纯二进制回滚；备份默认严格一致性校验。

### 5.4 留存与磁盘预算

| 对象 | 保留/预算 |
|---|---|
| ClickHouse 各事件表 | 按 3.4 节 TTL（alerts 180d、compromised_alerts 180d、alert_responses 14d、flows 14d、dns/tls/http/pcap/flows_1m 90d、sensor_stats 7d、rule_updates 180d、rule_sources 无 TTL） |
| 被动资产测绘 | 不新增表、迁移或持久化聚合；查询时实时聚合，受上表原始 TTL 约束；列表窗口 ≤30 天、画像窗口 ≤90 天（默认 7 天）；每请求受执行时间/线程/结果行数与画像并发 ≤4 保护，超时/不可用映射 503 |
| 追踪清单 | SQLite 0009 新增 2 张表（`watchlist_groups`/`watchlist_targets`，目标上限 1000、分组 100）；不新增 ClickHouse 表；命中统计查询时实时聚合，受原始 TTL 约束；列表窗口 ≤30 天、详情窗口 ≤90 天（默认 7 天）；每请求受执行时间/线程/结果行数、总预算与并发 ≤4 保护；查询失败按指标/小节降级 |
| 告警 AI 研判线程 | SQLite `alert_ai_messages`（迁移 0010）按告警共享线程，持久化结论、追问与回答及结论的上下文快照（单份 ≤64 KiB）；当前无自动清理/保留上限，需手动清空或后续加清理；不落 ClickHouse |
| 规则版本 | 最近 `rules.max_versions` 默认 5 个 |
| PCAP flows | 90 天 / 100 GiB / 磁盘 80% 水位 |
| PCAP ring（Suricata 自身） | `max-files` 是每 worker 上限：代码默认 2 worker × 32 文件 × 128 MiB = 8 GiB；8 核部署推荐 4 worker × 16 文件 × 128 MiB = 8 GiB，两者都与 `pcap.ring_budget_bytes` 默认 8 GiB 一致 |
| PCAP ring（all 模式清理） | 预算 8 GiB / 90 天 / 水位，保护每个 worker 最新与 120 秒内文件 |
| spool | 2 GiB / 20000 文件 |
| 升级 `previous/` 与 `backups/` | 无自动清理、无保留上限；由运维按保留策略手工清理并关注磁盘占用 |

### 5.5 资源预算

- CPU：8 核下 Suricata 抓包线程 4（抓包网卡 IRQ 绑到 0-3 核，worker 绑核按实机确认），ClickHouse `max_threads=auto`（单查询最多 8 个查询处理线程），Sentinel 与系统共享剩余核；Suricata / ClickHouse / Sentinel 的 CPUWeight 分别为 200/100/100。
- Suricata：`MemoryMax=6G`、`CPUWeight=200`、`Nice=10`、`IOWeight=100`（systemd drop-in）。
- ClickHouse：`MemoryMax=6G`、`CPUWeight=100`、`Nice=10`、`IOWeight=100`（systemd drop-in；Docker 部署以容器 6 GiB 限制为准）。
- Sentinel：`MemoryMax=2G`、`CPUWeight=100`、`LimitNOFILE=65536`。
- OS/内核/dockerd/containerd/journald/SSH + 页缓存：共享剩余约 1.6 GiB（硬上限合计 14 GiB，16 GB 物理内存约 15.6 GiB 可用）。
- GeoIP：`serve` 启动时在监听前加载一次单个共享 `GeoIpStore`（`ArcSwap`），consumer、行为检测与被动资产画像 API 共用同一实例，避免重复读取与重复内存；`geoip reload` 与 15 秒后台文件变化检测仍对共享库生效。GeoIP 目录较大（城市库/ASN 库）时启动会稍慢，属于已知的启动延迟。
- 追踪清单：请求级 ClickHouse 总预算取 `storage.clickhouse.operation_timeout_ms`，每条查询共享 `max_execution_time<=8`/`max_threads=2`/`max_result_rows=10000`，单请求最多 4 条查询并发在途；分块上限 ip/port 200、cidr/domain 64 以控制 IN/聚合规模；无后台刷新/缓存，高并发或大窗口下可能变慢/降级。

## 6. 演进路径与扩展点

### 6.1 状态总表

| 能力 | 状态 | 备注 |
|---|---|---|
| 单传感器完整链路（采集→解析→富化→入库→API/WebUI） | 已实现 | — |
| 规则更新（9 步流水线）、预检、自动回滚、版本保留 | 已实现 | — |
| 中文签名标签（种子 + 覆盖 + 热刷新） | 已实现 | — |
| 告警富化（资产、GeoIP、规则元数据） | 已实现 | 资产 tags 仅搜索 |
| 只读关联告警与时间线 | 已实现 | 不做攻击链推断 |
| Triage 状态 | 已实现 | — |
| 抑制规则 | 已实现 | 仅 syslog 外发前过滤 |
| 审计日志 | 已实现 | 仅 admin 可查 |
| syslog 外发 | 已实现 | at-most-once |
| PCAP 取证提取 | 已实现 | 受留存/预算约束 |
| 资产手工维护 | 已实现 | 手工录入/网段/画像；被动观测只读关联，不自动注册资产 |
| 设置/应用/重启流程 | 已实现 | 无版本/草稿/回滚 UI |
| NTP 集成 | 已实现 | chrony / timesyncd |
| 升级/回滚/备份/恢复脚本 | 已实现 | — |
| WebUI 页面与大屏 | 已实现 | 含大屏与总览页头细节（#36） |
| 深色主题 | 已实现 | `docs/PLAN.md` §16 已更新 |
| 事件聚合/告警分组 | 已实现 | 折叠组 + 固定 UTC 60 秒事件桶、两级展开与整组/批量组处置；限制见 `docs/KNOWN_ISSUES.md` §4.10 |
| 主机失陷判定与提醒 | 已实现 | `compromise` 常驻任务（60s/15min/启动补扫 ring/2k 候选页/64 批写）从 ring pcap 重组 TCP 流匹配高危内容写 `compromised_alerts`（迁移 0004/0005，TTL 180d）与 `alert_responses`（迁移 0005，TTL 自写入起 14d）；总览与工作台第 5 张「已失陷主机」卡、告警组/原始行徽章、详情抽屉红色横幅与 payload 回包字段；限制见 `docs/KNOWN_ISSUES.md` §4.16 |
| 大屏时钟与总览控件细节 | 已实现 | 北京时间时钟两行结构化、总览时间窗选中边框与刷新宽度稳定、总览「大屏展示」入口/时间窗口/自动 60s（#36） |
| 行为分析引擎 | 已实现 | `sentinel serve` 周期任务（默认关闭，需重启生效）；原有四类模型（周期信标/DNS 隧道/疑似挖矿/内网发现与扫描）与新增五个未知威胁基线模型（新增域名/新增 ASN/新增指纹/自签证书/异常外传），共 11 个固定签名（SID 9100001–9100011、6 种行为事件类型）；DNS 隧道仅分析内网源与手工资产网段来源（目的不限，SQL 下推过滤）、熵只算子域且需唯一查询名≥8 与 TXT/NULL/ANY 或失败率≥0.25；beacon 仅分析内网源与手工资产网段（与 DNS 隧道共用 `DnsSourceScope`，加载失败回退仅内网源）、要求每流总包≥3、同源同端口目的数≤3，且非 UDP 每连接需有回包（UDP 不要求）；非 UDP `connections` 按 `uniqExact(src_port)` 计真实连接、UDP 按 flow 记录 `count()`（避免长连接被流超时切片误报）；new_service/new_asn 与 new_host 目的侧要求协议区分的服务器响应证据（TCP/非 UDP 发起方向 ≥2 包、UDP ≥1 包且目的侧有回包；过滤单包 SYN 与 TCP SYN+RST），new_host 源侧不限回包；new_asn 空 seed 也写 `__baseline__` 标记；scan 按 `(dest_ip, proto)` 聚合（`dest|proto` 去重键、`sources`/`sample_sources` 证据、`max(cooldown_secs, 86400)` 冷却下限），活跃冷却在候选截断前过滤（不占名额并计 `skipped_cooldown`），scan 专用候选上限 2,000（其它模型仍 100）；`flow_id=0`、SQLite 冷却与基线（复用 `behavior_seen`，无新迁移/表）；限制见 `docs/KNOWN_ISSUES.md` §4.11 |
| 协议异常告警接入 | 已实现 | `[anomaly]` 7 项默认仅启用 `applayer`（decode/stream 默认关闭、默认忽略 8 项高噪声应用层事件、每分钟上限 20 条；需重启生效）；87 条已知事件中文映射 + 四类兜底，固定 SID 9200001–9200099、severity 仅 3/4；应用层解析器诊断（`parser`/`proto_parser`/`proto_detect`）固定 severity 4、附加 `解析器诊断` tag，并按事件+无序 `/16` 网段对聚合去重至少 6 小时（配置 0 禁用；仅保留首条；诊断/非诊断各自独立 50,000 条上限，无 IP 用诊断空桶键）；`AnomalyGate` 内存去重/限速与 `try_send`；replay 落 `alerts` 不套实时 gate；无新表/迁移；限制见 `docs/KNOWN_ISSUES.md` §4.14 |
| 被动资产测绘（主机/域名/URL/证书/服务与主机画像） | 已实现 | `/api/v1/passive/*` 查询时只读聚合，不新增表/迁移、不写 `assets`；前端 `/assets` 被动发现标签页与主机画像抽屉；限制见 `docs/KNOWN_ISSUES.md` §4.12 |
| 追踪清单（watchlist） | 已实现 | SQLite 0009 两表维护目标/分组；ClickHouse 实时聚合命中统计与详情样本（无缓存/无后台刷新）；`/api/v1/watchlist/*` 读写按 `AlertWrite`，前端 `/tracking`（导航 9 项中第 7 项）；域名不关联告警、flows 保留 14 天等限制见 `docs/KNOWN_ISSUES.md` §4.13；仍不做自动发现/主动扫描 |
| 告警详情 AI 研判（决策辅助） | 已实现 | `crates/sentinel/src/ai/*` + `api/ai.rs`；OpenAI 兼容 `chat/completions`，默认关闭、`[ai]` apply 后无需重启；全局并发 2、同告警串行、超时 `ai.timeout_secs`；SQLite 迁移 0010 `alert_ai_messages` 共享线程；告警详情抽屉结论/上下文/SSE 追问/清空；结论不自动修改处置状态；无每日配额；限制见 §3.8 与 `CONTEXT.md` |
| 威胁情报查询/匹配 | 待定 | 当前仅规则源与中文标签 |
| 文件提取 | 待定 | 当前不做 |
| 多传感器中心化管理 | 待定（PLAN §16） | 见 6.3 节方向说明，协议选型仍待评估 |
| Sentinel 自身许可证 | 待定（PLAN §16） | 默认建议 Apache-2.0；仓库 `LICENSE` 当前为 Apache-2.0 |
| 备份目标（本地磁盘 / NAS / S3） | 待定（PLAN §16） | 当前为本地备份包 |
| OIDC/SSO | 待定（PLAN §16） | 当前本地认证 |
| 资产 CSV 批量导入 | 待定（PLAN §16） | 当前仅手工维护与 CLI |
| ClickHouse 高可用 | 待定（PLAN §16） | 当前单实例 |
| 自动攻击链判定 | 待定（PLAN §16） | 当前只做关联分组 |

### 6.2 近期演进点说明

- **追踪清单（已实现）**：SQLite 迁移 0009 新增 `watchlist_groups`/`watchlist_targets` 维护 IP/网段/端口/域名关注目标与分组（上限 1000 目标/100 分组，创建与导入事务内检查）；后端 `crates/sentinel/src/api/watchlist.rs` 提供 `/api/v1/watchlist/*` 列表/增删改/命中详情/分组/导入导出，读对所有已认证角色开放、写使用 `AlertWrite`（analyst/admin）并写 `watchlist.*` 审计；命中统计由 `crates/sentinel/src/watchlist/stats.rs` 在查询时只读聚合 ClickHouse（无缓存/无后台刷新，带时间窗、LIMIT、共享查询设置、请求总预算、并发 ≤4 与分块上限；列表/详情指标不可用按 `stats_status`/小节降级，match 筛选所需指标不可用返回 503），域名目标不关联告警（`unsupported`），flows 14 天保留期限制长窗口统计；前端 `/tracking` 为导航第 7 项（共 9 项），支持 URL 参数 `q/type/group/priority/enabled/match/days/target`、命中筛选、窗口 7/14/30（详情 7/14/30/90）、列表/卡片、新建编辑删除、分组管理、导入导出（dry-run/校验报告/CSV/JSON）、详情抽屉（被动摘要与快捷链接）与只读角色横幅。`/api/v1/alerts` 与 `/api/v1/flows` 新增可选 `cidr` 筛选（仅此两端点，裸地址按 /32 或 /128，AND 语义），前端两页显示可清除 chip。限制与文档见 `docs/KNOWN_ISSUES.md` §4.13、`docs/USER.md` §5A、`docs/ADMIN.md` §2.10。
- **告警聚合（已实现）**：在告警查询/展示层实现固定 UTC 60 秒事件桶与折叠组、两级展开和组处置；保留 ClickHouse writer 的 `alert_id` 幂等去重与只读关联查询作为不同机制，不修改原始告警行。
- **行为分析引擎（已实现）**：在 `sentinel serve` 内可选运行周期统计检测（原有四类：周期信标、DNS 隧道/隐蔽信道、疑似挖矿、内网新主机/新服务发现与端口/主机扫描；新增五个未知威胁基线：新增域名、新增外联 ASN、新增 TLS 指纹、自签证书、长连接大流量外传），读取 `flows`/`dns`/`tls`/`http` 原始表并产生 `rule_source=behavior` 告警（6 种行为事件类型、固定 SID 9100001–9100011）；DNS 隧道仅分析内网源或手工资产网段来源（目的不限，公网资产网段含在内；手工资产每轮读取、SQL 在聚合/LIMIT 前下推过滤，读取失败或合并区间超过 256 个时回退内网源），熵只算子域且要求唯一查询名≥8、TXT/NULL/ANY 或失败率≥0.25；beacon 与 DNS 隧道共享 `DnsSourceScope`（内网源 + 手工资产网段，`g`/`s` 两个派生表 WHERE 均带 `dns_source_predicate`，每轮只加载一次；读取失败或合并超 256 区间时回退仅内网源，外部源周期连接不再告警）；SQL 与模型双口径过滤每流总包<3（SQL 用 `sum(packets_toserver) + sum(packets_toclient)` 聚合后相加）、同源同端口目的数>3，以及非 UDP 协议 `sum(packets_toclient) >= connections`（模型侧复核 `packets_toclient >= connections`；UDP 不要求回包）；`g` 表保留 `count() AS flow_records`，`connections = if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port))`，连接上下限、包数与非 UDP 回包门槛均按该真实连接数计（避免长连接被流超时切片误报；同一 TCP 源端口窗口内复用会被少计为 1 条连接、`times` 仍收全部切片）；证据新增 `total_packets`、`source_destinations`、`packets_toclient`（`packets_toclient` 复用既有「下行包数」前端字段展示；`total_packets` 与 `source_destinations` 前端证据区不展示，仅 raw/导出可见）；new_service/new_asn（seed/detect）与 new_host 目的侧要求同一协议区分的服务器响应证据（`packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)`，TCP SYN+RST 被过滤；非 UDP 协议按 ≥2 包放宽），new_host 源侧不限回包；内网发现 SQL 排除周期基础流量、回环、自环、链路本地与临时端口（`>= 32768`），空基线写入 `__baseline__` 标记（new_asn 空 seed 也写标记，避免吞首条有响应 ASN），基线后新主机需在同一回看窗口内 ≥3 条有效流，新服务按 `ip|port` 合并协议并兼容旧 `ip|port|proto` seen 键；端口/主机扫描按 `(dest_ip, proto)` 聚合（`scan_dedup_key` 为 `dest|proto`，`sources`/`sample_sources` 为目的视角证据，`scan_min_hosts` 为扫描该目的地址的来源数），冷却下限 `max(cooldown_secs, 86400)`（其它模型仍用 `cooldown_secs`），使用独立候选上限 `MAX_SCAN_CANDIDATES_PER_MODEL = 2,000`（`SCAN_CANDIDATE_LIMIT`；共享 100 仅用于其它模型），`run_round` 在查询/`analyze_scan` 前用 `load_active_cooldown_keys` 过滤活跃 scan 冷却（不计入 2,000 名额并计入 `skipped_cooldown`；加载失败 warn 回退空集，发送循环 `in_cooldown` 保底），`analyze_scan` 按 score 降序、dedup_key 升序排序；超 2,000 仍可能截断，60 秒窗口/300 秒轮次/`max_alerts_per_run`（默认 100、最高 200）/deferred 仍是覆盖瓶颈；`[behavior]` 共 27 项配置，默认关闭，全部修改重启生效，新增过滤为内置常量、不新增配置键且旧快照兼容；新增模型复用 SQLite `behavior_seen`（kind `domain`/`asn`/`fingerprint`，无新迁移/表/物化视图），首次按 `baseline_seed_window_secs` 静默播种后检测新值。查询上限、种子/检测 LIMIT 截断、启发式误报、首轮基线、状态表逐条 upsert 与大流量长尾限制见 `docs/KNOWN_ISSUES.md` §4.11；`flows_1m` 仍为后续预聚合优化位（当前无写入方/物化视图），EVE `anomaly` 已接入协议异常告警（见下条）。
- **协议异常接入（已实现）**：consumer 在既有 EVE 管线上接入 `anomaly` 事件，经纯函数 `AnomalyGate`（总开关/分层开关（默认仅 applayer）/默认忽略 8 项高噪声应用层事件（预计算集合）/固定窗口去重（默认 300 秒；非诊断与诊断使用两个独立有界表、各上限 50,000 条，应用层解析器诊断 `parser`/`proto_parser`/`proto_detect` 按事件+无序 `/16` 网段对聚合、窗口至少 6 小时且配置 0 禁用、无 IP 用诊断空桶键）/60 秒固定窗口限速（默认 20 条/分钟），状态在进程内存）过滤后映射为 `event_type=rule_source="protocol_anomaly"` 告警并 `try_send` 写入 `alerts`（队列满丢弃并计数，不阻塞规则告警）；固定 SID 9200001–9200099（87 条已知事件 + 4 个兜底）、severity 仅 3/4（解析器诊断固定 4 并覆盖已知表）、解析器诊断附加 `解析器诊断` tag、聚合窗口只保留首条 `raw`；`[anomaly]` 7 项全部重启生效并在设置页/设置 API 暴露，默认只影响缺省配置、诊断行为为内置规则无新配置键且旧快照自动生效，`/api/v1/sensor` `ingest` 增加 5 个计数；replay（含 `--mode suricata` 内嵌 `replay.yaml` 显式开启三类 anomaly）同样落 `alerts` 但不套 gate，仍应用内置自身告警过滤，摘要新增 `anomaly=<n>`（摘要按解析事件计数，含被过滤事件）；前端把未指定地址统一显示为「—」（含 Geo 不渲染画像链接），空 `proto` 组可展开/分页/整组处置，`/related` 对零元组不串联，抽屉展示「协议异常证据」区块（缺失默认值与 256 字符截断）；不新增表/迁移。Suricata 8 模板仍显式开启 decode/stream/applayer anomaly 类型，Sentinel 默认只收 applayer（decode/stream 被 gate 过滤计入 `anomaly_filtered_total`）；限制见 `docs/KNOWN_ISSUES.md` §4.14、`docs/USER.md` §2.3/§7、`docs/ADMIN.md` §2.11。
- **被动资产测绘（已实现）**：在既有事件表上提供查询时只读聚合与主机画像（6 个 `/api/v1/passive/*` 端点），前端 `/assets` 新增「被动发现」标签页与主机画像抽屉、告警详情地理信息区可跳转 IP 画像；不新增表/迁移、探针或主动扫描，不自动注册手工资产。GeoIP 使用单一共享 `GeoIpStore`（启动监听前加载一次），city 只在画像返回；列表 ≤30 天、画像 ≤90 天，带窗口/数量/超时/并发保护与 503 降级；限制见 `docs/KNOWN_ISSUES.md` §4.12。
- **告警详情 AI 研判（已实现）**：`crates/sentinel/src/ai/{mod,client,context,prompt,verdict,store}.rs` 与 `api/ai.rs` 提供四个 `/api/v1/alerts/{alert_id}/ai*` 接口；默认关闭，OpenAI 兼容 `POST {base_url}/chat/completions`（`base_url` 含 `/v1`，请求只带 `model`/`messages`/`max_tokens`/`stream`，不传 `temperature`/`response_format`，无 tool calling）；上下文只投影允许字段并包在数据标签 `<alert_context>`（转义标签边界、64 KiB 上限与裁剪顺序；含受限 `related_alerts` 证据与 `timeline` 摘要，排除主告警自身时间线事件且 `related_alerts` 不发送 `sensor_id`），不发送原始 EVE/PCAP/完整时间线；`ai.api_key` 走 write-only 密钥库（GET/导出 `***`，不落日志/审计/错误）；SQLite `alert_ai_messages` 按告警共享线程，结论同步、追问 SSE 流式、清空删行并审计，结论不自动改处置状态；全局并发 2/同告警串行/清空与在途互斥，审计动作 `alert.ai.{analyze,ask,clear}` best-effort（取消路径由 guard 写 failure）；限制（`related.counts` 截断口径、OpenAI 兼容差异、代理环境变量、无每日配额、未做真实 ClickHouse 大数据量耗时验证等）见 §3.8 与 `CONTEXT.md` 文末。
- **主机失陷判定与提醒（已实现）**：`compromise::supervise` 启动补扫仍存在的 ring 文件（单文件失败继续其余文件）并常驻每 60 秒扫描最近 15 分钟（无 14 天回填/游标），对资产相关且带 `capture_file` 的告警从 ring pcap 重组 TCP 双向负载（每方向 1 MiB/4096 段），响应方向（HTTP 2xx 或非 HTTP）与资产发起请求方向匹配高危内容规则（`compromise/content.rs`），命中写 `compromised_alerts`（迁移 0004/0005 加 `evidence`/`evidence_snippet`，TTL 180 天；请求命中无回包也写 hit），成功解析出回包的告警写 `alert_responses`（迁移 0005，TTL 自写入起 14 天）；每轮分别加载两张表已有 id，仅 `alert_responses` 有行才整条跳过，`compromised_alerts` 已有 hit 不重插并补写缺失 response。总览/筛选工作台 `compromised_hosts`、分组 `host_compromised`、告警 `host_compromised`（列表/详情/关联/导出；SSE 默认 false）误报不计；`/alerts/{alert_id}/payload` 增加 `has_response`/`response_status`/`response_content_type`/`response_printable`/`response_length`/`response_truncated`；前端五卡网格（副文案「响应命中高危内容 · 资产去重」）、告警徽章、抽屉横幅（不提流状态）与交互内容回包摘录；实现见 §4.9，限制见 `docs/KNOWN_ISSUES.md` §4.16。

### 6.3 多传感器方向（待定，仅方向）

- 方向：传感器节点只做采集与规则执行，事件送往中心节点融合；协议选型可评估复用现有 EVE JSON 契约，而不是另引入 NetFlow v9。
- 现状：仅为方向，未定实现；当前架构保持单机，不做多组件分布式与 HA。

### 6.4 明确不做

- IPS / 主动阻断，以及路由、桥接、NAT。
- 沙箱。
- 流量解密或 TLS 解密。
- 全流量原始存储（ring 只是短时缓冲，取证按需提取并受留存/预算约束）。
- 当前不做多组件分布式与 HA（ClickHouse HA 也待定）。
- 不做 webhook / 邮件 / IM 外发。
- 不做在线 GeoIP API。
- 不做主动扫描，也不自动把被动观测注册为资产；被动资产测绘以只读聚合/画像实现（见 3.4 节与 4.6 节），不修改 `assets`；追踪清单只维护人工登记的关注目标（`/tracking`），仍不做自动发现/自动登记与主动扫描（见 3.4 节与 4.7 节）。
- 不做定时报表 / PDF。
- 本地认证之外的 OIDC/SSO 属待定，不在当前范围。

## 7. 质量属性与约束

### 7.1 背压与数据可靠性

- EVE 入口有界队列 8192；告警阻塞发送不丢，非告警满则丢弃并计数。Suricata 侧在 socket 背压/断开时丢弃的事件只在 Suricata 自身日志中体现，Sentinel 无法计数。
- Writer 批写间隔 1 秒或 10000 行；失败落入 spool（2 GiB / 20000 文件；文件权限 0700/0600、原子写、坏文件以 `.bad` 保留）。
- spool 满时先丢弃最旧且不含告警行的 spool 文件；仍放不下时先丢本批非告警，告警无法 spool 时 writer 停止读队列，反压到消费者与 Suricata。正常运行时告警不丢弃；shutdown 或写入器停止等异常路径可能丢失内存中未落盘数据，但会记录日志。
- 告警重放幂等去重（按 `(sensor_id, ts)` 窗口）；非告警至少一次。spool 恢复先 live 后 replay。
- writer 在 alerts 去重后应用内置 `self_alerts` 过滤（本机源且非 `to_server` 丢弃）：被过滤告警不写 ClickHouse、不投递 PCAP 提取、不转 syslog，也（若整批均被过滤）不调用 insert；spool 写入前与 spool 重放均使用同一谓词过滤；历史已入库告警不回溯删除。
- `SIGKILL` 可能丢失内存中尚未 spool 或未提交的数据；syslog 只在 live 插入成功路径转发。

### 7.2 规则与升级资源约束

- `suricata -T` 超时由 `rules.check_timeout_ms` 控制（默认 900000 ms，上限 3600000 ms）；规则更新（含更新内自动回滚）预算 `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`、手动回滚预算 `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`；下载无单请求总超时（连接 30 秒 + 读取空闲 180 秒 + 仅瞬时错误 fetch 内 3 次重试，整份重下非断点续传）；reload 总预算 `rules.reload_timeout_ms` 默认 180000 ms（上限 3600000 ms，覆盖 reload 命令等待与 settle 内 stats 轮询；其他命令仍 180 秒）；`serve` 调度每 30 秒复查 `status.json` 并取 `min(scheduled, retry)`；helper `TimeoutStartSec=1800`。
- Suricata `MemoryMax=6G`（systemd drop-in）。
- 规则更新持 `flock` 独占；`min_rules_ratio` 默认 0.5 防止规则源异常缩水；`--force` 为显式逃生口。

### 7.3 配置漂移与重启语义

- 生成文件：`<run_dir>/suricata.yaml`、`<data_dir>/generated/*`。
- `serve` 启动时以 applied 快照 / `config_versions` 覆盖 TOML，并由 secrets 覆盖；磁盘文件被手改或丢失会形成漂移，UI 可「重新生成配置文件」（regenerate）。
- 生成文件不进入备份，恢复后需重新生成。
- `/run` 为 tmpfs；`RuntimeDirectory=sentinel` + `Preserve=yes` 让 `/run/sentinel` 跨服务重启保留。进程内状态（登录限流、规则任务、操作记录、浏览器内存待保存队列）在重启后丢失。
- PCAP 策略及部分配置在 apply 后标记需要重启。
- 已知限制：applied 回退没有字段标明来源（文件 vs applied 快照）；NTP 存在「主机已下发但 SQLite 未提交」的崩溃窗口；告警行 `pcap_ref` 未回填（恒空），告警与 PCAP 通过 `pcap` 表按 `(sensor_id, flow_id, ts)` 关联。

### 7.4 安全边界

- Settings secrets 写入时脱敏：GET 只返回 `***` 或 configured 标记，导出时 `storage.clickhouse.password`/`ai.api_key` 等已配置密钥显示 `***`；PATCH 中 `***` 保持原值、空值清除。AI API Key（逻辑键 `ai.api_key`）与 ClickHouse 密码、规则源 `auth_key` 同走 active secret 文件，不写入 SQLite 快照、日志、审计、错误或脱敏导出。
- secret 文件位于 `<data_dir>/secrets/{active,pending}`，目录 0700、文件 0600；不写入 SQLite、日志、审计或 TOML 导出。
- 配置 Debug 输出脱敏 URL userinfo 与 password；CLI 报错脱敏；审计 details 脱敏并限 2048 字节。
- root helper 仅接受固定命令，不拼 shell；control socket 0600 且由 socket 激活，helper 使用 `flock`。
- 已知折中/限制：CSP 的 script/style 仍允许 `unsafe-inline`；`/api/v1/alerts`（含 timeseries）与 `/api/v1/dashboard` 的 `q` 参数被接受但忽略（未实现全文检索），assets 与 rules/effectiveness 的 `q` 可用，顶部统一检索走 flows/events 字段参数；系统 keyring / systemd `LoadCredential` 主存储尚未落地（当前以 active secret 文件为主，`$CREDENTIALS_DIRECTORY` 仅作只读回退），属于已知演进点。

### 7.5 升级回滚与可观测

- `health` 在 ClickHouse 不可用或关键表缺失时返回 503 degraded；`doctor` 8 项检查；`sensor status` 覆盖采集/入库/spool/存储/PCAP/规则/告警/磁盘（其中 `memcap`、`clickhouse_parts`、`bandwidth_bps` 为未采集项）。
- 日志经由 stderr 进 journald（`SENTINEL_LOG` / `RUST_LOG`，默认 `info`），Suricata 日志在 `<log_dir>/suricata-log/suricata.log`。
- 规则、传感器统计与演练证据：`rule_updates`、`rule_sources`、`sensor_stats`、`backup-drill` / `upgrade-drill` / `fault-drill` / `soak` / `perf-smoke` / `uat-smoke` 脚本。
- UAT 验收与已知问题入口：`docs/UAT.md`、`docs/UAT_EVIDENCE.md`、`docs/KNOWN_ISSUES.md`。

## 8. 附录：与流影架构对比

本附录基于团队此前对比所依据的公开资料描述，用于说明取舍方向，不代表 Sentinel 已实现对应能力，也不构成已定实现。

**借鉴的分层意识**：流影用 probe / analyser / server / vis 四层四组件划分职责；Sentinel 对应为第 3 章的七层逻辑边界，但同一进程内实现大部分层次，不要求每个逻辑层对应独立进程或主机。

**借鉴的模型化思路**：流影的分析模型化思路对应 Sentinel 规划中的行为分析引擎（独立模块/阶段，基于 ClickHouse 现有数据）。

**借鉴的中心融合思路**：对应当前只读关联查询与已实现的告警聚合（固定 60 秒事件 + 折叠组）；多传感器中心融合仅保留方向（6.3 节）。

**不照搬的部分**：不采用「独立探针 nprobe + NetFlow v9 + 每分析节点 MongoDB + 中心 MySQL」的重形态。原因：

- 当前 8C/16G 单机规模下，单二进制加 ClickHouse / SQLite 两个事实源已够用，运维面小且可回滚。
- 多传感器与行为分析优先沿用现有 EVE JSON 与 ClickHouse 契约演进；协议选型（复用 EVE 还是 NetFlow）保留为待定评估项。

这些是方向与理由，不是已定实现。
