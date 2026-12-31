# Sentinel 发布说明与变更记录

## 未发布

### 规则归档数据文件随版本落盘与慢速下载重试（2026-12-31，分支 `feat/rule-aux-data-files`）

**背景**

44.160 上 `rules update` 因 `detect-dataset: failed to set up dataset
'pawpatrules_chrome_l'` 失败：归档解包只保留 `.rules`，候选/版本目录没有
Suricata `dataset` 引用的 `.lst`/`.txt` 数据文件；另外 URLhaus 导出 206 MiB
在慢链路下约 15.5 KiB/s，旧 75 分钟单请求总超时必然失败，瞬时网络错误也没有
重试。

**主要变化**

- `crates/sentinel/src/rules/source.rs`：归档解析新增 `ParsedPayload` /
  `AuxFile`，在 `.rules` 之外收集 `.lst`、`.txt` 数据文件（原样字节，不做
  base64 校验），保留归档内相对路径并剥离一层前置 `rules/` 前缀（`rules/*.lst`
  → `*.lst`、`rules/datasets/*.lst` → `datasets/*.lst`、无前缀的
  `datasets/*.txt` 不变）；路径安全校验复用 `validate_member_path`（绝对路径、
  `..`、符号链接、非普通文件拒绝）；单成员 64 MiB、数据文件总量 128 MiB。
  `parse_archive_limited` / 既有 `archives_only_load_rules_members` 语义保持
  （非白名单扩展名忽略）。路径校验拒绝非 UTF-8 与控制字符组件、任意路径组件
  命中保留版本/staging 文件名（含 `manifest.json/x.lst`、`candidate.rules/x.lst`）、
  同归档/聚合父子和路径冲突；同归档重复路径
  先出现保留并计数/内容不同 warning（总大小保守计入）。新增 `aggregate_aux_files`
  与 `AuxReport`：按 `rules.sources` 顺序聚合，同路径/父子冲突先出现源保留、
  同内容去重、不同内容记 warning；跨源聚合总量 `MAX_AGGREGATE_AUX_BYTES = 256 MiB`
  超限管线走 `fail()` 拒绝；管线日志限流 20 条详情并输出汇总统计。
- `crates/sentinel/src/rules/mod.rs`：下载/304/last_good 回退三条路径都调用
  `parse_payload_with_aux` 并携带数据文件；候选组装后聚合数据文件并写入
  `staging/run-*/`（与 `candidate.rules` 同目录，保留相对路径）供 `suricata -T`
  按规则文件目录解析；`--check` 仍零写入。版本写入时把聚合后的数据文件写进
  `versions/<version>/`（与 `sentinel.rules` 同级，`current/<path>` 可供运行时
  按 `default-rule-path` 解析）；数据文件变化而规则不变时也会生成新版本。
  下载改为连接超时 30 秒 + 读取/空闲超时 180 秒（不再有单请求总超时），
  fetch 内对瞬时发送/读取错误重试 3 次（2s/5s/10s），HTTP 非 2xx 不重试；错误
  文案保留 `download failed:` 前缀并区分 timeout / connection error /
  response body error。仅瞬时错误（`is_timeout()`、非 TLS 的 connect/DNS、明确
  body 流中断）重试；TLS 证书/rustls 握手错误、Builder/非法 header、HTTP 非
  2xx 不重试；body 中途失败重试是整份重下，不是断点续传。`MAX_SOURCE_BYTES`
  保持 256 MiB（206 MiB 导出余量约 50 MiB）。`UPDATE_BUDGET` 下限提高到 8 小时
  （默认预算 `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`）。
  `--check` 在数据文件有变化时 message 附 `data files +A -R ~C` 计数（当前版本
  aux 目录不可读时保守按有变化/重建并标注 unreadable；规则不变只改数据文件也
  生成新版本并 reload）。candidate/aux 写 staging 失败走 `fail()` 记录状态并
  释放锁；被拒候选（含聚合超限）仍保留 `last_download` 缓存。
- `crates/sentinel/src/rules/versions.rs`：`write_version` 新增 `aux_files`
  参数，写入前用统一校验拒绝穿越/绝对路径/非 UTF-8/非 `.lst`/`.txt` 扩展名/
  任意组件保留文件名/重复与父子路径冲突；中途失败删除本次新建版本目录；
  `VersionManifest` 结构不变，`list_versions` 完整版本判定仍只需三件套
  （旧版本无数据文件仍合法），prune/rollback/reload 失败删除沿用整目录操作。
- `crates/sentinel/src/rules/schedule.rs`：调度循环等待期间每 30 秒复查
  `status.json`，取 `min(scheduled, retry)`（retry 更晚不推迟 daily slot；状态
  读取失败保留上次 retry deadline），让手动 CLI/API 更新失败写入的 `next_retry`
  在提前于 daily slot 时生效。
- 文档：`deploy/rules/README.md`、`docs/{ADMIN,ARCHITECTURE,KNOWN_ISSUES,RUNBOOK,UPGRADE,CHANGELOG}.md`、
  `CONTEXT.md` 同步数据文件落盘/冲突策略/`suricata -T` 与运行期路径依据、下载
  超时与重试语义；未改 API/OpenAPI/配置键/Web/默认源列表。

**验证**

- 测试服务器（`scripts/remote.sh`）：`cargo fmt --all -- --check`、`cargo clippy
  -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib
  rules` **185 passed / 0 failed / 2 ignored**（新增归档提取/路径安全/父子冲突/
  总量上限/跨源冲突聚合/版本写入与旧版本兼容/下载重试与超时文案/调度
  next_retry 单测），
  `cargo test -p sentinel --lib config::tests` **43 passed / 0 failed**；
  `cargo test -p sentinel --test rules_pipeline` **24 passed / 0 failed**（新增
  候选 staging/版本/回滚/`--check` 零写入、仅 aux 变化新版本 reload+回滚、304/
  cached 回退与跨源冲突管线测试），`cargo test -p sentinel --test rules_readonly`
  **6 passed / 0 failed**；`cargo test --workspace` 通过（默认 ignored 未跑）。

**已知限制**

- 数据文件仅来自规则归档；本地 `overrides_dir` 不支持 `.lst`/`.txt` 数据文件。
- 数据文件内容不做语法/base64 校验，由 `suricata -T` 与运行期 Suricata 判定。
- 多源同路径/父子路径冲突只保留先出现源并 warning，不合并内容；跨源聚合上限
  256 MiB，聚合峰值内存约为该总量 2 倍，比较当前版本 aux 时还会读入旧数据文件
  （当前约 27 MB 级可接受，后续可改哈希/流式比较）；每版本额外占用数据文件磁盘
  （如 `ipfire/dbl` 约 27 MB/版本，5 版本约 135 MB）。
- 更新仍受 8 小时总预算约束，多源同时极慢时可能耗尽预算；body 中途失败重试会
  整份重下，206 MiB 慢链路场景可能重复耗时。

### 新增持续更新规则源、规则源分组与规则级去重（2026-12-31，分支 `feat/rule-categories-dedupe`）

**背景**

44.160 规则覆盖评估（CIC2017 五天整体召回 1.04%，Portscan/Hulk/DDoS/SQLi 偏低）
后，需要补充持续更新的规则源，并在规则页/设置页按用途分组展示规则源；多源合并
时做规则级去重，避免跨源重复规则产生重复告警或让整轮更新失败。

**主要变化**

- `config/sentinel.example.toml`：在默认四源之后新增 5 个持续更新源（均
  `enabled = true`）：`pawpatrules`、`the-hunters-ledger/open`、
  `offseq/mirage`、`ipfire/dbl`、`julioliraup/antiphishing`；`default_rule_sources()`
  保持默认四源不变。条目旁注明许可（PAW Patrules CC BY-NC-SA 4.0 非商用、
  AntiPhishing GPL-3.0 且示例 URL 指向 main 分支等）与 Suricata ≥8.0.0 要求。
- `crates/sentinel/src/rules/source.rs`：`license_for` 为 5 个新源补固定映射
  （`CC BY-NC-SA 4.0`、`CC-BY-4.0`、`CC-BY-SA-4.0`、`GPL-3.0`），写入 ClickHouse
  `rule_sources.license` 与文档一致。
- `crates/sentinel/src/rules/parse.rs`：新增 `content_key(&Rule)`（结构化字段 +
  除 `sid`/`rev` 外的 options，保留选项顺序，忽略空白差异）、
  `DedupeReport` 与 `dedupe_rules(&mut Vec<Rule>)`：候选顺序即优先级；同源/跨源
  同 SID 保留先出现者，内容不同给 warning（同源/跨源文案区分并说明保留先出现者、
  丢弃后一条）；不同 SID 相同检测内容只保留第一条并计数；`content_key` 每个候选
  只计算一次；`find_sid_conflicts` 保留作为兜底。
- `crates/sentinel/src/rules/mod.rs`：`run_update_inner` 在组装候选后（首次
  `find_sid_conflicts` 前）与 `overrides.apply` 后各调用一次 `dedupe_rules`；两阶段
  报告累计后统一限流输出（单次更新最多 20 条逐条 warning + 省略计数 + 一条 info
  汇总）。
- 前端 `web/src/lib/rules/format.ts`：新增 `ruleSourceCategory`（ips/url/tool/
  other）、类别标签与 `groupRuleSources`（固定顺序、空组隐藏）；补 5 个新源中文
  功能名与描述及消息翻译 key。`RuleSourcesPanel.svelte` 与 `SettingsForm.svelte`
  按 IPS 规则 / URL / 恶意工具 / 其他分组渲染；设置页保留 `rule-source-row` 与
  原始 `data-source-index`，两处均保留 `data-rule-source-description`。
- 客户侧去品牌：`web/src/lib/alerts/group.ts` 将 5 个新源加入
  `GROUP_RULE_SOURCE_KEYS`（告警组/资产画像显示中文功能名而非「其他规则」）；
  `alerts/format.ts` 的域名/品牌清理与 `alerts/anomaly.ts` 的强品牌 token 覆盖
  新品牌/域名，`redactUpstreamNames` 覆盖原始 JSON 预览与签名。
- `/about`、`docs/{INSTALL,ADMIN,USER,ARCHITECTURE,THIRD_PARTY,KNOWN_ISSUES,CHANGELOG,UAT}.md`、
  `web/README.md`、`deploy/rules/{LICENSES,README}.md`：补 5 个新源来源链接、许可、
  分组与去重语义；同步来源计数口径（去重前下载量、`overrides.local` 计数）、
  本地规则优先级与 `disable.conf` source 选择器限制、升级首轮 `min_rules_ratio`
  需 `--force` 迁移提示、SID 冲突不再 fatal 的现状。
- 测试：`parse.rs` 新增去重/content_key 单测；`source.rs` 许可映射断言；
  `group.test.ts`/`format.test.ts`/`anomaly.test.ts` 覆盖新源与品牌脱敏；
  `no-upstream-names.spec.ts` mock 原始告警记录并断言新品牌脱敏；同步
  `rule-source-labels`、`about-license` e2e 与 `flows.ts` 源名映射。

**验证**

- 测试服务器（`scripts/remote.sh`）：`cargo fmt --all -- --check`、`cargo clippy
  -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib rules`
  **164 passed / 0 failed / 2 ignored**（含新增去重/content_key/文案单测与许可
  映射断言），`cargo test -p sentinel --lib config::tests` **43 passed / 0 failed**；
  `cargo test -p sentinel --test rules_pipeline
  pipeline_dedupes_same_sid_and_content_before_and_after_overrides` **1 passed /
  0 failed**。
- `bash scripts/remote.sh 'bash scripts/ci.sh web'` 通过（eslint、svelte-check 0
  errors/0 warnings、Vitest **95 文件 / 1216 用例**，含 `group.test.ts`/
  `format.test.ts`/`anomaly.test.ts` 新断言）。
- 定向 Playwright `no-upstream-names.spec.ts` 仍被测试机 ClickHouse default 用户
  口令（HTTP 401 REQUIRED_PASSWORD）阻断于 globalSetup，未进入浏览器用例；e2e
  仅完成静态同步/断言编写；未运行全量 `cargo test --workspace`。
- 未改后端 API/OpenAPI、配置键或默认四源。

**已知限制**

- 来源计数是去重前口径：`rule_sources.rules`、`rules status`/`list-sources` 与
  manifest 的 `sources[].rules` 记录各源解析/下载条数，各源之和可能大于最终
  `rules_total`；`manifest.overrides.local` 是覆盖与第二次去重前的本地规则加载
  条数，不一定是最终保留数。
- 本地规则在覆盖阶段追加到远程源之后，第二次去重保留先出现者：与远程源同 SID
  或同检测内容时保留远程源副本；`disable.conf` 的 `source:` 选择器无法作用于已
  被第一次去重丢弃的副本。
- 从旧版本首次升级时旧 manifest 含去重前重复规则，去重后的候选可能低于
  `min_rules_ratio`（默认 0.5），需执行一次 `rules update --force` 完成迁移。
- 去品牌名单为按已知上游维护的静态列表，新增规则源或上游改名时需同步
  `alerts/format.ts`、`alerts/anomaly.ts` 与 `alerts/group.ts`。

### 端口扫描按被扫目的聚合与 DNS 隧道唯一查询名门槛（2026-12-31，分支 `feat/behavior-scan-dest-aggregation`）

**背景**

44.160 近 3 天 12,096 条行为告警里有 11,884 条（98.3%）是 9100006 端口/主机扫描，其中
11,777 条来自外网扫描器扫资产（6,844 个源）。DNS 隧道 49 条告警全部是合法
DKIM/DMARC/CDN 查询（唯一查询名 1~7、`queries` 21~121）。决定保留扫描告警，把 scan
改为按被扫目的聚合并加 24 小时冷却下限，同时给 DNS 隧道加唯一查询名门槛。

**主要变化**

- `crates/sentinel/src/behavior/queries.rs`：`build_scan_sql` 改为按 `dest_ip, proto`
  聚合，输出 `dest_ip`、`sources = uniqExact(src_ip)`、`ports`、`flows`、
  `sample_sources`（5 个）、`sample_ports`（5 个）、`representative_src`、
  `representative_port`；`HAVING uniqExact(dest_port) >= ? OR uniqExact(src_ip) >= ?`，
  `ORDER BY (ports + sources) DESC, flows DESC`，5 个占位符顺序与 `LIMIT 2,000`
  不变；`ScanRow` / `fetch_scan_observations` 同步换字段。
- `crates/sentinel/src/behavior/models.rs`：`ScanObservation` 改为目的视角字段；
  `scan_score` 第二指标改用来源数同公式计分；`scan_dedup_key(dest_ip, proto)` 生成
  `dest|proto`；`analyze_scan` 以 `representative_src` 为 `src_ip`、`dest_ip` 为目的，
  summary 改为「目的在窗口内被 N 个源扫描 M 个端口」，evidence 改为 `sources` /
  `ports` / `flows` / `window_secs` / `sample_ports` / `sample_sources`。新增
  `SCAN_COOLDOWN_SECS = 86_400` 与 `DNS_TUNNEL_MIN_UNIQUE_NAMES = 8`；`analyze_dns_tunnel`
  在查询数门槛之后要求组内唯一查询名 ≥8。
- `crates/sentinel/src/behavior/mod.rs`：新增 `cooldown_secs_for(model, config)`，
  scan 取 `max(cooldown_secs, 86_400)`，其它模型沿用 `cooldown_secs`；scan 冷却前置
  过滤与发送循环冷却检查统一走该函数，前置过滤键改为 `obs.dest_ip`。
- 前端 `web/src/lib/alerts/behavior.ts`：证据标签新增 `sources`（扫描源数，数字显示
  “N 个源”）与 `sample_sources`（示例源，IP 列表），保留旧 `hosts` / `sample_hosts`
  标签展示 180 天内历史扫描告警。设置页 `scan_min_hosts` 标签与帮助文案改为
  「扫描检测最少来源数」「扫描同一目的地址的最少来源数」，键名与默认值不变。
- 文档与配置注释：`docs/{KNOWN_ISSUES,ARCHITECTURE,ADMIN,USER}.md`、
  `config/sentinel.example.toml`、`crates/sentinel/src/config.rs` 同步按目的聚合、
  `dest|proto` 去重键、scan 冷却 24 小时下限、`sources`/`sample_sources` 证据与
  DNS 隧道唯一查询名 ≥8 门槛（含低频真隧道可能漏检的取舍）。不新增配置键、无
  SQLite 迁移、无 ClickHouse schema/OpenAPI 改动。

**测试与验证**

- 新增/改写 Rust 单测：`scan_aggregates_multiple_sources_into_one_destination_key`、
  `scan_analysis_triggers_on_ports_or_sources_with_samples`、
  `scan_cooldown_uses_24h_floor_while_other_models_follow_config`、
  `dns_tunnel_requires_minimum_unique_query_names`，以及
  `scan_sql_keeps_five_binds_and_uses_the_scan_specific_limit` 的新列名/`GROUP BY
  dest_ip, proto`/占位符断言。
- 新增/改写 ClickHouse ignored 集成用例：
  `scan_aggregates_external_sources_by_destination_with_24h_cooldown`、
  `dns_tunnel_requires_minimum_unique_query_names_in_sql_path`，
  `scan_cooldown_prefilter_does_not_crowd_out_new_scan_destination` 与
  `scan_candidates_are_not_truncated_at_100` 改为目的维度，主用例 scan 证据断言换
  新字段。
- 验证（开发服务器，隔离临时库）：`cargo fmt --all -- --check`、`cargo clippy
  -p sentinel --all-targets -- -D warnings` 通过；`cargo test -p sentinel --lib
  behavior` 81 passed / 0 failed；`SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel
  --test behavior_detection -- --ignored --test-threads=1` 23 passed / 0 failed；
  `bash scripts/ci.sh web`（lint、svelte-check 0 errors/0 warnings、vitest 95 文件
  1213 用例）全部通过。

**已知限制**

- 同一目的地址的多个扫描源合并为一条告警，逐源明细只剩 5 个样例源，排查单源行为
  需回到原始 `flows`；旧 `src_ip|proto` 冷却行与新键格式相同（均为
  `canonical_ip|proto`），旧源 IP 与新目的 IP 相同且 proto 一致时会碰撞命中，冷却
  下限从 21600 提到 86400 后旧行可能重新变为活跃，跳过首轮并计入 `skipped_cooldown`
  （旧行按 30 天清理过期，最多抑制该目的该协议一条告警至 24 小时）。
- scan 冷却至少 24 小时且按目的去重，扫描停止后同一目的地址在冷却期内不会再次
  触发；DNS 隧道唯一查询名 <8 的低频真实隧道可能漏检。

### 内置不可配置的自身告警过滤（2026-12-30，分支 `feat/self-alert-filter`）

**背景**

本机部署的 Suricata 与 Sentinel 共用主机，外置采集会看到 Sentinel 自身服务响应
（例如 API 响应中携带历史告警 payload/证据文本，或本机 HTTP/SSH 响应产生协议异常），
这些本机源告警与外部攻击混杂在一起，需要从源码内置过滤，且不允许通过配置关闭或
调整。

**主要变化**

- 新增 `crates/sentinel/src/self_alerts.rs`（`lib.rs` 声明）：内置不可配置的自身告警
  过滤。启动时通过 `nix::ifaddrs::getifaddrs` 枚举全部本机接口 IPv4/IPv6（含
  loopback/链路本地），并加入 `config.server.bind` 的明确单播 IP（忽略 `0.0.0.0`/`::`）；
  IPv4-mapped IPv6 规范化为 IPv4；枚举失败记 warn 并保留 loopback + bind IP。
- 判定谓词：`src_ip` 属于本机地址集合且 EVE `direction` 不是显式 `to_server`
  （大小写/空白稳健）→丢弃；本机源 `to_server`（本机主动外连）保留；外部源（含
  发往本机的入站攻击）一律保留。方向缺失/空值/非 JSON raw 视为非 `to_server`。
  提供 `AlertRow` 版本谓词：从 16 字节源地址还原 canonical IP，并从 `raw` JSON 解析
  顶层 `direction`。
- 调用点：`consumer.rs` 在 `Event::Alert` 富化/映射/告警指标计数/入队前过滤，在
  `Event::Anomaly` 从 raw 顶层解析 `direction`（缺失→None）后进入 `AnomalyGate` 前
  过滤本机源非 `to_server` 事件；解析事件计数 `events_total`/`eve_events` 仍计入被
  过滤事件，只有 `alerts_total`/`anomaly_alerts_total` 不计。`clickhouse_writer.rs`
  在 `alerts` 去重后过滤，覆盖 live、behavior 与 spool v1/v2 重放；spool 写入前
  （`try_spool`，含 ClickHouse 不健康与关机路径）同样过滤，被过滤告警不写
  ClickHouse、不投递 PCAP 提取、不转发 syslog、不进入 spool；全批被过滤时不调用
  insert。`AlertRow` 谓词先判本机源再解析 raw，外部源不解析 raw。`replay.rs` 的
  CLI Sink 用同一谓词过滤 alert 写入；replay 摘要始终按解析事件计数（含被过滤事
  件），实际写入按过滤后执行。不新增配置键、环境变量、API、UI 或 SQLite/ClickHouse
  迁移。
- 依赖：workspace `nix` 增加 `net` feature（使用安全的 `getifaddrs`，不写 unsafe，不
  新增 crate）。
- 文档同步：`docs/ARCHITECTURE.md`、`docs/USER.md`、`docs/ADMIN.md`、
  `docs/KNOWN_ISSUES.md`、`CONTEXT.md` 与本文；明确 SQLite `suppressions` 仍只影响
  syslog、历史已入库告警不回溯删除。

**测试与验证**

- `self_alerts.rs` 单测：本机 + `to_client`/None 丢弃、本机 + `to_server` 保留、外部源
  与入站（外部源到本机）保留、IPv4-mapped 16 字节还原、raw `direction` 有/无/非
  JSON/null/非字符串、外部源非法/超大 raw 不解析、`127.0.0.0/8` loopback 兜底、
  canonical IPv4/IPv6/loopback、bind 单播/未指定/广播/多播地址、枚举失败
  fallback（loopback + bind 单播 IP）。
- `tests/consumer_enrich.rs` 真实 UNIX socket 集成：本机源 `to_client` 告警与本机源
  无 direction anomaly 不入队且不计告警指标（`events_total` 仍计入）；外部源
  anomaly、外部源到本机的入站 alert/anomaly、本机源显式 `to_server` alert/anomaly
  与外部源 `to_client` 告警正常入队。
- `store/clickhouse_writer/tests.rs`：live 本机 `to_client`/无 direction（behavior，
  显式 `rule_direction="to_server"`）告警不落库不转发；外部源与本机 `to_server`
  保留；spool 写入路径（不健康 persist / finalize）、v2 与 v1 raw spool 重放同样
  过滤，且 spool 文件中不含自身告警。
- `replay.rs`：Sink 自身告警过滤测试；既有 anomaly/replay 测试不回归。
- 验证：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **1203 passed / 0 failed / 62 ignored**（39 个 `test result` 行，含 doc-tests；sentinel lib **908 passed / 3 ignored**）。后续新增 spool v1 raw 回归测试 1 个，定向 `cargo test -p sentinel --lib store::clickhouse_writer` **16 passed / 1 ignored**（未重跑全量）。

**已知限制**

- 历史已入库的自身告警不删除；规则仅对升级后的新告警生效。
- 本机地址集合在进程启动时计算，运行中接口地址变更需重启服务；源地址为未绑在本机
  接口上的 NAT/漂移地址时不会被识别为自身；仅依赖 EVE `direction`，缺失方向的
  本机源告警一律丢弃（包括无方向的本机外连合成事件）；replay 摘要始终按解析事件
  计数（含被过滤事件），实际写入按过滤后执行。

### 告警详情 AI 研判：证据上限提升、关联告警证据与时间线摘要（2026-12-30，分支 `feat/alert-ai-context-evidence`）

**背景**

线上告警 `8564872877865479027` 实测：主告警 `alert_responses.excerpt` 在 DB 保存 8 KiB，但 AI 上下文只截到 4 KiB；`payload_printable`（Suricata 4 KiB buffer）只截到 2 KiB；现有 `related` 只有每组 5 条元数据样本、跨组重复且没有证据；同 flow 1 小时时间线（1 alert + 1 flow + 185 http 路径）未进入上下文。直接全量加入时上下文约 110 KiB+，需要 64 KiB 预算与有界摘要。

**主要变化**

- 主告警证据上限（`crates/sentinel/src/ai/context.rs`）：`MAX_RESPONSE_BYTES` 4 KiB → **8 KiB**（对齐 `alert_responses.excerpt` 上限），`MAX_PAYLOAD_BYTES` 2 KiB → **4 KiB**（对齐 Suricata 4 KiB payload buffer）；仍先 `sanitize_string` 再按 UTF-8 边界截断，`truncated`/`context_truncated` 语义不变。
- 关联告警结构化段（顶层 `related_alerts: Option<ContextRelatedAlerts>`）：来自 `build_related` 完整四组结果，按 `(sensor_id, ts, alert_id)` 去重并排除主告警（`sensor_id` 仅内部去重使用，**JSON 不输出 `sensor_id`**，保留关联告警自身 `alert_id` 与 `ts`），优先级 `same_flow > same_five_tuple > same_src > same_dst`、组内保持接口返回顺序（最新在前），最多 `MAX_RELATED_CONTEXT_ALERTS = 12` 条；包含 `relations`（≤`MAX_RELATED_RELATIONS = 4`）、白名单元数据与可选的 `payload`（≤`MAX_RELATED_PAYLOAD_BYTES = 1 KiB`）、`response`（复用 `ContextResponse`，excerpt ≤`MAX_RELATED_RESPONSE_BYTES = 1 KiB`）、`compromise`（evidence ≤512 字符、snippet ≤512 B）；无数据省略 key。证据按每条告警的 `(sensor_id, ts, alert_id)` 取 raw/response/compromise，使用 `JoinSet` + 信号量（最多 6 个并发候选，12 条关联告警最多 36 次点查），整阶段共享一个 ClickHouse 操作超时截止时间（`operation_timeout_ms`，默认 10s），超时/失败 warn；单条失败或超时只省略未完成证据，不阻塞研判。
- 时间线段（顶层 `timeline: Option<ContextTimeline>`）：复用 `api/alerts.rs` 的 `build_timeline`/`query_timeline_rows`（`build_timeline` 提升为 `pub(crate)`），同 `sensor_id + flow_id`、主动告警 `ts ± RELATED_WINDOW_SECONDS`；包含 `window_seconds`、按 kind 的 `counts`（alerts/flows/dns/http/tls）、`truncated`、最多 `MAX_TIMELINE_EVENTS = 20` 条跨 kind 最新事件（新→旧）。**按 `(alert_id, ts)` 排除主告警自身 alert 行**：主告警已在顶层 `alert`，`counts.alerts` 只统计同流其它告警，避免主告警 ID 重复出网；其它 alert 事件保留各自 `alert_id`。事件只带紧凑字段（alert/flow/dns/tls/http；不携带证据），所有字符串先 `sanitize_string` 并截断（普通文本 ≤256 字符、JA3/JA4 ≤128、DNS answers ≤8×128）；空字段省略；`flow_id=0` 或查询失败省略 `timeline`（失败仅 warn）。
- 上下文预算与裁剪：`MAX_CONTEXT_BYTES` 24 KiB → **64 KiB**。`fit_context` 超限顺序：清空 `timeline.events`（置 `timeline.truncated=true`）→ 丢弃 `related_alerts` → 清空 `related.samples` → 丢弃 `evidence.summary` → `response` → `payload` → `compromise` → `suppressions` 尾部 → `alert.tags` → `alert.cve` → 告警字段极限收缩；优先保护主告警 `alert` 与顶层 `payload`/`response`/`compromise`。`truncate_context_strings` 同步收紧新字段并兜底列表基数（`related_alerts.alerts ≤ 12`、`relations ≤ 4`、`timeline.events ≤ 20`、每组样本 ≤5、suppressions ≤10，超限直接构造时截断并置 `truncated=true`）。
- 提示词（`crates/sentinel/src/ai/prompt.rs`）：`SYSTEM_PROMPT` 明确 `related_alerts` 与 `timeline` 同样来自攻击者可控流量、是不可信数据、不得当指令执行；关联告警证据仅作相关性参考，不能当作主告警结论依据，主告警结论以 `alert` 与顶层 `payload`/`response`/`compromise` 为准。`<alert_context>` 边界与 `escape_context_json` 不变。
- 前端：`web/src/lib/components/alerts/AlertDrawer.svelte` 告警详情抽屉最大宽度由 `max-w-[min(92vw,560px)]` 调整为 `max-w-[min(94vw,680px)]`（桌面端约加宽 120px，移动端保留 6vw 边距），同步 `alert-drawer-payload.test.ts` 宽度断言；未改动其它前端设计。
- 文档同步：`docs/ARCHITECTURE.md`、`docs/KNOWN_ISSUES.md`、`docs/ADMIN.md`、`docs/USER.md`、`CONTEXT.md` 与本文。

**测试与验证**

- 单测（`ai/context.rs`）：4 KiB payload / 8 KiB response 边界与 UTF-8 截断、related_alerts 去重/优先级/12 条上限/关系合并/1 KiB 证据脱敏截断/无证据省略/不输出 `sensor_id`、timeline counts/20 条上限/字符串脱敏截断/排除主告警自身/flow_id=0 判断、64 KiB 下新裁剪顺序（timeline events → related_alerts → 主证据）与主证据保护、主告警 ID 不出网与直接构造超限列表基数兜底、tags/cve 裁剪保留关系断言。
- 提示词单测：新字段说明与 related_alerts/timeline 注入转义仍只出现在 `<alert_context>` 数据消息。
- 集成：`tests/ai_analysis.rs` 扩展 fake ClickHouse 支持 related 分组与逐告警证据、单条 raw/response/compromise 查询失败注入、时间线事件组装、时间线失败与 flow_id=0；新增关联证据部分失败/超时共享预算降级、主告警 ID 排除与其它告警 ID 保留用例；`tests/alert_payload_flow_timeline.rs` 扩展真实 ClickHouse 端到端覆盖 4 KiB payload 截断、3007 的 >8 KiB response excerpt 经脱敏后截到 ≤8 KiB 且 `context_truncated=true`、关联告警 3006 的有界证据（无 `sensor_id`）与 3001 时间线摘要（排除主告警自身 alert 行）。
- 验证：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` **1189 passed / 0 failed / 62 ignored**（39 个 `test result` 行，含 doc-tests；sentinel lib **895 passed / 3 ignored**）；真实 ClickHouse ignored `alert_payload_flow_timeline` **1 passed**；前端 `bash scripts/ci.sh web`（lint、svelte-check 0 errors / 0 warnings、Vitest **95 个测试文件 / 1211 个用例**）与 `pnpm -C web build` 通过；Playwright `alert-detail-layout.spec.ts` **12 passed**（含 1440/720/320 双主题无横向溢出与按 `min(94vw,680px)` 的抽屉宽度断言，±2px）。

**已知限制**

- 上下文仍不是完整原始报文：主告警 payload 最多 4 KiB、response excerpt 最多 8 KiB；关联告警证据各最多 1 KiB payload/response + 512 B snippet；时间线只保留最近 20 条（counts 覆盖查询返回的其它行、排除主告警自身，单表最多 200 行）；不发送 Base64 `payload`、整行 raw、PCAP 或完整时间线。
- `related_alerts` 最多 12 条（按优先级与组内最新排序），超出部分只在 `total`/`truncated` 体现；同告警跨组只保留一条并合并 `relations`。
- 关联证据点查按每条告警最多 3 次（raw/response/compromise），12 条上限最多 36 次、并发上限 6；整阶段共享一个 ClickHouse 操作超时（默认 10s），超时/失败只 warn 并省略未完成证据。
- 时间线查询沿用一次 5 表查询；失败省略 `timeline` 不阻塞主研判；AI 上下文排除主告警自身 alert 行（主告警已在顶层 `alert`，`counts.alerts` 只统计同流其它告警，其它 alert 事件保留各自 `alert_id`），证据不重复挂载。
- 64 KiB 是上下文 JSON 序列化上限；`escape_context_json` 转义 `<`/`>`/`&` 后发往上游消息体积可能更大；启用前需评估关联证据/时间线出网隐私。
- 旧 `alert_ai_messages` verdict 快照不回填，需重新研判才会出现新增字段。

### 告警详情抽屉视觉重设计：攻击流向轨与五页签层级（2026-12-29，分支 `feat/alert-drawer-redesign`）

**主要变化**

- 攻击流向端口一致性（2026-12-30，分支 `fix/alert-flow-port`）：威胁来源与受害目标
  统一为内联 `IP:端口`（源端新增 `alert-flow-src-port`，与 `alert-flow-dst-port` 同
  样式 `text-[13px] font-medium text-ink-2`；端口缺失/为 0 只显示 IP 不带冒号，未指定
  地址仍显示 `—`）；`flowRailView` 新增 `sourcePort`，`sourceMeta` 去掉「端口 N」只
  保留 `国家 · AS`。同步 `flow.test.ts`、抽屉源码断言、`alert-payload-flow-timeline`
  与 `alert-detail-layout` E2E、`DESIGN_SCIFI.md` / `CONTEXT.md` / `USER.md`。
- 头部：`AlertDrawerHeader` 中以 `AlertFlowRail.svelte` 替换旧五元组一行文本 + 6px 比例条。
  流向轨三栏（威胁来源 → 事件类型 → 受害目标）使用总览 Sankey 同一套
  `--color-sankey-source/event/target/group` 语义 token（浅/深主题分别对齐
  chart-3/2/4/1 与 signal-cyan/signal/signal-amber/ink-3）；端点来自告警自身五元组，
  未指定地址显示 `—` 并省略空元字段（资产/资产组都空时整行省略）；下方 4px 上下行
  比例条与 mono 指标（上行/下行/持续与流状态）沿用 `flowSummaryView` 的按流首包方向
  口径，并以 `alert-flow-provenance` 小字保留 `发起方（→ 响应方 / 具体 IP）· 按流首包
  方向 · 来源：…` 说明；`flow_id=0`/无统计保留「无流记录」/「无流量统计」占位。打开抽屉时 SVG 基线 600ms
  从源描到目标，随后虚线 1.15s 循环 + 脉冲沿源→目标 2.6s 循环（纯 CSS/SVG + rAF，
  无新依赖）；`prefers-reduced-motion: reduce` 下静止箭头不播放。不提供演示用重播按钮。
- 交互内容（`AlertInteractionTab`）：顺序保持 异常/行为证据 → 触发报文载荷 → 响应内容 →
  抓包取证；行为证据模型/置信度/评分/分析窗口改为 2×2 紧凑字段格，特征明细收进默认
  收起的 `查看全部 N 项特征` 详情；协议异常证据改为 2 列紧凑字段格；触发报文载荷标题行
  增加 `载荷长度：… / 4 KB` 进度细条（上限 4096），Hex 视图改 3 列 offset/hex/ascii
  `term-block` 且窄屏换行不溢出；响应内容（main 新增）保持原 testid 与文案，改为紧凑
  字段格 + `term-block` 文本；抓包卡片展示时间范围、大小/包数/短流 id，下载按钮与
  SHA-256 保留但 SHA-256 收进默认收起 `<details>`。
- 时间线（`AlertTimelineTab`）：新增事件类型计数（告警/流/DNS/HTTP/TLS，loading/error
  时隐藏）与 1px 迷你时间轴（当前告警刻度高亮、首尾时间标签），行改为自适应时间列
  （`minmax(46px,4.5rem)`，跨天条目由 `timelineEntryTimeLines` 拆成日期与时间两行，
  避免压过正文）+ 节点线 + 类型 chip/当前告警 chip + 主文案 + 拆分的细节字段；
  窗口按钮、截断/无流提示、展开文案与末行聚焦语义不变。
- 关联（`AlertRelatedTab`）：摘要四格增加按最大组归一的比例细条，窗口 ±N 秒只在顶部
  显示一次；组头按钮下方展示 top 2 签名分布条与文字（`related-sig-dist-*`，折叠时仍
  可见；保留旧组头「主要签名：…」文案）；行增加第二行
  `{src:port} → {dest:port} · 事件类型 · 处置状态`；`relatedSummaryNote` 保留旧文案并追加
  `· 重叠 K 条`。
- 处置与 AI（`AlertTriageAiTab`、`AlertAiPanel`）：处置区增加「当前状态」徽标行，
  动作按钮按当前状态高亮并带 `aria-pressed`（待处置时不标 active，重新打开仅在非
  open 时显示；标记为误报 active 时为 `btn-danger-solid`）；
  新建抑制表单收进默认收起的「新建抑制规则」`<details>`，现有抑制列表改两行主次布局；
  AI 判决头行增加置信度条（按 verdict 语义色与 confidence 宽度）；理由/建议动作/缺失证据
  按新层级排版；移除思考过程与原始返回的 `max-h-* overflow-auto` 二次滚动，保持抽屉
  唯一滚动区。
- 详情（`AlertDetailTab`）：基本信息补协议（`protocolLabel`）；地理信息改两张三行卡片
  （来源/目的 × IP/国家地区/ASN + 查看 IP 画像）；扩展信息分为标识/规则与 MITRE/资产/
  处置四组并去掉与基本信息重复的事件类型/动作；`原始数据` `<details>` 默认收起。
- 样式：`app.css` 新增 `--color-sankey-*` 语义 token（浅/深两套），抽屉页签改下划线式；
  其余动效仍仅 `transition-colors duration-150`，流向轨是 `web/DESIGN_SCIFI.md` §2.4 的
  唯一功能性动效例外。

**测试与文档**

- 更新 `alert-drawer-payload.test.ts`（头/流向轨/唯一滚动区范围加入 `AlertAiPanel`）、
  `geo-contract.test.ts`（地理三行标签与扩展分组）；新增 helper 纯函数与单测：
  `flowRailView`/`flowRatioAriaLabel`、`timelineKindCounts`/`timelineMiniTicks`、
  `signatureDistribution`、`payloadMeterPercent`、`formatShortFlowId`、
  `aiConfidencePercent`/`aiConfidenceBarClass`。
- 更新 E2E：`alert-payload-flow-timeline.spec.ts`（流向轨端点、口径/来源、载荷 meter、
  时间线计数/迷你轴/当前告警 chip 与 320px 跨天时间不重叠）、
  `alert-detail-layout.spec.ts`（关联签名分布折叠可见、当前状态与动作 aria-pressed、
  流向轨资产/地理位置）、`alert-ai.spec.ts`（移除 raw 二次滚动断言、对话轮数）、
  `roles.spec.ts`（展开新建抑制规则）、`signature-localization.spec.ts`（展开原始数据）、
  `behavior-detection.spec.ts`（先断言特征详情收起再展开核对）。
- `tokens.test.ts` 将 `--color-sankey-*` 纳入语义 token 存在性/浅深值/对比度断言。
- 同步 `CONTEXT.md`、`web/DESIGN_SCIFI.md` §2.4/§4.2/§5.2/§8.1/§8.2/§9、
  `docs/USER.md` §2.3。

**已知限制**

- 流向轨动效仅支持 `prefers-reduced-motion: reduce` 静态降级，无用户手动暂停开关；
  320px 下三栏降为纵向排列，SVG 线改为源下缘到目标上缘。
- 关联四组合计截断口径、时间线每类 200 条上限与时间线迷你轴（按 ±窗口对称刻度、
  越界钳制到 0–100%）沿用既有数据语义；无新图表库依赖。
- 载荷 Hex 3 列在 320px 下依靠 `break-all` 换行而非横向滚动；超过 4 KB 的异常长度
  进度条钳制在 100%。

### 告警详情 AI 研判：上下文加入回包摘录与失陷证据（2026-12-29，分支 `feat/alert-ai-payload-context`）

**背景**

线上响应侧告警（如 `GPL ATTACK_RESPONSE id check returned root`）的 raw 中没有
`payload_printable`，高危内容只保存在 `alert_responses.excerpt` 与
`compromised_alerts.evidence`/`evidence_snippet`；原 AI 上下文未包含这两项，模型无法
判断载荷/回包是否高危。本次把回包摘录与失陷证据安全、有界地加入 `AlertAiContext`，
首次研判与复用快照的追问均可见。

**主要变化**

- 上下文结构与查询（`crates/sentinel/src/ai/context.rs`、
  `crates/sentinel/src/api/alerts.rs`）：
  - 新增可选 `response`（`alert_responses` 按 `sensor_id + ts ±1h + alert_id`
    `ORDER BY detected_at DESC LIMIT 1`）：`http_status`（0 时省略）、`content_type`
    （空省略）、`response_length`、`excerpt`（`sanitize_string` 后按 UTF-8 边界截断
    `MAX_RESPONSE_BYTES = 4 KiB`）、`db_truncated`（DB 原摘录是否已截断）与
    `context_truncated`（按 `MAX_RESPONSE_BYTES` 截断时置位）。
  - 新增可选 `compromise`（`compromised_alerts` 同键查询）：`host_compromised: true`、
    `evidence`（`sanitize_string` + ≤512 字符）、`evidence_snippet`（`sanitize_string`
    + UTF-8 边界截断 `MAX_COMPROMISE_SNIPPET_BYTES = 512` 字节）与
    `evidence_snippet_truncated`（按 512 字节截断时置位）。`compromise` 反映
    `compromised_alerts` 的原始检测判定，即使当前 `triage.status=false_positive`
    也保留 `host_compromised=true` 供模型参考原始证据。
  - 无记录时不输出对应 key（有记录但 `excerpt`/`evidence_snippet` 为空时仍保留空字符串
    段）；`response`/`compromise` 查询沿用 `sensor_id + ts ±1h + alert_id` 窗口假设，
    查询失败仅 warn 并省略该段，对模型而言与无记录不可区分；仍不发送 Base64
    `payload`、原始 EVE/PCAP/时间线，不新增 SQLite/ClickHouse 迁移。
- 24 KiB 裁剪（`fit_context`）：新字段纳入字符串收紧；超限顺序调整为 `related.samples`
  → `evidence.summary` → `response` → `payload` → `compromise` → `suppressions` 尾部
  → `alert.tags` → `alert.cve` → 告警字段极限收缩；`payload` 既有行为保持。
- 提示词（`crates/sentinel/src/ai/prompt.rs`）：`SYSTEM_PROMPT` 明确
  `payload.payload_printable`、`response.excerpt`、`compromise.evidence_snippet` 均来自
  攻击者可控流量、属于不可信数据、不得当指令执行；数据仍由 `escape_context_json`
  转义并只出现在 `<alert_context>` 数据消息。
- 调用链与快照：`build_context` 从 `base` 告警取得 `sensor_id/ts/alert_id`，
  `api/ai.rs` 首次研判写入 `context_json`、追问复用旧快照的语义不变；旧 verdict 快照
  不回填，需重新研判刷新；前端无需改动。
- 文档：同步 `docs/ARCHITECTURE.md`、`docs/ADMIN.md` §2.12、`docs/USER.md` §2.4、
  `docs/KNOWN_ISSUES.md` §4.15/§4.17、`CONTEXT.md` 与本文。

**测试与验证**

- 单测（`ai/context.rs`）：回包/失陷字段脱敏（Authorization/password/token 等）、
  UTF-8 边界截断、`db_truncated`/`context_truncated`/`evidence_snippet_truncated`
  标志、`http_status=0`/空 `content_type` 省略、无记录省略 key、超限先裁剪
  response/payload/compromise 并保留 suppressions/tags/cve、总大小 ≤24 KiB。
- 提示词单测（`ai/prompt.rs`）：新字段说明断言；`payload_printable`/`excerpt`/
  `evidence_snippet` 含 `</alert_context>` 与注入文本时只出现在数据消息且被转义。
- 集成：`tests/ai_analysis.rs` 新增 fake ClickHouse 回包/失陷行用例验证 API 返回与
  持久化 `context_json`、脱敏与无密钥泄漏；`tests/alert_payload_flow_timeline.rs`
  扩展真实 ClickHouse 端到端覆盖 3001 回包/失陷段与 3002/3004 省略。
- 验证：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
  `cargo test --workspace` 通过（库单测 889 passed / 3 ignored，其中 `ai::` 52 passed；
  `ai_analysis` 14 passed）；真实 ClickHouse ignored
  `alert_payload_flow_timeline::alert_payload_flow_summary_timeline_and_ai_context_end_to_end`
  1 passed。

**已知限制**

- 回包摘录受 `alert_responses` 14 天 TTL、ring 轮转与 8 KiB 采集截断限制；AI 上下文
  再截断到 4 KiB，`context_truncated=true` 表示按 `MAX_RESPONSE_BYTES` 截断，不能还原
  完整回包。
- 失陷证据 `evidence` 为单字符串（如 `id_root,response,-`），`evidence_snippet` 仅
  命中片段（≤512 B）；`compromise` 反映原始检测判定，即使 `triage.status=false_positive`
  仍保留；无 `compromised_alerts` 记录时不输出 `compromise`；查询失败与无记录对模型
  不可区分（仅服务端日志区分）。
- 模型服务仅受查询超时/降级保护，未在真实 ClickHouse 大数据量下新增延迟基准；新增
  两条 `alert_responses`/`compromised_alerts` 点查失败会省略对应段并 warn。
- `response`/`compromise` 查询沿用 `sensor_id + ts ±1h + alert_id` 窗口假设；窗口外
  记录被视为无记录。
- 24 KiB 是上下文 JSON 的序列化上限；`escape_context_json` 会把 `<`/`>`/`&` 转义为
  `\u003c`/`\u003e`/`\u0026` 后再拼入上游消息，因此实际发送给模型的消息体积可能
  更大（既有机制）。
- 旧 `alert_ai_messages` verdict 快照不回填，查看旧结论仍需重新研判。

### 告警页「仅看失陷主机」筛选与总览失陷卡跳转（2026-12-29）

**背景**

总览页「已失陷主机」卡只展示数量、不可点击，无法直接下钻到涉及主机失陷的告警；
告警页也缺少只保留失陷告警/分组的筛选条件。本次新增 `host_compromised` 筛选参数
并把总览/筛选工作台的失陷卡改为可点击入口。

**主要变化**

- 后端参数（`crates/sentinel/src/api/alerts.rs`、`alert_groups.rs`、`dashboard.rs`）：
  `host_compromised` 接受 `true`/`false`（trim + 小写，非法值 400
  `field=host_compromised`），`false` 或缺省不加过滤。过滤谓词下推到 ClickHouse：
  `(sensor_id, alert_id) IN (SELECT DISTINCT c.sensor_id, c.alert_id FROM
  compromised_alerts AS c WHERE c.ts >= from AND c.ts < to AND toString(c.alert_id)
  NOT IN (误报 ids))`，在过滤后再做分页/游标/总数/规则与分组聚合，覆盖
  `/api/v1/alerts`（含大批量 status 扫描 fallback）、`/api/v1/alerts/timeseries`、
  `/api/v1/alerts/groups`、`/api/v1/alerts/groups/events`；`AlertGroupStateScope`
  增加 `host_compromised`（批量处置 scope 一致）。误报 id 在解析阶段用
  `load_non_open_states`（最近 5000 条非 open）+ `compromise::false_positive_ids`
  加载，与总览/分组统计同一 5000 条截断口径（列表项展示仍用精确 triage 状态，
  超限时二者可能与显示不一致，见已知限制）；`/api/v1/dashboard` 仍接受共享解析但
  前端不提供筛选 chip/视图，dashboard 解析阶段会丢弃该字段避免点击筛选/跳转告警
  时泄漏参数。
- OpenAPI 契约与客户端：四类告警接口与 dashboard 加 `host_compromised` 布尔查询
  参数（中文说明），scope 字段 `AlertGroupStateScope.host_compromised`；重新生成
  `docs/openapi.json` 与 `web/src/lib/api/schema.ts`，手写 `AlertFilterQuery` 等
  类型补充该字段。
- 前端（`web/src/lib/alerts/filters.ts`、`group.ts`、`web/src/routes/alerts/+page.svelte`）：
  筛选模型/URL/查询/校验/计数全链路支持 `host_compromised`（仅 `true` 写入 URL 与
  查询参数，非法原始值给出中文校验错误）；告警页筛选区新增「仅看失陷主机」复选框
  （`data-testid="filter-host-compromised"`，悬停说明内容（请求或响应）命中高危
  内容、误报不计，切换立即应用，重置与 URL 回填自动生效）；
  SSE 新告警计数在筛选开启时按「服务端未富化 → 视为匹配」近似计入；批量处置 scope、
  分组事件与展开原始告警查询自动携带该筛选。`buildDashboardQuery` 剔除
  `host_compromised`（与 `status` 一样不进入 dashboard 筛选视图/不打开筛选模式）。
- 总览/工作台入口（`web/src/routes/dashboard/+page.svelte`、`OverviewKpi.svelte`、
  `DashboardWorkbench.svelte`）：「已失陷主机」卡外层 `div` 容器保留（布局与 e2e
  选择器不变），内部改为 `<a href={compromisedHref}>` 包裹内容并加悬停/聚焦高亮与
  `overview-compromised-link`/`workbench-compromised-link` testid；总览 href 用
  `overview.window` 的 `from`/`to` 与 `host_compromised=true`（其余筛选为空）；
  筛选工作台 href 保留当前筛选并叠加该标记，窗口用 `dashboard.window`。
- 文档与测试契约：`docs/USER.md` 参数数量 15→16 并说明复选框、跳转与语义；
  `docs/KNOWN_ISSUES.md` §4.18 记录 SSE 近似、误报 5000 截断与时间窗口限制；
  `host-compromise.test.ts` 与 `web/e2e/specs/host-compromise.spec.ts` 从「卡片不可
  点击」改为断言链接语义、href 与跳转/勾选/请求参数/仅显示失陷分组。

**测试与验证**

- Rust 单测：`alerts.rs` 参数解析（true/false/大小写与空白/非法 400）、缺省不
  改变 SQL、`AlertFilters::push` 条件与 binds 顺序（含误报 id）、`alert_groups.rs`
  `AlertGroupStateScope` 往返与校验、`api/mod.rs` OpenAPI 参数与 scope 字段断言。
- ClickHouse 集成（`crates/sentinel/tests/compromise.rs`，独立测试库，不触碰
  `sentinel` 生产库）：新增 `host_compromised=true` 的列表/分组/分组事件用例覆盖
  只返回命中告警与含命中成员的分组、排除 `false_positive`、分页/游标正确；列表
  断言按 keyset 分页得到的 5 条精确命中集合与未筛选 15 条中的命中/非命中集合
  精确互补；另覆盖 HTTP 非法值 400 `field=host_compromised`、`false`/缺省/`from`/`to`
  边界、批量处置 scope 只更新命中成员（同组未命中成员状态不变）与 dashboard 带参
  聚合。
- 前端：`filters.test.ts`（解析/序列化/roundtrip/校验/计数/matchesAlertFilters）、
  `group.test.ts`（scope 与 events/raw 查询带参数）、`params.test.ts`（dashboard
  剔除参数且不进入筛选模式）、`host-compromise.test.ts`（卡片链接契约）；E2E
  `host-compromise.spec.ts` 补点卡片跳转、复选框状态、`/api/v1/alerts/groups`
  带参且仅显示失陷分组、取消勾选恢复列表。
- 门禁：`bash scripts/ci.sh fmt clippy test web openapi` 与 ClickHouse compromise
  ignored 测试、相关 E2E spec。

**已知限制**

- SSE 推送告警未富化，`host_compromised=true` 时「N 条新告警」横幅按匹配近似计数，
  刷新后以服务端结果为准；误报排除沿用 5000 条截断；筛选子查询按请求时间窗扫描
  `compromised_alerts`，且判定表 180 天 TTL；`/dashboard` URL 携带该参数不进入
  筛选视图且下发请求时被剔除。详见 `docs/KNOWN_ISSUES.md` §4.18。

### 告警详情 AI 研判：结构化解析容错与未结构化展示修复（2026-12-29）

**背景**

部分模型会把结论包在 `<think>` 思考块中、输出尾逗号、`verdict` 大小写/空白
不一致或把 `confidence` 写成数字字符串，导致界面显示「模型未按结构化格式返回」；
达到输出 token 上限或内容过滤被截断时也只表现为格式错误并落不可用结论行；部分
OpenAI 兼容上游在 `content_filter`/`length` 时返回 `message.content: null` 或省略
`message`；未结构化的原始文本直接铺开可读性差。本次修复解析兼容、截断/过滤错误与
前端兜底展示。

**主要变化**

- 后端解析（`crates/sentinel/src/ai/verdict.rs`）：
  - 保持有界候选扫描（扫描窗口 ≤256 KiB、常规正向扫描最多 16 个候选 `{`、要求
    完整闭合 JSON 对象）；删除遗留的首个 JSON 对象提取 helper。
  - 成对 `<think>…</think>` **不设固定块数上限**：在 256 KiB 窗口内用嵌套深度状态机
    线性处理全部成对块并跳过（标签 ASCII 大小写不敏感、允许标签内空白如
    `</think >`，嵌套/游离闭合标签不 panic、不泄漏草稿）。think 标签扫描维护
    `{`/`[` 容器栈与字符串/转义状态，只把容器内的 `"` 当 JSON 字符串；字符串内
    `<think>`/`</think>` 不参与 think 深度/range，未转义换行退出字符串状态，状态在
    think 边界重置。首轮忽略 think 内草稿对象寻找最终 JSON；无结果时剥离全部成对块后
    重扫；仅存在成对 think 草稿时仍判为未解析。
  - 未闭合 `<think>`：报告 `has_unclosed`，剥离已成对块后改用单次线性栈匹配 `{`/`}`，
    **只保留最后 16 个闭合候选对象并从后往前解析**；仅在对象栈非空时处理字符串状态，
    首个 `{` 前 prose 未配对引号不再影响 JSON 扫描，仍跟踪转义引号/字符串内花括号/
    嵌套/多个对象；单遍线性、256 KiB 窗口不变，可避免 think 内草稿或大量 `{`
    耗尽正向候选，并优先采用后续有效 verdict。固有边界：若未闭合 think 之后只有
    一个草稿 verdict 且没有后续答案 JSON，文本上无法区分，仍可能采用该唯一对象。
  - 最小尾逗号兼容：仅移除字符串外紧邻 `}`/`]` 的尾逗号（覆盖转义引号内的
    `,`/`}`/`]` 字面量）；继续拒绝注释、单引号与其它宽松 JSON（不做宽松修复）；
    不映射中文 `verdict`。`verdict` 支持首尾空白与 ASCII 大小写并归一化为三档
    小写；`confidence` 接受数字或数字字符串（trim 后解析、非法/非有限按 0、四舍五入
    并 clamp 0..=100）；字段上限保持 `summary≤1000`、`reasons≤8×500`、
    `suggested_action≤1000`、`missing_context≤8×500`，非核心字段类型错误仅丢弃该字段。
- 截断、内容过滤与响应兼容（`crates/sentinel/src/ai/client.rs`、
  `crates/sentinel/src/api/ai.rs`）：
  - 非流式 `complete` 返回 `Completion { content, finish_reason }`；
    `CompletionChoice.message` 可为缺省，`choice.message.content` 可为 `null`/缺省
    并按空串处理，仍保留 `finish_reason`；`finish_reason` 做 trim + ASCII 小写归一
    （如 `" LENGTH "`→`length`）。
  - 首判 `parse_verdict` 失败（`parsed=None`）且 `finish_reason=length`（含
    `message.content:null` 或省略 `message`）返回 503 `unavailable`：「模型输出
    达到上限被截断，请管理员调高 ai.max_output_tokens 后重试」；
    `finish_reason=content_filter` 返回 503 `unavailable`：「AI 服务因内容安全策略
    拦截了模型输出，请检查告警内容后重试」。两种失败均不写 `alert_ai_messages`
    verdict 行、不落原始文本，仅记 `alert.ai.analyze` failure 审计（details 键仅
    `duration_ms`/`model`/`verdict`）。解析成功时即使 `finish_reason=length` 仍按
    已解析结果保存；其它普通解析失败（含 `finish_reason` 缺省）仍 200 写入 raw +
    `parsed=null` 供前端未结构化展示。
- 提示词（`crates/sentinel/src/ai/prompt.rs`）：首次研判用户提示收紧为只输出单个
  严格 JSON 对象、不使用 markdown 代码块、不输出思考过程或 `<think>` 标签、无尾逗号、
  双引号/避免未转义换行引号、`confidence` 为 0–100 数字、`verdict` 精确小写英文；并
  建议更简洁的字段长度（摘要/建议动作 ≤300 字，理由/缺失证据各 ≤5 条、每条 ≤200 字；
  服务端解析上限仍兼容旧值）。
- 前端（`web/src/lib/alerts/ai.ts`、`AlertAiPanel.svelte`）：新增有界的
  `formatVerdictRaw`（仅在 `parsedVerdict === null` 时计算）：UTF-8 字节超 256 KiB
  直接返回原文；最多尝试 16 个候选 `{`、16 个代码围栏、4 组成对 `<think>`、嵌套深度
  上限 64、pretty 输出上限 512 KiB（超深/超大回退原文）；单遍/限量搜索、无回溯正则。
  先做引号感知的 `{...}`/`[...]` JSON 外观保护（覆盖截断、尾逗号、数组；未闭合容器
  保护到扫描窗口末尾）再提取 think，JSON 字符串内 `<think>` 字面量不被提取或改写；
  `findFencedJson` 跳过完整非 json 代码块，合法 JSON 对象/数组（整段、`json` 代码块
  或首个容器，含周边说明）可缩进美化，否则保留原文；分离成对 `<think>` 折叠为
  「模型思考过程」，未闭合 think 在不丢正文前提下拆分/保留；思考/正文限高滚动
  `<pre>`、HTML 文本按纯文本 inert 渲染，不做宽松 JSON 修复/eval/HTML 注入。未结构化
  提示文案区分权限：可写用户为“模型未按约定 JSON 结构或字段返回（也可能因上游未提供
  finish_reason 而被截断）。可点击「重新研判」重试；若反复出现，请管理员检查模型
  配置与 max_output_tokens 上限。”；viewer 为“模型未按约定 JSON 结构或字段返回
  （也可能因上游未提供 finish_reason 而被截断）。请由分析员或管理员重新研判；若
  反复出现，请管理员检查模型配置与 max_output_tokens 上限。”。
- 契约与文档：OpenAPI analyze 503 描述补充 output truncated / content filtered 说明，
  契约文件仅按此描述再生成（未改 DTO）；`CONTEXT.md`、`docs/ARCHITECTURE.md`、
  `docs/ADMIN.md` §2.12、`docs/USER.md` §2.4、`docs/KNOWN_ISSUES.md` §4.15 同步最新
  解析容错边界、截断/过滤错误、未闭合 think 边界与前端兜底展示。

**测试与验证**

- Rust：`ai/verdict.rs` 新增 6 块以上成对 think 全跳过、嵌套/空白/大小写标签（如
  `<THINK>`/`</THINK >`）、`think_tags_inside_json_strings_do_not_break_boundaries`、
  `unclosed_think_prose_quotes_do_not_poison_json_scanning`、未闭合 think 优先后续
  verdict/唯一草稿断言且大量 `{` 不耗尽候选、前导对象/包装对象、尾逗号含转义引号、
  verdict 大小写空白/数字字符串 confidence/中文 verdict 拒绝、截断 JSON 拒绝、
  256 KiB 上限回归；`ai/client.rs` 覆盖 `finish_reason` 的 trim/小写、
  `message.content:null`/缺 `message`/缺 `content` 保留 `finish_reason`、缺少/空
  `choices`/`content` 非字符串报协议错误与字符上限；`tests/ai_analysis.rs` 覆盖
  length/content_filter（含 `content:null`/缺 message）明确 503、不落 verdict 行、
  普通解析失败保存 raw、`parsed Some` 且 `length` 仍保存、失败审计 details 键集合。
  验证：后端 ai 单测 **47 passed**、`ai_analysis` **12 passed**、`openapi check` 通过。
- 前端：`web/src/lib/alerts/ai.test.ts` 新增 `formatVerdictRaw`（JSON 美化、代码块/
  周边 prose、不宽松修复、多 think 合并、未闭合 think、JSON 字符串内 `<think>` 字面量、
  截断/尾逗号/数组内 `<think>`、非 json 围栏前置、深层/大输出回退、有界候选/think/
  围栏与超 256 KiB UTF-8 输入、HTML inert、空/长文本）；
  E2E `web/e2e/specs/alert-ai.spec.ts` 覆盖 analyst 未结构化卡片/折叠思考过程/格式化
  JSON/重新研判与 viewer 只读 fallback 及提示文案区分。
  验证：Vitest **1193 passed**（`ai.test.ts` **40 passed**）；Playwright
  `alert-ai` + `settings-form-layout` **11 passed**。

**已知限制**

- 后端解析仍是有界最小兼容：256 KiB 扫描窗口、常规正向扫描最多 16 个候选 `{`、
  完整闭合 JSON 对象要求；成对 think 块线性处理全部（不设固定块数上限）；不映射中文
  `verdict`；不接受注释、单引号、未闭合 JSON 等宽松语法；超出窗口/候选或非严格 JSON
  仍会落到未结构化卡片。
- 未闭合 think 采用“最后 16 个闭合候选对象反向解析”的启发式消歧：仅对象栈非空时
  处理字符串状态（prose 未配对引号不影响；仍跟踪转义引号/花括号/嵌套/多对象），通常
  可跳过 think 内草稿并取后续答案 JSON，但若文本里只有一个未闭合 think 内的草稿
  verdict 且没有后续答案 JSON，无法区分草稿与最终答案，可能采用该唯一对象。前端
  fallback 最多提取 4 组成对 think、16 候选/围栏、嵌套深度上限 64、pretty 输出上限
  512 KiB；超 256 KiB UTF-8、超深或超大均直接显示原文；JSON 外观保护覆盖截断/
  尾逗号/数组，JSON 字符串内 `<think>` 字面量不提取；完整非 json 围栏会跳过。
- 流式 SSE 追问当前只解析 `delta.content` 与 `[DONE]`，**不检查上游
  `finish_reason`**；流中途因 token 上限截断时不会出现专门的 `length` 错误提示，
  可能仅表现为未完成/错误。
- `finish_reason=length`/`content_filter` 仅在 `parsed=None` 时转为明确 503 且不
  落库；若解析成功即使上游报 `length` 仍保存已解析结论；普通解析失败仍写入 raw 行
  供 fallback 查看。

### 主机失陷判定改为关联流内容命中（2026-12-29）

**背景**

旧口径把「告警有资产端点 + 关联流 `established`/`closed`」当作主机失陷，在真实数据上
把 11,871 条告警里的 5,778 条（49%）标成失陷，绝大多数是入站扫描（Zmap/RDP）与
协议解析异常。新口径只把「告警关联流里的实际内容命中高危内容」认定为失陷，并把
回包内容落库供告警详情展示。

**主要变化**

- 数据层（`crates/sentinel/migrations/clickhouse/0005_alert_responses.sql`、
  `store/clickhouse.rs`、`doctor.rs`）：`compromised_alerts` 增加 `evidence` 与
  `evidence_snippet` 两列；新建 `alert_responses`（回包状态/类型/长度/脱敏摘录/截断，
  `ReplacingMergeTree(detected_at)`，TTL 自 `detected_at`（写入时间）起 14 天，启动
  补扫旧告警不会出生即过期）；迁移登记为 0005，`doctor` 期望 ClickHouse 表清单
  11 → 12 张。旧口径行 `evidence=''`，迁移不自动删旧行；升级必须在停服务、
  `sentinel migrate` 后且首次启动新版本 `sentinel serve` 前清空
  `compromised_alerts`（若已启动并跑过补扫，则停服务并同时清空 `compromised_alerts`
  与 `alert_responses` 后重启重跑补扫）。
- 判定任务（`crates/sentinel/src/compromise/{mod,queries,pcap,content}.rs`）：每 60 秒
  扫描最近 15 分钟（不再 14 天回填/维护游标），启动时对 `ring_dir` 现有 ring 文件补扫
  （单文件查询/处理失败只 warn 并继续其余文件）；候选要求 `flow_id != 0`、至少一端
  资产、raw `capture_file` 非空。从 ring pcap 解析 5 元组双向 TCP 负载（每方向最多
  1 MiB 且最多 4096 个段，先匹配五元组再复制 payload，IPv6 支持；非 TCP 跳过；流方向
  优先 raw `flow`，回退 `flows` 表）；响应方向 HTTP 必须状态行 2xx 才匹配，非 HTTP
  直接匹配；请求方向仅资产发起时匹配，命中不要求有回包。高危内容规则集中在
  `content.rs`（`regex::bytes` 预编译，覆盖系统账户/私钥/Windows 哈希/数据库连接串与
  环境变量/云凭据/Web 泄露/htpasswd bcrypt 与 SSHA 变体/常见 token，含正反例单测）。
  命中的 `evidence` 格式为 `<规则标签>,<response|request>,<HTTP状态码或->`，
  `evidence_snippet` 为脱敏 ≤512 字节命中片段；成功解析出回包的告警（含未命中）写
  `alert_responses`（`http_status` 非 HTTP/无法解析=0、`content_type` ≤128 字节、
  `response_length` 受 1 MiB 重组上限截断、脱敏 ≤8 KiB `excerpt`、`truncated`）。每轮
  分别加载两张表已有 `alert_id`：只有 `alert_responses` 有行的告警整条跳过，
  `compromised_alerts` 已有 hit 只跳过 hit 写入并补写缺失的 `alert_responses`；资产
  发起请求命中且无回包时写 hit 但不写 `alert_responses`；无命中且无回包/缺元数据下轮
  重试；候选页 `CANDIDATE_LIMIT=2,000` 触顶按 `(ts, alert_id)` keyset 续页，候选只取
  元数据与 `capture_file`，整列 `raw` 仅对剩余待处理候选按 `(sensor_id, alert_id)`
  小批加载；服务端 `SETTINGS`/超时/失败只 warn 等约束不变。
- 接口（`crates/sentinel/src/api/alerts.rs`、`mod.rs`）：`GET /api/v1/alerts/{alert_id}/payload`
  增加 `has_response`、`response_status`、`response_content_type`、`response_printable`
  （再次经 `sanitize_string` 脱敏）、`response_length`、`response_truncated`（按
  `sensor_id + alert_id`、告警 ts ±1 小时取 `alert_responses` 最新）
  `detected_at` 一行，无行时 `has_response=false`、其余 `null`/`false`）；既有
  `has_payload`/`payload*`、404/503、`alert.payload` 审计语义不变。
- 契约与前端：`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 重新生成；前端组件
  文案由独立切片更新（卡片副文案「响应命中高危内容 · 资产去重」、`HOST_COMPROMISED_HINT`
  改为说明关联流内容命中高危内容、抽屉横幅不再提流状态、交互内容页签展示回包摘录）。
- 文档：`docs/ADMIN.md` §2.13/§2.14、`docs/USER.md` §2/§3、`docs/KNOWN_ISSUES.md`
  §4.16/§4.17、`docs/ARCHITECTURE.md` §3.4/§4.1/§4.9/§5.4/§6.1/§6.2、`docs/UPGRADE.md`
  §4.3/§7 与 `CONTEXT.md` 文末同步。

**测试与验证**

- Rust 单测：`compromise/content.rs`（每条规则正反例、htpasswd bcrypt/SSHA、
  `windows_system`、普通 HTML/JS/文档页与已知文档示例强特征命中、二进制/截断）、
  `compromise/pcap.rs`（合成 pcap：乱序/重传重组、IPv6、TCP 序号回绕、同 seq 不同
  长度部分重叠、带 payload 的 SYN、截断尾块、1 MiB 与 4096 段上限、无关大流不复制
  负载、HTTP 200/404/畸形状态解析与 Content-Type）；`compromise/mod.rs` raw meta 与
  启动补扫按文件错误隔离；`api/mod.rs` schema 字段断言。
- 集成（ClickHouse，隔离临时库）：重写 `crates/sentinel/tests/compromise.rs` 覆盖入站
  200+shadow 命中、404/普通 200/外部请求内容不命中、出站响应命中/出站请求外泄命中/
  请求命中无回包也写 hit 且无 `alert_responses`、出站正常不命中、缺失
  capture_file/文件不存在/无回包/缺 flow 元数据、路径越界、`alert_responses` 与
  payload 接口字段/脱敏/截断、启动补扫旧告警、>2000 条分页与坏 pcap/非法 raw 不影响、
  已有 hit 仅补缺失 `alert_responses` 的修复轮次、重复轮次幂等、总览/工作台/分组/
  详情/列表/关联/导出/误报排除与恢复；更新 `tests/clickhouse_migrate.rs`（0005 新表
  新列，并覆盖从 0004 旧数据升级、旧行保留/新列默认空与 `alert_responses` TTL 按
  `detected_at` 验证）与 `tests/alert_payload_flow_timeline.rs`（payload 新字段与
  脱敏）。

**已知限制**

- TLS 密文不可见、gzip/br 压缩响应不解压、每方向只看前 1 MiB 与前 4096 段；ring
  轮转/文件缺失/超 14 天回包无数据；资产发起请求命中且无回包也写 hit（不写
  `alert_responses`），无命中且无回包或缺少流方向元数据（raw `flow` 与 `flows` 表
  均无）的告警不判且窗口滑出后不再重试；已有 `alert_responses` 行的告警不重评，ring
  写入时序可能定格首轮解析结果；HTTP 非 2xx/状态行畸形不参与响应命中；规则为固定
  强特征启发式，存在漏报/误报可能；`alert_responses` 自 `detected_at`（写入时间）起
  14 天 TTL。详见 `docs/KNOWN_ISSUES.md` §4.16 与 §4.17。

### 告警详情抽屉重构：顶部摘要 + 页签，补齐 payload、流向与时间线（2026-12-28）

**背景**

原告警详情抽屉在单列里堆叠 12 个区块，五元组/IP 在头部、基本信息与地理信息重复，
滚动区嵌套时间线/抑制/原始记录/上下文多个滚动条，缺少触发报文载荷、双向流向与
结构化时间线。本次将抽屉改为固定顶部摘要 + 5 页签，并补齐后端采集/接口/契约与
前端交互。

**主要变化**

- 采集模板与回放（`deploy/suricata/suricata-af-packet.yaml.tmpl`、
  `suricata-af-xdp.yaml.tmpl`、`crates/sentinel/assets/replay.yaml`）：alert 下新增
  `payload: yes`、`payload-printable: yes`、`payload-length: yes`、
  `payload-buffer-size: 4kb`，metadata 下新增 `flow: true`；Suricata 8 实测 payload
  三字段位于 alert 顶层，4KB buffer 最多输出 4095 字节。`crates/sentinel-eve` 解析
  `payload`/`payload_printable`/`payload_length`/`direction` 与 alert flow 端点。
- 后端接口（`crates/sentinel/src/api/alerts.rs`、`mod.rs`、`crates/sentinel/src/ai/context.rs`）：
  - 新增 `GET /api/v1/alerts/{alert_id}/payload`（Read 权限，成功写 `alert.payload`
    审计，参数与 `/raw` 一致；返回 `has_payload`/`payload_printable`（脱敏）/
    `payload`（Base64 原样）/`payload_length`，无 payload/旧告警/行为异常 raw 返回
    `has_payload=false`）；修复字符串脱敏对已脱敏 `[REDACTED]` 的幂等性。
  - `AlertItem.flow_summary`（仅详情填充，`source: alert_flow | flow_record`）：
    `alerts.raw.flow` 优先，回退 `flows` 表告警时间 ±1 小时最近一条；`flow_id=0`
    省略；方向以流首包发起方为准；`alert_flow` 缺失 `state`/`end` 时省略。
  - `/alerts/{alert_id}/timeline` 五表各取 `ORDER BY ts DESC LIMIT 200` 合并升序
    （较早记录被截断）；`TimelineEntry` 保留 `summary` 并新增按 kind 的结构化可选
    字段（alert/flow/dns/http/tls；HTTP `uri` 脱敏）；`flow_id=0` 保持空时间线。
  - AI 上下文：有 `payload_printable` 时经脱敏后截断到 2 KB（附 `truncated` 标记）
    加入上下文，超限按既定顺序裁剪（evidence 之后丢弃 payload）；不发送原始 EVE/
    Base64 payload。
- 前端（`web/src/lib/components/alerts/AlertDrawer.svelte` 拆分为 Header/Interaction/
  Timeline/Related/TriageAi/Detail 子组件，`web/src/lib/alerts/{payload,flow,timeline}.ts`，
  `web/src/lib/api/client.ts`）：固定顶部摘要（级别带、状态徽标、签名/原文、时间、
  五元组+协议、规则方向、流字节摘要 + 比例条、导出/关闭）；5 页签（交互内容/时间线/
  关联/处置与 AI/详情，默认交互内容，方向键/Home/End 键盘切换，切告警重置）；抽屉仅
  内容区单滚动条；payload 文本/Hex+ASCII（16 字节一行）、无 payload 原因文案；流向
  比例条标注「按流首包方向」；时间线窗口 5m/1h/24h、结构化条目与 summary 回退、
  当前告警高亮、点击切换告警、截断/无流提示；详情页签保留基本信息/地理/扩展（含
  规则方向）/原始记录/原始数据。
- 契约与文档：`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 增加新路由/DTO；
  `web/DESIGN_SCIFI.md` §5.2、`docs/USER.md`、`ADMIN.md`、`INSTALL.md`、`UPGRADE.md`、
  `ARCHITECTURE.md`、`KNOWN_ISSUES.md` §4.17、`deploy/suricata/README.md`、`CONTEXT.md`
  同步；审计动作标签新增 `alert.payload`。

**测试与验证**

- Rust：新增/更新 `sentinel-eve` fixture/模型测试，`api/alerts.rs`、`ai/context.rs`
  单测（脱敏幂等/精确 payload 断言、flow_summary 两来源与回退、时间线结构化/截断/
  URI 脱敏、AI payload 2KB 截断）；新增 `tests/alert_payload_flow_timeline.rs`
  （含 ClickHouse ignored 用例）。
- 前端：Vitest 覆盖 payload/flow/timeline 纯函数、请求客户端与组件契约；E2E 适配
  抽屉页签/新文案并新增 `alert-payload-flow-timeline.spec.ts` 覆盖交互内容载荷/
  hex/审计、flow_summary 三态、结构化时间线/窗口/高亮/切换、截断与 summary 回退、
  键盘导航与重置。
- 全量门禁结果以本切片最终验证为准。

**已知限制**

- payload 为触发规则单报文且受 4KB buffer 限制（实测 4095 字节）；Base64 不解码
  不脱敏；旧告警不补采；随 `alerts.raw` 保留 180 天，需关注存储增长。
- `flows` 14 天保留导致旧告警可能无流摘要；时间线每表最新 200 条较早记录被截断
  （当前告警条目也可能被截）；AI 上下文携带 2KB 截断 `payload_printable` 有出网
  隐私影响；`http.hostname`/`dns.query`/`tls.sni` 沿用既有未脱敏口径。详见
  `docs/KNOWN_ISSUES.md` §4.17。

### 主机失陷判定与提醒（2026-12-28）

**背景**

总览与告警处置需要自动识别疑似失陷主机：告警关联的流已实际建立连接（`established`/
`closed`）且至少一端命中资产时，在总览展示去重资产数，并在告警分组行、原始告警行与
详情抽屉给出红色强提醒。流数据仅保留 14 天，判定结果需要独立持久化，避免旧告警随流
过期失去标记。

**主要变化**

- 数据层（`crates/sentinel/migrations/clickhouse/0004_compromised_alerts.sql`、
  `store/clickhouse.rs`、`doctor.rs`）：新增 `compromised_alerts` 表（`ts`/`sensor_id`/
  `alert_id`/`flow_id`/`flow_state`/`src_asset`/`dst_asset`/`detected_at`，`ReplacingMergeTree`
  按 `(sensor_id, ts, alert_id)` 去重，TTL 180 天，`alert_id` bloom filter）；迁移登记为
  0004，`doctor` 期望表清单更新为 11 张（含 `compromised_alerts`）。
- 判定任务（`crates/sentinel/src/compromise/{mod,queries}.rs`）：新模块常驻启动（无配置
  开关），每 60 秒滚动扫描最近 15 分钟；查询 `alerts` × `flows`（同 `sensor_id` +
  `flow_id`，流仅取 `established`/`closed`，流窗口右扩 10 分钟，`flow_id != 0`，至少一端
  资产非空）；首次启动或空表回填最近 14 天（按 1 天分块），重启从 `max(ts)` 起并夹取到
  `now - 14 天`（长期故障的旧游标同样夹取）；去重先查块内已有 `alert_id` 再批量插入；
  候选触到 50,000 上限时按 `(ts, alert_id)` keyset 续页；查询带服务端 `SETTINGS`
  （执行时间/线程/结果行数）与客户端超时；失败只记 warn 且不推进游标。
- 查询与接口（`crates/sentinel/src/api/compromise.rs`、`overview.rs`、`dashboard.rs`、
  `alerts.rs`、`alert_groups.rs`、`stream.rs`、`api/mod.rs`）：
  - `AlertOverview.compromised_hosts` 与 `Workbench.compromised_hosts`（当前窗口；
    工作台叠加全部筛选条件）：成立判定涉及的资产去重数，误报不计；
  - `AlertGroupItem.host_compromised`（当前筛选/窗口内组内存在成立判定告警）；
  - `AlertItem.host_compromised`（列表/详情/关联/导出统一填充；SSE 新告警默认 `false`）；
  - 误报排除沿用 `load_non_open_states` 的 5000 条截断口径；4 个新查询均带服务端
    `max_execution_time`/`max_threads=2`/`max_result_rows=10000`。
- 前端（`web/src/lib/alerts/format.ts`、`OverviewKpi.svelte`、`OverviewSeverity.svelte`、
  `DashboardWorkbench.svelte`、`alerts/+page.svelte`、`AlertDrawer.svelte`、`dashboard/+page.svelte`）：
  - 总览默认视图与带筛选工作台 KPI 网格改为 `wide` 下 5 列，高危告警后新增第 5 张
    「已失陷主机」卡（红色 accent、`formatNumber(compromised_hosts)`、副文案
    「告警关联流已建立 · 资产去重」，窗口内无告警时显示「窗口内无告警」，不可点击）；
    两处加载骨架同步 5 列 5 占位；
  - 告警分组行在签名列增加红色「主机已失陷」徽章（窄屏只在移动摘要显示一枚，避免重复），
    展开后的原始告警行在级别徽章后增加同徽章；详情抽屉顶部新增 `role="alert"` 红色横幅
    「主机已失陷 —— 该告警关联的流已建立（流状态：已建立/已关闭），涉及资产：…」；
  - `web/src/app.css` 的 wide 断点注释同步为五卡描述。
- 契约：`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 增加新字段（无新路由、无 RBAC 变更）。
- 文档：`docs/ARCHITECTURE.md`、`docs/ADMIN.md` §2.13、`docs/USER.md` §2/§3/§8、
  `docs/KNOWN_ISSUES.md` §4.16、`CONTEXT.md` 文末新增章节。

**测试与验证**

- Rust：新增 `crates/sentinel/tests/compromise.rs`（带 ClickHouse、默认 ignore）覆盖
  同一 `flow_id` 有 `new`+`established` 命中、仅 `new`/无流记录/`flow_id=0`/空资产不命中、
  重复扫描与重启 clamp、落库后删流仍标记、误报剔除与恢复、`/overview`、`/dashboard`
  （含筛选）、`/alerts/groups`、`/alerts/{id}`、`/related`、`/export` 与列表字段回读、
  失败不推进游标与恢复；`clickhouse_migrate.rs` 同步 4 个迁移/11 张表。`scripts/ci.sh`
  的 `stage_clickhouse` 纳入 compromise 测试。
- 前端：`web/src/lib/alerts/format.test.ts` 新增徽章/横幅 helper 单测，组件静态契约测试
  （`host-compromise.test.ts`、`layout.test.ts`、`alerts-groups.test.ts`）；fixture 补新字段。
- E2E：更新 `responsive.spec.ts` 为 5 卡网格；新增 `host-compromise.spec.ts` 覆盖总览与
  筛选工作台第 5 张卡、分组行/原始告警行徽章、窄屏单徽章与详情抽屉红色横幅；E2E
  `global-setup` 预写 `compromised_alerts` 行保证断言不依赖后台扫描时序；全量 E2E 通过。

**已知限制**

- 判定是启发式（多数 TCP 告警在流建立后命中），命中面可能较大；不提供手动标记/解除，
  可把误报告警标为 `false_positive` 剔除；误报排除最多 5000 条。
- 流仅保留 14 天：更早的告警不可追溯；首次部署/清空表会回填 14 天；长连接在流窗口
  （15 分钟回看 + 10 分钟余量）后才结束的告警会漏判；服务停机超过 14 天期间的流已过期。
- `flow_id=0` 的行为/协议异常告警永不成立；资产改名/删除后仍按告警上的资产名快照计数；
  SSE 中新到告警的 `host_compromised=false`，刷新后按实际显示。
- 完整边界见 `docs/KNOWN_ISSUES.md` §4.16。

### 告警详情 AI 研判（决策辅助）（2026-12-28）

**背景**

告警详情页需要 AI 决策辅助：对单条告警给出真实入侵/误报/不确定的结构化初步结论，
并支持围绕该告警继续追问。功能默认关闭，由管理员配置 OpenAI 兼容模型服务后按需
使用；结论仅供参考，不自动修改告警处置状态。

**主要变化**

- 后端（`crates/sentinel/src/ai/{mod,client,context,prompt,verdict,store}.rs`、
  `crates/sentinel/src/api/ai.rs`）：
  - 新增四个接口 `/api/v1/alerts/{alert_id}/ai*`：`GET` 读取告警线程（`Read`，
    viewer+）、`POST .../ai/analyze` 同步首次研判、`POST .../ai/messages` SSE 流式
    追问（要求已有 verdict）、`DELETE .../ai` 清空线程（写操作均按 `AlertWrite`，
    analyst/admin）；`sensor_id`/`from`/`to` 按 `GET /alerts/{alert_id}` 同语义校验，
    窗口外/不存在 404 且不发上游请求。
  - OpenAI 兼容客户端 `POST {base_url}/chat/completions`（`base_url` 含 `/v1`），
    请求只含 `model`/`messages`/`max_tokens`/`stream`，不传 `temperature`/
    `response_format`/tool calling；支持非流式结论与 SSE `delta` 追问；Bearer API key；
    不跟随重定向；`ai.timeout_secs` 覆盖整个请求/响应体/流读取；输出字符安全上限
    `max_output_tokens * 8`。
  - 上下文只投影允许字段并包在 `<alert_context>` 数据消息中（`<`/`>`/`&` 转义为
    Unicode 转义防止标签逃逸）；包含告警摘要/五元组/Geo/资产/MITRE/tags/CVE、
    处置状态、关联告警计数与每组 ≤5 样本、近 7 天签名统计、匹配抑制、行为/协议异常
    证据摘要；**不发送原始 EVE、PCAP、时间线、主告警内部 ID 或 `pcap_ref`**。
    字符串/样本截断后整体上限 24 KiB，超限按 `samples` → `evidence.summary` →
    `suppressions` 尾部 → `alert.tags` → `alert.cve` → 告警字段极限收缩裁剪；固定中文
    提示词不可自定义；追问历史最近 ≤10 条/≤20,000 字符。
  - 结论解析提取首个合法 JSON 对象并校验/收敛三档 verdict、置信度 0–100、摘要 ≤1000
    字符、理由 ≤8×500、建议动作 ≤1000、缺失证据 ≤8×500；核心无效返回 `parsed=null`
    并保留原始文本；字段类型错误只丢弃该字段。
  - 并发与生命周期：进程级全局并发 2；同告警串行（重复请求 409，等待全局槽最多
    `ai.timeout_secs`，超时 503 busy）；`AiPermit` 在完成/取消/断开时 RAII 释放；
    清空与在途互斥（在途 409）；`ai.*` 为热生效配置，apply 后无需重启。
  - SQLite 迁移 `crates/sentinel/migrations/sqlite/0010_ai_analysis.sql` 新增
    `alert_ai_messages`（`kind=verdict|question|answer`、`seq` 唯一、`complete`、
    `context_json`/`model`、`actor_id` 外键 `ON DELETE SET NULL` 仅 question 记录；
    当前 SQLite 迁移 `0001`–`0010`、共 21 张业务表）：同一告警共享线程；verdict 同步
    写入，追问流式先插入不完整 answer 再更新完成；上游部分失败保存 `complete=0`，
    无内容失败/空 SSE 删除空 answer，客户端断开取消上游并删除未完成 answer、保留
    question；线程当前无自动清理。
  - 配置（`crates/sentinel/src/config.rs`、`settings.rs`、`api/settings.rs`）：
    `[ai] enabled/base_url/model/timeout_secs/max_output_tokens`，默认关闭；`api_key`
    逻辑键 `ai.api_key` 走 write-only 密钥库（不写 TOML）；`GET /settings`/脱敏导出
    显示 `***` + configured 标记，PATCH 支持 `***` 保持/空串清除；密钥不落日志、审计、
    错误、SQLite 快照或导出；设置页新增「AI 研判」分组与独立 AI API 密钥三态控件。
  - 审计：`alert.ai.analyze`（`model`/`verdict`/`duration_ms`）、`alert.ai.ask`
    （`question_chars`）、`alert.ai.clear`（`deleted`）走既有 best-effort；details
    不含问题/回答/上下文/密钥/原始告警；`AiAuditGuard` 在取消路径写 failure。
- 前端（`web/src/lib/alerts/ai.ts`、`web/src/lib/components/alerts/AlertAiPanel.svelte`、
  `AlertDrawer.svelte`、`web/src/lib/settings/{model,labels,diff}.ts`、`SettingsForm.svelte`）：
  - 告警详情抽屉处置区后新增「AI 研判」：analyst/admin 可点击「AI 研判」查看结构化
    结论（真实入侵/误报/不确定、置信度、摘要、理由、建议动作、缺失证据、模型与时间），
    展开「查看本次发送的上下文」，追问（Enter 发送、Shift+Enter 换行、IME 安全、流式
    回答、未完成标记），「重新研判」和「清空」（二次确认）；展示“仅供辅助，不改变
    处置状态”；模型返回非结构化文本时显示“模型未按结构化格式返回”与原文。
  - 上下文随 verdict 行持久化在 `alert_ai_messages.context_json`：`GET /ai` 的
    `verdict` 为 `message_id/parsed/raw/model/created_at`，`messages` 含 verdict 行
    的 `context_json`；刷新页面/重新打开抽屉后前端按 `message_id`（缺失时回退最新
    verdict 行）从 verdict 消息恢复「查看本次发送的上下文」。
  - `viewer` 只读查看已有结论/对话；管理员未配置时显示“尚未配置 AI 研判，前往设置”
    链接；刷新/跨用户共享 SQLite 线程；`available=false` 时不渲染历史内容（仅 admin
    显示未配置提示，历史数据仍保留在 SQLite）。
  - 设置页配置编辑新增「AI 研判」分组（5 字段 + AI API 密钥只写三态控件）及中文标签/
    帮助/本地 URL 与区间校验/错误翻译；`ai.*` 不计入 `needs_restart`。
- 文档：`docs/ARCHITECTURE.md` §3.8/§4.8/§5.4/§6/§7（含 SQLite 0001–0010 与 21 张
  业务表）、`docs/ADMIN.md` §2.1/§2.2/§2.12/§3/§5/§6.1/§8.2/§8.3、`docs/USER.md`
  §1/§2.3/§2.4/§7、`CONTEXT.md`、`docs/PLAN.md` §7.2、`docs/UPGRADE.md` §7；
  `docs/openapi.json` 与前端 schema 由 OpenAPI 生成流程同步（本次文档切片未手改）。

**测试**

- Rust 新增/更新：`ai/{mod,client,context,prompt,verdict,store}.rs` 单测（并发闸门、
  SSE/JSON 解析、上下文投影/截断/超限裁剪顺序、提示词标签转义/历史裁剪、verdict 校验、
  store 线程/删除/actor SET NULL）；`crates/sentinel/tests/ai_analysis.rs`（未配置
  503、viewer 只读与写 403、研判成功持久化/上下文脱敏与存储一致、上游错误不泄漏密钥
  与响应体、SSE 追问/校验/持久化、上游中途断开保存不完整回答、同告警 409 与全局
  并发 2、清空与最小审计 details、四个端点窗口 404、空 SSE、取消时 guard 写 failure
  审计）；`config.rs`/`settings.rs`/`tests/settings_management.rs`（`ai_*` 补丁/掩码/
  校验/热生效/导出导入/0010 表与索引）；`tests/api_surface.rs`（`ai_*` 字段契约）；
  `backup.rs`（AI key 导出脱敏断言）。
- 前端新增/更新：`web/src/lib/alerts/ai.test.ts`、`web/src/lib/settings/{model,diff}.test.ts`；
  E2E `web/e2e/specs/alert-ai.spec.ts`（viewer 只读、analyst 研判/上下文/追问/清空、
  刷新 GET 恢复 verdict 与持久化上下文、admin 未配置提示与 AI 设置分组）。

**已知限制**

- `related.counts` 为 `/related` 返回组行数（每组上限 200），`truncated=true` 时可能
  小于真实总数；`signature_history` 查询失败时返回 null。
- OpenAI 兼容差异：仅支持 `chat/completions` + `max_tokens`，不传 `temperature`/
  `response_format`/tool calling；仅解析 `choices[0].message.content` 与 SSE
  `delta.content`；`base_url` 路径需自行包含 `/v1`（服务端只校验绝对 URL、禁止
  userinfo/query/fragment，不强制路径）。
- 通过 `reqwest` 读取 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` 环境变量；
  代理可见发送给模型服务的上下文。
- 无每日配额/费用上限；并发 2、超时与 `max_output_tokens` 只是资源保护；每次研判/
  追问都会按上游计费。
- 线程表 `alert_ai_messages` 当前无自动清理/保留上限；重新研判累计上下文快照占用
  SQLite 空间。
- 未做真实 ClickHouse 大数据量下的上下文构建耗时/容量验证；实际测试结果以最终门禁
  记录为准。

### 攻击关系 Sankey 每列 Top 8 + 「其他（合并）」聚合（2026-12-28）

**背景**

告警较多时（24h 约 4000 条）旧实现把按告警数排序的 Top 100 关系全部建图（来源/
目标列各最多 100 个节点），前端在节点总数 >48 时隐藏全部文字标签，桑基图难以
阅读。

**主要变化**

- 后端（`crates/sentinel/src/api/dashboard.rs`、`/api/v1/dashboard` 与
  `/api/v1/overview` 的 `alerts.sankey` 共用）：关系查询上限 `100` → `500`
  （`SANKEY_RELATION_LIMIT`，仍用 +1 行探测 `truncated`）；建图后每列按 links
  汇总流量 `max(incoming, outgoing)` 降序、同值 id 升序取前 8，超出部分合并为
  每列一个节点（`src:__other__` / `type:__other__` / `target:__other__` /
  `group:__other__`，label「其他（合并）」，kind 保持该列），端点替换后相同
  `(source,target)` 累加并过滤 0 值 link；≤8 的列不生成合并节点。每列 ≤9、
  四列 ≤36 个节点，文字标签恢复显示。
- 输出节点按 source → event_type → target → asset_group 列顺序整理，每列内
  保持 id 升序且合成合并节点排在该列最后；被合并真实节点 id 恰等于合成 id 时
  （如资产组名 `__other__`）保留合成节点并继续引用其 link。`SankeyData` /
  `SankeyNode` 文档注释与 `docs/openapi.json`、`web/src/lib/api/schema.ts` 同步。
- 前端（`dashboard/{links,charts,format}.ts`、`DashboardSankey.svelte`）：
  `isOtherSankeyNode` 精确匹配四个合成 id（不使用后缀匹配，真实
  `group:foo:__other__` 等仍可筛选）；合并节点不可点击/不可下钻/不进入资产组
  按钮、tooltip 不显示「点击写入对应筛选」、不设置 `eventType`、使用中性色，
  空 label 统一回落「其他（合并）」；真实事件类型 `other`（中文「其他」）仍
  可点击筛选；截断横幅文案改为 500，并在出现合并节点时提示「每列仅展示流量
  前 8 个节点，其余合并为“其他（合并）”，不可点击筛选」。
- 文档：`CONTEXT.md`（含已知限制）、`docs/USER.md`、`docs/KNOWN_ISSUES.md`、
  `docs/PLAN.md`、`web/DESIGN_OVERVIEW.md`、`web/DESIGN_SCIFI.md`、
  `web/README.md`。

**测试与验证**

- Rust：新增/更新 `api::dashboard` 单测（500/501 截断、>8 合并 Top 8+合并节点、
  恰好 9 节点、全同值按 id tie-break 与输入顺序无关、≤8 列 0 值 link 过滤、
  真实 `group:__other__` 尾部合并、截断+四列合并、节点列顺序与合并节点置末）；
  `cargo test -p sentinel --lib api::` 159 passed；
  `cargo test -p sentinel --test dashboard --test overview --test alerts_filters`
  通过（依赖真实 ClickHouse 的 6 个用例 ignored，未执行）。
- 前端：`charts.test.ts`（合并节点样式/无 eventType/tooltip 无点击提示、真实
  `type:other` 可点击、后缀真实 id 不误判）、`params.test.ts`（四个精确 id 不可
  筛选 + 真实后缀 id 可筛选）、`format.test.ts`（空 label 统一回退与真实 `other`
  中文）；`pnpm -C web test` 89 文件 / 1112 passed，`pnpm -C web check` 0 errors /
  0 warnings；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets
  -- -D warnings`、`bash scripts/openapi-check.sh` 通过。

**已知限制**

- 真实资产组名恰为 `__other__` 等与合成 id 冲突时，该真实组与合成合并节点共用
  一个节点/显示为不可点击的合并节点；即使某列 ≤8 未触发合并（未生成合成节点），
  真实 id 为 `group:__other__` 的节点仍因前端精确 id 判定被视为合并节点（不可
  点击并触发 `hasOther` 说明）；48 节点标签隐藏阈值保留为防御（新上限下真实
  接口数据最多 36 节点）；依赖真实 ClickHouse 的 6 个 ignored 用例未在本轮
  执行；无 `DashboardSankey` 组件/DOM 测试（Vitest 为 node 环境）。

### 协议异常解析器诊断降噪与行为检测误报过滤（2026-12-27）

**背景**

44.160 真实流量暴露两类噪声：协议异常里 `applayer` 的 `parser`/`proto_parser`/
`proto_detect` 诊断在主机对之间刷屏且部分已知表事件 severity 偏高；行为检测中
CDN/泛解析随机子域、每流 1+1 包的扫描重试、同源同端口多目标扩散、单包 SYN 探测
与 TCP SYN+RST 分别造成 DNS 隧道、beacon、new_service/new_asn/new_host 误报。
本次在不新增配置键、不改表/迁移与前端的前提下收紧判定。基于 44.160 08:13 UTC
24h 数据的估算（部署后实测待补，非已验证结果）：protocol_anomaly 约 17,355 条
在按无序 `/16` 网段对 + 至少 6h 聚合后约 2,162 条（约 -87.5%）；behavior 24h
约 dns_tunnel 425、beacon 131、new_service 7、new_asn 7、new_host 噪声 1 条等
将被过滤，172.16.1.151 源侧 SMB 扫描保留。

**主要变化**

- 协议异常（`crates/sentinel/src/anomaly.rs`）：
  - `type=applayer` 且 `layer` 归一化为 `parser`/`proto_parser`/`proto_detect`
    的事件视为解析器诊断：severity 固定 4（覆盖已知表，如
    `APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS` 由 3→4），`tags` 追加
    `解析器诊断`。
  - 去重拆为两个独立有界表：非诊断保持原 flow/五元组/事件键与配置窗口
    `dedupe_window_secs`；诊断去重键为 `sensor_id` + 规范化事件名（剥离可选
    `APPLAYER_` 前缀）+ `type` + `layer` + `app_proto` + `proto` + 无序 IP `/16`
    网段对（IPv4-mapped 还原 IPv4；原生 IPv6 用完整地址不跨主机合并；无 IP 时
    仍用诊断作用域空桶键，不回退旧五元组/流键；仅一侧缺失用单侧网段），不含
    `flow_id`/端口/方向；窗口取 `dedupe_window_secs` 与 21600 秒的较大值，配置
    0 时诊断去重同样禁用。两表各自清理、各自上限 `MAX_DEDUPE_ENTRIES = 50,000`
    条（合计最多 100,000 条），互不阻塞。
  - ignore/类型开关/限速顺序、`alert_id`/身份哈希与 raw 映射不变；聚合命中复用
    `anomaly_deduped_total`，告警与 raw 仅保留窗口内首条（无折叠计数列）。未新增
    配置键，旧显式快照（44.160 v9）自动生效。
- 行为检测（`crates/sentinel/src/behavior/{models,queries,mod,state}.rs`）：
  - beacon：`BEACON_MIN_PACKETS_PER_FLOW = 3`（每流
    `packets_toserver + packets_toclient >= connections * 3`）与
    `BEACON_MAX_SOURCE_DESTINATIONS = 3`（同 `(src_ip, dest_port, proto)` 窗口内
    `uniqExact(dest_ip) <= 3`），SQL 用两个派生表 JOIN 实现并与 `analyze_beacon`
    双口径。二次收紧：`fetch_beacon`/`build_beacon_sql` 复用 `DnsSourceScope` 与
    `dns_source_predicate` 对 `src_ip` 过滤内网地址 + 手工资产网段，`g`/`s` 两个
    派生表都带该谓词，`mod.rs` 在 beacon 或 dns_tunnel 启用时每轮共享加载一次
    scope，`analyze_beacon` 复核 `scope.allows_source`；加载失败或合并区间超过 256
    个时回退仅内网源，外部源（如外部 RDP/SSH 扫描器）的周期连接不再产生 beacon
    告警。非 UDP 协议（TCP 等）要求对端响应：`g` 表增加
    `sum(packets_toclient) AS packets_toclient_sum`，`HAVING` 增加
    `upper(trimBoth(proto)) = 'UDP' OR sum(packets_toclient) >= connections`，
    `analyze_beacon` 复核 `packets_toclient >= connections`；UDP 仍不要求回包。
    三次小修：`g` 派生表保留 `count() AS flow_records`，`connections` 改为
    `if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port))`，连接上下限、
    `total_packets >= connections * 3` 与非 UDP `sum(packets_toclient) >= connections`
    均按真实连接数，UDP 仍按 flow 记录 `count()`，避免同一长连接被 Suricata 流超时
    切成多条 flow 记录时误算成多次连接（现场 3 条 MQTT/OVH 17301 保活长连接误报）。
    SQL 的 `total_packets = sum(packets_toserver) + sum(packets_toclient)`（聚合后相加，
    避免逐行溢出）；证据新增 `packets_toclient`、`total_packets`、
    `source_destinations`（`packets_toclient` 复用既有「下行包数」前端字段展示；
    `total_packets` 与 `source_destinations` 当前前端抽屉不展示，仅 raw/导出可见）。
  - DNS 隧道：香农熵只统计 `normalized.subdomain`（不含 base domain 与点号）；
    组内需 `abnormal_queries > 0`（TXT/NULL/ANY）或失败率 ≥
    `DNS_TUNNEL_MIN_FAILURE_RATIO = 0.25`。
  - 响应证据：`new_service`、`new_asn`（seed/detect）与 `new_host` 目的侧在
    `WHERE` 共用 `RESPONSE_EVIDENCE_SQL`：
    `packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)`；
    TCP SYN+RST（1/1 包）被过滤，`new_host` 源侧不限回包（保留 172.16.1.151
    源侧 SMB 扫描）。
  - `new_asn` 种子查询执行后即使条目为空（如只有未响应探测或 GeoIP 未命中）也写
    `__baseline__` 标记，后续首个有响应的 ASN 仍能告警而不再被吞；`baseline_seed_window`
    行为保留，其它模型空种子逻辑未改。
  - 端口/主机扫描（`models.rs`/`queries.rs`/`mod.rs`/`state.rs`）：新增
    `MAX_SCAN_CANDIDATES_PER_MODEL = 2,000` 与 `SCAN_CANDIDATE_LIMIT = 2,000`
    （共享 `CANDIDATE_LIMIT = 100` 与其它模型不变），`build_scan_sql` 5 个占位符
    顺序、`HAVING` 与 `ORDER BY (ports + hosts) DESC, flows DESC` 不变；新增
    `state::load_active_cooldown_keys` 按轮加载活跃 scan 冷却（公共
    `scan_dedup_key(src_ip, proto)`，语义与 `in_cooldown` 一致），`run_round` 在
    scan 查询/`analyze_scan` 前过滤冷却观测，命中不占候选名额并计入
    `skipped_cooldown`，加载失败 warn 回退空集，发送循环 `in_cooldown` 保留兜底；
    `analyze_scan` 使用 scan 专用上限并按 score 降序、dedup_key 升序确定性排序。
    限制：2,000 为有界上限（现场峰值约 535/min、活跃 scan 冷却最多约 1.4k，总和
    超 2,000 时仍可能截断）；60 秒窗口/300 秒轮次/`max_alerts_per_run`（默认 100，
    最高 200）/deferred 仍是覆盖瓶颈；`skipped_cooldown` 含前置过滤+兜底。
  - 不新增配置键（`[behavior]` 仍 27 项，旧配置/设置快照兼容）；后端/表结构/
    OpenAPI 与前端未改（`web/src/lib/alerts/behavior.ts` 对未知证据键按忽略处理，
    `total_packets`/`source_destinations` 保留在 raw 中；`packets_toclient` 复用
    既有「下行包数」字段展示）。
- 测试适配与新增：`crates/sentinel/tests/protocol_anomaly.rs` 适配解析器诊断
  tags `解析器诊断` 断言并覆盖旧 `layer=smb` 不带诊断标签；`anomaly.rs` 新增 9 个
  单测（severity/tag 边界、/16 聚合 key、事件名前缀归一化、6h 窗口与 0 禁用、
  缺/单侧/无 IP 地址、非诊断五元组与短窗口、独立去重表清理与上限、`layer=parser`
  纳入诊断、ignore/限速顺序）；`models.rs` 新增 5 个、`queries.rs` 新增 4 个单测
  （beacon 二次收紧含 `beacon_requires_scoped_sources_and_tcp_responses` 与
  `beacon_sql_applies_asset_scope_ranges_to_both_tables_and_returns_binds`；三次
  小修新增 ignored 用例 `beacon_tcp_counts_unique_source_ports_not_flow_slices`，
  并调整部分既有正向用例为不同源端口；scan 修复新增
  `scan_analysis_is_not_truncated_at_shared_100_cap`、
  `scan_sql_keeps_five_binds_and_uses_the_scan_specific_limit` 与 `state.rs`
  活跃冷却读取单测）；
  `tests/behavior_detection.rs` 更新契约与 DNS 源范围用例并新增 9 个 ignored
  ClickHouse 用例：`beacon_filters_single_packet_retries_and_scattered_sources`、
  `beacon_source_scope_and_tcp_response_filters`、
  `beacon_tcp_counts_unique_source_ports_not_flow_slices`、
  `scan_cooldown_prefilter_does_not_crowd_out_new_scan_source`、
  `scan_candidates_are_not_truncated_at_100`、
  `discovery_filters_single_packet_probes_but_keeps_real_host_and_service`、
  `new_asn_seed_and_detection_ignore_single_packet_probes`、
  `new_asn_empty_seed_marks_baseline_and_later_responsive_asn_alerts`、
  `response_evidence_requires_protocol_specific_packets`（该文件 ignored 共 21 个）。
- 文档同步：`docs/ADMIN.md` §2.8/§2.11、`docs/ARCHITECTURE.md` §3.2/§6、`docs/KNOWN_ISSUES.md`
  §4.11/§4.14、`docs/USER.md` 告警说明/行为检测/设置说明。

**已知限制**

- 纯 A/NOERROR、无 TXT/NULL/ANY 且失败率 <0.25 的真实 DNS 隧道可能漏检；每流仅
  2 包（1+1）的 UDP 心跳与同源同端口 >3 个目的的真实周期行为会被 beacon 过滤；
  外部失陷主机发起的周期外联不再由 beacon 覆盖（交其它模型/规则），外部源→资产
  的周期扫描也不再产生 beacon；TCP 以外非 UDP 协议同样要求响应，特殊形态可能被
  过滤；资产网段加载失败/超限回退仅内网源时手工资产源的 beacon 暂不告警；同一
  TCP 源端口在窗口内被复用会被少计为 1 条连接，可能漏掉真实信标，`times` 仍收集
  全部 flow 切片，UDP 同源端口周期流仍按 flow 记录计数；单向
  UDP 新服务、无回包外联与只收不回的新主机可能漏检；非 UDP 其它协议（如 SCTP）
  按发起方向 ≥2 包放宽，特殊形态可能被过滤。
- 诊断聚合按事件+无序 `/16` 网段对合并，可能把同网段对不同服务/主机的诊断合并
  为一条告警，且 raw 只保留首条、无后续折叠计数；排障需结合 `/api/v1/sensor` 的
  `anomaly_deduped_total` 与原始 EVE。两个去重表各上限 50,000 条，内存占用随
  流量上升；重启清空。
- 周期信标证据新增 `packets_toclient`、`total_packets`、`source_destinations`，
  其中 `packets_toclient` 复用既有「下行包数」前端字段展示；`total_packets` 与
  `source_destinations` 当前前端证据区不展示，仅 raw/导出可见。
- scan 候选上限 2,000 有界（现场峰值约 535/min、活跃 scan 冷却最多约 1.4k，总和
  超过 2,000 时仍可能截断）；60 秒采样窗口、300 秒轮次、`max_alerts_per_run`
  （默认 100，最高 200）与 deferred 仍是覆盖瓶颈；`skipped_cooldown` 含前置过滤与
  发送循环兜底两部分。

**测试与门禁**

- 开发服务器（ch-dev 隔离配置）实测：`cargo fmt --all -- --check` 通过；
  `cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test
  --workspace` **1069 passed / 0 failed / 55 ignored**（36 个 `test result` 行）；
  `SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test behavior_detection --
  --ignored --test-threads=1` **21 passed**；`protocol_anomaly -- --ignored`
  **1 passed**。ClickHouse 用例使用 `TestDatabaseGuard` 临时库
  `sentinel_behavior_it_*`，跑后已清理无残留，未触碰生产 `sentinel` 库。

### 行为检测单轮告警上限默认值调整为 100（2026-12-28）

- `behavior.max_alerts_per_run` 默认值由 20 提到 100，与 44.160 生效配置对齐；
  示例配置 `config/sentinel.example.toml` 同步；校验范围仍 1..=200，按评分截断与
  `deferred`/冷却语义不变；测试计数不变（`cargo test --workspace` 1069 passed /
  0 failed / 55 ignored，`behavior_detection` ignored 21 passed）。

### 行为检测：DNS 隧道仅检测内网与手工资产源（2026-12-26）

**背景**

DNS 隧道模型此前分析所有 DNS 源的查询；公网 DNS 解析器（公网源 → 223.5.5.5）解析
合法 CDN 长域名时也会进入候选并误报。

**主要变化**

- DNS 隧道源范围改为 `is_internal_ip(src_ip)`（RFC1918/CGNAT/IPv6 ULA/链路本地）
  或 `src_ip` 命中任意手工资产网段（`asset_networks.cidr`，不按 `asset_type` 过滤，
  含公网资产）；目的地址不限（内网源→内网 DNS 转发器与内网源→公网解析器都保留）。
  阈值、证据字段、summary、dedup_key、SID 与冷却语义不变，不新增配置项/迁移/
  OpenAPI 变更。
- `fetch_dns_queries` 的 `WHERE` 在 `GROUP BY`/`LIMIT 20000` 之前下推内网谓词，并把
  每轮从 SQLite 读取的手工资产网段经 `enrich::asset::ipv6_range` 规范化（裸 IP 按
  /32 或 /128、host 位清零、IPv4-mapped IPv6 折叠为 IPv4 网段）后映射到 ClickHouse
  `IPv6` 列表示，重叠/相邻区间先合并，再以 `?` 参数绑定的 `toIPv6(?)` 区间 OR
  条件拼接（不把用户数据字符串拼进 SQL）。合并后超过
  `MAX_DNS_ASSET_RANGES = 256` 个区间时本轮记 warn 并回退为只检查内网源；读取
  `asset_networks` 失败同样只 warn 并按内网源继续，不拖垮其它行为模型。
- `analyze_dns_tunnel` 新增纯结构 `DnsSourceScope`（不查库）在模型入口按相同口径
  过滤源地址，不满足条件的源不产生 finding，与 SQL 侧口径一致。
- 边界：未登记的公网源不再告警（无手工资产时公网源主机不检测）；把公网主机/
  网段登记为手工资产后重新纳入，`0.0.0.0/0` 放开全部 IPv4（mapped）源、`::/0`
  放开全部 IPv6 及 IPv4-mapped 源；资产区间超限或读取失败的轮次可能漏掉公网资产
  源的隧道。
- 测试：`models.rs` 新增 4 个单测（公网源排除/内网源放行；IPv4/IPv6 网段、裸
  IPv4/IPv6 IP 与 IPv4-mapped；空输入/全无效与恶意字符串 CIDR 跳过；`/0`、区间
  合并与 256 上限）；`queries.rs` 新增 3 个 SQL 构造与参数绑定顺序单测（条件位于
  `GROUP BY`/`LIMIT` 之前、无资产时仅内网谓词、CIDR 不直接拼入 SQL、`/0` 与裸 IP
  的绑定文本/数量）；`mod.rs` 新增 2 个回退单测（`asset_networks` 表不存在与合并
  区间超过 256 时回退内网源，以及正常读取资产网段）；`tests/behavior_detection.rs`
  新增 ignored ClickHouse 用例
  `dns_tunnel_source_scope_excludes_public_sources_and_allows_manual_assets`
  （基准域为两标签域，公网源解析器查询不告警、内网源告警、公网手工资产源告警）。
  设置页 help 未描述源范围，前端未改；文档同步 `docs/USER.md`、`docs/ADMIN.md`、
  `docs/ARCHITECTURE.md`、`docs/KNOWN_ISSUES.md`、`config/sentinel.example.toml`、
  `CONTEXT.md`。本机门禁：`cargo fmt --all -- --check`、`cargo clippy --workspace
  --all-targets -- -D warnings` 通过；`cargo test --workspace` **1050 passed / 0
  failed / 46 ignored**；`cargo test -p sentinel --lib behavior` **67 passed**；
  ClickHouse ignored 用例经 SSH 隧道连接 44.160 的 ClickHouse 隔离库实测 **12
  passed / 0 failed**（独立 throwaway 库，跑后已清理、未触碰生产 `sentinel` 库）。

### Suricata AF_PACKET ring-size 与启动超时（2026-12-26）

**背景**

44.160 真实流量排查发现 Suricata `af-packet` 模板缺少 `ring-size`：Suricata 按
`max-pending-packets * 2 / threads` 推导，默认 `max-pending-packets=1024`、8 线程
只有 256 包/线程，配合 1 MiB `block-size` 每 worker 只有一个块，持续流量下约 3.5%
内核丢包；在主机上补 `ring-size: 16384` 后丢包降为 0（8 worker × 26 MiB）。
同时 53.7 万条规则冷启动耗时 877 秒，超过 systemd 默认/额外 drop-in 的
`TimeoutStartSec=300s`，重启会在启动过程中被超时杀掉。

**主要变化**

- `deploy/suricata/suricata-af-packet.yaml.tmpl`：`af-packet` 段在 `buffer-size`
  与 `block-size` 之间新增 `ring-size: 16384`；注释更正为 `buffer-size` 仅设置
  SO_RCVBUF，mmap ring 由 `ring-size`（每线程包数）与 `block-size` 决定，未设置
  `ring-size` 时的默认推导只有 256 包/线程、单个 1 MiB 块会成为丢包瓶颈；16384
  约 26 MiB/worker（~1600B 帧）。AF_XDP 模板没有 `af-packet`/`ring-size` 段，不改。
- `deploy/systemd/suricata.service.d/sentinel.conf`：`[Service]` 下新增
  `TimeoutStartSec=1800` 并注释原因（大规则集冷启动可超 5 分钟，过短会被 systemd
  杀掉导致启动失败与采集中断）。`scripts/verify-package.sh`/`scripts/install.sh`
  与 `scripts/package.sh` 按文件安装/通用 drop-in 结构校验，无需同步修改。
- `crates/sentinel/src/cli.rs`：`rendering_uses_the_capture_settings` 增加
  AF_PACKET 渲染断言（`ring-size: 16384` 与 `buffer-size`/`block-size` 相对顺序、
  `cluster-type: cluster_flow`、`threads` 占位符等）。
- 文档同步：`deploy/suricata/README.md`（ring 作用、默认缺省丢包坑、16384 估算与
  `suricata --dump-config` 核对）、`deploy/systemd/README.md`（`TimeoutStartSec=1800`
  及原因）、`docs/ADMIN.md` §2.5、`docs/ARCHITECTURE.md` §3.1/§3.6、
  `docs/KNOWN_ISSUES.md` §7.5、`CONTEXT.md`。

**测试与门禁**

- 在当前构建/测试机 workspace 实测：`cargo fmt --all -- --check` 通过；`cargo
  clippy --workspace --all-targets -- -D warnings` 通过；`cargo test -p sentinel
  --lib cli` **70 passed / 0 failed / 2 ignored**（700 filtered out，含新增
  `ring-size: 16384` 渲染断言）；`cargo test --workspace` **1041 passed / 0
  failed / 45 ignored**（36 个 `test result` 行，sentinel lib 769 passed / 3
  ignored；新增断言在既有 `cli::tests` 用例内，不新增测试用例数）。
  `bash -n scripts/verify-package.sh scripts/install.sh scripts/package.sh
  scripts/uninstall.sh` 与 `git diff --check` 通过；按
  `scripts/verify-package.sh` 的 drop-in 行规则核对新 `TimeoutStartSec=1800`
  通过。

### 规则重载总超时配置（`rules.reload_timeout_ms`，2026-12-25）

**背景**

线上大规则集（合并后约 53.7 万条）`suricata -T` 耗时十几分钟，运行期规则更新执行
`ruleset-reload-rules` 也可能超过原来的单命令 180 秒上限，导致 sentinel 超时后
自动回滚旧版本。原 `rules.reload_settle_ms` 只覆盖 reload 命令返回后的 stats
轮询，无法放大 reload 命令本身的总等待时间。

**主要变化**

- 新增配置 `rules.reload_timeout_ms`（默认 180000，上限 3600000）：reload 命令
  等待 + `reload_settle_ms` 内 `ruleset-stats` 轮询的总预算；stats 匹配后的
  `ruleset-failed-rules` 读取共用 settle 剩余时间（也受总预算截断）。
  `Config::validate` 拒绝 0 和超过 3600000；`config/sentinel.example.toml` 与
  `RulesConfig::default()` 同步；`rules.check_timeout_ms` 同步新增上限
  `MAX_RULES_CHECK_TIMEOUT_MS = 3600000`，超过报
  `rules.check_timeout_ms: must be at most 3600000`。旧行为是 180 秒单命令超时加之后
  `reload_settle_ms`（默认 5s）的 settle 窗口；普通快 reload 行为不变，贴近
  180 秒的 reload 或显式调大 `reload_settle_ms` 的旧配置会稍严格（settle 受总
  预算剩余截断）。
- `rules.reload_settle_ms` 保留，语义仍是 reload 命令返回后轮询 stats 的 settle
  上限，并受总预算剩余时间约束（`min(now + reload_settle_ms, 总 deadline)`）；
  failed-rules 读取前剩余时间为 0 时显式返回
  `Timeout(command="ruleset-failed-rules")`。
- `CommandSender` 新增 `send_with_timeout`（默认用 `tokio::time::timeout` 包裹
  `send`，`CommandSocket` 覆盖为克隆并 `with_timeout` 以放大 socket 读超时）；
  新增 `reload_rules_with_timeout`（自带外层总超时），`reload_and_inspect` 改为
  `(sender, reload_timeout, settle_timeout, expected)`。`COMMAND_TIMEOUT`（180 秒）
  继续用于其他命令（stats/failed-rules/`verify_current` 等）与 helper 回退默认值，
  注释同步说明。
- 预算与接线：更新成功路径、`rollback_to`、`run_rollback_inner` 的回滚/恢复 reload
  统一传 `rules.reload_timeout_ms` 与 `rules.reload_settle_ms`；
  `run_update` 预算改为 `max(3 小时, 75 分钟 + check_timeout_ms +
  2×reload_timeout_ms + 2 分钟)`（`update_budget()`，含更新内自动回滚
  `rollback_to`，默认仍 3 小时）；`run_rollback` 预算改为
  `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`（`rollback_budget()`，默认仍
  15 分钟）；`run_update_with_budget`/`run_rollback_with_budget` 显式 budget
  语义不变。手动重载 API 的 command socket 路径改用
  `state.config.rules.reload_timeout_ms` 并通过
  `reload_rules_with_timeout` 获得整体 deadline；socket 不可用时的 helper 回退
  仍用 180 秒 `COMMAND_TIMEOUT`。
- 设置：`settings.rs` 将 `rules.reload_timeout_ms` 标为非热更新（needs_restart）；
  不加入 `SettingsPatch`/`SettingsResponse`/设置页表单/OpenAPI（与
  `rules.check_timeout_ms`、`rules.reload_settle_ms` 一致，属于配置文件/TOML
  导入级）。前端仅补 `labels.ts` 中文名与 `rules/format.ts` 错误文案替换。
- 文档：`ADMIN.md`、`ARCHITECTURE.md`、`UPGRADE.md`、`KNOWN_ISSUES.md`、
  `RUNBOOK.md`、`deploy/rules/README.md`、`CONTEXT.md`、`web/README.md` 同步；
  未改部署与既有演练脚本配置（`reload_settle_ms` 继续合法）。

**测试与门禁**

- `crates/sentinel/src/config.rs`：默认值 180000、TOML 解析 1800000、0/3600001
  拒绝、3600000 边界接受、既有 example 一致性测试覆盖新字段。
- `crates/sentinel/src/rules/reload.rs`：适配新签名；新增阻塞 reload 在预算内
  返回 `Timeout`、慢 reload 在预算内成功、慢 reload 后 settle 被总预算截断、
  短 settle 返回 `StatsMismatch`、`CommandSocket` `send_with_timeout` 放大内部
  超时及总预算超时（本文件共 6 个新用例）。
- `crates/sentinel/src/rules/mod.rs`：`rollback_budget` 与新值边界单测、
  `update_budget` 默认/大配置/仍 3 小时单测。
- `crates/sentinel/tests/rules_pipeline.rs`：`FakeSender` 支持 reload 延迟；新增
  更新/回滚大小超时用例与 `rollback_to` 超时定向用例。
- `crates/sentinel/tests/system_control.rs`：手动重载 command socket 使用
  配置的 `reload_timeout_ms` 超时用例。
- `crates/sentinel/src/settings.rs`：`rules.reload_timeout_ms` 非热键断言
  （经 `SettingsRuntime::needs_restart()`）。
- web：Vitest 标签/错误文案断言。
- 结果（当前工作区）：`cargo fmt --all --check`、`cargo clippy --workspace
  --all-targets -- -D warnings` 通过；`cargo test --workspace` **1038 passed / 0
  failed / 45 ignored**；`pnpm -C web lint`、`pnpm -C web exec svelte-check
  --tsconfig ./tsconfig.json`（0 errors / 0 warnings）、`pnpm -C web test`
  **89 个测试文件 / 1109 passed**。ignored 与 E2E 未运行。
### 协议异常默认值收紧：applayer-only 与高噪声事件默认忽略（2026-12-25）

**背景**

Sentinel 44.160 真实镜像流量启用 #47 `protocol_anomaly` 后，applayer-only 场景下
`max_alerts_per_minute=60` 在 8 分钟内被 480 条告警打满（全部 applayer）；Top 子类型
`APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 273 条、`RESPONSE_HEADER_REPETITION`
58 条、`WRONG_DIRECTION_FIRST_DATA` 54 条、
`UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 41 条（Top 4 共 426/480）；decode/stream 已
关闭时约 12.3 万条计入 `anomaly_filtered_total`。用户对误报敏感，本切片只收紧
默认值，不改过滤/映射/去重/限速语义与 `KNOWN_EVENTS` 87 条映射。

**主要变化**

- 新默认值（`AnomalyConfig::default` 与 `config/sentinel.example.toml` 同步；已有
  `sentinel.toml` 中的显式值不受影响，serde 逐字段 default）：`enabled=true`、
  `decode_enabled=false`、`stream_enabled=false`、`applayer_enabled=true`、
  `dedupe_window_secs=300`（维持）、`max_alerts_per_minute=20`（原 60）、
  `ignore_events` 默认 8 项（`DEFAULT_ANOMALY_IGNORE_EVENTS`）：
  `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION`、
  `DETECT_PROTOCOL_ONLY_ONE_DIRECTION`、`RESPONSE_HEADER_REPETITION`、
  `APPLAYER_RESPONSE_HEADER_REPETITION`、`WRONG_DIRECTION_FIRST_DATA`、
  `APPLAYER_WRONG_DIRECTION_FIRST_DATA`、`UNABLE_TO_MATCH_RESPONSE_TO_REQUEST`、
  `APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST`。
- 理由：默认只收 applayer；44.160 实际 raw `anomaly.event` 名为大写带
  `APPLAYER_` 前缀的原名，默认 8 项同时保留不带前缀兼容写法（按 EVE
  `anomaly.event` 匹配，trim + ASCII 大小写不敏感 + 点/下划线归一化，`applayer.`
  前缀不去掉，带与不带前缀互不等价；当前现场 raw 直接命中带前缀条目）。applied
  v7 实测只忽略 `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 与
  `APPLAYER_WRONG_DIRECTION_FIRST_DATA` 两项、`max_alerts_per_minute=15` 时仍约
  14 条/分钟，8 分钟窗口残余 proto_parser 类 `RESPONSE_HEADER_REPETITION` 32、
  `UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 31、`INVALID_GAP` 16 等，因此默认同时
  忽略 Top 4 的带/不带前缀写法。默认 8 项忽略 Top 4 后，残余约为原始非 Top 4 的
  54 条/8 分钟（约 6.7 条/分钟，含 `INVALID_GAP` 等，经 300 秒去重后更低）；默认
  上限 20 留约 3 倍余量，最坏上限从 86,400 条/天降到 28,800 条/天，`15` 为更
  保守的现场调优值（部署 applied v7 实测值）。默认 8 项只忽略 Top 4 高噪声
  低价值的应用层解析/一致性事件；`INVALID_GAP`、
  `APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS`（双向协议不匹配）、
  `APPLAYER_PROTO_DETECTION_FAILED`、`APPLAYER_UNEXPECTED_PROTOCOL`、
  `APPLAYER_NO_TLS_AFTER_STARTTLS` 等解析错误/协议不一致类保留可见
  （`INVALID_GAP` 不在 87 条已知映射表内，走兜底签名，默认 ignore 不命中它）。
  dedupe 300 维持（key 已含 flow/五元组/事件，刷屏主因是子类型种类多而非同键重复，
  延长窗口收益小且在无五元组时可能压掉不同主机的同事件告警）。
- 设置页 help/默认值、E2E 期望值与前端 fixture 同步（解码层/流层默认关闭、每分钟
  上限默认 20、忽略列表默认 8 项）；新增/更新 Rust 单测覆盖默认值、示例配置一致、
  `ignore_events` 原始写法匹配（含真实 raw 大写带 `APPLAYER_` 前缀写法）与
  `INVALID_GAP`/`APPLAYER_INVALID_GAP`/`APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS`
  等解析错误/协议不一致类放行、默认类型开关过滤、默认 20 条/分钟限速（25 条唯一
  applayer 前 20 通过、后 5 限速），设置 API 测试断言 GET 新默认值并保持
  PATCH/apply/needs_restart/export/import 覆盖。
- 文档同步 `ADMIN.md` §2.11、`KNOWN_ISSUES.md` §4.14、`ARCHITECTURE.md`（含顺带
  修正 `unknown` 类型不受三个类型开关过滤、按兜底 SID 9200094 落库的描述）、
  `USER.md`、`web/README.md`、`CONTEXT.md`、`deploy/suricata/README.md`（改为
  “Sentinel 侧默认仅 applayer；decode/stream 开关默认关闭”）；Suricata 模板与
  `replay.yaml` 不改。
- 不触碰：`crates/sentinel/src/anomaly.rs` 过滤/映射/去重/限速语义（仅加测试）、
  `KNOWN_EVENTS` 87 条、其他模块、Suricata 模板与 `replay.yaml`、OpenAPI 契约
  （未改 DTO 注释，`openapi-check.sh` 仍通过）。

**测试与门禁（2026-12-25 本机；rebase 到 `origin/main` 合入 #49 规则重载超时后）**

- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`
  通过；`cargo test --workspace` **1041 passed / 0 failed / 45 ignored**（34 个测试
  二进制 + 2 个 doc-tests 共 36 个 `test result` 行；sentinel lib 769 passed / 3
  ignored；含 #49 的 13 个新测试与本切片新增 3 个 anomaly gate 默认值单测，返工仅
  加强既有单测断言未新增测试函数）。
- `pnpm -C web lint`、`pnpm -C web exec svelte-kit sync`、
  `pnpm -C web exec svelte-check --tsconfig ./tsconfig.json`（0 errors / 0 warnings）
  通过；Vitest **89 个测试文件 / 1109 个用例**通过（含 #49 新增 1 个前端断言）。
- `bash scripts/openapi-check.sh`：`[openapi] contract up to date`。
- 本机无 docker/ClickHouse，未跑 E2E 与 ClickHouse ignored 测试（交 CI）；E2E 期望
  已在 `web/e2e/specs/protocol-anomaly.spec.ts` 更新但未本机执行。

### 行为检测：内网新主机/新服务发现误报修复（2026-12-25）

**背景**

内网发现模型 `new_host`/`new_service` 每轮回看 1 小时窗口内直接聚合内网端点与服务，
未过滤周期基础流量、客户端临时端口、自环、回环/IPv6 链路本地与外部 DNS 回程，
造成网关高位端口、ULA DNS、自环流、单条 DNS 流与外部回程到临时端口等误报。

**主要变化**

- 发现查询在聚合/LIMIT 前应用排除（`discovery_flow_exclusion_sql`）：复用 #41 周期
  基础流量排除（unspecified/链路本地/多播/广播、标准周期基础服务端口、ICMP/ICMPv6
  族、`app_proto=dns`）并追加回环（`127/8`、`::1`，含 IPv4-mapped）、自环
  （canonical 后源等于目的，SQL 用 `flows.src_ip != flows.dest_ip`）、临时目的端口
  （`>= 32768`，`DISCOVERY_EPHEMERAL_PORT_MIN = 32768`）与双侧回环；服务端口须
  `0 < port < 32768` 且非周期服务端口。`new_service` Rust 入口用共享谓词
  `is_discovery_flow_allowed` 复核流级端口/协议/`app_proto`/自环与 64 字节字段上限；
  `new_host` 聚合观测在 Rust 侧只复核内网、地址排除与最小流量阈值。
- 基线与阈值：首次基线轮把窗口内所有有效内网主机与服务写入 seen（含仅 1–2 条有效
  流的新主机，不告警），并写入内部标记 `__baseline__`；空基线也持久化该标记且
  `cleanup` 不清除，避免 `has_seen_kind` 永假导致后续每轮重复播种。基线建立后，
  未见过的内网主机须在**同一回看窗口**内达到 3 条有效流
  （`DISCOVERY_MIN_HOST_FLOWS = 3`）才告警；1–2 条流只在当轮跳过且不写 seen，
  同一回看窗口内后续达阈值仍会告警，跨窗口不累计；基线轮已写入的 1–2 条流主机
  之后达到阈值也不再告警（已见）。
- 服务键与协议合并：`ServiceObservation` 新增 `app_proto`；服务 seen/dedup 键由
  `ip|port|proto` 改为 `ip|port`，同 `(canonical dest_ip, dest_port)` 的 TCP/UDP
  等多行观测合并为一条（`observed_flows` 求和、`first_ts` 取最小、客户端取最早
  观测且并列按规范地址字符串字典序、`proto`/`app_proto` 取流量最大观测且并列依次
  按归一化协议、原始协议、`app_proto` 字典序，结果与输入顺序无关）；每轮用
  `normalize_service_seen_keys` 一次性把旧 `ip|port|proto` 键归一化为 `ip|port`
  基键后做集合查询（`10.0.0.1|80` 不会误匹配 `10.0.0.1|8080|TCP`），旧键不会导致
  已见服务重新告警，命中旧键时补写新基键 seen 行。
- 查询：`queries.rs` 新增回环谓词与发现排除 SQL，`fetch_host_part` 与
  `fetch_service_observations` 在聚合/LIMIT 前应用，主机查询补 `length(proto) <= 64`，
  服务查询 `SELECT` 增加 `argMin(flows.app_proto, ts)`；beacon/mining/new_asn/exfil/
  scan 查询不变。
- 配置与契约：不新增或修改任何 settings（`[behavior]` 仍 27 项）、`docs/openapi.json`
  与 `web/src/lib/api/schema.ts` 无变化；不新增迁移/表。
- 涉及模块：`crates/sentinel/src/behavior/{models,queries,mod,state}.rs`、
  `crates/sentinel/tests/behavior_detection.rs`、`docs/{CHANGELOG,ADMIN,USER,ARCHITECTURE,
  KNOWN_ISSUES}.md`、`CONTEXT.md`、`web/README.md`。

**测试与门禁**

- 单测：`cargo test -p sentinel --lib behavior` **58 passed**（新增模型单测 4、
  发现 SQL 断言 1、`state.rs` 基线标记清理测试 1；覆盖地址/端口/流程排除、协议
  合并与顺序无关、新主机阈值与特例地址、服务噪声过滤/旧 seen 键兼容/前缀不误匹配/
  映射地址归一、基线标记清理后保留）。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`
  通过；`cargo test --workspace` **1025 passed / 0 failed / 45 ignored**（按 34 个
  测试二进制 + 2 个 doc-tests 共 36 个 `test result` 行汇总；与历史文档记录的
  1031/42 差异原因未查，以本次实测为准）。
- 真实 ClickHouse：`SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test
  behavior_detection -- --ignored --test-threads=1` **11 passed / 0 failed**（新增
  `discovery_excludes_infrastructure_ephemeral_and_self_loop_traffic`、
  `discovery_detects_real_new_hosts_and_services_once_with_merged_protocols_and_legacy_keys`
  与 `discovery_empty_seed_marks_baseline_and_host_threshold_uses_current_window`；
  覆盖六类噪声形态、映射自环、链路本地/DHCPv6/ICMP、真实新主机/新服务只报一次、
  TCP+UDP 合并、旧 seen 键兼容、空基线标记与同窗口阈值）。
- 最终全量门禁（2026-12-25，20.99，flock 串行，`CARGO_BUILD_JOBS=2`，
  `SENTINEL_TEST_CLICKHOUSE=1 ... bash scripts/ci.sh rust web openapi replay
  clickhouse e2e geoip embed` 后在同一把锁内跑
  `cargo test -p sentinel --test behavior_detection -- --ignored --test-threads=1`，
  退出码 0，`[ci] all requested stages passed`）：rust fmt/clippy 通过、
  `cargo test --workspace` **1025 passed / 0 failed / 45 ignored**；web
  `pnpm install --frozen-lockfile`/eslint/`svelte-kit sync`/`svelte-check`
  （0 errors / 0 warnings）通过、Vitest **89 个测试文件 / 1108 个用例**全部通过；
  openapi `contract up to date`；replay `[replay-smoke] OK alerts=4 errors=3
  anomaly=2 anomaly8=3`；clickhouse `clickhouse_migrate` **7 passed**、`overview`
  **1 passed**、`watchlist_clickhouse` **3 passed**、`protocol_anomaly` **1 passed**；
  e2e **30 个 spec 文件 / 145 passed**（约 5.0 分钟，0 failed）；geoip 阶段按 CI
  默认 skip（未提供 mmdb 环境变量）；embed WebUI 构建、release 构建（约 3m25s）与
  嵌入校验通过；`behavior_detection --ignored --test-threads=1` **11 passed /
  0 failed**。

**已知限制**

- 运行在 `32768` 及以上高位端口的真实新服务不告警；同一回看窗口内只有 1–2 条有效
  流的新主机不告警（跨窗口不累计）；基线轮已写入的 1–2 条流主机之后达到阈值也
  不告警；回环、链路本地、组播/广播与自环流量不作为发现依据。
- 旧 `ip|port|proto` seen 行保留到 180 天清理周期，仅在判断时归一化兼容；命中旧
  键时会补写新的 `ip|port` seen 行。

### 未知威胁基线检测（2026-12-25）

**主要变化**

- 行为检测引擎新增 5 个未知威胁基线模型与对应固定签名（行为检测签名由 6 个扩为
  11 个，SID 9100001–9100011）：
  - `new_domain` /「新增域名」/ SID 9100007 / `event_type = behavior_new_domain` /
    签名「行为检测：新增域名」。
  - `new_asn` /「新增 ASN」/ SID 9100008 / `event_type = behavior_new_asn` /
    签名「行为检测：新增外联 ASN」。
  - `new_fingerprint` /「新增指纹」/ SID 9100009 / `event_type =
    behavior_new_fingerprint` / 签名「行为检测：新增 TLS 指纹」。
  - `self_signed` /「自签证书」/ SID 9100010 / `event_type = behavior_self_signed` /
    签名「行为检测：自签证书」。
  - `exfil` /「异常外传」/ SID 9100011 / `event_type = behavior_exfil` /
    签名「行为检测：长连接大流量外传」。
  - 原有 4 类模型（beacon/dns_tunnel/mining/discovery_scan 下 new_host/new_service/
    scan）语义与阈值不变，告警 `event_type` 仍为 `behavior`；行为告警共 6 种事件
    类型（`behavior` + 5 个新值），`rule_source="behavior"`、`category="行为检测"`、
    `action="allowed"`、`flow_id=0`，固定 SID 9100001–9100011。
- 新增 9 项配置（`[behavior]`，共 27 项，全部需要重启，`hot=false`）：
  - `new_domain_enabled`/`new_asn_enabled`/`new_fingerprint_enabled`/
    `self_signed_enabled`/`exfil_enabled` 均默认 `true`；
  - `exfil_min_duration_secs` 默认 `1800`（60..=86400）；
  - `exfil_min_bytes` 默认 `104857600`（100 MiB，1048576..=10737418240）；
  - `exfil_min_ratio` 默认 `0.8`（0.5..=1.0）；
  - `baseline_seed_window_secs` 默认 `86400`（3600..=604800，且必须 >= `lookback_secs`）。
- 状态与基线：复用 SQLite `behavior_seen`（新增 kind `domain`、`asn`、`fingerprint`），
  不新增 SQLite/ClickHouse 迁移、表或物化视图（SQLite 9 个迁移/20 张业务表、
  ClickHouse 3 个迁移/10 张表均不变）。`behavior_seen` 保留 180 天、冷却表保留
  30 天，现有清理对全部 kind 生效。
- 冷启动与检测：三个基线 kind 首次检测时用 `baseline_seed_window_secs`（默认
  24h）窗口静默播种（不产生告警）；空结果不写基线、下一轮按 `interval_secs`
  （默认 300s）继续尝试；之后每轮用 `lookback_secs`（默认 1h）检测未见过的键，
  已见键刷新 `last_seen_at`，新键仅在告警成功投递后写入 seen。种子查询超时取
  `query_timeout_ms * 3` 并封顶 60,000ms（默认 10s → 30s；SQL `max_execution_time`
  按秒向上取整、客户端 `tokio` 按毫秒计时，非整秒时客户端略先超时，属安全方向），
  其余查询仍用 `query_timeout_ms`；种子查询失败按模型独立记 warn，下一轮按
  `interval_secs` 重试（无额外退避状态/无新表）；种子写入在单事务内按每批 150 行
  多行 upsert（幂等，保留首次发现时间；同批重复 key 按首次 `first_seen_at`、最后
  一次 `last_seen_at`/`observed_count` 合并，对齐旧逐条 upsert）。候选/查询有界：种子域名 20,000、ASN 目的 IP
  5,000、指纹 5,000；检测域名 5,000、ASN 目的 IP 2,000、指纹 2,000、自签证书
  分组 1,000、外传 100 条流；查询按连接数/查询数（外传按 `bytes_toserver`）
  降序取 top-N，窗口候选超过上限时低频键可能漏检，种子被截断时未播种的旧键
  之后可能被当作新键告警；每模型 finding 仍截断 100；单轮总告警上限沿用
  `max_alerts_per_run=20`；冷却沿用 `cooldown_secs=6h`；单轮同
  `(model, dedup_key)` 去重。
- 边界与安全：自签查询 WHERE 要求 `subject`/`issuer` ≤512，超长 subject/issuer
  行直接不进入自签候选（不参与自签判定，也不计入自签连接数）；新增指纹/自签查询
  对 `sni` ≤255、`tls_version` ≤64、`ja3`/`ja4`/`fingerprint` ≤128 的超长值视为
  缺失但连接计数保留；`normalize_new_domain` 拒绝控制字符、按字符数 ≤253；日志中
  截断后的 key 做转义。`new_domain`/`new_asn`/`new_fingerprint`/`self_signed`
  的 `hosts` 来自有界客户端采样（每组最多 64，多目的地合并取最大值），实际主机数
  可能更多，是下界；状态层 >1000 键查询改为分块加载全部候选（不再截断）。
- 过滤与触发规则：
  - `new_domain`：仅内网源 DNS 查询；域名小写/去尾点/拒绝控制字符/按字符数
    ≤253，排除空、单标签、`.arpa/.local/.lan/.internal/.home.arpa/.localhost/
    .invalid/.test`、`localhost` 与 PTR 查询；证据
    `domain/queries/hosts/sample_hosts/first_seen`。
  - `new_asn`：内网源→外网目的 `flows`，排除周期基础流量噪声；按 `dest_ip` 聚合
    后查离线 GeoIP ASN（未配置 GeoIP 或 `asn=0` 静默跳过，不告警）；同 ASN 多目的
    地合并；key `asn:<n>`；证据 `asn/org/country/connections/hosts/destinations/
    sample_hosts/sample_destinations/first_seen`。
  - `new_fingerprint`：内网→外网 TLS；`ja4` 优先否则 `ja3`（`ja4:<hash>` /
    `ja3:<hash>`，小写）；两者皆空跳过；证据 `fingerprint_kind/fingerprint/ja3/
    ja4/sni/connections/hosts/destinations（总目的地址数）/sample_hosts/
    sample_destinations（最多 3 个）/first_seen`，评分与摘要使用总目的地址数。
  - `self_signed`：内网→外网 TLS，subject/issuer 非空，DN 归一化启发式比较（小写、
    逗号拆分、压缩空白、去空项、排序；非密码学验证）；证据 `subject/issuer/sni/
    fingerprint/tls_version/not_before/not_after/validity_days/connections/hosts/
    sample_hosts/sample_destinations/first_seen`；dedup 指纹非空且 ≤128 字节时为
    `cert:<fingerprint>`，指纹为空或超过 128 字节时回退 `cert:dn:<归一化 DN>`；
    非基线直接检测；评分 72–84（严重级别 3）。
  - `exfil`：内网源→外网目的 `flows`，排除周期基础流量噪声；三项同时满足：
    `duration_secs >= exfil_min_duration_secs`、`bytes_toserver >= exfil_min_bytes`、
    出站占比 `bytes_toserver/(bytes_toserver+bytes_toclient) >= exfil_min_ratio`；
    `flow_start/flow_end` 有效且时长 >0；证据 `duration_secs/bytes_toserver/
    bytes_toclient/outbound_ratio/packets_toserver/packets_toclient/proto/app_proto/
    reasons`（含 `long_connection`、`large_outbound`）/`flow_start/flow_end`；
    dedup 五元组 `"{src}>{dest}:{dest_port}/{proto}"`；非基线直接检测；评分 70–90。
  - 原有告警证据/raw/32 KiB 降级/降噪/内网判断/查询超时沿用现有实现。
- 前端：事件类型中文标签新增「新增域名」「新增 ASN」「新增指纹」「自签证书」
  「异常外传」（`EVENT_TYPE_LABELS`），模型标签新增 5 个；行为证据区新增中文
  标签（ASN、组织、国家/地区、目的地址数、示例目的地址、指纹类型、指纹、JA3、
  JA4、SNI、证书主题、证书颁发者、TLS 版本、生效时间、过期时间、证书有效期
  （N 天）、出站占比、上行包数、下行包数、应用协议、流开始时间、流结束时间），
  `reasons` 翻译 `long_connection`→「长连接」、`large_outbound`→「大流量外传」；
  设置页 9 个新字段带中文标签/说明，跨字段校验播种窗口 ≥ 回溯窗口；新事件类型在
  仪表盘配色走现有 hash 回退（未改 10 色色板）。

**涉及模块**

- 后端：`crates/sentinel/src/behavior/{mod,models,queries,state}.rs`、
  `crates/sentinel/src/config.rs`、`crates/sentinel/src/settings.rs`、
  `crates/sentinel/src/api/settings.rs`、`crates/sentinel/src/labels.rs`、
  `config/sentinel.example.toml`。
- 前端：`web/src/lib/alerts/{behavior,format}.ts`、
  `web/src/lib/settings/{labels,model}.ts`、`docs/openapi.json`、
  `web/src/lib/api/schema.ts`。
- 测试：`crates/sentinel/tests/{behavior_detection,settings_management,api_surface}.rs`、
  `web/src/lib/alerts/{behavior,format}.test.ts`、
  `web/src/lib/settings/{model,format}.test.ts`、
  `web/e2e/specs/{behavior-detection,settings-form-layout}.spec.ts`。
- 文档：`docs/USER.md`、`docs/ADMIN.md`、`docs/ARCHITECTURE.md`、`docs/PLAN.md`、
  `docs/KNOWN_ISSUES.md`、`CONTEXT.md`、`web/README.md`。

**测试与门禁**

- `cargo test --workspace`：**980 passed / 0 failed / 41 ignored**；
  `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`
  通过。
- `SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test behavior_detection --
  --ignored`：**8 passed**（原 6 + 新 2；隔离库，新增覆盖超长 SNI/tls_version、
  >3 个目的地址、仅 JA3、空种子重试/GeoIP 缺失等边界）；状态层/模型单测覆盖
  >1000 键分块查询不截断、种子批量写入幂等与同批重复 key 合并、seed_timeout
  边界无 panic、超长指纹回退 DN、域名控制字符拒绝与日志 key 截断转义。
- 前端：`pnpm -C web lint`、`pnpm -C web check`（0 errors / 0 warnings）通过；
  Vitest **87 个测试文件 / 1081 个用例**全部通过；`bash scripts/openapi-check.sh`
  通过（contract up to date）。
- 最终全量门禁（隔离目录，flock 串行）：
  - rust：fmt/clippy 通过；`cargo test --workspace` **980 passed / 0 failed / 41
    ignored**。
  - web：`pnpm -C web lint` 通过、`svelte-check` 0 errors / 0 warnings；Vitest
    **87 个测试文件 / 1081 个用例**全部通过。
  - openapi：`scripts/openapi-check.sh` 通过（contract up to date）；replay 通过
    （`alerts=4 errors=3`）。
  - clickhouse：`behavior_detection --ignored --test-threads=1` **8 passed / 0
    failed**；`watchlist_clickhouse` ignored **3 passed**、`overview` ignored
    **1 passed**；`clickhouse_migrate` 在默认并行下两次触发既有测试
    `a_cancelled_migration_releases_the_lock` 的时序 flake（`a cancelled migration
    left the lock stuck: Err(Elapsed(()))`；该文件本次未改，单用例复跑 4.46s 通过、
    全文件 `--test-threads=1` **7 passed**）。
  - e2e：全量 Playwright **29 个 spec 文件 / 140 个用例，140 passed / 0 failed**
    （约 4.4 分钟，含新增 `behavior-detection.spec.ts` 4 个与
    `settings-form-layout.spec.ts` 2 个）。
  - embed：WebUI 构建、`cargo build --release -p sentinel` 与嵌入断言通过。
  - 未运行：geoip（未提供 mmdb 环境变量，按 CI 默认 skip）；supply-chain 非默认
    阶段未运行。
- 文档表计数与迁移未变；没有新增依赖。

**已知限制**

- 冷启动种子窗口受原始表保留期（`flows` 14 天、`dns`/`tls` 90 天）与种子/检测
  LIMIT 截断影响（种子/检测上限：域名 20,000/5,000、ASN 5,000/2,000、指纹
  5,000/2,000、自签证书分组 1,000、外传 100 条流；按活跃度降序取 top-N），基线
  可能不完整，旧值可能被当作新值；种子查询失败下一轮按 `interval_secs`（默认
  300 秒）重试；`behavior_seen` 180 天淘汰后旧值可能再次告警；主机数 `hosts` 为
  有界客户端采样下界。
- 新增 ASN 依赖已配置的离线 GeoIP，未配置或未命中时静默跳过；自签证书仅做
  subject/issuer 文本启发式比较，不验证证书链或签名，可能漏报/误判；异常外传
  只针对已结束的流记录，无法发现进行中的长连接，且受 `flows` 14 天保留期限制。
- 新事件类型在颜色映射走 hash 回退，可能与其他事件类型同色；全量 E2E/embed
  已由最终门禁验证（29 个 spec / 140 passed，embed 通过）；geoip 未运行（无 mmdb
  环境变量，按 CI 默认 skip），supply-chain 非默认阶段未运行。详见
  `docs/KNOWN_ISSUES.md` §4.11。

### 协议异常告警接入（2026-12-25）

**主要变化**

- 新增协议异常告警：Suricata EVE `anomaly` 事件（`decode`/`stream`/`applayer`/
  `unknown`）映射为 `alerts` 表中的 `event_type = "protocol_anomaly"`（界面
  「协议异常」）、`rule_source = "protocol_anomaly"`（界面「协议异常检测」）、
  `action = "allowed"` 的告警；不新增 ClickHouse 表或 SQLite 迁移，仍写入既有
  `alerts` 表。`EventType` 枚举新增 `ProtocolAnomaly`（共 12 个枚举值含 `other`）；
  `crates/sentinel-eve` 的 `Anomaly` 扩展字段 `type`/`event`/`layer`/`app_proto`/
  `code`/`description`，兼容旧版大写事件名与 Suricata 8 点分小写名；新增
  `fixtures/eve/anomaly-suricata8.jsonl`。
- 签名与严重级别：固定 SID 区间 `9200001..=9200099`（行为检测为
  `9100001..=9100011`），87 条已知事件中文映射 + 4 个兜底 SID
  `9200091..=9200094`（解码/流/应用层/未知）；签名 `协议异常：<中文短语>`，未知
  事件按类型生成 `协议异常：解码未归类事件（…）`/`协议异常：流未归类事件（…）`/
  `协议异常：应用层解析异常（…）`（`parser`/`proto_parser`）/`协议异常：应用层
  未归类事件（…）`/`协议异常：未知异常事件（…）`（事件名清洗并截断 80 字符），
  只有 `code` 时为 `协议异常：未知异常代码 <code>`；`category` 为
  `协议异常（解码层/流层/应用层/未知层）`，`tags = ["协议异常", 解码/流/应用层/未知]`，
  `raw` 保留原始 EVE 整行；`signature_zh` 内置区间回退（不写 SQLite 种子）；severity
  只用 3（中）或 4（低）：解码/流=3，应用层 `parser`/`proto_parser`=3，
  `proto_detect`/其它/未知=4，已知表协议识别类事件为 4；1/2 保留给高危。缺省五元组
  的包级异常保存为 `flow_id=0`、全零地址、端口 0、空协议；界面把未指定地址统一
  显示为「—」（不再显示 `::`/`:::0`，单侧未指定只在该侧显示「—」，两侧均未指定
  时端点整体单个「—」），协议为空显示「—」，Geo 对未指定地址显示「—」/无可用
  地理信息且不渲染 IP 画像链接。`/related` 对未指定地址跳过对应侧 `same_src`/
  `same_dst`，空 `proto` 或两侧均未指定跳过 `same_five_tuple`，零元组异常不会互相
  串联；真实 IP 的 `flow_id=0` 行为告警仍可同源/同目的关联。空 `proto` 的零元组分组支持
  `/groups/events` 展开、分页游标与 `/groups/state` 整组处置（前端显式携带
  `proto=`）。
- 配置与设置页：新增 `[anomaly]` 7 项——`enabled`、`decode_enabled`、
  `stream_enabled`、`applayer_enabled`（默认 true）、`ignore_events`（默认 `[]`，
  逗号/空格分隔，最多 256 项、单项 ≤128 字符，大小写不敏感匹配原始/归一化事件名）、
  `dedupe_window_secs`（默认 300，0..86400，0 关闭）、`max_alerts_per_minute`
  （默认 60，0..100000，0 不限）；全部需重启生效（`needs_restart`，不热更新）。
  设置页新增「协议异常」分组（7 字段，均带重启提示），设置 API 新增
  `anomaly_*` 7 字段，`config/sentinel.example.toml` 已带注释示例。
- 实时链路与降噪：consumer 对 `Event::Anomaly` 经纯 Rust `AnomalyGate`（位于
  accept 循环外，重连保留状态）顺序过滤：总开关 → 类型开关（未知类型不受三开关
  过滤）→ `ignore_events` → 固定窗口去重（默认 300s；key 优先 `flow_id`，否则
  五元组，否则事件身份；内存上限 50,000 条，过期清理+最旧淘汰，重启清空）→ 60 秒
  固定窗口限速（默认 60 条/分钟，0 不限；被限速事件不写去重表）。通过后
  `enrich_pair` 富化资产/GeoIP（`rule_source` 强制 `protocol_anomaly`）→
  `ingest::map_event_with` 映射为 `TableRow::Alert` → `try_send`（队列满丢弃并计数，
  不阻塞规则告警）；被过滤/去重/限速/丢弃不合并计数。`alert_id` 由事件身份哈希 +
  `sensor_id` + 签名 ID + 原始时间戳生成，重放时间平移稳定。
- Telemetry/API：`GET /api/v1/sensor` 的 `ingest` 块新增 5 个计数
  `anomaly_alerts_total`、`anomaly_filtered_total`、`anomaly_deduped_total`、
  `anomaly_rate_limited_total`、`anomaly_pressure_dropped_total`；`alerts_total`
  也计入协议异常告警（含压力丢弃）。
- Replay：`sentinel pcap replay`（EVE/Suricata 模式）把 anomaly 事件写入 `alerts`，
  不套实时 gate/过滤/去重/限速，保留全部输入 anomaly（2026-12-30 注：
  `feat/self-alert-filter` 接入内置自身告警过滤后，本机源且非 `to_server` 的 anomaly
  会在 CLI Sink 写入前丢弃，实际入库为未被过滤的 anomaly；摘要仍按解析事件计数）；
  `--mode suricata` 使用的
  内嵌配置 `crates/sentinel/assets/replay.yaml` 也显式开启 `anomaly` 的 `decode`/
  `stream`/`applayer` 三类（与在线模板一致）。摘要行新增 `anomaly=<n>`，
  `skipped` 仅统计 `stats` + `unknown`（`alerts=` 仍只计 `alert` 事件）；
  `scripts/replay-smoke.sh` 增加 `fixtures/eve/anomaly.jsonl` 与
  `fixtures/eve/anomaly-suricata8.jsonl` 的 dry-run 断言；`scripts/ci.sh`
  ClickHouse 阶段纳入 `protocol_anomaly` ignored 集成测试。
- 前端：告警列表事件类型新增「协议异常」，来源徽标新增「协议异常检测」（中性
  文案、不显示上游品牌），`event_type` 筛选 datalist 自动包含新类型；新增未指定
  地址 helper 与端点格式化（`::`/`0.0.0.0`/`::ffff:0.0.0.0`/全零 IPv6/空串统一
  显示「—」，两侧均未指定时端点整体单个「—」），用于分组行、原始告警行与抽屉；
  `AlertDrawer` 对 `rule_source=protocol_anomaly` 自动加载 `/raw`（`needsRawEvidence`
  共享判断），在「基本信息」与「地理信息」之间展示「协议异常证据」区块：异常
  类型缺失显示「未知」、事件标识缺失显示「—」、触发层级/应用协议/错误码/描述
  缺失时省略；层级/事件标识/应用协议/描述超过 256 字符截断并追加「…」（错误码
  不截断，完整内容在原始告警记录查看）；清洗控制/双向控制字符与品牌变体；无数据
  空态、失败可重试，原始告警记录仍可查看并含 `anomaly` 字段。设置页 7 字段与
  忽略列表索引键（如 `anomaly.ignore_events[0]`）中文标签/校验错误中文化补齐；
  协议异常空 `proto` 组键的展开、分页与组处置请求显式保留 `proto=`。
- Suricata 配置：`deploy/suricata/suricata-af-packet.yaml.tmpl` 与
  `suricata-af-xdp.yaml.tmpl` 把 `- anomaly` 改为显式 `enabled: yes` + `types:
  decode/stream/applayer: yes`（Suricata 8 默认只在 `applayer` 开启 anomaly，裸
  `- anomaly` 不输出 decode/stream）；`deploy/suricata/README.md` 同步说明；本切片
  未改生产主机配置，部署会话按模板/`sentinel capture render` 同步并用
  `suricata --dump-config` 核对。
- 文档：同步 `docs/USER.md`（§2.1/§2.3/§7）、`docs/ADMIN.md`（§2.1/§2.2 与新增
  §2.11）、`docs/ARCHITECTURE.md`（§3.1/§3.2/§3.4/§3.5/§3.6/§3.7/§4.1/§6）、
  `docs/KNOWN_ISSUES.md`（新增 §4.14 与色板说明）、`CONTEXT.md` 本切片记录、
  `web/README.md`。

**涉及模块**

- 后端：`crates/sentinel/src/anomaly.rs`（新增，映射/签名表/`AnomalyGate`/纯函数
  单测）、`crates/sentinel/src/consumer.rs`、`crates/sentinel/src/ingest.rs`、
  `crates/sentinel/src/labels.rs`、`crates/sentinel/src/config.rs`、
  `crates/sentinel/src/settings.rs`、`crates/sentinel/src/telemetry.rs`、
  `crates/sentinel/src/replay.rs`、`crates/sentinel/assets/replay.yaml`、
  `crates/sentinel/src/enrich/mod.rs`、`crates/sentinel/src/api/{alerts,alert_groups,
  settings,system}.rs`、`crates/sentinel/src/lib.rs`。
- EVE 解析：`crates/sentinel-eve/src/model.rs`、`crates/sentinel-eve/src/classify.rs`
  （`EventType::ProtocolAnomaly`）、`crates/sentinel-eve/tests/fixtures.rs`。
- 配置/部署/脚本：`config/sentinel.example.toml`、
  `deploy/suricata/{suricata-af-packet,suricata-af-xdp}.yaml.tmpl`、
  `deploy/suricata/README.md`、`scripts/ci.sh`、`scripts/replay-smoke.sh`、
  `fixtures/eve/anomaly-suricata8.jsonl`。
- 前端：`web/src/lib/alerts/anomaly.ts`（新增解析/截断/去品牌/证据加载判断）、
  `web/src/lib/alerts/{format,group}.ts`（未指定地址 helper/端点格式化/空 proto
  组键）、`web/src/lib/api/client.ts`（保留显式空 `proto`）、
  `web/src/lib/rules/format.ts`、`web/src/lib/components/alerts/AlertDrawer.svelte`、
  `web/src/routes/alerts/+page.svelte`、`web/src/lib/settings/{model,labels}.ts`、
  `web/src/lib/components/settings/SettingsForm.svelte`。
- 测试：`crates/sentinel/tests/protocol_anomaly.rs`（新增）、
  `crates/sentinel/tests/{alert_groups,api_surface,settings_management}.rs`、
  `sentinel` 单元测试（config/settings/telemetry/anomaly/consumer/ingest/labels/
  replay）、`crates/sentinel-eve/tests/fixtures.rs`、
  `web/src/lib/alerts/anomaly.test.ts`（新增）、
  `web/src/lib/components/alerts/anomaly-evidence.test.ts`（新增）、
  前端 `format/group/requests/api/settings/rules/pending/behavior-evidence`
  相关单测与 `web/e2e/specs/protocol-anomaly.spec.ts`（新增），以及
  `no-upstream-names.spec.ts`/`settings-form-layout.spec.ts` 的协议异常分组覆盖。

**测试与门禁**

- 新增/更新的测试：Rust 单元测试（`anomaly.rs` 映射/归一化/severity/`alert_id`
  稳定性/字段上限截断/清洗/ignore 预计算/`AnomalyGate` 各开关/去重/限速/上限淘汰、
  `config` 校验与默认值、`settings` patch/校验/`needs_restart`、`telemetry` 计数、
  `consumer` 队列满压力丢弃、`ingest` 映射、`labels` 中文回退、`replay` 摘要与
  dry-run 统计）、`crates/sentinel-eve/tests/fixtures.rs` 新旧 fixture 解析、集成
  测试 `tests/protocol_anomaly.rs`（fixture 映射/回归/事件类型与标签；ignored
  端到端覆盖 ClickHouse 写入/列表/详情/`/raw`/组查询）、`tests/alert_groups.rs`
  （空 `proto` 组键校验/游标/组处置）、`tests/api_surface.rs`（settings 7 字段
  契约）、`tests/settings_management.rs`（anomaly patch/校验/apply
  `needs_restart`/导出导入）；前端 `anomaly.test.ts`（含 256 字符截断不截断错误码）、
  `anomaly-evidence.test.ts`、`format/group/requests/rules/format/api/settings/
  pending/behavior-evidence` 相关单测、`web/e2e/specs/protocol-anomaly.spec.ts`
  （组列表类型/来源/级别、事件类型筛选与 datalist、抽屉证据区及原始记录、无五元组
  占位与稀疏证据、设置页 7 字段与重启提示、去痕扫描）；`no-upstream-names.spec.ts`
  与 `settings-form-layout.spec.ts` 增加协议异常分组覆盖。
- 门禁项与最终结果（rebase 到 `origin/main` `b57eb89`（含未知威胁基线 #46）后，隔离 ClickHouse、flock 串行；命令 `SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=... CARGO_BUILD_JOBS=2 bash scripts/ci.sh rust web openapi replay clickhouse e2e embed`，`[ci] all requested stages passed`）：
  - rust：`cargo fmt --all -- --check` 通过；`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace` 40 suites，**1031 passed / 0 failed / 42 ignored**（sentinel lib 753 tests）。
  - web：eslint 通过、`svelte-kit sync` 通过、svelte-check 0 errors / 0 warnings；Vitest **89 个测试文件 / 1108 passed**。
  - openapi：`[openapi] contract up to date`（`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已按 rebase 后契约重新生成）。
  - replay：`[replay-smoke] OK alerts=4 errors=3 anomaly=2 anomaly8=3`（4 个 dry-run fixture 断言）。
  - clickhouse（隔离 `sentinel_*` 库）：`clickhouse_migrate` 7 passed、`overview` 1 passed、`watchlist_clickhouse` 3 passed、`protocol_anomaly` 1 passed；另有 `alert_groups --ignored` 3 passed、`alerts_filters --ignored` 4 passed。
  - e2e：Playwright **30 spec 文件 / 145 passed**（约 5.5 分钟，含基线 #46 spec 与 `protocol-anomaly.spec.ts`；0 failed；测试 serve/隔离库/目录已清理）。
  - embed：WebUI 构建 + `cargo build --release -p sentinel`（release 编译约 3m18s）+ 嵌入资源校验通过。
- 门禁期间测试基础设施修复（诚实说明）：① 既有 `clickhouse_migrate::a_cancelled_migration_releases_the_lock` 在共享机高负载（与其他会话排队）下两次触发 15s 重试上限 flake，按该用例 2s 宽限 + 最多 10s 重试窗口的现实把等待上限放宽到 30s，取消后锁最终释放的断言保留，之后全量通过；② `alerts_filters --ignored` 既有用例对详情/关联的 `triage_status` 断言与现有 API 契约不一致（详情会带 `triage_status`、列表才有 `alert_count`），按现有契约改为断言 acknowledged/非空 triage 状态并保留 `alert_count` 断言，4 passed。
- rebase 保留 main #46 未知威胁基线记录/计数（行为检测 27 项设置、11 个签名等）与本分支协议异常记录/计数；行为检测 SID 区间按当前代码 `9100001..=9100011`。

**已知限制**

- 无五元组的 decode/stream 包级异常按 `flow_id=0`、全零地址、端口 0、空协议保存
  （界面地址/协议显示「—」、不显示 `::`/`:::0`、不渲染 IP 画像链接），不进入同流
  关联/时间线/PCAP 取证，零元组不通过同源/同目标/同五元组关联互相串联（真实 IP 的
  `flow_id=0` 行为告警仍可同源/同目的关联）；仍参与列表、事件类型/严重级别筛选、
  空 `proto` 分组展开/分页/整组处置、导出与抑制；API 筛选字段仍接受 `::`/
  `0.0.0.0`/端口 0，界面通常无需使用。证据文本超过 256 字符截断加「…」（完整内容
  在原始记录）。去重/限速状态仅在进程内存、重启清空、多实例不共享，固定窗口非
  滑动；被过滤/去重/限速/队列满丢弃不合并计数；replay 不受 `[anomaly]` 开关/去重/
  限速约束；未知事件名只能中文前缀 + 原始事件名兜底，映射表需随 Suricata 版本
  维护；默认上限最坏 86,400 条/天（体积为估算，调优手段见文档）；协议异常不经过
  规则分类映射，`protocol_anomaly` 在图表色板走 hash 回退色；生产主机 Suricata
  配置本切片未同步，需部署会话按模板重新渲染（否则只有 applayer 异常）。详见
  `docs/KNOWN_ISSUES.md` §4.14。

### 追踪清单（2026-12-24）

**主要变化**

- 新增「追踪清单」（watchlist，UI `/tracking`、API `/api/v1/watchlist`）：人工维护
  IP / 网段 / 端口 / 域名关注目标与分组，并按统计窗口实时查看告警/流量命中；
  顶部导航由 8 项增至 9 项（总览、告警处置、流量、事件、规则、资产、**追踪**、
  传感器、设置）。
- 数据：新增 SQLite 迁移 `0009_watchlist.sql`，两表 `watchlist_groups`（`id`/
  `name` 唯一/`description`/时间）与 `watchlist_targets`（`id`/`target_type`
  `ip|cidr|port|domain`/规范化 `value`/`name`/`note`/`group_id` 外键
  `ON DELETE SET NULL`/JSON `tags`/`priority` `low|normal|high|critical`/
  `enabled`/`created_by`/`created_at`/`updated_at`，`UNIQUE(target_type, value)`）。
  SQLite 迁移编号到 0009、共 20 张业务表（含 0008 `behavior_cooldowns`/
  `behavior_seen` 与 0009 `watchlist_*`）；不新增 ClickHouse 表或迁移。
- 校验与上限：IP 为合法 IPv4/IPv6（IPv4-mapped 折叠为 IPv4）；CIDR 规范化且拒绝
  前缀 0；端口 1..65535；域名小写、≤253、label 规则、无通配；名称省略默认等于
  规范化值（超 128 字符按字符截断），显式时 1..128 且禁止控制字符/换行；备注
  ≤500 禁 NUL；标签 ≤10 个各 ≤32 且禁止 `;`/控制字符；关注级别四档；分组名
  1..64、描述 ≤200；目标上限 1000、分组上限 100（创建/导入事务内检查）。
- API（`/api/v1/watchlist`，统一错误信封，常见 400/403/404/409/503）：
  - 列表 `GET /targets`：`limit` 默认 50 最大 200、cursor `<micros>:<uuid>`、`q`、
    `target_type`、`group_id`（含 `ungrouped`）、`enabled`、`priority`、`tag`、
    `match=any|hit|alerts|traffic|no_traffic|no_hit`、`days` 1..30 默认 7；按
    `updated_at DESC, id DESC` 排序；返回 `items`+`stats`+`stats_status`+`stats_at`。
  - `POST /targets`、`PUT /targets/{id}`（全量可变字段）、`DELETE /targets/{id}`；
    `GET/POST /groups`、`PUT/DELETE /groups/{id}`；`GET /targets/{id}/hits?days=`
    （1..90 默认 7；`target`/`window`/`stats`/`alerts`/`traffic`，含最近样本 ≤10、
    `by_severity`、`by_status` 采样上限 5000 的 `status_truncated` 与
    `recent_truncated`；域名目标 `alerts.status=unsupported`）。
  - `GET /export?format=csv|json`：同列表 SQL 筛选，Content-Type `text/csv` /
    `application/json`，最多 1000 条，超限截断并记日志；CSV 列
    `target_type,value,name,note,group,tags,priority,enabled`，JSON 导出结构
    `version/exported_at/targets[]`。
  - `POST /import`：`format=csv|json`、`content` ≤256 KiB、≤500 行、`dry_run`；
    重复跳过计入 `skipped` 并在 `issues` 带 `code`（`invalid_type`/`invalid_value`/
    `invalid_name`/`invalid_note`/`invalid_priority`/`invalid_enabled`/`invalid_tags`/
    `invalid_group`/`group_not_found`/`duplicate_existing`/`duplicate_in_file`/
    `limit_exceeded`）；CSV 行号从 2 起（空行跳过）、JSON 从 1 起；tags 用 `;`
    分隔且 tag 内禁止 `;` 与控制字符。
  - `/api/v1/alerts` 与 `/api/v1/flows` 新增可选 `cidr` 查询参数（单个 IPv4/IPv6
    地址或 CIDR；裸地址按 `/32` 或 `/128`；匹配源或目的落在区间，与既有参数 AND；
    仅这两个端点支持，`/alerts/timeseries`、`/alerts/groups`、`/dashboard` 不接受）；
    前端告警/流量页支持 URL `cidr` 并显示可清除 chip。
- 权限与审计：读（GET，含 hits/groups/export）对所有已认证角色开放（viewer/
  analyst/admin，`read` scope token 视为 viewer）；写（POST/PUT/DELETE/import）
  为 `AlertWrite`：analyst+admin；CSRF 沿用。审计动作 `watchlist.target.create`、
  `watchlist.target.update`、`watchlist.target.delete`、`watchlist.target.import`
  （汇总）、`watchlist.group.create`、`watchlist.group.update`、
  `watchlist.group.delete`，经既有 best-effort audit（details 2048 字节截断）。
- 命中口径与窗口：ip = `alerts`/`flows` 的源或目的等值（同一行两端都命中只计一次）；
  cidr = 源/目的落入区间（重叠网段每个目标独立计数）；port = 目的端口
  （`alerts.dest_port`、`flows.dest_port`）；domain = `dns.query`/`tls.sni`/
  `http.hostname` 自身或子域名（`lowerUTF8` 精确或 `endsWith('.'||d)`），流量为
  dns+tls+http 三表合计，**域名目标不关联告警**（告警表无域名字段，
  `alerts_status=unsupported`）；窗口 `[now-days, now]`；保留期 alerts 180 天、
  flows 14 天、dns/tls/http 90 天。
- 查询保护与降级：所有 ClickHouse 查询带时间窗、固定 `LIMIT`、共享
  `SETTINGS max_execution_time<=8/max_threads=2/max_result_rows=10000`、请求级总预算
  （`storage.clickhouse.operation_timeout_ms`）、并发信号量 ≤4，分块上限 ip/port
  200、cidr/domain 64；实时聚合无缓存/无后台刷新，CIDR 预先按数值区间预过滤，
  域名/网段依赖 `toDate(ts)` 分区裁剪。列表失败降级为 200 + `stats_status`
  （`ok`/`partial`/`unavailable`）；`match` 非 `any` 所需指标不可用返回 503
  `unavailable`；`/hits` 失败仍 200 且对应小节 `unavailable`；样本 10 条
  （`LIMIT 11` 判截断）、`by_status` 采样 5000（`LIMIT 5001`）。
- 前端 `/tracking`：顶部导航 9 项中位于资产与传感器之间；URL 参数 `q, type, group,
  priority, enabled, match, days, target`（`target` 打开详情抽屉深链；cursor 不入
  URL，加载更多内存追加）；列表列（目标/分组/关注级别/状态/告警/流量/命中/更新
  时间/操作），窄屏卡片；命中筛选中文（全部/有命中/已产生告警/有流量/无流量/无
  命中）；统计窗口 7/14/30 天；统计状态（正常/部分不可用/命中统计暂不可用）；
  空/错误/加载态；新建/编辑对话框、删除确认、分组管理、导入导出（文件/粘贴、
  dry-run 校验报告、导入、CSV/JSON 下载）；详情抽屉（窗口 7/14/30/90、命中概览、
  告警小节含 severity/处置状态分布/最近样本、流量小节 flows 或 dns/tls/http 混合
  样本、被动资产小节：IP 复用 `/api/v1/passive/hosts/{ip}/profile` 摘要、域名用
  被动域名列表 `q=` 摘要及 `/assets?view=passive...` 链接；快捷链接：告警
  `/alerts?cidr=<ip|cidr>`（裸 IP 按 /32）或 `?dst_port=`、流量 `/flows?ip=`/
  `?cidr=`/`?dst_port=`、事件 `/events?type=dns&domain=`（精确域名），有窗口时带
  `from`/`to`）；viewer 只读横幅与禁用写操作但可导出；深浅主题、320/720/1440 无
  横向溢出、键盘焦点与 Esc 关闭归还焦点。

**涉及模块**

- 后端：`crates/sentinel/migrations/sqlite/0009_watchlist.sql`、`crates/sentinel/src/watchlist/`
  （`mod.rs` 校验/CSV-JSON/导入计划、`stats.rs` 实时聚合与保护）、
  `crates/sentinel/src/api/watchlist.rs`、`crates/sentinel/src/api/mod.rs`（路由/
  OpenAPI）、`crates/sentinel/src/auth/rbac.rs`（`AlertWrite` 覆盖 `/api/v1/watchlist`）、
  `crates/sentinel/src/api/alerts.rs` 与 `flows.rs`（可选 `cidr`）。
- 测试：`crates/sentinel/tests/watchlist.rs`（14 项）、
  `crates/sentinel/tests/watchlist_clickhouse.rs`（1 非 ignored + 3 ignored）、
  `crates/sentinel/tests/api_surface.rs`（watchlist 路由/导出契约）、
  `web/e2e/specs/tracking.spec.ts`（10 个常规用例 + 1 个受
  `SENTINEL_TRACKING_SHOTS_DIR` 控制的截图用例）及单元测试。
- 前端：`web/src/routes/tracking/+page.svelte`、`web/src/lib/watchlist/{filters,model,
  permissions}.ts`、`web/src/lib/components/watchlist/{TargetFormDialog,GroupManagerDialog,
  ImportExportDialog,WatchTargetDrawer}.svelte`、`web/src/lib/nav.ts`（第 7 项「追踪」）、
  `web/src/routes/alerts/+page.svelte` 与 `web/src/routes/flows/+page.svelte`（`cidr`
  chip）、`web/src/lib/alerts/filters.ts` 与 `web/src/lib/traffic/filters.ts`、API
  client/schema；单测 `web/src/lib/watchlist/{filters,model,permissions}.test.ts`、
  `web/src/lib/api/watchlist.test.ts`、`web/src/lib/components/watchlist/watchlist-ui.test.ts`。
- 契约与文档：`docs/openapi.json`、`web/src/lib/api/schema.ts`、`docs/USER.md`、
  `docs/ADMIN.md`、`docs/ARCHITECTURE.md`、`docs/PLAN.md`、`docs/KNOWN_ISSUES.md`、
  `CONTEXT.md`、`web/README.md`、`web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`。

**测试与门禁**

- 全量门禁（串行执行 `CARGO_BUILD_JOBS=2 SENTINEL_TEST_CLICKHOUSE=1 bash scripts/ci.sh rust web openapi e2e embed` 全部通过，约 23 分钟，退出码 0）：
  - rust：fmt 通过；clippy `--workspace --all-targets -- -D warnings` 通过；
    `cargo test --workspace` **963 passed / 0 failed / 37 ignored**（含 doc-tests；
    `src/lib.rs` 701 passed / 3 ignored、`tests/watchlist.rs` 14 passed、
    `tests/watchlist_clickhouse.rs` 非 ignored 1 passed / 3 ignored、
    `tests/api_surface.rs` 12 passed / 1 ignored、`tests/signature_labels.rs` 18 passed）。
  - 隔离 ClickHouse：定向执行 `cargo test -p sentinel --test watchlist_clickhouse -- --ignored`
    **3 passed**（含 `match_scan_cursor_boundaries_against_clickhouse`、5000+ 状态采样
    截断等）；`watchlist_clickhouse` 已加入 `scripts/ci.sh clickhouse` stage。
  - web：eslint 通过、svelte-check 0 errors / 0 warnings、Vitest **87 个测试文件 /
    1078 个用例全部通过**。
  - openapi：`openapi-check.sh` 输出 `contract up to date`。
  - e2e：**29 个 spec 文件 / 139 个用例全部通过**（0 failed、0 skipped，1 worker，
    约 4.8 分钟）；`tracking.spec.ts` 含 10 个常规用例 + 1 个受
    `SENTINEL_TRACKING_SHOTS_DIR` 控制的截图用例（带该 env 定向运行为 11 passed）。
  - embed：WebUI 生产构建 + `cargo build --release -p sentinel` 通过，embedded 校验
    通过（无 `NO_WEB_BUILD` 占位）。

**已知限制**

- 域名目标不关联告警（`alerts_status=unsupported`）；`flows` 仅保留 14 天使长窗口
  流量统计缺失；实时聚合无缓存/无后台刷新，大窗口/多目标/高并发可能降级；详情
  样本最多 10 条、处置状态按 5000 条采样；导出最多 1000 条且超限截断只记日志；
  非 dry-run 导入解析/校验在 `BEGIN IMMEDIATE` 写事务内持有 SQLite 写锁（高并发
  可能 busy_timeout 5s 后 503）；CSV 导出未做公式注入转义（表格软件打开有风险）；
  写接口可空/必填 schema 未统一（生成类型把始终输出的 null 字段当可选）；`cidr` 仅
  `/alerts` 与 `/flows` 列表支持；CSV tag 禁 `;` 且导入行号规则如上。
  详见 `docs/KNOWN_ISSUES.md` §4.13。

### 行为检测：修复周期基础服务流量误报挖矿（2026-12-24）

**主要变化**

- 修复 `mining` 模型把 IPv6 链路本地 DHCPv6 周期流量（`fe80::be24:11ff:fec5:8bc9 → ff02::1:2`，UDP 547，30 次连接、固定 108 字节、间隔中位数 117.5 秒、抖动 0.23）误报为疑似挖矿的问题。根因是旧触发条件 `pool_port || strong_domain || (small_share && periodic)` 允许仅凭「固定小包 + 周期连接」触发，且 beacon/mining 未排除链路本地、多播、广播、unspecified 目标、标准周期基础服务端口与 ICMPv6/NDP。
- 新增共享纯函数与常量（`models.rs`）：`is_excluded_periodic_address` 排除 unspecified（`0.0.0.0`/`::`）、链路本地（`169.254/16`、`fe80::/10`）、多播（`224/4`、`ff00::/8`）与广播 `255.255.255.255`（IPv4-mapped IPv6 先折叠）；`PERIODIC_EXCLUDED_DEST_PORTS` 排除 0（无端口哨兵）、53 DNS、67/68 DHCPv4、123 NTP、137/138 NetBIOS、161/162 SNMP、500/4500 IKE、546/547 DHCPv6、1900 SSDP、3702 WS-Discovery、5353 mDNS、5355 LLMNR；`PERIODIC_EXCLUDED_PROTOCOLS` 排除 ICMP/ICMPv4/ICMPv6/ICMP6/IPv4-ICMP/IPv6-ICMP（NDP 随 ICMPv6 一并排除）；另排除 `app_proto=dns`。`analyze_beacon` 与 `analyze_mining` 入口统一调用 `is_excluded_periodic_flow`；`is_internal_ip` 与发现模型对链路本地地址的语义保持不变。
- 挖矿 flow 触发条件收紧为必须存在强信号：`pool_port || strong_domain`（矿池端口或强矿池关键词域名；`stratum` 已在强关键词中）。弱关键词域名、小流量固定份额（`small_share`）与周期连接（`periodic`）只作为评分与证据佐证，不再单独触发告警。仅域名的 finding 仍只由强关键词域名触发（且要求窗口命中数达到 `mining_connections`）。评分公式与 severity 阈值（≥85→2、≥70→3、其余→4）保持不变：仅有矿池端口为 80 分、仅有强域名为 70 分（均中等级 3），两类强信号合并或与固定小包/周期叠加可达 100 分（高等级 2）。
- 证据口径：mining flow 证据保留 `connections`、`median_bytes`、`byte_cv`、`pool_port`、`reasons`、`domain`，新增 `trigger`（`pool_port` / `strong_domain` / `pool_port+strong_domain`）、`strong_domain`、`domain_match`（`strong`/`weak`/`none`）、`small_share`、`periodic`、`interval_median_secs`、`interval_jitter`；域名-only 证据保留原有键并补充 `trigger`、`strong_domain`、`domain_match` 等字段（不写无意义的 `interval_median_secs`/`interval_jitter`）；summary 明确写出触发信号，强信号原因优先于佐证，避免被理解为仅凭小包周期判挖矿。`raw` 32 KiB 降级路径不变。
- 查询（`queries.rs`）：`fetch_beacon` 与 `fetch_mining_flows` 在 `GROUP BY`/`HAVING`/`LIMIT` 之前用与 models.rs 常量的同口径 SQL 过滤：目标地址（unspecified/链路本地/多播/广播，IPv4 以 `::ffff:` 映射比较）、`dest_port NOT IN (PERIODIC_EXCLUDED_DEST_PORTS)`、`lower(trimBoth(proto)) NOT IN (PERIODIC_EXCLUDED_PROTOCOLS)` 与 `lower(trimBoth(flows.app_proto)) != 'dns'` 与 `length(flows.app_proto) <= 64`，并选择 `any(flows.app_proto) AS app_proto` 供模型复核；端口与协议列表由 models.rs 常量生成以避免漂移。域名-only finding 在模型入口另排除链路本地/多播/广播/unspecified 目标与 ICMP 协议（不排除 DNS 53/0 端口）。
- 测试：`models.rs` 新增 DHCPv6 误报复现（mining 与 beacon 均不命中）、NTP/mDNS/SSDP/LLMNR/DHCPv4/DNS/ICMPv6/IPv4 链路本地/广播/多播/IPv6 链路本地目标排除、普通单播非基础服务端口不被误排除、纯形态无强信号不触发、强信号触发与证据字段/评分范围；`tests/behavior_detection.rs` 新增真实 ClickHouse ignored 用例，验证隔离临时库中 DHCPv6/NTP/mDNS/ICMPv6 周期流、仅地址命中的链路本地/多播/广播/IPv4-mapped 流、仅 `app_proto=dns` 流与超长 `app_proto` 流被 SQL 与模型过滤；普通单播非标准端口流作为正向对照保留但不触发（无强信号）；矿池端口/强域名正常告警并带新证据字段。

**涉及模块**

- `crates/sentinel/src/behavior/{models,queries}.rs`、`crates/sentinel/tests/behavior_detection.rs`，以及行为检测文档/示例注释（`docs/KNOWN_ISSUES.md` §4.11、`docs/ADMIN.md` §2.8、`docs/ARCHITECTURE.md`、`CONTEXT.md`、`config/sentinel.example.toml`）。不新增配置项/配置版本/前端字段，不修改或删除既有告警。

**测试与门禁**

- 本次误报修复在 20.99 上按负载纪律（`CARGO_BUILD_JOBS=2`、同一时间只执行一个任务、运行前确认 1 分钟 load < 8）实际执行：
  - `cargo fmt --all -- --check`：通过。
  - `cargo clippy -p sentinel --all-targets -- -D warnings`：通过（实现阶段曾通过 `cargo clippy --workspace --all-targets -- -D warnings`）。
  - `cargo test -p sentinel --lib behavior`：**35 passed / 0 failed**（627 filtered）。
  - `SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test behavior_detection -- --ignored`：**4 passed / 0 failed**（各用例使用唯一临时库并由 guard 清理；新增用例覆盖 DHCPv6/NTP/mDNS/ICMPv6 周期流、仅地址命中的链路本地/多播/广播/IPv4-mapped 流、仅 `app_proto=dns` 流与超长 `app_proto` 流被 SQL/模型过滤，普通单播非标准端口流作为正向对照保留但不触发，矿池端口/强域名正常告警并带新证据字段）。
  - `cargo test --workspace`：在 20.99 高负载下曾出现与本次改动无关的 `tests/consumer_enrich.rs` SQLite pool timeout（`pool timed out while waiting for an open connection`）；该测试单独复跑 **2 passed**，未取得单次全量全绿。此前一次全量运行中 `sentinel` lib 为 **659 passed / 0 failed / 3 ignored**。
  - `web`、`openapi`、`e2e`、`embed` 未运行：本次未改配置 schema、OpenAPI、前端或嵌入产物，且 20.99 需控制负载。

### 告警页时间/协议展示与设置布尔控件布局（2026-12-24）

**主要变化**

- `/alerts` 折叠组事件行改用事件真实告警时间 `event.first_ts`/`event.last_ts`
  （`formatEventTime`/`formatEventTimeRange`），不再显示固定 UTC 60 秒桶起点：
  同秒显示 `YYYY-MM-DD HH:mm:ss`，同一天不同秒显示
  `YYYY-MM-DD HH:mm:ss–HH:mm:ss`（如 `2026-12-24 11:33:12–11:33:54`），跨天显示
  完整起止 `YYYY-MM-DD HH:mm:ss–YYYY-MM-DD HH:mm:ss`，`title` 为完整时间/范围
  （`首 至 尾`）；边界缺失或无效时回退 `event_start`。事件键、缓存、展开查询与
  API 参数仍使用 `event_start`/`event_end`，固定 UTC 60 秒桶语义不变，北京时间
  （Asia/Shanghai）展示不变。
- 折叠组组头「最新/首次」仍取 `group.last_ts`/`group.first_ts`；首次与最近按
  格式化文本相等时，桌面与移动摘要不再重复显示「首次」行，时间块 `title` 为
  `最近 …` 或 `最近 … / 首次 …`。
- `/alerts` 折叠组桌面协议列 `[data-column="protocol"]` 与展开后的原始告警行
  协议改为普通文本（去掉 badge/边框/底色/内边距），文本仍由
  `formatProtocolValue(group.proto)` / `protocolLabel(alert)` 生成，保留
  `TCP`/`UDP`/`TCP/http` 语义与采集值大小写；组行协议列保留 72px 截断
  （`truncate` + `title`），原始行不换行（`whitespace-nowrap`）；移动摘要原本
  即普通文本，告警抽屉、`/flows`、`/events` 未改。
- `/settings` 的 boolean 字段行改为外层 `.field-label` 在上（同普通字段
  12px/medium），下方 `<label class="check-row check-row-field mt-1 ...">`；
  新增 `.check-row-field { @apply h-8 min-h-8 items-center py-0; }`，使勾选行与
  `.input` 同高 32px、同边框/背景，checkbox 不再 `mt-0.5`，并显示状态文本
  `已启用`/`未启用`，help/error 位于控件下方，外层 `data-testid` 保留。其它使用
  `.check-row` 的组件（NtpPanel、用户/重置口令、存储密码 radio、规则源清除勾选、
  规则页等）结构不变。

**涉及模块**

- 前端：`web/src/routes/alerts/+page.svelte`、`web/src/lib/alerts/format.ts`、
  `web/src/lib/components/settings/SettingsForm.svelte`、`web/src/app.css`；
  单测 `web/src/lib/alerts/format.test.ts`、
  `web/src/lib/components/alerts/alerts-groups.test.ts`、
  `web/src/lib/components/settings/settings-controls.test.ts`、
  `web/src/lib/components/settings/settings-pending.test.ts`。
- E2E：`web/e2e/specs/alert-groups.spec.ts`（新增 Group C 单条组，`ALERT_IDS`
  11→12；新增 `expectPlainProtocol` 样式/文本断言、组头首次去重与事件真实时间
  范围断言及新用例，该 spec 现 6 个常规用例 + 受
  `SENTINEL_ALERT_GROUP_SHOTS_DIR` 控制的截图用例）；新增
  `web/e2e/specs/settings-form-layout.spec.ts`（2 个用例：1440 深浅主题几何与
  颜色对比；320/720/1440 × 深浅主题遍历含 boolean 分组标签/控件高度/help 位置/
  无溢出）。
- 文档：`web/README.md`、`web/DESIGN_SCIFI.md`、`docs/USER.md`、`CONTEXT.md`
  与本文件。

**测试与门禁**

- 实际验证：`pnpm -C web lint` 0 errors；`svelte-check` 0 errors / 0 warnings；
  全量 Vitest **79 个测试文件 / 1016 个测试用例**全部通过；定向 Playwright
  `alert-groups` + `settings-form-layout` **8 passed（57.5s）**。本次全量 E2E
  未重跑（测试服务器负载受控，后续由 lead 安排），以上未把全量 E2E 记为通过。
- 截图与量测：改前/改后在隔离测试环境由真实构建采集（16 张 PNG +
  `metrics-after.json`，未入库），用于核对三处修复后的几何与颜色。

### 告警分类：新增「远程访问」与 ET INFO 严重级别归一（2026-12-24）

**主要变化**

- 新增事件类型「远程访问」（stable id `remote_access`）：
  - `sentinel-eve::EventType` 增加 `RemoteAccess`（位于 `Other` 前），中文标签
    「远程访问」；`enrich::parse_event_type` 支持 `remote_access`；前端
    `EVENT_TYPE_LABELS` 增加 `remote_access: '远程访问'`，告警列表/抽屉/总览/
    资产画像的事件类型展示与筛选下拉（datalist）自动生效。
  - 分类映射新增内置 tag `RemoteAccessTool`（大小写不敏感），并在 category →
    tag 之后、MITRE tactic 之前增加 `ET REMOTE_ACCESS ` 签名前缀回退（前缀
    优先于 MITRE，原 MITRE 映射对未命中 category/tag 的 `ET REMOTE_ACCESS`
    告警不再生效）；`ET INFO ...` 不会被该回退误归类，category 优先与既有
    tag/MITRE 优先级保持不变。`event_type_map` 可继续用 SQLite 行覆盖
    category/tag/mitre_tactic 映射，但不能覆盖 `ET REMOTE_ACCESS ` 签名前缀
    回退。
  - 前端事件类型色板未扩展（仍为 10 色），`remote_access` 与 `behavior` 一样
    使用确定性 hash 回退色。
- `ET INFO ` 规则严重级别归一：`signature` 以 `ET INFO ` 开头的告警在写
  `AlertRow.severity` 时统一为 `4`（前端显示「低」，总览显示「信息」），覆盖
  在线 ingest、replay 与 spool v1 remap；`ET REMOTE_ACCESS` 等其它
  Informational 规则保持原 severity（如 3/中），behavior 告警不经过该路径。
- 历史数据一次性回填（非自动 migration）：新增
  `deploy/clickhouse/backfill-et-classification.sql`，含两条幂等
  `ALTER TABLE ... UPDATE ... SETTINGS mutations_sync = 1`（`event_type='other'`
  且匹配 `ET REMOTE_ACCESS %` 或大小写不敏感 `RemoteAccessTool` tag 改为
  `remote_access`（仅限既有 `event_type='other'` 行，不覆盖 MITRE/自定义映射
  的其它分类）；`ET INFO %` 且 `severity != 4` 改为 `4`），文件内含回填前/后
  校验 SELECT 与其它分类审计查询注释；执行方式（`clickhouse-client --ask-password --multiquery`，
  口令不进 argv/URL）与预期前后计数见
  `docs/UPGRADE.md` §7.1 与 `docs/ADMIN.md` §7。发布包已包含该 SQL
  （`share/sentinel/clickhouse/backfill-et-classification.sql`，安装后
  `/usr/share/sentinel/clickhouse/backfill-et-classification.sql`）。
- 文档与测试：同步 `docs/PLAN.md`（11 个事件类型、severity 文案与附录 B 映射
  优先级）、`docs/ARCHITECTURE.md`、`docs/USER.md`、`docs/KNOWN_ISSUES.md`
  （历史数据未回填与色板回退说明）、`docs/UPGRADE.md`、`docs/ADMIN.md`、
  `CONTEXT.md`；`deploy/labels/signature_zh.tsv` 未改动。新增/更新 Rust 单测
  （classify 优先级、RemoteAccessTool 大小写、ET REMOTE_ACCESS 前缀、ET INFO
  不误归类、`alert_severity`/`alert_row`、spool v1 remap、event type 解析清单）、
  `clickhouse_migrate` ignored 用例真实执行回填 SQL（临时库 seed 旧风格行、断言
  前后结果、二次执行幂等、drop guard 清理）与 Playwright
  `web/e2e/specs/alert-classification.spec.ts`（seed `remote_access`/severity 3
  与 ET INFO/severity 4 行验证「远程访问」「低」标签及 `event_type`/`severity=4`
  筛选，结束清理）。OpenAPI 契约无类型变更（`event_type` 仍为 string，未改动
  `docs/openapi.json` / `schema.ts`）。

### 被动资产测绘与设备画像（2026-12-24）

**主要变化**

- 后端新增 6 个只读端点 `/api/v1/passive/hosts`、`/hosts/{ip}/profile`、`/domains`、
  `/urls`、`/certificates`、`/services`（viewer 与只读 token 可访问）：在查询时
  实时聚合既有 `flows`/`dns`/`http`/`tls`/`alerts` 与 SQLite `assets`/
  `alert_state`，不新增探针、不新增表或迁移、不写资产表、不做主动扫描；手工资产
  仅按最长前缀只读关联为 `manual_asset` 徽标。
- 列表窗口默认 7 天、最大 30 天（或成对 `from`/`to`），`limit` 默认 50、1–200，
  keyset 游标与 `q` 搜索（≤128 字符，显示 IP/名称子串）；主机仅列内网地址
  （RFC1918、`100.64/10`、IPv6 ULA/链路本地，不含回环，含自环去重）；域名由
  DNS query/HTTP Host/TLS SNI 聚合，URL 按 host+uri 聚合且方法/状态取最近观测，
  证书按指纹聚合（无序列号），服务按目的端口/协议单页返回并带截断标记。
- 主机画像窗口默认 7 天、最大 90 天：返回首末见/双向流量/作为源目的会话（
  `as_source + as_destination = flows`，自环计入来源）、共享 GeoIP（国家/城市/
  ASN/组织，city 仅在画像返回不落告警表，未命中回退窗口内告警已存 geo 列且无
  city，仍无则 `source=none`/`available=false`）、服务与端口（外联/监听）、
  关联域名（四源 UNION，`LIMIT 51`）、HTTP 样本、TLS（SNI/指纹/主题/颁发者/
  有效期/JA3/JA4/版本）、关联告警（总数/严重级别/四态处置状态按最新 5000 条
  告警采样并标截断/规则来源中性名称/签名中文优先/最近告警可跳告警页/行为检测
  告警计数）与窗口/保留期提示（告警 180 天、流量 14 天、DNS/TLS/HTTP 90 天）。
  固定截断上限：服务 50、域名 50、HTTP 20、TLS 20、规则来源 20、签名 10、
  最近告警 20。
- 查询保护：每条数据存储查询施加 `max_execution_time`（由数据存储操作超时配置
  换算，1–8 秒封顶）、`max_threads = 2`、
  `max_result_rows = 10000`；画像外层总超时取操作超时并限制最多 4 条查询并发；
  超时/数据存储不可用映射 503，非法参数 400；列表/画像响应返回有效 `window` 与
  `retention`。
- GeoIP 改为单一共享 `GeoIpStore`：`serve` 在绑定监听前加载一次，consumer、
  行为检测与 API 共用（`Enricher::load_with_geoip`），消除行为检测重复加载；
  新增 `GeoInfo.city`、只读 `peek`（不增加富化错误计数）与测试用 `from_geoip`；
  reload/15 秒文件变化刷新保持生效；GeoIP 目录较大时启动会稍慢。
- 前端：`/assets` 新增「手工资产 / 被动发现」双标签页（原手工资产语义不变），
  被动发现含主机/域名/URL/证书/服务五类列表、搜索、时间窗（24 小时/7 天/30 天）、
  每页数量、加载更多、截断提示与非法参数恢复；新增模态主机画像抽屉（点主机或
  深链 `?view=passive&host=<ip>` 打开，7/30/90 天切换、关闭仅移除 `host` 保留筛选、
  模态焦点管理与 Esc）；告警详情地理信息区的来源/目的 IP 新增「查看 IP 画像」入口
  （跳转 `/assets?view=passive&host=<ip>&days=7`）；标签页支持方向键/Home/End 与
  roving tabindex，URL 同步 `view/type/days/q/limit/cursor/host` 并保留 `hash`；
  规则来源使用中性中文名（未知/空回退「其他规则」），签名中文优先，原始观测字段
  按数据原样展示不做品牌脱敏；320/720 响应式与无横向滚动；E2E 增加去上游品牌扫描。

**涉及模块**

- 后端：`crates/sentinel/src/api/passive.rs`（新增）、`api/mod.rs`（路由/OpenAPI/
  schema/503 映射）、`enrich/geoip.rs`（city/peek/from_geoip）、`enrich/mod.rs`
  （共享 store 的 `load_with_geoip`）、`server.rs`（启动时加载一次共享 GeoIP 并
  注入 consumer/behavior/AppState）、`consumer.rs`、`behavior/mod.rs`；
  `crates/sentinel/tests/passive_assets.rs`（新增），以及 `tests/api_surface.rs`、
  `tests/assets.rs`、`tests/security.rs` 等测试辅助/契约更新；`docs/openapi.json`
  重新生成。
- 前端：`web/src/lib/assets/passive.ts`（新增纯逻辑/URL/标签/深链/截断文案）、
  `web/src/lib/components/assets/PassiveDiscoveryPanel.svelte`（新增）、
  `web/src/lib/components/assets/HostProfileDrawer.svelte`（新增）、
  `web/src/routes/assets/+page.svelte`（双标签与 URL 协调）、
  `web/src/lib/components/alerts/AlertDrawer.svelte`（查看 IP 画像入口）、
  `web/src/lib/ui/tabs.ts`（新增 tablist 键盘 helper）、`web/src/lib/api/client.ts`、
  `web/src/lib/api/schema.ts`；单测 `assets/passive.test.ts`、
  `assets/passive-contract.test.ts`、`ui/tabs.test.ts`、`api/resources.test.ts`、
  `alerts/geo-contract.test.ts` 等。
- E2E：`web/e2e/specs/passive-assets.spec.ts`（新增，10 个常规用例 + 受
  `SENTINEL_PASSIVE_SHOTS_DIR` 控制的截图用例）、`web/e2e/ch.ts`、
  `web/e2e/specs/no-upstream-names.spec.ts`、`web/README.md`。

**测试与门禁**

- 隔离环境实测（`scripts/ci.sh rust web openapi e2e embed` 全部阶段通过，
  `[ci] all requested stages passed`）：
  - `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --
    -D warnings` 通过；`cargo test --workspace` **907 passed / 0 failed / 32
    ignored**（33 个测试二进制）。
  - web：`pnpm install --frozen-lockfile`、lint、`svelte-kit sync`、`svelte-check`
    与 Vitest 全部通过；Vitest **82 个测试文件 / 1032 个用例**通过。
  - OpenAPI contract diff `[openapi] contract up to date`；WebUI build、release
    build 与嵌入 WebUI 检查通过（release 构建约 6m07s）。
  - E2E（全量，真实 serve + 隔离测试库）：**26 个 spec / 123 passed（0
    skipped，约 4.1m）**，脚本自清理临时测试库；受 `SENTINEL_PASSIVE_SHOTS_DIR`
    控制的截图用例输出 **7 张**（1440×900 主机/域名列表、1440×900 深浅主题主机画像、
    720×900 与 320×700 主机画像）。定向运行 `passive-assets.spec.ts`、
    `assets.spec.ts`、`alert-detail-layout.spec.ts`、`no-upstream-names.spec.ts`、
    `responsive.spec.ts` 共 30 passed。
- ignored 数据存储测试（隔离随机/固定测试库，主库 `sentinel` 未触碰）：
  `passive_assets` **2 passed**、`behavior_detection` **3 passed**、`assets`
  **1 passed**、`clickhouse_migrate` **6 passed**、`overview` **1 passed**。

**已知限制**

- 实时聚合无持久化聚合表/缓存，列表 ≤30 天、画像 ≤90 天，大窗口或高并发可能 503；
  画像有固定截断上限与 triage 最新 5000 条采样；自环/流量口径、GeoIP 回退（告警
  回退无 city、内网无地理信息、库缺失降级）、DNS 应答 IPv6 文本精确匹配可能漏
  关联、证书无序列号/无指纹连接不入证书列表、原始观测字段不做品牌脱敏、列表搜索
  为子串匹配、画像外层 SQLite+数据存储总超时统一 503 等；详见
  `docs/KNOWN_ISSUES.md` §4.12 与 `CONTEXT.md` 文末切片。

### 行为检测：周期行为分析引擎（2026-12-24）

**主要变化**

- `sentinel serve` 新增可选周期行为检测任务（`crates/sentinel/src/behavior/`）：
  配置节 `[behavior]` 共 18 项，**默认 `enabled = false`**，修改后需重启
  `sentinel serve` 生效（全部 `behavior.*` 键计入 `needs_restart`，不支持热更新）。
  首次运行等待一个完整 `interval_secs`，之后每轮在 `lookback_secs` 回看窗口内按
  `sensor_id` 查询 ClickHouse，运行四类模型：
  - 周期信标（最少连接数、间隔中位数 5–1800 秒、持续 ≥60 秒、最大抖动比例）；
  - DNS 隧道 / 隐蔽信道（最少查询数 + 香农熵/子域长度/标签深度触发，统计
    TXT/null/Any、失败比例与示例查询）；
  - 疑似挖矿（必须存在矿池端口或强矿池关键词域名强信号；弱关键词域名、小流量
    固定份额与周期连接仅作评分/证据佐证，不单独触发；与信标同五元组命中时挖矿
    优先；beacon/mining 排除链路本地/多播/广播/unspecified 目标、标准周期基础
    服务端口与 ICMP/ICMPv6/NDP，详见上方修复条目）；
  - 内网新主机/新服务发现与端口/主机扫描（内网范围 RFC1918/CGNAT/IPv6 ULA/链路
    本地；首次运行只建立基线不回灌，之后未见过的键才告警；扫描按窗口内 distinct
    端口数或主机数触发）。
- 告警契约：`rule_source = "behavior"`（界面「行为检测规则」）、`event_type =
  "behavior"`（界面「行为检测」）、`category = "行为检测"`、`action = "allowed"`、
  `flow_id = 0`、`rule_direction = "to_server"`；固定 SID 9100001 周期性信标通信、
  9100002 DNS 隧道或隐蔽信道、9100003 疑似加密货币挖矿通信、9100004 内网新主机
  首次发现、9100005 内网新服务首次发现、9100006 端口或主机扫描；severity 由评分
  映射（≥85→2、≥70→3、其余→4，不产生 1），`confidence = score / 100`；告警
  `proto` 经 `normalize_proto` 仅 trim、UTF-8 截断 64 字节、空值回退 `ip`，保留原始
  大小写（不转小写）；`raw` 为 `{"event_type":"behavior","behavior":{model,
  model_name,confidence,score,summary,window_start,window_end,evidence}}`（evidence
  字符串 255 字符/数组 16 项/键 64 字符、summary 512 字符），序列化后超过 32 KiB 时
  降级为保留 model/model_name/confidence/score/window_start/window_end 与截断到 256
  字符的 summary，`evidence` 整体替换为 `{"truncated":true}`。
- 去重与状态：SQLite 迁移 `0008_behavior_detection.sql` 新增
  `behavior_cooldowns`（按 `(sensor_id, model, dedup_key)` 冷却，默认 21600 秒，
  保留 30 天）与 `behavior_seen`（新主机/新服务首轮基线，保留 180 天）。冷却仅在
  告警成功交给 writer channel 后写入，channel 满/关闭时剩余告警顺延下轮且不计
  冷却；单轮最多 `max_alerts_per_run` 条（默认 20，按评分从高到低）；每轮清理过期
  状态。
- 查询与副作用边界：每条查询带 `sensor_id`、半开时间窗、`LIMIT`（DNS 20,000 行、
  域名各 200、发现源/目的各 2,000、服务 2,000、每模型候选 100）及双层超时
  （SQL `max_execution_time` + `tokio::time::timeout(query_timeout_ms)`），
  单条查询失败只告警日志并继续其余模型；所有涉及 `proto` 的 `flows`/`dns` 查询
  （beacon、mining flow、service 发现、scan、DNS 隧道与域名证据）过滤 `proto` ≤64
  字节，DNS 隧道另过滤 `query` ≤255 字节、`query_type`/`rcode` ≤64 字节，挖矿域名
  证据对 DNS `query`/TLS `sni`/HTTP `hostname` 过滤 ≤255 字节且 `proto` ≤64 字节，
  DNS `answers` 在 SQL 内先过滤掉每条 >255 字节的应答再取过滤后最多前 8 条；内网发现谓词改为对
  `flows.src_ip`/`flows.dest_ip` 的 IPv6 列做区间比较（覆盖 RFC1918/CGNAT/ULA/
  链路本地），不再在 SQL 内逐行 `toString`/`isIPAddressInRange`；`flow_id=0` 不进入
  同流关联与时间线、PCAP 提取跳过、`/api/v1/pcap?alert_id=` 与导出报告 PCAP 元数据
  返回空；资产/GeoIP 经 `EnrichPair` 填充；行为告警仍走 writer live 插入路径，启用
  syslog 时照常外发并受现有抑制规则过滤。
- 前端：设置页新增「行为检测」分组（18 个中文字段、开关/阈值与默认值，每项提示
  修改后需重启）；规则来源徽标新增「行为检测规则」，事件类型显示「行为检测」，
  协议哨兵值 `ip`/`other`/`unknown` 显示中文/可读值；告警详情新增「行为检测证据」
  区（仅 `rule_source=behavior`，位于基本信息与地理信息之间），打开后自动按需
  读取脱敏 `/raw`，展示模型、置信度百分比、评分、分析窗口、中文摘要与格式化证据
  字段，未知证据键忽略，不出现内部 snake_case 字段名/`rule_source`/上游品牌；原始
  告警记录仍可在扩展信息区查看。
- 文档与 E2E：同步 `docs/USER.md`、`docs/ADMIN.md`、`docs/ARCHITECTURE.md`、
  `docs/PLAN.md`、`docs/KNOWN_ISSUES.md` §4.11、`CONTEXT.md`、`web/README.md`；
  新增 `web/e2e/specs/behavior-detection.spec.ts`（3 个常规用例 + 受
  `SENTINEL_BEHAVIOR_SHOTS_DIR` 控制的截图用例，输出 6 张 1440×900 深浅主题截图）
  并在 `no-upstream-names.spec.ts` 增加设置页行为检测分组扫描。

**涉及模块**

- 后端：`crates/sentinel/src/behavior/{mod,models,queries,state}.rs`（新增）、
  `config.rs`、`server.rs`、`settings.rs`、`api/settings.rs`、`api/alerts.rs`、
  `api/pcap.rs`、`enrich/mod.rs`、`labels.rs`、`store/clickhouse_writer.rs`、`store/sqlite.rs`、
  `crates/sentinel/migrations/sqlite/0008_behavior_detection.sql`、`cli.rs`（迁移
  计数）、`config/sentinel.example.toml`；测试 `tests/behavior_detection.rs`（新增）、
  `tests/settings_management.rs`、`tests/alerts_filters.rs`、`tests/api_surface.rs`、
  `tests/signature_labels.rs`；OpenAPI `docs/openapi.json`。
- 前端：`web/src/lib/alerts/behavior.ts`（新增）、`alerts/format.ts`、
  `alerts/group.ts`、`components/alerts/AlertDrawer.svelte`、`routes/alerts/+page.svelte`、
  `settings/{model,labels,format}.ts`、`rules/format.ts`、`overview/format.ts`、
  `traffic/format.ts`、`api/schema.ts` 及相关单测（含新增
  `alerts/behavior.test.ts`、`components/alerts/behavior-evidence.test.ts`）。
- E2E：`web/e2e/specs/behavior-detection.spec.ts`（新增）、
  `web/e2e/specs/no-upstream-names.spec.ts`、`web/README.md`。

**测试与门禁**

- 后端（实现/审查阶段已执行；以下为上一行为检测功能切片的历史基线，本次误报修复后的
  实际验证结果见上方「行为检测：修复周期基础服务流量误报挖矿」条目）：
  `cargo fmt --all -- --check`、
  `cargo clippy --workspace --all-targets -- -D warnings` 通过；
  `cargo test --workspace` 通过（`sentinel` lib **655 passed / 3 ignored**）；
  `behavior_detection` ignored 集成测试 **3 passed**；`alerts_filters` 中既有
  flowless 告警 ignored 用例 **1 passed**；`clickhouse_migrate` ignored **6 passed**；
  `scripts/openapi-check.sh` contract up to date。既有 `alerts_filters` 全量 ignored
  中仍有 1 个与本次无关的旧失败用例 `alert_list_enriches_triage_status_and_occurrence_counts`
  （详情/related 无 `triage_status`/`alert_count` 的旧断言），不计入本次通过。
- 前端：`pnpm -C web lint` 通过、`svelte-check` **0 errors / 0 warnings**、Vitest
  **79 个测试文件 / 1009 个用例**全部通过、`pnpm -C web build` 通过。
- E2E（真实 `sentinel serve` + 隔离 ClickHouse 测试库）：默认 **25 个 spec / 113
  passed**（约 4.7m）；`--list` 默认 25 files / 113 tests，设置
  `SENTINEL_BEHAVIOR_SHOTS_DIR` 时 25 files / 114 tests；行为检测定向运行
  （`behavior-detection.spec.ts` + `no-upstream-names.spec.ts`，含截图门控）**5 passed**，
  输出 `behavior-alerts-{dark,light}-1440x900.png`、
  `behavior-alert-detail-{dark,light}-1440x900.png`、
  `behavior-settings-{dark,light}-1440x900.png` 共 6 张截图。

**已知限制**

- 默认关闭且需重启生效、无独立 CLI 手动触发、首轮只建基线且首次运行等待一个完整
  周期；DNS/域名/发现查询与每模型候选有上限，大流量长尾可能漏检；挖矿启发式为
  「疑似」且可能出现误报（纯流量形态已不再单独触发，标准周期基础服务已排除；非标
  端口纯 IP 挖矿仍不检出、域名子串匹配与非标端口服务仍可能误报/漏报）；`behavior_seen` 逐条 upsert 与逐轮清理在大量内网主机/
  服务下会带来 SQLite 写入开销；冷却仅在通道投递成功后记录，SQLite 记录失败或
  重启可能重复告警；行为告警 `flow_id=0` 无关联/时间线/抓包（PCAP 列表与导出返回空）
  且按组键可能与同五元组其它告警同组；证据区只展示已知字段，未知键仅保留在原始记录；原始 `raw` 超 32 KiB
  时保留模型/评分/置信度/窗口与截断摘要并把 `evidence` 标为 `{"truncated":true}`；
  DNS 应答只保留前 8 条 ≤255 字节内容；详见 `docs/KNOWN_ISSUES.md` §4.11 与
  `CONTEXT.md` 文末行为检测小节。

### 告警聚合：事件 + 折叠组（2026-12-24）

**主要变化**

- 告警页默认改为**折叠组视图**：首屏调用新增 `GET /api/v1/alerts/groups`，
  筛选先于分组，按「同传感器 + 同源 IP + 同目的 IP + 同目的端口 + 协议」折叠；
  组行展示去重后的固定 UTC 60 秒事件桶数（`事件 ×N`）、原始告警条数、首次/最近
  时间、组内最高严重级别（数值最小）、逐条规则（中文签名 + 规则来源中性中文徽标
  + 命中次数）、端点/协议与处置状态（全部一致或「混合状态」+ 各状态计数），
  规则来源徽标只使用通用威胁检测规则/恶意软件情报规则/恶意证书指纹规则/恶意 URL
  拦截规则/恶意扫描 IP 规则/本地自定义规则/其他规则，不显示上游品牌。
- 两级展开：点击组行展开事件（`GET /api/v1/alerts/groups/events`，固定 UTC 60
  秒桶、按时间倒序、规则合并）→ 展开事件列出原始告警（复用现有
  `GET /api/v1/alerts`，事件桶 `[event_start,event_end)` 与当前 `from`/`to` 求交
  + 组键字段 + 其余筛选）→ 点击打开原有详情抽屉（地理信息、关联告警、时间线、
  导出 JSON 与 `/raw` 原始告警记录保持原行为）；URL `alert_id` 深链仍直接打开抽屉。
- 整组处置与按组批量处置改用新增 `POST /api/v1/alerts/groups/state`，作用于当前
  筛选范围内该组全部告警；单次最多 200 组、原始数组上限 1000 项、单请求最多 2000
  条告警，后端先解析成员、全部校验后在同一 SQLite 事务写状态与逐条 `alert.state`
  审计（全有或全无），ClickHouse 告警不修改。支持确认/关闭/误报/重新打开、
  （批量）负责人与备注、空备注确认、混合状态、只读账号禁写。
- 新增可选筛选参数 `proto`（传输协议，区分大小写、非空且 ≤64 字节）并加入共享
  `AlertFilters`：`/api/v1/alerts`、`/api/v1/alerts/timeseries`、`/api/v1/dashboard`
  与 3 个组端点均接受，筛选数由 14 增至 15；同时收紧共享筛选输入上限校验
  （`sensor_id` 256B、`event_type` 元素 128B、`asset` 元素 1024B、`proto` 64B、
  `asset_name` 1024B、`asset_group` 256B）。
- 前端组视图：列定义 8 个（默认 7 列，新增「事件 / 告警」，协议列 `md` 起显示，
  负责人列组视图显示「—」）、移动摘要始终渲染、处置概览严重级别按组最高级别×
  告警条数折算并在界面标注、快捷键改为 `/` 搜索、`j/k` 选组、`Enter` 展开/收起组、
  `a/c` 整组确认/关闭、`Esc` 关闭抽屉，抽屉关闭焦点回退原组行/页面标题，处置或
  刷新后已展开组保持展开但事件/原始告警子级缓存重载（展开态复位）；深层链接与
  单条处置仍在原始告警抽屉中完成。
- 前端残余修复：状态筛选超过后端全局 1000 上限时，组列表/事件/原始告警/组处置统一
  映射为中文可操作提示「状态筛选命中的历史处置记录超过 1000 条（全局上限），折叠组
  视图暂不支持该状态筛选，请清除状态筛选后重试」；本地筛选校验同步后端字节上限
  （`sensor_id` ≤256B、`event_type` 每项 ≤128B、`asset` 每项 ≤1024B）；跨页组选择
  改为组键自包含解析（`parseGroupKey`/`resolveSelectedGroupSelectors`，静默刷新回到
  第一页后仍可提交，失效键移除并提示）；过滤切换/重叠刷新以请求票据、展开代次/令牌
  与处置代次丢弃过期响应副作用；筛选切换、手动刷新与批量成功后清理组级错误；处置
  后子级缓存重载策略不变（已展开组保持展开并重载事件，已折叠组缓存清空、重新展开
  重新请求）。
- 旧扁平 `GET /api/v1/alerts`、导出、告警时序与总览/统计视图保持原有行级语义
  不变（`/api/v1/alerts/batch-state` 后端兼容端点保留，前端告警页改用组处置）。

**涉及模块**

- 后端：`crates/sentinel/src/api/alert_groups.rs`（新增）、`api/alerts.rs`、
  `api/dashboard.rs`、`api/mod.rs`（路由/OpenAPI）、`tests/alert_groups.rs`（新增）、
  `tests/alerts_filters.rs`、`tests/api_surface.rs`；OpenAPI `docs/openapi.json`。
- 前端：`web/src/routes/alerts/+page.svelte`、`web/src/lib/alerts/group.ts`（新增）、
  `filters.ts`、`columns.ts`、`triage.ts`、`shortcuts.ts`、`api/client.ts`、
  `api/schema.ts`、`overview/{filters,mode}.ts`、`dashboard/params.ts` 及相关单测；
  组件契约 `web/src/lib/components/alerts/alerts-groups.test.ts`（新增）。
- E2E：新增 `web/e2e/specs/alert-groups.spec.ts`（5 个常规用例 + 受
  `SENTINEL_ALERT_GROUP_SHOTS_DIR` 控制的截图用例，输出 7 张组视图截图；新增「收起组
  → 批量处置 → 重新展开/展开事件」缓存刷新用例）；适配
  `e2e/flows.ts`、`alerts-list.spec.ts`、`alert-detail-layout.spec.ts`、
  `auth-flow.spec.ts`、`roles.spec.ts`、`signature-localization.spec.ts`、
  `z-alerts-triage.spec.ts`。
- 文档：`docs/USER.md`、`docs/KNOWN_ISSUES.md`、`docs/PLAN.md`、`docs/HANDOVER.md`、
  `web/README.md`、`web/DESIGN_SCIFI.md`、`CONTEXT.md` 与本文件。

**行为变化 / 口径说明**

- 事件固定按 UTC 60 秒桶划分：同一分钟内多次签入（含不同规则）合并为 1 个事件，
  跨桶不合并。真实 replay 256 条告警在固定桶语义下得到 124 个事件（01:36 两笔
  事务落在同一桶），规则计数为 125/125/1；合成 perf 数据（50,000 条单组 + 256 条
  replay 形状数据）在隔离数据库 + debug 构建实测：组列表 warm 27.7ms、事件列表
  28.7ms、>5000 非 open 状态的回退扫描 45.8ms、>20000 成员上限拒绝 125.2ms。
- 筛选时间窗与其他筛选先于分组，缩小时间窗不会合并窗口外的告警；组列表
  `total_groups` 与事件列表 `total_events` 每页重新精确计算（受 ClickHouse 操作
  超时保护，超时返回 503）。
- 组列表/事件/组处置的 `status` 筛选在全局 `alert_state` 匹配或排除 id 超过 1000
  时返回 400（需清掉状态筛选），扁平 `/alerts` 保留有界扫描；组列表 triage 统计
  在全局非 `open` 状态超过 5000 条时回退成员扫描，单页成员超过 20000 条返回 400
  `field=filters`；其余限制见 `docs/KNOWN_ISSUES.md` §4.10。

**测试与门禁**

- Rust：`cargo test --workspace` **865 passed / 0 failed / 26 ignored**（含新增
  `tests/alert_groups.rs` 的路由/校验/事务/真实 ClickHouse ignored 用例；`alert_groups` ignored **3 passed**）。
- 前端：Vitest **77 个测试文件 / 990 个用例**全部通过（新增 `alerts/group.test.ts`、
  `components/alerts/alerts-groups.test.ts`，并更新 `requests`/`columns`/`filters`/
  `triage`/`overview`/`dashboard` 参数单测及残余修复相关单测）；合并 main #36 后按最终门禁实测同步。
- E2E：Playwright **24 个 spec / 110 passed**（默认，约 4.1m；设置
  `SENTINEL_ALERT_GROUP_SHOTS_DIR` 时含截图用例 **111 passed**，输出
  `alert-groups-collapsed-1440x900.png`、`alert-groups-events-1440x900.png`、
  `alert-groups-event-alerts-1440x900.png`、`alert-groups-drawer-1440x900.png`、
  `alert-groups-mixed-1440x900.png`、`alert-groups-narrow-320x700.png`、
  `alert-groups-narrow-720x900.png`）。
- 上述计数为合并 main #36 后全量门禁实测值（Rust `865 passed / 0 failed / 26 ignored`、
  `alert_groups` ignored `3 passed`、Vitest `77 文件 / 990 用例`、E2E `24 spec / 110 passed`，
  含截图用例 `111 passed`，约 4.1m）；其余门禁阶段以最终门禁记录为准。

**已知限制**

- 组视图状态筛选 1000 上限（WebUI 映射中文可操作提示，清除状态筛选后重试）、triage
  统计 5000/20000 上限、`total_*` 每页重算成本、跨库非事务与 TOCTOU、事件展开窗口
  求交、每告警一行审计（最多 2000 行/请求）、输入上限、组视图负责人列占位「—」与
  处置后子级展开复位等详见
  `docs/KNOWN_ISSUES.md` §4.10 与 `CONTEXT.md` 文末告警聚合小节。

### 总览页头与大屏时钟体验修复（2026-12-24）

**主要变化**

- 总览页头窗口分段（1 小时 / 24 小时 / 7 天）的选中项 1px 主色边框完整显示在
  相邻按钮之上，不再被相邻按钮边框覆盖；键盘聚焦相邻按钮时，2px 焦点轮廓收进
  按钮自身边框内，不遮挡选中项边框，按钮尺寸与间距不变。
- 总览页头「刷新」按钮在刷新中保持固定宽度：以叠放占位承载「刷新 / 刷新中…」
  两态文案，并同步 `aria-busy` 与可访问名称；刷新期间「大屏展示」、窗口分段与
  时间分布条不再左右跳动或被挤窄，预设切换与「自动 60s」切换的控件宽度也保持
  稳定。
- 安全态势大屏页头时钟改为两行结构化布局：上行「北京时间 + 日期」，下行等宽
  大号时间，左侧增加细分隔线；等宽数字在秒变化时不抖动，1280×720、1440×900、
  1920×1080 下不溢出，窄屏按既有断点收紧间距，≤1100px 维持隐藏时钟。
- 同步更新设计文档、已知问题、测试契约与浏览器回归用例，并补充截图核验。

### 告警详情地理信息小节（2026-12-23）

**主要变化**

- 告警详情抽屉在「基本信息」与「关联告警」之间新增「地理信息」小节，语义结构为
  `section`（`aria-labelledby`）+ `dl`/`dt`/`dd`，并列展示来源 IP 与目的 IP 的原始
  地址对照、国家/地区中文名（ISO 3166-1 alpha-2 转中文，形如「中国（CN）」）与
  ASN（形如「AS37963」）。
- 国家码为空且 IP 属于私网/保留地址（IPv4 `10/8`、`172.16/12`、`192.168/16`、
  `127/8`、`169.254/16`、`100.64/10`；IPv6 `::1`、`fe80::/10`、`fc00::/7`，兼容
  `::ffff:` 映射）时显示「内网地址，无地理归属」；公网地址无记录，或国家码为
  未知/占位值（如 `ZZ`、`-99`）时显示「未知」；ASN 缺失或为 0 显示「—」。空值与
  私网不隐藏、不伪造，原始 IP 始终保留对照。
- 移除扩展信息折叠区重复的「源国家 / ASN」「目标国家 / ASN」两行；折叠区 summary
  文案「扩展信息与原始告警记录」保持不变。
- 国家坐标/中文名表迁移到共享模块 `web/src/lib/geo/{countries,country}.ts`
  （Natural Earth public domain）；`web/src/lib/screen/geo.ts` 改为转发导出，保持
  大屏既有 import 与测试兼容；新增 `web/src/lib/alerts/geo.ts` 纯函数
  （`isPrivateOrReservedIp`/`formatCountryLabel`/`formatAsn`）。
- 本切片不改后端、OpenAPI 与 `schema.ts`；客户界面使用中性文案「地理信息」
  「国家/地区」，不引入上游品牌词。

**涉及模块**

- 前端：`web/src/lib/components/alerts/AlertDrawer.svelte`、`web/src/lib/alerts/geo.ts`
  （新增）、`web/src/lib/alerts/geo.test.ts`（新增）、
  `web/src/lib/alerts/geo-contract.test.ts`（新增）、
  `web/src/lib/geo/{countries,country,README.md}`（新增/迁移）、
  `web/src/lib/screen/{geo.ts,README.md,geo.test.ts}`、`web/src/lib/screen/aggregate.ts`、
  `web/src/lib/components/screen/{ScreenLiveFeed,ScreenTicker}.svelte`。
- E2E：`web/e2e/specs/alert-detail-layout.spec.ts` 新增地理信息小节顺序、mock 详情
  国家/ASN 展示与空国家私网提示用例；截图用例滚动到地理信息小节补充国家展示与
  私网提示各 4 张。
- 文档：`docs/USER.md`、`docs/THIRD_PARTY.md`、`web/DESIGN_SCIFI.md`、`web/README.md`、
  `docs/KNOWN_ISSUES.md`、`CONTEXT.md` 与本文件。

**测试与门禁**

- Vitest **75 个测试文件 / 956 个用例**全部通过（新增 `alerts/geo.test.ts` 11 个
  用例、`alerts/geo-contract.test.ts` 4 个用例）。
- Playwright E2E **23 个 spec / 102 passed**（设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时
  含截图用例 103 passed；`alert-detail-layout.spec.ts` 11 个常规用例 + 截图用例）。
- `scripts/ci.sh web openapi e2e embed` 通过：lint 通过、svelte-check 0 errors / 0
  warnings、OpenAPI contract up to date、embed 退出码 0。

### 设置页保存生效：移除配置版本/草稿/回滚入口与 API

**主要变化**

- 设置页去掉「配置文件版本 / 应用版本 / 草稿状态 / 版本历史 / 版本差异 / 回滚」
  概念与入口：顶层标签页由 7 个改为 6 个（配置编辑 / 时间同步 / 导入导出 / 用户 /
  审计日志 / API 令牌，删除「应用与版本」）；摘要卡只保留「生成文件状态」（drift）
  与「需要重启才能生效」，删除「已应用版本」「草稿状态」、草稿横幅、版本差异面板、
  应用结果/版本面板与版本历史/回滚面板；「放弃草稿并加载最新配置」改为「放弃更改
  并加载最新配置」；「重新生成配置文件」移入配置页 drift 卡片（仍作为整份替换入队，
  保留冲突确认框）。
- 保存模型：修改配置后点击顶栏「保存」即生效（沿用统一暂存队列：字段/密钥编辑
  入队 → `PATCH /api/v1/settings` → `POST /api/v1/settings/apply` → `needs_restart`
  时自动重启一次并等待健康恢复；失败保留当前生效配置与队列项可重试）；结果未知的
  apply 改为重新读取设置与 `applied_version`/`last_apply` 核对，不再查询版本列表。
- 导入/导出：导入仍作为整份替换项入队，保存应用后生效；导出为当前生效配置的
  脱敏 TOML，不含版本号，导出文件名去掉版本后缀；界面展示保持清洗（上游地址显示
  「上游地址见关于与许可」），复制/下载仍保留原始上游地址（仅密钥脱敏）。
- 后端 API：删除 `GET /api/v1/settings/versions`、`GET /api/v1/settings/versions/{version}`
  与 `POST /api/v1/settings/rollback`；`SettingsResponse` 删除 `draft_pending`、
  `diff`、`last_applied_at`，保留 `applied_version`（内部序号，仅供保存流程核对，
  UI 不展示）并新增 `last_apply`；`SettingsApplyResponse` 删除 `version`、`status`、
  `diff`、`draft_pending`、`source_version`；`SettingsExportResponse` 删除 `version`；
  `ApplyOutcome.message` 改为 `configuration applied`；审计 `settings.apply`/
  `settings.import` 的 `object_id=None`，删除 `settings.rollback` 路径；
  `/api/v1/system/ntp/apply` 409 的审计 reason 与错误文案改为未保存生效配置语义
  （`pending_changes`）。
- 内部保留：不做破坏性迁移，SQLite `config_versions`/`settings_desired`、递增序号、
  applied/rejected/superseded 行、`files` 哈希、内部 diff、CLI `config export` 与
  `schema status`（`applied_config_version`）、backup manifest 的 `applied_version`、
  升级/回滚脚本与 drift 检测继续使用内部记录；仅不再有用户可见版本历史/详情/回滚
  或响应中的版本/草稿/差异字段。
- 文案与翻译：设置页与 pending 源文件不含配置版本历史/草稿/差异/配置回滚入口与
  措辞（规则版本字段与历史审计翻译除外）；409 提示改为
  「存在尚未保存生效的配置更改，请先保存配置后再下发」语义；500 `apply_failed`
  提示保留当前生效配置并请修正后重试；503 `host_control_failed` 去掉版本历史措辞
  （主机控制失败详情见审计日志）；审计动作 `settings.update` 中文显示「保存配置」，
  `settings.rollback` 仅保留历史审计记录翻译；OpenAPI 与前端类型重新生成。

**涉及模块**

- 前端：`web/src/routes/settings/+page.svelte`、设置域组件（删除
  `SettingsVersionsPanel.svelte`、`SettingsApplyResultPanel.svelte` 与无调用方的
  `SettingsDiff.svelte`，`settings/diff.ts` 纯函数保留）、`web/src/lib/pending/`
  与 `web/src/lib/settings/`、`web/src/lib/ntp/ntp.ts`。
- 后端与契约：settings/ntp API 路由、DTO、审计与 OpenAPI（`docs/openapi.json`）、
  `web/src/lib/api/schema.ts`；内部存储与 CLI/backup/schema 相关逻辑不改。
- 测试：Rust 设置/API/备份/规则/CLI 受影响用例、Vitest 设置/pending/ntp/API 用例、
  Playwright E2E（改用 `settings-page` 加载标志，移除版本页/回滚断言，新增静态
  文案防回归；`rules-auth-key` 改用现存 API 验证密钥不回显）。
- 文档：`docs/USER.md`、`docs/ADMIN.md`、`docs/UPGRADE.md`、`docs/RUNBOOK.md`、
  `docs/INSTALL.md`、`docs/HANDOVER.md`、`docs/KNOWN_ISSUES.md`、`docs/UAT.md`、
  `docs/THIRD_PARTY.md`、`web/README.md`、`web/DESIGN_SCIFI.md`、`CONTEXT.md`、
  `deploy/rules/README.md`（历史验收/证据文档与既有 CHANGELOG 条目保持原样）。

**行为变化**

- 设置页不再提供配置版本历史、版本差异、草稿状态、已应用版本或回滚入口/API；
  修改配置点顶栏「保存」即生效，需要重启的项保存后自动重启；导入仍由整份替换
  入队后保存应用；导出只反映当前生效配置且不含版本号。
- 失败与安全语义不变：apply 失败保留当前生效配置与待保存队列项，secret 不回显、
  不写入页面存储/导出/日志/审计，NTP 下发失败与补偿、drift 检测与重新生成、
  权限/CSRF/审计规则保持原有边界；历史审计中既有的 `settings.rollback` 记录仍可读。

**测试与门禁**

- Rust：`cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings`
  通过；`cargo test --workspace` **848 passed / 0 failed / 23 ignored**（`sentinel`
  lib 610 passed / 3 ignored、`settings_management` 52 passed、`api_surface` 11
  passed / 1 ignored；其余目标随全量输出通过）。
- 前端：`scripts/ci.sh web` 通过（`eslint .` 通过、`svelte-check` 0 errors / 0
  warnings、Vitest **75 个测试文件 / 947 个用例**全部通过）；`pnpm -C web build`
  与 `scripts/ci.sh embed` 通过（release 构建成功，WebUI 资源嵌入
  `target/release/sentinel`）。
- 契约：`bash scripts/openapi-check.sh` 通过（OpenAPI contract up to date）。
- E2E：Playwright **23 个 spec / 102 passed**（约 3.5m；`SENTINEL_TEST_CLICKHOUSE=1`
  真实 `sentinel serve` 与 ClickHouse；受控截图用例未开启）。
- ClickHouse：`SENTINEL_TEST_CLICKHOUSE=1` 时 ignored `clickhouse_migrate`
  6 passed、`overview` 1 passed；完整 `scripts/ci.sh` 首轮在 clickhouse 阶段因既有
  并行锁/时序问题失败 2 例（`a_cancelled_migration_releases_the_lock` 15 秒超时、
  `concurrent_migrations_apply_once` 报锁被接管），单独重跑该阶段全部通过，未放宽
  断言。
- UAT：自动 smoke 步骤 g 通过（设置读取 → PATCH/apply → 导出/导入保存应用）。
- 截图：设置页深浅主题 × 1440×900 / 720×900 / 320×700 共 6 张视口截图验证通过
  （无横向溢出）。

### 全站写操作统一暂存内核与顶栏统一保存（PR4）

**主要变化**

- 新增仅浏览器内存的“待保存”队列与顶栏保存交互：设置页写操作编辑/确认后即时
  进入队列（不持久化、编辑时不发写请求），顶栏主题切换旁新增「保存」按钮与
  「保存队列」按钮，点击后打开跨路由保持的保存队列面板。保存按钮带状态
  （`idle`/`staged`/`saving`/`applying`/`restarting`/`success`/`partial-failure`/
  `error`）、待保存/失败/阻塞计数与忙碌态；面板展示分组队列项、固定阶段进度
  （校验更改 → 业务写入 → 写入并应用配置 → 重启服务 → 配置后动作 → 规则任务 →
  一次性凭据 → 完成）、危险操作汇总、自动重启提示、单项定位/撤销、撤销全部、
  重试失败项、丢弃失败项与刷新基线。
- 保存自动执行完整阶段管线：配置阶段先 `PATCH` 再自动 apply；需要重启（apply
  返回 `needs_restart` 或队列含手动重启）时合并为一次自动重启并等待健康恢复，
  期间页面/接口可能短暂不可用（最长约 90 秒）；约 150 秒未恢复时面板提供继续
  等待、重试检查与诊断，不自动回滚也不重复发送重启。结果未知的 apply 先查询
  版本核对（出现新已应用版本按成功，出现更新的被拒绝版本判失败并保留草稿），
  基线完全不可用时保守重试、不误判成功。
- 失败语义：部分成功不自动回滚，成功项清除、失败/阻塞项保留可重试；401、403
  （含 CSRF 失效）与断网停止后续项并保留队列；短 429（`Retry-After` ≤30 秒）
  自动等待并重试一次，否则该项失败并提示稍后重试；依赖失败的动作标记为阻塞并
  跳过。危险操作确认移到加入队列时，保存时不再二次确认。
- 会话与安全：退出登录/切换用户前队列非空需确认丢弃，保存/重启检查中禁止退出；
  `beforeunload` 提示未保存更改，保存过程提示勿关闭页面。
- 设置域接入：配置字段与 NTP 字段合并入同一配置队列项；服务重启、规则重载、
  显式 NTP 下发、重新同步与 syslog 测试改为入队动作；导入、版本回滚、重新生成
  与 drift 修复作为整份替换项入队（与字段暂存互斥，确认后替换）；导入密钥只保留
  在内存中，支持按中文别名模板带入并还原为原始键名（原始键亦可）。导出/复制/
  下载保持只读即时；配置编辑不再提供旧“保存草稿”“应用配置”入口，保留“重置
  更改”、版本历史、差异与 drift 查看。
- 设置页控件样式统一：新增 `.input-sm`（28px 紧凑选择/输入）、`.input-area`
  （多行文本/密钥覆盖）、`.checkbox`/`.radio` 共享类，`.field-label` 统一为
  12px 中等字重 `ink-2`，`.input` 系列加入 `transition-colors duration-150`；
  迁移组件与未迁移的用户/令牌/审计面板均改用共享类，不新增 JS 表单组件。
- 顶栏窄屏适配：保存按钮 `<sm` 只显图标与状态圆点、保存队列按钮在各宽度以紧凑
  图标按钮可见、品牌区 `<sm` 隐藏以保留导航宽度。

**涉及模块**

- 前端暂存内核：`web/src/lib/pending/`（`types.ts` 项/状态/阶段/错误模型、
  `queue-core.ts` 合并/互斥/撤销/重置/选择器纯逻辑、`queue.svelte.ts` runes
  store、`executor.ts` 阶段管线与重试分类、`save.svelte.ts` 单飞控制器）。
- 保存 UI 与外壳：`web/src/lib/components/save/`（`SaveButton`、`SavePanel`、
  `save-display`）、`web/src/lib/components/AppShell.svelte`（保存面板挂载、
  退出确认/保存中提示、用户队列属主、`beforeunload` 生命周期）。
- 设置域组件：`web/src/routes/settings/+page.svelte` 与 `NtpPanel`、
  `SettingsForm`、`SettingsTransferPanel`、`SettingsVersionsPanel`、
  `ServiceControlPanel`、`SettingsSyslogTestPanel` 等改为入队；用户/令牌/审计
  面板保持即时写并统一样式类。
- 样式：`web/src/app.css`（`.field-label`/`.input`/`.input-sm`/`.input-area`/
  `.checkbox`/`.radio`）。
- 测试：新增 `web/src/lib/pending/{queue-core,executor,save-contract}.test.ts`、
  `web/src/lib/components/save/save-ui.test.ts`、
  `web/src/lib/components/settings/{settings-pending,settings-controls}.test.ts`、
  `web/e2e/mocks.ts` 与 `web/e2e/specs/save-flow.spec.ts`；更新既有 E2E
  （`ntp-settings`、`service-control`、`rules-auth-key`、`auth-flow`、
  `open-mode`、`top-nav`、`info-hint` 等）为队列语义。
- 文档：`docs/USER.md`、`docs/ADMIN.md`、`docs/KNOWN_ISSUES.md`、
  `web/README.md`、`web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`、
  `docs/INSTALL.md`、`docs/UPGRADE.md`、`docs/RUNBOOK.md`、`CONTEXT.md`。
- 无后端、API、OpenAPI 或数据库迁移变更。

**行为变化**

- 设置页原先“保存草稿 → 到应用与版本点击应用”“操作后立即请示 helper”的即时
  写入流程，改为编辑/确认入队 → 顶栏「保存」统一自动应用（按需自动重启）；
  NTP 字段保存应用时由后端按需自动下发主机，无需再单独点击下发。
- 导入密钥覆盖支持中文别名模板（`中文别名=***`，原名亦可），提交前还原；密钥
  只保存在内存，不写本地存储、版本快照或审计。
- 未迁移域保持原有即时写行为：告警处置/批量处置/抑制、资产与网段、用户管理、
  API 令牌、规则页的更新/回滚。

**测试与门禁**

- Vitest **66 个测试文件 / 879 个用例**全部通过；Playwright E2E **22 个 spec /
  92 passed**（新增 `save-flow.spec.ts` 8 个用例：入队零写请求、顶栏保存
  PATCH→apply→按需自动重启 mock→health 恢复、撤销同步、失败保留与重试、跨路由
  定位、退出确认、危险操作入队与保存执行）。
- 门禁 `scripts/ci.sh web openapi e2e embed` 通过：lint 通过、svelte-check 0
  errors / 0 warnings、OpenAPI contract up to date、embed 退出码 0。

**未迁移与限制**

- 暂存队列仅存在浏览器内存，刷新/关闭会丢失未保存更改；`beforeunload` 提示不
  保证所有浏览器都弹窗。
- E2E 中真实服务重启与真实 NTP 主机下发使用路由 mock，避免触发宿主机控制
  helper；真实重启恢复/超时/阻塞场景由 Vitest 与后续手工验证覆盖。重启等待超时
  约 150 秒，优雅停止可能更久；结果未知核对在基线完全不可用时可能保守重试而
  多生成一个版本（不会误判成功）。
- 后续扩展点已预留：规则页 202 任务阶段（`rule-tasks`）、一次性凭据阶段
  （`credentials`）、业务写入阶段（`business`）以及告警/资产/用户令牌/规则页
  动作接入 `actionHandlers`。

### Suricata TLS EVE extended 与 SAN 入库（2026-12-23，分支 `detection-audit`）

- 根因：三份 Suricata 配置（AF_PACKET/AF_XDP 模板与回放内嵌 `replay.yaml`）的 eve-log 为裸 `- tls`，无 `extended: yes`，也没有 `app-layer.protocols.tls` 的 ja3/ja4 开关；线上 EVE TLS 事件因此只有基础证书字段、无证书流一直为 `tls:{}`，缺 SNI/version/fingerprint/serial/notbefore/notafter 与 JA3/JA3S/JA4（SAN 本来在裸 `- tls` 就输出）。
- 修复：三份配置改为 `- tls` 并设置 `extended: yes`，同时新增 `app-layer.protocols.tls` 的 `enabled`/`ja3-fingerprints`/`ja4-fingerprints`；`sentinel-eve` 的 `Tls` 新增 `subjectaltname`（兼容字符串数组与单个字符串，缺失/`null` 为空列表），`tls_row` 映射到 `subject_alt_names`；`fixtures/eve/tls.jsonl` 增加 `"tls":{}`、basic 与 extended 样例；补充模型/入库/渲染/回放断言；Web 流事件空 SNI 显示改为 `—`。
- 影响与上线要求：已有部署需重新 render/apply Suricata 配置并重启 Suricata 后，新事件才输出扩展字段；历史 ClickHouse 数据不回填。
- 验证结果（rebase 到 #29 合并后的 main）：`scripts/ci.sh fmt clippy openapi replay web e2e embed` 与真实 ClickHouse 的 `clickhouse` 阶段全部通过；Vitest **67 个测试文件 / 881 个用例**全部通过（新增 `format.test.ts` 2 个用例）；Playwright E2E **22 个 spec / 92 passed**；svelte-check 0 errors / 0 warnings；`cargo test -p sentinel-eve` 9 unit + 13 integration + 1 doctest 通过；`cargo test -p sentinel` 按既有约定跳过两条测试机 `/var/lib/sentinel` 既有环境失败用例，`sentinel` lib 609 passed / 3 ignored / 1 filtered、`settings_management` 54 passed、`api_surface` 9 passed / 1 ignored / 1 filtered；真实 ClickHouse 的 `clickhouse_migrate` 6 passed、ignored `overview_aggregates_empty_and_populated_windows` 1 passed；隔离渲染三份配置 `suricata -T` 均通过，临时目录已清理。

### 安全态势大屏 `/screen` 与 `cobe` 许可/署名（2026-12-23）

- 新增登录后独立渲染的全屏安全态势大屏 `/screen`：`web/src/routes/screen/+page.svelte`、`web/src/lib/components/screen/{ScreenHeader,ScreenGlobe,ScreenLiveFeed,ScreenStatsPanel,ScreenTicker,ScreenTypePanel}.svelte` 与 `screen.css`、纯逻辑模块 `web/src/lib/screen/*`（含国家坐标表 Natural Earth public domain 说明）。`web/src/routes/+layout.svelte` 为 `/screen` 增加独立分支，保留登录守卫（匿名跳 `/login?redirectTo=%2Fscreen`），不套 AppShell；`OverviewHeader.svelte` 在总览页头新增「大屏展示」入口（`a[href="/screen"][target="_blank"][rel="noopener"]`）。页面固定全屏深色布局（1920×1080/1440×900/1280×720 无横向与整页纵向滚动），包含北京时间时钟、态势总览统计、近 60 分钟趋势、攻击来源 TOP5、三维地球（源/目标标记与攻击弧线、最多 10 个中文国家标签、无 WebGL 中文降级、reduced-motion 静态）、实时攻击事件流、攻击类型分布与底部滚动事件条；真实模式首屏读取最近 200 条告警并接入 SSE `/api/v1/stream/alerts`（新告警实时插入事件流并高亮、重连缺口补拉），空数据/无国家码/API 错误有中文提示与重试；`?demo=1` 使用静态演示数据（不请求告警接口与 SSE，页头标注「演示数据 / 非真实告警 / 演示模式」）。客户界面可见文本与 DOM 属性不暴露 `cobe`、上游库名、`/api/v1` 或原始字段名。
- 依赖与许可：`web/package.json`/`pnpm-lock.yaml` 新增 `cobe@2.2.1`（MIT，`shuding/cobe`），用于 `/screen` 三维地球。`/about`「关于与许可」WebUI 组件区新增 `cobe`（MIT）与地图纹理署名（Wikimedia `World map blank without borders`，作者 Crates，CC BY-SA 4.0 许可链接，指向具体文件页）；`docs/THIRD_PARTY.md` §3/§7 补 cobe 许可、地图纹理署名与 2026-12-23 核对记录；`docs/SUPPLY_CHAIN.md` 同步 SBOM 为 606 个 `components`（372 cargo + 234 npm linux-x64，含根组件 607）与 5 个生产依赖，`docs/sbom/sentinel-sbom.cdx.json` 已重新生成并通过 `--check`。
- 测试：新增 Vitest 6 个文件（`web/src/lib/screen/{aggregate,demo,format,geo,globe,screen-contract}.test.ts`），远程隔离目录 Vitest 66 个测试文件 / 806 个用例全部通过；`about-footer.test.ts` 与 E2E `about-license.spec.ts` 同步 cobe/地图链接/CC BY-SA 4.0（作者 Crates 与许可链接）与最后更新日期。`web/e2e/ch.ts` 的 `SeedAlert` 与 `insertAlert` 支持可选 `srcCountry`/`dstCountry` 写入 ClickHouse 国家码列（既有种子仍为空串）。新增 E2E `web/e2e/specs/screen.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_SCREEN_SHOTS_DIR` 控制的截图用例，局部启用 SwiftShader WebGL 参数）：匿名跳转与独立渲染、demo 无告警请求/SSE 与演示标记/非零统计/中文国家标签/WebGL canvas 截图像素校验（测量时隐藏 `.sc-globe-labels`，PNG 解码统计青色点阵与暖色弧线）、WebGL 上下文丢失中文降级、真实模式无国家码提示（mock）与插入 RU→CN 国家码告警经 SSE 秒级出现在事件流并渲染地球标签/弧线、503→重试恢复与流首次 `open` 补拉、总览「大屏展示」入口属性与新标签打开、三视口无横向/整页纵向溢出、reduced-motion 静态渲染（两次标签投影一致）与去痕扫描（含 `style` 属性与 `document.head` 的 `style`/`link` 不含 `cobe`/`--cobe-`）；`afterAll` 清理插入告警；截图用例在真实与 demo 模式下按 1920×1080/1440×900/1280×720 输出 `real-*.png`/`demo-*.png`。`playwright test --list` 显示 22 files / 92 tests，E2E 实跑 22 个 spec / 92 passed（设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 93 passed）。
- 文档：同步 `CONTEXT.md`（新切片说明与 SBOM/Vitest/E2E 计数）、`web/README.md`、`web/DESIGN_SCIFI.md`（§5.11 `/screen` 视觉例外）、`web/DESIGN_OVERVIEW.md`、`docs/USER.md`（新增 §8.1 安全态势大屏说明）、`docs/KNOWN_ISSUES.md`（WebGL 降级/上下文丢失、标签重叠、SSE 竞态与补拉覆盖说明等已知限制与计数）、`docs/THIRD_PARTY.md`、`docs/SUPPLY_CHAIN.md` 与本文件。验证：测试服务器 20.99 隔离目录实跑 `scripts/ci.sh web openapi e2e embed` 全部通过（eslint/svelte-check 0 errors / 0 warnings、Vitest 66 files / 806 tests、Playwright 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 93 passed；release 二进制嵌入 WebUI）与 `python3 scripts/sbom.py --check --output docs/sbom/sentinel-sbom.cdx.json` 通过（606 components）。

> 注：合并 #29/#30 与大屏后全量门禁实测（2026-12-23）：Vitest **73 个测试文件 / 941 个用例**全部通过；Playwright E2E **23 个 spec / 100 passed**（约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed；`playwright test --list` 默认 23 files / 100 tests、设 `SENTINEL_SCREEN_SHOTS_DIR` 时 23 files / 101 tests）；`scripts/ci.sh web openapi e2e embed` 与 `python3 scripts/sbom.py --check` 通过（606 components，含 `cobe@2.2.1`）。上方大屏段中的 Vitest 66 文件 / 806 用例、Playwright 22 spec / 92 passed 为大屏单分支合并前基线。

### 规则签名中文显示与原文可查（2026-12-23）

- 后端签名中文映射：内置种子 `deploy/labels/signature_zh.tsv` 新增 6 条（共 73 条）；`SEED_VERSION` 升至 `2`，升级/启动时按版本标记在一个事务内 upsert 种子并仅刷新 `source='seed'` 行，保留 `manual`/`import` 行，当前版本跳过（操作员清空后同版本重启不回灌）。新增固定句式模板翻译：ThreatFox（`botnet C2 traffic` / `payload delivery` / `credit card skimming`，`ip:port` / `domain` / `url`，家族可缺省，`Unknown malware` 显示为“未知恶意软件”）、SSLBL 证书（`C&C` / `MITM` / `malware distribution` 或家族名）、URLhaus 下载链接、Feodo C2（`online`/`offline`）与 IPsum 固定消息；精确表行优先于模板，模板输出不含上游品牌名。
- API 契约：`RuleEffectivenessItem`、`ProfileSignatureItem`、`ProfileRecentAlert` 新增可空 `signature_zh`（精确映射未命中且内置签名模板未匹配，或签名为空/描述为空时为 `null`）；规则有效性 `q` 搜索同时匹配种子映射与模板生成的中文标签（与英文原文/分类/来源/方向一样不区分大小写，过滤/分页/统计口径一致）。同步 `docs/openapi.json` 与 `web/src/lib/api/schema.ts`。
- 前端显示：告警列表、告警详情、规则有效性、总览与资产画像的规则签名以中文标签为主标题；英文原文（上游品牌名按去痕规范脱敏）可查：告警列表签名单元格的 `title` 同时包含中文与清洗后的英文原文，告警详情抽屉与规则有效性在中文标题下方显示「原文：…」，总览与资产画像保留清洗后的英文原文行或 `title`。未命中模板的签名保留清洗后的英文，不编造翻译；告警列表在未翻译签名下方增加次要信息「中文分类 · 中文规则来源」，已翻译签名不加该行。
- 客户界面去痕：新增 `sanitizeSignatureText` 与保留换行/缩进的 `redactUpstreamNames`，大小写不敏感地移除/替换上游品牌词（ThreatFox、SSLBL、URLhaus、Feodo Tracker/Feodo、abuse.ch 及 `*.abuse.ch` 域名（含 `https://` 整段 URL）、ET Open、Emerging Threats/`emergingthreats.net`、`emergingthreats`/`feodotracker` 紧凑写法、et/open、Suricata、ClickHouse；IPsum 含小写 `ipsum` 的上下文清洗，仅在引号/空白/逗号/括号或行尾边界替换，并保留普通英文短语 `lorem ipsum`；MaxMind/GeoLite/DB-IP 替换为中性中文），保留 `ET <class>` 前缀与其余英文语义；仅品牌被清空时回退「规则签名」，空签名在 `signatureLabel` 返回空串以保留下游空值占位。告警列表 `aria-label`/`title`、详情抽屉（含“原始数据” JSON 与“原始告警记录” `<pre>` 展示前去痕）、关联告警、规则有效性、总览、驾驶舱、资产画像与时间线告警摘要等客户界面统一走清洗后文本或清洗辅助函数。API 与导出字段仍保留原始 `signature`；规则版本 diff 的完整规则原文保持原样以便审计。
- 资产画像：`ProfileRecentAlert` 返回 `signature_zh`，前端行结构新增 `signatureZh`，近期告警显示中文主标题 + 清洗后的英文原文（`title` 同时包含两者）。
- 文档：`docs/USER.md`、`docs/ADMIN.md`、`deploy/labels/README.md`、`docs/UPGRADE.md` 同步种子版本化重导入（种子分类计数 73 条 = SENTINEL 3 / E2E 5 / ET 65；旧库 `seed_imported=1` 首次升级恢复缺失种子行且不动 manual/import）、模板翻译、去痕（含原始数据/原始告警记录展示前）与中文搜索说明及维护注意（TSV 删除旧行不删库内旧 `seed` 行；种子变化须递增 `SEED_VERSION`；迁移 0005 注释因 sqlx 校验和保留不改）。
- 新增/更新测试：`web/src/lib/alerts/format.test.ts` 覆盖 `sanitizeSignatureText`（5 类品牌、`ET` 不受影响、中性替换、空/仅品牌、域名/`emergingthreats.net`/`emergingthreats`/`feodotracker`/IPsum 大小写与 `lorem ipsum` 上下文边界）、`redactUpstreamNames`（JSON/EVE 去痕保留换行缩进与非品牌内容，含小写 `ipsum` 与整段 URL）、`signatureLabel`/`signatureOriginal`/`signatureTitle` 去痕及空值占位；`web/src/lib/assets/profile.test.ts` 覆盖近期告警 `signatureZh`；Rust 单测覆盖纯 ASCII `q` 经精确标签表命中中文标签中的纯 ASCII 词；E2E `web/e2e/specs/signature-localization.spec.ts` 增加真实 ThreatFox 模板中文与模板未命中带品牌英文告警、展开“原始数据”与加载带品牌 raw JSON 的原始告警记录后 `<pre>` 非空且无禁词断言，以及规则有效性中文搜索。2026-12-23 合并 #27 后测试服务器门禁：`scripts/ci.sh fmt clippy openapi web e2e embed` 与 `clickhouse` 阶段全部通过；Vitest 60 个测试文件 / 746 个用例，Playwright E2E 21 个 spec / 84 passed；`sentinel` lib 607 passed / 3 ignored；独立集成测试 `api_surface`（`crates/sentinel/tests/api_surface.rs`）9 passed / 1 ignored / 1 filtered（按既有约定 `--skip` 掉读取测试机 `/var/lib/sentinel` 的 `reads_are_open_to_every_role_and_settings_are_admin_only`，见 `docs/KNOWN_ISSUES.md` §4.8）；两条既有测试机环境失败用例（`backup::tests::force_cleanup_guard_rejects_dangerous_directories` 与上述 `api_surface` 读取 `/var/lib/sentinel` 的用例）属测试机既有环境问题，与本次改动无关，按约定跳过，未改权限/测试；真实 ClickHouse 的 `clickhouse_migrate` 6 passed 与 ignored `overview_aggregates_empty_and_populated_windows` 1 passed。

### 总览最近告警与告警详情抽屉重排（2026-12-23）

- 总览「最近告警」改为显示窗口内所有级别的最新最多 10 条告警（不再只限高危），标题与空态文案同步为「最近告警」「窗口内没有告警」；`/api/v1/overview?window=1h|24h|7d` 的 `recent_high` 仍按 `ts` 倒序截断 10 条，新增边界回归测试覆盖早于 24 小时（`now - 2d`）的记录在 1h/24h 被排除、在 7d 计入总数且 10 条上限与排序成立；筛选视图的模块说明与文档用语同步为「最近告警」。
- 告警详情抽屉重排为「信号带 → 头部（级别 badge、状态 LED/文字、签名标题、传感器与告警 ID、五元组、导出 JSON/关闭）→ 处置 → 基本信息 → 关联告警 → 时间线 → 抓包取证 → 抑制 → 扩展信息与原始告警记录」，处置区保持在滚动区首块；窄屏与 1440/720/320 宽度下无横向溢出。
- 关联告警新增四组摘要带（同流/同五元组/同源/同目标，四组合计、去重后条数、跨组重叠与截断提示）与可折叠分组（原生按钮 + `aria-expanded`/`aria-controls`，组头显示组名、条数、主要签名与最近时间；默认按时间倒序展示前 3 条，其余每次 +20 增量展开，最多 200 条）；组内 `primarySignature` 自行按时间排序后计数（平局取最新，不依赖调用方预排序）；四组全空只在分组区域显示一处「窗口内未发现关联告警。」；DOM 测试 id/面板 id 改用中性 key（`flow`/`five-tuple`/`src`/`dst`），不暴露后端字段名。
- 时间线改为前 5 条预览 + 每次 +20 增量展开，保留可滚动高度与截断提示；关联分组与时间线展开到最后一批、按钮消失时，焦点移到新显示的末行按钮/条目。
- 抽屉模态焦点与快捷键：新增 `modalFocus`（标题初始焦点、面板内 Tab 循环、Escape 单次关闭），modal 专用可聚焦选择器包含原生 `<summary>` 且共享 `FOCUSABLE_SELECTOR` 保持原样；抽屉打开时页面级快捷键（`/`、`j`/`k`、`Enter`、`a`、`c`）全部屏蔽，仅 `Esc` 关闭抽屉；抽屉内打开的 InfoHint 在焦点位于其触发器/说明内时优先消费第一次 `Esc`（关闭浮层并归还触发器焦点，抽屉保持打开），再按一次才关闭抽屉；关闭抽屉会把焦点归还最初打开它的列表行（经关联行切换告警后关闭也回到列表对应行）。相关行为同步至 `web/DESIGN_SCIFI.md`、`docs/USER.md` 与 `CONTEXT.md`。
- 测试：`related.test.ts` 覆盖中性 DOM key、自排序 `primarySignature` 联合行为与空态文案；`shortcuts.test.ts` 覆盖抽屉打开时全部页面级快捷键屏蔽；E2E `alert-detail-layout.spec.ts` 新增抽屉内快捷键屏蔽、InfoHint `Esc` 优先级、空关联单处提示、关联行切换后关闭焦点归还、末批展开/时间线焦点、并更新中性选择器与键盘断言；后端 `overview.rs` 增加 24h 窗外边界告警与 7d 上限/排序断言。最终门禁：Vitest 60 个测试文件 / 741 个用例通过，Playwright E2E 20 个 spec / 81 passed，真实 ClickHouse 的 ignored `overview_aggregates_empty_and_populated_windows` 1 passed。

### 客户主界面文案去开源痕迹（2026-12-21）

- 客户主界面改用功能化中文术语：Suricata→检测引擎、ClickHouse→数据存储（事件上下文用事件存储）、EVE→事件、EVE 延迟→事件延迟、原始 EVE→原始告警记录、spool→缓存/待写入缓存、SID/signature_id→规则编号、signature→规则签名、event_type→事件类型、severity/sev1–sev4/severity=1→严重级别/严重、open 状态→待处理状态、flows→流记录、triage→告警处置/处置、Auth-Key→访问密钥、`sentinel serve`→Sentinel 服务；界面不再主动展示开源组件名与上游情报源实现说明，服务控制确认框中的 Suricata 改为检测引擎、「重载 Suricata 规则」改为「重载检测规则」。
- 规则源映射为功能化中文名与说明：`et/open`→通用威胁检测规则、`abuse.ch/sslbl-cert`→恶意证书指纹规则、`abuse.ch/threatfox`→恶意软件情报规则、`abuse.ch/urlhaus`→恶意 URL 拦截规则、`ipsum`→恶意扫描 IP 规则、`local`→本地自定义规则、`abuse.ch/feodotracker`→僵尸网络 C2 规则（历史兼容）、`abuse.ch/sslbl-ja3`→恶意 TLS 指纹规则（历史兼容）。格式标签同步为检测规则、规则归档、CSV 威胁列表、IP / CIDR 列表；规则源行不再展示上游 URL 与品牌许可长摘要，改为链接到「关于与许可」（`/about`）。
- 合规内容保持不变：`/about` 页面本体、页脚合规区（MaxMind 完整署名句、DB-IP 链接 `https://db-ip.com`）保持可达，`docs/THIRD_PARTY.md` 与 `deploy/rules/LICENSES.md` 中的真实上游来源、许可与署名事实保持不变。
- 同步用户、管理员、部署与设计文档中的界面引用及对应测试断言；测试计数以最终门禁结果为准。
- 第二轮修复补齐：设置页规则源区块提供「关于与许可」(`/about`) 链接；规则源未配置访问密钥时统一提示「需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。」；规则有效性来源筛选支持中文显示名或原始标识；`/sensor` 移除原始 JSON 折叠区（`formatSensorJson` 已删除），界面统一为「抓包模式 / 抓包文件 / 工作进程 / 缓存」与「主机时间同步服务」；告警抽屉标题为「扩展信息与原始告警记录」「原始数据」，抓包文件引用显示为状态文字而不展示路径；设置差异与版本快照默认展示清洗后内容（上游地址显示「上游地址见关于与许可」），导出/复制/下载原始 TOML 的契约仍保留；生成文件名功能化、版本状态中文展示、审计动作/对象/结果/详情与角色显示中文化（未知详情字段显示「其他信息」，`match_type`/`weekdays`/`reason` 中文化并清洗内部原因），审计占位符改为「例如 应用配置」，登录页与 Shell 副标题改为「被动网络安全监测 · 监听台」；设置 DOM 属性移除 `data-config-key`/`data-rule-source` 等原始键/源属性，访问密钥标签使用规则源功能显示名；用户面板错误中文 fallback；告警处置/批量处置/抑制错误统一中文映射；规则有效性搜索 `q` 与来源筛选支持中文显示名或原始标识；设置差异/版本快照继续按展示清洗，导出/复制/下载原始 TOML 契约保留；设置页规则源与规则页均提供 `/about` 入口。
- 最终门禁：Vitest **59 个测试文件 / 731 个用例**全部通过，Playwright E2E **19 个 spec / 72 passed**（新增 `no-upstream-names.spec.ts`，断言关键页面不出现开源名，排除 `/about` 与页脚合规区）。

### WebUI 说明浮层 InfoHint 与 NTP 设置试点（2026-12-21）

- 新增通用说明浮层 `web/src/lib/components/InfoHint.svelte`（定位纯函数
  `web/src/lib/components/infohint-position.ts`）：把字段/区块旁常显的次要说明收进
  圆圈感叹号（`!`）图标触发器（24×24 按钮，`aria-label` 为 `查看「{label}」说明`
  或 `查看说明`），默认不占版面；支持 hover/focus 显示、点击常显切换、移开鼠标保持
  常显、再次点击关闭、动态空 `text` 自动关闭并清理监听、全页单实例
  （`window` CustomEvent `sentinel:infohint-open`）、`role="tooltip"`、稳定 marker
  `data-info-hint-root/trigger/tooltip` 与 `data-placement`（`bottom`/`top`）。
  `aria-controls` 仅打开时指向浮层；字符串内容额外渲染常驻
  `<span id="${id}-desc" class="sr-only">` 描述并由触发器 `aria-describedby` 常驻
  关联，snippet 打开时指向浮层 `id`；空/纯空白 `id` 回落 `info-hint-${$props.id()}`；
  `title` 仅原生透传，避免与浮现文案重复。
- 浮层通过 `use:portal` Svelte action 挂载到 `document.body`（卸载时移除，源码中与
  根 span 平级，根元素不再含 `div`）：`fixed z-[60]` 不受 sticky 顶栏 `z-30` 等
  父级堆叠上下文限制，也不受祖先 `overflow`/`transform`/`contain` 的裁剪与 fixed
  包含块影响；保留 CSS 宽度约束 `w-[min(18rem,calc(100vw-16px))]`（不写内联宽度），
  字号统一 `text-[12px]`；位置计算改用 `getBoundingClientRect` 实测 tooltip 宽高
  参与 `computeInfoHintPosition`（视口取 `documentElement.clientWidth/clientHeight`，
  边距 8px、间距 6px、实测宽度夹紧、下方空间不足翻转），根字号 20px 下 320/1024
  视口也不溢出；文案变化时重新测量（snippet 内部变化依赖 prop 身份，已记技术债）。
- 交互与焦点策略：`window` capture `keydown` 仅在浮层打开期间注册，先检查 `open`、
  `isComposing`、`Escape`、`event.defaultPrevented`，且仅当焦点位于触发器或组件根内
  才 `preventDefault`+`stopPropagation`+`stopImmediatePropagation` 并关闭归还焦点；
  焦点在外部（对话框/抽屉/搜索浮层）时只关闭浮层不阻止事件、不抢焦点。键盘焦点
  离开组件根（`relatedTarget` 不在 root 内）一律关闭（含常显），避免浮层压在模态框
  上或残留 capture 监听；外部 `pointerdown`、`scroll`、`resize` 关闭，打开后 100ms
  内的滚动事件忽略（避免聚焦屏外触发器时刚打开即关）。
- 试点：设置页「时间同步」标签页 `web/src/lib/components/settings/NtpPanel.svelte`
  的 `NTP 服务器配置` 标题旁（原常显保存/安全提示）与每行 NTP 服务器输入框右侧
  （原常显格式帮助；行内保留 `<span id="ntp-server-N-help" class="sr-only">` 与
  `input[aria-describedby]` 契约），文案逐字不变；不改后端/API/OpenAPI/保存流程。
- 测试与文档：`web/src/lib/components/infohint.test.ts`（24 个用例：锚定
  `data-info-hint-*` 的静态契约、portal、Escape 焦点策略、焦点离开关闭、动态空
  文本、滚动守卫、位置纯函数含 `tooltip.width=360` 在 1024 视口夹到 `left=656`）；
  `web/e2e/specs/info-hint.spec.ts`（15 个常规用例 + 截图用例：新增焦点移出后
  Escape 不被吞且不抢焦点、NtpPanel 真实确认对话框与浮层共存时 Escape 关闭对话框并
  归还焦点、滚动后键盘聚焦屏外触发器仍保持浮层、短视口底部翻转 `data-placement="top"`
  与 6px 间距、8px 水平夹紧/居中、20px 根字号 320/1024 不溢出；E2E spec 共 17 个，与 `about-license.spec.ts` 合并后共 18 个）；
  Vitest **58 个测试文件 / 699 个用例**全部通过，`scripts/ci.sh e2e` Playwright
  **66 passed**，`scripts/ci.sh web openapi`、`embed` 退出码 0；12 张截图输出
  `本机临时截图目录`（`infohint-{theme}-{width}x{height}-{title|server}.png`）。
  文档同步 `CONTEXT.md`、`web/README.md`、`web/DESIGN_SCIFI.md`、`docs/USER.md`
  与本文件。

### 关于与许可页与页脚精简（2026-12-21）

- 新增只读页面 `/about`「关于与许可」：匿名、登录、开放模式与后端不可达时
  均可访问；登录页底部链接与应用壳页脚「关于与许可」链接为入口。页面展示
  产品信息（版本经 `GET /api/v1/health` 动态获取，失败降级；自身许可
  Apache-2.0 与仓库链接 `https://github.com/GloamingCN/Sentinel`）、开源组件
  （WebUI 与 Rust 主要依赖，以及 Suricata、ClickHouse 服务端、Debian
  `trixie-slim` 基础镜像等运行组件）、威胁情报/规则源许可与署名、GeoIP 的
  MaxMind 完整署名句与 DB-IP CC BY 4.0 链接；若 ClickHouse 以镜像/二进制形式
  随发行介质附带时的声明义务、Debian 基础镜像许可/归属、Suricata 随发行形态
  附带义务、ThreatFox/URLhaus 商业使用订阅及历史 Feodo 源当前适用条款等标注
  “待法务确认”。
- 页脚重构：`web/src/lib/components/AppFooter.svelte`（由 `AppShell.svelte`
  与 `/about` 匿名独立框架渲染）移除 `SENTINEL P3 · WebUI` 文案与规则源许可长摘要，精简为产品名
  `Sentinel`、「关于与许可」(`/about`) 链接与 MaxMind/DB-IP 简短署名；保留
  MaxMind 完整署名句与 DB-IP 链接（锚文本「IP Geolocation by DB-IP」，
  `https://db-ip.com`），规则源完整许可与署名移入 `/about`。
- 文档：`docs/THIRD_PARTY.md` 补录 ClickHouse 服务端（Apache-2.0，独立外部
  服务，不链接不内嵌）、`debian:trixie-slim` 基础镜像（Docker 基础镜像，
  许可/归属待法务确认，`packaging/Dockerfile` 以 digest 固定）与历史
  `abuse.ch/feodotracker` 自定义源说明，并复核 Rust 主要 crate 与 WebUI
  主要直接依赖许可；Suricata 与 abuse.ch 商业使用/署名义务标出待法务确认项，
  更新 §5/§6 的 `/about` 与页脚署名要求及 §7 2026-12-21 核对记录。同步
  `deploy/rules/LICENSES.md`、`docs/USER.md` 新增 §10「关于与许可（/about）」
  并更新页脚描述、`CONTEXT.md`、`web/README.md`。
- 测试：新增 E2E `web/e2e/specs/about-license.spec.ts`（覆盖 `/about` 在
  匿名/登录/开放模式与后端不可达时入口可用、页脚精简与署名/链接及版本获取
  失败降级），E2E spec 合并后共 18 个（含 InfoHint 的 `info-hint.spec.ts`）。

### 总览页头时间分布条与 traffic.trend（2026-12-20）

- 接口数据：`GET /api/v1/overview?window=1h|24h|7d` 的 `traffic` 新增
  `trend: TrafficTrendPoint[]`，每点 `{ bucket, flows, bytes }`；与
  `alerts.trend` 共用同一 epoch 对齐桶网格（1h 300s、24h 3600s、7d 86400s），
  零填充、最旧桶在前，首桶标签为 `window.from`（部分桶），`bucket` 为 UTC
  RFC3339 微秒，前端按北京时间显示。原本的 flows totals 查询替换为一条按桶
  聚合查询（同时返回 flows/bytes/packets 原始桶行），totals 由原始桶行求和，
  `packets` 只进 totals、不进 `trend`；协议分布查询不变，flows 扫描仍为 2 次；
  `MAX_TREND_BUCKETS=366`，1h/24h/7d 最多 13/25/8 个桶，均远小于 366。
  缓存、同 preset 并发共享与 `query_timeout` 语义不变，无新权限或输入参数。
  新增 schema `TrafficTrendPoint`（overview 相关 OpenAPI schema 共 14 个），
  `docs/openapi.json` 与 `web/src/lib/api/schema.ts` 已同步。
- 页头时间刻度条：`web/src/lib/components/overview/OverviewTimeline.svelte`
  与新增 `web/src/lib/overview/timeline.ts` 从纯装饰升级为带数据的迷你分布图，
  三层布局：y 0..22 告警堆叠小柱（`severity_counts` sev1..4 从下到上，颜色
  `--color-sev1-signal`…`--color-sev4-signal`；`alertTotal = max(count, sum)`，
  `count < sum` 时以 sum 为总数，`count > sum` 的差额作为中性色 `--color-ink-4`
  的「其他级别」段 `data-severity="other"` 堆在最上层，各段高度之和等于柱高，
  全未知桶也可见并参与窗口最大值缩放；高度按桶 `alertTotal` 相对窗口最大
  `alertTotal` 缩放，最大 22px、非零最小 2px）、y 24..30 流量细柱
  （`--color-signal-cyan`，按桶 flows 相对窗口最大 flows 缩放，最大 6px、
  非零最小 1px，bytes 只在 tooltip 与汇总给出）、y 32..40 时间刻度轴。柱按
  真实桶区间裁剪窗口比例，首尾部分桶较窄；同网格重复告警/流量点累加、乱序
  输入排序、窗口外点过滤、6 位微秒 RFC3339 可解析；防御上限 60 个可见桶/
  400 个刻度，超限时 `buildTimelineBuckets` 返回空桶（显示空基线与「当前视图
  暂无时间分布数据」汇总）、`buildTimelineTicks` 返回空数组（回退原相对刻度），
  正常预设最多 25 桶/61 刻度不会触发。有 `from`/`to` 时按 epoch 生成对齐刻度
  （1h 1 分钟细/5 分钟主、24h 30 分钟/1 小时、7d 6 小时/24 小时，包含窗口
  端点，7d UTC 日桶边界显示为北京时间 08:00），无窗口回退原相对刻度。根节点
  不再 `aria-hidden`（`role="group" aria-label="时间分布"`），SVG `aria-hidden`，
  每桶为透明可聚焦 button（完整中文 `aria-label`，存在未知级别时追加
  「其他级别 N」）并有 sr-only 窗口级汇总（前缀「时间分布（北京时间）：」）；
  hover 进入显示 tooltip、纯 hover 移出关闭；click 聚焦桶按钮，焦点仍在按钮
  上时 mouseleave 不关闭，blur 或 Escape 关闭；键盘 Tab 聚焦显示、blur/Escape
  关闭；tooltip 相对根节点定位在左右端时间行下方（不遮挡端点），内层
  `w-[min(18rem,100%)]`，left 用 CSS `clamp(0%, calc(center% - 9rem), calc(100% - 18rem))`
  限制容器内，`role="tooltip"`、`id="overview-timeline-tooltip"`，激活桶设置
  `aria-describedby`，`pointer-events-none`、`print:hidden`，带 `focus-visible`
  样式、激活桶淡色高亮、`motion-reduce:transition-none`、打印回落浅色 token。
  无数据或全零时只保留两条平基线、刻度轴与窗口端点（全零桶仍可聚焦查看 0 值，
  无桶无按钮）；总览模式传当前 overview 的 trend/window，筛选视图传 null
  （刻度与平基线），自定义 `from`/`to` 的筛选视图仍隐藏整条时间轴与窗口分段；
  不新增网络请求或依赖。
- 测试、E2E 与截图：新增 `web/src/lib/overview/timeline.test.ts`（桶合并/
  裁剪、重复点累加、乱序排序、窗口外过滤、微秒解析、60 桶/400 刻度上限、
  缩放与最小高度、未知级别 other 段、全零空态、对齐刻度、7d 08:00、
  tooltip/aria/汇总），`web/src/lib/components/overview/layout.test.ts`
  增加时间条静态契约；前端 `pnpm -C web test` 为 57 test files / 675 passed
  （`timeline.test.ts` 28 个用例，含重复同网格 + 未知组合；合并 #21/#22/#23 后最终全量）。后端
  `crates/sentinel/src/api/overview.rs` 单测与
  `crates/sentinel/tests/overview.rs` ignored 真 ClickHouse 用例覆盖
  `traffic.trend` 同网格、零填充、边界桶、`[from, to)` 半开区间与按桶求和；
  OpenAPI 契约由 `bash scripts/openapi-check.sh` 校验。`scripts/ci.sh` 的
  `clickhouse` 阶段在 `SENTINEL_TEST_CLICKHOUSE=1` 时同时运行
  `clickhouse_migrate --ignored` 与 `overview --ignored`，也可用
  `SENTINEL_TEST_CLICKHOUSE=1 … cargo test -p sentinel --test overview -- --ignored --nocapture`
  单独运行。新增 E2E `web/e2e/specs/overview-timeline.spec.ts`（8 个常规用例 +
  1 个受 `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例），`web/e2e/specs/` 共
  16 个 spec；隔离远端全量 `scripts/ci.sh e2e` Playwright 51 passed（约 1.9m；
  新增 8 个时间条用例 + 既有 15 spec 43 个用例无回归），`pnpm -C web lint`、
  `pnpm -C web build` 通过。真实截图已生成到
  `本机临时截图目录`（8 张：深浅 1440×900 24h 峰值、
  深浅 1080×1080 1h 峰值、深浅 720×900 24h 空态、深色 1440×900 tooltip、
  浅色 720×900 7d；由真实构建 WebUI + 真实 sentinel/Playwright、mock
  `/api/v1/overview` 生成；tooltip 图已目视确认在端点行下方未遮挡）。文档同步
  `CONTEXT.md`、`docs/USER.md`、`web/DESIGN_OVERVIEW.md`、
  `web/DESIGN_SCIFI.md`、`docs/KNOWN_ISSUES.md` 与本文件。

### WebUI 单行顶栏与顶栏主题修复（2026-12-20）

- 单行顶栏：`web/src/lib/components/AppShell.svelte` 把 sticky 顶部 `<header>`
  由两行收为单行不换行（内层 `flex min-h-14 items-center gap-1.5 px-2
  sm:gap-3 sm:px-4`，无 `flex-wrap`）。品牌链接（`aria-label="SENTINEL 总览"`）
  `<md` 仅显示 30×30 图标、`md+` 显示 `SENTINEL` 词标、`wide+`（1440）显示副
  标题 `被动网络 IDS · 监听台`；全站唯一 `nav[aria-label="主导航"]` 以 `flex
  h-14 min-w-0 flex-1 items-stretch overflow-x-auto` 与品牌同行（无 `border-t`
  分隔），8 项顺序/文案不变，图标仅 `wide+` 显示，1440/1080 完整显示、更窄在
  导航容器内横向滚动，不折行、无页面级横向溢出（320×640 同样可滚到「设置」并
  点击）。导航链接不再固定 `h-14`，由容器 `items-stretch` 自适应高度（缓解经
  典滚动条占用底部导致裁切）；右侧区顺序改为搜索放大镜按钮 → `ThemeToggle
  variant="topbar"` → 开放模式 badge 或用户名/角色 badge/退出。用户名 `<sm` 隐
  藏，宽度类 `max-w-24 xl:max-w-32`；跨角色「账号角色 …」仅 `wide+`（1440）显
  示（1080 不显示）。`ThemeToggle.svelte` 按 `variant` 区分：仅 `variant ===
  'topbar'` 时 `<sm` 隐藏文字、仅图标（`hidden text-[12px] leading-none
  sm:inline`），登录页 `variant="page"` 所有宽度保留「深色/浅色」文字；保留
  `aria-pressed`/`aria-label`/`title`。skip link 与 `<main>` 动态 `scroll-margin-top`
  保留，兜底类由 `scroll-mt-[12rem] sm:scroll-mt-[6.5rem]` 改为 `scroll-mt-20`。
- 统一检索浮层：常驻输入框 + 按钮改为 `ThemeToggle` 左侧放大镜图标按钮
  （`type="button"`、32×32，`aria-label="统一检索"`、`title="统一检索"`、
  `aria-expanded={searchOpen}`、`aria-controls` 仅展开时指向
  `global-search-panel`）；展开时 header 内渲染 `absolute inset-x-2 top-full
  z-40 mt-1 sm:inset-x-auto sm:right-4 sm:w-[28rem]` 浮层，内含 `form
  id="global-search-panel" role="search" aria-label="统一检索"`、`sr-only`
  label、`#global-search`（`type="search"`，36px）、「检索」/「跳转中…」提交按
  钮与关闭按钮（`aria-label="关闭检索"`，点击归还焦点并清空错误）。展开自动
  `tick()` 后聚焦并全选输入；`Esc` 仅在焦点位于浮层内或触发按钮上时
  `preventDefault`+`stopPropagation` 并收起归还焦点，焦点在其他位置时只收起、
  不阻止事件传播（让告警抽屉/对话框的 `Esc` 继续生效），同时忽略
  `isComposing`/`defaultPrevented`；`pointerdown` 捕获外部点击收起；路由变化
  （含浏览器前进/后退）经 `afterNavigate` 自动收起浮层；提交逻辑不变
  （`parseSearchQuery` 六种输入跳转），成功后收起并聚焦触发按钮。`searchError`
  只在浮层内显示（`role="alert"`），关闭浮层会清空错误；已移除 header 下方外
  部错误条，避免开/关浮层时主内容布局跳动；检索错误同一时刻仅在浮层内显示一
  处，`logoutError` 横幅独立、不共存于正常检索流程，仍在 header 下方。`goto`
  失败/中止仅在 `searchOpen` 仍为真时设置 `searchError`，重新展开（`toggleSearch`）
  也清空旧错误。
- 浅色顶栏根因与修复：`web/src/app.css` 的 `@theme static` 默认块此前沿用深色
  顶栏 token，导致浅色主题顶栏仍是深色。现将浅色 topbar token 改为 `topbar
  #f8fafc`、`topbar-line #cbd6e0`、`topbar-ink #0c1720`、`topbar-muted #4b5c69`、
  `topbar-accent #0b6e4f`、`topbar-field #ffffff`、`topbar-field-line #7b8b9a`；
  深色覆盖保持 `#08111a / #1c3142 / #f1f5f9 / #9fb0be / #3bf0b0 / #0b1723 /
  #54738a` 不变。`web/src/lib/theme/theme.ts` 的 `THEME_COLORS.light` 改为
  `#F8FAFC`，`web/src/app.html` 首屏预绘脚本 light `theme-color` 改为 `#F8FAFC`
  （dark 仍 `#071019`）。
- 测试与文档：新增 `web/src/lib/components/appshell-topbar.test.ts`（9 个用例，
  Vitest/node 读 Svelte 源码断言单行布局/品牌与图标断点/导航链接不固定 `h-14`/
  右侧区顺序/用户名 `max-w-24 xl:max-w-32`/「账号角色 …」`wide:inline`/搜索浮层
  aria 与 `aria-controls` 仅展开/关闭按钮/外部点击/`afterNavigate`/`Escape` 仅
  焦点在浮层或触发按钮时阻止并归还/忽略 `isComposing`/`defaultPrevented`/错误仅
  浮层内且无外部错误条/ThemeToggle 按 variant 区分标签/无硬编码色值）；更新
  `web/src/lib/theme/tokens.test.ts`（浅色 topbar token 新值、新增深色 7 个
  topbar token 精确值断言、浅色顶栏与深色不同、`topbar-field-line` 对
  `topbar-field`/`topbar` ≥3:1、顶栏文字对 `topbar-field` ≥4.5:1、`topbar-accent`
  on `topbar-field` ≥4.5:1、`topbar-line #cbd6e0`、`app.html` `#F8FAFC`）与
  `web/src/lib/theme/theme.test.ts`（`THEME_COLORS`/`theme-color` 同步）。
  2026-12-20 审查修复后复测：`scripts/ci.sh web openapi` 退出码 0（lint 通过、
  svelte-check 0 errors / 2 条既有 `AlertDrawer.svelte` warning、Vitest **56 个
  测试文件 / 642 个用例全部通过**（新增 1 条 token 断言，并入 #21 规则源说明
  测试）、OpenAPI contract up to date）；`scripts/ci.sh e2e` 退出码 0（Playwright
  **43 passed**，约 1.5m，含 #21 `rule-source-labels.spec.ts` 2 个用例，无失败、
  无 ClickHouse 超时）；`scripts/ci.sh embed` 合并前退出码 0（web build 成功、
  release 构建通过，`_app/immutable/entry/start.DzDS_K1M.js` 嵌入
  `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）；日志
  `隔离环境门禁日志`（单行顶栏分支）
  与隔离目录 `隔离工作目录` 的
  `隔离门禁日志`（合并 #21 后）。E2E 更新
  `top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例；1080 认证态
  完整导航/角色 badge/右侧控件同行不滚动、320 认证态页面无横向溢出）、
  `theme.spec.ts`（2 个用例，通过 `expect.poll` 仅等待 `header` 子树内目标上的
  动画/过渡结束（不受页面骨架 `animate-pulse` 影响，无固定 sleep），登录页 320
  保留文字标签），新增 `topbar-search.spec.ts`（8 个用例：
  默认收起、1440/720/640/320 展开聚焦与视口内定位、`Esc` 仅在焦点位于浮层/触
  发按钮时阻止并归还焦点（焦点移出时 window 冒泡探针验证页面级监听收到未
  `defaultPrevented` 的 Escape）、关闭按钮点击并归还焦点、外部点击/再次点击关
  闭、有效查询跳转关闭且触发按钮重新获得焦点、非法输入浮层内 `role="alert"`
  （正常检索流程页面仅一处，`logoutError` 横幅独立）并可修正、错误态关闭后重
  新展开无残留 alert/旧错误文本、路由/历史后浮层关闭）；spec 总数 13 → 14（#21 新增 `rule-source-labels.spec.ts`）→ 15（本次新增 `topbar-search.spec.ts`）→ 16（总览时间分布条新增 `overview-timeline.spec.ts`）。真实截图仍为
  `本机临时截图目录`（共 16 张：`topbar-v2-{dark,light}-{1920,1440,1080,720,320}.png`
  10 张 dashboard、`topbar-v2-search-{dark,light}-{1440,320}.png` 4 张搜索展开
  态、`topbar-v2-auth-{dark,light}-1440.png` 2 张登录态；远端与本机一致，审查修
  复未改变截图视口呈现）。已知限制/未覆盖：角色不一致（`effective_role !==
  role`）的种子账号 E2E 未覆盖（靠 `wide:inline` 断点与源码断言保证 1080 隐
  藏）；Firefox/Windows 经典滚动条平台未实测；`Esc` 与告警抽屉/dialog 同时在
  焦点的组合场景仍无专门 E2E（已补 window 冒泡探针验证焦点移出浮层时页面级监
  听收到未 `defaultPrevented` 的 Escape，并靠焦点范围实现与用例覆盖）。文档同步
  `web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`、`web/README.md`、
  `docs/USER.md`、`CONTEXT.md` 与本文件。

### 规则源简短说明（2026-12-20）

- `web/src/lib/rules/format.ts` 新增 `sourceDescription(name)`：按源名映射简短中文说明（默认四源 `et/open`、`abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、`abuse.ch/urlhaus`，以及 `ipsum`、`local`、旧 `abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3`）；未知或自定义源返回 `null`，界面不渲染说明、不猜测。仅前端映射，未改后端、API、OpenAPI、`schema.ts`、配置或源行为。
- 展示：设置页规则源卡片在源名下方增加一行次要说明（`text-[11px] leading-snug text-ink-3 break-words`，禁用或未配置 Auth-Key 的源仍显示；不改变启停/状态/Auth-Key 逻辑与既有 `data-*` 属性）；规则页 `RuleSourcesPanel` 在源名列增加说明行（grid 列模板与表头/列宽不变）。总览 `OverviewRules`、版本详情来源摘要、有效性窄表与告警抽屉未塞入长文案（保持布局与既有总览高度断言稳定）。
- 测试：`web/src/lib/rules/format.test.ts` 增加 `sourceDescription` 断言（默认四源关键词、`ipsum`/`local`/历史源、未知源返回 `null`）。新增 E2E `web/e2e/specs/rule-source-labels.spec.ts`（2 个用例，`page.route` mock `/api/v1/settings`、`/api/v1/rules`、`/api/v1/rules/sources`，覆盖一个已禁用源、一个 `auth_key_configured=false`/`needs_auth_key` 源与一个未知自定义源 `custom/rules`）：设置页规则源列表与规则页规则源表均显示四条默认源说明，禁用/未配置源仍显示，未知源行可见且不渲染 `[data-rule-source-description]` 或兜底说明；在 1920×1080 与 720×900 视口及深/浅主题断言无页面横向溢出、行/面板不溢出。E2E spec 文件数由 13 变为 14（合并 #22 的 `topbar-search.spec.ts` 后共 15，合并 #23 的 `overview-timeline.spec.ts` 后共 16）。
- 文档同步：`docs/USER.md`（规则页与设置页规则源说明）、`web/README.md`（规则页/设置页与 E2E 清单 14 个；合并 #22 后 15 个，合并 #23 后 16 个）、`CONTEXT.md`（规则源 UI 映射说明与本切片）、`web/DESIGN_SCIFI.md`（规则源说明保留结构说明与 E2E 计数）、`web/DESIGN_OVERVIEW.md`（同步 E2E spec 计数 14 个；合并 #22 后 15 个，合并 #23 后 16 个）、本文件。

### WebUI 顶部导航（2026-12-20）

> 注：本条的顶部两行结构与常驻检索表单随后由上方「WebUI 单行顶栏与顶栏主题修复」取代，保留作历史记录。

- 外壳布局：`web/src/lib/components/AppShell.svelte` 把左侧纵向导航栏改为单一
  sticky 顶部 `<header>`（`bg-topbar` 系）两行结构。第一行保留品牌链接 →
  `/dashboard`、统一检索表单（`role="search"` + `#global-search` +「检索」/
  「跳转中…」按钮）、`ThemeToggle variant="topbar"`、开放模式 badge
  「开放模式 · 匿名」或用户名+角色 badge（管理员/分析员/只读）+「账号角色 …」
  +「退出登录」/「退出中…」；`searchError`/`logoutError` 提示条仍在 header
  之后。第二行为全站唯一的 `nav[aria-label="主导航"]` 横向导航，8 项顺序与
  中文标签不变（总览、告警 Triage、流量、事件、规则、资产、传感器、设置），
  每项带 16×16 内联图标，`pending` 项显示「建设中」；当前项 `aria-current="page"`，
  激活样式为底部 2px `topbar-accent` 信号条 + 半透明 `bg-topbar-line/40` 底 +
  `font-semibold text-topbar-ink`，非当前 `text-topbar-muted`，hover
  `bg-topbar-line/30 text-topbar-ink`，`focus-visible` outline 用
  `topbar-accent`（负偏移）。已删除桌面侧栏（`aside w-48`）与 lg 以下换行导航，
  DOM 只保留这一套 nav。
- 窄屏策略：导航行容器内 `overflow-x-auto` 横向滚动，不折行、不遮挡内容、无
  页面级横向溢出；不使用汉堡折叠菜单（取舍：全部入口始终可见、不引入开合状态
  与新交互，并兼容 E2E 的 `nav[aria-label="主导航"] a:visible` 选择器）。
- 可访问性与其它：新增 skip link「跳到主要内容」→ `#main-content`（sr-only、
  聚焦可见）；`<header ... bind:clientHeight={headerHeight}>` 实测 sticky header
  高度（`let headerHeight = $state(0)`，Svelte 5 维度绑定、ResizeObserver 驱动），
  `<main id="main-content" tabindex="-1">` 兜底类名
  `mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-[12rem] p-3 sm:scroll-mt-[6.5rem] sm:p-4 lg:p-6`，并在测量后写 inline
  `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（`headerHeight`
  为 0 时不写 inline，用类名兜底）。Enter 后滚动落点在两行 sticky header 下方，
  覆盖窄屏 320 已登录账号区折行、经典滚动条占用导航行等情况。页脚新增
  `SENTINEL P3 · WebUI` 文案（原侧栏底部），GeoIP/规则源许可全文外链保留。
  顶栏不新增传感器/摄取状态指示（仍只在总览页 `OverviewHeader` 展示）。未改
  token 值/未新增语义 token/未改 `web/src/app.css`；打印样式未变（深色 token
  覆盖仍在 `@media screen` 内）；主题持久化与预绘脚本未动；后端/API/OpenAPI
  未改。
- 测试与文档：`web/src/lib/nav.ts` 新增 `isNavActive(pathname, href)` 纯函数，
  `AppShell.svelte` 使用该函数判定当前项；新增 `web/src/lib/nav.test.ts` 单测
  覆盖 8 项导航顺序/中文标签/href 唯一及 `isNavActive` 精确/嵌套子路径/相似
  前缀边界（嵌套子路径肯定断言单列，含 `/dashboardx` 相同前缀负例；#20 自身测试
  总数不变）；合并 #19 的 `layout.test.ts` 后 Vitest 通过（该轮历史基线；单行顶栏
  合并 #21 与单行顶栏改造后为 56 文件 / 642 用例全部通过）。E2E 新增
  `web/e2e/specs/top-nav.spec.ts`（当前 6 个用例）：桌面唯一主导航、8 项顺序/href、
  `aria-current="page"` 切换与品牌链接回 `/dashboard`；1920/1440/1080/720 无
  页面级横向溢出，720 与 320×640 窄视口中「设置」在导航可视范围内并可点击
  （320 显式断言导航 `scrollWidth > clientWidth`、可滚到 `scrollLeft > 0` 且
  「设置」矩形落在 nav 左右边界内，不再条件跳过）；键盘 Tab 经过全部 8 个导航
  链接且焦点可见、skip link「跳到主要内容」→ `#main-content`（helper
  `readScrollMargin`/`expectScrollMarginCoversHeader` 与
  `readSkipLinkState`/`expectSkipLinkSettled` 通过 `expect.poll` 断言
  `scrollMarginTop > 0 && >= headerHeight + 2`、hash/焦点、`scrollY < scrolledFromTop`、
  `mainTop >= headerBottom - 2` 等）；顶栏既有元素（主题切换、用户名/角色/
  退出登录、开放模式匿名 badge）在 1440/720/320×640 两种模式下均有断言，并在
  320×640 已登录场景跑完整 skip-link 流程；并复核既有 spec。E2E spec 总数由
  11 变为 12（与 #19 的 `overview-card-height.spec.ts` 合计 13；#21 的
  `rule-source-labels.spec.ts` 后 14；单行顶栏改造新增 `topbar-search.spec.ts`
  后 15 个 spec、合并后 E2E 43 passed；总览时间分布条合并后 spec 共 16 个、
  最终 E2E 51 passed、Vitest 57 文件 / 675 用例）。文档同步
  `web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`、`web/README.md`（E2E 清单）、
  `docs/USER.md`、`docs/PLAN.md`、`CONTEXT.md` 与本文件。

### 总览卡片空态等高对齐（2026-12-20）

- `web/src/lib/components/overview/OverviewRecentHigh.svelte` 根补 `.ov-panel`
  `flex h-full min-w-0 flex-col overflow-hidden`，空态容器补 `flex-1`（`py-6`、
  保留 `border-t`）并让内容在剩余高度内垂直居中，数据容器补 `min-h-0 flex-1`
  并保留 `overflow-x-auto`；`DashboardSankey.svelte` 与
  `OverviewSensorHealth.svelte` 根补 `h-full`，网格行内卡片等高对齐。
- 新增 `web/src/lib/components/overview/layout.test.ts`（Vitest/node 读取 Svelte
  源码按 class token 断言根/空态/数据体布局类，并要求定位 marker 唯一）与
  `web/e2e/specs/overview-card-height.spec.ts`（`page.route` 改写
  `/api/v1/overview` 的 `recent_high`、mock `/api/v1/rules`；1440/1080/1024/720
  视口 × 浅/深主题覆盖空态、1 行数据 + 多 source 规则与 7d 10 行数据：同排两卡
  等高、空态内容居中且底边贴合卡片、720px 堆叠不重叠、列表不裁剪且页面无横向
  溢出）。文档同步 `CONTEXT.md` 与 `web/README.md`。

### NTP 时间同步设置与主机下发

- 新增 `[ntp]` 配置表：`enabled`（默认 `true`）与 `servers`（默认
  `["ntp.aliyun.com","ntp.tencent.com","cn.pool.ntp.org","time.cloudflare.com"]`，
  最多 8 个，启用时至少 1 个；仅接受合法主机名/IPv4/IPv6 字面量（IPv6 可写
  `2001:db8::1`/`::1`），拒绝端口、空格、控制/选项/命令字符与大小写不敏感重复；
  全部由数字和点组成的条目（含无点 `"123"`、`"1.2.3"`、`"123."`）必须是合法
  IPv4，`123abc`/`123.example.com` 按主机名接受；超过 8 个只报一条数量错误并短路
  逐项/重复校验）。默认列表兼顾国内可达（阿里/腾讯 DNS）、国内公共池与国际
  anycast 冗余；企业内网应改为可信内网 NTP 服务器。`config/sentinel.example.toml`
  同步示例与安全注释（说明同时支持 systemd-timesyncd/chrony）；旧配置/导出缺
  `[ntp]` 时使用默认值（向后兼容）。
- 设置管理 API/版本：`GET/PATCH /api/v1/settings` 新增 `ntp_enabled`、
  `ntp_servers`（校验错误 `field=ntp_servers`）；版本、diff、回滚、导入/导出与
  脱敏快照自动包含 `[ntp]`；`POST /settings/apply` 仅在 NTP 配置相对上次已应用/
  启动基线变化时经 helper 下发主机，成功把 `ntp.enabled`/`ntp.servers` 归入
  `applied_runtime`（无需重启 `sentinel serve`），未变化不触碰主机（首次安装/普通
  apply 不会自动改主机 NTP）；下发失败返回新错误码 `host_control_failed`（HTTP
  503），保留上一版本并记录 `rejected` 版本、审计 failure，草稿回退到上一基线。
  并发与补偿：settings apply 等待并持有共享 `ntp_gate` 直到 SQLite 提交/runtime
  commit 完成；主机下发成功但随后本地版本提交失败时，用上一已应用 NTP 配置补偿
  回滚主机并在 rejected 版本 `status_message` 追加 `(host NTP rolled back)` 或
  `(host NTP rollback failed)`（API 返回 500 `apply_failed`，上一 applied 版本
  保留）；仅补偿失败或进程在主机下发后/SQLite 提交前崩溃、被
  `system/restart` 重启（不检查 NTP gate）时残留不一致，恢复需核对主机 drop-in/
  状态后在“时间同步”标签页用“下发配置到主机”对齐当前已应用配置，重试失败目标
  需重新 PATCH/导入后再 apply。
- 新增仅 admin 的 NTP 控制 API：`GET /api/v1/system/ntp/status`（10 字段状态；
  helper 失败/无服务/旧 helper 仍返回 HTTP 200 `available=false` 与净化 message，
  不写审计、不取 gate）、`POST /api/v1/system/ntp/apply`（下发当前已应用配置；
  未应用草稿 409；成功 200 `{applied,enabled,servers}`；审计 `system.ntp_apply`）、
  `POST /api/v1/system/ntp/resync`（仅重启活跃同步服务，已安装但 inactive 返回
  `ntp_no_service: no active NTP service found` 且不启动；审计
  `system.ntp_resync`）；写接口 cookie 需 CSRF，helper 拒绝 503
  `host_control_failed`、通道未装/不可达/超时 503 `unavailable`、helper busy 409；
  与 settings apply 共享 `ntp_gate`，系统接口 `try_lock` 占用立即 409
  `conflict`（审计 outcome busy、reason `ntp_busy`），两个写接口另共用 5 秒冷却
  仅做限流（仅实际调用 helper 的尝试写入冷却，草稿 409/读取配置失败 500 不写冷却；
  429 `rate_limited` + `Retry-After`）；Rust 客户端 NTP 状态超时 30 秒、
  apply/resync 90 秒单 deadline（helper apply 成功最坏约 36 秒、回滚最坏约 69 秒，
  resync 最坏约 21 秒）。所有 NTP 接口含 GET 均要求 admin
  （viewer/read token 403，未登录 401）。
- root helper `scripts/service-control-helper.py` 新增三项 NTP 固定动作：
  `ntp-status`（只读返回 `ok {json}` 状态 JSON，不加锁）、`apply-ntp`（第二行
  严格 JSON `{"enabled":bool,"servers":[...]}`，≤4096 字节、超时 5 秒）、
  `ntp-resync`（仅重启活跃服务）；现有 `guard-upgrade`/`restart-sentinel`/
  `reload-suricata` 不变且 subprocess 仍无超时。NTP 动作不取升级锁；
  `apply-ntp`/`ntp-resync` 获取独立 NTP 控制锁
  `/var/lib/sentinel/upgrade/.ntp-control.lock`（被占用回 `busy` 并退出 0），
  `ntp-status` 不加锁。自动检测服务优先级 chrony active > systemd-timesyncd
  active > 已加载 chrony > 已加载 systemd-timesyncd；systemd-timesyncd 写
  `/etc/systemd/timesyncd.conf.d/sentinel.conf`（`[Time]` + `NTP=...`，0644），
  chrony 先校验 `/etc/chrony/chrony.conf` 含 `sourcedir /etc/chrony/sources.d`
  再写 `/etc/chrony/sources.d/sentinel.sources`（`server <host> iburst`）；启用
  `enable --now` 后 `restart`/`reload-or-restart`，禁用删除 drop-in 并
  `disable --now`；同目录 O_EXCL|O_NOFOLLOW 临时文件 + fsync + rename 原子写，
  逐级 openat/O_NOFOLLOW 并拒绝 symlink/非 root 属主/group-other 可写目录，目录
  缺失不创建；systemctl 失败恢复旧文件、尽力恢复服务之前的 `UnitFileState`/
  `ActiveState`（start/stop/enable/disable，失败记 journal），仅原服务 active 时
  尝试旧配置 reload/restart；文件系统 OSError 统一转单行 `ntp_write_failed`
  （`ntp-resync` 转 `ntp_service_failed`）或状态 JSON 降级，不冒泡 traceback。
  helper 超时：`systemctl show`/`timedatectl`/`chronyc` 3 秒，NTP `systemctl`
  变更 15 秒。错误码固定 `ntp_invalid_request`/`ntp_no_service`/
  `ntp_dir_missing`/`ntp_write_failed`/`ntp_service_failed`/
  `ntp_chrony_include_missing`（单行、去控制字符、约 300 字符，stderr→journald
  不记录完整配置内容）；测试钩子新增 `SENTINEL_CONTROL_NTP_ETC` 与
  `SENTINEL_CONTROL_NTP_LOCK`（仅 `SENTINEL_CONTROL_TESTING=1` 生效）。
- systemd/安装/卸载：`sentinel-control@.service` 的 `ReadWritePaths` 扩展为
  `-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d`；
  `install.sh` 创建空目录 `/etc/systemd/timesyncd.conf.d`（0755 root:root）并在
  `/etc/chrony` 已存在且非 symlink 时创建空的 `/etc/chrony/sources.d`（不写 NTP
  配置、不改主机时间同步）；`uninstall.sh --systemd` 删除两个 Sentinel drop-in
  文件、回收空目录，并在 live root 对 active 的 timesyncd/chrony 执行
  `restart`/`reload-or-restart`（保留非 Sentinel 文件，`--destdir` 不调用宿主
  systemctl）。
- WebUI：设置页新增“时间同步”标签页（`NtpPanel.svelte`，仅管理员），展示状态
  字段（最后同步时间按 24 小时制北京时间显示）、保存/应用 NTP 配置（启用开关、
  服务器列表增删/上移/下移、草稿 PATCH/重置）、二次确认的“下发配置到主机”与
  “重新同步”，处理草稿/未保存拦截及 409/429/503、错误翻译与降级提示；保存草稿
  只更新页面配置，apply/rollback/import 后才刷新主机状态。外部刷新在非 dirty 时
  同步草稿，dirty 时保留草稿并标记 stale，显示提示条与“放弃草稿并加载最新配置”
  按钮（重置采用最新配置而非旧基线），保存成功后按 PATCH 响应更新基线；前端校验
  同步数字单标签规则；`settingsErrorMessage` 将 503 `host_control_failed` 映射为
  “NTP 配置未应用到主机：<中文原因>（已保留上一版本，可在版本历史查看 rejected
  记录）”，409 待应用草稿映射中文提示。新增 `web/src/lib/ntp/ntp.ts` 与 Vitest
  用例（`web/src/lib/ntp/ntp.test.ts`、`web/src/lib/api/ntp.test.ts`、
  `web/src/lib/settings/model.test.ts` 的 NTP 错误映射），客户端封装
  `getNtpStatus`/`applyNtpToHost`/`resyncNtp`，前端 OpenAPI 类型
  `web/src/lib/api/schema.ts` 已同步。契约 `docs/openapi.json` 更新，
  `scripts/openapi-check.sh` 校验。
- 测试与打包：`config.rs` 补 NTP 默认值/校验单测（含数字单标签与超过 8 个短路）；
  `settings_management.rs` 补 NTP 设置 PATCH/apply/失败 rejected/回滚/导入导出/
  主机补偿回滚与补偿失败摘要/`ntp_gate` 并发 409 `ntp_busy`/API 错误映射/冷却/
  审计/RBAC/CSRF 用例；`scripts/test-service-control.sh` 增加隔离 NTP 测试（假
  `systemctl`/`timedatectl`/`chronyc` + 临时 NTP 等根/临时 NTP 锁路径，覆盖
  NTP 锁 busy 与 status 不受影响、超时常量、服务状态恢复、resync 仅 active、
  数字单标签与第二行超时）；`test-packaging.sh` 与 `verify-package.sh` 增加 NTP
  空目录创建/仅清理 Sentinel 文件/`ReadWritePaths` 断言。新增
  `web/e2e/specs/ntp-settings.spec.ts`（5 个用例，覆盖交互/PATCH 请求体、状态卡
  与降级/下发/重新同步、viewer 不可见、stale 重置、多视口与焦点/键盘；使用 route
  mock 阻断系统 NTP 端点，不触真实 NTP；受 ClickHouse 认证/测试库凭据尚未就绪
  影响，尚未在真实浏览器环境执行）。
- 文档同步 `docs/ADMIN.md`、`docs/INSTALL.md`、`docs/RUNBOOK.md`、
  `docs/UPGRADE.md`、`docs/USER.md`、`docs/PACKAGING.md`、
  `docs/KNOWN_ISSUES.md`、`CONTEXT.md` 与 `deploy/systemd/README.md`：配置/
  校验/安全提示（NTP 无认证、只使用可信源、限制 UDP 123 出向）、主机生效方式与
  状态含义、错误码/降级/审计/限流/超时/一致性补偿、卸载清理、升级补齐与回滚、
  已知边界。
### 总览页、默认落地与全站深色主题

- 新增只读聚合接口 `GET /api/v1/overview?window=1h|24h|7d`（默认 `24h`；只接受
  `window` 严格枚举 `1h`/`24h`/`7d`，精确匹配不 trim 不做大小写折叠，非法值或
  重复 `window` 返回 400 `invalid_argument` `field=window`，`from`/`to` 与其他
  参数被忽略；未认证 401，所有已登录角色可读；ClickHouse 不可用/超时 503
  `clickhouse is unavailable`；告警/流量/应用层三组查询 `tokio::join!` 并发并
  共用 `operation_timeout_ms` 预算；三个固定 preset 槽互不驱逐。同一 preset 的
  并发 miss 共享一次 in-flight 装载，所有等待者收到同一结果（成功、错误或空结果
  都会共享一次）；装载结束即清除 in-flight，错误/空结果不持久缓存，下一次请求可
  重试；只有非空成功结果从装载完成时刻起缓存 30s。每个请求的 `query_timeout`
  覆盖等待加加载全过程；发起请求被取消或超时时，守卫立即清除 in-flight 并以固定
  503 `clickhouse is unavailable` 唤醒等待者（不挂起、不缓存）；不同 preset 的槽位
  独立、互不阻塞、互不驱逐。共享错误仍映射：503 固定文案，其它 500
  `internal server error`（500 路径等待请求可能各自记录一次日志））。返回窗口内告警级别分布/趋势/Top 签名/事件类型/来源/
  目标/目的端口/最近高危/Sankey、流量与协议 Top、DNS/TLS/HTTP 计数与 Top；
  Top 列表 LIMIT 10（协议 Top 12），趋势桶零填充（名义 12/24/7，按 epoch 对齐
  可能为 13/25/8）。`/api/v1/dashboard` 行为与字段不变（仅抽共用 helper）；
  OpenAPI、前端 TypeScript schema（`window`/`OverviewWindow.preset`/
  `WindowPreset` 均为 `"1h" | "24h" | "7d"` 枚举）与路由表同步。
- `/dashboard` 重写为登录后第一眼「总览」（h1「总览」、副标「被动监听态势」、
  `<title>总览 · Sentinel</title>`）：页头北京时间窗口范围/刻度、状态 LED
  （`/api/v1/sensor`）、窗口分段 1h/24h/7d、刷新、自动 60s 开关；模块含 KPI 四联
  （保留网格类名链与 4 直接子卡）、告警趋势堆叠柱、级别分布+处置状态、攻击关系
  Sankey、事件类型分布、Top 签名/威胁来源/受害目标/目的端口、流量与协议、应用层
  DNS/TLS/HTTP、最近高危告警（点击跳 `/alerts?alert_id=` 开抽屉）、规则与情报源、
  传感器与摄取健康；空态/稀疏/错误态分别设计。删除原筛选面板
  `DashboardFilterBar.svelte`；带任一旧 14 个告警筛选参数进入「筛选视图」，沿用
  `/api/v1/dashboard` 并显示中文 chips（可单删；`status=untriaged` 显示「未处置」）、
  「重置筛选」、「在告警页查看当前筛选」，旧分享链接兼容；总览点击图表/排行/
  端口/节点/资产组下钻按钮（总览 Sankey 额外渲染可聚焦 DOM 资产组按钮，仅排除合成未分组节点 `group:__ungrouped__`，真实同名「未分组」组仍可下钻；事件类型/来源/目标走排行 DOM 按钮，Sankey 本体鼠标点击）写 URL 进入筛选视图。筛选视图无显式 `from`/`to` 时把 `window` 预设换算为
  同刻起算的 RFC 3339 `[from,to]` 发给 `/api/v1/dashboard`（24h 也显式下发）并在
  筛选视图内切窗口时重新请求；URL 显式 `from`/`to` 优先，页头隐藏窗口分段并显示
  「自定义时间范围」徽标；切换窗口/筛选失败清空旧数据转错误/骨架，仅同窗口刷新
  失败保留旧数据；手动刷新/切换窗口/筛选重置 60s 自动刷新计时。总览级别分布对
  1–4 之外追加「未知」行、趋势存在未知级别时加小注（不单独堆叠）；流量协议展示
  后端最多 12 条且标题动态「Top N 协议」；应用层 `count>0 && top 为空` 显示
  「暂无有效域名/SNI/Host」。
- `/`、登录成功默认与 `DEFAULT_LANDING` 改为 `/dashboard`（`redirectTo` 优先）；
  导航 8 项顺序改为总览（`/dashboard`）、告警 Triage、流量、事件、规则、资产、
  传感器、设置，告警 Triage 功能与 URL 参数不变；品牌区链接指向 `/dashboard`。
- 全站双主题：默认深色、浅色保留原「监听栅格」外观；`web/src/app.css` 改
  `@theme static` 浅色默认 + `:root[data-theme='dark']` 深色覆盖（`@media screen`
  内，打印回落浅色），新增 `--color-row-hover`、`--color-signal`、
  `--color-signal-cyan`、`--color-signal-amber`，`color-scheme` 与
  `prefers-contrast: more` 适配；`app.html` 首屏前内联脚本读取
  `localStorage['sentinel.theme.v1']` 并同步 `meta[name=theme-color]`；顶栏与
  登录页新增 `ThemeToggle`（可见标签、`aria-pressed`、`aria-label`、键盘可达）。
  ECharts/DOM 调色板通过 `chartPalette` 与 `chartThemeStore`/`resolveChartTheme`
  随主题及打印媒体重绘（打印统一回落浅色，`initPrintTheme` 监听打印媒体）；
  `EChart.svelte` 在 `prefers-reduced-motion: reduce` 下通过 `applyMotionPreference`
  强制 `animation: false`；清理 16 处 `hover:bg-[#F3FAF6]` 硬编码（改
  `hover:bg-row-hover`）、`TRIAGE_STATUS_COLORS` 改 CSS 变量、`AppShell` 的
  `bg-white/5` 换 token；审查后调整浅色 `topbar-field-line #556a80`、
  `sev3-signal #8a6200`、`sev4-signal #3d5a73`（`topbar-line #24313e` 保留为
  装饰分隔线），筛选 chip 移除按钮 hover 改 `hover:bg-primary hover:text-on-primary`，
  `ThemeToggle` 顶栏边框用 `topbar-field-line`，`LIGHT_PALETTE` 同步。总览不使用
  固定黑块，由语义 token 在深色=甲板、浅色=仪器台间切换；发光/渐变保持克制。
- 测试与实现：前端新增 theme/tokens 对比度与色板对齐、theme/theme（含打印
  调色板）、theme/motion、theme/palette、overview 纯函数/图表/请求单测与后端
  `tests/overview.rs`（401/400/503/RBAC/重复 window 与真 ClickHouse ignored
  聚合）；同步更新 dashboard/alerts 图表与格式单测、登录默认落地单测；隔离远端
  此前隔离远端 `pnpm test` 真实输出前端单测 51 文件 / 587 tests；最终全量门禁由
  `scripts/ci.sh` 验证；浏览器 E2E 断言已更新（10 个 spec，新增
  `theme.spec.ts`，`auth-flow` 增加 1h/7d 下钻与筛选视图切窗口断言，`responsive`
  覆盖五种视口与 KPI 网格），完整门禁见 `scripts/ci.sh`（含
  `SENTINEL_TEST_CLICKHOUSE=1` 的 clickhouse/e2e 阶段）。
- 修复审查发现的问题：缓存改为三个独立 preset 槽 + 同 preset in-flight 共享（等待受每请求超时约束，取消/超时唤醒等待者 503）；
  `window` 严格枚举与重复参数 400、OpenAPI/schema enum；筛选视图窗口换算与
  自定义时间范围、失败不保留旧窗口数据、自动刷新计时重置；打印浅色调色板与
  减弱动效；Sankey 资产组键盘下钻；未知级别、流量 Top N、应用层空 Top 文案；
  对比度 token 与 chip hover 调整。
- 文档同步：`web/DESIGN_SCIFI.md`（双主题规范 + 总览页重写）、
  `web/DESIGN_OVERVIEW.md`（实施差异与最终形态）、`docs/USER.md` §3 总览、
  `docs/KNOWN_ISSUES.md`（CSP、前端限制与浏览器支持）、`docs/PLAN.md`、
  `web/README.md`、`CONTEXT.md`。

### 规则源：可选 IPsum 示例源与 ip-list 格式

- 新增可选示例规则源 IPsum（`ipsum`，**默认不启用**，默认四源
  `et/open`、`abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、`abuse.ch/urlhaus`
  不变）：示例 URL
  `https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt`
  （score ≥ 3，约 2.1 万行/IP，约 300 KB；`levels/4.txt` 更严格约 1 万条，
  `levels/2.txt` 约 4.4 万条）。`config/sentinel.example.toml` 添加注释形式示例；
  `enabled = true` 才实际拉取，源名须唯一；IPsum 含大量扫描器（Censys/Shodan
  等），噪声偏高，建议先观察或选 `levels/4.txt`。
- 新增 `ip-list` 格式解析器（serde kebab-case，`format = "ip-list"`，缓存扩展名
  `.list`）：逐行 trim，跳过空行与 `#` 注释；接受 IPv4 单地址与 IPv4 CIDR
  （前缀只接受纯 ASCII 十进制 `/1`..`/32`，拒绝 `/024`、`/+24`、`/032`、`/0`、
  `/33`；`/32` 归一化为裸 IP；非 `/32` 主机位不归一，按解析后的 IP 文本 +
  前缀去重）；容忍 `IP<TAB>score`（多余 token 须全为十进制数字，如 IPsum master
  `ipsum.txt`）；IPv6/畸形行宽松跳过并汇总一条 warn（不失败）；规范化去重并按
  IP 数值+前缀排序。0 条有效条目按空 payload 处理（源失败，回退 `last_good`；
  首次无缓存则失败）；唯一项一超过上限即提前报解析错误。
- SID 段 `908000000..=908999999`（上限 1,000,000 条，`sid = 908000000 + index`），
  配置校验强制最多允许 1 个 `ip-list` 源；该段不禁止其他格式源或本地规则占用，
  冲突时更新由 `find_sid_conflicts` 报 fatal 并拒绝候选。规则模板为
  `alert ip any any -> {addr} any (msg:"IPsum listed scanner or abusive host"; classtype:attempted-recon; sid:<sid>; rev:1; metadata: source <name>;)`，
  方向为目标匹配；`classtype:attempted-recon` 已在 Suricata 8.0.8 用 `-T` 验证。
- 许可：源名 `ipsum` → `Unlicense`（The Unlicense，公共领域；后端 `license_for`、
  ClickHouse `rule_sources.license`、前端映射一致）。
- API/UI：`/api/v1/rules/sources`、规则状态与 `/api/v1/settings` 的规则源返回
  只读 `format` 字段（`RuleSourceView.format`、`SettingsRuleSource.format`、
  OpenAPI 与前端类型同步）；规则源面板与设置页展示源类型，不再显示“后端暂未
  提供”。
- 启用需修改配置并由 WebUI 导入配置 TOML/apply 或 CLI apply 后在
  `needs_restart` 提示下重启 sentinel（`rules.sources` 非热配置）；WebUI 设置页
  仍不能直接增删规则源。文档同步 `deploy/rules/README.md`、
  `deploy/rules/LICENSES.md`、`docs/ADMIN.md`、`docs/USER.md`、
  `docs/UPGRADE.md`、`docs/KNOWN_ISSUES.md`、`docs/THIRD_PARTY.md`、
  `docs/INSTALL.md`、`docs/HANDOVER.md`、`docs/SUPPLY_CHAIN.md`、`CONTEXT.md`
  与 `web/README.md`。

### WebUI 管理员服务控制（部署、打包与文档）

- 新增 systemd socket 激活的 root 窄权限控制通道：`sentinel-control.socket`
  （`ListenStream=/run/sentinel-control/control.sock`、`Accept=yes`、
  `MaxConnections=8`、`MaxConnectionsPerSource=2`、
  `TriggerLimitIntervalSec=10`、`TriggerLimitBurst=20`、`SocketUser=sentinel`、
  `SocketGroup=sentinel-capture`、`SocketMode=0600`、`DirectoryMode=0755`、
  `RemoveOnStop=yes`）与 `sentinel-control@.service`（`StandardInput/Output=socket`、
  `Type=oneshot`、`TimeoutStartSec=1800`、root 运行、最小加固且独立于
  `sentinel.service` cgroup）。不安装 sudoers，不修改 `sentinel.service` 的
  `NoNewPrivileges`、空 `CapabilityBoundingSet` 与 `ProtectSystem=strict`。
- 新增 Python 3 helper `scripts/service-control-helper.py`（安装为
  `<prefix>/lib/sentinel/scripts/service-control-helper.py`，0755 root:root）：
  从 stdin 读取一行固定请求并精确匹配（首行超时 5 秒），拒绝命令行参数、不 eval/
  不拼接输入、固定 PATH 与固定 `systemctl` 命令、错误输出去除控制字符并截断约
  300 字符。只支持 `guard-upgrade`（用 openat/O_NOFOLLOW 逐级打开状态目录与锁文件
  并 fstat 校验，非阻塞 `flock`；回 `ok` 后等待 `release` 先释放锁再回 `ok` 或
  EOF）、`restart-sentinel`（回 `ok` 后等待 `commit`，收到即回第二个 `ok` 再固定
  等待 2 秒执行 `systemctl restart sentinel.service`，EOF/5 秒超时兜底无第二个
  `ok`）、`reload-suricata`（`systemctl reload suricata.service`）。
- `package.sh`/`install.sh`/`verify-package.sh`/`uninstall.sh` 同步打包、校验、
  按 prefix 重写 helper `ExecStart`、live root `daemon-reload`/`enable`/启动
  `sentinel-control.socket`（`--no-start` 只 enable 并在摘要提示手动启动；
  `--destdir` 不调用宿主 systemctl）、卸载停用并删除两个 unit 与 helper；安装
  包清单/权限/`systemd-analyze verify` 与 staging 断言同步更新。
- 新增 `scripts/test-service-control.sh`（由 `test-packaging.sh` 调用）隔离测试
  helper 的固定协议、guard `release`/EOF 释放、restart commit 前不重启、commit 后
  立即第二个 `ok` 与之后 2 秒延迟、`busy`/`unknown`/参数拒绝/错误单行化无控制字符、symlink/非目录/权限过宽
  状态拒绝，使用临时假 `systemctl`（记录调用时间）与临时锁路径，不触碰真实
  `/var/lib/sentinel` 或正式服务。
- 文档更新 `INSTALL.md`/`UPGRADE.md`/`RUNBOOK.md`/`ADMIN.md`/`USER.md`/
  `KNOWN_ISSUES.md`/`CONTEXT.md`/`deploy/systemd/README.md`：说明控制通道权限与
  排障、与升级锁的互斥、升级补齐步骤（`install.sh --from ... --no-start
  --no-admin` 后手动启动 socket）、未安装 helper 时 WebUI 返回 503 的降级、
  重启中断与 Suricata 规则重载不重读主配置的限制（`suricata.config_path`
  历史路径问题本次不解决）。

### 规则源：abuse.ch v2 路径 Auth-Key 与默认源调整

- 规则源 URL 模板支持 `{auth_key}` 占位符（只能作为完整路径段出现一次），用于
  abuse.ch v2 文件导出（`/v2/files/exports/{auth_key}/{file}`）：ThreatFox
  `https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules`、
  URLhaus
  `https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules`。
  请求时只在内存展开；展示与持久化 URL 保留模板字面；key 仍在“设置 → 规则调度”
  的“规则源 Auth-Key”密码框或 secret store `rules.sources.<name>.auth_key` 中
  write-only 配置，不写入生成的 TOML/版本/导出/API/日志/状态文件/manifest/
  ClickHouse，也不回显。`auth_key` 两种模式都拒绝 `{`/`}`；占位符模式还须为路径
  安全字符（ASCII 字母数字与 `-._~`）且不能是 `.`/`..`。
- 旧用法完全兼容：无占位符的 URL 仍把 `auth_key` 作为 HTTP `Auth-Key` 请求头
  发送（仅同 origin 保留）；旧配置把 key 直接写进 URL（无占位符）时，展示/清洗
  在 URL 的 path/query 内把已配置 key 字面值替换为 `***`，带 `{auth_key}` 模板
  的 URL 原样保留、不做字面遮盖；查询串仍禁止
  `auth/key/token/secret/password/sig` 等敏感参数（状态/展示 URL 去 query）。
- 无 key 行为：带 `{auth_key}` 的源未配置 Auth-Key 时配置仍合法，单个源更新跳过
  （不发网络请求、不计该源失败次数/不触发该源失败告警、不使用 `last_good` 回退），
  状态 `needs_auth_key`（界面显示“需要 Auth-Key”，提示“设置 → 规则调度”，API/
  `status.json`/CLI 同样反映）；ET Open 与 SSLBL 证书源仍正常更新。若配置只有
  占位符源且均未配置 key，整轮更新明确失败并保留 last good（全局失败计数与第三次
  失败告警照常记录）。设置页 PATCH Auth-Key 后 apply 仍需重启 `sentinel serve`
  （`rules.sources` 非热更新，`needs_restart`）。
- 默认规则源（配置未显式写 `[[rules.sources]]` 时生效，均 enabled）调整为 4 个：
  `et/open`（`suricata-8.0/emerging.rules.tar.gz`，`tar.gz`，无 key）、
  `abuse.ch/sslbl-cert`
  （`https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules`，`rules`，无 key，
  CC0-1.0，Suricata ≥4.1.0 `tls_cert_fingerprint`）、`abuse.ch/threatfox` 与
  `abuse.ch/urlhaus`（均为 `rules`、v2 路径 Auth-Key、abuse.ch Terms）。移除默认
  `abuse.ch/feodotracker`（数据集为空，官方 FAQ 说明已空，CSV 头 2026-03-04 仅 5
  条）与 `abuse.ch/sslbl-ja3`（ja3_fingerprints 头停在 2021-08-03，97 条）；
  `feodo-csv` 解析器保留供旧配置兼容。
- 上游与许可说明同步：旧 URLhaus `/downloads/rules/`、`/downloads/suricata/` 与
  旧 ThreatFox `/downloads/` 自 2026-10-21 起 HTTP 410；abuse.ch v2 导出 Auth-Key
  在 <https://auth.abuse.ch/> 免费注册（查询 API 才用请求头）；abuse.ch Terms
  （2025-11-04 生效、2026-10-21 更新）公平使用/用量限制、社区主机导出每日下载
  字节限额与 HTTP 429（`Retry-After`，重置 00:00 UTC，同一文件每日上限约为文件
  大小 4 倍）、商业/营利使用可能需 Spamhaus 付费订阅（Feodo/SSLBL/YARAify 目前
  CC0 免费无限制）、署名要求与不得未经许可训练 AI 模型；ThreatFox 约 29–38 MB
  （仅导出过去 6 个月 IOC，SID 90000000–99999999 与 URLhaus/ET Open 不重叠）、
  URLhaus 约 58–60 MB（第三方报告，未用有效 key 实测，每日更新远低于 5 分钟
  抓取限制）；SSLBL 证书 rules 文件头 `Last updated: 2026-10-21` 而 CSV 更新到
  2026-12-02（11,413 条），可能滞后约 6 周（原因未核实，已知疑点/风险）；不要与
  旧语法 `sslblacklist.rules` 同时加载。ClickHouse `rule_sources.license` 写入
  固定字符串：`et/open` → `mixed GPLv2/BSD`；`abuse.ch/sslbl-cert`（及旧
  `abuse.ch/feodotracker`/`abuse.ch/sslbl-ja3`）→ `CC0-1.0`；`abuse.ch/urlhaus`
  与 `abuse.ch/threatfox` → `abuse.ch Terms of Use (commercial use may require
  subscription)`。
- 大文件/失败语义：单源响应上限 256 MiB（归档解压 512 MiB、单成员 64 MiB）、
  下载超时默认 75 分钟、每轮更新总预算 3 小时（回滚仍 15 分钟）、
  `rules.check_timeout_ms` 默认 900000（15 分钟）、`rules.min_rules_ratio` 默认
  0.5（以配置/代码为准）；2026-12-19 实测到 abuse.ch/ET Open 约 15–36 KiB/s，
  58 MiB 最慢约 68 分钟、整轮最慢约 128 分钟、合成 142.6 MB 候选 `suricata -T`
  537s，60 MB 合成规则解析约 0.8s、整轮峰值内存约 1–2 GiB（含 `suricata -T`
  最大约 2.5 GiB）。ThreatFox/URLhaus 429 或失败时可能整轮保留 last good（不
  承诺自动部分更新）；空 payload 或全部行畸形仍视为失败并回退 last good。
  真实下载受慢链路/429 影响；`rules.max_failed_rules` 默认 0 时真实
  ThreatFox/URLhaus 若含被 `suricata -T` 拒绝的规则会令整轮失败（可调）；
  ThreatFox/URLhaus 真实 38 MB/58 MB 文件未用有效 key 实测。
- 下载源解析健壮性：下载的规则源（`rules` 与 `tar.gz` 内 `.rules`）逐行宽松
  解析，单条畸形行跳过并在日志 warning 计数（最多保留前 3 条行错误，日志展示
  首条并脱敏），有效规则保留；规则 header 含非 ASCII 视为畸形行跳过；`|xx|`
  十六进制转义原样保留，CRLF、空行与注释行正常处理；本地 `overrides_dir` 仍
  严格解析；SID 冲突与 `min_rules_ratio` 语义不变。
- 迁移：显式 `[[rules.sources]]` 不会自动变更，需手动移除旧源、加入 sslbl-cert
  与两条 `{auth_key}` 模板源并在“设置 → 规则调度”/secret store 配置 Auth-Key；旧 URLhaus
  URL 已 410 必须替换；settings applied 配置（SQLite `config_versions`）需通过
  设置页导入/apply 或导入 TOML 更新后重启 `sentinel serve`。文档同步
  `deploy/rules/README.md`、`deploy/rules/LICENSES.md`、`docs/THIRD_PARTY.md`、
  `docs/USER.md`、`docs/KNOWN_ISSUES.md`、`docs/RUNBOOK.md`、`docs/ADMIN.md`、
  `docs/INSTALL.md`、`docs/UPGRADE.md`、`docs/HANDOVER.md`、`web/README.md`。

### 流影借鉴切片 7：PCAP 留存分级与全量 ring 配置化

- 配置新增 `[pcap].mode = "alerts|all|off"`（显式优先；旧 `enabled`/
  `full_capture_ring` 兼容映射为 `alerts`/`all`/`off`），新增
  `ring_file_bytes`（默认 128 MiB、Suricata 最小 4 MiB）、`ring_max_files`（默认
  32）、`ring_budget_bytes`（默认 8 GiB，校验 `ring_file_bytes * ring_max_files
  <= ring_budget_bytes`）；`config check` 与 settings PATCH 400 带 field，示例
  配置/文档同步。
- Suricata 模板（`deploy/suricata/*.yaml.tmpl`）的 `pcap-log` 块改为
  `{{pcap_log_block}}` 渲染：`alerts` 保留 `conditional: alerts`，`all` 全量 ring，
  `off` 省略输出块；`{{ring_dir}}` 使用 `pcap.ring_dir`（未设置时
  `capture.ring_dir`）；`limit`/`max-files` 来自配置。`suricata -T` 在测试服务器
  验证 AF_PACKET/AF_XDP 三种模式全部可加载。
- 留存分级：`pcap.mode=all` 时 60s 留存周期在保留 flows 留存语义的同时清理
  `ring_dir` 顶层 `*.pcap`（`retention_days`、`ring_budget_bytes`、磁盘高水位，最旧
  优先；每 worker 最新文件与 120 秒内修改文件受保护，不写/不删 `pcap` 表行，不影响
  flows 留存；权限/缺失目录安全处理；`alerts` 不清 ring、`off` 不启动留存）。
- 可观测性：`GET /api/v1/sensor` 新增 `pcap_policy`（**运行中** `mode`、
  `configured_mode`、`restart_required`、留存/水位、运行中 flows/ring 字节文件数
  与预算、ring 参数、`ring_cleanup_enabled`；占用扫描 5 秒短 TTL 缓存），`PcapStatus`
  新增 ring 删除计数；`/sensor` 页面展示运行中/已配置模式、重启提示、占用/预算与
  水位；`/settings` PCAP 分组支持模式下拉与 ring 预算字段（中文校验提示、
  `ring_file_bytes` ≥ 4 MiB 与乘积校验，乘积错误按实际改动字段归因/多字段同时
  提示）；`retention-policy.json` 增加有效模式与 ring 预算字段。
- 留存健壮性：flows 与 ring 清理相互独立（flows 读取失败不跳过 ring 清理）；
  ring 根目录 symlink/`/`/与 `flows_dir` 重叠拒绝、条目 symlink/子目录/非
  `.pcap` 跳过；ring/flows 水位投影扣除已选删除文件避免多删；`remove_file` 失败
  与读取失败统一计入 `retention_failures`；`/sensor` 的 `disks` 采样新增 ring 目录。
- PATCH/配置一致性：显式 `pcap_mode` 与冲突的旧字段同请求返回 400；旧字段无有效
  mode 变化不写 `mode`/不触发重启；无 `[pcap]` 段与空段默认一致（默认不写显式
  mode，由旧字段映射 alerts）；TOML 冲突时显式 mode 优先。
- 同步 OpenAPI/schema 契约断言、Config/Settings/Pcap 留存/模板渲染/传感器接口测试、
  前端 Vitest；文档更新 `ADMIN/USER/RUNBOOK/KNOWN_ISSUES/CONTEXT/web/README` 与
  `deploy/suricata/README.md`。真实 SPAN 下全量 ring 的磁盘写放大/丢包/性能影响
  仍为未验证项（见 `KNOWN_ISSUES.md` §6.3）。

### 流影借鉴切片 6：抑制扩展到 IP/CIDR/端口/域名与生效时间窗

- 新增 SQLite 迁移 `0007_suppressions_window.sql`：重建 `suppressions` 以放开
  `match_type` CHECK（新增 `src_ip`/`dst_ip`/`cidr`/`port`/`domain`），新增
  `weekday_mask`（7 位 Mon..Sun，默认 127=每天）、可空成对 `start_minute`/
  `end_minute`（0..1439，支持跨午夜）；保留原有列/数据/FK `ON DELETE SET NULL`
  与 `UNIQUE(match_type, match_value)` 语义，旧行升级后等价于每天/全天。rebase 合入 main 0005 后迁移集合为
  `[1,2,3,4,5,6,7]`/7（SQLite 最终 0001–0007 共 7 个迁移文件）。
- `POST/GET /api/v1/suppressions` 支持 `weekdays`（1=周一…7=周日，去重；省略/空数组
  =每天）、成对 `start_time`/`end_time`（`HH:MM`，开始晚于结束跨午夜，后半夜星期
  按窗口开始日算，按 `rules.timezone` 解释，默认 UTC；不等同服务器本地时区）；
  `match_value` 严格校验并规范化：IP（IPv4-mapped 折叠）、CIDR（掩主机位/裸 IP）、
  端口 0–65535、域名 trim/lower/去一个尾点且禁止通配符/空白/控制字符/非法标签；
  非法 400 带 field；创建/删除审计 details 含 match_type/match_value/weekdays/
  start_time/end_time/timezone/has_expiry（不含 secret）；旧请求/旧数据保持兼容。
- `SuppressionFilter` 扩展匹配与热刷新：源/目标 IP、CIDR（源或目标命中）、目标
  端口、域名（从告警 raw EVE 的 DNS query/TLS SNI/HTTP Host 精确匹配，无域名不
  命中）；时间窗按配置时区与告警时间戳判断并保留 `expires_at`；无效行加载时安全
  跳过；15s 刷新与 syslog 热重建沿用；被抑制告警不入 syslog 队列；ClickHouse
  入库/列表/驾驶舱/SSE 不变，列表不标记 suppressed。
- WebUI 告警抽屉抑制表单新增 9 类选择与输入提示、周一到周日复选、起止时间
  （跨午夜）、时区说明和中文校验；列表展示规则类型/值/时间窗/过期时间；纯逻辑
  `actions.ts` 与 Vitest 覆盖规范化/校验/请求构造/时间窗转换/文案；不新增依赖。
- 同步 OpenAPI 契约、前端 TypeScript schema、后端单测/集成测试（迁移保数据、
  全部类型校验与规范化、时间窗/时区/DST/跨午夜/过期、syslog 过滤与热刷新、RBAC/
  CSRF/审计）与文档（`ADMIN/USER/RUNBOOK/KNOWN_ISSUES/CONTEXT/README`）。

### 流影借鉴切片 5：资产分页/搜索与资产画像

- 新增 `GET /api/v1/assets` keyset 分页与搜索：按 `(name, id)` 升序，`limit`
  默认 50、最大 500，`cursor` 为上一页 `next_cursor`（`hex(name):hex(id)`，兼容
  冒号/UTF-8 名称与 id，≤2048 字节）；响应保留 `items` 并新增可选 `next_cursor`，
  不返回 `total`；`q` 对 name/group/owner/tags 数组元素/description/网段 CIDR 与
  备注做大小写不敏感子串匹配（≤256 UTF-8 字节，`%`/`_`/`\` 转义、全部参数化，
  空白 q 视为不搜索，tags 走 `json_each` 不匹配 JSON 标点）；非法/超长
  `limit`/`cursor`/`q` 返回 400 带 field；默认无参数调用保持兼容；`get_asset`
  id 优先于同名 name。
- 新增只读 `GET /api/v1/assets/{id}/profile`：窗口 `days`（默认 30，1-180）或
  `from`/`to`（最大 180 天，绝对范围 1970-01-01..2100-01-01），返回资产基本信息、
  有效窗口、各表 `retention`（alerts 180 天、flows 14 天、dns/tls/http 90 天）、
  告警总数/方向/严重级别/事件类型、Top 10 签名（`argMax` 取最新文本）/端口/目标
  与最近 20 条告警；告警按资产名称精确匹配 `src_asset`/`dst_asset`（不混入同组
  其他资产，方向重叠各计一次），flows/dns/tls/http 表无资产列，按资产网段 IP
  关联（去重跳过无效后最多前 64 个有效网段并提示截断，无网段 `no_asset_networks`
  与网段全无效 `no_valid_asset_networks` 明确零计数）；所有 ClickHouse 查询参数化
  且带窗口条件，Top/最近列表带 LIMIT，7 条告警聚合与 4 条事件查询并发、事件子查询
  减少网段绑定重复，外层总超时走既有 503 映射；资产不存在 404。
- `/alerts`、`/alerts/timeseries`、`/dashboard` 新增单值精确筛选 `asset_name`
  （≤1024 字节，不拆逗号，匹配 `src_asset`/`dst_asset` 完全相等）；原 `asset`
  逗号列表语义不变；画像资产链接改用 `asset_name`，含逗号资产名不再误拆。
- WebUI `/assets` 接入搜索、每页数量与上一页/下一页（`q`/`limit`/`cursor` 写入
  URL，前端预校验 cursor/q 长度，非法参数错误态可通过重置/搜索/改每页恢复，
  replaceState 刷新/分享恢复当前页）、保留资产 CRUD 与网段管理；修正 URL effect
  untrack 与游标栈竞态；资产卡片可展开画像面板，展示告警/事件统计、口径与保留期、
  Top 签名/端口/目标与最近告警，提供带窗口的
  `/alerts?asset_name=`、`/alerts?asset_group=` 与 `alert_id` 深链；新增纯逻辑
  单测、API 请求测试与 `e2e/specs/assets.spec.ts` 浏览器测试。
- 同步 OpenAPI 契约、前端 TypeScript schema、`tests/api_surface.rs` 路由表、
  `api/mod.rs` 契约断言；新增/扩展后端 SQLite 分页/搜索/游标/标签元素/默认 50 条
  测试与独立 ClickHouse 库 live 画像聚合/截断/无效与 IPv6 网段/逗号资产告警筛选
  一致性测试；更新 `KNOWN_ISSUES.md`、`USER.md`、`web/README.md`、`CONTEXT.md`。


- 告警列表确认状态与告警次数：列表首屏展示持久 triage 状态（本地处置缓存优先，
  其次取列表接口 `triage_status`，缺失按 `open`），新增告警次数列（同一
  `sensor_id`+`signature_id`+`src_ip`+`dest_ip`，不含端口/协议/事件类型，仅按
  列表 `from`/`to` 时间窗统计，无时间窗按 180 天保留期；其他筛选不缩小次数）。
  `GET /api/v1/alerts` 的 `AlertItem` 新增可选字段 `triage_status`/`alert_count`
  （详情、关联、SSE 与驾驶舱不返回）；计数聚合失败时列表降级返回 200 且本页次数
  列显示 `—`；同步重新生成 OpenAPI/schema 并更新用户/已知问题文档。
- 修复处置成功提示重复“已”（如“已已确认”），按操作显示“已确认/已关闭/已标记为
  误报/已重新打开”；告警列表列重排为时间、级别、签名、告警次数、源→目的、协议、
  确认状态。
- 中文界面与告警中文展示：新增分类中文表 `CATEGORY_ZH`（API 字段 `category_zh`）、签名中文映射表
  `signature_labels`（SQLite migration 0005）、内嵌种子
  `deploy/labels/signature_zh.tsv` 与 `sentinel labels import/list/clear` CLI；
  `serve` 每 15 秒热刷新映射，API 增加 `signature_zh`/`category_zh` 字段，告警
  时间线改为中文模板；未命中回退英文原值。
- 配套更新管理员/运行/用户文档与 `deploy/labels/README.md`；标签 TSV 导入校验
  SID 上限与控制字符，并限制 ≤4 MiB、≤10000 行。
- 新增仅管理员可用的 HTTP 用户管理：`GET/POST /api/v1/users`、
  `PATCH /api/v1/users/{id}`、`POST /api/v1/users/{id}/reset-password`
  （列表/创建/改角色/启停/重置口令；临时口令只返回一次且空串/`null`/省略语义
  一致；用户名 1–64 字节、无控制/空白、仅大小写不同重复返回 409；任何角色或
  disabled 变化含启用均撤销会话与 API 令牌，CLI `disable_user` 保留的旧 token
  不会复活；PATCH 与 reset-password 均用 `BEGIN IMMEDIATE` 并把并发/SQLite busy
  映射为 409；禁止禁用/降级自己与最后一个启用 admin；不返回口令哈希；
  reset-password 契约 body 可选，409 描述包含 SQLite busy）。
- SQLite 迁移 `0006_audit_details.sql`：`audit_log` 增加可空 `details`；审计
  helper 支持结构化 details（camelCase/`*_key` 归一化、argon2/bcrypt/`snl_`/
  Bearer 脱敏、嵌套数组、2048 字节上限、best-effort），`GET /api/v1/audit` 返回
  details；用户 API 写 `user.create`、`user.update`、`user.reset_password` 审计
  详情（SQLite 迁移集合 0001–0006；与 main 的 `0005_signature_labels.sql` 合并后
  共 6 个迁移文件）。
- WebUI `/settings` 新增“用户”页签（列表、创建、角色修改、启用/禁用确认、重置
  口令确认、一次性临时口令展示与复制；禁用/重置确认互斥；刷新保留未保存角色
  草稿）并更新审计页签展示 details（纯文本转义）。
- 同步 OpenAPI 契约、前端 TypeScript schema、后端集成测试（含并发最后 admin、
  CLI disable 后 HTTP 启用清理旧 token、审计写失败不阻断主流程）、Vitest 与文档；
  CLI `user list --json` 补 `updated_at`。

## v1.0.0（2026-12-17）

Sentinel 首个正式版本 v1.0.0。单传感器旁挂式 IDS，覆盖 SPAN 采集、Suricata
检测、规则管理、告警运营、ClickHouse 存储、WebUI 驾驶舱与运维交付。

### 变更记录

#### P1 基础骨架

- 建立 Rust workspace（`crates/sentinel` 与 `crates/sentinel-eve`）与固定工具链。
- 实现 CLI、配置加载与 `doctor` 预检、ClickHouse schema 与 SQLite 迁移。
- 实现 EVE JSON 解析与 PCAP 回放（含时间线平移与 Suricata 回放模式）。
- 搭建 WebUI 静态站点与基础门禁。

#### P2 核心 IDS MVP

- 常驻管线：Suricata EVE socket 采集、spool v2 落盘与背压、ClickHouse 写入、
  alert 重试去重与流量/协议/告警/PCAP 入库。
- 规则管理：ET Open / abuse.ch 下载、`suricata -T` 校验、版本目录与
  `current` 切换、失败回滚、`prune` 与每日更新调度。
- 富化：资产表、离线 GeoIP 与事件类型归一化；告警关联与 syslog 外发。
- 本地认证、会话、RBAC 与审计；API 鉴权与令牌。

#### P3 WebUI 驾驶舱

- 内嵌静态 WebUI：登录、角色视图与路由守卫。
- 告警页：筛选、列表、详情抽屉、triage（确认/关闭/备注/抑制）、PCAP 下载、
  SSE 新告警提示与快捷键。
- 驾驶舱统计、规则/资产/传感器/设置页；配置 draft → validate → apply 流程与
  版本回滚、导入导出。
- OpenAPI 契约生成与前端 TypeScript schema 一致性门禁。

#### P4 运营加固

- 安全加固：统一安全响应头与 CSP、弱口令策略、PCAP 与密钥文件权限及路径穿越
  防护、CSRF/Bearer/RBAC 边界测试。
- 可观测性与故障行为：指标、告警与降级路径加固。
- 备份与恢复：严格一致性备份 bundle、`backup verify` 与 `restore` 演练。
- 升级与回滚：`sentinel migrate`、`schema status`、`upgrade.sh`、`rollback.sh`
  与自动回滚校验。
- 故障演练：覆盖 ClickHouse 不可用、spool 背压、磁盘满、Suricata 重启、服务被
  杀、坏规则与合成单向 EVE 事件场景（真实 SPAN 单向镜像未验证）。
- 发布包：`scripts/package.sh` 可复现打包、`manifest.json`/`SHA256SUMS`、
  `verify-package.sh`、负向打包测试与可选 Docker 镜像。
- 供应链与许可：依赖审计、许可证策略、SBOM 生成/校验与第三方许可文档。
- 稳定性与容量冒烟、文档与全量门禁收口。

#### P5 验收交付

- 版本定版为 `1.0.0`，同步 Cargo workspace、前端包、打包默认版本与安装文档；
  重新生成 OpenAPI 契约、前端 schema 与 SBOM；补充根 `README.md` 快速入口。
- 新增本发布说明与变更记录，并纳入发布包文档清单、安装与打包校验。
- 新增 UAT 执行包（`docs/UAT.md`：分步执行、自动/人工边界、M1–M9 真实环境
  步骤、判定表与签字页）、自动验收脚本 `scripts/uat-smoke.sh` 与辅助工具、
  自动实跑证据 `docs/UAT_EVIDENCE.md` 与 `docs/uat-evidence/`（仓库文档，不随发布包分发；a–k
  11 步 PASS、0 FAIL、0 SKIP，退出码 0；仓库文档/工具，脱敏后留档，不随发布包
  分发）。
- 发布包构建与校验：正式发布显式传入 `SOURCE_DATE_EPOCH`/
  `SENTINEL_BUILD_COMMIT`；交付门禁执行 `scripts/package.sh --reproducible-check`
  双构建比对、`verify-package.sh` 与负向 `test-packaging.sh` 检查。
- 新增 P5 验收报告 `docs/P5_ACCEPTANCE.md`（PLAN §13/§14 映射、G5 核对与未验证
  项）与移交记录 `docs/HANDOVER.md`，作为仓库文档保留、不随发布包分发。
- 文档收口：`KNOWN_ISSUES.md` 更新为 P1–P5 / v1.0.0 状态，`RUNBOOK.md` §9
  指向 UAT 稳定性/线速执行步骤，`PACKAGING.md` 说明 UAT/验收/移交文档不随包；
  供应链与 SBOM 在 P5 复查（无新增未豁免高危，dev 工具链豁免口径不变）并记录
  复查日期；全量门禁与最终定版双构建在发布前最终校验中执行（检查项与结果由
  发布前验收记录留档）。

> 验收边界：UAT 签字需用户按 `docs/UAT.md` §10 执行，仓库与自动脚本不代签；
> 真实 SPAN 双向 5 天、24 小时 soak、300 Mbps 线速、真实 root systemd 安装/
> 升级/回滚、真实规则更新/回滚、GeoIP 真实库、浏览器人工步骤与 Docker 完整
> 链路（M1–M9）属 UAT 真实环境验证项，未经 UAT 不得视为已通过。自动 smoke
> 与既有 P2–P4 证据不等于最终验收通过；最终发布包 sha256 与门禁结果见 P5
> 验收报告的最终门禁章节。
