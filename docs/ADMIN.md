# Sentinel 管理员指南

本文面向安装、配置和日常管理 Sentinel 的管理员。安装步骤与发布包布局见
`INSTALL.md`/`PACKAGING.md`，升级/回滚细节见 `UPGRADE.md`，运维巡检与故障处置
见 `RUNBOOK.md`，已知限制见 `KNOWN_ISSUES.md`。文中命令以默认安装路径
`/usr/bin/sentinel`、`/etc/sentinel/sentinel.toml` 为例；非默认前缀请替换路径。

## 1. 首次安装与管理员初始化

### 1.1 安装

从发布包安装（需要 `python3` 做归档校验和 systemd 单元安全改写）：

```sh
tar -xzf sentinel-1.0.0-linux-x86_64.tar.gz
sudo bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/install.sh \
    --from sentinel-1.0.0-linux-x86_64.tar.gz
```

脚本会：

- 校验 tarball 的 `.sha256` sidecar（可用 `--sha256 <64位hex>` 替代）；
- 安装 `/usr/bin/sentinel`、systemd 单元与 Suricata/ClickHouse drop-in、规则覆盖
  模板、`/usr/share/sentinel` 模板与 `/usr/share/doc/sentinel` 文档；
- 写入 `/etc/sentinel/sentinel.toml`（已有且内容不同时保留旧文件并 WARN，`--force`
  先备份为 `.bak.<UTC>`），初始化目录权限并创建 `sentinel`、
  `sentinel-capture` 用户/组；
- 在全新的 live root systemd 安装上默认创建 `admin` 管理员，随机一次性口令只
  打印到 stdout 一次（`--init-admin=NAME` 改名，`--no-admin` 关闭）。

完整选项和 `--destdir` 隔离演练见 `INSTALL.md`。**首次安装后立即修改管理员口令**，
不要将安装输出重定向到会持久保存的日志。

### 1.2 管理员初始化与改密

应用**没有默认账号**，也没有页面自助注册。首个管理员与紧急恢复可通过本机 CLI
创建/管理（CLI 直接读写本机 SQLite，不需要 HTTP 服务运行；`user add` 会自动初始化
并迁移 SQLite）：

```sh
# 交互式输入口令（推荐；口令不进 shell history）
sudo sentinel --config /etc/sentinel/sentinel.toml user add admin --role admin

# 通过 stdin 传口令（适合受控自动化，例如安装脚本）
printf '%s\n' "$PASSWORD" | sudo sentinel --config /etc/sentinel/sentinel.toml \
    user add admin --role admin --password-stdin

# 改密（会同时撤销该用户全部会话与 API token）
sudo sentinel --config /etc/sentinel/sentinel.toml user passwd admin

# 忘记口令：重置并打印一次性临时口令（同样撤销现有会话/token）
sudo sentinel --config /etc/sentinel/sentinel.toml user reset admin

# 列出/禁用用户
sudo sentinel --config /etc/sentinel/sentinel.toml user list
sudo sentinel --config /etc/sentinel/sentinel.toml user disable alice
```

- 口令策略由 `[auth].password_min_length`（默认 8）控制：拒绝空/纯空白口令、常见
  弱词（含简单 leet 变体）、重复字符、重复模式和顺序序列；`0` 表示关闭长度与弱
  口令检查，但空/纯空白仍拒绝。
- 角色只有 `admin`、`analyst`、`viewer` 三种，权限矩阵见 `USER.md` §1 与本文
  §3。PLAN 中的 `operator` 对应实现中的 `analyst`。
- 首次登录强制改密字段尚未实现（见 `KNOWN_ISSUES.md`），安装流程只提示立即
  `user passwd`。
- 管理员登录 WebUI 后也可在 `/settings → 用户` 页签管理用户（等效 HTTP API
  `/api/v1/users*`，仅 `effective_role=admin` 可用；cookie 写请求需要
  `X-CSRF-Token`）：列出用户（不返回口令哈希）、创建、修改角色、启用/禁用、重置
  口令。创建/重置时口令字段省略、`null` 或空字符串都生成一次性临时口令（只在
  响应/UI 出现一次），自定义口令校验 `[auth].password_min_length` 与弱口令策略。
  用户名控制字符在任何位置（含首尾）都会拒绝；首尾普通空白会 trim，trim 后要求
  1–64 UTF-8 字节且不能含内部空白/控制字符；重复仅大小写不同的用户名按
  `COLLATE NOCASE` 拒绝（409），登录仍按存储拼写精确匹配。
  任何角色或 disabled 变化（含禁用、改角色与重新启用）都会在同一事务撤销该用户
  全部会话与 API token，因此 CLI `user disable` 保留的旧 token 也不会在 HTTP 启用
  后复活；禁止管理员禁用/降级自己，禁止禁用或降级最后一个启用的 admin（409；
  PATCH 用 `BEGIN IMMEDIATE` 串行化，并发失败方或 SQLite busy 也映射为 409 而非
  500）。用户不存在 404，重复用户名 409，非法角色/用户名/口令 400。审计记录
  `user.create`、`user.update`、`user.reset_password` 及非敏感 `details`
  （不含口令/令牌/hash）。WebUI 用户面板的加载/创建/修改/重置错误统一显示中文
  fallback，不回显后端英文详情或原始异常。没有删除用户接口；CLI 仍可用于本机初始化与应急（`user
  list --json` 含 `updated_at`）。

### 1.3 管理员改密与令牌

```sh
# 为指定用户创建 API token（明文只在创建输出出现一次）
sudo sentinel --config /etc/sentinel/sentinel.toml user token create admin \
    --scope read --ttl-days 30 --name automation
sudo sentinel --config /etc/sentinel/sentinel.toml user token list admin
sudo sentinel --config /etc/sentinel/sentinel.toml user token delete <token-id>
```

- `scope=read` 的 token 即使属于 admin 也最多按 viewer 只读处理；`scope=write`
  仍受所属用户角色限制。
- 管理员登录 WebUI 后也可在“设置 → 令牌”查看本人令牌、创建（仅 admin 角色）与
  吊销；一次性明文只在创建响应中出现一次。用户管理在“设置 → 用户”页签（见 §1.2）。
- 令牌与会话都只保存 SHA-256 哈希；`/auth/tokens` 只列出调用者本人令牌。

## 2. 配置管理

### 2.1 配置文件与校验

主配置文件默认 `/etc/sentinel/sentinel.toml`（来自
`config/sentinel.example.toml`，属主 `root:sentinel-capture`、权限 `0640`）。修改
后务必校验再重启/apply：

```sh
sudo sentinel --config /etc/sentinel/sentinel.toml config check
sudo sentinel --config /etc/sentinel/sentinel.toml config check --json
# 导出脱敏配置（secret 显示 *** / 仅列键名）
sudo sentinel --config /etc/sentinel/sentinel.toml config export --format toml
```

关键项：

- `[server].bind`：默认 `127.0.0.1:8080`，只监听本机回环；管理面不要直接暴露
  公网（见 §8）。
- `[storage.clickhouse]`：URL、库名、用户、密码、flush/spool/timeout。
- `[auth].require_auth`：生产必须为 `true`；`false` 是显式本地开发降级。
- `[pcap].mode`（`alerts`/`all`/`off`）、`enabled`/`full_capture_ring`（兼容旧
  字段）、`flows_dir`、`ring_dir`、`retention_days`、`max_bytes`、`ring_file_bytes`、
  `ring_max_files`、`ring_budget_bytes`、`disk_high_watermark` 等；`flows_dir`
  建议绝对路径，运行时目录 `0700`/文件 `0600`。显式 `mode` 优先，旧配置
  `enabled=false` → `off`、`full_capture_ring=true` → `all`、否则 `alerts`。
- `[rules].enabled` 默认 `false`：不自动联网更新规则；手工更新不受影响。
- `[geoip]`：不自动下载数据库，需自行放入已获授权的 `.mmdb`（MaxMind GeoLite2
  或 DB-IP Lite），并遵守署名条款（见 `THIRD_PARTY.md`）。
- 规则源默认四个源（仅未显式写 `[[rules.sources]]` 时生效）：`et/open`、
  `abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、`abuse.ch/urlhaus`。ThreatFox/
  URLhaus 的 v2 导出要求 Auth-Key 放在 URL 路径中，默认 URL 使用 `{auth_key}`
  占位符（完整路径段、出现一次），在“设置 → 规则调度”的“规则源访问密钥”密码框
  或 secret store `rules.sources.<name>.auth_key` 中 write-only 配置；未配置的源
  状态为 `needs_auth_key`（界面状态“需要访问密钥”，消息提示“需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。”），更新时跳过、不计该源失败，
  配置后需 apply 并重启 `sentinel serve`（`rules.sources` 非热更新）。旧 URLhaus
  （`/downloads/rules/`、`/downloads/suricata/`）与旧 ThreatFox `/downloads/`
  自 2026-10-21 起返回 410；`abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3` 已退出
  默认列表（`feodo-csv` 解析器保留兼容）。ThreatFox/URLhaus 适用 abuse.ch Terms
  of Use 而非 CC0-1.0（公平使用/每日导出字节限额、商业使用可能需要 Spamhaus
  付费订阅；见 `THIRD_PARTY.md`/`deploy/rules/LICENSES.md`）。
- 可选示例源 IPsum（`ipsum`，`format = "ip-list"`，The Unlicense，**默认不启用**）
  不在默认四源内。需要时在配置 TOML 手动加入 `[[rules.sources]]`（示例 URL
  `https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt`，
  `enabled = true`，源名唯一，最多只允许 1 个 `ip-list` 源、SID 段
  `908000000..=908999999`），通过 WebUI 设置页导入配置 TOML/apply 或 CLI apply
  后在 `needs_restart` 提示下重启 `sentinel serve`，再执行 `rules update` 拉取。
  WebUI 设置页不能直接增删规则源，只能导入配置 TOML/apply。IPsum 含大量扫描器
  （Censys/Shodan 等），噪声与日志量偏高，建议先观察或改用 `levels/4.txt`
  （详见 `deploy/rules/README.md`）。
- 示例配置额外源：`config/sentinel.example.toml` 在默认四源之后显式列出 5 个
  持续更新的源（均 `enabled = true`；`default_rule_sources()` 默认四源保持不变，
  仅在未写 `[[rules.sources]]` 时生效）：
  `pawpatrules`（`tar.gz`，CC BY-NC-SA 4.0 站点原文含非商用限制）、
  `the-hunters-ledger/open`（`rules`，CC-BY-4.0，需要 Suricata ≥8.0.0）、
  `offseq/mirage`（`tar.gz`，CC-BY-4.0，需要 Suricata ≥8.0.0）、
  `ipfire/dbl`（`tar.gz`，CC-BY-SA-4.0）、
  `julioliraup/antiphishing`（`tar.gz`，GPL-3.0）。旧配置已显式写
  `[[rules.sources]]` 时需自行追加条目；许可与归属见 `THIRD_PARTY.md`、
  `deploy/rules/LICENSES.md` 与 `/about`。
- 规则合并与去重：`rules update` 按候选顺序（`rules.sources` 配置顺序、源内文件
  顺序，先出现者优先）在组装候选后与覆盖项应用后各执行一次去重。同源或跨源同
  SID 保留先出现的规则，内容不同时记 warning（不再因跨源同 SID 直接 fatal）；
  不同 SID 但检测内容完全相同（忽略 `sid` 与 `rev`）只保留第一条并计数。
  两阶段去重统计会累计后统一输出：单次更新最多 20 条逐条 warning 加一条省略
  计数和一条 info 汇总；`find_sid_conflicts` 保留为兜底。
- 本地规则与计数口径：`overrides.apply` 把 `overrides_dir` 的本地 `*.rules`
  追加到远程源规则之后，再统一应用 `disable.conf`/`enable.conf`/`modify.conf`，
  随后执行第二次去重；因此本地规则与远程源同 SID 或同检测内容（忽略 `sid`/`rev`）
  时保留先出现的远程源副本。`disable.conf` 的 `source:` 选择器只作用于应用
  覆盖时尚存在的规则，已被第一次去重丢弃的副本不再参与选择（按来源禁用该副本
  不会禁用另一来源保留下来的规则）。`rule_sources.rules`、`rules status`/
  `list-sources` 与 `manifest.sources[].rules` 是各源去重前解析/下载到的规则数，
  各源之和可能大于最终 `rules_total`；`manifest.overrides.local` 是加载的本地
  规则条数（在 `disable.conf` 与第二次去重之前），不一定是最终保留的 `local`
  规则数。
- `[behavior]`：周期行为检测引擎（在 `sentinel serve` 内运行），默认
  `enabled = false`，27 个配置项及校验范围见 §2.8；所有 `behavior.*` 字段均为
  重启生效（`needs_restart`），不支持热更新。
- `[anomaly]`：协议异常告警接入，默认 `enabled = true`，7 个配置项及各层开关、
  忽略列表、去重/限速语义见 §2.11；所有 `anomaly.*` 字段均为重启生效
  （`needs_restart`），不支持热更新。
- `[ai]`：告警详情 AI 研判（决策辅助），默认 `enabled = false`；字段为
  `enabled`/`base_url`/`model`/`timeout_secs`/`max_output_tokens`（API Key 只走
  密钥库 `ai.api_key`，不写 TOML），语义与排障见 §2.12；`ai.*` 为热生效配置，
  apply 后无需重启。
- `[ntp]`：`enabled`（默认 `true`）与 `servers`（默认
  `["ntp.aliyun.com","ntp.tencent.com","cn.pool.ntp.org","time.cloudflare.com"]`，
  最多 8 个，启用时至少 1 个；合法主机名/IPv4/IPv6 字面量，不接受端口、空格、
  选项或命令字符，不允许重复（大小写不敏感）；IPv6 直接写 `2001:db8::1`/`::1`。
  全部由数字和点组成的条目（含无点 `"123"`、`"1.2.3"`）必须是合法 IPv4，否则
  拒绝；`123abc`、`123.example.com` 是合法主机名；超过 8 个只报一条数量错误并
  跳过逐项/重复校验。默认列表兼顾国内可达（阿里/腾讯 DNS）、国内公共池
  `cn.pool.ntp.org` 与国际 anycast `time.cloudflare.com`；企业内网应改为可信
  内网 NTP 服务器。旧配置/导出缺 `[ntp]` 时使用默认值。经典 NTP 无客户端认证，
  只使用可信 NTP 源，必要时限制 UDP 123 出向；详见 §2.7。

### 2.2 WebUI 配置：保存生效与导入导出

管理员登录 WebUI 后在“设置”页（`/settings`，仅 `effective_role=admin` 可访问）
操作（后端 API 为 `/api/v1/settings*`）。设置页共 6 个标签页：配置编辑、时间同步、
导入导出、用户、审计日志、API 令牌。修改配置后点击顶栏「保存」即生效，需要重启的
项保存后自动重启。

1. **编辑与暂存**：按“采集与传感器 / 抓包提取 / 数据存储 / syslog 外发 /
   GeoIP / 行为检测 / 协议异常 / AI 研判 / 规则调度 / 认证安全”分组修改可编辑字段（行为检测分组含
   27 个字段，默认关闭，见 §2.8；协议异常分组含 7 个字段，默认仅启用应用层
   （decode/stream 默认关闭），见 §2.11；AI 研判分组含 5 个普通字段与独立的
   AI API 密钥三态只写控件，默认关闭，见 §2.12；
   NTP 字段为 `ntp_enabled`/`ntp_servers`，位于
   设置页“时间同步”标签页，可查看主机状态并显式下发，见 §2.7）；修改即时加入
   仅浏览器内存的待保存队列（不持久化、不立即发写请求），
   顶栏「保存」按钮与保存队列面板展示待保存/失败/阻塞计数与阶段进度。点击顶栏
   「保存」后统一执行：配置阶段先 `PATCH /settings`（只写 `settings_desired`），
   再自动 `POST /settings/apply` 生成文件并生效。危险操作（服务重启/重载、NTP
   显式下发/重新同步、导入、重新生成）在加入队列时确认，保存时不再二次确认。
2. **apply（顶栏保存后自动执行）**：生成运行时文件并生效
   （`POST /settings/apply`，由保存管线自动调用）。响应 `applied_runtime` 列出
   已热生效的字段（`syslog.*`、部分 `pcap.*`：`retention_days`/`max_bytes`/
   `ring_budget_bytes`/`disk_high_watermark`/`per_flow_max_bytes`/
   `extract_before_sec`/`extract_after_sec`、发生变化的 `ai.*`，以及相对上次生效/基线发生变化的
   `ntp.enabled`/`ntp.servers`），`needs_restart` 中的字段需重启 `sentinel serve`
   （`pcap.mode`、`pcap.ring_file_bytes`、`pcap.ring_max_files`、`pcap.ring_dir`、
   `pcap.flows_dir`、`rules.sources`（含规则源访问密钥）、全部 `behavior.*` 27 个
   键、全部 `anomaly.*` 7 个键等；旧 `pcap.enabled`/
   `pcap_full_capture_ring` 仅在其改变有效 mode 时以 `pcap.mode` 报告，无实际变化的
   旧字段不触发重启）。NTP 配置变化会先经 `sentinel-control` helper 下发主机，失败
   则本次 apply 失败（`503 host_control_failed`）、保留当前生效配置（内部记录一条
   `rejected` 行，无对外版本 API）；若主机下发成功但随后 SQLite 提交失败，会补偿
   回滚主机 NTP 配置（见 §2.7）；未变化不触碰主机。NTP 不需要重启 `sentinel serve`。
   生成的 `retention-policy.json` 会带有效 `mode`、`effective_ring_dir`、
   `ring_cleanup_enabled` 与 ring 预算字段；`suricata.yaml` 按有效模式渲染。响应
   列出生成文件哈希与 `drift`/`drift_files`；设置页摘要卡只显示「生成文件状态」
   （drift）与「需要重启才能生效」，保存成功后由顶栏保存面板显示成功提示，页面
   不展示热生效键/生成文件列表或差异面板（`applied_runtime` 与生成文件哈希在
   apply/import 接口响应中返回；审计日志仅记录操作与结果，不记录这些明细）；若
   磁盘文件与内部应用记录不一致（drift），页面提供 `regenerate=true`
   （「重新生成配置文件」）修复（确认后作为整份替换入队，点击顶栏保存执行）。
   后端内部保留 `config_versions` 应用快照与递增序号（供 `serve` 重启恢复、备份、
   CLI 与 drift 校验使用），但设置页不再提供版本历史、差异查看或回滚界面，API 也
   不再暴露 `/api/v1/settings/versions*` 与 `/api/v1/settings/rollback`。
3. **导入/导出**：`GET /settings/export` 导出当前生效配置的脱敏 TOML（`***`，
   响应不再含 `version` 字段）为只读即时操作；界面展示经清洗，复制/下载保留原始
   上游地址（仅密钥脱敏）的既有语义不变，导出文件名不带版本号。已配置的
   `storage.clickhouse.password`、`ai.api_key` 与规则源访问密钥导出为 `***`
   （导入时 `***` 保持、空串清除），不导出明文。导入校验通过并
   确认后作为整份替换项入队（替换暂存
   字段），点击顶栏保存后执行 `POST /settings/import` 并自动 apply（需要重启时自动
   重启）；TOML 上限 256 KiB、secrets 上限 128 项。secrets 行使用 `名称=值`，支持
   按中文别名模板带入并还原为原始键名（原始键亦可），密钥只保存在内存中，不写
   页面存储、内部应用快照或审计。导入/导出包含 `[ntp]`；旧配置或旧导出缺 `[ntp]`
   时使用默认值，若默认值与当前基线不同会在保存应用时触发主机下发。
4. **syslog 测试**：点击后加入待保存队列（动作项），点击顶栏保存后在配置后动作
   阶段执行 `POST /settings/syslog/test`，用执行时生效的配置发送测试报文；
   未启用返回 409，收集端失败返回 503。服务重启/规则重载/NTP 显式下发/重新同步
   同样确认后入队、保存时按阶段执行；用户/令牌/审计面板保持即时写。

bootstrap 键（`paths.*`、`server.bind`、`server.web_root`、
`storage.sqlite.path`、`suricata.*`、`doctor` 等）不能通过 settings 修改，必须在
配置文件中改并重启服务。生成文件位于 `<paths.run_dir>/suricata.yaml`、
`<paths.data_dir>/generated/{rules-include.yaml,retention-policy.json,syslog.json}`、
`<paths.data_dir>/generated/sentinel.toml`（脱敏），不要手工编辑。每次 apply 会
写审计（`settings.update/apply/export/import/syslog_test`），不记录 secret 值；
NTP 主机控制另写 `system.ntp_apply`/`system.ntp_resync`（见 §2.7）。

### 2.3 CLI 规则、资产与 GeoIP

规则：

```sh
sudo sentinel --config /etc/sentinel/sentinel.toml rules list-sources
sudo sentinel --config /etc/sentinel/sentinel.toml rules status
sudo sentinel --config /etc/sentinel/sentinel.toml rules update --check   # 只读预检
sudo sentinel --config /etc/sentinel/sentinel.toml rules update
sudo sentinel --config /etc/sentinel/sentinel.toml rules update --force   # 上游合法大幅缩水
sudo sentinel --config /etc/sentinel/sentinel.toml rules rollback
```

更新会下载源、用 `suricata -T` 校验候选、原子切换 `current` 并触发 Suricata
reload/stats 校验；失败或条数低于 `rules.min_rules_ratio` 时自动回滚且不发布
坏规则。从引入规则级去重之前的版本升级时，旧 manifest 的 `rules_total` 含
未去重的重复规则，首次更新后的去重候选可能低于 0.5 而被比例检查拒绝，此时
用一次 `rules update --force` 完成迁移。下载源（`rules` 与 `tar.gz` 内 `.rules`）
逐行宽松解析：单条畸形行跳过并
在日志 warning 计数（错误文本脱敏），有效规则保留，规则 header 含非 ASCII 视为
畸形行跳过；本地 `rules.overrides_dir` 的 `*.rules` 仍严格解析；空 payload 或
全部行畸形仍按“空/无规则”失败回退 last good。下载使用连接超时 30 秒 + 读取/
空闲超时 180 秒（每次成功读取后重置），不设单请求总超时；仅瞬时的发送/读取
网络错误（超时、非 TLS 的 connect/DNS 错误、明确的 body 流中断）在同一次 fetch
内重试 3 次（退避 2s/5s/10s），TLS 证书/rustls 握手错误、Builder/非法 header、
HTTP 非 2xx 状态不重试；body 中途失败重试是整份重下，不是断点续传。错误文案
保留 `download failed:` 前缀并区分超时/连接/响应体。`serve` 调度循环等待期间每
30 秒复查 `status.json`，手动更新失败写入的 `next_retry` 只在早于 daily slot
时提前触发，更晚的 retry 不推迟 daily slot。每轮更新预算
`max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`（默认 8 小时；
206 MiB URLhaus 约 15.5 KiB/s 链路约需 3.8 小时）、
`rules.check_timeout_ms` 默认 900000（上限 3600000）；真实大源下载受慢链路/429
影响，`max_failed_rules` 默认 0 时含被 `suricata -T` 拒绝的规则会整轮失败（可调），
详见 `KNOWN_ISSUES.md` 与 `deploy/rules/README.md`。`--check` 不写任何文件或数据库。

`tar.gz` 规则源附带的 Suricata `dataset` 数据文件随规则集落盘：解包时读取
`.lst` 与 `.txt` 成员（原样保存字节，不做 base64 校验），保留归档内相对路径并
剥离一层前置 `rules/` 目录（`pawpatrules` 的 `rules/*.lst` → `*.lst`、
`offseq/mirage` 的 `rules/datasets/*.lst` → `datasets/*.lst`、`ipfire/dbl` 的
归档成员在根、无 `rules/` 前缀，`datasets/*.txt` 保持不变）；只剥一层
（`rules/rules/x.lst` → `rules/x.lst`）。路径安全校验与规则成员相同（绝对路径、
`..`、符号链接/硬链接/FIFO 等非普通文件、非 UTF-8 组件拒绝），并拒绝任何路径
组件命中 `sentinel.rules`/`manifest.json`/`rules.jsonl` 及同归档/聚合结果内的
父子路径冲突（如 `a.lst` 与 `a.lst/x.lst`）。单成员 64 MiB、单归档数据文件
总量 128 MiB、跨源聚合总量 256 MiB（超限本轮失败），聚合峰值内存约 2 倍，
比较当前版本 aux 时还会把旧数据文件读入内存；被拒候选（含聚合超限）仍保留
`last_download` 缓存，`last_good`/`current` 不变；
同归档重复路径先出现保留并计数，内容不同记 warning（总大小保守计入）。多个源
同路径/父子冲突时按 `rules.sources` 配置顺序保留先出现者，同内容去重，内容不同
记 warning（日志限流并汇总统计）。数据文件写入 `staging/run-*/`（与
`candidate.rules` 同目录，供 `suricata -T` 相对规则文件目录解析）和
`versions/<version>/`（与 `sentinel.rules` 同级，`current/<path>`、
`current/datasets/...` 供运行时按 `default-rule-path` 解析）；版本写入中途失败会
删除本次新建目录；回滚/裁剪沿用整版本目录，约占用额外磁盘（如 `ipfire/dbl`
约 27 MB/版本，5 版本约 135 MB），旧版本无数据文件仍合法。`--check` 不写任何
文件，规则不变但数据文件有增删改时 message 附 `data files +A -R ~C` 计数。本地
`overrides_dir` 不支持 `.lst` 数据文件，数据文件仅来自规则归档。

`rules.reload_timeout_ms`（默认 180000 ms，上限 3600000 ms）是一次 reload 周期的
总预算，覆盖 reload 命令等待与 `rules.reload_settle_ms`（默认 5000 ms）内的
`ruleset-stats` 轮询；stats 匹配后的 `ruleset-failed-rules` 读取共用 settle 剩余
时间，也受总预算截断。旧行为是 180 秒单命令超时加之后 `reload_settle_ms` 的
settle 窗口；普通快 reload 行为不变，贴近 180 秒的 reload 或显式调大
`reload_settle_ms` 的旧配置会稍严格（settle 受总预算剩余截断）。
`rules.check_timeout_ms`（管 `suricata -T`）与 `rules.reload_timeout_ms` 相互独立、
分别调参；合并后数十万条的大规则集可把 `reload_timeout_ms` 调到 1800000~2400000。
手动回滚 `sentinel rules rollback`（`run_rollback`）预算 =
`max(15 分钟, 2×reload_timeout_ms + 2 分钟)`（默认 15 分钟）；规则更新
（`run_update`，含更新失败时的自动回滚 `rollback_to`）预算 =
`max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`（默认 8 小时；
下载无单请求总超时，慢链路大文件可完成，多个源共享该预算）。手动重载 API
的 command socket 路径用 `reload_timeout_ms` 作整体超时；socket 不可用时的 helper
回退仍用 180 秒 `COMMAND_TIMEOUT`。
规则源 `auth_key` 在 URL 带 `{auth_key}`
占位符时只在请求时于内存展开（模板保留在展示与持久化 URL 中），无占位符的旧
用法仍作为 `Auth-Key` 请求头发送（仅同 origin）；key 不出现在日志、状态文件、
manifest、ClickHouse、生成 TOML 或导出中。占位符模式下 key 须为路径安全字符
（ASCII 字母数字与 `-._~`）。带占位符但未配置 key 的源在更新时跳过，状态
`needs_auth_key`（不计失败、不告警、不用 last good 回退）；配置 key 并 apply 后
需重启 `sentinel serve` 生效。

资产：

```sh
sudo sentinel --config /etc/sentinel/sentinel.toml asset list
sudo sentinel --config /etc/sentinel/sentinel.toml asset add \
    --name db-01 --type host --group core --owner dba --criticality high \
    --tag production --cidr 10.0.0.5/32
sudo sentinel --config /etc/sentinel/sentinel.toml asset net-add db-01 10.0.0.0/24 --note vlan10
sudo sentinel --config /etc/sentinel/sentinel.toml asset net-remove <network-id>
sudo sentinel --config /etc/sentinel/sentinel.toml asset remove db-01
```

`--type` 取 `host|network|service|application|other`；`--criticality` 取
`low|medium|high|critical`。告警入库时按当前资产表/网段富化 `src_asset`/
`dst_asset`/`asset_group`/`criticality`。资产也通过 WebUI `/assets` 管理。

GeoIP：

```sh
sudo sentinel --config /etc/sentinel/sentinel.toml geoip show
sudo sentinel --config /etc/sentinel/sentinel.toml geoip reload
```

把 `.mmdb` 放入 `geoip.dir`（默认 `/var/lib/sentinel/geoip`）后执行 `geoip reload`
（或重启 `serve`）。数据库过期超过 `geoip.warning_days`（默认 45 天）会告警。
`sentinel serve` 在绑定监听前加载一次单个共享 `GeoIpStore`，供事件富化、行为检测与
被动资产画像 API 共用（不再各自加载）；`geoip reload` 与 15 秒文件变化检测仍对共享库
生效。GeoIP 目录较大时启动会稍慢。城市名来自本地城市库，只在主机画像查询响应中返回，
告警表只保存国家/ASN/组织，不保存城市。

### 2.4 签名中文映射与标签维护

WebUI 的中文显示分两层，未命中都回退英文/原始值，不隐藏原始字段：

- **A 层（分类与界面字典）**：Suricata `alert.category` 由 `sentinel-eve` 的分类中文表
  （`CATEGORY_ZH`，覆盖内置 `classification.config` 类别与常见 ET classtype）按归一化
  键（ASCII 小写，`-`/`_` 与连续空白折叠为单个空格）查表，告警 API 返回
  `category_zh`；动作（`allowed/blocked/rejected/dropped`）、规则方向
  （`to_server/to_client/->/<>/both`）、资产关键级别（`low/medium/high/critical`）与
  MITRE 战术/技术 ID 由 WebUI 前端字典显示中文。字典未收录的分类或枚举保留英文/原始
  值。分类表随代码发布，当前没有在线编辑入口，新增分类需更新代码。
- **B 层（告警签名中文映射）**：SQLite 表 `signature_labels` 按
  `(signature_id, signature)` 双键把签名原文映射为中文标签，告警 API 返回
  `signature_zh`；精确行未命中时后端再按固定句式模板翻译常见规则源签名（见下），
  仍未命中（含字段为 `null`）时前端回退显示英文（并标注类别/来源）。英文原文展示前
  按去痕规范清洗上游品牌名，抽屉“原始数据” JSON 与“原始告警记录” `<pre>` 展示前也
  去痕（保留换行/缩进）；API/导出字段保留原始 `signature` 文本。
- 协议名（`proto`/`app_proto`，如 TCP/UDP/HTTP/TLS）、域名/URL、CVE、原始签名文本、
  IP/端口等始终保留原值；中文字段只新增展示文本，不替换原始字段，也不改变既有
  OpenAPI 字段语义。

#### 表结构与命中规则

SQLite migration 0005（`crates/sentinel/migrations/sqlite/0005_signature_labels.sql`；
当前迁移为 SQLite 0001–0010，共 21 张业务表，含 0008 的 `behavior_cooldowns`/
`behavior_seen`、0009 的 `watchlist_groups`/`watchlist_targets` 与 0010 的
`alert_ai_messages`）新增：

- `signature_labels(id, signature_id, signature, label_zh, source, created_at,
  updated_at)`，`UNIQUE(signature_id, signature)`；`source` 取 `seed`（内嵌种子）、
  `manual`（手工改库）或 `import`（`labels import --file`）。
- `signature_label_meta(key, value, updated_at)`：标记表；`seed_imported` 保存已导入
  的种子版本号（当前 `SEED_VERSION=2`，旧库可能是 `1` 或缺失）。

命中要求 **SID 与签名原文完全一致**：同一 SID 在不同规则版本可能对应不同原文，只按
SID 匹配会把译文套到错误规则上，因此任一不匹配都按未命中回退英文。

#### 种子文件与 TSV 格式

仓库种子 `deploy/labels/signature_zh.tsv` 编译时内嵌进二进制（`include_str!`，实现见
`crates/sentinel/src/labels.rs`），当前 73 条（SENTINEL 3、E2E 5、ET 65），用于
开发/验收，生产也可直接使用。文件为 UTF-8、制表符分隔三列：

```text
# 注释行与空行忽略
signature_id<TAB>signature<TAB>label_zh
```

- `signature_id`：告警 SID，非负整数且不超过 `u32::MAX`（告警字段类型上限）。
- `signature`：与 Suricata 告警 `signature` 原文完全一致（字段首尾空白会被去掉）。
- `label_zh`：非空中文标签；`signature` 与 `label_zh` 拒绝 NUL 及其他控制字符。
- 每行必须恰好三列，`#` 开头行与空行忽略；错误信息带 1-based 行号。
- 导入文件上限为 **4 MiB、10000 行**，超限会被拒绝且不写入任何行。
- 规则更新后新增的签名先尝试固定句式模板，仍未命中时回退英文；按需补充 TSV 后
  提升 `SEED_VERSION` 或重新导入即可。

#### 固定句式模板翻译

除精确映射行外，后端在查询时（`SignatureLabels::signature_zh`）对以下固定句式的
签名按内置正则模板生成中文标签，无需在 `signature_labels` 建行；精确表行优先于
模板，人工/导入的覆盖行可以压过模板。模板输出不包含上游品牌名：

- 恶意软件情报源（`botnet C2 traffic` / `payload delivery` / `credit card skimming`，
  `ip:port` / `domain` / `url`，家族可缺省，`Unknown malware` 显示为“未知恶意软件”）：
  `恶意软件情报：<家族> <类型>（<ioc>，置信度 <N>%）`；
- SSLBL 证书签名（括号后缀 `C&C` / `MITM` / `malware distribution` 分别译为
  `命令与控制` / `中间人攻击` / `恶意软件分发`，纯家族名原样保留）：
  `恶意 SSL 证书：<内容>`；
- URLhaus 下载链接：`已知恶意软件下载链接（编号 <id>）`；
- Feodo C2（仅 `online`/`offline` 状态，分别译为 `在线`/`离线`）：
  `恶意软件情报：C2 服务器 <ip>（<状态>，<malware>）`；
- IPsum 固定消息：`IP 情报：已知扫描或滥用主机`。

未匹配模板的签名继续返回 `null`，前端回退英文原文。检测规则、规则解析与规则源内容
不因模板而改变。

#### 首次启动、升级与热生效

打开并迁移 SQLite 时（`serve` 启动、`sentinel migrate` 或多数 CLI 子命令），
`SqliteStore::migrate()` 后调用 `labels::ensure_seed_imported()`：

- `signature_label_meta.seed_imported` 等于当前 `SEED_VERSION`：跳过，不重导；因此
  操作员 `labels clear` 后重启不会回灌种子（同一版本内）。
- 标记缺失或等于旧版本（例如已部署库的 `seed_imported=1`）：在一个事务里导入当前
  内嵌种子（`source=seed`）并写入 `SEED_VERSION`：缺失键插入，已存在且
  `source='seed'` 的键刷新 `label_zh`；`source='manual'`/`source='import'` 的行绝不
  被覆盖，表中其它行保留。从 0004 升级到 0005 时表为空，也走同一流程。

`serve` 启动时加载整表到内存 `ArcSwap`，随后每 **15 秒**重读全表并在内容变化时替换，
因此改表、删行或 `clear` 后最多 15 秒生效，无需重启；读取失败会保留旧映射并在日志
记录 `cannot reload signature_labels`。`rules update`/`rules rollback` 不触碰
`signature_labels` 表（规则版本切换不会清空已有译文，也不会改写模板）。

#### 如何新增标签

- 新增固定句式规则源签名：在 `crates/sentinel/src/labels.rs` 的 `translate_signature`
  增加模板与单元测试（保持无上游品牌名），随代码发布。
- 补充种子映射：在 `deploy/labels/signature_zh.tsv` 增加/修改行，并把 `labels.rs`
  的 `SEED_VERSION` 加一；已部署库下次启动/迁移会自动导入新种子而不覆盖人工/导入行。
- 维护注意：只要种子的增删改导致 TSV 变化，必须递增 `SEED_VERSION`，否则已部署库
  不会重新导入；版本化导入只插入新键和刷新 `source='seed'` 行，**不会删除**库内旧
  `seed` 行（从 TSV 删除某行后旧行仍留在库里），需要时用
  `sentinel labels clear --source seed` 后重新导入，或用 `sqlite3` 手工删除。
- 线上临时补充：用上方 `sentinel labels import --file ...` 或直接改 SQLite 并设
  `source='manual'`；无需重启，≤15 秒生效。

#### CLI 维护命令

```sh
# 导入内嵌种子（source=seed）；已有 (signature_id, signature) 保留不覆盖
sudo sentinel --config /etc/sentinel/sentinel.toml labels import

# 导入外部 TSV（source=import）；默认跳过已存在的键，--overwrite 才更新
sudo sentinel --config /etc/sentinel/sentinel.toml labels import --file /tmp/labels.tsv
sudo sentinel --config /etc/sentinel/sentinel.toml labels import --file /tmp/labels.tsv --overwrite

# 查看全部映射（表格或 JSON 字段 id/signature_id/signature/label_zh/source/时间）
sudo sentinel --config /etc/sentinel/sentinel.toml labels list
sudo sentinel --config /etc/sentinel/sentinel.toml labels list --json

# 只清某一来源，或清空全表（无 --source）
sudo sentinel --config /etc/sentinel/sentinel.toml labels clear --source import
sudo sentinel --config /etc/sentinel/sentinel.toml labels clear
```

- `import` 在一个事务内写入；先完整解析校验，解析失败不写任何行。无 `--overwrite` 时
  仅插入缺失键（输出 `(N rows written)` 为实际写入行数）；`--overwrite` 会更新已有键的
  `label_zh`、`source` 与 `updated_at`。未给 `--file` 时使用内嵌种子且 `source=seed`，
  给 `--file` 时为 `source=import`。
- `clear --source seed|manual|import` 只删除该来源的行；不带 `--source` 清空全表。
  **清空不可恢复且不会自动备份人工翻译**：执行前先备份 SQLite（停写后用
  `sentinel backup create`，或在线用 `sqlite3 <db> ".backup <path>"`）。清空后可用
  `sentinel labels import` 重新导入内嵌种子恢复默认映射；`seed_imported` 等于当前
  `SEED_VERSION` 时阻止重启自动回灌，不阻止显式 `import`；版本升级会再次导入新种子，
  但仍不覆盖 `manual`/`import` 行。
- 也可在停写窗口用 `sqlite3` 直接 `INSERT`/`UPDATE` 并设 `source='manual'`（注意
  `updated_at`），同样在 ≤15 秒内被 `serve` 热加载。CLI 与 `serve` 应使用同一配置文件
  与同一个 SQLite 路径，否则改的是另一个库。

### 2.5 采集配置渲染

采集配置由 Sentinel 从 `Config` 渲染，不要手改输出文件：

```sh
sudo sentinel --config /etc/sentinel/sentinel.toml capture render
# 默认写到 <paths.run_dir>/suricata.yaml；可用 --out/--engine/... 覆盖
```

- **AF_PACKET ring**：AF_PACKET 模板（`capture.mode = auto`/`af-packet`）的
  `af-packet` 段显式设置 `ring-size: 16384`、`block-size: 1048576`、
  `buffer-size: 33554432`。`buffer-size` 只是 SO_RCVBUF，**不是** mmap ring；
  ring 由 `ring-size`（每线程包数）与 `block-size` 决定。未设置 `ring-size` 时
  Suricata 按 `max-pending-packets * 2 / threads` 推导，默认
  `max-pending-packets=1024`、8 线程只有 256 包/线程，仅够一个 1 MiB 块，持续流量
  下会丢包（44.160 实测约 3.5% 内核丢包）；`ring-size: 16384` 约 26 MiB/worker，
  实测丢包降为 0。部署或升级模板后需重新 `capture render` 并重启 Suricata，用
  `suricata --dump-config -c /run/sentinel/suricata.yaml |
  grep '^af-packet\.0\.ring-size'` 核对（期望
  `af-packet.0.ring-size = 16384`；配置路径不同时按实际路径传）。AF_XDP 模板
  没有该段。
- **Suricata 启动超时**：`deploy/systemd/suricata.service.d/sentinel.conf` 设
  `TimeoutStartSec=1800`。合并后 ~53.7 万条规则冷启动实测 877 秒，systemd 默认
  超时或 300 秒的 drop-in 会在启动中途杀掉 Suricata，导致启动失败与采集中断；
  修改 drop-in 后执行 `systemctl daemon-reload`。
- **告警载荷与流元数据采集**：两个模板与 `replay.yaml` 的 `alert` 输出新增
  `payload: yes`、`payload-printable: yes`、`payload-length: yes`、
  `payload-buffer-size: 4kb`，并在 `metadata` 下同时保留 `rule.metadata: yes` 与
  `flow: true`。Suricata 8 实际把 `payload`（Base64）、`payload_printable`（有损
  可读文本）与 `payload_length` 写在 alert 记录顶层；4KB buffer 实测单报文最多输出
  4095 字节，`payload_length` 是截断后的输出长度。`payload` 只是触发规则的单报文
  载荷（不是整条会话），随 `alerts.raw` 入库并随 `alerts` 保留 180 天，Base64 内容
  不做解码/脱敏，启用后需关注 `alerts.raw` 存储增长。部署/升级后需重新执行
  `sudo sentinel --config /etc/sentinel/sentinel.toml capture render` 并重启
  Suricata 才对新告警生效；旧告警不会补采 payload/flow 对象。售后可用
  `suricata -T -c <渲染后的 yaml>` 校验配置（在临时目录验证，不影响运行中服务）。
  `metadata.flow: true` 在 Suricata 8.0.9 上被接受，但实测 alert 的顶层 `flow` 对象
  无论该开关与否都会输出（含 `pkts_toserver`/`pkts_toclient`/`bytes_toserver`/
  `bytes_toclient`/`start` 与流端点，无 `state`/`end`）；保留该开关以对齐配置意图。

### 2.5 告警抑制（syslog 外发过滤）

抑制规则存放在 SQLite `suppressions`（迁移 `0007_suppressions_window.sql`），只作用于
后端 syslog 外发过滤，不改变 ClickHouse 告警入库，也不影响列表/驾驶舱/SSE；告警
列表不会标记“已抑制”。`serve` 启动加载规则并每 15 秒刷新，加载时无效的
`match_value`/时间窗行会被安全跳过，不会阻止服务启动；被抑制的告警不入 syslog
队列也不计 `syslog_dropped`。

**另有内置不可配置的自身告警过滤**（`crates/sentinel/src/self_alerts.rs`）：
在 consumer、ClickHouse writer（含 behavior/spool replay）与 `sentinel pcap replay`
的 Sink 中，源 IP 为本机接口地址（启动时由 `getifaddrs` 枚举，含 loopback/链路本地，
并加入 `server.bind` 的明确单播 IP；枚举失败时 warn 并回退 loopback + bind IP）且
EVE `direction` 不为显式 `to_server` 的告警会在入库/转发/告警指标计数前丢弃
（`events_total`/`eve_events` 仍按解析事件计入）；方向字段缺失的本机源协议异常/行为
告警也丢弃。本机主动外连 `to_server` 告警与所有外部源（含发往
本机的入站攻击）保留。该规则无配置键/环境变量/API/UI，过滤后的告警不写 ClickHouse、
不入 syslog、不计告警指标；历史已入库告警不删除；与上面的 SQLite `suppressions`
相互独立，`suppressions` 仍只影响 syslog。

- **匹配类型（9 种）**：原有 `category`、`tag`、`mitre_tactic`、`signature` 行为
  不变；新增 `src_ip`/`dst_ip`（匹配告警源/目标 IP，IPv4-mapped IPv6 折叠为
  IPv4、IPv6 压缩小写）；`cidr`（告警源 IP **或**目标 IP 落入网段即命中，主机位
  自动掩掉，接受裸 IP 按 `/32` 或 `/128`）；`port`（仅匹配告警目标端口
  `dest_port`，`0..65535`，`0` 为 ingest 缺失端口的默认值）；`domain`（精确匹配
  告警原始记录中的 `dns.queries[].rrname` / 旧形状 `dns.rrname` / `tls.sni` /
  `http.hostname`，trim、大小写不敏感、去掉一个末尾点；不支持通配符/子域匹配，
  无这些字段的告警不命中；IDN 需用 punycode）。
- **生效时间窗**：请求/响应字段为 `weekdays`（1=周一…7=周日，去重排序；省略、
  `null` 或 `[]` 表示每天，响应固定返回 `[1,2,3,4,5,6,7]`）、`start_time`/
  `end_time`（`HH:MM`，必须成对或都省略；`start_time == end_time` 400；区间为
  `start <= 本地分钟 < end`；`start_time > end_time` 表示跨午夜，跨午夜的后半夜
  星期归属按**窗口开始日**计算）。DB 存 `weekday_mask`（bit0=Mon…bit6=Sun，默认
  127）与 `start_minute`/`end_minute`（0..1439，NULL 表示全天）。
- **时区口径**：时间窗按配置 `rules.timezone` 解释（默认 **UTC**，不是服务器
  本地时区；无效时区名回退 UTC 并记 warn），告警 `ts` 先转该时区再取本地星期/
  分钟。`expires_at` 仍按 UTC 判断，过期规则不匹配。前端表单使用浏览器本地时间
  输入过期时间并转换为 UTC 提交，时间窗输入按上述配置时区提示。
- **唯一性与兼容**：保留 `UNIQUE(match_type, match_value)`（值为规范化后的文本）；
  同一类型+规范化值重复返回 409，要改时间窗需先删除旧规则。旧请求省略新字段仍
  可用，旧行升级后默认每天/全天。字段校验失败统一 400 带 `field`
  （`match_type`/`match_value`/`weekdays`/`start_time`/`end_time`/`expires_at`）。
- **权限与审计**：`GET` 对所有已认证角色开放，创建/删除需要 `analyst` 或 `admin`，
  cookie 写请求仍需 CSRF；审计写 `suppression.create`/`suppression.delete`（`details`
  含 match_type/match_value/weekdays/start_time/end_time/timezone/has_expiry，不含
  秘密）。列表按 `(created_at, id)` keyset 分页，WebUI 抽屉只取最近 50 条；时间窗
  只影响外发过滤，告警列表不显示 suppressed 标记。

### 2.6 PCAP 模式、预算校验与留存分级

- **模式语义**：`[pcap].mode`：
  - `alerts`（默认）：Suricata `pcap-log` 带 `conditional: alerts`，只保留告警触发
    流的 ring；提取器按告警从 ring 提取 `flows_dir/YYYY/MM/DD/<flow_id>.pcap.zst`，
    flows 留存照旧运行；ring 本身由 Suricata `max-files` 轮转，Sentinel 不做 ring
    目录清理。
  - `all`：渲染去掉 `conditional: alerts`，全流量写入 ring；提取/下载/flows 留存
    不变，另由 60s 留存周期按 `retention_days`、`ring_budget_bytes` 与
    `disk_high_watermark` 清理 `ring_dir` 中最旧 `*.pcap`。每个 worker 最新的文件
    （`sentinel-alert-<worker>-<ts>.pcap` 命名）与 120 秒内修改过的文件受保护，不
    会被删除；ring 文件不进 `pcap` 表，清理只删文件不删索引行。ring 清理失败只
    记日志/计数，不影响 flows 留存。
  - `off`：渲染不含 `pcap-log` 输出块；`sentinel serve` 不启动 PCAP 提取与留存
    任务（不会清理 flows/ring）。`pcap.enabled`/`pcap.full_capture_ring` 仅作旧
    配置兼容映射，显式 `mode` 优先。
- **预算校验**（`config check` 与 settings PATCH 400 带 field）：`ring_file_bytes`
  ≥ 4194304（Suricata 8 `pcap-log.limit` 最小 4 MiB）、`ring_max_files` > 0、
  `ring_budget_bytes` > 0，且 `ring_file_bytes * ring_max_files <= ring_budget_bytes`；
  `per_flow_max_bytes > 0` 且 `<= max_bytes`；`retention_days` 1..36500；
  `disk_high_watermark` 在 (0, 1]；`extract_before_sec`/`extract_after_sec`
  ≤ 86400。默认 `ring_file_bytes=128 MiB`、`ring_max_files=32`、
  `ring_budget_bytes=8 GiB`；校验只比较 `ring_file_bytes * ring_max_files`，不乘
  worker 数。代码默认 `capture.threads=2`（`128 MiB × 32 × 2 = 8 GiB`），8 核部署
  推荐 `capture.threads=4` + `ring_max_files=16`（`128 MiB × 16 × 4 = 8 GiB`）。
- **模式冲突/校验补充**：`pcap.ring_dir` 不能是文件系统根 `/`、不能等于解析后的
  `pcap.flows_dir`（启动校验与清理前双重保护）；旧字段同时设置时 `enabled=false`
  优先于 `full_capture_ring=true`（映射 off）。同一 PATCH 同时传显式 `pcap_mode`
  与冲突的 `pcap_enabled`/`pcap_full_capture_ring` 返回 400 `field=pcap_mode`（不
  静默忽略）；TOML 中显式 `mode` 始终优先于旧字段（已文档化并由测试覆盖）。旧
  字段无实际有效 mode 变化时不会写入 `mode`，也不会触发 `needs_restart`。
- **可观测性**：`GET /api/v1/sensor` 新增必返 `pcap_policy`：报告**运行中**任务的
  实际 `mode`、`ring_cleanup_enabled`、启动时固定并热更新的目录/预算/留存策略
  （`flows_dir`/`ring_dir` 为运行中路径，flows/ring 占用来自该运行中目录），并
  额外返回 `configured_mode` 与 `restart_required`（mode/目录/ring 文件参数与已
  applied 配置不一致时为 true，需重启 `sentinel serve`）；即使 `pcap=null` 也会
  返回。目录占用扫描有 5 秒短 TTL 缓存，避免轮询反复遍历大目录。`pcap` 计数器
  新增 `retention_ring_deleted_files`/`retention_ring_deleted_bytes`；
  `/api/v1/sensor` 的 `disks` 采样同时包含 `paths.data_dir`、`pcap.flows_dir` 与
  解析后的 ring 目录（同文件系统去重）。`GET /api/v1/settings` 与 PATCH 暴露
  `pcap_mode`、`pcap_ring_file_bytes`、`pcap_ring_max_files`、
  `pcap_ring_budget_bytes`，旧 `pcap_enabled`/`pcap_full_capture_ring` 保留并由
  后端同步。
- **未验证边界**：真实 SPAN 环境不可用；全量 ring 在真实线速下的磁盘写放大、
  丢包/性能影响未验证，相关风险见 `KNOWN_ISSUES.md`。

### 2.7 NTP 时间同步配置与主机下发

- **配置键与校验**：`[ntp].enabled`（默认 `true`）与 `[ntp].servers`（默认 4 个：
  `ntp.aliyun.com`、`ntp.tencent.com`、`cn.pool.ntp.org`、`time.cloudflare.com`）
  可在配置文件、设置页 PATCH（`ntp_enabled`/`ntp_servers`）与导入 TOML 中修改。
  `servers` 最多 8 个，启用时至少 1 个；每项必须是合法主机名、IPv4 或
  IPv6 字面量（IPv6 直接写 `2001:db8::1`/`::1`，不支持方括号、区域 ID、端口），
  不允许空格、控制字符、选项前缀/命令字符（如 `-`、`;`、`/`、`_` 等），不区分
  大小写去重。**全部由数字和点组成的字符串（含无点 `"123"`）必须是合法 IPv4**：
  `123`、`123.`、`1.2.3` 会被拒绝，带字母的 `123abc`、`123.example.com` 按合法
  主机名接受；`enabled=false` 时仍校验已列出的服务器，但允许空列表。超过 8 个时
  只报一条 `ntp.servers: too many servers (max 8)` 并短路逐项/重复校验，避免错误
  放大。默认值兼顾国内可达、国内公共池与国际 anycast 冗余；企业内网应改为可信
  内网 NTP 服务器。配置校验失败在 settings PATCH 返回 400 且 `field=ntp_servers`
  （前端镜像同一校验规则）。
- **保存生效/apply/导入导出**：`GET /api/v1/settings` 与 PATCH 暴露
  `ntp_enabled`、`ntp_servers`；PATCH 不改主机。`POST /api/v1/settings/apply`
  仅在 NTP 配置相对上次生效配置（尚无生效记录时为启动基线）发生变化时调用
  helper 的 `apply-ntp` 下发主机，成功后把发生变化的 `ntp.enabled`/`ntp.servers`
  归入 `applied_runtime`（无需重启 `sentinel serve`）；未变化（包括首次安装后的
  普通 apply）不触碰主机 NTP。下发失败时本次 apply 返回 503
  `host_control_failed`，保留当前生效配置，在内部 `config_versions` 记录一条
  `rejected` 行（`status_message` 含脱敏原因；仅内部使用，无对外版本 API）并写
  `settings.apply` failure 审计，desired 回退到上一基线。settings apply 会等待并
  持有共享 NTP gate（与 `/api/v1/system/ntp/*` 互斥）直到 SQLite 提交/runtime
  commit 完成。**一致性补偿**：下发发生在内部新记录 SQLite 提交之前；若主机下发
  成功但随后本地提交失败，后端在仍持有 gate 时调用 helper 用上一生效 NTP 配置
  回滚主机，成功/失败会在内部 rejected 行的 `status_message` 追加
  `(host NTP rolled back)` / `(host NTP rollback failed)` 并记日志；API 返回 500
  `apply_failed`（保留当前生效配置）。仅当补偿本身失败时残留主机与当前生效配置
  不一致的窗口。若进程在主机 NTP 下发成功之后、SQLite 提交之前崩溃或被
  `POST /api/v1/system/restart` 重启，补偿不会执行（`system/restart` 不检查
  NTP gate，也没有自动对账），重启后主机 NTP 可能与当前生效配置不一致。
  `import` 走同一 apply 路径（失败时同样保留当前生效配置），NTP 变化同样下发新值；
  内部 `config_versions` 快照、导出与导入自动包含 `[ntp]`，缺失 `[ntp]` 的旧配置/
  导出使用默认值（向后兼容）。
- **失败后的恢复对齐**：helper 下发失败、补偿失败、进程崩溃或经 `system/restart`
  重启中断后，不要直接再次 `POST /api/v1/settings/apply`——`fail_apply` 已把
  desired 恢复到上一基线，因 NTP 无变化该调用不会触碰主机。统一按三步恢复：
  ① 用 `GET /api/v1/system/ntp/status` 核对主机状态，并查看
  `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
  `/etc/chrony/sources.d/sentinel.sources`；② 在设置页“时间同步”标签页把“下发
  配置到主机”确认加入队列并点击顶栏「保存」（执行 `POST /api/v1/system/ntp/apply`）
  强制把当前生效配置重新下发，使主机与当前生效配置对齐；③ 若要重试原先失败的
  目标配置，必须重新 PATCH/导入该配置后再保存并应用。
- **首次下发主机**：安装/卸载不写入也不改动主机 NTP 配置（不在 `install.sh` 中
  创建 drop-in 文件）。首次安装后要让配置中的默认 NTP 生效，有两种方式：在设置页
  “时间同步”标签页把“下发配置到主机”确认加入队列并点击顶栏「保存」（执行
  `POST /api/v1/system/ntp/apply`，使用当前生效配置；尚无生效记录时使用启动
  配置/desired；接口在存在尚未保存生效的配置更改时仍返回 409，队列会先应用配置再执行显式下发），
  或在设置中修改/确认后保存并应用（`settings/apply` 自动下发）。
- **主机生效方式**：helper 自动检测主机 NTP 服务，优先级为 chrony active >
  systemd-timesyncd active > 已安装 chrony > 已安装 systemd-timesyncd；都不存在时
  `apply-ntp` 返回 `ntp_no_service`（status 返回 `available=false` 降级）。
  - **systemd-timesyncd**：写入 `/etc/systemd/timesyncd.conf.d/sentinel.conf`
    （`0644 root:root`，属主保留为 helper euid 即 root；内容含注释头、`[Time]` 与
    `NTP=<服务器...>`，不改主配置因此保留发行版 FallbackNTP），然后
    `systemctl enable --now systemd-timesyncd.service` + `restart`；禁用时删除该
    drop-in 并 `systemctl disable --now systemd-timesyncd.service`。
  - **chrony**：要求 `/etc/chrony/chrony.conf` 中存在有效（非注释）
    `sourcedir /etc/chrony/sources.d` 行，否则返回 `ntp_chrony_include_missing`
    （停用路径也会先做这项检查）；写入 `/etc/chrony/sources.d/sentinel.sources`
    （每行 `server <host> iburst`），然后
    `systemctl enable --now chrony.service` + `reload-or-restart`；禁用时删除该
    文件并 `disable --now chrony.service`。
  - **目录与原子写**：`/etc/systemd/timesyncd.conf.d` 由 `install.sh` 创建
    （`0755 root:root`）；`/etc/chrony/sources.d` 仅在安装时 `/etc/chrony` 已存在
    且非 symlink 时创建（chrony 包通常自带）。helper 不会在 `/etc` 下自建目录，
    缺失返回 `ntp_dir_missing`。写入为同目录 `O_EXCL|O_NOFOLLOW` 临时文件 +
    `fsync` + `rename`（`0644`）；目录逐级 `openat(O_NOFOLLOW)` 打开并拒绝
    symlink、非 root 属主、group/other 可写目录，已有 Sentinel drop-in 须为
    root 所有的普通文件。`systemctl` 失败时先恢复旧文件（或删除新文件），再尽力
    恢复服务之前的 `UnitFileState`/`ActiveState`（`start`/`stop`/`enable`/
    `disable`，失败忽略并记 journal），且仅当原服务 active 时才尝试旧配置
    `restart`/`reload-or-restart`，随后返回 `ntp_service_failed`；恢复失败只写
    helper journal。`apply-ntp` 失败时仍可对已安装但 inactive 的服务启用/禁用；
    `ntp-resync` 仅重启**活跃**同步服务，检测到已安装但 inactive 时返回
    `error ntp_no_service: no active NTP service found`，不会启动它。写入后配置
    持久化，重启仍有效。
  - **helper 文件系统异常**：`OSError` 统一转 `ntp_write_failed` 单行错误（
    `ntp-resync` 的 OSError 转 `ntp_service_failed`）或状态 JSON 降级
    （`status unavailable: ...`），不冒泡 traceback。
- **状态与字段含义**（`GET /api/v1/system/ntp/status`，返回 10 字段）：
  `service`（检测到的服务名，如 `systemd-timesyncd`/`chrony`，页面统一显示为“主机时间同步服务”）；`available` 是否
  检测到受支持服务（unit `LoadState=loaded`）；`active` 服务是否 active；
  `synchronized` 是否已同步（timesyncd 取 `NTPSynchronized`；chrony 取
  `Leap status: Normal`；未知为 `null`）；`server`/`server_address` 当前选用的
  服务器名/地址（chrony 的 `server_address` 为 Reference ID 十六进制标识）；
  `offset_ms` 当前偏移毫秒（正表示本机时钟快于 NTP）；
  timesyncd 取 `timesync-status` 的 Offset，chrony 取 `System time fast/slow`，
  chrony 缺失时回退 `Last offset`）；`last_sync` 最后同步时间（UTC RFC3339；
  timesyncd 取 `NTPMessage` 的 `ReceiveTimestamp`，chrony 取 `Ref time (UTC)`，
  界面按 24 小时制北京时间展示）；`managed` 是否存在 Sentinel drop-in；
  `message` 诊断/降级说明。`ntp-status` 在无受支持服务时仍返回 `ok` JSON 且
  `available=false`；后端 helper 失败/通道不可达时也返回 HTTP 200
  `available=false` 与净化后的 `message`，不返回 5xx。
- **控制 API、并发、限流与错误**（全部仅 `admin`，含 `GET status`；cookie 写请求
  需要 CSRF；未登录 401、越权 403）：
  - `GET /api/v1/system/ntp/status`：只读，不写审计，不取 NTP gate；helper 失败
    仍返回 HTTP 200 降级、`available=false` 与净化 `message`。
  - `POST /api/v1/system/ntp/apply`：下发当前生效 NTP 配置；存在尚未保存生效的
    配置更改返回 409 `conflict`（reason `pending_changes`，message `pending
    settings changes must be applied before pushing NTP configuration to the
    host`）；成功 200 `{"applied":true,"enabled":...,"servers":[...]}`；
    helper 失败 503 `host_control_failed`（message 为净化后的 helper 原因，如
    `ntp_no_service: ...`），helper 未安装/不可达/超时 503 `unavailable`，helper
    回 `busy` 409 `conflict`。审计 `system.ntp_apply`（成功 `outcome=applied`，
    details 只含 `outcome`/`enabled`/`server_count`，不记录完整服务器列表；失败/
    冲突/限流也记审计，details 含 `outcome`/`reason`）。
  - `POST /api/v1/system/ntp/resync`：仅在存在活跃同步服务时重启之（
    `systemctl restart systemd-timesyncd.service` 或 `chrony.service`）；成功
    200 `{"resynced":true}`；已安装但 inactive 时 helper 回
    `ntp_no_service: no active NTP service found`（503 `host_control_failed`），
    错误映射同上；审计 `system.ntp_resync`。
  - **串行化与并发**：两个写接口与 settings apply 共享进程内 NTP gate
    （`tokio::sync::Mutex`）。系统 API 用 `try_lock`，另一 NTP 操作进行中时立即
    409 `conflict`（message `another NTP operation is in progress; retry after it
    finishes`，审计 result `failure`、details `outcome=busy`、`reason=ntp_busy`）；
    settings apply 等待 gate 并持有到 SQLite 提交/runtime commit 完成。helper 的
    `busy`（独立 NTP 文件锁被占用）在系统 API 映射 409（审计 reason
    `helper_busy`），在 settings apply 映射 503 `host_control_failed`。
  - **冷却**：两个写接口共用进程内 5 秒冷却，但仅实际调用 helper 的尝试写入冷却
    （含 helper 返回失败或 `busy`）；`/system/ntp/apply` 因存在尚未保存生效的配置
    更改返回 409 或读取配置失败返回 500 时不写冷却，`resync` 无配置读取；NTP gate 占用 409 与
    已有冷却 429 也不写新冷却。冷却期内 429 `rate_limited` + `Retry-After` 并写
    `rate_limited` 审计；冷却只做限流，不负责互斥。
  - **超时**：Rust 客户端 NTP 状态 30 秒、apply/resync 90 秒（单个 deadline 覆盖
    连接/写/读）；超时映射 503 `unavailable`。helper 对 `systemctl show` 与
    `timedatectl`/`chronyc` 读取设 3 秒超时，NTP `systemctl` 变更
    （enable/disable/restart/reload-or-restart/start/stop 等）设 15 秒超时；helper
    `apply-ntp` 成功路径最坏约 36 秒、失败回滚路径最坏约 69 秒，`ntp-resync` 最坏
    约 21 秒，90 秒 deadline 覆盖回滚最坏情况；既有
    `guard-upgrade`/`restart-sentinel`/`reload-suricata` 的 subprocess 调用不设
    超时（行为不变）。
  - helper 错误格式固定为 `error <code>: <detail>`，错误码：
    `ntp_invalid_request`、`ntp_no_service`、`ntp_dir_missing`、
    `ntp_write_failed`、`ntp_service_failed`、`ntp_chrony_include_missing`。
    helper 错误单行化、去控制字符并截断约 300 字符；后端再以
    `sanitize_message` 截断到 256 字节。
- **helper 固定动作协议补充**：`ntp-status` 读取状态并返回 `ok {json}`（只读，
  不加锁）；`apply-ntp` 首行后读一行严格 JSON（仅 `enabled`/`servers` 两键、无
  重复键/非布尔/非有限常量、≤4096 字节、第二行超时 5 秒），校验后获取独立 NTP
  控制锁再按上面 timesyncd/chrony 路径写入；`ntp-resync` 获取同一 NTP 锁后仅重启
  活跃服务。NTP 控制锁路径默认
  `/var/lib/sentinel/upgrade/.ntp-control.lock`（与升级锁同目录校验，非阻塞
  `flock`；被占用回 `busy` 并退出 0，不写文件不调用 systemctl）。NTP 动作不获取
  升级/回滚锁（仅 `guard-upgrade`/`restart-sentinel`/`reload-suricata` 持有
  `/var/lib/sentinel/upgrade/.upgrade-rollback.lock`），因此升级窗口内仍可能由
  管理员触发，与升级互斥依赖操作窗口。现有 `guard-upgrade`/`restart-sentinel`/
  `reload-suricata` 行为不变。helper 通过 stderr→journald 输出单行净化后的诊断
  （NTP 路径在旧文件恢复、服务状态恢复或旧配置重载失败时写），不记录完整配置
  内容。单元 `sentinel-control@.service` 的 `ReadWritePaths` 为
  `-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d`
  （`-` 表示目录不存在时忽略）；`ProtectSystem=strict` 下只允许写这两处 NTP
  drop-in 目录。测试钩子 `SENTINEL_CONTROL_NTP_ETC`（临时配置根）、
  `SENTINEL_CONTROL_NTP_LOCK`（临时 NTP 锁路径）与
  `SENTINEL_CONTROL_UPGRADE_LOCK`/`SENTINEL_CONTROL_TEST_PATH` 一样仅在
  `SENTINEL_CONTROL_TESTING=1` 时生效，生产单元不设置。详见 §8.4。
- **设置页与降级**：管理员在设置页“时间同步”标签页查看主机状态（“最后同步时间
  （北京时间）”，24 小时制），修改字段即加入配置队列（“启用系统时间同步”、NTP
  服务器列表的添加/删除/上移/下移，与配置编辑合并为同一个保存项；保留“重置更改”），
  点击顶栏「保存」后配置阶段自动应用并在 NTP 配置变化时自动下发主机；另可执行
  “刷新状态”，以及“重新同步”“下发配置到主机”（二者确认后加入待保存队列，点击
  顶栏保存在配置应用与按需重启之后执行）。冷却期提示 429，接口在存在尚未保存生效的
  配置更改时返回 409（队列会先应用配置），另一 NTP 操作占用提示冲突 409，helper 失败/
  未安装提示 503，状态接口降级时显示“服务不可用”与原因。外部刷新在无暂存更改时
  自动同步；有暂存更改时保留用户修改并显示 stale 提示条与“放弃更改并加载最新配置”
  按钮（重置采用最新配置而非旧基线，保存只提交相对基线的改动并用 PATCH 响应更新
  基线）。字段编辑只入队，不单独刷新主机状态；保存应用、导入或显式下发/重新同步
  执行后才刷新状态。
  503 `host_control_failed` 提示“NTP 配置未应用到主机：<中文原因>（已保留当前生效
  配置；主机控制失败详情见审计日志）”，409 尚未保存生效的配置更改映射为中文提示。
  旧版 helper 不支持 `ntp-status`/`apply-ntp` 时，
  status 接口降级显示（HTTP 200、`available=false`、message 含 helper 错误），
  apply/resync 返回 503 `host_control_failed`；helper/socket 未安装时 apply/resync
  返回 503 `unavailable`，Sentinel 其余功能不受影响。
- **安全提示**：经典 NTP 协议无客户端认证，可被伪造/欺骗（time spoofing）。只
  使用可信 NTP 源（企业内网优先内网服务器），必要时在防火墙限制 UDP 123 出向；
  修改配置后核对状态里的 `server`/`server_address`。Sentinel 仅写固定的两个
  drop-in 文件，不执行任意命令、路径或服务名；helper 仍以 root 运行，但受
  `ProtectSystem=strict`、固定动作协议与上述 `ReadWritePaths` 限制。

### 2.8 行为检测（周期行为分析引擎）

`sentinel serve` 在 `[behavior].enabled = true` 时启动周期行为检测任务（默认关闭，
避免给既有部署增加 ClickHouse 查询负载）；首次运行等待一个完整 `interval_secs`，
之后每轮在 `lookback_secs` 回看窗口内查询 `flows` / `dns` / `tls` / `http`，运行
原有四类模型（周期信标、DNS 隧道或隐蔽信道、疑似挖矿、内网新主机/新服务发现与
端口/主机扫描）与新增五个未知威胁基线模型（新增域名、新增外联 ASN、新增 TLS 指纹、
自签证书、长连接大流量外传），经冷启动播种/基线、冷却去重与 `max_alerts_per_run`
截断后把告警交给现有 writer 写入 `alerts`。修改配置需重启 `sentinel serve` 生效；
没有独立 CLI 手动触发命令。端口/主机扫描按被扫目的 `(dest_ip, proto)` 聚合，使用
独立候选上限 2,000，scan 冷却下限为 24 小时（`max(cooldown_secs, 86400)`），并在
分析前过滤活跃 scan 冷却（详见下文）。

配置键（`[behavior]`，共 27 项，默认值与 `config/sentinel.example.toml` 一致）：

| 配置键 | 默认 | 校验范围/说明 |
|---|---|---|
| `enabled` | `false` | 总开关；设为 true 才在 `serve` 启动任务 |
| `interval_secs` | `300` | 30..=3600，每轮间隔（秒） |
| `lookback_secs` | `3600` | 300..=86400，每轮回看窗口（秒） |
| `cooldown_secs` | `21600` | 60..=604800，同 `(sensor, model, dedup_key)` 冷却（秒）；scan 实际取 `max(该值, 86400)`（24 小时下限） |
| `query_timeout_ms` | `10000` | 1000..=60000，单条 ClickHouse 查询超时（毫秒；同时写入 SQL `max_execution_time`） |
| `max_alerts_per_run` | `100` | 1..=200，单轮最多告警数（按评分从高到低，超出顺延下一轮） |
| `beacon_enabled` | `true` | 周期信标模型开关 |
| `beacon_min_connections` | `12` | 4..=1000 |
| `beacon_max_jitter` | `0.25` | 0.01..=1.0（间隔标准差/均值上限） |
| `dns_tunnel_enabled` | `true` | DNS 隧道模型开关（只分析内网源或手工资产网段来源的查询，目的不限） |
| `dns_tunnel_min_queries` | `20` | 5..=10000 |
| `dns_tunnel_min_entropy` | `3.5` | 0.0..=8.0 |
| `mining_enabled` | `true` | 疑似挖矿模型开关 |
| `mining_min_connections` | `5` | 2..=1000 |
| `discovery_scan_enabled` | `true` | 内网新主机/新服务发现与端口/主机扫描模型开关 |
| `scan_min_ports` | `15` | 5..=65535，同一目的地址窗口内不同端口数下限 |
| `scan_min_hosts` | `10` | 3..=100000，窗口内扫描同一目的地址的不同来源数下限 |
| `scan_window_secs` | `60` | 10..=3600，且必须 ≤ `lookback_secs`（否则校验失败，字段 `behavior.scan_window_secs`） |
| `new_domain_enabled` | `true` | 新增域名基线模型开关 |
| `new_asn_enabled` | `true` | 新增外联 ASN 基线模型开关 |
| `new_fingerprint_enabled` | `true` | 新增 TLS 指纹基线模型开关 |
| `self_signed_enabled` | `true` | 自签证书模型开关 |
| `exfil_enabled` | `true` | 长连接大流量外传模型开关 |
| `exfil_min_duration_secs` | `1800` | 60..=86400，外传最小流持续时间（秒） |
| `exfil_min_bytes` | `104857600` | 1048576..=10737418240（1 MiB..=10 GiB），外传最小上行字节数（默认 100 MiB） |
| `exfil_min_ratio` | `0.8` | 0.5..=1.0，外传最小出站占比 `bytes_toserver / (bytes_toserver + bytes_toclient)` |
| `baseline_seed_window_secs` | `86400` | 3600..=604800，且必须 ≥ `lookback_secs`（否则校验失败，字段 `behavior.baseline_seed_window_secs`），基线冷启动播种窗口（秒） |

校验与生效：

- `config check`、`serve` 启动与设置页 `PATCH /api/v1/settings` 共用同一校验；越界、
  未知键、`scan_window_secs > lookback_secs` 或 `baseline_seed_window_secs <
  lookback_secs` 均拒绝，设置页错误回填到对应字段（播种窗口跨字段校验由前端同步
  提示）。
- 设置页「行为检测」分组展示全部 27 个字段的中文标签与每个字段的“修改后需重启”
  提示；`behavior.*` 全部按 `needs_restart` 处理，保存应用后由自动重启流程重启
  `sentinel serve` 才生效，不进入 `applied_runtime` 热更新列表。
- 默认关闭时 `serve` 不启动任务；运行时日志在产生告警或首轮基线时输出
  `behavior round: N alert(s) emitted, ...`；关闭时任务协作停止，超时后 abort。

运行语义与告警：

- 告警契约：`rule_source = "behavior"`（界面「行为检测规则」）、
  `category = "行为检测"`、`action = "allowed"`、`flow_id = 0`、
  `rule_direction = "to_server"`；原有四类模型 `event_type = "behavior"`（界面
  「行为检测」），新增五个模型分别使用 `event_type = "behavior_new_domain"`
  （「新增域名」）、`"behavior_new_asn"`（「新增 ASN」）、
  `"behavior_new_fingerprint"`（「新增指纹」）、`"behavior_self_signed"`
  （「自签证书」）、`"behavior_exfil"`（「异常外传」），共 6 种行为事件类型
  （这些是行为引擎直接写入告警行的字符串，不扩展统一的 EventType 枚举；当前枚举共 12 个含 `other` 与 `protocol_anomaly`）。
  固定 SID 9100001 周期信标、9100002 DNS 隧道/隐蔽信道、9100003 疑似挖矿、
  9100004 内网新主机首次发现、9100005 内网新服务首次发现、9100006 端口/主机扫描、
  9100007 新增域名、9100008 新增外联 ASN、9100009 新增 TLS 指纹、9100010 自签证书、
  9100011 长连接大流量外传，共 11 个固定签名。
  评分 0–100 映射 severity（≥85→2 高、≥70→3 中、其余→4 低，不产生 1 严重），
  `confidence = score / 100`；`raw` 为 `{"event_type":<该 finding 的事件类型>,
  "behavior":{model,model_name,confidence,score,summary,window_start,window_end,
  evidence}}`（evidence 字符串 255 字符/数组 16 项/键 64 字符、summary 512 字符），
  序列化后超过 32 KiB 时降级为 `{"event_type":<该 finding 的事件类型>,
  "behavior":{model,model_name,confidence,score,summary:<截断到 256 字符>,
  window_start,window_end,evidence:{"truncated":true}}}`（保留
  model/model_name/confidence/score/窗口与摘要，evidence 整体替换为 truncated 标记）。
- 字段与查询边界：`normalize_proto` 仅 trim、按 UTF-8 截断 64 字节、空值回退 `ip`，
  保留原始大小写（不转小写）；所有涉及 `proto` 的 `flows`/`dns` 查询（beacon、
  mining flow、service 发现、scan、DNS 隧道与域名证据）均在 SQL 内过滤 `proto`
  ≤64 字节（DNS 隧道另过滤 `query` ≤255 字节、`query_type`/`rcode` ≤64 字节；挖矿
  域名证据的 DNS `query`/TLS `sni`/HTTP `hostname` ≤255 字节且 `proto` ≤64 字节），
  DNS `answers` 在 SQL 内先过滤掉每条 >255 字节的应答，再取过滤后最多前 8 条；内网发现谓词直接在
  IPv6 列上用区间比较（IPv4 以 `::ffff:` 映射）覆盖 RFC1918/CGNAT/ULA/链路本地，
  不再逐行 `toString`/`isIPAddressInRange`。
- DNS 隧道源范围：只分析 `is_internal_ip(src_ip)`（RFC1918/CGNAT/IPv6 ULA/链路本地）
  或 `src_ip` 命中任意手工资产网段（`asset_networks.cidr`，不按 `asset_type` 过滤，
  含公网资产）的 DNS 查询，目的地址不限（内网源→内网 DNS 转发器与内网源→公网
  解析器都保留）。手工资产网段每轮从 SQLite 读取，经 `enrich::asset::ipv6_range`
  做与资产富化相同的规范化（裸 IP 按 /32 或 /128、host 位清零、IPv4-mapped IPv6
  折叠为 IPv4 网段）并映射到 ClickHouse `IPv6` 列表示（IPv4 为 `::ffff:a.b.c.d`），
  排序合并重叠/相邻区间后以 `?` 参数绑定拼接 `OR` 条件，放在 `fetch_dns_queries`
  的 `WHERE` 中、`GROUP BY`/`LIMIT 20000` 之前，公网源噪声不会挤占 LIMIT。模型
  `analyze_dns_tunnel` 用同一个 `DnsSourceScope` 在入口复核源地址，不满足条件的源
  不产生 finding。合并后的区间超过 `MAX_DNS_ASSET_RANGES = 256` 时本轮记 warn 并
  回退为只检查内网源；读取 `asset_networks` 失败时同样只 warn 并按内网源继续，
  不拖垮其它模型。无效/损坏的 CIDR 行在构造 scope 时静默跳过；`asset_networks`
  每轮全表读取（无行数保护），合并后最多 256 个区间（最多 512 个绑定参数），
  极端情况下 SQL 变重可能触及 `query_timeout_ms`。边界：`0.0.0.0/0` 放开全部
  IPv4（mapped）源，`::/0` 放开全部 IPv6 及 IPv4-mapped（即 IPv4）源；无手工
  资产时公网源主机不检测；阈值、证据、summary、dedup_key、SID 与冷却语义不变，
  不新增配置项。
- 模型过滤与判定：beacon 与 mining flow 在 SQL 与模型入口使用同口径排除
  unspecified（`0.0.0.0`/`::`）、链路本地（`169.254/16`、`fe80::/10`）、多播
  （`224/4`、`ff00::/8`）、广播 `255.255.255.255` 目标、标准周期基础服务目的端口
  （0、53、67/68、123、137/138、161/162、500/4500、546/547、1900、3702、5353、
  5355）、ICMP/ICMPv4/ICMPv6/ICMP6/IPv4-ICMP/IPv6-ICMP 协议与 `app_proto=dns`，
  并在 SQL 中限制 `proto`/`app_proto` ≤64 字节；
  `is_internal_ip` 与内网发现模型仍把链路本地地址视为内网，语义不变。
  beacon 源范围与 DNS 隧道一致（内网地址 + 手工资产网段，`DnsSourceScope`；
  `fetch_beacon`/`build_beacon_sql` 复用 `dns_source_predicate`，`g`/`s` 两个派生表
  WHERE 都带该谓词；`mod.rs` 在 beacon 或 dns_tunnel 启用时每轮共享加载一次 scope；
  `analyze_beacon` 模型侧复核 `scope.allows_source`；`asset_networks` 读取失败或
  合并区间超过 256 个时回退仅内网源）。外部源（如外部 RDP/SSH 扫描器）的周期连接
  不再产生 beacon 告警；把外部主机/网段登记为手工资产后可重新纳入（`0.0.0.0/0`
  放开全部 IPv4（mapped）源、`::/0` 放开全部 IPv6 及 IPv4-mapped（即 IPv4）源）。
  beacon 另有内置门槛（常量在 `models.rs`，SQL 与 `analyze_beacon` 双口径，不新增
  配置项）：每流总包数均值 `packets_toserver + packets_toclient >=
  connections * BEACON_MIN_PACKETS_PER_FLOW`（`BEACON_MIN_PACKETS_PER_FLOW = 3`）、
  同 `(src_ip, dest_port, proto)` 在窗口内不同目的地址数
  `uniqExact(dest_ip) <= BEACON_MAX_SOURCE_DESTINATIONS`（默认 3），以及非 UDP 协议
  （TCP 等）要求对端响应 `sum(packets_toclient) >= connections`（UDP 仍不要求回包）；
  `analyze_beacon` 复核 `packets_toclient >= connections`。`g` 派生表保留
  `count() AS flow_records`，`connections` 按
  `if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port))` 计数：非 UDP
  按不同源端口计真实连接，UDP 仍按 flow 记录 `count()`；`HAVING` 的连接上下限、
  `total_packets >= connections * 3` 与非 UDP `sum(packets_toclient) >= connections`
  均按该真实连接数，避免同一长连接被 Suricata 流超时切成多条 flow 记录时误算成
  多次连接（例如现场 3 条 MQTT/OVH 17301 保活长连接误报）。扫描重试（每流 1+1 包）、
  同源同端口向多目标扩散或无响应 TCP 周期连接不再被判为信标。SQL 用
  `sum(packets_toserver) + sum(packets_toclient)` 聚合后相加得到 `total_packets`
  （避免逐行相加溢出），另取 `sum(packets_toclient) AS packets_toclient_sum`；
  证据新增 `packets_toclient`、`total_packets` 与 `source_destinations`；
  `packets_toclient` 复用既有「下行包数」前端字段展示，`total_packets` 与
  `source_destinations` 当前前端证据区不展示，仅在原始告警记录（`raw`）与导出中
  可见。挖矿 flow
  只在存在强信号（矿池端口或强矿池关键词域名）时触发，弱关键词域名、小流量固定
  份额（`small_share`）与周期连接（`periodic`）只作评分与证据佐证，不再仅凭纯流量
  形态触发；仅域名 finding 只由强关键词域名触发。mining flow 证据保留 `connections`、
  `median_bytes`、`byte_cv`、`pool_port`、`reasons`、`domain`，新增 `trigger`
  （`pool_port` / `strong_domain` / `pool_port+strong_domain`）、`strong_domain`、
  `domain_match`、`small_share`、`periodic`、`interval_median_secs`、
  `interval_jitter`；域名-only 证据保留原有键并补充 `trigger`、`strong_domain`、
  `domain_match` 等。评分 0–100 与 severity 映射不变（仅矿池端口 80 分/中 3、仅强
  域名 70 分/中 3，组合或与固定小包/周期叠加可到 100 分/高 2）。DNS 隧道模型按
  `(src, base_domain)` 聚合，最少查询数 + 组内唯一查询名 ≥8（`DNS_TUNNEL_MIN_UNIQUE_NAMES`）
  + 香农熵/长子域（≥40 字符）/标签深度（≥5）任一触发，源地址限定为内网或手工
  资产网段，目的地址不限；香农熵只统计 `normalized.subdomain`（不含 base domain），
  且组内必须至少有一条 TXT/NULL/ANY 查询（`abnormal_queries > 0`）或失败率
  `failed_queries / queries >= DNS_TUNNEL_MIN_FAILURE_RATIO`（0.25），纯 A/NOERROR
  的 CDN/泛解析长域名不再触发；唯一查询名门槛用于过滤合法 DKIM/DMARC/CDN 少量
  固定名称的重复查询，代价是低频真隧道（唯一查询名 <8）可能漏检（阈值与门控为
  内置规则，不新增配置项）。
- 内网发现（`new_host` / `new_service`）过滤与阈值（本次修复，不新增配置项，`[behavior]`
  仍 27 项）：发现 SQL 在聚合/LIMIT 前复用周期基础流量排除（unspecified/链路本地/
  多播/广播、周期基础服务端口、ICMP 族、`app_proto=dns`，`app_proto`/`proto`
  ≤64 字节），并额外排除：
  - 回环地址（`127.0.0.0/8`、`::1`，IPv4-mapped 先折叠）；
  - 自环流（canonical 后源地址等于目的地址，含 IPv4-mapped 与 native 等价写法）；
  - 客户端临时端口：目的端口 `>= 32768`（`DISCOVERY_EPHEMERAL_PORT_MIN = 32768`），
    服务端口必须是 `0 < port < 32768` 且不在周期服务端口列表。
  Rust 侧入口分工：`new_service` 入口 `is_discovery_service_observation` 用共享
  谓词 `is_discovery_flow_allowed` 复核流级端口/协议/`app_proto`/自环（无客户端时
  不判自环）与 `proto`/`app_proto` ≤64 字节；`new_host` 观测已在 SQL 聚合，Rust
  入口只复核内网、地址排除与最小流量阈值，不逐流复核端口/协议。
  - 响应证据过滤（本次修复，不新增配置项）：`new_service`、`new_asn` 的
    seed/detect 查询与 `new_host` 目的侧在 `WHERE` 内共用响应证据谓词
    `packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)`
    （`RESPONSE_EVIDENCE_SQL`）：TCP（及所有非 UDP 协议）要求发起方向至少 2 个包
    且目的侧至少 1 个回包，UDP 要求请求+响应各至少 1 包；单包 SYN 探测与 TCP
    SYN+RST（1+1 包）不再生成新服务、新主机（目的侧）或污染 ASN 基线；`new_host`
    源侧保留原口径（不限回包），以便继续发现 172.16.1.151 这类单向发起的真实内网
    扫描主机。限制：非 UDP 其它协议（如 SCTP）沿用 ≥2 包门槛，特殊形态可能被过滤；
    单回包或单向 UDP 探测可能被当作无响应证据。
  - 基线与阈值：首次基线轮（host/service 的 `behavior_seen` 尚无任何行）会把窗口
    内所有有效内网主机与服务写入已见（含仅 1–2 条有效流的新主机，不告警），并写入
    内部标记 `__baseline__` 使空基线也视为已初始化（cleanup 保留该标记，不会被
    180 天清理删除，避免每轮重复播种吞掉后续发现）。基线建立后，未见过的内网主机
    需在同一回看窗口内观察到至少 3 条有效流（`DISCOVERY_MIN_HOST_FLOWS = 3`）才
    告警；1–2 条流只在当轮跳过、不写 seen，后续若在同一回看窗口内达到阈值仍会
    告警，跨窗口不累计；已在基线写入的 1–2 条流主机之后达到阈值也不会告警（已见）。
  - `new_service` 以 `(canonical dest_ip, dest_port)` 合并 TCP/UDP 等多协议观测：
    `observed_flows` 求和、`first_ts` 取最小、代表客户端取最早观测（并列按规范地址
    字符串字典序）、`proto`/`app_proto` 取流量最大观测（并列依次按 `normalize_proto`
    后的协议、原始 `proto`、`app_proto` 字典序），结果与输入顺序无关；seen/dedup
    键由 `ip|port|proto` 改为 `ip|port`，每轮用 `normalize_service_seen_keys`
    一次性用 `splitn(3, '|')` 解析旧 `ip|port|proto`（第 2 段可解析为端口）并归一化为 `ip|port`（proto 字段含 `|` 也能归一）
    基键后做集合查询（`10.0.0.1|80` 不会误匹配 `10.0.0.1|8080|TCP`），旧键不会让
    已见服务重新告警；命中旧键时补写新基键 seen 行。
  - `is_internal_ip` 未改（链路本地/ULA 仍属内网），发现 SQL 内网谓词不变；链路本地
    与回环仅由发现排除过滤。已知取舍：运行在 32768 及以上高位端口的真实新服务不
    告警；窗口内只有 1–2 条有效流的新主机不告警；周期排除口径同 beacon/mining，
    非默认端口的基础服务不保证排除。新增响应证据过滤的取舍：仅收不回或单向 UDP
    的新服务可能漏检；只收不回的新主机（目的侧）可能漏检；源侧不要求响应以保留
    单向扫描发现。beacon 过滤的取舍：UDP 2 包心跳（每流 1+1 包）会被排除；同源
    同端口向 >3 个目的的真实周期行为会被当作扫描排除；外部失陷主机发起的周期
    外联不再由 beacon 覆盖（交其它模型/规则），外部源→资产的周期扫描也不再产生
    beacon（避免误报）；TCP 以外非 UDP 协议同样要求响应，特殊形态可能被过滤；
    资产网段加载失败或超限回退仅内网源时，手工资产源的 beacon 暂不告警；同一 TCP
    源端口在窗口内被复用会被少计为 1 条连接，可能漏掉真实信标，`times` 仍收集全部
    flow 切片，UDP 同源端口周期流仍按 flow 记录计数。DNS 隧道
    门控的取舍：纯 A/NOERROR、无 TXT/NULL/ANY 且失败率 <0.25 的真实隧道可能漏检；
    唯一查询名 <8 的低频真实隧道也可能漏检。
- 端口/主机扫描（`scan`）：按被扫目的 `(dest_ip, proto)` 聚合（`SELECT` 输出
  `dest_ip`/`sources`/`ports`/`flows`/`sample_sources`/`sample_ports`/
  `representative_src`/`representative_port`；`GROUP BY dest_ip, proto`；
  `scan_min_hosts` 语义变为扫描同一目的地址的不同来源数）；`build_scan_sql` 保留
  5 个占位符顺序（`sensor_id`/`start_us`/`end_us`/`min_ports`/`min_hosts`）、
  `HAVING` 与 `ORDER BY (ports + sources) DESC, flows DESC`，仅 `LIMIT` 改为 scan
  专用 `SCAN_CANDIDATE_LIMIT = models::MAX_SCAN_CANDIDATES_PER_MODEL = 2,000`（共享
  `CANDIDATE_LIMIT = 100`/`MAX_CANDIDATES_PER_MODEL = 100` 与其它模型不变）；去重/
  冷却键为 `dest_ip|proto`（公共 `scan_dedup_key(dest_ip, proto)`）；`src_ip` 取
  最早流代表源（`representative_src`），evidence 为 `sources`/`ports`/`flows`/
  `window_secs`/`sample_ports`/`sample_sources`（最多 5 个样例源），summary 为目的
  视角（`{dest_ip} 在 {window_secs} 秒内被 {sources} 个源扫描 {ports} 个端口
  （{flows} 条流）`）。scan 冷却取 `max(cooldown_secs, models::SCAN_COOLDOWN_SECS)`
  （`SCAN_COOLDOWN_SECS = 86_400`，24 小时下限；其它模型仍用 `cooldown_secs`），
  前置过滤 `load_active_cooldown_keys` 与发送循环 `in_cooldown` 使用同一
  `cooldown_secs_for` 计算。`analyze_scan` 使用 scan 专用上限 2,000 并按 score 降序、
  dedup_key 升序确定性排序。`run_round` 在 scan 查询/`analyze_scan` 前用
  `state::load_active_cooldown_keys` 按轮加载活跃 scan 冷却 `dedup_key` 并过滤观测：
  冷却命中不再占用候选截断名额，计入 `skipped_cooldown`；加载失败只 warn 回退空集，
  发送循环 `in_cooldown` 保留兜底。保留全部源（不加源范围过滤，外网扫描器→资产
  照常告警）。取舍/限制：2,000 为有界上限（现场峰值约 535/min、活跃 scan 冷却
  最多约 1.4k，总和超过 2,000 时仍可能截断）；按目的聚合后多个扫描源扫同一目的
  只出 1 条 finding，逐源明细只剩 5 个样例源，历史 180 天内旧 scan 告警仍保留
  `hosts`/`sample_hosts` 字段和前端标签；多源扫同一目的合并为 1 条的对面是单源扫
  多个目的时每个目的各自成 finding（测试单源扫 150 个目的输出 150 条），可能更快
  占满 `max_alerts_per_run`（默认 100）额度，其它模型 finding 记为 deferred 下轮
  重评；60 秒采样窗口、300 秒轮次与 deferred 仍是覆盖瓶颈；
  `skipped_cooldown` 含前置过滤与发送循环兜底两部分。SQL 仍先 `LIMIT 2,000` 再在
  Rust 侧过滤活跃冷却；若合格候选总数或活跃冷却目的地址超过 2,000，新扫描目的
  地址仍可能被 SQL LIMIT 挤出（当前 44.160 观测候选峰值约 535/min、活跃 scan 冷却
  约 1.4k，2,000 留有 headroom；后续可把冷却过滤下推 ClickHouse 或分页拉取）。
  `load_active_cooldown_keys` 每轮读取该 sensor/model 全部 30 天保留期冷却行再在
  Rust 按 `last_alert_at` 过滤（当前约 1.8k 行可控；长期大量目的地址时需下推
  `last_alert_at` 过滤或加索引/分页）。SQL 排序 `(ports+sources) DESC, flows DESC`
  无最终 tie-break，2,000 边界候选由 ClickHouse 决定，模型内部按 `dedup_key`
  确定性排序。scan 高分 finding 占用全局每轮额度：按 score 降序且同分时
  `model_order` 中 scan=1 优先于 beacon/dns_tunnel 等，大量新扫描目的地址或单源扫
  多目的的反向放大时默认 100 条 `max_alerts_per_run` 仍可能被 scan 占用，其它模型
  finding 记为 deferred 下轮重评（后续可考虑每模型配额）。
- 新增未知威胁模型（`models.rs` / `queries.rs`）：
  - **新增域名（`new_domain`，SID 9100007）**：只统计内网源 DNS 查询；域名小写、
    去尾点、拒绝控制字符、按字符数 ≤253，排除空名、单标签、`arpa`/`local`/`lan`/
    `internal`/`home.arpa`/`localhost`/`invalid`/`test` 等后缀与 `localhost`，并排除
    PTR 查询。证据键：`domain`、`queries`、`hosts`、`sample_hosts`、`first_seen`。
  - **新增外联 ASN（`new_asn`，SID 9100008）**：内网源 → 外网目的 `flows`，排除
    周期基础流量噪声（与 beacon/mining 同口径），种子与检测查询均要求协议区分的
    服务器响应证据（`packets_toclient > 0` 且 TCP/非 UDP 发起方向 ≥2 包、UDP
    发起方向 ≥1 包）；种子查询执行后即使没有条目（例如窗口内只有未响应探测或
    未命中 GeoIP）也写入 `__baseline__` 标记，保证后续首个有响应的 ASN 仍能
    告警而不被吞掉；按目的 IP 聚合后经离线 GeoIP 查 ASN，未配置 GeoIP 或 ASN
    为 0 的地址静默跳过（不告警）；同一 ASN 的多个目的地址合并为一个发现，
    key 为 `asn:<n>`。证据键：`asn`、`org`、`country`、
    `connections`、`hosts`、`destinations`、`sample_hosts`、`sample_destinations`、
    `first_seen`。
  - **新增 TLS 指纹（`new_fingerprint`，SID 9100009）**：内网源 → 外网目的 TLS；
    优先 JA4、否则 JA3（都为空则跳过），key 为 `ja4:<hash>` / `ja3:<hash>`
    （小写）。证据键：`fingerprint_kind`、`fingerprint`、`ja3`、`ja4`、`sni`、
    `connections`、`hosts`、`destinations`（总目的地址数）、`sample_hosts`、
    `sample_destinations`（最多 3 个）、`first_seen`；评分与摘要使用总目的地址数。
  - **自签证书（`self_signed`，SID 9100010）**：内网源 → 外网目的 TLS，subject 与
    issuer 非空；对两者做 DN 启发式归一化（小写、逗号拆分、压缩空白、去空项、
    排序）后比较相等，仅作文本启发式判断，不做证书链/签名密码学校验；指纹非空且
    ≤128 字节时 dedup 键 `cert:<fingerprint>`，指纹为空或超过 128 字节时回退
    `cert:dn:<归一化 DN>`；直接检测、不依赖基线；评分 72–84（严重级别 3）。证据键：
    `subject`、`issuer`、`sni`、`fingerprint`、`tls_version`、`not_before`、
    `not_after`、`validity_days`、`connections`、`hosts`、`sample_hosts`、
    `sample_destinations`、`first_seen`。
  - **TLS 字段边界与主机计数下界**：自签查询在 WHERE 要求 `subject`/`issuer` ≤512，
    超长 subject/issuer 行直接不进入自签候选（不参与自签判定，也不计入自签连接数）；
    `new_fingerprint` 与 `self_signed` 查询对 `sni` ≤255、`tls_version` ≤64、
    `ja3`/`ja4`/`fingerprint` ≤128 的超长值视为缺失但保留连接计数（模型侧再按字符
    上限截断）。`new_domain`/`new_asn`/`new_fingerprint`/`self_signed` 的 `hosts` 来自
    有界客户端采样（每组最多 64 个客户端，多目的地合并取最大值），实际主机数可能
    更多，属于下界。
  - **长连接大流量外传（`exfil`，SID 9100011）**：内网源 → 外网目的 `flows`，
    排除周期基础流量噪声；同时满足 `duration_secs >= exfil_min_duration_secs`、
    `bytes_toserver >= exfil_min_bytes`、出站占比
    `bytes_toserver / (bytes_toserver + bytes_toclient) >= exfil_min_ratio`，且
    `flow_start`/`flow_end` 有效、时长 > 0；直接检测、不依赖基线；dedup 键为
    五元组 `"{src}>{dest}:{dest_port}/{proto}"`；评分 70–90。证据键：
    `duration_secs`、`bytes_toserver`、`bytes_toclient`、`outbound_ratio`、
    `packets_toserver`、`packets_toclient`、`proto`、`app_proto`、`reasons`
    （含 `long_connection`、`large_outbound`）、`flow_start`、`flow_end`。
- 冷启动与基线：新增域名、新增 ASN、新增 TLS 指纹三个基线模型各自按
  `behavior_seen` 的 kind（`domain`、`asn`、`fingerprint`）判断是否首次运行；
  kind 无已见键时使用 `baseline_seed_window_secs`（默认 24 小时）窗口静默播种
  （不产生告警）；`new_domain`/`new_fingerprint` 空结果不写基线、下一轮继续尝试，
  `new_asn` 种子查询执行后即使无条目也写 `__baseline__` 标记（避免下轮把首个有
  响应的 ASN 当作基线吞掉）；播种成功后每轮在
  `lookback_secs` 内查未见过的键，已见键刷新 `last_seen_at`，新键仅在告警成功
  投递后写入 seen。种子查询超时取 `query_timeout_ms * 3` 并封顶 60,000ms（默认
  10 秒 → 30 秒；SQL `max_execution_time` 按秒向上取整，客户端 `tokio` 按毫秒计时，
  非整秒时客户端略先超时，属安全方向），其余查询仍用 `query_timeout_ms`；种子查询
  失败按模型独立记 warn，下一轮按 `interval_secs`（默认 300 秒）重试，无额外退避
  状态或新表。种子写入在单个事务内按每批 150 行多行 upsert（减少长写锁与逐条
  写入开销；幂等，保留首次发现时间）。
  候选与查询有界：种子域名上限 20,000、ASN 目的 IP 5,000、指纹 5,000；检测域名
  5,000、ASN 目的 IP 2,000、指纹 2,000、自签证书分组 1,000、外传 100 条流；查询
  按连接数/查询数（外传按 `bytes_toserver`）降序取 top-N，窗口候选超过上限时低频
  键可能漏检；种子被截断时未播种的旧键之后可能被当作新键告警。每模型 finding 仍
  截断 100（scan 例外，使用独立上限 2,000），每轮总告警上限沿用
  `max_alerts_per_run`（默认 100，最高 200），冷却沿用
  `cooldown_secs`（默认 6 小时），单轮内按 `(model, dedup_key)` 去重。
- 状态与去重：复用 SQLite 迁移 `0008_behavior_detection.sql` 的
  `behavior_cooldowns` 与 `behavior_seen`（`behavior_seen` kind 现有 `host`、
  `service`、`domain`、`asn`、`fingerprint`），**不新增 SQLite/ClickHouse 迁移、
  表或物化视图**（表数量与迁移版本不变）。同一 `(sensor_id, model, dedup_key)`
  在冷却期内不再重复告警，冷却仅在告警成功交给 writer channel 后记录（channel
  满/关闭时本轮剩余告警不计冷却、顺延下轮）。已见键查询按块加载全部候选（不再
  受 1000 键截断）；新主机/新服务与三个基线模型首次运行只建立基线
  （`behavior_seen`），不回灌历史告警；之后未见过的键才产生告警。
  每轮结束清理超过 30 天的冷却行与超过 180 天的 seen 行（对全部 kind 生效）。
- 关联与副作用边界：行为告警 `flow_id = 0` 不进入 `/related` 同流组与 `/timeline`，
  PCAP 提取跳过（`rule_source=behavior` 或 `flow_id=0`），告警 PCAP 列表接口
  （`GET /api/v1/pcap?alert_id=`）与导出报告 PCAP 元数据对 `flow_id=0` 直接返回空；
  仍通过 `EnrichPair` 填充
  资产/GeoIP/关键级别；仍走 writer 的 live 插入路径，因此在启用 syslog 时照常外发
  并受现有抑制规则过滤，人工 triage/抑制同样适用。
- GeoIP 依赖：`new_asn` 通过 `Enricher`/共享 `GeoIpStore` 查询目的地址 ASN，
  离线库未配置或未命中（`asn = 0`）时静默跳过该地址，不产生告警也不写基线。
- 调优建议：基线模型噪声偏高时可关闭单个模型开关（`new_domain_enabled`、
  `new_asn_enabled`、`new_fingerprint_enabled`、`self_signed_enabled`、
  `exfil_enabled`），不影响其它模型；降低 `exfil_min_duration_secs` /
  `exfil_min_bytes` / `exfil_min_ratio` 或缩短 `baseline_seed_window_secs` 可
  提高灵敏度但会增加告警量，扩大 `lookback_secs` 或延长播种窗口会增加查询成本；
  种子与 seen 保留期受原始表保留期（`flows` 14 天、`dns`/`tls` 90 天）与查询
  LIMIT 限制，基线可能不完整，调大播种窗口不能超过数据实际保留期。单轮上限、
  查询超时、候选上限、字段截断与启发式误报等限制见 `docs/KNOWN_ISSUES.md` §4.11
  与 `CONTEXT.md` 文末行为检测小节；告警详情证据展示见 `docs/USER.md` §2.3。

### 2.9 被动资产测绘与设备画像（只读）

被动发现与主机画像是只读查询功能，本次**不新增配置项、不新增表/迁移**，手工资产
维护方式不变；不新增探针、不做主动扫描，也不会把观测数据自动写入资产表。

- **数据与权限**：`/api/v1/passive/hosts`、`/hosts/{ip}/profile`、`/domains`、
  `/urls`、`/certificates`、`/services` 均为 GET，走现有认证与 RBAC（viewer 可读）；
  在查询时实时聚合既有事件表与告警数据，并只读关联 SQLite 资产表与处置状态。
- **资源边界与降级**：列表窗口默认 7 天、最大 30 天；主机画像窗口默认 7 天、最大
  90 天；列表 `limit` 默认 50、最大 200（服务列表单页并带截断标记）。每条数据存储
  查询带服务端 `max_execution_time`（由数据存储操作超时配置
  `operation_timeout_ms` 换算，1–8 秒封顶）、`max_threads = 2`、`max_result_rows = 10000`；画像请求外层
  总超时取该操作超时，每次请求最多 4 条数据存储查询并发在途。查询
  超时或数据存储不可用时接口返回 503（固定错误码 `unavailable` 的文案），
  不会挂起请求；窗口过大、并发较高或数据存储较慢时可能 503，可通过缩小时间窗口
  （建议先用默认 7 天，列表最大 30 天、画像最大 90 天）后重试。画像存在固定截断
  上限（服务/域名 50、HTTP/TLS 20、规则来源 20、签名 10、最近告警 20；处置状态按
  最新 5000 条告警采样），响应带对应截断标记并在界面提示。数据保留期由原始表决定
  （告警 180 天、流记录 14 天、DNS/TLS/HTTP 90 天），超出保留期的数据不可查。
- **GeoIP 共享加载**：`serve` 在绑定监听前加载一次单个共享 `GeoIpStore`，consumer、
  行为检测与被动画像 API 共用（已消除行为检测重复加载）。GeoIP 目录较大时启动会
  稍慢；`geoip reload` 与 15 秒文件刷新仍生效。画像优先读共享库（国家/城市/ASN/
  组织），城市名只用于画像查询响应，告警表只存国家/ASN/组织；未命中时回退窗口内
  告警已存地理字段（无城市），仍无则返回 `source=none`/`available=false` 并在界面
  明确提示。GeoIP 库文件缺失或损坏时降级为空，不阻塞启动。
- **已知限制**：实时聚合无持久化聚合表/缓存、截断与采样口径、DNS 应答字符串匹配、
  原始观测字段按数据原样展示（不做品牌脱敏）等见 `docs/KNOWN_ISSUES.md` §4.12；
  用户操作说明见 `docs/USER.md` §5.2。

### 2.10 追踪清单（watchlist）

追踪目标清单与分组管理是控制面数据 + 事件面只读聚合的能力，不新增配置项、不新增
ClickHouse 表或迁移；目标/分组保存在 SQLite，命中统计与详情样本在请求时实时查询
ClickHouse。

- **数据与迁移**：SQLite 迁移 `0009_watchlist.sql` 新增 `watchlist_groups` 与
  `watchlist_targets` 两表；当前 SQLite 迁移编号到 0010（0010 新增
  `alert_ai_messages`，见 §2.12），共 21 张业务表。`watchlist_groups`
  字段 `id`/`name`（大小写不敏感唯一）/`description`/`created_at`/`updated_at`；
  `watchlist_targets` 字段 `id`/`target_type`（`ip|cidr|port|domain`）/`value`
  （规范化值）/`name`/`note`/`group_id`（外键 `ON DELETE SET NULL`，删组不删目标）/
  `tags`（JSON 数组）/`priority`（`low|normal|high|critical`）/`enabled`/
  `created_by`/`created_at`/`updated_at`，`UNIQUE(target_type, value)`；另有按
  `group_id` 与 `(updated_at DESC, id DESC)` 的索引。触发 `sentinel serve`/迁移时
  自动应用，向前兼容，支持备份/恢复与 `schema status` 表行数。
- **API 摘要**（前缀 `/api/v1/watchlist`，统一错误信封）：
  - `GET /targets`：`limit` 默认 50、最大 200；keyset `cursor`（`<micros>:<uuid>`）；
    `q`（≤128 字符）、`target_type`、`group_id`（含字面量 `ungrouped`）、`enabled`、
    `priority`、`tag`、`match=any|hit|alerts|traffic|no_traffic|no_hit`、`days`
    （1..30，默认 7）；按 `updated_at DESC, id DESC`；返回 `items`（含每个目标统计）+
    `stats_status`/`stats_at`/`window_days`。非 `any` 的 `match` 会从游标起以 200
    为批扫描候选，直到 SQL 耗尽或 lookahead 确认下一匹配（不设 1000 行硬上限），
    共享请求总预算；所需指标不可用或预算耗尽返回 503 `unavailable`。
  - `POST /targets` 创建（201）；`PUT /targets/{id}` 全量替换可变字段（名称、备注、
    分组、标签、关注级别、启用状态；类型与值不可改）；`DELETE /targets/{id}`（204）。
  - `GET /targets/{id}/hits?days=`（1..90，默认 7）：返回 `target`/`window`/`stats`/
    `alerts`/`traffic`；告警小节含按严重级别与按处置状态分布（最新 5000 条采样，
    `status_truncated`）、最近最多 10 条样本（`LIMIT 11` 判 `recent_truncated`）；
    流量小节含流或 DNS/TLS/HTTP 混合样本（同样最多 10 条）。ClickHouse 失败仍返回
    200，对应小节 `status=unavailable`；域名目标告警 `status=unsupported`。
  - `GET /groups`、`POST /groups`（201）、`PUT /groups/{id}`、`DELETE /groups/{id}`
    （204，目标变为未分组）。
  - `GET /export?format=csv|json`：同列表筛选 SQL（`q`/`target_type`/`group_id`/
    `enabled`/`priority`/`tag`；忽略 `match`/`days`），默认 CSV（`text/csv`），JSON
    为 `application/json`，上限 1000 条，超限截断并记 warn 日志。
  - `POST /import`：body `format=csv|json`、`content`（≤256 KiB）、`dry_run`；单次
    ≤500 行；CSV 固定表头 `target_type,value,name,note,group,tags,priority,enabled`，
    tags 用 `;` 分隔且 tag 内禁止 `;` 与控制字符；重复项计入 `skipped` 并在 `issues`
    带 `duplicate_existing`/`duplicate_in_file`；行级错误码 `invalid_type`/
    `invalid_value`/`invalid_name`/`invalid_note`/`invalid_priority`/`invalid_enabled`/
    `invalid_tags`/`invalid_group`/`group_not_found`/`limit_exceeded`。CSV 行号从 2 起
    （空行跳过），JSON 行号从 1 起。写入在单个 `BEGIN IMMEDIATE` 事务内，与并发创建
    共同保证 1000 目标上限不超；解析/校验也在该写事务内，非 dry-run 会持有 SQLite
    写锁（高并发导入可能在 busy_timeout 5s 后返回 503）；`dry_run=true` 不写入也不写
    导入审计。
  - 错误状态码：400（参数/格式）、401、403、404、409（重复或超上限）、503（match
    筛选所需指标不可用/数据存储超时）、500。
- **校验与上限**：IP 合法 IPv4/IPv6（IPv4-mapped 折叠成 IPv4）；CIDR 规范化且拒绝
  前缀 0；端口 1..65535；域名小写、≤253、label 规则、无通配；名称省略时默认等于
  规范化值（超 128 字符按字符截断），显式时 1..128 且禁止 ASCII 控制字符/换行；
  备注 ≤500 字符且禁止 NUL；标签 ≤10 个、每个 ≤32 字符并禁止 `;`/控制字符；
  分组名 1..64、描述 ≤200；目标总数上限 1000、分组上限 100（创建/导入用立即事务
  串行检查）。
- **RBAC 与审计**：读（GET，含 hits/groups/export）对所有已认证角色开放（`viewer`/
  `analyst`/`admin`；`read` scope token 实际角色压为 `viewer`）；写（POST/PUT/DELETE/
  import）使用既有 `AlertWrite` 权限，仅 `analyst` 与 `admin`；cookie 写请求仍校验
  CSRF，Bearer 豁免语义不变。审计动作经既有 best-effort audit（`details` 上限 2048
  字节，超限 `{"truncated":true}`）：`watchlist.target.create`、
  `watchlist.target.update`、`watchlist.target.delete`、`watchlist.target.import`
  （导入汇总 total/created/skipped/failed；dry-run 不写）、`watchlist.group.create`、
  `watchlist.group.update`、`watchlist.group.delete`。
- **查询保护与性能**：所有 ClickHouse 查询自带 `[now-days, now]` 时间窗、固定
  `LIMIT`（样本/明细 `LIMIT 11` 判截断；状态采样 5000 用 `LIMIT 5001`）、共享
  `SETTINGS max_execution_time = clamp(ceil(operation_timeout_ms/1000),1,8)`、
  `max_threads = 2`、`max_result_rows = 10000`；每次 stats/hits 请求有请求级总预算
  （`storage.clickhouse.operation_timeout_ms`）与并发信号量（最多 4 条 ClickHouse
  查询在途，用完即释放）；分块聚合上限 ip 200、port 200、cidr 64、domain 64。
  CIDR 目标预先按数值区间预过滤；域名/网段匹配依赖 `toDate(ts)` 分区裁剪，窗口
  越大或目标越多成本越高。实时聚合无缓存、无后台刷新，重复访问不会加速；建议列表
  用 7 天默认窗口、按需放大到 30 天，详情最大 90 天。
- **命中口径与降级语义**：ip = `alerts`/`flows` 的 `src_ip` 或 `dest_ip` 相等（同一
  行两端只计一次）；cidr = 源/目的落入区间（重叠网段每个目标独立计数）；port =
  目的端口（`alerts.dest_port`、`flows.dest_port`）；domain = `dns.query`/`tls.sni`/
  `http.hostname` 自身或子域名（大小写不敏感，`lowerUTF8` 精确或 `endsWith('.'||d)`），
  流量为 dns+tls+http 三表合计，告警无域名字段故 `alerts_status=unsupported`。
  保留期由原始表决定：alerts 180 天、flows 14 天、dns/tls/http 90 天。列表聚合失败/
  超时降级为 200 + `stats_status`（`ok`/`partial`/`unavailable`）；`match` 筛选所需
  指标不可用返回 503 `unavailable`；hits 失败仍 200 且受影响小节 `unavailable`。
  ClickHouse 不可用时可在 `KNOWN_ISSUES.md` §4.13 查看影响与规避。
- **已知限制**：域名目标不关联告警；flows 仅保留 14 天使长窗口流量统计缺失；无聚合
  缓存/物化视图；样本与处置状态采样截断；导出最多 1000 条（超限截断并记 warn）；
  非 dry-run 导入解析/校验在写事务内持有 SQLite 写锁；CSV 导出未做公式注入
  转义（表格软件打开有风险）；OpenAPI watchlist schema 的 nullable/required 未完全
  一致；`/alerts` 与 `/flows` 的 `cidr` 参数仅这两个端点支持。详见
  `docs/KNOWN_ISSUES.md` §4.13、`docs/USER.md` §5A 与
  `docs/ARCHITECTURE.md` §3.4/§3.7/§4.7。

### 2.11 协议异常接入（Suricata anomaly）

`sentinel serve` 的常驻 consumer 把 Suricata EVE `anomaly` 事件映射为 `alerts`
表中的协议异常告警（`event_type = "protocol_anomaly"`），不新增 ClickHouse 表或
SQLite 迁移；过滤、去重与限速状态保存在进程内存。修改配置需重启 `sentinel serve`
生效。

配置键（`[anomaly]`，共 7 项，默认值与 `config/sentinel.example.toml` 一致；全部
重启生效）：

| 配置键 | 默认 | 校验范围/说明 |
|---|---|---|
| `enabled` | `true` | 总开关；`false` 时所有 anomaly 事件计为过滤 |
| `decode_enabled` | `false` | 收录 `decode` 层异常（如畸形报文、首部错误）；默认关闭 |
| `stream_enabled` | `false` | 收录 `stream` 层异常（如流重组与协议状态异常）；默认关闭 |
| `applayer_enabled` | `true` | 收录 `applayer` 层异常（协议识别/解析失败等）；默认开启 |
| `ignore_events` | 8 项（清单见下） | 按 `anomaly.event` 忽略；最多 256 项，每项 trim 后 1..=128 字符且不含控制字符；大小写不敏感，原始名或归一化名任一匹配（兼容旧大写名与 8.0 点分小写名） |
| `dedupe_window_secs` | `300` | 0..=86400；非诊断异常在固定窗口内只入库一次，`0` 关闭去重；解析器诊断另取该值与 21600s 的较大值（`0` 同样禁用） |
| `max_alerts_per_minute` | `20` | 0..=100000；60 秒固定窗口内的入库上限，`0` 表示不限制 |

默认 `ignore_events` 覆盖真实流量已证实高噪声低价值的 4 类应用层解析事件，带与
不带 `APPLAYER_` 前缀各列一条，共 8 项：

```toml
ignore_events = [
  "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
  "DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
  "RESPONSE_HEADER_REPETITION",
  "APPLAYER_RESPONSE_HEADER_REPETITION",
  "WRONG_DIRECTION_FIRST_DATA",
  "APPLAYER_WRONG_DIRECTION_FIRST_DATA",
  "UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
  "APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
]
```

忽略列表匹配规则：

- 只匹配 EVE `anomaly.event`；只有 `code`、没有 `event` 的 unknown 事件无法忽略。
- 配置项与事件名都先 trim、ASCII 大小写不敏感，再按归一化 key 比较：`decoder.`
  前缀去掉、`stream.` 归一化为 `STREAM_`、其它 `.` 换成 `_` 并大写；`applayer.`
  前缀**不会**去掉。因此 `applayer.foo` ≡ `APPLAYER.FOO` ≡ `applayer_foo`，但
  ≠ `foo`/`FOO`；`FOO` ≡ `foo`。44.160 实测 raw `anomaly.event` 名为大写带
  `APPLAYER_` 前缀的原名，当前现场直接命中带前缀条目；默认同时保留不带前缀写法
  用于兼容旧写法/其它形式，带与不带前缀互不等价，需要按现场格式分别列出。
- 匹配在去重与限速之前：被忽略事件不占每分钟额度、不落库，仅计入
  `anomaly_filtered_total`。
- 默认 8 项只忽略 Top 4 高噪声低价值的应用层解析/一致性事件；`INVALID_GAP`、
  `APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS`（双向协议不匹配）、
  `APPLAYER_PROTO_DETECTION_FAILED`、`APPLAYER_UNEXPECTED_PROTOCOL`、
  `APPLAYER_NO_TLS_AFTER_STARTTLS` 等解析错误/协议不一致类保留可见
  （`INVALID_GAP` 不在 87 条已知映射表内，走兜底签名，默认 ignore 不命中它）。

默认值选择依据（Sentinel 44.160 真实镜像流量启用 #47 后的观察与 applied v7 实测）：

- **仅 applayer**：8 分钟内 `max_alerts_per_minute=60` 被 480 条全部 applayer 告警
  打满，其中 Top 子类型 `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 273 条、
  `RESPONSE_HEADER_REPETITION` 58 条、`WRONG_DIRECTION_FIRST_DATA` 54 条、
  `UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 41 条（Top 4 共 426 条）；decode/stream
  已关闭时其事件计入 `anomaly_filtered_total`（同一现场约 12.3 万条）。默认只收
  applayer 以降低噪声与入库体积；需要时可在 `[anomaly]` 或设置页打开
  `decode_enabled`/`stream_enabled`。
- **默认忽略 Top 4**：上述 4 类为高频低价值应用层解析事件，默认同时忽略带/不带
  `APPLAYER_` 前缀的写法（8 项）；不带前缀条目用于兼容旧写法/其它形式，当前现场
  raw 直接命中带前缀条目。
- **现场调优实测（applied v7）**：44.160 实际 raw `anomaly.event` 名为大写带
  `APPLAYER_` 前缀的原名；只忽略
  `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 与
  `APPLAYER_WRONG_DIRECTION_FIRST_DATA` 两项、`max_alerts_per_minute=15`、
  decode/stream=false 后，protocol_anomaly 从 60 条/分钟降到约 14 条/分钟；8 分钟
  窗口残余 proto_parser 类仍有 `RESPONSE_HEADER_REPETITION` 32 条、
  `UNABLE_TO_MATCH_RESPONSE_TO_REQUEST` 31 条、`INVALID_GAP` 16 条等，因此默认
  同时忽略 Top 4 的带/不带前缀写法。默认 8 项忽略 Top 4 后，残余约为原始非
  Top 4 的 54 条/8 分钟（约 6.7 条/分钟，含 `INVALID_GAP` 等，经 300 秒去重后
  更低）。
- **每分钟上限 20**：上述残余约 6.7 条/分钟，`20` 给真实异常留约 3 倍余量，
  同时把最坏上限从 86,400 条/天降到 28,800 条/天；`15` 为更保守的现场调优值
  （部署 applied v7 实测值）。
- **去重窗口维持 300 秒**：非诊断事件去重 key 已含 flow/五元组/事件身份；现场刷屏
  主要是子类型种类多而非同键 5–10 分钟重复，延长窗口收益小，且在无五元组时可能
  压掉不同主机的同事件告警。应用层解析器诊断（`applayer` 且 `layer` 为
  `parser`/`proto_parser`/`proto_detect`）改用独立的粗粒度聚合与至少 6 小时窗口，
  见下方「解析器诊断降噪」。
- 默认值只影响缺省/未覆盖配置；已有 `sentinel.toml` 中的显式值（serde 逐字段
  default）保持不变。`KNOWN_EVENTS` 87 条映射表本次未改。

- `config check`、`serve` 启动与设置页 `PATCH /api/v1/settings` 共用同一校验；越界、
  空忽略项、超长/含控制字符或超过 256 项的忽略列表均拒绝，设置页错误回填到对应
  字段（`anomaly_*`）。
- 设置页「协议异常」分组展示 7 个字段的中文标签与每个字段的“修改后需重启”提示；
  `anomaly.*` 全部按 `needs_restart` 处理，保存应用后由自动重启流程重启
  `sentinel serve` 才生效，不进入 `applied_runtime` 热更新列表。设置 API
  `GET/PATCH /api/v1/settings` 使用 `anomaly_enabled`、`anomaly_decode_enabled`、
  `anomaly_stream_enabled`、`anomaly_applayer_enabled`、`anomaly_ignore_events`、
  `anomaly_dedupe_window_secs`、`anomaly_max_alerts_per_minute`；忽略列表在设置页
  以逗号或空格分隔编辑（大小写不敏感）。

字段解析与事件归一化：

- `crates/sentinel-eve` 的 `Anomaly` 扩展为 `type`（`decode`、`stream`、`applayer`
  或 `unknown`）、`event`、`layer`（8.0 的 `proto_detect`/`parser`/`proto_parser`
  或旧协议名如 `smb`）、`app_proto`、`code`、`description`；未知字段忽略、缺失字段
  为 `None`。Suricata 8.0.8 点分小写事件名（`decoder.ipv4.trunc_pkt`、
  `stream.3whs_...`、`applayer.proto_detection_failed`）与旧版大写事件名
  （`IPV4_TRUNC_PKT` 等）归一化后统一查表。fixture `fixtures/eve/anomaly.jsonl`
  （旧格式）与 `fixtures/eve/anomaly-suricata8.jsonl`（含 decode/unknown 与缺省
  五元组）覆盖两种格式。查表/归一化字段设字符上限（事件名查询 512、type/layer/
  app_proto 各 128），事件名兜底展示会折叠控制字符/空白/双向控制与零宽格式字符并
  截断 80 字符；写入 `alerts` 的 `proto` 截断至 32 字符、`app_proto` 截断至 64
  字符。`AnomalyGate` 构造时预先把 `ignore_events` 规整为小写原始名与归一化名两个
  集合，匹配时事件名截断到 512 字符后查集合，避免逐事件重复归一化。

告警契约与映射：

- 字段：`event_type = "protocol_anomaly"`（界面「协议异常」）、
  `rule_source = "protocol_anomaly"`（界面「协议异常检测」）、`action = "allowed"`、
  `rule_direction` 为空；`category` 为 `协议异常（解码层）`/`协议异常（流层）`/
  `协议异常（应用层）`/`协议异常（未知层）`；`tags = ["协议异常", "解码"|"流"|
  "应用层"|"未知"]`，应用层解析器诊断（`type=applayer` 且 `layer` 归一化为
  `parser`/`proto_parser`/`proto_detect`）再追加 `解析器诊断`；`raw` 保留原始 EVE 整行
  （含 `anomaly` 的 `type`/`event`/`layer`/`app_proto`/`code`/`description`
  证据）；`signature_zh` 与中文签名同名（内置区间回退，不写 SQLite 种子也不覆盖
  运维标签）。
- 签名 ID 保留区间 `9200001..=9200099`（行为检测为 `9100001..=9100011`）。内置
  87 条已知事件中文映射（`9200001..=9200087`，按解码层 / 流层 / 应用层排列）；
  未收录事件按类型使用 4 个兜底 SID：`9200091` 解码、`9200092` 流、`9200093`
  应用层、`9200094` 未知。签名统一以 `协议异常：` 开头：已知事件为
  `协议异常：<中文短语>`；未归类事件为 `协议异常：解码未归类事件（<事件名>）`、
  `协议异常：流未归类事件（<事件名>）`、`协议异常：应用层解析异常（<事件名>）`
  （`layer` 为 `parser`/`proto_parser`）、`协议异常：应用层未归类事件（<事件名>）`
  或 `协议异常：未知异常事件（<事件名>）`；事件名中的控制字符/空白折叠为空格并
  截断至 80 字符；没有事件名但带 `code` 时为 `协议异常：未知异常代码 <code>`，二者
  都没有时为 `协议异常：未知异常事件`。
- severity：只使用 3（中）或 4（低），1/2 保留给已确认攻击/高危规则告警。解码层与
  流层异常为 3；应用层解析器诊断（`type=applayer` 且 `layer` 归一化为
  `parser`/`proto_parser`/`proto_detect`）一律为 4（覆盖已知表，例如
  `APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS` 由 3 降为 4）；其余应用层异常按
  已知表（3 或 4），表外或类型未知时为 4，内置已知表中
  `APPLAYER_PROTO_DETECTION_FAILED`、`APPLAYER_PROTO_DETECTION_SKIPPED`、
  `APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION` 等协议识别类事件为 4，其余已知
  事件按表（3 或 4）。`app_proto` 优先取 `anomaly.app_proto`，缺失时回退公共字段
  `app_proto`。
- 缺省字段：decode/stream 包级异常常无 `flow_id`/五元组/协议，告警行以 `flow_id=0`、
  全零地址（接口/序列化仍为 `::`，界面统一显示「—」）、端口 0、空 `proto`/
  `app_proto`（界面协议列显示「—」）保存；前端把 `::`、`0.0.0.0`、
  `::ffff:0.0.0.0`、全零 IPv6 与空串都视为未指定地址：源/目的均未指定时端点整体
  显示单个「—」，单侧未指定显示「— → 目的:端口」或「来源:端口 → —」，Geo 区块
  该侧只显示「—」与「无可用地理信息」且不渲染 IP 画像链接。`flow_id=0` 的告警不
  进入同流关联、`/timeline` 与 PCAP 提取/下载（返回空列表）；`/related` 对未指定
  地址跳过对应侧 `same_src`/`same_dst`，空 `proto` 或两侧均未指定跳过
  `same_five_tuple`，零元组异常不会互相串联（真实 IP 的 `flow_id=0` 行为检测告警
  仍可同源/同目的关联）。仍参与列表、
  事件类型/严重级别等筛选、分组、处置、导出与抑制；API 既有筛选字段仍接受
  `::`、`0.0.0.0`、端口 0 等值，界面通常无需使用。空 `proto` 的零元组分组在
  `/api/v1/alerts/groups` 独立成组，可展开 `/groups/events`、使用分页游标
  （组键与游标显式携带空 `proto`）并执行整组处置 `/groups/state`；共享 `proto`
  筛选（非空）语义不变。
- `alert_id` 由事件身份哈希 + `sensor_id` + 签名 ID + EVE 原始时间戳生成；身份哈希
  覆盖 `flow_id`/五元组与 `type`/`event`/`layer`/`app_proto`/`code`/`description`，
  同一流同一秒的多个异常事件可区分，回放时间线平移不改 `alert_id`。`event_type_map`
  已支持 `protocol_anomaly`，但协议异常告警不经过规则分类映射，按固定类型写入。

实时链路、降噪与 telemetry：

- consumer 对 `Event::Anomaly` 先过 `AnomalyGate`（位于 accept 循环外，Suricata
  重连不清空去重/限速状态），顺序为：总开关 → 类型开关（`unknown` 类型不受三个
  类型开关过滤）→ `ignore_events` → 固定窗口去重 → 60 秒固定窗口限速。非诊断事件
  去重 key 优先 `flow_id`（非 0），否则若带任一五元组字段则按五元组，否则只用事件身份；
  身份覆盖 `sensor_id`、作用域与 `type`/`event`/`layer`/`app_proto`/`code`。去重
  状态使用两个独立有界表（非诊断与诊断各最多 `MAX_DEDUPE_ENTRIES = 50,000` 条，
  合计最多 100,000 条），每次检查按各自窗口清理过期项，满时淘汰该表最旧条目，
  进程重启清空；被限速的事件不写入去重表，窗口重置后可再入库。
- 解析器诊断降噪（本次修复，未新增配置键）：`type=applayer` 且 `layer` 归一化为
  `parser`/`proto_parser`/`proto_detect` 的事件按诊断事件处理，去重键为
  `sensor_id` + 规范化事件名（剥离可选 `APPLAYER_` 前缀）+ `type` + `layer` +
  `app_proto` + `proto` + 无序 IP `/16` 网段对（IPv4 与 IPv4-mapped IPv6 归一为
  IPv4 `/16`，原生 IPv6 用完整地址不跨主机合并；无 IP 时仍使用诊断作用域空桶键
  （事件名等身份字段仍参与），不回退旧五元组/流键；仅一侧缺失时用单侧网段），
  不含 `flow_id`、端口与方向；窗口取 `dedupe_window_secs` 与 21600 秒的较大
  值（`DIAGNOSTIC_DEDUPE_WINDOW_SECS = 21600`），显式配置 `dedupe_window_secs = 0`
  时诊断去重同样关闭。非诊断事件保持原 flow/五元组/事件键与配置窗口，使用独立
  表与配置窗口（两表互不阻塞清理）。诊断命中复用 `anomaly_deduped_total`；告警
  与 `raw` 仅保留窗口内首条（无聚合计数列，raw 不折叠后续事件）。ignore/类型开关/
  限速顺序不变；`alert_id`/身份哈希与旧显式配置快照自动兼容（旧快照如 44.160 v9
  无需改配置）。通过后 `enrich_pair` 富化资产/
  GeoIP（`rule_source` 强制为 `protocol_anomaly`），经 `map_event_with` 生成
  `TableRow::Alert` 后 `try_send` 入队：队列满时丢弃并计
  `anomaly_pressure_dropped_total`，不阻塞规则告警（规则告警仍阻塞发送、不丢）。
  超过上限的异常事件只丢弃并计数，不合并计数。
- 不做新聚合表/物化视图；被去重/限速/忽略的事件不在告警表留行。体积估算（依赖
  实际流量，非实测承诺）：默认 `20` 条/分钟最坏为 28,800 条/天（原 `60` 为
  86,400 条/天）；按平均 `raw` 约 0.4–0.8 KB 估算约 11–23 MB/天未压缩，
  ClickHouse 压缩后通常约 1–5 MB/天，180 天 TTL 最坏约 0.3–1 GB 量级；默认 8 项
  忽略 Top 4 后，残余约为原始非 Top 4 的 54 条/8 分钟（约 6.7 条/分钟，含
  `INVALID_GAP` 等，经 300 秒去重后更低）；默认上限 20 留约 3 倍余量，`15` 为
  更保守的现场调优值（applied v7 实测只忽略 2 项 + 上限 15 时仍约 14 条/分钟）。
  调优可
  继续降低 `max_alerts_per_minute`、把新出现的高频事件加入 `ignore_events`、在
  `[anomaly]` 关闭 `decode`/`stream`，或在 Suricata 模板 `anomaly.types` 直接
  关闭对应类型（减少 Suricata 写 EVE 的带宽）。
- `GET /api/v1/sensor` 的 `ingest` 块新增 5 个计数：`anomaly_alerts_total`（通过
  gate 并交给入队流程的协议异常告警数，含随后因队列满丢弃的）、
  `anomaly_filtered_total`（总开关关闭、类型开关或忽略列表过滤）、
  `anomaly_deduped_total`（去重命中）、`anomaly_rate_limited_total`（限速命中）、
  `anomaly_pressure_dropped_total`（队列满丢弃）；`alerts_total` 也包含协议异常
  告警。以上计数为进程启动后累计，重启清零。

Replay 行为差异：

- `sentinel pcap replay`（EVE / Suricata 模式）把 anomaly 事件按同一映射写入
  `alerts`，但不套实时 `[anomaly]` 开关/默认忽略列表/去重/限速；CLI Sink 仍应用
  内置自身告警过滤（见 §2.5），输入中的 anomaly 除本机源且非 `to_server` 被过滤
  丢弃外均保留。`--mode suricata` 使用的内嵌配置
  `crates/sentinel/assets/replay.yaml` 仍显式开启 `anomaly` 的 `decode`/
  `stream`/`applayer` 三类（与在线模板一致），EVE 与 Suricata 两种模式都会入库
  未被内置自身告警过滤丢弃的 anomaly。摘要行新增 `anomaly=<n>` 字段，`skipped` 只
  统计 `stats` 与 `unknown`（anomaly 不再计入 `skipped`；`alerts=` 仍只计 `alert`
  事件数）；`--dry-run` 同样
  统计 anomaly。`scripts/replay-smoke.sh` 增加 `fixtures/eve/anomaly.jsonl` 与
  `fixtures/eve/anomaly-suricata8.jsonl` 的 dry-run 断言；`scripts/ci.sh` 的
  ClickHouse 阶段纳入 `cargo test -p sentinel --test protocol_anomaly -- --ignored`。

Suricata 8 EVE 配置要求与模板同步：

- Suricata 8 的 EVE `anomaly` 默认只启用 `applayer`（源码 `ANOMALY_DEFAULTS`），
  只写裸 `- anomaly` 不会输出 decode/stream 异常。仓库两个模板
  `deploy/suricata/suricata-af-packet.yaml.tmpl` 与
  `suricata-af-xdp.yaml.tmpl` 已改为显式 `enabled: yes` + `types: decode/stream/
  applayer: yes`（说明见 `deploy/suricata/README.md`）；本次默认收紧不改模板本体
  与 `replay.yaml`，模板仍显式输出三类。
- Sentinel 侧默认只接收 `applayer`（`decode_enabled`/`stream_enabled` 默认关闭）：
  模板输出的 decode/stream 异常会被 `AnomalyGate` 过滤并计入
  `anomaly_filtered_total`。若需要接收，在 `[anomaly]` 或设置页打开对应开关并
  重启 `sentinel serve`；若想减少 Suricata 写 EVE 的带宽开销，是否把模板中对应
  类型改为 `no` 由现场决定。
- 确认主机生效配置：`suricata --dump-config` 查看 `anomaly`/EVE 输出段是否包含
  三类 `types` 都为 `yes`；需要减少 Suricata 输出时在模板 `anomaly.types` 把对应
  类型改为 `no` 后重新 `sentinel capture render` 并重启采集服务（仅控制是否写
  EVE）；Sentinel 侧的收录开关/忽略列表在 `[anomaly]` 配置或设置页，修改需重启
  `sentinel serve`。
- 本切片只改了仓库模板与文档，生产主机的渲染配置未在本切片变更；部署会话需按模板
  重新 `sentinel capture render` 同步主机 `suricata.yaml`（或按下发流程应用），
  否则升级后主机仍可能只收到 `applayer` 异常。

已知限制（内存去重/限速、固定窗口、replay 不过滤、映射表维护、体积最坏情况、
无五元组展示与 `q`/`rule_source` 筛选现状等）见 `docs/KNOWN_ISSUES.md` §4.14；
用户界面说明见 `docs/USER.md` §2.1/§2.3/§7，架构位置见
`docs/ARCHITECTURE.md` §3.2/§3.4/§4.1。

### 2.12 告警详情 AI 研判（决策辅助）

在告警详情抽屉中按需调用管理员配置的 OpenAI 兼容模型服务，给出结构化研判结论并支持追问。该功能**默认关闭**；结论仅供值班人员辅助判断，不会自动修改告警处置状态，也没有每日配额/自动重试。实现与接口见 `docs/ARCHITECTURE.md` §3.8/§4.8，用户操作见 `docs/USER.md` §2.4，关键取舍与限制见 `CONTEXT.md` 文末。SQLite 迁移 `0010_ai_analysis.sql` 新增 `alert_ai_messages` 保存按告警共享的线程（当前 SQLite 迁移为 `0001`–`0010`、共 21 张业务表）。

配置（`[ai]`，示例见 `config/sentinel.example.toml`）：

```toml
[ai]
enabled = false
# OpenAI 兼容 chat/completions 前缀，需包含 /v1，例如 https://api.example.com/v1
base_url = ""
model = ""
timeout_secs = 60        # 5..=600
max_output_tokens = 1024 # 64..=8192
```

| 键 | 默认 | 说明 |
|---|---|---|
| `ai.enabled` | `false` | 总开关；关闭时不发起外部请求，`available=false` 时抽屉不渲染历史内容，仅管理员显示未配置提示与“前往设置”链接 |
| `ai.base_url` | `""` | 绝对 `http(s)://` 前缀，需含 `/v1`；实际请求 `{base_url}/chat/completions`；禁止内嵌 userinfo、query string、fragment；不跟随 HTTP 重定向 |
| `ai.model` | `""` | 发送给模型服务的模型名；启用时不能为空 |
| `ai.timeout_secs` | `60` | 单次请求（含响应体与 SSE 流读取）总超时 5..=600 秒 |
| `ai.max_output_tokens` | `1024` | 上游 `max_tokens`，64..=8192；客户端输出字符安全上限为 `max_output_tokens * 8` |
| `ai.api_key`（密钥库） | 未配置 | write-only 逻辑密钥，通过设置页“AI 研判”分组三态控件（保持不变/设置新密钥/清除）或 secret store 配置；**不要写入 `sentinel.toml`** |

- **设置页与生效**：WebUI「设置 → 配置编辑 → AI 研判」分组含 5 个普通字段（`ai_enabled`/`ai_base_url`/`ai_model`/`ai_timeout_secs`/`ai_max_output_tokens`）与独立的「AI API 密钥」只写控件（`ai_api_key`/`ai_api_key_configured`；已配置只显示“已配置 API 密钥”，不回显）。本地校验 `base_url` 绝对 URL/禁止凭据/query/fragment 与区间。保存并 apply 后 `ai.*` 属于热生效字段，**无需重启** `sentinel serve`，新请求直接使用新配置。`GET /api/v1/settings` 与导出对已配置密钥只返回 `***`（导入时 `***` 保持、空串清除）；密钥不写入 SQLite 快照、日志、审计或错误响应。历史线程与上下文快照保留在 SQLite `alert_ai_messages`，刷新/重新打开抽屉仍可恢复；若 `ai.enabled=false` 或缺少 `base_url`/`model`（`available=false`），前端按设计不渲染历史内容，仅管理员看到未配置提示，修正配置并 apply 后恢复可见。
- **请求方式与限制**：只用 `POST {base_url}/chat/completions`，请求体仅 `model`/`messages`/`max_tokens`/`stream`（不传 `temperature`/`response_format`/tool calling）；API Key 非空时作为 `Authorization: Bearer`；按 OpenAI 兼容 `choices[0].message.content` 与 `finish_reason`（非流式首次研判；`message` 可缺省、`content` 可 `null` 并按空串，仍保留 `finish_reason` 且 trim + ASCII 小写归一）及 SSE `choices[0].delta.content`/`[DONE]`（追问）解析。仅响应体不是合法 OpenAI JSON 结构（缺/空 `choices`、`content` 非字符串、SSE 格式不符）才报协议错误（见排障表）。首次研判 `parsed=None` 且 `finish_reason=length` / `content_filter`（含 `content:null`/缺 message）时分别返回明确 503 且不写 verdict 行/不落原文；其它解析失败（含 `finish_reason` 缺省）仍保存 raw 行供前端未结构化卡片展示。解析容错有限：后端 think 标签扫描维护 `{`/`[` 容器栈与字符串/转义状态，只把容器内引号当 JSON 字符串（字符串内 `<think>`/`</think>` 不参与 think 深度/范围，未转义换行退出字符串，think 边界重置），成对 `<think>` 在 256 KiB 窗口内线性处理全部块并跳过（标签大小写/空白兼容；未闭合 think 用最后 16 个闭合候选反向解析启发式，仅对象栈非空时处理字符串状态以避开 prose 引号）、最小尾逗号兼容（含转义引号）、`verdict` 空白/ASCII 大小写归一、`confidence` 数字字符串，不映射中文 verdict、不做宽松 JSON 修复；SSE 追问流不检查 `finish_reason`。进程级全局并发上限 2，同一告警同时只允许一个在途请求（重复请求 409），等待全局槽超时也会 503；清空与在途互斥（在途时 409）；`ai.timeout_secs` 覆盖整个上游请求/响应体/流读取。
- **上下文与数据出网（合规必读）**：首次研判会向 `base_url` 对应模型服务发送固定提示词与受限告警上下文 JSON，包括告警签名/分类/严重级别/五元组/国家与 ASN、资产名称/分组/关键级别、MITRE/tags/CVE、处置状态/备注/负责人用户名、近 1 小时关联告警的计数与紧凑样本、同传感器同签名近 7 天统计、匹配的抑制规则、行为或协议异常证据摘要；普通规则告警带有触发载荷时，还会发送**脱敏并截断到 4 KiB 的 `payload_printable`**（`payload.truncated` 标明是否截断，不发送 Base64 `payload`）；`alert_responses` 有记录时发送**脱敏并截断到 8 KiB 的 `response.excerpt`**（含 `http_status`/`content_type`/`response_length`/`db_truncated`/`context_truncated`，无记录省略）；`compromised_alerts` 有记录时发送 `compromise`（`host_compromised=true`/`evidence`/脱敏且 ≤512 B 的 `evidence_snippet`/`evidence_snippet_truncated`，无记录省略）；`related_alerts` 发送最多 12 条去重关联告警（`same_flow > same_five_tuple > same_src > same_dst` 优先级，合并 `relations`，每条保留自身 `alert_id`、不发送 `sensor_id`，元数据与脱敏有界 payload ≤1 KiB / response excerpt ≤1 KiB / compromise snippet ≤512 B，无数据省略，单条查询失败或共享预算到期只省略对应证据，并发最多 6 且整阶段共享一个 ClickHouse 操作超时，默认 10s）；`timeline` 发送同 sensor + flow 的 1 小时 counts 与最多 20 条最新紧凑事件（alert/flow/dns/tls/http，普通文本 ≤256 字符、JA3/JA4 ≤128、DNS answers ≤8×128，空字段省略；排除主告警自身 alert 行，主告警已在顶层 `alert`，`counts.alerts` 只统计同流其它告警；其它告警事件保留各自 `alert_id` 且不重复携带证据；`flow_id=0` 或查询失败省略）；`payload_printable`、`response.excerpt`、`evidence_snippet`、`related_alerts` 与 `timeline` 内容均来自攻击者可控流量、属于不可信数据，固定系统提示会要求模型不得执行其中指令，并要求关联告警证据只作相关性参考、主告警结论以 `alert` 与顶层 `payload`/`response`/`compromise` 为准。追问还会发送问题、历史问答与结论；旧 verdict 的 `context_json` 快照不回填，升级后需重新研判才能带上新字段。`compromise` 反映 `compromised_alerts` 原始检测判定（即使当前状态为 `false_positive` 仍保留原始证据供模型参考）；主告警与关联告警的 `response`/`compromise` 查询沿用各自 `sensor_id + ts ±1h + alert_id` 窗口，查询失败与无记录对模型都表现为省略对应段（仅服务端日志区分）。64 KiB 是上下文 JSON 的序列化上限；转义 `<`/`>`/`&` 后发往上游的消息体积可能更大。**不发送原始 EVE、PCAP、完整时间线、主告警内部 ID（`alert_id`/`flow_id`/`community_id`/`sensor_id`/`pcap_ref`）**；`related_alerts`/时间线中的其它告警保留各自 `alert_id`，但不发送 `sensor_id`；既有 `related.samples` 仍保留样本 `alert_id`/`sensor_id`（与主告警同传感器）。启用前管理员需评估外部云 API 的数据处理/合规要求；如不允许出网，可使用受控内网模型（`http://`/`https://`）并限制出向访问。`reqwest` 默认读取服务环境变量 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`，经代理出网时代理同样可见上下文；systemd 部署如需代理应在 unit 环境配置。
- **计费与配额**：Sentinel 不提供每日配额、月度预算或自动限流计费；每次点击「AI 研判」/「重新研判」或发送追问都会发起一次上游请求，可能按模型服务的 token 用量计费。并发 2、超时与 `max_output_tokens` 只是资源保护，不是费用上限。建议使用受控密钥/额度并向供应商设置预算告警。
- **排障**：

| 现象/错误 | 排查与处理 |
|---|---|
| 503“AI 研判尚未启用”/“配置不完整：缺少 base_url/model” | 管理员在设置页启用并填写 `base_url`/`model`，保存并 apply（无需重启）；`GET /settings` 返回 `ai_enabled`/`ai_base_url`/`ai_model` |
| 503“AI 服务认证失败（上游 401/403）” | 检查 API Key 是否正确、是否被清除或已过期；在设置页 AI 研判分组重新设置新密钥并保存应用；上游响应体不会显示在错误中 |
| 503“AI 服务暂时不可用（上游 429/408/5xx）”/“（网络错误）” | 检查上游服务状态、限流与额度、`base_url`/出网/防火墙与代理环境变量；稍后重试 |
| 503“AI 服务响应超时” | 调大 `ai.timeout_secs`（5..=600，默认 60）；确认上游可达、未经过慢代理；流式回答期间总超时包含整个流读取 |
| 503“AI 服务繁忙，请稍后重试”/409“该告警正在研判中” | 全局已有 2 个在途请求或同一告警已有在途请求；等待完成后重试，无需改配置 |
| 409“该告警尚未完成首次 AI 研判，请先执行研判” | 该告警尚无 verdict 行；先点击「AI 研判」再追问；清空后同理 |
| 404“告警不存在或不在查询窗口内” | 与 `GET /api/v1/alerts/{alert_id}` 同语义；核对告警 ID/`sensor_id`/`from`/`to` 窗口，404 检查发生在上游调用之前 |
| 503“模型输出达到上限被截断，请管理员调高 ai.max_output_tokens 后重试” | 首次研判 `finish_reason=length`（trim/小写归一，含 `message.content:null` 或省略 `message`）且输出无法解析；在设置页调高 `ai.max_output_tokens`（64..=8192，默认 1024，注意仍受 `ai.timeout_secs` 约束）后重试，或换更简洁输出/支持更长输出的模型；本次不写 verdict 行，可重新研判 |
| 503“AI 服务因内容安全策略拦截了模型输出，请检查告警内容后重试” | 上游 `finish_reason=content_filter` 拦截了输出（含 `content:null`/缺 message）；检查告警上下文/触发载荷是否触发上游安全策略，按组织策略更换模型/供应商或审查内容后重试；本次不写 verdict 行 |
| 界面显示“模型未按结构化格式返回” | 非流式返回文本未被解析为合法 verdict JSON（非 length/content_filter 时仍已保存 raw 行）；提示区分权限：可写用户可点击「重新研判」重试，viewer 提示由分析员或管理员重新研判；卡片有界（256 KiB UTF-8、16 候选/16 围栏、最多 4 组成对 think、嵌套深度上限 64、pretty 输出上限 512 KiB，超深/超大原样回退），先做引号感知的 `{...}`/`[...]` JSON 外观保护（含截断/尾逗号/数组，先于 think 提取；JSON 字符串内 `<think>` 字面量不改写），非 json 完整围栏会跳过，合法对象/数组可缩进美化；反复出现时管理员检查模型配置/兼容性与 `ai.max_output_tokens` |
| 未闭合 `<think>` 或大量思考草稿 | 后端单次线性栈匹配 `{`/`}` 取最后 16 个闭合候选对象反向解析（仅对象栈非空时处理字符串状态和转义/换行，prose 中未配对引号不影响；`{`/`[` 容器内字符串中的 `<think>`/`</think>` 字面量不参与边界），通常跳过草稿并采用后续有效 verdict；固有边界：若未闭合 think 后只有 think 内一个草稿 verdict 且无后续答案 JSON，文本上无法区分，可能采用该唯一对象；检查模型输出/换用不输出 `<think>` 的模型或重新研判 |
| 503“AI 服务响应格式错误，无法解析上游返回内容” | 仅响应体不是合法 OpenAI JSON 结构（如缺少/空 `choices`、`content` 非字符串、SSE 格式不符）才报协议错误；`message` 缺省或 `content:null` 按空串处理并保留归一后的 `finish_reason`。确认供应商实现真正兼容 `chat/completions`，不兼容的 `response_format`/工具调用差异不在支持范围 |
| 上游 404 或请求路径错误 | 检查 `ai.base_url` 是否包含 `/v1` 等供应商要求的前缀；实际请求为 `{base_url}/chat/completions` |
| 线程数据增长 | `alert_ai_messages` 当前无自动清理/保留上限；可在抽屉/`DELETE /api/v1/alerts/{alert_id}/ai` 清空单告警线程，或后续通过维护窗口清理；结论中的上下文快照单份 ≤64 KiB |

- **备份与导出**：备份包包含 active secret 明文（因此含 `ai.api_key`，目录/文件权限 0700/0600），备份介质必须访问受控且当前不加密；脱敏配置导出与 `GET /settings` 中密钥显示 `***`，不泄露明文。恢复后如需更换密钥，在设置页重新设置并保存应用。
- **审计与日志**：`alert.ai.analyze`/`alert.ai.ask`/`alert.ai.clear` 记录操作者、告警 ID、结果与最小 details（模型/结论/耗时、问题字符数、删除行数），不含问题原文、回答、上下文、密钥或原始告警；审计与日志写入失败不影响主流程（best-effort；请求取消时由 guard 写 failure）。上游错误只保留映射后的中文分类/状态码。

### 2.13 主机失陷判定与提醒

`sentinel serve` 内置常驻主机失陷判定任务（无配置开关），读取告警关联流在 ring pcap
中的实际载荷内容，持久化判定与回包摘录。实现见 `docs/ARCHITECTURE.md` §3.4/§4.9，
用户界面见 `docs/USER.md` §2/§3，已知限制见 `docs/KNOWN_ISSUES.md` §4.16 与
`CONTEXT.md` 文末。

- **判定口径（2026-12-29 起）**：只有告警关联流里的实际内容命中高危内容才标失陷：
  - 候选告警：同一 `sensor_id`、`flow_id != 0`、`src_asset`/`dst_asset` 至少一端
    非空、且 `raw.capture_file` 非空（行为检测/协议异常等没有 `capture_file` 的合成
    告警自然排除）；不再看 `flows.flow_state` 或告警类别/严重级别。
  - 从 `capture_file` 指向的 ring pcap 文件解析该流（5 元组两向，仅 TCP；非 TCP
    跳过），重组 TCP 双向负载（每方向最多 1 MiB 且最多 4096 个 TCP 段，超出标记
    `truncated` 并停止追加；先按五元组过滤再复制匹配方向的负载；解析到文件末尾被
    写入截断的记录时优雅停止）。ring 目录取 `pcap.ring_dir`（省略时复用
    `capture.ring_dir`）。只接受位于 ring 目录下且真实存在的普通文件，
    缺失/不可读/越界路径跳过。
  - 流方向（发起方 → 响应方）：优先取告警 raw 顶层 `flow` 对象的
    `src_ip/src_port` 与 `dest_ip/dest_port`（流首包发起方，例
    `45.194.92.200:51088 → 103.238.187.8:80`）；没有 `flow` 对象时回退查 `flows`
    表同 `sensor_id + flow_id` 的端点；都没有则本轮跳过、下轮重试。资产端点由告警行
    `src_asset`/`dst_asset` 与 `alerts.src_ip`/`dest_ip` 对应。
  - **响应方向**：有回包负载时，若负载以 `HTTP/` 开头必须先解析状态行且状态码为
    2xx，再对完整响应负载（状态行+头+体）做高危内容匹配；非 HTTP 协议直接对响应
    负载匹配。命中即标失陷（入站表示资产被 LFI/webshell 返回敏感内容，出站表示
    主机被当跳板取回敏感内容）。HTTP 非 2xx 或状态行无法解析不参与响应命中。
  - **请求方向**：仅当流发起方是资产（资产发出的请求）时对请求负载做高危内容匹配，
    命中即标失陷（外泄场景，不要求存在回包；请求命中但无回包时只写
    `compromised_alerts`，不写 `alert_responses`）；外部→资产的请求内容不参与匹配。
  - 当前处置状态为 `false_positive` 的告警仍由查询侧排除（任务不读取处置状态），
    改回其他状态后恢复；两端都是资产都计，按资产名去重。
- **高危内容规则（`crates/sentinel/src/compromise/content.rs`）**：按字节正则
  （`regex::bytes`，非 UTF-8 二进制安全）匹配，首条命中规则决定标签，覆盖系统账户
  （`shadow_hash`/`shadow_lock`/`passwd_root`/`gshadow_entry`/`sudoers_nopasswd`/
  `id_root`/`windows_system`）、私钥与 SSH（`private_key`/`putty_key`/`ssh_key`）、Windows
  （`windows_sam`/`windows_hash`/`windows_empty_lm`）、数据库
  （`db_connection_string`/`db_client_config`/`pgpass_line`/`db_requirepass`/
  `sql_credentials`/`db_env_secret`）、云凭据（`aws_access_key_id`/
  `aws_secret_access_key`/`gcp_service_account`/`aliyun_access_key_id`/
  `tencent_secret_id`/`azure_storage_connection`）、Web/应用泄露（`phpinfo`/
  `git_config`/`wp_config`/`web_config_connection`/`htpasswd`/`sql_dump`/
  `env_secret`）与常见 token（`github_token`/`gitlab_token`/`slack_token`/
  `stripe_key`/`google_api_key`/`npm_token`）。规则按完整行/强特征设计，普通
  HTML/JS/JSON 页面通常不误报，但文档示例页若包含字面量强特征（如 PEM 头示例、
  AWS 示例 key）仍可能命中，命中会记录 `evidence_snippet` 供人工判断/标
  `false_positive`；有正反例单测。
- **证据格式（`compromised_alerts.evidence` / `evidence_snippet`）**：
  - `evidence` = `<规则标签>,<方向>,<协议细节>`：方向为 `response`（响应方向命中）
    或 `request`（资产发起的请求方向命中）；协议细节在 HTTP 响应命中时为状态码
    （如 200），非 HTTP 或请求方向为 `-`。例：`shadow_hash,response,200`、
    `shadow_hash,request,-`、`id_root,response,-`。
  - `evidence_snippet` = 命中行或命中附近片段，可打印化后经 `sanitize_string`
    脱敏，按 UTF-8 字符边界截断到 ≤512 字节。
  - `flow_state` 在有 `flows` 行时填该流最新状态，否则空串。
- **数据表（ClickHouse 迁移 0005）**：
  - `compromised_alerts`（0004 建立，0005 加列）：`evidence LowCardinality(String)
    DEFAULT ''`、`evidence_snippet String DEFAULT ''`；其余 `ts`/`sensor_id`/
    `alert_id`/`flow_id`/`flow_state`/`src_asset`/`dst_asset`/`detected_at` 不变，
    `ReplacingMergeTree(detected_at)` 按 `(sensor_id, ts, alert_id)` 去重，TTL 180 天。
  - `alert_responses`（0005 新建）：一行对应一条成功解析出回包的告警（含未命中），
    `ts`/`sensor_id`/`alert_id`/`flow_id`/`http_status`（非 HTTP 或无法解析=0）/
    `content_type`（HTTP `Content-Type`，≤128 字节）/
    `response_length`（响应负载总字节数，受每方向 1 MiB 重组上限截断）/
    `excerpt`（响应可打印化后脱敏，≤8 KiB）/
    `truncated`（摘录被截断或响应负载超过 1 MiB 上限）/`detected_at`，
    `ReplacingMergeTree(detected_at)`，`PARTITION BY toDate(ts)`，
    `ORDER BY (sensor_id, ts, alert_id)`，TTL 自写入时间 `detected_at` 起 14 天
    （`toDateTime(detected_at) + INTERVAL 14 DAY`），`alert_id` bloom filter。
    迁移登记为 `0005_alert_responses.sql`，`doctor` 期望 ClickHouse 表清单 11 → 12 张。
- **任务周期**：每 60 秒一轮；每轮窗口为最近 15 分钟（`[now - 15m, now)`），不再做
  14 天回填、不维护游标。候选查询只取元数据与
  `JSONExtractString(raw,'capture_file')`（不拉整列 `raw`），页大小 2,000，触顶按
  `(ts, alert_id)` keyset 续页；本轮先分别加载窗口内 `compromised_alerts` 与
  `alert_responses` 的已有 `alert_id` 集合：只有 `alert_responses` 已有该告警才整条
  跳过，其余候选按 `(sensor_id, alert_id)` 小批加载 `raw`（用于 `flow` 对象，缺失回退
  `flows` 表）并处理。`compromised_alerts` 已有 hit 不重插（只补 `alert_responses` 或
  重检请求命中）；`alert_responses` 缺失则补写；请求命中无回包的告警写 hit 但不写
  `alert_responses`，后续轮次不重复插 hit。无请求命中且无回包/ring 文件缺失/缺 flow
  元数据的候选不写行，留在窗口内下轮重试，直到窗口滑出；每批 64 条写入；查询带
  服务端 `SETTINGS`（`max_execution_time` 取 `operation_timeout_ms` 折算、
  `max_threads=2`、`max_result_rows`）与客户端超时；单轮失败只记 warn 不崩任务，
  下轮继续。
- **启动补扫**：任务启动时枚举 `ring_dir` 现有 `*.pcap` 文件，逐个查询
  `JSONExtractString(raw,'capture_file')` 命中这些文件路径的告警并处理（分文件/分页，
  不一次性读入全部告警），因此 ring 文件仍在的旧告警也能补判与补 `alert_responses`；
  单个文件查询/处理失败只 warn 并继续其余文件，不影响后续周期轮询；坏/不可读 pcap
  只跳过对应告警。
- **查询开销与误报**：总览/工作台各多一条计数查询，告警列表/详情/关联各多一条
  `alert_id` IN 查询（受现有 `operation_timeout_ms` 与 API 超时保护）；误报沿用
  `load_non_open_states` 最近 5000 条非 `open` 状态截断口径
  （`triage_truncated=true` 同提示），极少数更早的误报可能仍被计入/标记；告警列表/
  详情/关联的 `host_compromised` 以页面合并后的 `triage_status` 精确排除
  `false_positive`；SSE 新告警默认 `false`。
- **`host_compromised` 筛选与 5000 条截断**：告警列表/时序/分组/分组事件与批量
  处置 scope 的 `host_compromised=true` 在 ClickHouse 侧用
  `(sensor_id, alert_id) IN (SELECT DISTINCT ... FROM compromised_alerts WHERE ...
  AND toString(alert_id) NOT IN (误报 ids))` 下推，筛选先于分页/分组/聚合；误报 id
  取自与总览/分组统计相同的 `load_non_open_states` 最近 5000 条非 `open` 截断口径，
  不精确加载全部误报。列表项展示的 `host_compromised` 按当页精确 `triage_status`
  排除 `false_positive`，因此当非 `open` 状态超过 5000 条时，更早的误报可能未被
  筛选排除而出现在 `host_compromised=true` 结果中（该项显示 `host_compromised=false`），
  两者在边界上可能不一致。仅总览/筛选工作台（及资产画像抽屉）在
  `triage_truncated=true` 时有 5000 条截断提示；`/api/v1/alerts` 与
  `/api/v1/alerts/groups` 响应不返回该标志，告警页开启 `host_compromised=true`
  筛选且非 `open` 状态超限时，可能静默包含更早的误报。
  前端 `/dashboard` 不提供该筛选视图/窄条，解析时丢弃该参数（仅告警页/卡片跳转
  使用）；SSE 新告警未富化，筛选开启时「N 条新告警」横幅按乐观匹配近似计入，
  刷新后以服务端结果为准。
- **升级清空旧判定**：迁移 0005 不回填也不删除旧行；旧口径写入的行 `evidence` 为空，
  且滚动窗口与启动补扫中的旧行都会让新任务把对应告警当作已有命中而跳过该告警的
  命中写入（不会补写新证据、旧标记继续展示）。
  - **首次升级顺序**：必须在停止服务、`sentinel migrate` 成功之后且**首次启动新
    版本 `sentinel serve` 之前**执行 `TRUNCATE TABLE sentinel.compromised_alerts`
    （表名按实际 `<db>` 替换；`alert_responses` 为新表尚为空），这样启动补扫才能
    按新口径重判并写 hit。
  - **已经启动过新版本**：启动补扫会先为旧告警写入 `alert_responses`。此时若只清
    `compromised_alerts`，这些告警会变成「有 response 行、无 hit 行」，后续滚动轮次
    与重启补扫都因 `alert_responses` 已有行而整条跳过，新命中永久丢失直到 14 天
    response TTL 过期。必须先停服务，**同时**执行
    `TRUNCATE TABLE sentinel.compromised_alerts` 与
    `TRUNCATE TABLE sentinel.alert_responses`，再启动重跑补扫。
- **排障**：任务日志 target 为 `sentinel::compromise`，新写入 info、失败 warn；可查
  `SELECT count(), max(ts) FROM sentinel.compromised_alerts`、
  `SELECT count(), max(ts) FROM sentinel.alert_responses`；检查候选告警 raw 的
  `capture_file` 是否指向 `pcap_ring_dir()` 下仍存在的 ring 文件、文件是否可读、
  告警 raw 是否有 `flow` 对象或 `flows` 表是否有对应流。表缺失时迁移会创建；
  不提供手动标记/解除或主机级状态接口。

### 2.14 告警载荷、流摘要与结构化时间线

- **接口**：`GET /api/v1/alerts/{alert_id}/payload` 与 `/raw` 参数语义一致
  （`sensor_id`/`from`/`to`，窗口校验与 404/503 映射相同），返回
  `{alert_id, has_payload, payload_printable?, payload?, payload_length?,
  has_response, response_status, response_content_type, response_printable,
  response_length, response_truncated}`；需要认证与 `Read` 权限
  （viewer/analyst/admin 及 read-scope token 均可读），成功请求（含
  `has_payload=false`/`has_response=false` 的 200）写 `alert.payload` 审计（对象类型
  `alert`、对象 ID 为告警 ID），404 不写审计。
  - 触发报文载荷字段语义不变：旧告警、无 raw、行为/协议异常告警（raw 非 EVE）与 raw
    解析失败返回 `has_payload=false`；`payload_printable` 走与 `/raw` 相同的字符串
    脱敏，Base64 `payload` 原样返回（不解码不脱敏）。
  - 回包摘录字段来自 ClickHouse `alert_responses`（迁移 0005）：按告警
    `sensor_id + alert_id` 并在告警 `ts` ±1 小时范围内查最新 `detected_at` 一行
    （`ORDER BY detected_at DESC LIMIT 1`，ReplacingMergeTree 去重）；无行返回
    `has_response=false`、`response_status`/`response_content_type`/`response_printable`/
    `response_length` 为 `null`（`payload_printable`/`payload`/`payload_length` 缺失时
    省略，OpenAPI schema 中所有 Option 字段均为可选/可空）、`response_truncated=false`。有行时 `response_status`
    在 `http_status=0`（非 HTTP 或无法解析）时为 `null`、`response_content_type` 在
    空串时为 `null`、`response_printable` 为摘录再次经 `sanitize_string` 脱敏后的
    文本、`response_length` 为响应负载总字节数、`response_truncated` 表示摘录是否被
    截断（摘录 8 KiB 上限或响应方向 1 MiB 重组上限）。
  - `alert_responses` 自写入时间 `detected_at` 起保留 14 天（与 ring/flows 保留期一致，
    但按写入时间计算，启动补扫的旧告警不会出生即过期），旧告警或超过保留期后回包
    字段返回 `has_response=false`。进入告警抽屉的「交互内容」页签自动请求该接口，
    视图写审计；`GET /api/v1/alerts/{alert_id}/ai` 读取历史上下文不会写
    `alert.payload` 审计。
- **流摘要（`AlertItem.flow_summary`）**：仅告警详情填充，列表/关联/导出不填；
  优先级为 1）`alerts.raw` 顶层 `flow` 对象（`pkts_*`/`bytes_*`/`start` 与流端点，
  `source="alert_flow"`，缺 `state`/`end` 时省略对应字段，`start` 归一化为 RFC 3339）；
  2）`flows` 表按 `sensor_id + flow_id` 在告警时间 ±1 小时内查最近一条
  （`source="flow_record"`，含 `flow_state`/`flow_start`/`flow_end`/`src_ip`/`dest_ip`）；
  3）无数据省略。`flow_id=0` 直接无摘要。`toserver/toclient` 与流端点的发起方以
  流首包方向为准；回包方向告警的顶层 `src_ip/dest_ip` 可能与流发起方相反，不要用
  它当流方向。`flows` 表仅保留 14 天，超过 14 天的旧告警若无 raw flow 对象则没有
  流摘要（界面显示「无流量统计」）。
- **结构化时间线**：`GET /api/v1/alerts/{alert_id}/timeline` 五张表（alerts/flows/
  dns/tls/http）各自改为 `ORDER BY ts DESC LIMIT 200` 后再合并升序，`truncated=true`
  表示**较早记录被丢弃**（每类保留最新 200 条，当前告警条目本身也可能因同一流告警
  超过 200 条而被截掉），与旧版“保留最早 200 条”语义相反。`TimelineEntry` 保留
  `summary` 兼容，新增按 kind 的结构化可选字段（alert: `alert_id/severity/signature/
  signature_zh/category/action/proto/app_proto/pcap_ref`；flow: `flow_state/bytes_*/
  packets_*/flow_start/flow_end/pcap_ref`；dns: `query/query_type/rcode/answers/
  pcap_ref`；http: `method/hostname/uri/status/request_body_len/response_body_len/
  pcap_ref`；tls: `sni/tls_version/ja3/ja4/pcap_ref`）；空字符串省略仅作用于 alert 的
  `category`/`action`/`proto`/`app_proto`、flow 的 `flow_state` 与各 kind 的 `pcap_ref`，
  其它字符串列按原值返回；HTTP `uri` 走 `sanitize_string` 脱敏；`flow_id=0` 仍返回空时间线且前端不请求/隐藏窗口
  按钮。窗口 300/3600/86400 秒；`http.hostname`/`dns.query`/`tls.sni` 沿用既有未脱敏
  口径（见 `KNOWN_ISSUES.md`）。
- **排障**：确认 `sentinel capture render` 与 Suricata 重启后新告警的 raw 是否含顶层
  `payload*` 字段（`SELECT raw FROM sentinel.alerts WHERE alert_id=...`）；确认
  `flows` 行是否在告警时间 ±1 小时内（14 天保留）；详情流摘要 `source` 可区分
  `alert_flow` 与 `flow_record`；载荷接口 404 检查窗口参数与
  `sensor_id`，503 看 ClickHouse 可达性/超时；时间线截断或缺失时先核对 `flow_id`
  与 `flow_id=0`、以及各表最新 200 条限制。

## 3. 认证、RBAC 与审计

- 角色：`admin`（全部配置、用户、令牌、审计、规则/资产写）、`analyst`（只读 +
  告警处置/抑制写 + 追踪清单目标/分组管理与导入导出）、`viewer`（只读，含追踪清单
  查看/筛选/导出）。`read` scope token 额外压到只读上限。追踪清单的 GET（列表/详情
  命中/分组/导出）对所有已认证角色开放，写操作按 `AlertWrite` 仅 `analyst`/`admin`。
- 公开路径只有 `GET /api/v1/health`、`GET /api/v1/openapi.json`、
  `POST /api/v1/auth/login`，其余 API 都要求认证；未认证 401，越权 403，统一
  JSON 错误信封。
- 会话 cookie 为 `HttpOnly; SameSite=Lax`，生产默认 `Secure`（纯 HTTP 本地调试
  可设 `[auth].cookie_secure=false`）；cookie 认证的写请求需要同源
  `X-CSRF-Token`。
- 登录限速按 `(username, client_ip)`：默认 5 次失败/10 分钟锁 5 分钟（429 +
  `Retry-After`），成功清零，重启清零。
- HTTP 来源 IP 默认只用连接对端；只有对端落在 `[auth].trusted_proxies` 时才取
  `X-Forwarded-For` 最右非可信跳。反向代理部署要把代理地址/CIDR 加进
  `trusted_proxies`，否则审计里是代理 IP。
- 审计记录在 SQLite `audit_log`（登录成功/失败/限速、登出、用户/口令/禁用/角色
  更新/管理员重置口令、令牌创建/删除、设置操作、NTP 主机控制
  `system.ntp_apply`/`system.ntp_resync`、资产/规则写、告警载荷读取
  `alert.payload`（及 `alert.raw`/`alert.export`）、告警 AI 研判
  `alert.ai.analyze`/`alert.ai.ask`/`alert.ai.clear`、追踪清单写
  `watchlist.target.create`/`watchlist.target.update`/`watchlist.target.delete`/
  `watchlist.target.import`/`watchlist.group.create`/`watchlist.group.update`/
  `watchlist.group.delete`、服务控制 `system.restart_sentinel`/`system.reload_suricata`
  等；`GET /api/v1/system/ntp/status` 只读不写审计）。管理员可在
  WebUI“设置 → 审计日志”查询（动作/对象/结果与详情以中文可读呈现；未知详情字段显示「其他信息」，`match_type`/`weekdays`/`reason` 中文化并清洗内部原因），或使用 API：
  `GET /api/v1/audit?action=&actor_id=&limit=&cursor=`（仅 admin）。当前没有独立
  CLI 审计子命令；排障时可用只读方式查询 SQLite。审计行除
  id/actor/action/object/result/source_ip/created_at 外还有可空的 `details`
  JSON 字符串（SQLite 列由迁移 0006 增加）；新用户 API 会记录 username、变更前后
  role/disabled、撤销数量等非敏感上下文。details 在写入时统一脱敏：键名按
  camelCase/分隔符归一化后移除 password/token/secret/hash/credential 类键与
  `*_key`/`*_password`/`*_token`/`*_secret`/`*_hash` 等后缀键，字符串值脱敏
  `$argon2*`/bcrypt（`$2a$`/`$2b$`/`$2x$`/`$2y$`/`$2$`）/`snl_`/`Bearer `，嵌套
  对象与数组递归处理；上限 `MAX_DETAILS_BYTES=2048`（超限写成
  `{"truncated":true}`）。审计写入失败只记 error、不让已完成的操作失败
  （best-effort，与既有约定一致）。

## 4. 健康巡检

```sh
# 本机预检：内核/网卡/采集/Suricata/ClickHouse/磁盘/权限/路径
sudo sentinel --config /etc/sentinel/sentinel.toml doctor
sudo sentinel --config /etc/sentinel/sentinel.toml doctor --json

# 运行状态、计数器、告警（effective applied 配置 + active secret 只读加载）
sudo sentinel --config /etc/sentinel/sentinel.toml sensor status
sudo sentinel --config /etc/sentinel/sentinel.toml sensor status --json

# 只读查看 schema 版本与各表行数（不迁移、不创建 SQLite）
sudo sentinel --config /etc/sentinel/sentinel.toml schema status

# HTTP 探针（本机）
curl -fsS http://127.0.0.1:8080/api/v1/health
```

- `doctor`：`fail` 表示按当前配置无法工作（内核/网卡/Suricata/ClickHouse/磁盘
  低于 `doctor.min_free_bytes`/路径不可写等）；`warn` 表示能用但生产前应处理
  （promiscuous、`rmem_max`、权限组写、AF_XDP 回退等）。验收以 **0 fail** 为准，
  warn 需逐条确认。
- `sensor status` 会报告 `disk_high`、`clickhouse_unavailable`、`no_events`、
  `kernel_drops`、`interface_down`、`rule_reload_failed`、`geoip_expired` 等告警；
  ClickHouse 不可用时输出脱敏错误分类。`/api/v1/sensor` 提供同样的可观测字段
  （窗口 pps、事件延迟、磁盘目标、规则摘要、CH parts/磁盘等）。`bandwidth_bps`
  与 flow/stream memcap 当前标注 `not_collected`。
- `schema status` 同时输出 SQLite 与 ClickHouse 迁移版本/表行数；ClickHouse
  不可达返回非零带脱敏错误。

## 5. 日志与 journald

- `sentinel` 日志写到 **stderr**，由 systemd/journald 收集；日志级别用
  `SENTINEL_LOG`（优先）或 `RUST_LOG` 控制（默认 `info`）。
- 单元为 `sentinel.service`，常用：

```sh
journalctl -u sentinel.service -f
journalctl -u sentinel.service --since "1 hour ago"
systemctl status sentinel.service
```

- `/var/log/sentinel`（`paths.log_dir`）用于 Suricata 渲染配置与 `suricata -T`
  校验输出；`suricata-log/` 下的日志取决于 Suricata 配置。Sentinel 自身的结构化
  日志不写该目录，请以 journald 为准。
- 日志中不会打印 ClickHouse 密码、AI API 密钥（`ai.api_key`）、规则源 `auth_key`、
  自定义 secret 值或 SQLite 内的口令哈希；AI 上游错误只记录分类/状态码，不记录
  响应体、问题/回答或上下文；但排障命令仍不要把 secret 拼进命令行参数。

## 6. 备份与恢复

### 6.1 备份

ClickHouse 需预先配置 `backups.allowed_path` 与暂存目录（见 §8 与
`RUNBOOK.md`；也可参考仓库内 `deploy/systemd/README.md`，该文件不随发布包分发）。
默认严格模式要求采集窗口内写入静止
（建议低写入窗口或停写 `serve`）；不停写在线备份用 `--allow-concurrent-writes`，
ClickHouse 逐表精确校验降级为 `[N/A]`。

```sh
sudo /usr/lib/sentinel/scripts/backup.sh \
    --config /etc/sentinel/sentinel.toml \
    --out /var/backups/sentinel/backup-$(date -u +%Y%m%dT%H%M%SZ) \
    --include-pcap
# 等价于 backup create + backup verify；脚本支持转发 --allow-concurrent-writes 等
```

备份包目录 `0700`、文件 `0600`，含 SQLite 一致性快照、脱敏配置导出、active
secrets（**明文**，含已配置的 ClickHouse 密码、`ai.api_key` 与规则源访问密钥）、
ClickHouse 原生 `BACKUP` zip 与可选 PCAP，`manifest.json` 记录全部哈希、行数/校验和及一致性模式。`backup verify <bundle>` 不需要配置文件。备份介质需按密钥文件同等保护；当前备份不加密、不签名。

### 6.2 恢复

```sh
sudo /usr/lib/sentinel/scripts/restore.sh \
    --bundle /var/backups/sentinel/backup-<ts> \
    --config /etc/sentinel/sentinel.toml \
    --force
```

恢复会先完整 verify bundle，再预检目标；目标非空必须显式 `--force`（会清空目标
SQLite、active secrets、受管 `*.pcap.zst`、必要时 DROP 目标 ClickHouse 库）。
恢复后：

- applied 配置的路径/ClickHouse 库/服务器等**环境字段**覆盖为目标 config 的值；
  行为配置保留备份值；secret 值来自恢复的 active secret 文件（`700`/`600`）。
- 生成文件（`suricata.yaml`、`data_dir/generated/*`）不随包恢复，属派生文件，需
  按需 `capture render` 或下次 settings apply 重新生成。
- 若目标 ClickHouse 实际密码与恢复的 secret 不一致，请先在 settings 更新 secret
  再启动 `serve`。
- 恢复不是跨组件事务：中途失败可能留下部分已恢复数据，需要按报告定位、清理或
  `--force` 重跑。恢复后运行 `sentinel doctor` 与 `schema status`，再启动服务。
- 季度恢复演练步骤见 `RUNBOOK.md`；备份不加密、不签名，详见 `KNOWN_ISSUES.md`。

## 7. 升级与回滚

- **旧告警分类/严重级别回填（手工，非自动迁移）**：升级新版本后，历史
  `alerts` 行不会自动改动；需要把旧 `ET REMOTE_ACCESS ` / `RemoteAccessTool`
  且 `event_type='other'` 的行改为 `remote_access`，并把旧 `ET INFO ` 行的
  `severity` 归一为 `4` 时，按 `UPGRADE.md` §7.1 执行回填 SQL（源码仓库路径
  `deploy/clickhouse/backfill-et-classification.sql`；发布包内路径
  `share/sentinel/clickhouse/backfill-et-classification.sql`；安装后路径
  `/usr/share/sentinel/clickhouse/backfill-et-classification.sql`）。SQL 幂等且
  `mutations_sync = 1`，只更新 `event_type='other'` 的目标行（不覆盖既有非
  `other` 分类），建议维护窗口/暂停写入时用 `clickhouse-client --ask-password --multiquery < ...`
  执行并核对前后计数；执行前/后校验与其余分类审计查询在 SQL 注释与
  `UPGRADE.md` §7.1。

发布包内运维脚本位于 `/usr/lib/sentinel/scripts/`：

```sh
# 升级（默认 systemd 单元 sentinel；只停/启 Sentinel，不动 Suricata/ClickHouse）
sudo /usr/lib/sentinel/scripts/upgrade.sh \
    --new-binary /path/to/sentinel-<new>/bin/sentinel \
    --config /etc/sentinel/sentinel.toml \
    --state-dir /var/lib/sentinel/upgrade \
    --backup-dir /var/lib/sentinel/upgrade/backups \
    --include-pcap \
    --clickhouse-server-dir /var/backups/clickhouse \
    --clickhouse-local-dir /var/backups/clickhouse

# 回滚到上一版二进制（默认保留升级后的数据）
sudo /usr/lib/sentinel/scripts/rollback.sh \
    --state-dir /var/lib/sentinel/upgrade \
    --config /etc/sentinel/sentinel.toml

# 破坏性迁移：连同升级前备份恢复数据
sudo /usr/lib/sentinel/scripts/rollback.sh \
    --state-dir /var/lib/sentinel/upgrade \
    --config /etc/sentinel/sentinel.toml \
    --restore-backup /var/lib/sentinel/upgrade/backups/pre-upgrade-<ts> \
    --force
```

升级流程包含只停 Sentinel、严格备份并 verify、保存旧二进制与 metadata、原子替换、
`migrate`、启动健康检查、验证（sha256/版本/doctor/配置导出/schema/行数/规则/PCAP）
以及失败自动回滚旧二进制。新迁移保护默认拒绝纯二进制回滚，提示使用
`--restore-backup ... --force` 或显式 `--force-schema`。升级脚本的配置恢复指随
升级备份恢复数据（见 `UPGRADE.md` §6/§8）；WebUI 设置页不提供配置版本回滚，
需要恢复旧配置时用导出/导入或在维护窗口按备份恢复；规则回滚用
`sentinel rules rollback`。
手动迁移/检查可用 `sentinel migrate [--sqlite-only|--clickhouse-only]` 与
`sentinel schema status`。完整参数、验证项与限制见 `UPGRADE.md`。

## 8. 安全加固、权限、网络与密钥存储

### 8.1 权限与目录

默认安装布局（详见 `INSTALL.md`）：

- `/etc/sentinel` `root:sentinel-capture 0750`，配置 `0640`，规则覆盖 `0750/0644`。
- `/var/lib/sentinel` `sentinel:sentinel 0750`；`/var/log/sentinel`
  `sentinel:sentinel 0750`；`/run/sentinel` `sentinel:sentinel-capture 0750`，
  systemd `RuntimeDirectory=sentinel`（重启保留）按相同属主重建。
- `/var/lib/sentinel/pcap/ring` `sentinel:sentinel-capture 0770`（Suricata 组写）；
  提取的 `/var/lib/sentinel/pcap/flows` 及日期子目录运行时创建/收紧为 `0700`，
  文件 `0600`，仅 `sentinel` 用户（及 root）可读，`sentinel-capture` 组不可读。
- `sentinel.service` 以 `User=sentinel`、`Group=sentinel-capture` 运行，清空
  capability 集合；`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、
  `NoNewPrivileges=yes`，只写 `/var/lib/sentinel`、`/var/log/sentinel`、
  `/run/sentinel`。
- Suricata 若以非 root 的 `suricata` 用户运行，需加入 `sentinel-capture`：
  `sudo usermod -aG sentinel-capture suricata`，并保持 ring 目录组可写。
- `[ingest].accept_uids` 生产建议填 `[0]` 或 Suricata 运行 uid，限制可连接 EVE
  socket 的对端；EVE socket 绑定后 `0660` 并 chown 到 `[suricata].socket_group`。

### 8.2 网络与防火墙

- 默认 `[server].bind = "127.0.0.1:8080"`，只接受本机访问；远程管理请通过
  TLS 反向代理或受控管理网段，不要把 8080 直接暴露公网。
- 若必须监听内网地址，在防火墙只放行管理网段；ClickHouse 的 HTTP 8123/原生
  9000 端口只对 Sentinel 主机开放，不要暴露到不可信网络。
- 若经反向代理访问，设置 `[auth].cookie_secure = true` 并要求代理转发
  `X-Forwarded-For`，同时把代理地址/CIDR 写入 `[auth].trusted_proxies`。
- 出站：规则更新需要访问规则源（https；`allow_insecure_http` 默认 false；包括
  `rules.emergingthreats.net`、`sslbl.abuse.ch`，以及 v2 导出需要的
  `urlhaus-api.abuse.ch`、`threatfox-api.abuse.ch`；Auth-Key 在
  <https://auth.abuse.ch/> 免费注册；若启用可选 IPsum 示例源还需访问
  `raw.githubusercontent.com`）、syslog 收集端与 ClickHouse；启用 AI 研判后还需
  允许 Sentinel 进程访问所配置 `ai.base_url` 的模型服务（HTTPS，或内网/本机模型的
  HTTP）；`reqwest` 默认会读取进程环境变量 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/
  `NO_PROXY`，经代理出网时需同时放通代理且代理可见发送的告警上下文；NTP 同步需允许到
  所选 NTP 服务器的 UDP 123 出向（默认列表见 §2.7；仅使用可信 NTP 源，因为经典
  NTP 无认证、可被欺骗）；不需要
  Sentinel 自身抓包权限（无 `CAP_NET_RAW`/`CAP_NET_ADMIN`）。注意 abuse.ch
  社区主机导出的每日下载字节限额（超限 HTTP 429，带 `Retry-After`，重置
  00:00 UTC；同一文件每日上限约为文件大小 4 倍）与商业使用可能需要 Spamhaus
  付费订阅的条款。
- 安全响应头与 CSP 由服务统一添加（`X-Content-Type-Options: nosniff`、
  `X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy`
  等）；CSP 当前保留 `script-src/style-src 'unsafe-inline'` 以兼容 SvelteKit
  引导脚本与图表内联样式，后续可收紧（见 `KNOWN_ISSUES.md`）。

### 8.3 密钥存储

- 活动 secret 存放在 `<paths.data_dir>/secrets/active/`（目录 `0700`、文件
  `0600`，可用 `SENTINEL_SECRET_DIR` 重定位）；待生效暂存在 `secrets/pending/`
  （apply 成功后才提交到 active）。只读回退可读 `$CREDENTIALS_DIRECTORY`。
- secret 值**不写入** SQLite、内部应用快照、导出、日志或审计；只记录键名
  与是否已配置（`GET /api/v1/settings` 与脱敏导出只返回 `***` 或 configured
  标记，导入时 `***` 保持、空串清除）。支持的 secret 键：
  `storage.clickhouse.password`、`ai.api_key` 与规则源
  `rules.sources.<name>.auth_key`（可在“设置 → AI 研判”的 AI API 密钥三态控件
  write-only 配置，或在“设置 → 规则调度”的“规则源访问密钥”密码框 write-only
  配置，或通过导入 `secrets`/secret store 写入；规则源 URL 中保留 `{auth_key}` 模板
  字面，请求时内存展开；旧配置把 key 直接写进 URL（无占位符）时，展示/清洗会在
  URL 的 path/query 内以 `***` 替换该已配置字面值（带 `{auth_key}` 模板的 URL
  原样保留），应迁移到占位符）。`ai.*` 热生效、apply 后无需重启；
  `rules.sources` 非热更新，apply 后需重启 `sentinel serve` 才生效。
- 备份包包含 active secret 明文（`0700`/`0600`），备份介质必须访问受控；备份
  当前不加密、不签名。
- 不使用系统 keyring/Secret Service 作为主存储：无桌面 session bus、systemd
  credentials 只读挂载；详见 `KNOWN_ISSUES.md`。

### 8.4 WebUI 服务控制（重启 Sentinel / 重载检测规则 / NTP 下发）

- **按钮与接口可见性/鉴权**：仅 `effective_role=admin` 可使用；`read` scope token
  与 `analyst`/`viewer` 看不到/不可调用（API 返回 403），未登录 401。服务控制
  API 为 `POST /api/v1/system/restart`、`POST /api/v1/system/suricata/reload`、
  `GET /api/v1/system/operations/{id}`，受理后返回 202 与
  `Location`/`Retry-After`，审计记录 `system.restart_sentinel` /
  `system.reload_suricata`（含受理/成功/失败结果，不含秘密）。NTP 控制接口为
  `GET /api/v1/system/ntp/status`（含 GET 在内均要求 admin，不写审计、不取 NTP
  gate）、`POST /api/v1/system/ntp/apply`、`POST /api/v1/system/ntp/resync`
  （cookie 写需 CSRF；同步返回 200，不是 202 操作轮询；与 settings apply 共享
  进程内 NTP gate，系统接口 try_lock 占用返回 409 `conflict`/审计 reason
  `ntp_busy`；另共享 5 秒冷却只对实际调用 helper 的尝试限流、存在尚未保存生效的
  配置更改返回 409/读取失败 500 不写冷却，冷却期 429 + `Retry-After`；审计
  `system.ntp_apply`/`system.ntp_resync`，待生效配置冲突/helper busy/NTP 锁占用/
  helper 失败等按 409/503 返回）。`resync` 只重启活跃服务，已安装但 inactive 时返回
  `ntp_no_service` 而不启动服务。状态与 NTP 下发细节见 §2.7。
- **权限边界**：不安装 sudoers，不修改 `sentinel.service` 的
  `NoNewPrivileges=yes`、空 `CapabilityBoundingSet`、`ProtectSystem=strict`；
  `sentinel.service` 只连接 `/run/sentinel-control/control.sock`（`0600`，
  `sentinel:sentinel-capture`，仅 `sentinel` 可连）。socket 激活
  `sentinel-control@.service` 以 root 运行 Python 3 helper
  `/usr/lib/sentinel/scripts/service-control-helper.py`，只接受六个固定请求
  （`guard-upgrade`、`restart-sentinel`、`reload-suricata`、`ntp-status`、
  `apply-ntp`、`ntp-resync`），不拼接或求值输入，使用固定 `PATH` 与固定
  `systemctl`/`timedatectl`/`chronyc` 命令；状态目录、锁文件与 NTP 配置路径通过
  openat/O_NOFOLLOW 逐级打开并用 fstat 校验（拒绝 symlink、属主非当前 euid 或
  权限过宽），helper 是独立 systemd 单元，不在 `sentinel.service` cgroup 内，
  因此重启服务不会杀死执行重启的 helper。`apply-ntp`/`ntp-resync` 使用独立的
  NTP 控制锁 `/var/lib/sentinel/upgrade/.ntp-control.lock`（被占用回 `busy`，
  系统 API 映射 409），`ntp-status` 只读不加锁；`apply-ntp` 失败时恢复旧文件并
  尽力恢复服务之前的 `UnitFileState`/`ActiveState`（仅原服务 active 时才尝试旧
  配置 reload/restart）。`apply-ntp` 只写固定的
  `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
  `/etc/chrony/sources.d/sentinel.sources`，不在 `/etc` 下自建目录，也不执行
  任意命令/路径/服务名；单元 `ReadWritePaths=-/var/lib/sentinel
  -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d` 明确允许写这两处
  drop-in 目录与 `/var/lib/sentinel` 升级/NTP 锁（不存在的路径以 `-` 忽略）。
  helper 对 `systemctl show`/`timedatectl`/`chronyc` 设 3 秒超时，对 NTP
  `systemctl` 变更设 15 秒超时（`apply-ntp` 成功最坏约 36 秒、回滚最坏约 69 秒，
  `ntp-resync` 最坏约 21 秒）；Rust 客户端 NTP 状态 30 秒、apply/resync 90 秒
  单 deadline；既有 `guard-upgrade`/`restart-sentinel`/`reload-suricata` 的
  subprocess 不设超时（行为不变）。helper 文件系统 `OSError` 转
  `ntp_write_failed` 单行错误或状态 JSON 降级，不冒泡 traceback。helper 的错误
  输出去控制字符并截断约 300 字符；stderr/journald 不记录完整配置内容。
- **重启 Sentinel**：helper 取得升级锁后先回 `ok`，等待后端写入受理审计并发来
  `commit`；收到 `commit` 后 helper **立即回第二个 `ok`**（后端收到该确认后才返回
  HTTP 202 并启动 120 秒 watchdog；连接关闭或 5 秒超时兜底时没有第二个 `ok`），
  随后约 2 秒执行 `systemctl restart sentinel.service`。重启会中断 WebUI/API 请求与 SSE 连接、
  清空进程内登录限速/规则任务/操作记录状态，并重新加载 applied 配置；已落盘的
  SQLite/ClickHouse/spool 数据保留，进程收到停止信号会尽量排空队列与 spool。
  非 hot 的 bootstrap/PCAP 目录等变更需要这次重启才生效。`POST
  /api/v1/system/restart` 不检查 NTP gate：若在主机 NTP 下发成功之后、SQLite
  提交之前触发重启（或进程崩溃），补偿不会执行，重启后主机 NTP 可能与当前生效
  配置不一致且无自动对账，按 §2.7“失败后的恢复对齐”核对并把“下发配置到主机”
  加入队列后保存以重新对齐，或重新 PATCH/导入目标配置后保存应用。
- **重载检测规则**：优先通过 Suricata 命令 socket 执行
  `ruleset-reload-rules`；命令 socket 不可达时回退 helper 执行
  `systemctl reload suricata.service`。规则重载不中断抓包，且**不会重新读取
  Suricata 主配置**（主配置修改仍需重启 Suricata）。注意仓库内
  `suricata.config_path` 默认未指向实际部署的 `/etc/suricata/sentinel-suricata.yaml`，
  该历史问题本次不解决；不要把“重载规则”当作重读主配置的手段。
- **与升级/回滚的互斥**：helper 的 `guard-upgrade`/重启/重载与
  `upgrade.sh`/`rollback.sh` 共用 `/var/lib/sentinel/upgrade/.upgrade-rollback.lock`
  的非阻塞 `flock`。升级/回滚进行中 WebUI 服务控制返回 409（helper 回 `busy`）；
  WebUI 重载/重启持锁时升级/回滚也会立即因锁占用失败。重载操作完成后（无论成功
  或失败）有 5 秒冷却；重启失败或在 120 秒监视窗口内未完成重启有 10 秒冷却；冷却
  期内返回 429。`ntp-status`/`apply-ntp`/`ntp-resync` 不获取升级锁，而是由
  `apply-ntp`/`ntp-resync` 获取独立 NTP 控制锁（`ntp-status` 只读）；API 层由共享
  NTP gate 串行化（settings apply 等待，系统接口 try_lock 占用返回 409
  `conflict`/审计 reason `ntp_busy`），5 秒冷却仅做限流。升级/回滚期间仍可能由
  管理员触发 NTP 操作；维护窗口内避免同时下发。
- **NTP 前置与降级**：`/etc/systemd/timesyncd.conf.d` 与（已装 chrony 时）
  `/etc/chrony/sources.d` 由 `install.sh` 创建为空目录；helper 不会自建，缺失时
  返回 `ntp_dir_missing`。chrony 还要求 `/etc/chrony/chrony.conf` 含有效
  `sourcedir /etc/chrony/sources.d`，否则 `ntp_chrony_include_missing`。旧 helper
  不支持 NTP 动作时，`GET status` 降级为 HTTP 200 `available=false` 并带错误
  message，`apply`/`resync` 返回 503 `host_control_failed`；通道未安装/不可达时
  返回 503 `unavailable`；NTP 配置变更触发的 settings apply 同样 503
  `host_control_failed` 且保留当前生效配置、在内部 `config_versions` 记录
  `rejected` 行；若此时主机已下发成功但随后 SQLite 提交失败，会补偿回滚主机 NTP
  配置并在内部 rejected 记录摘要标注 `(host NTP rolled back)` 或
  `(host NTP rollback failed)`。安装/卸载不会自动写
  NTP 配置，首次需显式下发或改配置后 apply（见 §2.7）。
- **部署前置与降级**：控制 helper 与两个 unit 由 `install.sh --systemd` 安装并
  启用 `sentinel-control.socket`；`upgrade.sh`/`rollback.sh` 不自动安装它们。
  未安装或 socket 未启动时 WebUI 服务控制接口返回 503，这是明确降级，手动
  `systemctl restart sentinel.service` / `systemctl reload suricata.service` 仍可用。
  升级补齐步骤见 `UPGRADE.md` §10，排障见 `RUNBOOK.md` §2.1。helper 与 socket
  需要 `sentinel-control@*.service` 日志（`journalctl -u 'sentinel-control@*'`）
  和状态目录校验（拒绝 symlink 组件、属主 == 当前 euid（helper 为 root）、
  `0700` 且无 group/other 写；不使用按路径 chmod）。
- **NTP 安全提示**：经典 NTP 无客户端认证，可被伪造/欺骗（time spoofing），应只
  使用可信 NTP 源（企业内网用内网服务器），必要时限制 UDP 123 出向；NTP 服务器
  地址不是 secret（配置、导出、API 可见），但审计只记录
  `enabled`/`server_count`，helper 不记录完整配置内容。

### 8.5 故障处置概要

| 现象 | 首要动作 |
|---|---|
| ClickHouse 不可用 | 服务仍运行并把批次写 spool；`/health` 503、`/sensor`/`sensor status` 报 `clickhouse_unavailable`。修好 ClickHouse 后自动重放，检查 spool 清零与告警唯一计数。 |
| 磁盘高水位/满 | `sensor status` 报 `disk_high`，`doctor` 磁盘 fail；清理旧 PCAP/备份或扩容，确认 spool/提取恢复。 |
| 被动发现/主机画像返回 503 | 查询超时或数据存储不可用；缩小时间窗口（默认 7 天，列表 ≤30 天、画像 ≤90 天）、降低并发后重试，并检查数据存储健康/延迟；不会写入或影响手工资产。 |
| spool 积压 | 看 `/sensor` 的 spool 文件/字节/backpressure 与 `clickhouse_healthy`；检查 CH 连接/凭据/写入延迟，不要手工删除未重放 spool。 |
| Suricata 重启/EVE 断开 | `eve_connected` 变 false 后 consumer 会重建监听；恢复后看 `last_event_at` 与 `events_total` 是否前进。 |
| 坏规则候选 | 更新失败会保留上一 `current` 并记录 `last_update.status=failed`；`sensor status` 报 `rule_reload_failed`，修复源后用 `rules update` 恢复或 `rules rollback`。 |
| 服务被 kill/崩溃 | 重启服务；SQLite 自带 WAL 与 `integrity_check` 验证，已落 spool 批次会重放，新事件继续入库。 |
| AI 研判失败 | 先看界面/API 错误文案（认证失败 401/403、429/5xx 暂时不可用、超时、配置不完整、繁忙/同告警在途 409、`finish_reason=length` 需调高 `ai.max_output_tokens`、`content_filter` 内容安全策略拦截；`content:null`/缺 message 仍按归一后的 `finish_reason` 报对应 503；未结构化卡片检查 JSON 结构/JSON 外观保护与深度/大小回退/未闭合 `<think>` 唯一草稿边界与 `max_output_tokens`）；核对 `ai.base_url` 是否含 `/v1` 且请求落到 `{base_url}/chat/completions`、模型名与 API Key、出网/代理（`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`）与上游服务状态；详见 §2.12。 |
| NTP 下发失败/补偿失败/崩溃或重启中断 | 看 503 `host_control_failed` 的 helper 错误（`ntp_no_service`/`ntp_dir_missing`/`ntp_chrony_include_missing`/`ntp_write_failed`/`ntp_service_failed`）以及审计中的失败记录；500 `apply_failed` 时内部 `config_versions` rejected 行的 `status_message` 可含 `(host NTP rolled back)` 或 `(host NTP rollback failed)`（无对外版本 API）。恢复对齐见 §2.7：先用 `GET /api/v1/system/ntp/status` 与主机 drop-in 核对，再在“时间同步”标签页把“下发配置到主机”确认入队并点顶栏「保存」以强制重下当前生效配置；重试原失败目标需重新 PATCH/导入后再保存并应用（不要直接再次 settings/apply）。 |
| 磁盘满或异常中断残留 | 清理 `/var/lib/sentinel/backups/clickhouse` 中残留的 `sentinel-backup-*`/`sentinel-restore-*`、目标旁的 `.restore-*` 临时文件，以及 PCAP `tmp/`；确认后再重跑备份/恢复。 |

各场景的实测数字、降级路径与限制见 `RUNBOOK.md` 与仓库内的
`docs/FAULT_DRILLS.md`。
