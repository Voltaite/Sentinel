# Sentinel 用户指南

本文面向使用 Sentinel WebUI 的告警分析员与只读用户。管理员安装和配置见
`ADMIN.md`；已知限制见 `KNOWN_ISSUES.md`。WebUI 是嵌入二进制的静态站点，通过
同源 `/api/v1` 访问后端；页面默认中文。

界面与 CLI 人类可读输出中的时间按北京时间（UTC+8，固定 `Asia/Shanghai`，不依赖
浏览器/系统时区）显示为 `YYYY-MM-DD HH:mm:ss`，不带 `UTC` 后缀；空或无效时间
显示 `—`。行内紧凑展示保留短格式：时间线条目 `HH:mm:ss`、抑制列表到期
`YYYY-MM-DD HH:mm`（鼠标悬浮 title 为完整格式）；Dashboard 趋势横轴按桶粒度
使用短格式。CLI 文本输出（如 `user list`、`user token create/list`、
`geoip show/reload`、`rules status`/`rules list-sources`、`sensor status`）同理，
其中 `backup verify` 输出的 `created=` 为北京时间（`backup restore` 成功路径
不输出 manifest 明细，仅在验证失败明细中可见）；加 `--json` 时的输出与
API/JSON 响应仍保持 UTC RFC 3339，URL/API 请求参数 `from`/`to` 也仍是带时区的
RFC 3339。日志、SSE 原始时间字段、原始 JSON 展示与规则版本目录、备份文件名
等标识保持原样不换算。
界面文案与常见枚举（事件类型、严重级别、处置状态、动作、规则方向、资产关键级别、
MITRE 战术/技术及常见 Suricata 分类）以中文显示；字典未收录的值回退英文/原始标识，
不隐藏原值。告警签名的中文译文由服务端映射提供（按 `signature_id` 与签名原文精确
匹配），命中时在告警列表/详情与时间线显示中文标签，未命中或映射被清空时回退英文
签名原文。协议名（TCP/UDP/HTTP/TLS 等）、域名/URL、CVE、原始签名、IP/端口等保留
原值。签名映射由管理员按 `ADMIN.md` §2.4 维护。

## 1. 登录、会话与角色

- 浏览器打开 `http(s)://<server>:8080/`，未登录会跳转 `/login`。输入管理员创建的
  用户名和口令登录。系统没有默认账号、没有自助注册与“忘记密码”页面；忘记口令
  请联系管理员在 WebUI“设置 → 用户”重置口令，或由管理员在服务器上执行
  `sentinel user reset <name>`。管理员生成的临时口令只显示一次，请立即保存。
- 登录失败显示通用凭证错误，不区分用户名不存在或口令错误。连续失败会触发限速
  （429，页面显示需等待时间，最多 24 小时）。登录成功口令框会清空。
- 会话 cookie 为 `HttpOnly; SameSite=Lax`；生产默认 `Secure`，所以请使用 HTTPS
  或通过 TLS 反向代理访问。会话过期、被管理员改密/禁用/重置或令牌吊销时，下一次
  请求返回 401，页面自动回到登录页。
- 写请求（cookie 认证的非 GET/HEAD/OPTIONS）会自动带同源 `X-CSRF-Token`；若提示
  “凭证已过期，请刷新页面或重新登录”，刷新或重新登录即可。
- 顶部栏可退出登录（`POST /api/v1/auth/logout`）；退出失败会提示重试并保留登录态。

角色与权限（`effective_role`）：

| 角色 | 可做 | 限制 |
|---|---|---|
| `admin` | 全部读取与写入：告警 triage/抑制、资产与规则写、配置管理/apply/回滚/导入导出、用户管理（创建/改角色/启停/重置口令）、审计、令牌创建/吊销 | 不能删除用户；没有自助改密/首次登录强制改密 |
| `analyst` | 只读查看；告警状态与备注、创建/删除抑制；下载 PCAP | 不能改资产/规则/设置，不能看审计；设置页显示仅管理员可访问 |
| `viewer` | 只读查看与下载 PCAP | 所有写按钮禁用并显示只读原因；设置页拒绝访问 |

说明：

- `read` scope 的 API token 即使属于 admin 也按 `viewer` 只读处理；`write` scope
  仍受所属用户角色限制。
- 未认证访问 API 返回 401，已认证但越权返回 403；页面按错误信封显示中文说明。
- 本地开发可开启 `require_auth=false`（匿名 admin 模式），此时界面显示匿名标识；
  生产必须要求认证。

## 2. 告警页 `/alerts`

这是登录后的默认首页，也是主要 triage 工作区。

### 2.1 筛选与列表

- 筛选栏支持：时间预设（1h/24h/7d/30d）与自定义开始/结束时间（时间输入框按
  北京时间（UTC+8）解释；写入 URL/发给后端的 `from`/`to` 为带时区的 RFC 3339，
  非法日期会被拒绝）、`severity` 1–4 切换、`event_type`（可逗号分隔多选）、
  `sensor_id`、`asset`（源或目标资产名，可逗号分隔）、`asset_name`（单值精确
  资产名，不拆逗号，匹配 `src_asset`/`dst_asset` 完全相等）、`signature_id`（可
  逗号分隔）、`src_ip`、`dst_ip`、`dst_port`（0–65535）、`asset_group`、`status`
  与 `q`。
  `status` 取值 `open`（待处理，含从未处置的隐式 open）、`untriaged`（仅从未
  处置）、`acknowledged`、`closed`、`false_positive`。
- 筛选条件写入 URL，刷新、分享链接与浏览器前进/后退会恢复相同筛选和列表。
  URL 中非法的筛选值会显示“筛选条件无效”错误态且不会发非法请求。
- `q` 会写入 URL 并在界面标注“后端暂未实现全文检索”，后端当前忽略，不参与
  “已启用筛选”计数。
- 列表列默认依次为时间、级别、签名、告警次数、源→目的、协议、确认状态（窄屏按
  卡片展示关键字段）；“列显示”菜单可显示/隐藏时间、级别、处置状态、签名、告警
  次数、源→目的、协议与负责人列，偏好保存在浏览器 `localStorage`（至少保留一
  列）。移动端摘要同样遵循列偏好。列表直接显示合并后的处置状态（待处理/已确认/
  已关闭/误报），无需打开抽屉；首屏即取自列表接口返回的持久 triage 状态：本地已
  打开抽屉或已执行处置的状态优先，其次使用 `triage_status`，都没有时按 `open`
  （待处理）显示。
- **告警次数**：同一传感器、同一签名、同一源地址与目的地址（不含端口、协议、
  事件类型）在当前列表筛选时间窗内的告警条数，包含当前行。只应用列表的
  `from`/`to` 时间窗，其他筛选（`dst_port`、`severity`、`asset_group` 等）不会
  缩小该次数；未设置 `from`/`to` 时按 180 天保留范围内全部数据统计。计数聚合
  失败时列表仍正常返回，次数列显示 `—`；SSE 推送的新告警在刷新列表前次数也
  显示 `—`。
- 列表上方提供当前页全选/逐条多选与批量处置（状态、可选负责人用户 ID、可选
  备注）；批量处置单次最多 200 条，全部成功或全部不生效；负责人须为启用中的
  用户；`重新打开` 会清空负责人并禁用负责人输入；备注留空时页面会先确认“会清空
  原备注”。只允许对仍在 ClickHouse 保留窗口（180 天）内的告警批量处置。
- 列表上方有 5 分钟粒度告警时序图，支持最近 7/15/30 天切换并联动除时间外的
  当前筛选（含状态筛选）；带状态筛选且窗口内告警很多时由后端在窗口内分批扫描
  （上限 10 万行，超出会提示缩小时间范围或筛选），不会因历史状态总量永久失败。
- 列表支持“加载更多”；加载更多失败会保留已加载列表与游标，在底部显示可重试
  错误条；分页为空但仍有 `next_cursor`（大批量状态筛选扫描边界）时也会显示继续
  加载与失败重试。首屏错误可重试。
- 顶部“N 条新告警”来自 SSE 实时流：新告警只进入 pending 缓冲，不会自动刷新或
  打断当前详情/编辑；点击刷新列表后清零。SSE 断开会自动重建，重连可能遗漏时
  也通过该提示提醒手动刷新。

### 2.2 快捷键

在非输入框焦点下：`/` 聚焦搜索、`j`/`k` 上/下切换选中告警、`Enter` 打开详情
抽屉、`a` 确认（acknowledged）、`c` 关闭（closed）、`Esc` 关闭抽屉。抽屉打开时
快捷键同步切换详情；抽屉打开时 `Esc` 在输入框/文本域/下拉框内也会关闭抽屉，
其余快捷键在输入框焦点下被屏蔽。快捷键与按钮共用同一 triage 逻辑和权限判断。

### 2.3 详情抽屉

点击列表行或按 `Enter` 打开右侧抽屉，保留列表上下文：

- 并行加载告警详情、关联告警（`/related`）、时间线（`/timeline`）、PCAP 列表
  （`/pcap?alert_id=...&sensor_id=...`）、已有 triage 状态与抑制列表。
- **关联告警**当前为四组：同流（仅 `flow_id`，不含 `community_id`）、同五元组、
  同源 IP、同目标 IP（不分端口）；每组上限 200 条并提示截断。没有“同手法”分组。
- **时间线**展示该流关联事件；`flow_id` 以完整十进制字符串展示，不经 JavaScript
  数字转换。
- **原始数据**标签展示 API 返回的完整告警对象 JSON；“查看原始 EVE”按需调用轻量
  只读接口 `GET /api/v1/alerts/{alert_id}/raw`（审计 `alert.raw`），不会触发完整
  导出，且对常见敏感键、URI userinfo、查询/片段参数、部分 header/赋值形式做尽力
  脱敏；不承诺解析或脱敏加密/编码后的不透明 payload。无法解析为 JSON 的 raw 返回
  空串。
- **导出 JSON**：抽屉顶部“导出 JSON”下载单告警研判报告（告警本身、脱敏 raw EVE、
  处置状态、关联四组、时间线、PCAP 元数据），文件名 `alert-<alert_id>.json`；
  viewer 及只读 token 可导出（读取权限），成功写 `alert.export` 审计；时间线中的
  HTTP URI 与 raw 使用同一脱敏规则。
- **处置（triage）**：`acknowledged`（确认）、`closed`（关闭）、
  `false_positive`（误报）或恢复 `open`（打开），可填写/修改备注（上限 4096
  字节）。写操作前若状态未缓存会先读取现有备注，不会因回传省略而清空备注；未保存
  的备注草稿不会被状态刷新覆盖。处置成功后的提示为“已确认”“已关闭”“已标记为
  误报”或“已重新打开”，不会重复“已”。状态与 `alert.state` 审计在同一 SQLite 事务内
  提交或回滚。
- **抑制**：按 `match_type`/`match_value`/`reason`/`expires_at` 以及可选生效
  时间窗创建抑制；过期时间输入按北京时间（UTC+8）解释，留空表示永不
  过期，非空且日期非法时会报错。匹配类型包括原有的 `category`/`tag`/`mitre_tactic`/`signature`
  和新增的 `src_ip`/`dst_ip`（IP，自动规范化）、`cidr`（源或目标 IP 落入网段）、
  `port`（目标端口 0–65535）、`domain`（raw EVE 的 DNS query / TLS SNI / HTTP
  Host 精确匹配，不支持通配符；无域名不命中）；类型切换会带出当前告警字段建议
  （域名留空）。表单可勾选周一…周日（全不选=每天）、填写起止 `HH:MM`（成对或
  同时留空，开始晚于结束表示跨午夜，后半夜星期按窗口开始日算）；时间窗按后端配置
  `rules.timezone` 解释（默认 UTC，不随浏览器本地时区）。列表展示类型、值、时间窗
  与过期时间（北京时间），最多显示前 50 条。支持删除；过期规则会被忽略；相同规范化
  类型+值重复创建返回 409。抑制只对后端 syslog 外发过滤生效（命中的告警不入 syslog
  队列、不计入队列满丢弃），不影响告警在 ClickHouse 的入库、查询、列表、驾驶舱与
  SSE，列表也不会标记已抑制。
- **PCAP**：列出该告警相关的提取文件，点击通过
  `GET /api/v1/pcap/{flow_id}?sensor_id=...` 下载，文件名取自响应
  `Content-Disposition`（含完整 `flow_id`）。需要运行中 `pcap.mode` 为 `alerts` 或
  `all`（PCAP 服务运行）且提取成功；`mode=off` 时列表为空。无捕获时列表为空。`sentinel` 只允许同一告警/时间窗口内文件，下载 404 显示中文
  错误。`viewer` 也可下载；PCAP 属敏感数据，请按组织数据分级处理。
- 后端状态筛选在状态 id 超过 1000 时走分批扫描（单请求最多 5 万行、总超时取
  `storage.clickhouse.operation_timeout_ms`）；超时无结果返回 503，已有结果则返回
  部分结果与 `next_cursor`。状态仍以 `alert_id` 单键持久化，不同传感器上相同的
  `alert_id` 共享同一持久状态（既有语义）。

只读限制：`viewer` 可查看详情、下载 PCAP、导出 JSON 与查看脱敏原始 EVE，但状态、
备注、批量处置、抑制写操作被禁用并显示原因。

只读限制：`viewer` 可查看详情、下载 PCAP、导出 JSON 与查看脱敏原始 EVE，但状态、
备注、批量处置、抑制写操作被禁用并显示原因。

## 3. 驾驶舱/统计页 `/dashboard`

`/dashboard` 是次要统计视图，数据来自 `GET /api/v1/dashboard`，与 `/alerts` 共享
同一套筛选参数和时间窗口；自定义 `from`/`to` 输入同样按北京时间（UTC+8）解释并
转换为 URL 的 RFC 3339。页面显示有效窗口（北京时间）、环比对照窗口、趋势桶粒度
与查询时间，并标注“时间均为北京时间（UTC+8）”。整页模块共用同一响应，筛选变化
会重新请求全部模块。

- **工作台四卡**：待处理、总告警、高危、处置进度（含 4 状态堆叠条与处置率）；
  处置统计截断（`triage_truncated=true`）时显示 5000 条截断提示。
- **事件类型分布**：环图 + 图例 + 统计表（数量、占比、高危数、处置率、环比；
  无对照数据时环比显示“—”）。
- **流向 Sankey**：来源 → 事件类型 → 目标 → 资产组，ECharts SVG，按类型分层
  着色；超 48 节点隐藏文字标签，关系截断时提示仅展示 Top 关系。
- **时间趋势**：柱状总数 + 折线高危，横轴按桶粒度显示北京时间标签（短格式
  `HH:mm` / `MM-DD HH:mm` / `MM-DD` / `YYYY-MM-DD`；桶仍按后端 UTC/epoch 对齐，
  仅展示换算为北京时间）。
- **Top 10 来源/目标**与**最近 20 条事件**表。点击最近事件会携带当前筛选、有效
  窗口与 `alert_id` 跳转 `/alerts` 并尝试打开对应详情抽屉；若无权限/窗口外定位
  失败会显示提示。
- **点击筛选联动**：点击事件类型图例/扇区/统计表行/事件类型节点切换
  `event_type`；点击 Top 来源写 `src_ip`；点击 Top 目标写 `dst_ip`+`dst_port`
  （含端口 0）；点击 Sankey 来源/目标/资产组节点写入相应筛选（资产组空标签
  “未分组”不写筛选）。筛选同步到本页 URL 与所有模块；页面保留“在告警页查看当前
  筛选”入口。
- 非法 URL 筛选显示错误态并可重置；图表动态加载失败时显示“重试加载图表”。

## 4. 规则页 `/rules`

页面顶部有三个页签：**概览与更新**、**有效性**、**版本历史**。三个页签均为只读
查询（概览页的更新/检查/回滚仍只允许 admin）；接口为 `GET /api/v1/rules*`，不
提供在线写覆盖规则或版本接口。页面顶部“刷新”按钮只在概览页签显示，两个新页签
使用各自面板内的刷新按钮。

### 4.1 概览与更新

- 展示规则总览：是否自动启用、当前版本、规则条数、下次调度、下次重试、连续失败
  次数、`last_error` 与最近更新/任务状态；源表展示每个源的启用状态、源类型
  （只读 `format` 字段）、许可、规则数、最近成功、消息、连续失败与下次重试。
  默认四个源为 `et/open`（ET Open，`tar.gz`）、`abuse.ch/sslbl-cert`（SSLBL
  证书黑名单）、`abuse.ch/threatfox` 与 `abuse.ch/urlhaus`（后两者 URL 模板含
  `{auth_key}`）；配置未写 `[[rules.sources]]` 时使用该默认列表。可选示例源
  IPsum（`ipsum`，`format = "ip-list"`，The Unlicense，默认不启用）只有手工加入
  配置并重启后才出现，且最多 1 个 `ip-list` 源；IPsum 含大量扫描器（Censys/
  Shodan 等），噪声与告警量偏高，建议先观察或选用 `levels/4.txt`。需要 Auth-Key
  但未配置的源状态显示 `needs_auth_key`（界面显示“需要 Auth-Key”，提示到
  “设置 → 规则调度”配置），更新时跳过且不计该源失败。
- 管理员可点击“更新”：可选只读“检查”（`check=true`，不写文件/不切换）与“强制”
  （`force=true`，跳过最小规则比例检查）；更新运行中每 1.5 秒轮询状态，409 表示
  已有任务在跑。
- 管理员可“回滚”到上一 accepted 版本（两步确认）。回滚在 Suricata command
  socket 不可用时只警告、下次启动生效。
- 非 admin 角色按钮禁用并显示只读原因；403 `forbidden` 与 `csrf_failed` 有单独
  中文提示。
- 源行显示许可摘要（ET Open：BSD/GPLv2 混合；`abuse.ch/sslbl-cert`：CC0-1.0；
  `abuse.ch/threatfox`、`abuse.ch/urlhaus`：abuse.ch Terms of Use，公平使用，
  商业使用可能需 Spamhaus 付费订阅；可选示例源 `ipsum` 显示 `Unlicense`；
  旧 `abuse.ch/feodotracker`/`abuse.ch/sslbl-ja3` 已从默认列表移除）与 GeoIP
  页脚署名。`needs_auth_key` 的源提示去“设置 → 规则调度”的“规则源 Auth-Key”
  配置，不触发该源失败告警。
- 仍存在的缺口：本地覆盖/自定义规则没有 HTTP 读写接口；任务状态只在进程内，
  重启丢失。源类型（`format`）已由后端只读提供并在源行展示。需要手工覆盖或查看
  规则目录时请用 CLI 与规则目录（见 `ADMIN.md`）。

### 4.2 有效性页签

- 调用 `GET /api/v1/rules/effectiveness`：从 ClickHouse `alerts` 按
  `signature_id` 聚合窗口内命中次数，再与当前规则目录（SQLite `rule_sids`，为空、
  不可读或检测到 current 版本切换而 rule_sids 未更新时回退当前版本 `rules.jsonl`）
  合并；每日趋势只对当前页 SID 查询。
- 支持最近 1/7/30 天切换（默认 7，后端 `days` 1–90）；搜索 `q` 匹配 SID/描述/
  分类/来源/方向（不区分大小写），来源精确筛选、有效性筛选、是否在当前目录筛选、
  按 SID/命中数/最近检出时间排序与升序/降序；每页 50 条，可“加载更多”，顶部显示
  总匹配数与汇总卡片。`limit` 只限制当前页行数，汇总与 `total` 始终覆盖完整窗口。
- 判定定义（窗口内命中数，UTC 自然日含今天）：`active` 有效 ≥ 10 次；`stale`
  低频 1–9 次；`no_hits` 零检出 0 次。汇总展示规则总数（目录∪窗口内出现过的
  SID）、当前目录规则数、窗口内有检出数、有效/低频/零检出数与窗口告警总数；汇总
  不受表格搜索/筛选影响。
- 每行显示 SID、描述（`msg`，历史告警回退告警签名）、分类、来源、当前是否启用
  （是否在规则目录中，已下线旧规则显示未启用）、rev/方向、窗口次数、最近检出时间
  与每日趋势条。排序的 `last_hit` 为空时永远排在最后。每日趋势按 UTC 自然日分桶；
  最近检出时间沿用页面统一时间格式化（rebase 后为北京时间）。分页是 offset 分页，
  告警持续写入时翻页之间可能出现重复或漏行，需要精确快照时请用时间范围/筛选缩小
  集合；窗口内不同签名超过 200000 个或每日趋势行超过上限时返回 400 并提示缩小
  范围或按 `sensor_id` 过滤。

### 4.3 版本历史页签

- 调用 `GET /api/v1/rules/versions` 列出完整版本目录（默认每页 50，可加载更多），
  显示版本名、创建时间、当前版本标记、accepted/verified 徽标、规则总数、来源摘要
  （只含名称、公开 URL、规则数、状态；不返回服务器路径或来源错误详情）与覆盖计数。
  完整版本要求真实版本目录 + 普通 `sentinel.rules`/`manifest.json`/`rules.jsonl`
  且 manifest 可解析；版本名必须是安全 ASCII 且不是保留名 `current`/`previous`；
  旧 manifest 缺少 accepted/verified 字段仍按 true 兼容。缺失 `rules.jsonl`、符号
  链接目录/规则文件、manifest 不可读或规则文件超过大小上限（manifest 1 MiB、
  `rules.jsonl` 256 MiB）的目录不会列出，详情/diff 返回 404。`rules.jsonl` 是普通
  文件但内容损坏 JSON 或非 UTF-8 时，manifest 摘要（详情）仍可读，diff 读取规则
  数据返回 404；单行超过 1 MiB 同样在 diff 返回 404。维护任务 prune 会清理不在
  完整版本列表且非 current 的版本子目录（不跟随符号链接）。
- 选择版本调用 `GET /api/v1/rules/versions/{version}` 查看 manifest 摘要：创建
  时间、规则总数、传感器 ID、失败规则阈值、覆盖计数（disable/enable/modify/local）
  与来源摘要。
- 逐条 diff 调用 `GET /api/v1/rules/versions/{version}/diff`：默认与该版本的上一
  版本对比（`against=previous`，无上一版本时基线为空、全部算 added）；可切换
  `against=current` 或指定其他列表版本。`added` = 仅目标版本有，`removed` = 仅
  基线版本有，`changed` = 双方都有但 rev/source/规则文本不同；返回全量各类型计数、
  当前筛选总数、按 SID 升序的分页列表（每页 50，可加载更多），可按 added/removed/
  changed 筛选。变更前后展示 rev/source/方向与规则文本（控制字符清理并截断到
  2048 字节，前端自动转义显示）。版本列表与 diff 均为 offset 分页，版本目录在翻页
  间被新增/裁剪时可能重复或漏行。单次 diff 计算上限为 20000 条差异或 8 MiB 估算
  字节，超限返回 400 并提示对比更近版本/使用 CLI；缓存最多 4 组，每组只缓存
  ≤10000 条且估算字节 ≤4 MiB 的结果，超限不缓存但分页响应仍受限。缓存命中不排队，
  仅冷计算由并发上限 2 的有界信号量保护。
- 只读：页面没有覆盖、切换或修改接口；回滚仍只在“概览与更新”页签由管理员执行。
  非法版本名/对比参数/保留名返回 400；不存在或未列出的版本在详情/diff 返回 404；
  `rules.jsonl` 缺失/非普通文件/符号链接/超限的版本不列出并返回 404；规则文件内容
  损坏 JSON 或非 UTF-8 时详情仍可显示 manifest 摘要，但 diff 返回 404；路径穿越与
  符号链接逃逸被拒绝。单次 diff 计算超过 20000 条差异或 8 MiB 估算字节时返回 400。

## 5. 资产页 `/assets`

- 调用 `GET /api/v1/assets` 按 `(name, id)` 升序分页列出资产（默认每页 50，可选
  20/50/100 或 URL 中的 1–500 自定义值），展示名称、类型、关键级别、分组、负责人、
  标签、描述与网段；资产用于告警富化中的 `src_asset`/`dst_asset`/`asset_group`/
  `criticality`。
- 搜索框对 name/group/owner/tags 数组元素/description 与网段 CIDR/备注做大小写
  不敏感（ASCII）子串匹配，`%`/`_`/`\` 按字面量匹配（tags 只匹配标签内容，不把
  JSON 标点当文本）；空/全空白搜索视为不筛选，搜索词上限 256 UTF-8 字节。搜索、
  每页数量与分页游标写入 URL 的 `q`/`limit`/`cursor`，刷新与分享可恢复当前页
  （使用 replaceState，不产生历史条目，浏览器前进/后退不保留分页状态）；非法
  `limit`/`cursor`（前端预校验 `hex:hex` 游标与 2048 字节上限）或过长搜索显示
  “列表参数无效”且不发请求，点“重置筛选”或重新搜索/改每页数量即可清除错误恢复
  （错误态下“刷新”按钮禁用）。列表无 `total`，只显示本页数量与是否存在下一页；
  上一页/下一页使用后端 `next_cursor`（刷新后停留在当前游标页，上一页可回到
  第一页）。
- 管理员可新增/编辑/删除资产、追加/移除网段：
  - 名称必填；`asset_type` 为 `host|network|service|application|other`；
    `criticality` 为 `low|medium|high|critical`；
  - 网段支持 IPv4/IPv6/CIDR，裸 IP 默认 `/32` 或 `/128`，也接受 IPv4-mapped
    IPv6；后端 400 的 `field` 会映射到对应表单字段；
  - 标签输入按逗号/中文逗号/换行拆分，编辑已有资产时若标签输入未改动会保留原始
    标签数组；
  - 删除与移除网段均为两步确认；写操作进行中冻结相关按钮与表单，避免并发提交。
- 非 admin 显示只读提示并禁用写按钮/表单。
- 每张资产卡片提供“画像”按钮，展开后调用 `GET /api/v1/assets/{id}/profile`（只读，
  所有角色可用），默认最近 30 天，可切换 7/30/90/180 天：
  - 展示告警总数、作为源/作为目标计数（源和目标均为该资产时两边各计一次，面板
    会显示重叠说明）、高危（severity 1）数，按严重级别/事件类型的分布，Top 10
    签名、Top 10 目标端口、Top 10 目标地址与最近 20 条告警（面板标注最多 20 条）；
    最近告警可按 `alert_id` 链接到 `/alerts` 打开详情。
  - 告警口径：只按资产名称精确匹配 `alerts.src_asset`/`alerts.dst_asset`，不把
    同组其他资产的告警计入；页面同时提供“查看该资产相关告警”（`/alerts?asset_name=`
    单值精确匹配，资产名中的逗号不会被拆分；带窗口 from/to）与“查看该资产组告警”
    （`asset_group=`，仅有分组时，按目标资产所属组筛选、可能包含同组其他资产）
    入口，跳转后由 `/alerts` 实际过滤。
  - 事件统计展示 flows/DNS/TLS/HTTP 总数及源/目标方向，并提示各表保留期（告警
    180 天、流量 14 天、DNS/TLS/HTTP 90 天；窗口超过保留期的数据不可查）。ClickHouse
    事件表没有资产列，按资产配置的网段做 IP 关联（`src_ip`/`dest_ip` 命中任一组
    网段，按 CIDR 排序并去重，最多使用前 64 个有效网段并提示截断）；资产未配置
    网段或配置的网段全部无效时分别提示无法关联且计数为 0。画像查询超时/ClickHouse
    不可用显示 503 中文错误，可在面板内重试。

## 6. 传感器页 `/sensor`

- 展示 `GET /api/v1/sensor` 的采集、EVE 管线、spool、存储/PCAP、主机/磁盘、规则
  与告警摘要分组，包括总体健康徽标、EVE 连接状态、ClickHouse/schema 状态、队列与
  spool 占用进度条、累计计数器告警着色、`pcap=null` 空态与原始 JSON 折叠。
- “PCAP 模式、预算与目录占用”区块消费后端 `pcap_policy`：显示**运行中**模式
  `alerts`/`all`/`off`、已配置模式 `configured_mode`、是否需要重启
  `restart_required`（运行中模式/目录/ring 文件参数与 applied 配置不一致时显示
  黄色提示，需重启 `sentinel serve`；占用与清理仍按运行中策略统计）、ring 清理
  是否开启（仅运行中 `all`）、留存天数、磁盘高水位、运行中 flows/ring 目录字节
  占用与预算进度条、文件数、ring 单文件上限/每 worker 文件数、单流上限与提取
  窗口，以及 ring 留存删除计数；该区块在 `pcap=null`（如 mode=off）时仍显示
  配置与占用。
- 支持手动刷新与 3/5/10 秒自动轮询（默认关闭）；刷新失败保留当前内容并显示错误
  条。
- P4 S2 后端新增的窗口 pps、EVE 延迟、`last_event_at`、接口 up/down、data/flows
  磁盘、规则摘要、活跃告警、ClickHouse parts/磁盘等字段尚未全部在 WebUI 展示
  （可用 `sentinel sensor status --json` 或 `GET /api/v1/sensor` 查看）；PCAP
  模式/预算/占用已由 `pcap_policy` 区块展示。带宽与 flow/stream memcap 为
  `not_collected`。
- u64 计数器当前按 JSON number 传输，超过 2^53 时浏览器可能丢精度；异常响应结构
  会显示结构异常提示与原始 JSON，不整页崩溃。

## 7. 设置页 `/settings`

仅 `effective_role=admin` 可访问（`analyst`/`viewer` 显示“仅管理员可访问配置管理”与
返回告警页链接，不渲染表单、不发配置请求）。标签页包括：

- **配置**：7 组可编辑字段；保存只提交相对初始快照有改动的字段并做本地前置校验；
  PCAP 分组提供模式下拉（`alerts`/`all`/`off`）与 ring 预算字段
  （`ring_file_bytes` ≥ 4 MiB、`ring_max_files`、`ring_budget_bytes`，本地校验
  `单文件上限 × 每 worker 文件数 ≤ ring 总容量预算` 与 `per_flow_max_bytes ≤ max_bytes`；
  ring 乘积错误按实际改动字段归因，多字段同时改动会同时提示），后端 400 field 与
  中文校验提示会回填到对应字段；旧 `enabled`/`full_capture_ring` 仍由后端兼容映射，
  显式 `mode` 优先，同请求传冲突组合会返回 400。ClickHouse 密码三态为“保持不变/设置新值/
  清除”，已配置值不回填；规则源 URL/源类型（只读 `format`，如 `rules`/`tar.gz`/
  `ip-list`）/启停只读展示（`{auth_key}` 保留模板字面），
  每个规则源提供“规则源 Auth-Key”密码框与三态（保持不变/设置新值/清除），已配置
  值不回填、页面与响应不回显，配置状态显示“已配置/未配置”，保存 PATCH 只写
  `rule_source_auth_keys`；bootstrap 键只读说明。保存后展示 diff，需点击
  “应用”才生成文件并生效。`rules.sources`（含规则源 Auth-Key）非热更新，apply
  后需按 `needs_restart` 提示重启 `sentinel serve` 才生效；WebUI 设置页不能直接
  增删规则源，启用可选示例源 IPsum（`format = "ip-list"`，The Unlicense，默认
  不启用；噪声偏高，建议先观察或选 `levels/4.txt`）需在配置 TOML 中加入条目后
  导入配置 TOML/apply 并重启。未配置 Auth-Key 的
  `{auth_key}` 模板源在规则页显示“需要 Auth-Key”，不参与网络请求也不计该源失败，
  不影响 ET Open 与 SSLBL 证书源更新。
- **应用结果/版本**：显示 apply 的版本、热生效键、待重启键、生成文件哈希与漂移修复
  （`regenerate=true`）；版本历史可查看时间、操作人、状态、摘要、文件数，按需查看
  diff/脱敏快照/secret 键名/文件哈希；可回滚 `applied`/`superseded` 版本（两步确认，
  回滚只恢复非 secret 配置，当前 secret 保留）。
- **导入/导出**：导出脱敏 TOML（`***`，可复制/下载）；导入粘贴 TOML 与可选
  `key=value` secrets 行（`***` 保持、空串清除、其他新值），两步确认后 apply。
- **syslog 测试**：用当前 applied 配置向收集端发测试报文，显示目标 host:port/协议
  或 409/503 提示。
- **用户**（仅 admin）：列出用户名、角色、启用/禁用、创建/更新时间的用户列表；
  创建用户（控制字符任何位置拒绝；首尾空白会 trim，trim 后 1–64 字节且不含内部
  空白/控制字符；角色选择；口令留空或勾选“生成临时口令”时由后端生成一次性临时
  口令，空串与省略语义一致）；修改角色；
  启用/禁用（禁用前确认）；重置口令（重置前确认，可生成一次性临时口令或输入
  自定义口令，留空同样生成临时口令）。禁用确认与重置确认同一时间只显示一个；
  刷新用户列表保留已有未保存的角色草稿（只初始化新用户/移除已删除用户）。
  禁用、改角色以及重新启用都会撤销该用户的会话与 API token（含 CLI `user
  disable` 保留的旧 token，启用后不会复活）；不能禁用或降级当前登录的管理员账号
  （界面锁定对应按钮并说明原因），也不能移除最后一个启用的 admin（后端 409
  中文提示，并发冲突或数据库繁忙也返回 409）。临时口令只在成功后显示一次并提示
  立即复制，关闭后无法查看；不显示/缓存口令哈希。本机 CLI 仍可用于初始化与应急。
- **审计**（仅 admin）：按动作、操作者、每页条数查询审计记录，显示时间、操作者、
  动作（含 `user.create`/`user.update`/`user.reset_password` 等）、对象、结果、
  来源 IP、行 ID 与非敏感 `details`（JSON 美化后作为纯文本转义展示，不使用 HTML
  注入）；加载更多使用上次查询快照。details 不含口令/令牌/hash。
- **令牌**：列出并吊销当前账号 API token、创建 token（仅 admin；名称、scope
  `read`/`write`、TTL 1–3650 天）。创建后的明文只显示一次，关闭后无法再查看；吊销
  需两步确认。用户管理见“用户”页签（或本机 CLI 应急）；令牌列表只含本人令牌。
- 页面在保存/应用/回滚/导入/用户写/令牌写/syslog 测试进行中禁用并发写操作；版本
  历史无翻页，单次最多取 500 条。

## 8. 浏览器支持与响应式

- 目标浏览器为现代常青版 Chromium/Chrome/Edge/Firefox/Safari；CI 与浏览器 E2E 使用
  Playwright Chromium 1.66.0 在真实 `sentinel serve` 上验证（登录/告警/驾驶舱/
  设置/角色/开放模式），不包含 IE 或旧版浏览器。
- 页面无横向滚动：已在 1920×1080、1440×900、1366×768、1080×1080、720×900
  五种视口验证 `/alerts`、`/dashboard`、`/settings`、`/rules`、`/assets`、
  `/sensor`。驾驶舱工作台 1920/1440 四块一排、1366/1080 为 2×2、720 单列；窄屏
  表格降级为多行标签卡片，导航换行显示。
- 页面使用 Tailwind + SvelteKit 静态产物；图表在进入驾驶舱时动态加载 ECharts
  （首次加载可能稍慢，体积约 >500 kB 提示，见 `KNOWN_ISSUES.md`）。
- 浏览器端测试目前为 Vitest（node 环境）覆盖纯函数/请求逻辑 + Playwright 浏览器
  E2E；没有 DOM 组件级单元测试（见 `KNOWN_ISSUES.md`）。

## 9. 服务控制按钮（仅管理员）

- WebUI 中只有管理员（`effective_role=admin`）能看到并使用「重启 Sentinel」
  「重载 Suricata 规则」按钮；`analyst`、`viewer` 与只读 token 看不到/不可调用
  （越权返回 403）。按钮动作受理后返回 202，可在界面轮询操作结果；升级/回滚或
  另一个操作占用时会提示冲突（409），重载完成（成功或失败）后或重启失败后的冷却期内提示稍后重试
  （429），未安装或未启动控制 helper 时提示服务控制通道不可用（503）。
- **重启 Sentinel**：服务进程会重启，期间 WebUI 页面、API 请求与实时告警流
  （SSE）会短暂中断，登录会话不受影响（会话存 SQLite；但如果操作触发了限速或
  进程内任务状态会清空）。已入库/已落盘的数据不会因重启丢失；请避开正在查看
  实时流或执行长任务时点击。重启后重新加载已应用的配置，部分需要重启的配置项
  才生效。
- **重载 Suricata 规则**：只重新加载规则集，不中断抓包，因此采集通常不会出现
  明显断流；**不会重新读取 Suricata 主配置**（修改主配置、接口、日志路径等需要
  重启 Suricata）。如果 Suricata 命令 socket 不可达，后端会回退到
  `systemctl reload suricata.service` 执行规则重载；该回退同样只面向规则重载。
  （仓库内 `suricata.config_path` 默认未指向实际部署的
  `/etc/suricata/sentinel-suricata.yaml` 的历史问题本次未解决，重载按钮不承诺
  重读或校验主配置。）
- 部署方需安装 `sentinel-control.socket` / `sentinel-control@.service` 与 root
  helper（`install.sh` 默认会安装并启用；从旧包升级的补齐方式见 `UPGRADE.md`
  §10）；未安装时按钮会明确报服务控制通道不可用（503），可继续在本机用
  `sudo systemctl restart sentinel.service` / `sudo systemctl reload suricata.service`
  手动操作（见 `RUNBOOK.md` §2.1）。
