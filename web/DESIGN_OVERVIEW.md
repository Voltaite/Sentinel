# Sentinel 总览（/dashboard）设计提案 · 已实施

> 状态：**已实施（2026-12-20，分支 `dashboard-overview`）**，本文是设计记录 + 实际落地说明。§0–§16 保留设计期推演（个别字段/数量/视觉方案为草案），**与最终实现的差异以 §17「实施差异与最终形态」为准**。
> 基线：origin/main 6ef6ca4。调研日期 2026-12-20。线上数据快照未从本机访问 192.168.20.99（网络不可达），数据规模与空态依据 `docs/UAT_EVIDENCE.md`、`docs/P2-PAUSE.md` 与代码事实。
> 静态草图：`web/design-preview/overview-console.html`（设计对比用）；真实施工图以代码与 §17 为准。真实构建截图输出目录：`/tmp/opencode/overview-shots/`（由截图任务产出，最终文件名以该目录为准）；设计期草图截图在 `/tmp/opencode/overview-preview/`。

## 0. 一页结论

- **目标**：`/dashboard` 去掉整块筛选/搜索面板，变成登录后第一眼的「总览」；12 个数据模块（含 KPI）由真实接口供数；视觉升级为科幻监听控制台，零圆角、中文、可访问、无外部依赖。
- **主推视觉方向（最终实现）**：A「深色甲板 / Signal Deck」与 B「浅色仪器台」不再二选一，而是全站双主题的两个端点：默认深色主题下总览即 A（由全局语义 token 提供），切换到浅色主题即 B（保留原浅色面板 + 仪表化细节）。总览不再使用固定黑块或局部主题；全站其它页面随同一套 token 适配。
- **数据方案**：新增一个只读聚合端点 `GET /api/v1/overview?window=1h|24h|7d`（告警级别分布、Top 签名、Top 端口、流量/协议、DNS/TLS/HTTP、最近告警、Sankey 等），前端并行拉现有 `/api/v1/rules`、`/api/v1/sensor`；带筛选参数的旧链接继续走现有 `/api/v1/dashboard`，筛选视图不丢失。
- **路由**：`/`、登录成功默认跳转、`DEFAULT_LANDING` 三处改为 `/dashboard`；导航「统计」改名「总览」并排第一；告警处置功能与测试钩子不动。
- **代价**：已由用户确认纳入全站双主题（默认深色），`DESIGN_SCIFI.md` 原「禁止暗黑/主题切换器」禁令已解除并改为「双主题 + 克制的发光/渐变」；E2E 对筛选控件、页标题、默认落地页的断言已同步更新（见 §17）；7 天窗口查 `flows`/`dns`/`tls`/`http` 原始表的成本由窗口枚举、LIMIT、30s 缓存与共享超时控制。

## 1. 需求理解

| 项 | 内容 |
|---|---|
| 目标 | `/dashboard` 成为登录后默认落地页「总览」；无筛选面板；12 个模块有真实数据支撑；控制台质感的深色/仪表化视觉 |
| 验收 | 1440/1080/720 无横向溢出；中文与北京时间；对比度与键盘可达；空态/稀疏数据不露馅；告警处置页面与钩子不动；旧 `/dashboard?...` 分享链接与点击下钻仍可用 |
| 不做 | 不改告警处置的功能与测试钩子；不引入新框架、外链字体、CDN；不改 ClickHouse schema 与写入链路（`flows_1m` 留作后续）；**已变更**：原定「不做全局主题切换器/暗黑模式开关」在实施中改为全站双主题（默认深色 + 切换 + 持久化，见 §17）；本文设计期不涉及代码，实施已落地到分支 |

## 2. 现状事实（调研结论）

### 2.1 前端
> 以下为设计期调研快照（实施后形态见 §17）。

- `/dashboard` 现有顺序：页头「统计驾驶舱」+「在告警页查看当前筛选」+ 刷新 → `DashboardFilterBar`（严重级别、事件类型、传感器、资产、签名 ID、源/目标 IP、端口、资产组、时间预设、起止时间）→ 有效窗口条 → 4 KPI（`DashboardWorkbench.svelte:18` 类名链 `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4`，4 个直接子卡）→ Sankey → 趋势 + 事件类型环图 → 事件类型表 → Top 来源/目标 → 最近事件。
- `/dashboard` 与 `/alerts` 共用 14 个 URL 参数（`q,from,to,sensor_id,signature_id,severity,event_type,asset,asset_name,src_ip,dst_ip,dst_port,asset_group,status`，`web/src/lib/alerts/filters.ts:9-24`；dashboard 组装请求时丢弃 `status`，`web/src/lib/dashboard/params.ts:47-56`）。筛选写回 URL，可分享、可前进后退（`auth-flow.spec.ts:266-287`）。
- 指向 `/dashboard` 的内部入口只有导航栏（`nav.ts:20`），不带参数；带参数的 `/dashboard` URL 来自本页写回或分享。离开 `/dashboard` 的出口是「在告警页查看当前筛选」→ `/alerts?...`（`links.ts:48-61`）与最近事件行 `alert_id`。资产画像等跳的是 `/alerts`，不是 `/dashboard`。
- 默认落地页是 `/alerts`，三处硬编码：`web/src/routes/+page.svelte:7`、`web/src/routes/+layout.svelte:35-39`、`web/src/lib/auth/login.ts:4`（`DEFAULT_LANDING='/alerts'`）。设计期导航顺序 8 项：告警处置 / 统计 / 流量 / 事件 / 规则 / 资产 / 传感器 / 设置（`nav.ts:18-27`）；2026-12-24 追踪清单切片后当前为 9 项（资产与传感器之间新增「追踪」`/tracking`，见 §4 表与 §17.3）。
- 视觉（设计期现状，已变更）：单主题浅色，无 `dark:`/`data-theme`/`prefers-color-scheme`（后实施为全站双主题：默认深色 + 浅色，见 §17）；`DESIGN_SCIFI.md` 原禁止暗黑/发光/扫描线/渐变（已改写为双主题 + 克制发光）、把 KPI 网格类名链列为不可改测试契约；无全局网格背景类（登录页有内联 SVG 网格）。
- 既有可复用：`EChart.svelte`（动态加载 ECharts、SVG 渲染、ResizeObserver）、`DashboardSankey/Trend/...`、`AlertTimeseries`、`SensorStat`、`assets/profile.ts`、`alerts/stream.ts`（SSE 新告警）、`utils/format.ts`（北京时间）。

### 2.2 后端与数据
- `GET /api/v1/dashboard`（`crates/sentinel/src/api/dashboard.rs:380`）一次返回 `window`、`workbench`、`top_sources`、`top_targets`、`event_types`、`trend`、`recent_events`、`sankey`；默认窗口 24h、上限 366 天、桶宽自适应（≤60 桶）；串行 8–10 条 ClickHouse 查询 + SQLite 状态 join，共享 `operation_timeout_ms`（默认 10s），无缓存，超时 503。
- 现有其它接口：`/api/v1/flows`、`/api/v1/events/{dns|tls|http}`（明细 keyset 分页，无聚合）、`/api/v1/alerts` 与 `/alerts/timeseries`（5 分钟桶，≤90 天）、`/api/v1/rules`、`/api/v1/rules/sources`、`/api/v1/rules/effectiveness`、`/api/v1/assets`（无 total）、`/api/v1/assets/{id}/profile`、`/api/v1/sensor`（capture 丢包/pps、`eve_lag_ms`、`insert_queue_depth`、`last_event_at`、`interface_up`、磁盘/存储等，无 CPU/内存/带宽）、`/api/v1/health`；SSE 只有 `/api/v1/stream/alerts`（每 2s 查新告警，无聚合推送）。
- ClickHouse 表：`alerts`（TTL 180d，列含 severity/signature/event_type/dest_port/dst_asset/asset_group 等）、`flows`（TTL 14d，bytes/packets/proto/app_proto）、`dns`/`tls`/`http`（TTL 90d，query/sni/hostname）、`sensor_stats`（TTL 7d，10s 一行，字段有限）、`rule_updates`、`rule_sources`（无读 API）；`flows_1m`（AggregatingMergeTree，90d）**当前不写入、表为空**，不能直接用；无物化视图。
- 现有 API 拿不到、需新增聚合的指标：告警级别分布（现有只有高危/非高危）、Top 签名、Top 目的端口（现有只有 IP+端口组合）、流量 bytes/packets/会话与 proto/app_proto 分布、DNS/TLS/HTTP 计数与 Top 域名/SNI/Host、最近告警（窗口内所有级别，最多 10 条）。
- 数据规模：线上当前告警约 7 条（此前记录）；UAT 合成快照 `alerts=1, flows=2, dns=2, tls=2, http=2, sensor_stats=1`；P2 旧快照 `alerts 47, flows 531, http 6513`。**设计必须让 0 条、1–7 条、几百条都成立**。
- 测试契约（设计期快照）：E2E `responsive.spec.ts:100-165` 依赖 KPI 网格类名链与 4 子卡；`auth-flow.spec.ts:183-315` 依赖标题「统计驾驶舱」、筛选控件（「重置筛选」按钮、dst_ip/dst_port 输入框）、图表点击写 URL、Sankey、最近事件、在告警页查看当前筛选；`open-mode.spec.ts:61-65`、`login.test.ts:23-34` 依赖默认落地 `/alerts`；单测 `params.test.ts`/`charts.test.ts`/`format.test.ts`/`requests.test.ts` 只测纯函数，与 FilterBar DOM 无直接耦合。

## 3. 总览信息架构

### 3.1 页头（去掉筛选面板后）
- 标题：`h1` 改为「总览」，副标「被动监听态势」；不再叫「统计驾驶舱」。
- 时间范围一行：`北京时间 2026-12-20 09:00 — 10:00`（随窗口变化），下面一条带数据的时间分布条（由原刻度条升级而来）：上层告警堆叠小柱（y 0..22）、中层流量细柱（y 24..30）、下层时间刻度轴（y 32..40），窗口左右端点时间分别显示在条的两端。
- 状态 LED 组（来自 `/api/v1/sensor` 与 overview 窗口）：采集 正常/异常、事件延迟、最新事件时间（北京时间）、入库队列。
- 右侧：窗口分段控件「1 小时 / 24 小时 / 7 天」（`window=1h|24h|7d`，默认 `24h`）、「刷新」按钮、「自动 60s」状态；筛选视图时多一个「在告警页查看当前筛选」按钮。
- 窗口分段选中态边框叠放（2026-12-24）：按钮仍用 `btn btn-sm border -ml-px first:ml-0`，基础 class 加 `focus-visible:outline-offset-[-2px]`，选中分支保留 `relative z-10` 与 `border-primary bg-primary-tint text-primary`；选中时四边 1px primary 边框盖在相邻按钮（DOM 顺序靠后、`-ml-px` 重叠 1px）的 `border-line-strong` 边框之上。键盘焦点使用 inset 焦点环（全局 2px solid outline + `outline-offset:-2px`），完全落在聚焦按钮自身盒内，不侵入选中按钮区域且不改变 z-index；相邻未选中按钮聚焦时选中按钮四边仍为 primary、右边界仍由选中按钮命中，按钮尺寸/间距与其他状态类不变。
- 刷新按钮稳定宽度（2026-12-24）：不再用 `{busy ? '刷新中…' : '刷新'}` 直接替换文案，按钮内用 `<span class="inline-grid place-items-center">` 把「刷新」与「刷新中…」两个 `col-start-1 row-start-1` 的 span 叠放在同一网格单元，按 `busy` 用 `invisible` 与 `aria-hidden` 切换可见与可访问名称；按钮加 `aria-busy={busy}`，保留 `disabled={loading || refreshing || refreshDisabled}`、`onclick={onRefresh}` 与 `btn btn-sm btn-secondary`。按钮宽度始终等于两态较宽者（约 74px），刷新中不会把「大屏展示」、时间窗按钮组左推或挤窄时间轴；预设切换与「自动 60s」切换同样不改变页头控件宽度。
- 原筛选面板的删除不改变页面里的点击下钻：点事件类型/排行/端口/图表节点仍会把对应告警筛选参数写进 URL，进入筛选视图（见 3.3 与第 5 节）。

**时间分布条（2026-12-20 升级，`OverviewTimeline.svelte` + `lib/overview/timeline.ts`）**
- 数据与网格：总览模式使用当前 overview 的 `alerts.trend` 与 `traffic.trend`，共用 epoch 对齐桶网格（1h=300s、24h=3600s、7d=86400s）；零填充、最旧桶在前，首桶标签为 `window.from`。每个桶按真实时间区间 `[gridStart, gridStart + bucket)` 裁剪到 `[from, to]` 并换算成窗口百分比，首尾部分桶较窄，所有桶宽度之和覆盖整个窗口。同一网格上的重复告警/流量点累加，乱序输入按时间排序，窗口外点过滤，6 位微秒 RFC3339 时间戳可解析。防御上限 `TIMELINE_MAX_BUCKETS=60`、`TIMELINE_MAX_TICKS=400`：可见桶或刻度超限时 `buildTimelineBuckets` 返回空桶（显示空基线与「当前视图暂无时间分布数据」汇总）、`buildTimelineTicks` 返回空数组（组件回退原相对刻度）；正常预设最多 25 桶、61 刻度不会触发。筛选视图传 null，不混入旧总览数据。
- 视觉层次与配色 token（`viewBox="0 0 1000 40"`，随容器宽度缩放）：
  - 告警堆叠小柱 y 0..22：按 `severity_counts` 的 sev1..4 从下到上堆叠，填充 `--color-sev1-signal`…`--color-sev4-signal`。`alertTotal = max(count, sum(severity_counts))`：`count < sum` 时以 sum 为总数，`count > sum` 的差额作为中性色 `--color-ink-4` 的「其他级别」段（`data-severity="other"`）堆在最上层；各段高度之和严格等于柱高，全未知桶也可见并参与窗口最大值缩放。高度按该桶 `alertTotal` 相对窗口最大 `alertTotal` 线性缩放，最大 22px，非零最小 2px，各段高度按数量占比切分，零桶无柱。
  - 流量细柱 y 24..30：独立低位带，填充 `--color-signal-cyan`；高度按该桶 `flows` 相对窗口最大 flows 缩放，最大 6px，非零最小 1px；`bytes` 只在 tooltip 与窗口级汇总里给出，不驱动柱高。
  - 基线/刻度：告警与流量各一条平基线（`--color-line`），刻度轴 y 32..40（细刻度 `--color-line`、主刻度 `--color-line-strong`）；激活桶以 `--color-primary-tint` 淡色竖带高亮；tooltip 使用 `bg-surface`/`border-line-strong`/`text-ink`，随主题切换。
- 时间刻度：有 `from`/`to` 时按 epoch 网格生成（1h：1 分钟细刻度/5 分钟主刻度；24h：30 分钟/1 小时；7d：6 小时/24 小时），始终包含窗口左右端点并标为主刻度；7d 日桶边界按 UTC 对齐，在界面上显示为北京时间 08:00。无窗口或刻度超限时回退原 `timelineTicks(preset)` 相对刻度。
- 交互与无障碍：根节点 `role="group" aria-label="时间分布"` 且不再 `aria-hidden`；视觉 SVG 为 `aria-hidden="true"`；每个桶有一个透明可聚焦 `<button>`（宽度与桶比例一致），`aria-label` 包含北京时间范围、告警总数与四级别数量、流量字节与 flows，存在未知级别时追加「其他级别 N」。另有一个 sr-only 窗口级汇总（`时间分布（北京时间）：窗口内告警 N 条，峰值在 MM-DD HH:mm（M 条）；流量 …`）。hover 进入显示 tooltip、纯 hover 移出即关闭；click 会把焦点移到桶按钮，焦点仍在按钮上时 mouseleave 不关闭，blur 或全局 Escape 关闭；键盘 Tab 聚焦显示，blur/Escape 关闭。tooltip 显示北京时间范围、四级别（存在未知时追加其他级别）、字节与 flows，`role="tooltip"`、`id="overview-timeline-tooltip"`，激活桶通过 `aria-describedby` 关联；相对根节点定位在左右端时间行下方（`top-full mt-1`，不遮挡端点），内层 `w-[min(18rem,100%)]`、`max-w-full break-words`，左侧用 CSS `clamp(0%, calc(center% - 9rem), calc(100% - 18rem))` 限制在容器内，`pointer-events-none` 且 `print:hidden`；按钮有 `focus-visible` 轮廓与淡底，激活桶高亮；仅有 `transition-colors` 且带 `motion-reduce:transition-none`，无图表动画或新依赖。
- 空态与视图兼容：无数据或全零时所有柱高为 0，只保留两条平基线、刻度轴与左右端点窗口时间（缺失显示 `—`）；全零但存在桶时按钮仍可聚焦查看 0 值 tooltip，无桶超限时不渲染按钮、汇总显示「当前视图暂无时间分布数据」。总览模式传当前 overview 数据，自动刷新同窗口保留旧数据直至新响应更新；筛选视图显示刻度与平基线；显式自定义 `from`/`to` 的筛选视图仍隐藏整条时间轴与窗口分段。
- 响应式与打印：`preserveAspectRatio="none"` + `h-10 w-full`，柱/刻度按百分比对齐，桶按钮绝对定位按 `left/width` 百分比铺满；tooltip 宽度 `min(18rem, 100%)` 且按桶中心百分比用 `clamp` 夹在容器内，不产生页面级横向溢出（E2E 在 1440×900、1080×1080、720×900 覆盖无横向溢出与 pageerror）；打印媒体下颜色 token 回落浅色（全局 `@media screen` 深色覆盖），提示框 `print:hidden`。深/浅主题下各级别段、流量柱与基线/刻度颜色切换可见。

### 3.2 数据模块清单（12 个模块 + 页头）

| # | 模块 | 内容 | 数据来源 | 空态/稀疏态 | 刷新 |
|---|---|---|---|---|---|
| 1 | KPI 四联 | 待处理告警 / 总告警 / 高危告警 / 处置进度（保留 4 直接子卡与网格类名链，含占比/环比小字） | overview.alerts（workbench 同口径）或 dashboard.workbench | 显示 0 +「窗口内无告警」 | 同页面 |
| 2 | 告警趋势 | 按严重级别堆叠柱（1–4），1h 用 5 分钟桶、24h 小时桶、7d 天桶；配总量/高危参考线 | overview.alerts.trend（扩展为按级别；桶宽复用 dashboard 白名单算法） | 空网格 +「窗口内没有告警，监听运行中」 | 同上 |
| 3 | 告警级别分布 + 处置状态 | 高危/中危/低危/信息 4 行：LED、数量、占比、细条；下方待处理/已确认/已关闭/误报分段细条 | overview.alerts.severity_distribution、status_counts | 4 行 0 暗显 | 同上 |
| 4 | 攻击关系 Sankey | 源 IP → 事件类型 → 目标 IP:端口 → 资产组（关系上限 500 条，每列按流量最多 8 个真实节点 + 1 个「其他（合并）」节点，合并节点不可点击/筛选，沿用现有截断提示） | overview.alerts.sankey（复用现有 SQL） | 占位网格 + 说明 | 同上 |
| 5 | 事件类型分布 | Top 5 事件类型：数量、占比条、高危数、环比；「其他」合并 | overview.alerts.top_event_types（复用 dashboard.event_types，加 LIMIT/前 N） | 「暂无事件」 | 同上 |
| 6 | Top 签名 | Top 5：级别点、`signature_zh`/签名、次数 | overview.alerts.top_signatures（新增 SQL，Rust 侧补中文标签） | 「暂无签名命中」 | 同上 |
| 7 | Top 威胁来源 | Top 5 源 IP：次数、高危数、最近时间 | overview.alerts.top_sources（复用现有） | 「暂无来源」 | 同上 |
| 8 | Top 受害目标 | Top 5 目标 IP:端口、资产组、次数 | overview.alerts.top_targets（复用现有） | 「暂无目标」 | 同上 |
| 9 | 流量与协议 | 会话/流数、字节、包数 3 个读数；proto 分布条 + app_proto 细分条（标明 flows 原始表、保留 14 天） | overview.traffic（`flows`/`bytes`/`packets` 汇总与 `trend` 按桶序列均来自一条按桶聚合查询的原始桶行；`protocols` 仍为单独协议分布查询；Top 12） | 「未采集到流量记录」 | 同上 |
| 10 | 应用层信号 | DNS / TLS / HTTP：事件数 + 各 Top 3 域名 / SNI / Host | overview.events（新增：3 表 `count()` + 分组 Top） | 0 与「未采集到记录」 | 同上 |
| 11 | Top 目的端口 | 告警目的端口 Top 5 横条（端口、次数、占比）；点击带 `dst_port` 下钻 | overview.alerts.top_ports（新增：`alerts` 按 `dest_port` 聚合） | 「暂无端口数据」 | 同上 |
| 12 | 最近告警 | 最近 6–10 条告警（窗口内所有级别）：北京时间、级别点、签名（中文/英文）、源→目标:端口、事件类型、状态；点击打开详情抽屉/跳告警页（沿用最近事件行行为） | overview.alerts.recent_high（新增：`ORDER BY ts DESC LIMIT 10`，窗口内所有级别） | 「窗口内没有告警」 | 同上 |
| 13 | 规则与规则源 | 当前规则版本、规则数、各源 LED 状态与规则数、最近更新、连续失败、下次调度 | 现有 `GET /api/v1/rules`（不查 ClickHouse，成本低） | 未加载过规则版本时「尚未加载规则」 | 并行请求，独立失败可重试 |
| 14 | 传感器与采集健康 | 接口状态、捕获 pps、内核丢包、事件延迟、入库队列、最新事件时间、存储；一条近 60 分钟延迟/丢包 sparkline | 现有 `GET /api/v1/sensor`（10s 粒度 `sensor_stats`，丢包/延迟真实字段；**不展示 CPU/内存/带宽**，因为表里没有） | 传感器离线时红色 LED 与原因 | 并行请求，独立失败可重试 |

模块 2–12 来自 overview 端点；13–14 来自现有接口。没有真实来源的指标（CPU、内存、带宽、资产风险分）不画。**注**：上表 Top 5、最近告警 6–10 条、传感器 sparkline 为设计稿；最终实现为 Top 10（事件类型/Top 签名/Top 来源/Top 目标/Top 端口/Top 协议 12 条）、最近告警（窗口内所有级别，最多 10 条）且**无 sparkline**（`/api/v1/sensor` 无历史序列），实际模块与字段见 §17。

### 3.3 筛选视图（URL 兼容）
- URL 规则：
  - 无告警筛选参数（只可能有 `window`）→ **总览模式**：拉 `/api/v1/overview?window=…` + `/api/v1/rules` + `/api/v1/sensor`。
  - 带任一告警筛选参数（`from/to` 也算）→ **筛选视图**：沿用现有 `parseDashboardFilters`/`buildDashboardQuery` 与 `/api/v1/dashboard`（完全兼容旧分享链接、前进后退、E2E 的 URL 往返）；页头下方显示紧凑的「筛选视图」条：已应用条件 chips（可单个移除）、「重置筛选」、「在告警页查看当前筛选」；筛选视图只展示可筛选的告警模块（KPI、趋势、事件类型、Sankey、Top 来源/目标、最近事件等），全局流量/应用层模块不显示，改为一行说明「流量与应用层模块不支持告警筛选，清除筛选后显示」；规则源/传感器模块照常显示。
  - 总览模式下点击图表/排行/端口/最近告警行 → 把对应参数写入 URL（复用 `links.ts` 的 `withEventTypeFilter`/`withSourceFilter`/`withTargetFilter`/`withAssetGroupFilter`/`withSankeyNodeFilter`），自动切到筛选视图；点击「重置筛选」回到总览（仅保留 `window`）。
  - 保留 `validateDashboardQueryString` 的非法参数错误态。
- 不再有筛选输入控件（原 FilterBar 的 12 类字段、时间预设与起止时间输入全部移除）；`window` 是新增的可分享参数，默认 `24h` 时可不写入 URL。

## 4. 默认落地页与导航

> 实施结果：下表「提案」列已全部落地（`/`、登录成功与 `DEFAULT_LANDING` 均 `/dashboard`；导航顺序「总览」第一）；「现在」列为设计期现状，仅供对照。

| 项 | 设计期现状 | 提案（已实施） |
|---|---|---|
| `/` | 跳 `/alerts` | 跳 `/dashboard`（`web/src/routes/+page.svelte`、`+layout.svelte` 两处） |
| 登录成功默认 | `DEFAULT_LANDING = '/alerts'`（`lib/auth/login.ts:4`） | `'/dashboard'`，`redirectTo` 仍优先 |
| 导航顺序（设计期为 8 项；2026-12-24 追踪清单切片后为 9 项） | 告警处置、统计、流量、事件、规则、资产、传感器、设置 | **总览**（/dashboard，第一）、告警处置、流量、事件、规则、资产、**追踪**（/tracking，2026-12-24 加入，位于资产与传感器之间）、传感器、设置 |
| 告警处置 | — | 功能、路由、URL 参数、测试钩子不动；它仍是第二项，总览里所有「处置」按钮跳它 |
| 影响 | — | 书签 `/`、登录后落点变化；E2E `login.test.ts:23-34`、`auth-flow.spec.ts:52`、`open-mode.spec.ts:33`、`flows.ts:21` 与导航点击断言需同步；外部系统若直接访问 `/alerts` 不受影响 |

## 5. 视觉方向与 token

### 5.1 方向 A：深色甲板 / Signal Deck（主推，最终作为默认深色主题）
> 已实施差异（见 §17）：不再局限于总览主区域，也没有固定黑块 `.overview-deck`；方向 A 由**全局深色主题的语义 token** 提供（`web/src/app.css` 的 `:root[data-theme='dark']`），全站页面与总览一起切换。下列 `--color-deck-*` 为设计期草案名，最终未使用（实际 token 名为 `--color-row-hover`、`--color-signal`/`--color-signal-cyan`/`--color-signal-amber` 及既有语义 token 的深色覆盖）。

设计期描述：浅色外壳（当时为深色顶栏、`#eef2f6` 画布边距；设计期为左侧栏导航，2026-12-20 顶部导航改造后已改为单行顶栏内横向导航、无侧栏，浅色主题顶栏也已改为浅色 token，见 §17.1/§17.3）不变；主内容区是一整块深色监听甲板，像嵌在驾驶舱里的监听屏。

| Token | 值（草案） | 用途 |
|---|---|---|
| `--color-deck-bg` | `#071019` | 甲板底 |
| `--color-deck-panel` | `#0b1723` | 面板 |
| `--color-deck-panel-2` | `#0f1f2e` | 悬浮/表头/嵌套格 |
| `--color-deck-line` | `#1c3142` | 常规细线/网格 |
| `--color-deck-line-strong` | `#2b4a5f` | 强调线/面板顶边/角标 |
| `--color-deck-ink` | `#e8f3f9` | 主文字（在 deck-bg 上对比度 >15:1） |
| `--color-deck-ink-2` | `#b3c8d6` | 次文字 |
| `--color-deck-ink-3` | `#8aa4b6` | 微标签/说明（实施时以实测 ≥4.5:1 为准） |
| `--color-signal` | `#3bf0b0` | 主信号绿（线、进度、主数值强调） |
| `--color-signal-cyan` | `#49cbff` | 次信号/链接/次要数据 |
| `--color-signal-amber` | `#f4b54b` | 待处理/提醒 |
| `--color-deck-sev1` | `#ff6b5e` | 高危发光色 |
| `--color-deck-sev2` | `#f7a34b` | 中危 |
| `--color-deck-sev3` | `#f5d565` | 低危 |
| `--color-deck-sev4` | `#5cc8f5` | 信息 |

规则：
- 零圆角不变；面板 1px 细线 + 角部 8px L 形角标（`::before/::after`，装饰，不承载信息）；绘图区 24px 低透明度网格线。
- 发光只给三类对象：6px 状态 LED、告警级别点/徽标、极细进度线/折线填充（透明度 ≤12% 的单色渐变）。不做大面积渐变、霓虹大字、文字发光、扫描线覆盖层。
- 标题用中文 sans 粗体 + 小号 mono 数据标签（如 `24H · 37 HIGH`），不用全大写英文大标题；数字用现有 mono 字体栈，大读数 28–36px。
- 动效：载入时一次 300–400ms  opacity 过渡（可选），其余为响应操作的状态变化；`prefers-reduced-motion: reduce` 全关。不循环闪烁（LED 静态）。
- 图表配色：severity 用 `--color-deck-sev1..4`；Sankey 节点在现有 `SANKEY_KIND_META` 语义上提亮（来源=signal-cyan、事件类型=signal、目标=amber、资产组=ink-3），连线 12–20% 透明；趋势堆叠柱按级别色；流量协议用 signal/cyan/amber/ink 色。

### 5.2 方向 B：浅色仪器台 / Daylight Instrument（浅色主题的实际形态）
切换浅色主题后的最终形态：保留现有浅色 `.panel` 与 token，遵循 `DESIGN_SCIFI.md` 的克制原则，增加仪表化细节（细刻度尺、等宽微标签、mono 读数、信号绿/青数据线、LED、极淡网格、细进度条）；终端块仍只用于既有允许位置。浅色主题与方向 A 共用同一套 DOM，只替换语义 token。

### 5.3 深色/浅色边界（最终：全站双主题）
- 最终实现为**全站**双主题：顶栏（含单行内的顶部导航）、页脚、告警页/抽屉/弹窗/Toast 与总览都随 `data-theme` 切换；默认深色，浅色保留原监听栅格外观（顶栏随主题变为浅色）。共享组件（含 AlertDrawer）走语义 token 自动适配，不存在“总览深、抽屉浅”的双轨。
- 主题切换入口：在 `AppShell` 顶栏右侧区（搜索按钮之后、账号区之前）与登录页右上角的 `ThemeToggle`（显示「深色/浅色」标签：仅顶栏变体 `<sm` 仅图标，登录页 `variant="page"` 在所有宽度保留文字；`aria-pressed`/`aria-label`、键盘可达）；选择写入 `localStorage['sentinel.theme.v1']`，`app.html` 首屏前内联脚本预置 `data-theme`/`theme-color`（light `#F8FAFC` / dark `#071019`）。
- 打印媒体下深色覆盖被 `@media screen` 排除，回落浅色默认。草图里的方向切换仍只用于设计对比；实际由用户切换主题决定。

## 6. 布局与响应式

1440（`wide` 断点，12 列栅格，`gap-2` 沿用现有密度）：
```
[页头：标题 / 时间刻度 / 状态 LED / 窗口段控 / 刷新]
[KPI 4 卡：待处理 | 总告警 | 高危 | 处置进度]        (grid-cols-...wide:grid-cols-4, 4 直接子卡)
[告警趋势 8 | 告警级别分布+处置状态 4]
[攻击关系 Sankey 7 | 事件类型分布 5]
[Top 签名 4 | Top 威胁来源 4 | Top 受害目标 4]
[流量与协议 5 | 应用层信号 4 | Top 目的端口 3]
[最近告警 8 | 规则与规则源 4]
[传感器与采集健康 12：横向读数格 + sparkline]
```
- 1080（`md`）：KPI 2×2（现有 E2E 断点行为）；其余模块 6/6 或整行重排，保持 2 列，不出现横向滚动。
- 720：单列；KPI 1 列 4 行（现有 E2E 断言）；顶部导航与品牌同处单行 sticky 顶栏，窄屏在导航容器内 `overflow-x-auto` 横向滚动（不折行、不遮挡内容，页面本身无横向溢出）；图表按容器宽度自适应；表格类若无法压窄则仅其容器内 `overflow-x-auto`，页面本身不得溢出。
- 加载态：骨架保持现有面板形状（KPI 4 卡骨架沿用同一类名链）；分区加载允许 overview 先出、rules/sensor 后到（各自骨架/重试）。
- 错误态：overview 503 显示「数据服务暂不可用，请稍后重试」+ 重试；rules/sensor 各自独立错误条，不拖垮整页。

## 7. 图表与组件选型

| 模块 | 图表/组件 | 说明 |
|---|---|---|
| 趋势 | ECharts 堆叠柱（severity 1–4）+ 总量/高危线（可选） | 复用 `EChart.svelte`；网格线 `splitLine` 极淡；tooltip 保持现有方角样式；x 轴北京时间 |
| 级别分布 | 纯 DOM 条形 + LED（不用 ECharts） | 无障碍文本更稳、性能好 |
| Sankey | 现有 `DashboardSankey` + `buildSankeyOption` 增加 `theme` 色板参数（最终实现：`chartPalette('dark' \| 'light')` 经 `$chartThemeStore`，打印回落浅色） | 保留点击写 URL、截断提示、图例；另加资产组 DOM 下钻按钮 |
| 事件类型 / Top 签名 / Top 来源/目标 / Top 端口 | 纯 DOM 排行条（细条 + 文本） | 小数据量下比 ECharts 更清晰、可点击、可复制 |
| 流量与协议 | 读数 + 分段细条（DOM），或 ECharts 环图（可选） | 首版 DOM 条，零图表实例开销 |
| 应用层 DNS/TLS/HTTP | DOM 三栏计数 + Top 列表 | 数字与 Top 域名/SNI/Host |
| 最近告警 | 列表（沿用 `DashboardRecentEvents` 结构与点击行为） | 点击打开抽屉/跳 `/alerts?alert_id=` |
| 规则与规则源 | DOM 列表 + LED | 数据来自 `/api/v1/rules` |
| 传感器与采集健康 | DOM 读数格（参考 `SensorStat`）+ 迷你 sparkline（ECharts 或内联 SVG） | 只用真实字段 |
| KPI | 现有 `DashboardWorkbench` 改造/新建 `OverviewKpi` | 保留类名链与 4 子卡、保留文案标签 |

ECharts 实例数量控制：首屏最多 2–3 个（趋势、Sankey、sparkline 可选），其余 DOM；沿用 `EChart` 的按需动态导入与 `ResizeObserver`。

## 8. 刷新策略与性能

- 首次加载：`Promise.all` 并行 `/api/v1/overview?window=…`、`/api/v1/rules`、`/api/v1/sensor`；筛选视图改为 `/api/v1/dashboard` + 后两者。
- 自动刷新：60s 一次（页面 `visibilityState === 'visible'` 时才刷），可关闭；手动「刷新」随时触发；切换窗口立即加载。切换时保留旧数据并显示「刷新中」，不整页闪烁。
- SSE 可选（阶段 2 可做）：订阅 `/api/v1/stream/alerts` 仅更新页头「最新事件/新告警 +N」LED，并触发 ≥30s 节流的 overview 刷新；不默认开。
- 后端缓存：`overview` 端点内置 20–30s 进程内缓存，key=`window|sensor_id`（参照现有 `PcapUsageCache` 的简单实现）；与前端 60s 轮询配合。
- 查询成本控制：
  - 窗口仅枚举 `1h|24h|7d`（默认 24h），不接受任意 `from/to`，避免全表扫描；
  - 所有 SQL 只选必要列并带 `ts >= from AND ts < to`（走按天分区裁剪）；Top 统一 `LIMIT 10`，趋势桶 ≤60；
  - `flows` 聚合首版用 `count()` 表示流记录数，不用大基数 `uniq(flow_id)`；7d 窗口 `flows` 全窗口扫描有成本，需缓存与 10s 共享超时保护；
  - `dns/tls/http` 各 1 条 count + 1 条 Top SQL；`sensor_stats` 趋势只查近 60 分钟（10s 一行，数据量小）；
  - 保持串行或最多 2–3 路 `tokio::join!`，共用外层 `operation_timeout_ms`（默认 10s）；若后续超时风险显现，再把 traffic/events 拆成独立端点（失败隔离）作为升级路径。

## 9. 后端最小新增方案

> 实施结果：`GET /api/v1/overview` 已按本方案落地，最终字段/类型以 `crates/sentinel/src/api/overview.rs`、`docs/openapi.json` 与 `web/src/lib/api/schema.ts` 为准；与下方草案的差异见 §17（例如 `window.from`/`to` 为 UTC RFC 3339 字符串、无 `sensor_id` 参数、`app_proto` 为空串而非 `null`，趋势点含 `high_count`/`severity_counts`，`recent_high` 项沿用告警字段；`window` 严格枚举 `1h`/`24h`/`7d`、重复参数 400，OpenAPI 中查询参数/`OverviewWindow.preset`/`WindowPreset` 均为 enum 且 `schema.ts` 生成联合类型；缓存与超时最终语义见 §17.4：同一 preset 并发 miss 共享一次 in-flight 装载，等待与加载全过程受每请求 `query_timeout` 约束，发起请求取消/超时立即以固定 503 唤醒等待者且不缓存）。

新增 `GET /api/v1/overview?window=1h|24h|7d`（可选 `sensor_id` 预留；GET 读权限，所有已登录角色可读）。返回草案：

```jsonc
{
  "window": { "preset": "24h", "from": "…", "to": "…", "bucket_seconds": 3600 },
  "alerts": {
    "total": 0, "high": 0, "pending": 0,
    "status_counts": [{ "status": "open", "count": 0 }],
    "severity_distribution": [{ "severity": 1, "count": 0 }],
    "trend": [{ "bucket": "…", "count": 0, "high_count": 0, "severity_counts": [0,0,0,0] }],
    "top_signatures": [{ "signature_id": 0, "signature": "", "signature_zh": null, "severity": 1, "count": 0 }],
    "top_event_types": [{ "event_type": "", "count": 0, "high_count": 0, "share": 0 }],
    "top_sources": [{ "src_ip": "", "alert_count": 0, "high_count": 0, "last_seen": "…" }],
    "top_targets": [{ "dst_ip": "", "dst_port": 0, "asset_group": null, "alert_count": 0 }],
    "top_ports": [{ "dest_port": 0, "count": 0 }],
    "recent_high": [{ "alert_id": "", "ts": "…", "signature": "", "signature_zh": null, "src_ip": "", "src_port": 0, "dst_ip": "", "dst_port": 0, "proto": "", "event_type": "", "severity": 1, "status": "" }],
    "sankey": { "nodes": [], "links": [], "truncated": false }
  },
  "traffic": {
    "flows": 0, "bytes": 0, "packets": 0,
    "protocols": [{ "proto": "", "app_proto": null, "flows": 0, "bytes": 0, "packets": 0 }]
  },
  "events": {
    "dns":  { "count": 0, "top": [{ "value": "", "count": 0 }] },
    "tls":  { "count": 0, "top": [{ "value": "", "count": 0 }] },
    "http": { "count": 0, "top": [{ "value": "", "count": 0 }] }
  }
}
```
- 结构为草案，实施时以 `utoipa` 派生 + `docs/openapi.json` + `web/src/lib/api/schema.ts` 生成为准。
- 新文件：`crates/sentinel/src/api/overview.rs`；改 `crates/sentinel/src/api/mod.rs`（模块、路由、`ApiDoc` paths/schemas、单测断言）；`crates/sentinel/tests/api_surface.rs`（路由表）；新增 `crates/sentinel/tests/overview.rs`（401/400/503 + 真实 CH ignored 聚合测试）；重新生成 `docs/openapi.json`、`web/src/lib/api/schema.ts`。
- 现有 `/api/v1/dashboard` **不改**（继续服务筛选视图与旧契约）；`/api/v1/rules`、`/api/v1/sensor` **不改**。
- 不做：`flows_1m` 写入/物化视图（留作数据量增长后的优化）、ClickHouse schema 变更、WebSocket/新 SSE。

## 10. 空态与稀疏数据

- 0 条告警：保留骨架、刻度与绿色「监听中」LED；KPI 显示 0 与「窗口内无告警」；趋势为平线空网格并写「窗口内没有告警，监听运行中」；级别分布暗显 0；Sankey 占位网格与说明；流量/应用层显示「未采集到记录」+ 检查传感器链接；Top 列表「暂无数据」；最近告警「窗口内没有告警」；规则源/传感器继续显示真实状态（如「尚未加载规则」「接口 up」）。不出现虚构数字。
- 1–7 条告警：柱/点按真实数据画（不做平滑插值造假），Top 列表有多少显示多少，可在标题旁注明「共 N 条」；趋势桶多而数据少时柱子细但可读。
- 加载骨架与错误态（503/网络）各有独立表现，错误不变成空态（文案区分「没有数据」和「加载失败」）。

## 11. 要改/新增的文件（阶段 2 预估）

前端（改）：
- `web/src/app.css`：设计稿拟新增 `--color-deck-*`/`.overview-deck`；最终改为 `@theme static` + `:root[data-theme='dark']` 全站双主题、`--color-row-hover`/`--color-signal*` 与 `.ov-panel` 角标；新增 `web/src/lib/theme/motion.ts` 与 `theme.ts` 的打印调色板（见 §17）。
- `web/src/routes/dashboard/+page.svelte`：总览/筛选视图双模式；去掉 `DashboardFilterBar` 渲染；页头重做；并行取数、自动刷新、错误/骨架。
- `web/src/routes/+page.svelte`、`web/src/routes/+layout.svelte`、`web/src/lib/auth/login.ts`、`web/src/lib/nav.ts`（`navItems`/`isNavActive`，单测 `nav.test.ts`）：落地页与导航顺序/标签。
- `web/src/lib/dashboard/params.ts`（与 `params.test.ts`）：新增 `window` 参数的解析/序列化，与旧参数共存。
- `web/src/lib/dashboard/links.ts`、`charts.ts`、`format.ts`（与对应单测）：主题色板参数、Sankey 深色主题、新模块格式化函数。
- `web/src/lib/api/client.ts`、`web/src/lib/api/schema.ts`（生成）：`listOverview`。
前端（新增）：
- `web/src/lib/components/overview/`：页头/状态条、级别分布、Top 签名、Top 源/目标、流量协议、应用层、Top 端口、最近告警、规则源、传感器健康等组件（尽量复用 `EChart`、`DashboardSankey` 逻辑、`SensorStat` 形态）。
- `web/src/lib/overview/`：请求、窗口换算、图表构造函数与单测。
后端：`crates/sentinel/src/api/overview.rs`（新）、`api/mod.rs`、`tests/overview.rs`（新）、`tests/api_surface.rs`、`docs/openapi.json`（生成）。
文档与测试：`web/e2e/specs/auth-flow.spec.ts`、`responsive.spec.ts`、`open-mode.spec.ts`、`web/e2e/flows.ts`（默认落地/等待逻辑）、`web/src/lib/auth/login.test.ts`；`docs/USER.md`（§3 总览说明）、`web/DESIGN_SCIFI.md`（增量修订说明）、本文件转正；`docs/CHANGELOG.md`。

## 12. 测试影响与调整建议

> 最终结果（2026-12-20）：`DashboardFilterBar` 已删除，原筛选输入框断言改为筛选视图的 chips +「重置筛选」+「在告警页查看当前筛选」；总览标题「总览」、导航「总览」第一、默认落地 `/dashboard`；KPI 网格类名链与 4 直接子卡保留；旧 14 个筛选参数仍兼容。E2E 断言已更新：当时 10 个 spec（新增 `theme.spec.ts`），`auth-flow` 增加 1h/7d 下钻与筛选视图切窗口断言，`responsive` 覆盖五种视口与 KPI 网格；加入 `ntp-settings.spec.ts`、`overview-card-height.spec.ts`、`top-nav.spec.ts`、`rule-source-labels.spec.ts`、`topbar-search.spec.ts`、`overview-timeline.spec.ts`、`info-hint.spec.ts`、`about-license.spec.ts`、`no-upstream-names.spec.ts`、告警详情抽屉 `alert-detail-layout.spec.ts` 、签名中文化 `signature-localization.spec.ts`、统一保存 `save-flow.spec.ts` 与安全态势大屏 `screen.spec.ts` 后共 23 个 spec / 100 passed（设 `SENTINEL_SCREEN_SHOTS_DIR` 时 101 passed；合并 #29/#30 与大屏后实测 Vitest 73 个测试文件 / 941 个用例全部通过）（历史基线：告警详情抽屉后 20 spec / 81 passed；合并 #29 后 22 spec；大屏单分支 22 spec / 92 passed）。完整门禁见 `scripts/ci.sh`（含 `SENTINEL_TEST_CLICKHOUSE=1` 的 clickhouse/e2e 阶段），本文不预记门禁通过数字。后端新增 `crates/sentinel/tests/overview.rs`（非 ignored：401/400/503、viewer RBAC；ignored：真实 ClickHouse 聚合）并同步 `docs/openapi.json`/`schema.ts`。

| 测试 | 依赖 | 调整 |
|---|---|---|
| `responsive.spec.ts:24-36,100-165` | 标题「统计驾驶舱」、文本「待处理告警」、KPI 网格类名链 + 4 子卡、720 单列 | 标题改「总览」；**保留** KPI 网格类名链与 4 直接子卡（本提案严格保留）；其余断点断言沿用 |
| `auth-flow.spec.ts:183-194` | 标题「统计驾驶舱」及各模块 heading（事件类型分布、攻击关系 Sankey、Top 10 威胁来源、Top 10 受害目标、最近事件） | 更新标题与模块名；建议保留「事件类型分布」「攻击关系」「Top 威胁来源」「Top 受害目标」等 heading 文案或同步改断言 |
| `auth-flow.spec.ts:196-210,222-255,259-263` | 点击分布/排行写 URL、请求带参数、「在告警页查看当前筛选」 | 总览下点击进入筛选视图，行为保留；断言更新到新 DOM 选择器 |
| `auth-flow.spec.ts:212-220,237,266-297` | FilterBar「重置筛选」与 dst_ip/dst_port 输入框 | 筛选视图保留「重置筛选」按钮与 chips；输入框断言改为「筛选视图 chips/URL」断言（这是移除筛选面板的必然改动） |
| `auth-flow.spec.ts:299-315` | 最近事件行点击打开 `/alerts?alert_id=` 抽屉 | 总览「最近告警」沿用该行为；筛选视图保留最近事件 |
| `open-mode.spec.ts:61-65` | 导航「统计」→ `/dashboard`、heading「统计驾驶舱」 | 导航标签「总览」、heading「总览」 |
| `login.test.ts:23-34`、`auth-flow.spec.ts:52`、`flows.ts:21` | 默认落地 `/alerts` | 改 `/dashboard` |
| `params.test.ts`/`charts.test.ts`/`format.test.ts`/`requests.test.ts` | 纯函数 | 增量补 `window` 参数、overview 请求与主题色板测试；不因 FilterBar 删除而失败 |
| 后端 `dashboard.rs`/`alerts_filters.rs`/`api_surface.rs` | `/api/v1/dashboard` 契约 | 不改；新增 overview 的 401/400/503（非 ignored）与聚合断言（ignored，真实 CH） |
| `scripts/openapi-check.sh` | openapi 与前端 schema 一致 | 重新生成后校验 |

## 13. 风险与未决项

| 风险 | 说明 | 缓解 |
|---|---|---|
| 与 DESIGN_SCIFI 现有禁令冲突 | 原 `DESIGN_SCIFI.md` 禁止暗黑/主题切换器；最终用户确认改为全站双主题 | 已解决：`DESIGN_SCIFI.md` 改写为双主题规范（§1.2/§6），默认深色、浅色保留监听栅格；对比度由 `tokens.test.ts` 自动校验；不写死局部黑块 |
| 深色甲板嵌在浅色外壳里的观感 | 设计期顾虑：顶栏深、侧栏浅、主区深，可能显割裂 | 草图已画 A 两版对比；不满意可回落方向 B 或仅图表深色屏。最终为全站双主题、顶部导航改造后无侧栏，浅色主题顶栏也随主题改浅（§17.1/§17.3） |
| 7d 窗口查询成本 | `flows`/`dns`/`tls`/`http` 原始表扫描；现有单预算 10s、无连接池上限、无通用缓存 | 固定窗口枚举 + LIMIT + 20–30s 后端缓存 + 60s 前端轮询；超时分别显示错误；升级路径为拆端点/写 `flows_1m` |
| 数据极少（现网 ~7 条告警） | 大屏容易只剩空壳 | 空态/稀疏态专门设计；演示数据在草图里明确标注合成 |
| E2E 硬契约 | FilterBar 控件、标题、默认落地、KPI 网格 | 保留 KPI 网格链与 4 子卡、保留重置按钮与导出；FilterBar 输入框断言改为筛选视图 chips/按钮；测试改动逐条列入 PR；不碰告警页钩子 |
| 性能（首屏 <3s） | 多图表 + 多请求 | 首屏最多 2–3 个 ECharts 实例，其余 DOM；ECharts 保持动态导入；并行 3 请求；骨架按分区 |
| 对比度与可读性 | 深色甲板上的灰色小字/发光色易不达标 | 以实测对比度 ≥4.5:1（大数字 ≥3:1）选 token；级别用文字+颜色双编码；reduced-motion；键盘焦点轮廓 |
| 时间口径 | 北京时间、窗口前后对比 | 统一复用 `utils/format.ts` 的 `SHANGHAI_TIME_ZONE` 与 `formatShanghai*`；窗口以 UTC 传给后端，展示用北京时间 |

## 14. 工作量估算（阶段 2，单人日）
- 后端 overview 端点 + 单测 + OpenAPI/schema 再生成：2–2.5 人日
- 前端总览组件、深色甲板 token、图表、双模式与 URL 兼容、响应式：4–5 人日
- E2E/单测调整与新增、文档与验收（含 1440/1080/720 截图、空态）：1.5–2 人日
- 缓冲（联调、性能、返工）：1–1.5 人日
- 合计：约 **8.5–11 人日**。若方向选 B 或首版砍掉应用层/流量模块，可减 1.5–2 人日。

## 15. 待确认项（已定稿）

> 以下 5 项均已确认并落地：1 采用全站双主题（默认深色甲板、浅色仪器台）；2 `/` 与登录默认进 `/dashboard`、导航「总览」第一；3 旧 14 筛选参数保留并进入筛选视图（复用 `/api/v1/dashboard`），总览页头不常驻「在告警页查看当前筛选」，仅在筛选视图显示；4 新增 `GET /api/v1/overview`；5 h1/标题改「总览」。原文保留作决策记录：
1. **视觉方向**：A 深色甲板（主推，需对 `DESIGN_SCIFI` 总览页例外） / B 浅色仪器台（贴合现有设计，酷炫程度低） / 混合（浅色面板 + 趋势与 Sankey 用深色屏幕）？
2. **默认落地页与导航**：`/` 与登录成功默认跳 `/dashboard`、导航「总览」排第一并改名——同意则同步改相关 E2E / `login.test.ts`（主推）。若只想改页面不改默认落地，也可，范围更小。
3. **筛选面板移除后的兼容范围**：保留旧 URL 筛选参数与点击下钻（进入筛选视图，复用 `/api/v1/dashboard`），不带参数的 `/dashboard` 为总览（主推）。是否还要保留「在告警页查看当前筛选」按钮在总览页头常驻？建议仅筛选视图显示。
4. **后端范围**：本轮一起新增 `GET /api/v1/overview`（主推，才能有 12 个模块）；还是首版不新增接口，只用现有 `/api/v1/dashboard`+`/rules`+`/sensor`（模块会少 5 个左右）？
5. **标题**：h1 允许从「统计驾驶舱」改为「总览」（同步 E2E）？

## 16. 静态草图与截图（已产出）
- 可交互草图：`web/design-preview/overview-console.html`（单文件、无外链资源；2317 行）。状态参数：`?dir=deck|daylight&scene=demo|empty&window=1h|24h|7d&filtered=0|1`。可切换方向 A/B、窗口（1h 12 个 5 分钟桶 / 24h 24 个小时桶 / 7d 7 个日桶，切换会更新全部告警类模块）、演示/空态、筛选深链示例条；「刷新」递增刷新时间；点击 Sankey 节点/排行行/告警行弹出下钻提示。演示数据全部为合成示意（预览条与页脚均有标注），空态为全零。
- 真实构建截图（已实施版本）：输出到 `/tmp/opencode/overview-shots/`（由截图任务在真实构建上产出；预期覆盖深/浅主题 1440 首屏与全页、1080、720、筛选视图，以及告警/设置/登录和各导航页；最终文件名以该目录实际内容为准）。草图仍保留在 `web/design-preview/overview-console.html`，用于设计对比，不代表实现必须逐像素一致；实际默认外观见 §17。
- 设计期草图截图（`/tmp/opencode/overview-preview/`）：
  - `overview-A-1440.png`（1440×2345 全页）、`overview-A-1440-first-screen.png`（1440×900 首屏）
  - `overview-A-1080.png`（1080×3238）、`overview-A-1080-first-screen.png`（1080×800）
  - `overview-A-720.png`（720×4872）
  - `overview-A-1440-empty.png`（1440×2160 空态）、`overview-A-1440-filtered.png`（1440×2419 筛选条示例）、`overview-B-1440.png`（1440×2326 方向 B）
- 草图自检实测：1440/1080/720 下 `scrollWidth === innerWidth`（15 组方向×场景×窗口×筛选组合全部无横向溢出）；Chromium 无 console/page error、无外部请求；deck/daylight 可见文本对比度低于 4.5:1（大字号 3:1）的数量为 0；截图在 `prefers-reduced-motion` 下拍摄，故载入动画未入图。
- 草图限制：未对接真实接口（字段口径以本文第 9 节为准）；真实数据仅 ~7 条告警时的观感需实现后复查；只验证 Chromium；未做读屏测试与 360px 截图。


## 17. 实施差异与最终形态（2026-12-20）

本节记录设计稿落地后的实际形态；与 §0–§16 草案不一致之处以本节和代码为准。第二轮已同步三轨审查修复后的行为（见各子节）。

### 17.1 主题与视觉
- **默认深色**：全站默认 `data-theme="dark"`；方向 A 由全局深色语义 token 提供（`--color-canvas #071019`、`--color-surface #0b1723`、`--color-line #1c3142`、`--color-ink #e8f3f9`、`--color-signal #3bf0b0`、`--color-sev1 #ff8a80`、`--color-chart-1 #3bf0b0`、`--color-term-bg #060d14` 等），不是总览专用黑块或 `.overview-deck`。切换浅色主题即方向 B（保留原浅色监听栅格外观）。
- **双主题实现**：`web/src/app.css` 用 `@theme static` 定义浅色默认（全部 token 输出，供内联 style/SVG 读取 CSS 变量），`@media screen { :root[data-theme='dark'] { ... } }` 只覆盖语义 token；`html { color-scheme: light }`、深色下 `color-scheme: dark`；`@media (prefers-contrast: more)` 提升 `ink-3`/`ink-4`；`prefers-reduced-motion` 保留。审查后调整浅色 token：`--color-sev3-signal` `#a97900` → `#8a6200`、`--color-sev4-signal` `#5b86a8` → `#3d5a73`（在 `line` 轨道上 ≥3:1）；筛选 chip 移除按钮 hover 改为 `hover:bg-primary hover:text-on-primary`（对 `on-primary`/`primary` ≥4.5:1）；`LIGHT_PALETTE.severity` 同步为 `sev3 #8a6200`、`sev4 #3d5a73`。**浅色顶栏根因与修复（2026-12-20 单行顶栏）**：此前 `@theme static` 浅色默认块沿用了深色顶栏 token，导致浅色主题顶栏仍是深色；本次将浅色 topbar token 改为 `topbar #f8fafc`、`topbar-line #cbd6e0`、`topbar-ink #0c1720`、`topbar-muted #4b5c69`、`topbar-accent #0b6e4f`、`topbar-field #ffffff`、`topbar-field-line #7b8b9a`（`topbar-line` 仍只是装饰分隔线，`topbar-field-line` 对 `topbar-field` 3.50:1、对 `topbar` 3.34:1），深色覆盖保持 `#08111a/#1c3142/#f1f5f9/#9fb0be/#3bf0b0/#0b1723/#54738a` 不变；`ThemeToggle` 顶栏变体边框用 `topbar-field-line`。`THEME_COLORS.light = '#F8FAFC'`，`web/src/app.html` 预绘脚本同步 `meta[name=theme-color]`（dark `#071019` / light `#F8FAFC`）。`tokens.test.ts` 同时校验浅色顶栏为浅色且与深色顶栏不同、`topbar-ink`/`topbar-muted` 对 `topbar-field` ≥4.5:1、`topbar-field-line` 对 `topbar`/`topbar-field` ≥3:1、浅色 `topbar-line` 为 `#cbd6e0`。新增 token 实际名只有 `--color-row-hover`、`--color-signal`、`--color-signal-cyan`、`--color-signal-amber`（**没有** `--color-deck-*`，§5.1 的 `--color-deck-*` 是草案名）；`web/src/app.html` 预绘脚本读 `sentinel.theme.v1` 并同步 `meta[name=theme-color]`；`web/src/lib/theme/{theme,palette,contrast,motion}.ts` 提供 `themeStore`/`initTheme`/`setTheme`/`toggleTheme`/`chartPalette(theme)`/`chartThemeStore`/`resolveChartTheme`/`printingStore`/`initPrintTheme`/`applyMotionPreference`。
- **主题入口与持久化**：`ThemeToggle.svelte` 出现在 `AppShell` 顶栏右侧区（`variant="topbar"`，位于搜索放大镜按钮之后、账号区之前；仅此变体文字 `<sm` 隐藏、仅图标，保留 `aria-pressed`/`aria-label`/`title`）与登录页右上角（`variant="page"`，所有宽度保留文字）；默认深色、切换写入 `localStorage['sentinel.theme.v1']`、跨标签页同步；组件用 `chartPalette($chartThemeStore)` 在主题变化时重绘（趋势/Sankey/环图/告警时序/总览）。
- **打印与减弱动效**：打印媒体下 CSS token 由 `@media screen` 排除深色覆盖，同时 ECharts/DOM 调色板经 `resolveChartTheme(theme, printing)`/`chartThemeStore` 强制切换为浅色（`initPrintTheme` 在根布局 `onMount` 监听 `matchMedia('print')` 与 `beforeprint`/`afterprint`，维护 `printingStore`，卸载时清理）；`EChart.svelte` 通过 `theme/motion.ts` 的 `applyMotionPreference` 在 `(prefers-reduced-motion: reduce)` 下强制 `animation: false` 并监听变化。打印调色板与 motion 均有单测（`theme.test.ts`、`motion.test.ts`），但 Linux 系统打印/PDF 与真实打印机未做端到端人工复核。
- **克制细节**：零圆角、1px 细线、`.ov-panel` 右上/左下 8px L 形角标（纯装饰）；发光/渐变只出现在 LED、级别点/徽标、细进度线与 ≤12% 填充；无扫描线、无循环闪烁、无大面积发光。硬编码浅色已清理（16 处 `hover:bg-[#F3FAF6]`→`hover:bg-row-hover`、`TRIAGE_STATUS_COLORS`→CSS 变量、`AppShell` 的 `bg-white/5` 换 token）。
- **对比度自动校验**：`web/src/lib/theme/tokens.test.ts` 解析 `app.css`/`app.html`，校验浅/深 token 完整性、只覆盖已知 token、`@media screen` 作用域、色板与 token 对齐、两套 WCAG 对比度阈值（正文/语义文字、填充按钮与 chip hover、级别对徽标底、信号条对表面与 `line` 轨道、`topbar-field-line` 对 `topbar-field`/`topbar`、顶栏文字对 `topbar-field`、浅色顶栏为浅色且与深色不同、`topbar-line` 装饰值等）。该测试**不**校验 `prefers-contrast`/打印样式（打印由 `theme.test.ts` 覆盖）。

### 17.2 页面模块（最终名称与限制）
总览模式在页头之外共 14 个模块：12 个来自 `overview`（KPI 四联、趋势、级别分布、Sankey、事件类型、高频规则签名、Top 来源、Top 目标、流量协议、应用层、Top 端口、最近告警），2 个来自现有 `/api/v1/rules` 与 `/api/v1/sensor`（规则与规则源、传感器与采集健康）：
- KPI 四联（`OverviewKpi`：待处理告警 / 总告警 / 高危告警 / 处置进度，保留 `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4` 与 4 直接子卡）。
- 告警趋势（`OverviewTrend`：按严重级别 1–4 堆叠柱，无总量/高危折线参考线；1h 5 分钟桶、24h 小时桶、7d 天桶；若存在未知级别，图下注明「部分告警的严重级别不在常规范围内，仅计入总数，未显示在堆叠柱中」，此说明只针对告警趋势图，未知级别在趋势图中**不**单独堆叠；页头时间分布条另将差额堆为「其他级别」段，见 §3.1）。
- 告警级别分布 + 处置状态（`OverviewSeverity`：DOM 实现，四行级别 + 处置四段条；`severityDistributionRows` 对 1–4 之外按 `total - 已知` 追加「未知」行，占比按 total；空窗口只显示四行 0）。
- 攻击关系（`DashboardSankey` 复用，标题「攻击关系」；关系上限 500 条，每列按流量最多 8 个真实节点 + 1 个「其他（合并）」节点，合并节点不可点击/筛选且不进入下钻按钮；卡片内另为 `asset_group` 节点渲染可聚焦 DOM 下钻按钮，`role="group" aria-label="按资产组下钻"`，排除合成未分组节点 `group:__ungrouped__`（`isUngroupedSankeyNode`）与四个合成合并节点精确 id `src:__other__`/`type:__other__`/`target:__other__`/`group:__other__`（`isOtherSankeyNode`），真实资产组同名「未分组」或以 `:__other__` 结尾的真实组名仍可下钻；键盘可写 `asset_group`。事件类型/来源/目标通过对应排行榜 DOM 按钮下钻，Sankey 图本体仍为鼠标点击）。
- 事件类型分布（`OverviewEventTypes`，**Top 10**，无“其他”合并/环比）。
- 高频规则签名（`OverviewSignatures`，**Top 10**，设计稿 Top 5）。
- Top 威胁来源（`OverviewSources`，**Top 10**）。
- Top 受害目标（`OverviewTargets`，**Top 10**）。
- 流量与协议（`OverviewTraffic`：流记录 / 字节 / 包数 + 后端最多 12 条 `(proto, app_proto)`，`overviewProtocolRows` 不截断为 6，标题动态「Top N 协议」；流记录为 0 显示「未采集到流量记录」，无协议明细显示「暂无协议明细」）。
- 应用层信号（`OverviewAppEvents`：DNS/TLS/HTTP 计数 + 各 Top 3；`count=0` 显示「未采集到记录」，`count>0 && top 为空` 显示「暂无有效域名/SNI/Host」）。
- Top 目的端口（`OverviewPorts`，**Top 10**）。
- 最近告警（`OverviewRecentHigh`，**窗口内所有级别，最多 10 条**）。
- 规则与规则源（`OverviewRules`，`/api/v1/rules`）。
- 传感器与采集健康（`OverviewSensorHealth`，`/api/v1/sensor`；**无 sparkline**、不展示 CPU/内存/带宽）。
- **总览没有环比列**（`overview` 不返回前一窗口数据）；筛选视图仍保留原 `/api/v1/dashboard` 的环比/对照窗口展示。
- 页头时间分布条（`OverviewTimeline` + `lib/overview/timeline.ts`）在总览模式展示当前 overview 的告警/流量分布，未知级别以中性色「其他级别」段堆叠在最上层；筛选视图只显示刻度与平基线，自定义 `from`/`to` 时整条隐藏；视觉层次、缩放、tooltip 定位、交互与空态见 §3.1。
- 空态/稀疏态与错误态按 §10 的设计落地：0 条告警保留页头监听 LED、趋势空网格文案、各 Top 列表「暂无…」；总览加载失败/刷新失败与空态文案区分；切换窗口清空旧数据转错误/骨架，同窗口刷新失败才保留旧数据。

### 17.3 URL、筛选视图与导航
- 总览模式：无告警筛选参数（可带 `window=1h|24h|7d`，默认 24h 省略）→ 拉 `/api/v1/overview` + `/api/v1/rules` + `/api/v1/sensor`；切换窗口清空旧窗口数据（不保留旧数据配新预设）。URL 中非法 `window` 前端解析回落 24h，API 侧严格枚举。
- 筛选视图：带任一旧告警筛选参数（14 个）或非法筛选值 → 复用 `GET /api/v1/dashboard` 与 `params.ts`/`links.ts`；`OverviewFilterBar` 显示中文 chips（可单删；`status=untriaged` chip 显示「未处置」）、「重置筛选」、「在告警页查看当前筛选」；**不复用全局模块**——流量与协议、应用层信号、Top 目的端口、最近告警只在总览显示，条内写明「清除筛选后回到总览」；规则/传感器仍显示。非法筛选沿用错误态并可「清除筛选并重试」。
- **筛选视图 window 语义**：URL 无显式 `from/to` 时，当前 `window` 预设从同一时刻起算换算为 RFC 3339 `[from, to]` 发给 `/api/v1/dashboard`（`windowPresetRange`/`buildDashboardWindowQuery`，24h 也显式下发）；在筛选视图内切换窗口会按新预设重新请求（重载 key `dashboardFilterKey` 含 preset 与规范化筛选，含显式 from/to）。URL 显式带 `from`/`to`（任一）时以显式范围为请求窗口（优先于预设），页头隐藏窗口分段并显示「自定义时间范围」徽标（同时隐藏时间轴）；移除「时间范围」chip 后回到预设窗口。
- 切换窗口/筛选/视图或校验失败时清空旧数据进入错误/骨架，仅同 key 刷新失败保留旧数据并提示；手动刷新/切换窗口/筛选重置 60s 自动刷新倒计时（`autoRefreshResetKey`）。
- 总览点击事件类型/签名/来源/目标/端口/Sankey 节点或资产组下钻按钮写 URL 进筛选视图（保留当前 `window`）；最近告警行跳 `/alerts?...&alert_id=` 打开详情抽屉。
- `DashboardFilterBar.svelte` 已删除，不再有筛选输入控件。
- 导航与单行顶栏：2026-12-20 单行顶栏改造后，sticky 顶部 `<header>` 只有一行不换行容器（`flex min-h-14 items-center gap-1.5 px-2 sm:gap-3 sm:px-4`），左侧品牌（`<sm` 隐藏以保留导航宽度、`sm+` 图标、`md+` 词标、`wide+` 副标题）→ 中间全站唯一 `nav[aria-label="主导航"]`（`flex-1` 同行 `overflow-x-auto`）→ 右侧区（搜索放大镜按钮 → `ThemeToggle` → `SaveButton`（保存/保存队列）→ 开放模式/账号区）。导航 1440/1080 完整显示、更窄在容器内横向滚动、不折行不遮挡内容且无页面级横向溢出（320 同样无页面级溢出）；导航容器 `h-14`、链接不固定 `h-14` 由 `items-stretch` 自适应高度，16×16 图标仅 `wide+` 显示，`pending` 项显示「建设中」。9 项顺序为总览（`/dashboard`）、告警处置（`/alerts`）、流量、事件、规则、资产、追踪（`/tracking`）、传感器、设置；当前项 `aria-current="page"`（`isNavActive` 判定：精确路径或嵌套子路径），激活样式为底部 2px `topbar-accent` 信号条 + 半透明 `bg-topbar-line/40` 底 + `font-semibold text-topbar-ink`，非当前 `text-topbar-muted`。原左侧栏 `aside w-48` 与 lg 以下换行导航已删除；不用汉堡折叠菜单（入口始终可见）；`/`、登录成功默认、`DEFAULT_LANDING` 均为 `/dashboard`；品牌链接指向 `/dashboard`（`aria-label="SENTINEL 总览"`）。
- 顶栏与可访问性：右侧区顺序为统一检索放大镜按钮 → `ThemeToggle variant="topbar"`（仅顶栏变体文字 `<sm` 隐藏、仅图标；登录页变体所有宽度显示文字）→ `SaveButton`（顶栏「保存」按钮与保存队列按钮，`<sm` 保存按钮只显图标与状态圆点、保存队列按钮保持紧凑图标按钮可见；保存队列面板 `SavePanel` 为 header 内跨路由非模态浮层，退出登录队列非空先确认、保存中禁止退出）→ 开放模式 badge「开放模式 · 匿名」或用户名+角色 badge（管理员/分析员/只读）+ 仅 `wide+`（1440）的「账号角色 …」+「退出登录」/「退出中…」；用户名 `<sm` 隐藏（`max-w-24 xl:max-w-32`）。统一检索默认收起，点击按钮（`aria-label="统一检索"`、`aria-expanded`、`aria-controls` 仅展开时指向 `global-search-panel`）后在 header 内展开绝对定位浮层（`absolute inset-x-2 top-full z-40 mt-1 sm:inset-x-auto sm:right-4 sm:w-[28rem]`，`bg-topbar border-topbar-field-line`），内含 `form id="global-search-panel" role="search" aria-label="统一检索"` + `sr-only` label + `#global-search`（`type="search"`，36px）+「检索」/「跳转中…」提交 + 关闭按钮（`aria-label="关闭检索"`）；展开自动聚焦并全选，`Esc` 仅在焦点位于浮层内或触发按钮上时阻止并归还焦点（其他焦点位置只收起、不阻止事件传播，忽略 `isComposing`/`defaultPrevented`）、点击外部收起、关闭按钮归还焦点并清空 `searchError`、路由/历史变化经 `afterNavigate` 自动收起，提交逻辑不变（六种输入经 `parseSearchQuery`），成功后收起并归还焦点；`goto` 失败/中止仅在 `searchOpen` 仍为真时设置 `searchError`，重新展开 `toggleSearch` 清空旧错误；检索错误只在浮层内显示一处（`role="alert"`；`logoutError` 横幅独立、不共存于正常检索流程；已移除 header 下方外部错误条），`logoutError` 仍在 header 下方。Tab 顺序：skip link（首个 Tab）→ 品牌链接 → 9 个导航链接 → 搜索触发按钮 → `ThemeToggle` → 保存/队列按钮 → 账号操作；打开浮层后浮层 DOM 位于 header 末尾。skip link「跳到主要内容」→ `#main-content`（sr-only、聚焦可见、Enter 后落点不被 sticky header 遮挡），`<main id="main-content" tabindex="-1">` 兜底类名 `mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-20 p-3 sm:p-4 lg:p-6`；`<header bind:clientHeight={headerHeight}>` 实测单行 header 高度后由 `<main>` 写 inline `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（`headerHeight` 为 0 时不写，用 `scroll-mt-20` 兜底），覆盖 320、经典滚动条占用导航容器等情况；页脚为 `AppFooter`（产品名 `Sentinel` +「关于与许可」(`/about`) 链接 + MaxMind 完整署名句与 DB-IP 链接，由 `AppShell` 与 `/about` 匿名独立框架渲染），原 `SENTINEL P3 · WebUI` 与规则源许可长摘要已移除；完整第三方许可、规则源署名与 GeoIP 说明统一在公开只读 `/about`（匿名/登录/开放模式/后端不可达均可访问），登录页底部提供 `/about` 入口。顶栏不新增传感器/摄取状态指示（仍在总览页 `OverviewHeader`）。

### 17.4 后端 `/api/v1/overview` 最终字段与行为
响应结构（以 `crates/sentinel/src/api/overview.rs`、`docs/openapi.json`、`web/src/lib/api/schema.ts` 为准）：
- `window`: `{ preset: "1h"|"24h"|"7d", from, to, bucket_seconds }`；`from`/`to` 为 UTC RFC 3339 字符串；桶宽固定 300/3600/86400；趋势桶名义 1h=12、24h=24、7d=7，按 epoch 对齐可能为 13/25/8（`overview.rs` 注释已修正）。
- `alerts`: `total`、`high`、`pending`、`status_counts`（含 0 值）、`triage_truncated`、`severity_distribution`、`trend`（每点 `bucket`/`count`/`high_count`/`severity_counts[4]`，零填充）、`top_signatures`（含 `signature_zh` 可选）、`top_event_types`（含 `share`）、`top_sources`、`top_targets`、`top_ports`（`dest_port`/`count`）、`recent_high`（窗口内所有级别，最多 10 条）、`sankey`（`nodes`/`links`/`truncated`）。
- `traffic`: `flows`、`bytes`、`packets`、`protocols`（`proto`/`app_proto`（空串表示未知）/`flows`/`bytes`/`packets`，Top 12）、`trend`（每点 `bucket`/`flows`/`bytes`，与 `alerts.trend` 共用 epoch 对齐桶网格、零填充、最旧桶在前、首桶标签 `window.from`）。totals 与 `trend` 来自同一按桶聚合查询的原始桶行，`packets` 只进 totals；协议分布查询不变，flows 扫描仍为 2 次。`TrafficTrendPoint` 已加入 OpenAPI（overview 相关 schema 共 14 个）。
- `events`: `dns`/`tls`/`http` 各含 `count` 与 `top`（最多 10 项，`value`/`count`）。
- **参数**：只接受 `window` 查询参数，严格枚举 `1h`/`24h`/`7d`（精确匹配、不 trim、不做大小写折叠；省略默认 `24h`；非法值或重复 `window`（如 `?window=1h&window=7d`）→ 400 `invalid_argument` `field=window`）；`from`/`to`、`sensor_id` 与告警筛选参数等未知参数被忽略（不参与查询）；未认证 401；viewer 等所有已登录角色可读。
- **OpenAPI/schema**：查询参数 `window`、`OverviewWindow.preset` 与 `WindowPreset` 均为 enum `["1h","24h","7d"]`；`schema.ts` 中 `WindowPreset = "1h" | "24h" | "7d"`；契约测试断言不接受筛选参数且枚举一致。
- **缓存与超时**：同一 preset 的并发 miss 共享一次 in-flight 装载，所有等待者收到同一结果（成功、错误或空结果都会共享一次）；装载结束即清除 in-flight，错误/空结果不持久缓存，下一次请求可重试；只有非空成功结果从装载完成时刻起缓存 30s。每个请求的 `query_timeout` 覆盖等待加加载全过程；发起请求被取消或超时时，守卫立即清除 in-flight 并以固定 503 `clickhouse is unavailable` 唤醒等待者（不挂起、不缓存）；不同 preset 的槽位独立、互不阻塞、互不驱逐。共享错误仍映射：503 固定文案，其它 500 `internal server error`（500 路径等待请求可能各自记录一次日志）。`alerts`/`traffic`/`events` 三组 `tokio::join!` 共用 `storage.clickhouse.operation_timeout_ms` 预算；`/api/v1/dashboard` 行为不变（仅抽共用 helper）。

### 17.5 测试与文档
- 前端单测新增/更新：`theme/theme`（含打印调色板/`initPrintTheme`）、`theme/motion`、`theme/tokens`（token 对齐 + 对比度 + `app.html` 脚本）、`theme/palette`、`overview/{window,mode,format,filters,charts,requests}`、`overview/timeline`（桶合并与部分桶裁剪、同网格重复点累加、乱序排序、窗口外点过滤、6 位微秒 RFC3339、60 桶/400 刻度防御上限、告警/流量缩放与最小高度、未知级别 other 段（部分/全未知/`count<sum`/重复+未知组合）、全零空态、对齐刻度与 7d 08:00、tooltip/aria（含其他级别追加）/窗口汇总「时间分布（北京时间）：」前缀），并更新 `dashboard/charts`、`alerts/chart`、`alerts/format`、`dashboard/format`、`dashboard/params`（含 `windowPresetRange`/`buildDashboardWindowQuery`/`dashboardFilterKey`）、`auth/login`；`web/src/lib/components/overview/layout.test.ts` 同时保留卡片等高静态契约并新增时间条静态契约（根 `role="group"`、测试钩子、无障碍、`--color-ink-4` 等 token、tooltip `id`/`aria-describedby`/`w-[min(18rem,100%)]`/`top-full`/`pointer-events-none`/`print:hidden`、motion-reduce、总览/筛选传参）；此前隔离远端 `pnpm test` 真实输出为 **51 文件 / 587 tests**（该阶段历史记录）；合并 #21/#22/#23 后的最终全量门禁见本节末（Vitest **57 文件 / 675 用例全部通过**，`scripts/ci.sh web openapi`、`TZ=America/New_York pnpm -C web test`、`pnpm -C web build` 与 `scripts/ci.sh e2e` 均退出码 0；`embed` 在合并前分支退出码 0）。后端新增 `crates/sentinel/tests/overview.rs`（非 ignored 覆盖 401/400/503/RBAC/重复 window；ignored 真 ClickHouse 空库/窗口/Top/缓存）；`docs/openapi.json` 与 `schema.ts` 再生成（纯新增 + enum）。
- E2E：合并 #29/#30 与大屏后共 23 个 spec / 100 passed（约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed；`playwright test --list` 默认 23 files / 100 tests、设 `SENTINEL_SCREEN_SHOTS_DIR` 时 23 files / 101 tests；合并前各分支基线均为 22 个）（基础 10 个：`alerts-list.spec.ts`、`assets.spec.ts`、`auth-flow.spec.ts`、`open-mode.spec.ts`、`responsive.spec.ts`、`roles.spec.ts`、`rules-auth-key.spec.ts`、`service-control.spec.ts`、`theme.spec.ts`、`z-alerts-triage.spec.ts`；另有 `ntp-settings.spec.ts`、`overview-card-height.spec.ts`、`top-nav.spec.ts`、`rule-source-labels.spec.ts`、`topbar-search.spec.ts`、总览时间分布条新增的 `overview-timeline.spec.ts`、InfoHint 的 `info-hint.spec.ts`、关于与许可页新增的 `about-license.spec.ts`、无上游开源名断言新增的 `no-upstream-names.spec.ts`、告警详情抽屉重排新增的 `alert-detail-layout.spec.ts`、签名中文化 `signature-localization.spec.ts`、统一保存流程新增的 `save-flow.spec.ts`（8 个用例 + `e2e/mocks.ts` 重启/operations/health mock，既有 `ntp-settings`/`service-control`/`rules-auth-key`/`auth-flow`/`open-mode`/`top-nav` 更新为队列语义）与安全态势大屏 `screen.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_SCREEN_SHOTS_DIR` 控制的截图用例，其中三视口无溢出用例同时断言页头时钟两行几何：meta/time 不重叠、时间与日期格式、clock 在 header 内且不与 brand/右侧控件重叠）；告警详情抽屉重排后为 20 spec / 81 passed；合并 #29/#30 与大屏后为 23 spec / 100 passed（设 `SENTINEL_SCREEN_SHOTS_DIR` 时 101 passed））；`theme.spec.ts`（2 个用例）验证默认深色、切换浅色持久化与图表重绘、登录页主题（320 保留文字标签），并新增浅/深顶栏背景/文字/控件色与搜索输入背景变化、`theme-color` 同步断言，通过 `expect.poll` 仅等待 `header` 子树内目标上的动画/过渡结束（不受页面骨架 `animate-pulse` 影响，无固定 sleep）；`auth-flow` 增加 1h/7d 下钻与筛选视图切窗口断言；`responsive` 覆盖五种视口与 KPI 网格（KPI 网格链与 4 直接子卡保留）；`top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例）覆盖单行顶栏、唯一 `nav[aria-label="主导航"]`、9 项顺序/href（2026-12-24 起含「追踪」）、`aria-current="page"` 切换与品牌链接回 `/dashboard`，1920/1440/1080/720 无页面级横向溢出、1440/1080 控件同行且导航完整、1080×1080 认证态完整导航/角色 badge/右侧控件同行不滚动、720 与 320×640 窄视口中「设置」位于导航可视范围内并可点击（320 显式断言导航容器溢出且可横向滚动：`scrollWidth > clientWidth`/`scrollLeft > 0`；320 认证态页面无横向溢出），键盘 Tab 经过全部 9 个导航链接且焦点可见、skip link「跳到主要内容」→ `#main-content`（`expect.poll` 断言 hash/焦点、`scrollY < scrolledFromTop`、`mainTop >= headerBottom - 2`、`scrollMarginTop >= headerHeight + 2`），以及顶栏既有元素在 1440/720/320×640 的断言；`topbar-search.spec.ts`（8 个用例）覆盖默认收起、1440/720/640/320 展开聚焦与浮层在视口内、`Esc` 仅在焦点位于浮层/触发按钮时阻止并归还焦点（焦点移出时 window 冒泡探针验证页面级监听收到未 `defaultPrevented` 的 Escape）、关闭按钮点击并归还焦点、外部 pointerdown/再次点击触发按钮关闭、有效 IP/域名提交跳转并收起且触发按钮重新获得焦点、非法输入保留浮层内 `role=alert`（正常检索流程页面仅一处，`logoutError` 横幅独立）并可修正、错误态关闭后重新展开无残留 alert/旧错误文本、路由/历史后浮层关闭；`rule-source-labels.spec.ts`（2 个用例）覆盖设置页规则源列表与规则页规则源表功能化中文名/说明、`/about` 许可入口、禁用/未配置访问密钥源仍显示、未知源不渲染说明，以及 1920/1080/720 深浅主题无溢出；`no-upstream-names.spec.ts` 断言 `/login`、`/dashboard`、`/alerts` 与抽屉、`/rules`、`/sensor`、`/settings`、`/assets`、`/flows`、`/events` 等关键页面不出现开源名，排除 `/about` 与页脚合规区；`overview-timeline.spec.ts`（11 个常规用例 + 1 个受 `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例）覆盖 24h 高低峰与柱高/最小高度、非对齐 1h/24h/7d 的 13/25/8 桶与首尾窄桶、窗口切换更新桶数与刻度、全零与筛选视图空态、tooltip 键盘 Tab/Escape/blur/click+mouseleave 且定位在端点行下方并夹在容器内、未知级别 other 段与 tooltip 文案、深浅主题 fill/stroke 差异、1440/1080/720 视口无横向溢出与 pageerror、选中时间窗按钮四边边框与右边界命中（含键盘聚焦相邻按钮时 inset 焦点轮廓 `focus-visible:outline-offset-[-2px]` 与选中态四边边框共存，不依赖抬高 z-index）、刷新中页头控件与时间轴几何稳定、预设/自动切换页头宽度稳定；截图用例 mock `/api/v1/overview` 场景输出 8 张截图。2026-12-20 审查修复后复测：`scripts/ci.sh web openapi` 退出码 0（lint 通过、svelte-check 0 errors / 2 条既有 `AlertDrawer.svelte` warning、Vitest **57 个测试文件 / 675 个用例全部通过**（新增 1 条 token 断言，并入 #21 规则源说明测试，并含 #23 时间分布条与布局/契约用例）、OpenAPI contract up to date）；`scripts/ci.sh e2e` 退出码 0（Playwright **51 passed**，约 1.9m，含 `rule-source-labels.spec.ts` 2 个用例与 `overview-timeline.spec.ts` 8 个常规用例，无失败、无 ClickHouse 超时）；`scripts/ci.sh embed` 合并前退出码 0（web build 成功、release 构建通过，`_app/immutable/entry/start.DzDS_K1M.js` 嵌入 `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）；最终复测日志保存在受控测试环境（上一轮日志亦保留）；签名中文化切片前最终实测 Vitest **59 个测试文件 / 731 个用例全部通过**，Playwright **19 个 spec / 72 passed**（含 `no-upstream-names.spec.ts`）；告警详情抽屉重排新增 `alert-detail-layout.spec.ts` 后 20 个 spec / 81 passed；新增 `signature-localization.spec.ts` 后当前 21 个 spec，合并 #29/#30 与大屏后实测 Vitest 73 个测试文件 / 941 个用例、Playwright 23 个 spec / 100 passed（设 `SENTINEL_SCREEN_SHOTS_DIR` 时 101 passed）（历史基线：合并 #29/#30 后 Vitest 67 个测试文件 / 881 个用例、Playwright 22 个 spec / 92 passed；大屏单分支 Vitest 66 个测试文件 / 806 个用例、Playwright 22 个 spec / 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 93 passed）。
- 顶部导航（2026-12-20）：`web/src/lib/nav.ts` 新增 `isNavActive(pathname, href)` 纯函数（精确路径/嵌套子路径，相似前缀不误判），`web/src/lib/nav.test.ts` 单测覆盖 9 项顺序与中文标签（含 2026-12-24 新增「追踪」）及判定边界（嵌套子路径肯定断言单列，含 `/dashboardx` 相同前缀负例）；此前 Vitest 已通过（合并 #19 的 `layout.test.ts` 后；合并 #21 与单行顶栏改造后为 56 文件 / 642 用例全部通过，合并总览时间分布条后为 57 文件 / 675 用例全部通过）。
- 单行顶栏与顶栏主题（2026-12-20）：新增 `web/src/lib/components/appshell-topbar.test.ts`（9 个用例，读 Svelte 源码断言单行 sticky header/唯一 nav 同行/品牌响应式退化/导航链接不固定 `h-14`（容器 `items-stretch`）/图标仅 wide/右侧区顺序/用户名 `max-w-24 xl:max-w-32`/「账号角色 …」`wide:inline`/搜索浮层 aria（`aria-controls` 仅展开、`form role=search aria-label`）/焦点与 Esc 范围（忽略 `isComposing`/`defaultPrevented`）/关闭按钮/外部点击/`afterNavigate`/错误仅浮层内/无硬编码色值/ThemeToggle 按 variant 区分标签）；更新 `web/src/lib/theme/tokens.test.ts`（浅色 topbar token 新值、深色 7 个 topbar token 精确值、浅色顶栏与深色不同、`topbar-field-line` 对 `topbar-field`/`topbar` ≥3:1、`topbar-ink`/`topbar-muted` 对 `topbar-field` ≥4.5:1、`topbar-accent` on `topbar-field` ≥4.5:1、`topbar-line #cbd6e0`、`app.html` light theme-color `#F8FAFC`）与 `web/src/lib/theme/theme.test.ts`（`THEME_COLORS.light #F8FAFC`、`theme-color` 同步）；2026-12-20 审查修复后复测 `scripts/ci.sh web openapi`：Vitest **57 文件 / 675 用例全部通过**（新增 1 条 token 断言，并入 #21 规则源说明测试；lint 通过、svelte-check 0 errors / 2 条既有 `AlertDrawer.svelte` warning、OpenAPI contract up to date）。E2E 更新 `top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例）、`theme.spec.ts`（2 个用例，新增浅/深顶栏与搜索输入背景断言，通过 `expect.poll` 仅等待 `header` 子树内目标上的动画/过渡结束（不受页面骨架 `animate-pulse` 影响）且登录页 320 保留文字标签）并新增 `topbar-search.spec.ts`（8 个用例：默认收起、1440/720/640/320 展开聚焦与视口内定位、Esc 仅在焦点位于浮层/触发按钮时阻止并归还焦点、关闭按钮点击并归还焦点、外部点击/再次点击关闭、有效查询跳转关闭、非法输入浮层内 `role=alert`（正常检索流程页面仅一处，`logoutError` 横幅独立）并可修正、错误态关闭后重新展开无残留 alert/旧错误文本、路由/历史后浮层关闭）；E2E spec 总数 13 → 14（#21 的 `rule-source-labels.spec.ts`）→ 15（本次 `topbar-search.spec.ts`）→ 16（总览时间分布条 `overview-timeline.spec.ts`），`scripts/ci.sh e2e` 退出码 0、合并后 Playwright **51 passed**（约 1.9m，含 `rule-source-labels.spec.ts` 2 个用例；合并前分支 41 passed）；`scripts/ci.sh embed` 合并前退出码 0（`_app/immutable/entry/start.DzDS_K1M.js` 嵌入 `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）。截图仍为 `/tmp/opencode/topbar-v2/`（共 16 张：`topbar-v2-{dark,light}-{1920,1440,1080,720,320}.png` 10 张 dashboard、`topbar-v2-search-{dark,light}-{1440,320}.png` 4 张搜索展开态、`topbar-v2-auth-{dark,light}-1440.png` 2 张登录态；远端与本机一致，审查修复未改变截图视口的呈现）。 已知未覆盖：角色不一致（`effective_role !== role`）的种子账号 E2E 未做（靠 `wide:inline` 断点与源码断言保证 1080 隐藏）；Firefox/Windows 经典滚动条平台未实测；`Escape` 与告警抽屉/dialog 同时在焦点的组合场景仍无专门 E2E（已补 `window` 冒泡探针验证焦点移出浮层时页面级监听收到未 `defaultPrevented` 的 Escape，并靠焦点范围实现与用例覆盖）。
- 文档：`web/DESIGN_SCIFI.md`（双主题规范 + 总览页重写 + 单行顶栏/顶栏主题修复）、`docs/USER.md`（§1 顶栏交互、§3 总览、§8 响应式与测试）、`docs/KNOWN_ISSUES.md`、`docs/PLAN.md`、`docs/CHANGELOG.md`、`CONTEXT.md`、`web/README.md`、本文件同步。
- 截图：时间分布条真实截图已生成到 `/tmp/opencode/overview-timeline-bars/`，由真实构建 WebUI + 真实 sentinel/Playwright 环境、mock `/api/v1/overview` 场景生成：`dark-1440x900-24h-peaks.png`（1440×2531）、`light-1440x900-24h-peaks.png`（1440×2531）、`dark-1080x1080-1h-peak.png`（1080×2826）、`light-1080x1080-1h-peak.png`（1080×2826）、`dark-720x900-24h-empty.png`（720×4695）、`light-720x900-24h-empty.png`（720×4695）、`dark-1440x900-24h-tooltip.png`（1440×2531）、`light-720x900-7d.png`（720×4676）。tooltip 图已目视确认提示框显示在端点时间行下方、未遮挡端点；未对全部截图逐张做人工视觉审查。
