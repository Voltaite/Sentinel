# SENTINEL 前端改版设计提案：SENTINEL / 监听栅格（SIGNAL GRID）

状态：阶段 2 已实施，实施基线为 main `b43d974`（含 PR #13 服务重启 UI；设计方向基于 `5d3053e` 的「方向 A 信号带」浅色驾驶舱）。本文记录方向、token、组件规则、逐页改法、实施偏差与已知缺口；阶段 2 由 7 个提交 `bd726e0`（设计提案与静态草图）、`a9e4cde`（token 与外壳/登录页）、`8ca16e8`（告警 Triage 与抽屉）、`04a6f59`（驾驶舱与流量/事件）、`325d3e5`（资产与传感器）、`aeaac31`（规则页与规则源列表）、`a7a9fcf`（设置页与服务控制）完成。旧 `web/DESIGN_PROPOSAL.md` 已被本提案取代（不修改旧文件）。

**2026-12-20 增量（总览与全站双主题）**：`/dashboard` 已改为登录后第一眼的「总览」，导航顺序与默认落地页同步调整（§3.2、§5.3、§7、§8.1）；全站新增语义 token 双主题（默认深色、浅色保留原「监听栅格」外观，顶栏与登录页有切换器），原「禁止暗黑模式、主题切换器」的禁令已由用户确认解除（§1.2、§2.1、§6）。深色不是第二套 CSS：所有页面仍由同一套语义 token 适配，ECharts/DOM 图表调色板通过 `chartThemeStore`/`resolveChartTheme` 随主题与打印状态重绘（打印时统一回落浅色）；打印媒体下 CSS 深色覆盖也不生效、回落浅色默认（§1.2、§2.1）。`prefers-reduced-motion: reduce` 下 ECharts 也通过 `applyMotionPreference` 强制关闭动画（§1.2、§6）。

**2026-12-20 增量（顶部导航，已被下一条单行顶栏改造取代）**：WebUI 外壳从「顶栏 + 左侧栏 + lg 以下换行导航」改为单一 sticky `<header>` 两行结构：第一行为原有品牌、统一检索、主题切换与账号区，第二行为全站唯一的 `nav[aria-label="主导航"]` 横向导航（窄屏在导航行容器内 `overflow-x-auto` 横向滚动）；删除侧栏与旧换行导航；新增「跳到主要内容」skip link 与 `<main id="main-content">`（§3、§3.2、§7、§8.1）。

**2026-12-20 增量（单行顶栏与浅色顶栏修复）**：顶部 `<header>` 再由两行收为单行：品牌（`<md` 仅图标、`md+` 词标、`wide+` 副标题）与全站唯一 `nav[aria-label="主导航"]`（`flex-1` 同行横向导航、图标仅 `wide+` 显示；1440/1080 完整显示，更窄在导航容器内横向滚动）以及右侧区（搜索放大镜 → `ThemeToggle` → 账号区/开放模式）同处 `min-h-14` 不换行行内；统一检索改为放大镜图标按钮 + 相对 header 绝对定位浮层（自动聚焦并全选、Esc 仅在焦点位于浮层/触发按钮时阻止并归还焦点（焦点移出时 window 冒泡探针验证页面级监听收到未 `defaultPrevented` 的 Escape）、其他焦点位置只收起不抢 Esc、点击外部/关闭按钮收起、路由/历史变化自动收起、错误仅在浮层内显示且关闭时清空）。浅色主题顶栏不再沿用深色值：`@theme static` 默认 topbar token 改为 `#f8fafc / #cbd6e0 / #0c1720 / #4b5c69 / #0b6e4f / #ffffff / #7b8b9a`，深色覆盖保持原值；`THEME_COLORS.light` 与 `app.html` 预绘 `theme-color` 改 `#F8FAFC`。`ThemeToggle` 仅顶栏变体文字 `<sm` 隐藏（仅图标；登录页 `variant="page"` 所有宽度保留文字）；导航链接不固定 `h-14`（容器 `items-stretch` 自适应）；`main` 动态 `scroll-margin-top` 与 skip link 保留（兜底类 `scroll-mt-20`），320 无页面级溢出（§1.2、§2.1、§2.2、§3、§3.1、§3.2、§3.3、§7、§8.1、§9）。

**2026-12-20 增量（总览页头时间分布条）**：`OverviewTimeline` 从装饰刻度条升级为带数据的迷你分布图（告警堆叠小柱 y 0..22，未知级别以中性色「其他级别」段堆在最上层；流量细柱 y 24..30；epoch 对齐刻度 y 32..40），数据来自 `/api/v1/overview` 的 `alerts.trend` 与新增 `traffic.trend`；`OverviewHeader` 仅在总览模式传入当前 overview 数据，筛选视图保留刻度与平基线、自定义 `from`/`to` 仍隐藏整条时间轴；E2E `overview-timeline.spec.ts` 已加入（当时 spec 共 16 个），8 张截图已生成（§5.3、§8.1、§8.3、§8.5、§9）。

**2026-12-21 增量（InfoHint 说明浮层与 NtpPanel 试点）**：新增通用说明浮层组件 `InfoHint.svelte`（圆圈感叹号 `!` 触发器、`role="tooltip"`、`use:portal` 到 `document.body`、深浅/topbar 变体、`sr-only` 常驻描述、实测宽高与 8px 视口夹紧/上下翻转、`data-info-hint-root/trigger/tooltip` 与 `data-placement`）；试点仍在设置页「时间同步」`NtpPanel.svelte` 两处。Escape 对齐 `AppShell` 检索浮层模式：仅打开时注册 capture 监听，焦点在 trigger/root 内才阻止并归还焦点，焦点在外部只关闭不抢事件；键盘焦点离开组件（含常显）一律关闭，避免遮挡/吞掉对话框 Escape；滚动关闭保留 100ms 守卫。E2E `info-hint.spec.ts` 已加入（当时 spec 共 17 个，15 个常规用例 + 截图用例），12 张截图已生成（§4.3、§8.1、§9）。

**2026-12-21 增量（统一暂存内核与顶栏保存）**：设置域写操作（配置、时间同步、服务控制、syslog 测试、导入、重新生成、drift 修复；版本回滚入口已由 2026-12-23 settings-simple 移除）改为仅浏览器内存的待保存队列（`src/lib/pending/`：`types`/`queue-core`/`queue.svelte`/`executor`/`save.svelte`）；顶栏主题切换旁新增 `SaveButton`（保存 + 队列按钮，`topbar-save`/`topbar-save-queue` 与 `data-save-state`/计数/`aria-busy`）与跨路由保存面板 `SavePanel`（`role="dialog"` 非模态、阶段进度、危险提示、定位/撤销、失败重试/丢弃/刷新基线、重启等待与诊断）；保存按固定阶段自动 `PATCH`→apply→按需重启一次→配置后动作，约 150 秒超时后可继续等待/重试检查；危险确认移至入队、保存不再二次确认；退出登录队列确认/保存中禁止退出与 `beforeunload` 提示；设置页删除旧保存草稿/应用入口，导入密钥中文别名模板与仅内存语义；控件统一 `.field-label`/`.input`/`.input-sm`/`.input-area`/`.checkbox`/`.radio`（§3.1、§4.1、§5.9、§8.1、§8.5）。

**2026-12-23 增量（设置页去版本/草稿/回滚，保存生效）**：设置页改为 6 个顶层 tab（配置编辑 / 时间同步 / 导入导出 / 用户 / 审计日志 / API 令牌），删除「应用与版本」及 `SettingsVersionsPanel`/`SettingsApplyResultPanel`/`SettingsDiff` 组件；摘要卡只保留 drift「生成文件状态」与「需要重启才能生效」，删除「已应用版本」「草稿状态」；删除草稿横幅与版本差异面板；「重新生成配置文件」移入配置页 drift 卡片；顶栏「保存」仍走统一暂存管线（入队 → PATCH → apply → `needs_restart` 自动重启），保存成功提示由顶栏保存面板/队列项显示，页面不展示热生效键/生成文件列表或 diff 面板（设置页摘要卡显示 drift 与待重启项；`applied_runtime` 与生成文件哈希在 apply/import 接口响应中返回；审计日志仅记录操作与结果，不记录这些明细）；用户可见文案不含配置版本历史/草稿/差异/配置回滚入口与措辞（规则版本字段与历史审计翻译除外）；删除版本/回滚 API 与响应 `draft_pending`/`diff`/`version`/`last_applied_at`/`source_version`，后端内部保留 `config_versions` 应用快照；E2E 页面加载标志改用 `data-testid="settings-page"`。本轮最终门禁（测试服务器 20.99 隔离目录）：Vitest **75 个测试文件 / 947 个用例**全部通过，Playwright E2E **23 个 spec / 102 passed**（约 3.5m，真实 serve/ClickHouse；受控截图用例未开启），Rust `cargo test --workspace` **848 passed / 0 failed / 23 ignored**，`cargo fmt`/`clippy -D warnings`/`openapi-check`/`svelte-check`（0 errors / 0 warnings）/`embed` 通过；设置页深浅主题 × 1440×900 / 720×900 / 320×700 共 6 张视口截图验证通过。

**2026-12-21 增量（关于与许可页与页脚精简）**：新增公开只读 `/about`「关于与许可」（匿名/登录/开放模式/后端不可达均可访问，登录页底部与全局页脚「关于与许可」为入口）；页脚改为 `AppFooter.svelte`（`AppShell.svelte` 与 `/about` 匿名独立框架均渲染），只保留产品名 `Sentinel` +「关于与许可」链接 + MaxMind 完整署名句与 DB-IP 链接（`IP Geolocation by DB-IP` → `https://db-ip.com`），移除 `SENTINEL P3 · WebUI` 与规则源长摘要；完整第三方许可、规则源许可与上游链接（ET Open 规则页/FAQ、abuse.ch Terms of Use 与各源页、Spamhaus 订阅说明、The Unlicense）、运行组件与 GeoIP 署名统一在 `/about`。`/about` 匿名框架含 skip link、主题切换、登录入口（保留 `redirectTo`）与页脚；匿名品牌链接指向 `/login`；`status === 'loading'` 时只显示品牌 + 主题切换，不闪登录按钮。版本经 `probeHealth(api, { signal })` 动态获取（5s 超时、卸载取消）：503 带版本时显示版本并标注「服务降级（部分依赖不可用）」，无数据时显示「暂时无法获取（后端不可达）」。该分支实测 Vitest 58 个测试文件 / 681 个用例、Playwright 17 个 spec / 56 个用例（新增 `about-license.spec.ts` 5 个用例）；与 InfoHint 合并后仓库共 59 个 Vitest 测试文件、18 个 E2E spec（静态计数），合并后门禁尚未复跑。
**2026-12-23 增量（安全态势大屏 `/screen`）**：新增登录后独立渲染的全屏大屏页 `web/src/routes/screen/+page.svelte`、`web/src/lib/components/screen/{ScreenHeader,ScreenGlobe,ScreenLiveFeed,ScreenStatsPanel,ScreenTicker,ScreenTypePanel}.svelte`、`web/src/lib/components/screen/screen.css` 与纯逻辑模块 `web/src/lib/screen/{aggregate,countries,demo,format,geo,globe,index}.ts`（含单测）；`+layout.svelte` 为 `/screen` 增加独立分支（保留登录守卫，不套 AppShell；匿名跳 `/login?redirectTo=%2Fscreen`）；总览 `OverviewHeader.svelte` 增加「大屏展示」新标签入口（`a[href="/screen"][target="_blank"][rel="noopener"]`）。页面使用 `cobe@2.2.1`（MIT）动态加载渲染深色点阵三维地球（源/目标标记与攻击弧线、最多 10 个中文国家标签、自建 RAF 自转、reduced-motion 静态、WebGL 不可用或上下文丢失时中文降级）；真实模式 `listAlerts({limit:200})` + SSE `/api/v1/stream/alerts`，`?demo=1` 静态演示数据不请求告警接口/SSE；布局 1920×1080/1440×900/1280×720 无横向/整页纵向溢出。视觉例外见 §5.11。`/about` 同步 `cobe`（MIT）与 Wikimedia 地图纹理（作者 Crates，CC BY-SA 4.0 许可链接）署名；SBOM 606 `components`（372 cargo + 234 npm，含根 607）。新增 E2E `web/e2e/specs/screen.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_SCREEN_SHOTS_DIR` 控制的截图用例，局部 SwiftShader WebGL 参数、截图 PNG 像素校验与 SSE 国家码告警）；Vitest **66 个测试文件 / 806 个用例**全部通过，Playwright E2E **22 个 spec / 92 passed**（测试服务器 20.99 隔离目录实跑；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 93 passed）。§8.1/§8.5/§9 同步响应式、E2E 与文件清单。
**2026-12-23 增量（告警详情抽屉重排）**：`AlertDrawer.svelte` 重排为「信号带 → 头部 → 处置（滚动区首块）→ 基本信息 → 关联告警 → 时间线 → 抓包取证 → 抑制 → 扩展信息与原始告警记录」。关联告警新增四组摘要带（含四组合计、去重后条数、跨组重叠与截断说明）与可折叠分组（原生 button + `aria-expanded`/`aria-controls`，组头显示主要签名与最近时间，默认按时间倒序展示前 3 条，余下每次 +20 增量展开，最多 200 条；DOM 锚点/面板 id 用中性 key `flow`/`five-tuple`/`src`/`dst`；四组全空只显示一处「窗口内未发现关联告警。」）；时间线改为前 5 条预览 + 每次 +20 增量，末批展开后焦点落到新显示的末行按钮/条目；新增纯函数模块 `web/src/lib/alerts/related.ts` 与 `related.test.ts`（`primarySignature` 自行按时间排序）；新增 `lib/ui/dialog.ts` 的 `modalFocus`（标题初始焦点、modal 专用选择器含 `<summary>`、面板内 Tab 循环、Escape 捕获单次关闭；抽屉打开时页面级快捷键 `/`/`j`/`k`/`Enter`/`a`/`c` 全部屏蔽；抽屉内打开的 InfoHint 优先消费第一次 Escape 并归还触发器焦点；关闭归还最初打开抽屉的列表行，经关联行切换后仍回到列表行），`AlertDrawer` 用 `untrack` 捕获初始 prop 消除既有 `state_referenced_locally` 警告（svelte-check 0 errors / 0 warnings）。新增 E2E `alert-detail-layout.spec.ts`（9 个常规用例 + 受 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 控制的截图用例），完整门禁与截图清单见 §8.1 与 §9。
**2026-12-23 增量（告警详情地理信息小节）**：`AlertDrawer.svelte` 在「基本信息」与「关联告警」之间新增「地理信息」小节（语义 `<section aria-labelledby>` + `<dl>`/`<dt>`/`<dd>`，`data-testid="alert-geo-section"` 与 `alert-geo-{src,dst}-{ip,country,asn}`），并列展示来源/目的 IP 对照、国家/地区中文名（形如「中国（CN）」）与 ASN（形如「AS37963」）；国家码为空且 IP 为私网/保留地址（IPv4 10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10；IPv6 `::1`、fe80::/10、fc00::/7，兼容 `::ffff:` 映射）时显示「内网地址，无地理归属」，公网无记录或未知/占位代码（`ZZ`、`-99` 等）显示「未知」，缺失/0 ASN 显示「—」；原始 IP 始终保留。国家坐标/中文名表迁移到共享模块 `web/src/lib/geo/{countries,country}.ts`（Natural Earth public domain，说明见 `web/src/lib/geo/README.md`），`web/src/lib/screen/geo.ts` 改为转发导出保持大屏既有 import/测试兼容；新增纯函数 `web/src/lib/alerts/geo.ts`（`isPrivateOrReservedIp`/`formatCountryLabel`/`formatAsn`）与 `geo.test.ts`、`geo-contract.test.ts`；移除扩展信息里重复的「源国家 / ASN」「目标国家 / ASN」两行。Vitest **75 个测试文件 / 956 个用例**全部通过；Playwright E2E **23 个 spec / 102 passed**（设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时含截图用例 103 passed；`alert-detail-layout.spec.ts` 11 个常规用例 + 截图用例）。§5.2、§8.1 与 §9 同步。
**2026-12-24 增量（告警聚合：事件 + 折叠组）**：`/alerts` 默认改为折叠组视图（首屏 `GET /api/v1/alerts/groups`，按 `(sensor_id, src_ip, dst_ip, dst_port, proto)` 折叠，筛选先于分组）；组行两级展开（固定 UTC 60 秒事件桶 `GET /api/v1/alerts/groups/events` → 原始告警 `GET /api/v1/alerts` 事件桶与 scope 窗口求交 → 原 AlertDrawer），整组/按组批量处置改用 `POST /api/v1/alerts/groups/state`（最多 200 组 / 单请求 2000 条告警，单事务状态+逐条审计全有或全无），新增可选共享筛选 `proto`（`/alerts`、`/alerts/timeseries`、`/dashboard`，共 15 个筛选参数）；组行显示事件次数/告警条数、规则中文签名与中性来源徽标、混合状态，处置概览严重级别按组最高级别×告警条数折算，列改为 8 个定义（默认 7 列，新增「事件 / 告警」与协议 md 起占位），抽屉关闭焦点回退原组行/页面标题，处置后已展开组保留而子级缓存重载（展开态复位）；合并 main #36 后全量门禁实测：Vitest **77 个测试文件 / 990 个用例**、Playwright E2E 24 个 spec / 110 passed（约 4.1m；设 `SENTINEL_ALERT_GROUP_SHOTS_DIR` 时 111 passed，含 7 张组视图截图），Rust `cargo test --workspace` **865 passed / 0 failed / 26 ignored**（`alert_groups` ignored **3 passed**）。详见 §5.1、§5.2、§5.3、§8.1、§9。


**2026-12-24 增量（设置页勾选控件与输入框统一）**：新增 `.check-row` 勾选行语义类（与 `.input` 同为 32px 最小高度、方角、`border-line-strong`、`bg-surface`、`px-2 py-1.5`、13px `text-ink`），统一设置页全部 checkbox 与密码三态 radio 的容器，规则页「仅检查/强制更新」两个 checkbox 也复用该类；`.checkbox`/`.radio` 改为 `appearance-none` 方角重绘（未选 `border-line-strong` + `bg-surface`，选中 `border-primary` + `bg-primary` + `--color-on-primary` 勾/点，聚焦保留全局 2px 可见 outline 并让容器边框变 `primary`，禁用 60% 透明，错误态容器 `border-danger`）。不新增 JS 表单组件，不改告警页 `.chk-input`/indeterminate 与原生 accent 规则；测试与文档同步。
**2026-12-24 增量（告警时间/协议展示与设置布尔控件布局）**：`/alerts` 折叠组事件行改用事件真实告警时间 `event.first_ts`/`event.last_ts`（`formatEventTime`：同秒 `YYYY-MM-DD HH:mm:ss`、同天不同秒 `YYYY-MM-DD HH:mm:ss–HH:mm:ss`、跨天完整起止，`title` 为 `首 至 尾`，缺失/无效回退 `event_start`），固定 UTC 60 秒桶 `event_start`/`event_end` 仍用于事件键/缓存/展开查询/API；组头首次与最近按格式化文本相等时桌面与移动摘要不重复显示「首次」行，时间块 `title` 为 `最近 …` / `最近 … / 首次 …`；折叠组桌面协议列 `[data-column="protocol"]`（72px 截断 + `title`）与展开后原始告警行协议改为普通文本（`formatProtocolValue`/`protocolLabel`，无 badge/边框/底色/内边距，移动摘要与抽屉/`/flows`/`/events` 不变）；`SettingsForm` boolean 字段改为外层 `.field-label` 在上 + 下方 `.check-row.check-row-field`（新增 `.check-row-field { @apply h-8 min-h-8 items-center py-0; }`，与 `.input` 同高 32px/同边框/同背景，checkbox 不再 `mt-0.5`，带 `已启用`/`未启用` 状态文本），help/error 在控件下方，其它 `.check-row` 组件不变。测试更新 `format.test.ts`、`alerts-groups.test.ts`、`settings-controls.test.ts`、`settings-pending.test.ts`、`alert-groups.spec.ts`（新增 Group C 单条组与协议/时间/去重断言，6 常规 + 截图用例）并新增 `settings-form-layout.spec.ts`（2 用例）；实际验证 `pnpm -C web lint` 0 errors、`svelte-check` 0 errors / 0 warnings、Vitest **79 个测试文件 / 1016 个用例**全部通过、定向 Playwright **8 passed（57.5s）**，全量 E2E 未重跑，改前/改后在隔离测试环境采集截图与量测（未入库）。


实现顺序建议：先读第 2、4、7 节建立 token 与迁移口径，再按第 5 节逐页落地，最后用第 9 节清单核对测试契约。

## 1. 概念与视觉原则

一句话定位：**把 SENTINEL 做成一台安静的网络监听仪——默认深色主题为深色机架顶栏配深色仪表画布，浅色主题为浅色顶栏与浅色仪器台，信号带是唯一的彩色线索。**

设计原则：

1. **仪器优先，不做卡片 SaaS。** 页面首先是工作台：高密度、可扫描、可定位。白底面板用 1px 细线分割，不靠大圆角、大阴影和层层浮起制造层级。
2. **颜色只表达信号和语义。** 主色绿负责当前导航、主操作和通过状态；信息蓝负责链接与标签页；告警四级色只出现在 3px 信号带、图例色块和少量 tint；其余区域保持近黑、白、蓝灰。
3. **硬边与细线。** 所有容器、按钮、输入、徽标、表格、标签页、抽屉、对话框、进度条和图表柱一律直角。层级由底色、1px 边线和 2px 硬边选中条表达。
4. **原始机器数据进终端块。** 只有原始告警记录、JSON、TOML、规则文本/diff 这类机器输出使用深色终端块；普通配置、表单、提示和 diff 摘要保持浅色。
5. **克制科技感。** 科技感来自等宽数字、刻度尺、细线框、终端标题条和紧凑的信息密度，不来自发光、渐变、玻璃拟态或动画。
6. **记忆点只放在「信号栅格」。** 两处：Triage 四段比例条下方的一条 1px 刻度尺，以及告警列表每行左侧的 3px 级别信号带。刻度尺不铺到其他页面，避免变成装饰语言。

### 1.1 自我审查：删掉的通用 AI 模板装饰

以下元素在探索阶段考虑过，已明确删除：

- ~~暗黑整页主题~~（2026-12-20 已由用户确认改为双主题：默认深色甲板 + 可切换的浅色监听栅格，见 §1.2）、霓虹描边、外发光、文字发光、扫描线动画、脉冲呼吸灯；
- 渐变按钮、渐变标题、彩色光晕背景、玻璃拟态/毛玻璃卡片；
- 胶囊形状态标签、大圆角卡片、悬浮阴影卡片、每块内容都包一张独立卡片；
- 全站英文 eyebrow（如 `TELEMETRY / OVERVIEW / STATUS`）、装饰性编号和大面积全大写；
- 把仪表盘做成「科技大屏」：装饰网格铺满全页、斜切角、HUD 圆环、地图装饰；
- 动效堆叠：入场淡入、数字滚动、柱状图逐条生长、hover 放大。仅保留 120ms 颜色/边线过渡和 ECharts 必要绘制。

保留的「科幻现代」只有可落地的克制细节：方角、1px 细线、2px 硬边选中条、等宽数字、Triage 刻度尺、终端块标题条、状态 LED 圆点、登录页极淡的 24px 背景网格。

### 1.2 双主题语义 token（2026-12-20 新增）

- **默认与切换**：首次访问默认深色（`<html data-theme="dark">`）。浅色主题即原「监听栅格」外观（顶栏随主题变为浅色，不再使用深色顶栏）；深色主题为甲板/终端仪表方向。顶栏右侧与登录页右上角各有 `ThemeToggle`（可见标签「深色/浅色」，其中仅顶栏变体 `<sm` 隐藏文字仅显图标（`sm+` 显示文字），登录页 `variant="page"` 所有宽度保留文字；`aria-pressed`、`aria-label`、`title`，键盘可达；顶栏变体边框用 `topbar-field-line`），切换后写入 `localStorage['sentinel.theme.v1']`（仅 `light` 走浅色，其余回落深色）；`web/src/routes/+layout.svelte` 在 `onMount` 调 `initTheme()` 并监听 `storage` 事件跨标签页同步，同时调 `initPrintTheme()` 监听 `matchMedia('print')` 与 `beforeprint`/`afterprint` 维护 `printingStore`。`web/src/app.html` 在首屏绘制前运行内联脚本读取该 key 并同步 `meta[name="theme-color"]`（`dark #071019` / `light #F8FAFC`，与 `THEME_COLORS.light = '#F8FAFC'` 一致），避免浅色用户首屏闪深色；CSP 现状允许 `'unsafe-inline'`，未来收紧需 hash/nonce 或外置（见 `docs/KNOWN_ISSUES.md` §2.2）。
- **一套 CSS，两套 token**：组件类名、布局和 `hover:bg-row-hover` 等 Tailwind 语义类不变；浅色值写在 `@theme static`（Tailwind 默认），深色只覆盖 `:root[data-theme='dark']` 下的语义 token，并包在 `@media screen` 中——打印时 CSS 回落浅色默认值，避免浅色纸面上出现亮字。ECharts/DOM 调色板不能读 CSS 变量，由 `resolveChartTheme(theme, printing)` 与派生 store `chartThemeStore` 在打印媒体强制返回浅色（`printingStore` 由 `initPrintTheme()` 同步），CSS 与图表一起回落浅色。两处 `color-scheme`：`html { color-scheme: light }`、`:root[data-theme='dark'] { color-scheme: dark }`。`@media (prefers-contrast: more)` 把 `ink-3`/`ink-4` 提升为 `ink-2`（CSS 级规则，`tokens.test.ts` 未对 `prefers-contrast` 做自动断言）。`prefers-reduced-motion: reduce` 下除 `app.css` 的全局动画降级外，`EChart.svelte` 通过 `theme/motion.ts` 的 `applyMotionPreference` 强制 `animation: false` 并监听该媒体查询变化。
- **总览作用域**：总览不再使用固定黑块或 `.overview-deck` 作用域，而是沿用全站语义 token——当前默认深色主题下就是方向 A 甲板（`canvas #071019`、`surface #0b1723`、`line #1c3142`、`signal #3bf0b0`），切到浅色主题即方向 B 仪器台（原浅色面板 + 仪表化细节）。`.ov-panel` 仅提供 1px 面板与 8px L 形角标。
- **新增 token**：`--color-row-hover`（表格/列表行 hover，取代 16 处硬编码 `hover:bg-[#F3FAF6]`）、`--color-signal` / `--color-signal-cyan` / `--color-signal-amber`（图表强调、状态灯、总览仪表；浅色沿用 primary/link/warn 色系）。没有 `--color-deck-*` token（早期草案名，未实施）。`--color-st-*` 现在通过 CSS 变量 `var(--color-st-*)` 被 `TRIAGE_STATUS_COLORS` 引用；ECharts 不能读 CSS 变量，由 `web/src/lib/theme/palette.ts` 的 `chartPalette(theme)` 提供与 token 对齐的具体十六进制值（`LIGHT_PALETTE` 的 `sev3`/`sev4` 为 `#8a6200`/`#3d5a73`），图表组件用 `$chartThemeStore`（而非直接用 `$themeStore`）派生 option/内联色，主题切换或打印状态变化时重绘所有图表（趋势/Sankey/环图/告警时序/总览）；DOM 图表用色（OverviewTraffic/OverviewEventTypes 等）同样取 `chartThemeStore`。
- **自动校验**：`web/src/lib/theme/tokens.test.ts` 解析 `app.css` 与 `app.html` 校验——浅色值与新增 token 精确匹配；每个语义 token 在深浅两套都有定义且深色只覆盖已知 token；`color-scheme` 与 `@media screen` 作用域；浅/深 `chartPalette` 与 CSS token 逐项对齐；WCAG 对比度：正文 `ink/ink-2/ink-3/ink-4` 在 `canvas/surface/sunken` 上 ≥ 4.5:1、按钮 `on-primary` 对 `primary`/`danger`、筛选 chip 移除按钮 hover 对 `bg-primary`/`text-on-primary` ≥ 4.5:1、语义状态文字与其 tint 底 ≥ 4.5:1、四级 `sevN` 对 `sevN-bg` ≥ 4.5:1、`sevN-signal`/`st-*`/`chart-1..10`/`chart-trend`/`line-strong` 对表面 ≥ 3:1、`sev1..4-signal` 对 `line` 轨道 ≥ 3:1、`signal*` 对 `surface`/`canvas` ≥ 4.5:1、终端各色对 `term-bg` ≥ 4.5:1、顶栏文字/强调对 `topbar` ≥ 4.5:1、`topbar-field-line` 对 `topbar-field`/`topbar` ≥ 3:1、顶栏 `topbar-ink`/`topbar-muted` 对 `topbar-field` ≥ 4.5:1，且浅色顶栏须为浅色并与深色顶栏不同（浅色 topbar 与黑 > 10:1、深色 topbar 与白 > 10:1；`topbar-line` 仅装饰分隔线，测试断言浅色值 `#cbd6e0`）；深色专属 `ink-4` on `surface-2` ≥ 4.5:1、`term-line` 对 `surface`/`term-bg` ≥ 3:1；另断言 `app.html` 默认深色、预绘脚本与 theme-color 同步、无外链脚本。测试不校验 `prefers-contrast`/打印样式（打印调色板由 `theme.test.ts` 的 print-aware 用例覆盖）。

关键 token 双主题对照（准确值以 `web/src/app.css` 为准）：

| Token | 浅色（`@theme static` 默认） | 深色（`:root[data-theme='dark']`） |
| --- | --- | --- |
| `topbar` / `topbar-line` | `#f8fafc` / `#cbd6e0` | `#08111a` / `#1c3142` |
| `topbar-ink` / `topbar-muted` / `topbar-accent` | `#0c1720` / `#4b5c69` / `#0b6e4f` | `#f1f5f9` / `#9fb0be` / `#3bf0b0` |
| `topbar-field` / `topbar-field-line` | `#ffffff` / `#7b8b9a` | `#0b1723` / `#54738a` |
| `canvas` / `surface` / `sunken` / `surface-2` | `#eef2f6` / `#ffffff` / `#f6f8fa` / `#f9fbfc` | `#071019` / `#0b1723` / `#08131d` / `#0d1a27` |
| `line` / `line-strong` / `hairline` / `grid` | `#d7dfe7` / `#7b8b9a` / `#e4e9ee` / `#e4e9ee` | `#1c3142` / `#54738a` / `#142635` / `#142635` |
| `row-hover` | `#f3faf6` | `#10202d` |
| `ink` / `ink-2` / `ink-3` / `ink-4` | `#0c1720` / `#33424f` / `#52616e` / `#5b6b78` | `#e8f3f9` / `#c2d4e0` / `#9db2c2` / `#8098aa` |
| `primary` / `primary-hover` / `primary-tint` / `primary-line` / `on-primary` | `#0b6e4f` / `#095940` / `#e6f4ed` / `#b7dccb` / `#ffffff` | `#3bf0b0` / `#5ef4bd` / `#0d2a22` / `#1f5a48` / `#04140d` |
| `link` / `link-hover` / `link-tint` / `link-line` | `#175da8` / `#104a87` / `#eaf2fb` / `#bbd4ec` | `#6cc9ff` / `#93d8ff` / `#0d2231` / `#1f4a66` |
| `ok` / `ok-bg` / `ok-line` | `#0b6e4f` / `#e6f4ed` / `#b7dccb` | `#4ade9f` / `#0e2a20` / `#1f5a48` |
| `warn` / `warn-bg` / `warn-line` | `#8a6200` / `#fff7d6` / `#e3cb7d` | `#f4b54b` / `#2c2110` / `#6b4a16` |
| `danger` / `danger-hover` / `danger-hover-bg` / `danger-bg` / `danger-line` | `#a51f15` / `#7f1710` / `#fad9d4` / `#fdecea` / `#f0b5ae` | `#ff8a80` / `#ffa9a0` / `#3a1a16` / `#2e1512` / `#6b2a24` |
| `sev1` / `sev1-signal` / `sev1-bg` / `sev1-line` | `#a51f15` / `#d92d20` / `#fdecea` / `#f0b5ae` | `#ff8a80` / `#ff6b5e` / `#2e1512` / `#7a2e27` |
| `sev2` / `sev2-signal` / `sev2-bg` / `sev2-line` | `#b04a0b` / `#c4510a` / `#fff2e6` / `#f1c29c` | `#f7a34b` / `#f7a34b` / `#2e1f0f` / `#6b4a16` |
| `sev3` / `sev3-signal` / `sev3-bg` / `sev3-line` | `#8a6200` / `#8a6200` / `#fff7d6` / `#e3cb7d` | `#f5d565` / `#e8c14a` / `#2a2410` / `#5c511e` |
| `sev4` / `sev4-signal` / `sev4-bg` / `sev4-line` | `#3d5a73` / `#3d5a73` / `#edf2f6` / `#c9d6e0` | `#9fbfe0` / `#5cc8f5` / `#0f2230` / `#1f4a66` |
| `st-open` / `st-ack` / `st-closed` / `st-fp` | `#b45309` / `#1f5fbf` / `#5b6b78` / `#0b6e4f` | `#f4b54b` / `#6cb6ff` / `#8a9aaa` / `#3bf0b0` |
| `chart-1` | `#0b6e4f` | `#3bf0b0` |
| `chart-2` | `#1f5fbf` | `#6cb6ff` |
| `chart-3` | `#b04a0b` | `#f7a34b` |
| `chart-4` | `#8a6200` | `#f5d565` |
| `chart-5` | `#3d5a73` | `#8aa9c0` |
| `chart-6` | `#6b4fa3` | `#b59cf5` |
| `chart-7` | `#0f7c89` | `#49cbff` |
| `chart-8` | `#8b3a62` | `#ff8fb8` |
| `chart-9` | `#7a5c2e` | `#d6a56a` |
| `chart-10` | `#4b5563` | `#8a9aaa` |
| `chart-trend` | `#2e7d5b` | `#5ef4bd` |
| `signal` / `signal-cyan` / `signal-amber` | `#0b6e4f` / `#175da8` / `#8a6200` | `#3bf0b0` / `#49cbff` / `#f4b54b` |
| `overlay` | `rgba(6, 12, 18, 0.48)` | `rgba(2, 6, 10, 0.68)` |
| `term-bg` / `term-surface` / `term-line` | `#0c141c` / `#111b25` / `#2a3948` | `#060d14` / `#0b1723` / `#4c6b82` |
| `term-ink` / `term-muted` / `term-accent` / `term-warn` / `term-danger` | `#d7e1ea` / `#9fb0be` / `#5ee6a8` / `#f0b45a` / `#ff8a80` | 同浅色 |

浅色 `topbar-field-line` 已于 2026-12-20 单行顶栏修复中改为 `#7b8b9a`（对 `topbar-field #ffffff` 3.50:1、对 `topbar #f8fafc` 3.34:1，满足控件边界 ≥3:1）；浅色顶栏此前误用深色 token（`topbar #0b1219` 等），本次根因修复后改为上表浅色值（`topbar-line #cbd6e0` 仍只是顶栏与页面之间的装饰分隔线，不承担控件边界）；浅色 `sev3-signal` 从 `#a97900` 调为 `#8a6200`、`sev4-signal` 从 `#5b86a8` 调为 `#3d5a73`（在 `line` 轨道上分别为 4.08:1、5.36:1，满足 ≥3:1）。深色下 `--shadow-drawer`/`--shadow-dialog` 改为 `rgba(0, 0, 0, 0.55)` 阴影；`color-scheme` 跟随主题，表单控件滚动条随之适配。`chartPalette('dark')` 的 Sankey 固定分类色改用 `signal-cyan`（来源）/`signal`（事件类型）/`signal-amber`（目标）/`ink-3`（资产组）、`ink-4`（fallback）、`st-closed`（未分组）、`surface`（节点边）、`ink-2`（标签）；浅色沿用原 `chart-3`/`chart-2`/`chart-4`/`chart-1` 映射（`tokens.test.ts` 同时校验两套）。`LIGHT_PALETTE.severity` 与 token 同步：`sev1 #d92d20`、`sev2 #c4510a`、`sev3 #8a6200`、`sev4 #3d5a73`。

---

## 2. 设计 token

### 2.1 `web/src/app.css` 的 `@theme` token

沿用现有 `--color-*` 命名，方便 Tailwind 类名平滑迁移；新增顶栏、链接、终端、告警 signal 和图表色板。现有 `app.css:3-73` 的 token 整体替换为下表，保留 `--breakpoint-wide: 90rem`。2026-12-20 起写法改为 `@theme static`（保证内联 style/SVG 引用 `var(--color-*)` 时全部输出），下表既是浅色默认值；深色覆盖在 `:root[data-theme='dark']` 内且包在 `@media screen` 中（打印回落浅色），只覆盖语义 token，`color-scheme` 在 `html` 为 `light`、深色主题下为 `dark`，`@media (prefers-contrast: more)` 将 `ink-3`/`ink-4` 提升为 `ink-2`。深色值、新增的 `--color-row-hover` 与 `--color-signal`/`--color-signal-cyan`/`--color-signal-amber` 见 §1.2。

```css
@theme static {
	/* 90rem = 1440px: four workbench cards at 1440/1920, 2x2 at 1366/1080. */
	--breakpoint-wide: 90rem;

	/* 机架顶栏：默认浅色（深色在下方 @media screen 的 dark 块覆盖） */
	--color-topbar: #f8fafc;
	--color-topbar-line: #cbd6e0;
	--color-topbar-ink: #0c1720;
	--color-topbar-muted: #4b5c69;
	--color-topbar-accent: #0b6e4f;
	--color-topbar-field: #ffffff;
	--color-topbar-field-line: #7b8b9a;
	--color-brand: #149d66;
	--color-brand-ink: #07130d;

	/* 表面与线 */
	--color-canvas: #eef2f6;
	--color-surface: #ffffff;
	--color-sunken: #f6f8fa;
	--color-surface-2: #f9fbfc;
	--color-line: #d7dfe7;
	--color-line-strong: #7b8b9a;
	--color-hairline: #e4e9ee;
	--color-grid: #e4e9ee;
	--color-row-hover: #f3faf6;

	/* 墨色 */
	--color-ink: #0c1720;
	--color-ink-2: #33424f;
	--color-ink-3: #52616e;
	--color-ink-4: #5b6b78;

	/* 主色绿：当前项、主按钮、通过态 */
	--color-primary: #0b6e4f;
	--color-primary-hover: #095940;
	--color-primary-tint: #e6f4ed;
	--color-primary-line: #b7dccb;
	--color-on-primary: #ffffff;

	/* 信息蓝：链接、当前标签页下划线、信息提示 */
	--color-link: #175da8;
	--color-link-hover: #104a87;
	--color-link-tint: #eaf2fb;
	--color-link-line: #bbd4ec;

	/* 语义状态 */
	--color-ok: #0b6e4f;
	--color-ok-bg: #e6f4ed;
	--color-ok-line: #b7dccb;
	--color-warn: #8a6200;
	--color-warn-bg: #fff7d6;
	--color-warn-line: #e3cb7d;
	--color-danger: #a51f15;
	--color-danger-hover: #7f1710;
	--color-danger-hover-bg: #fad9d4;
	--color-danger-bg: #fdecea;
	--color-danger-line: #f0b5ae;

	/* 告警四级：ink 用于文字/边框，signal 用于 3px 信号带和比例图例色块 */
	--color-sev1: #a51f15;
	--color-sev1-signal: #d92d20;
	--color-sev1-bg: #fdecea;
	--color-sev1-line: #f0b5ae;
	--color-sev2: #b04a0b;
	--color-sev2-signal: #c4510a;
	--color-sev2-bg: #fff2e6;
	--color-sev2-line: #f1c29c;
	--color-sev3: #8a6200;
	--color-sev3-signal: #8a6200;
	--color-sev3-bg: #fff7d6;
	--color-sev3-line: #e3cb7d;
	--color-sev4: #3d5a73;
	--color-sev4-signal: #3d5a73;
	--color-sev4-bg: #edf2f6;
	--color-sev4-line: #c9d6e0;

	/* 处置状态：状态 LED、KPI 顶条/进度段，不当作正文文字颜色 */
	--color-st-open: #b45309;
	--color-st-ack: #1f5fbf;
	--color-st-closed: #5b6b78;
	--color-st-fp: #0b6e4f;

	/* 图表 */
	--color-chart-1: #0b6e4f;
	--color-chart-2: #1f5fbf;
	--color-chart-3: #b04a0b;
	--color-chart-4: #8a6200;
	--color-chart-5: #3d5a73;
	--color-chart-6: #6b4fa3;
	--color-chart-7: #0f7c89;
	--color-chart-8: #8b3a62;
	--color-chart-9: #7a5c2e;
	--color-chart-10: #4b5563;
	--color-chart-trend: #2e7d5b;

	/* 信号色：图表强调、状态灯、总览仪表（浅色沿用 primary/link/warn 色系） */
	--color-signal: #0b6e4f;
	--color-signal-cyan: #175da8;
	--color-signal-amber: #8a6200;

	/* 遮罩与终端块 */
	--color-overlay: rgba(6, 12, 18, 0.48);
	--color-term-bg: #0c141c;
	--color-term-surface: #111b25;
	--color-term-line: #2a3948;
	--color-term-ink: #d7e1ea;
	--color-term-muted: #9fb0be;
	--color-term-accent: #5ee6a8;
	--color-term-warn: #f0b45a;
	--color-term-danger: #ff8a80;

	/* 字体：只使用系统字体，不引入外部字体或 CDN */
	--font-sans:
		ui-sans-serif, system-ui, -apple-system, 'Segoe UI', 'PingFang SC', 'Hiragino Sans GB',
		'Microsoft YaHei', 'Noto Sans SC', 'WenQuanYi Zen Hei', sans-serif;
	--font-mono:
		ui-monospace, 'SFMono-Regular', 'Cascadia Mono', Menlo, Consolas, 'Liberation Mono',
		monospace;

	/* 圆角全部归零；只有 6px 状态 LED 圆点与环图/桑基图的语义形状例外 */
	--radius-sm: 0px;
	--radius-md: 0px;
	--radius-lg: 0px;

	/* 阴影只留给抽屉和对话框 */
	--shadow-drawer: -12px 0 32px rgba(7, 13, 20, 0.22);
	--shadow-dialog: 0 18px 48px rgba(7, 13, 20, 0.22);
}
```

补充约束：

- `--color-line` 与 `--color-hairline` 只作装饰分隔线（白底 1.35:1 / 1.22:1）；输入框、按钮、`.check-row` 与 `.checkbox`/`.radio` 等可交互控件边界统一使用 `--color-line-strong` `#7B8B9A`（对白底 3.50:1、对画布 3.11:1、对下沉底 3.29:1）；选中/聚焦态改用 `--color-primary`，错误态用 `--color-danger`，不在 CSS 写死色值。
- `--color-sev1..4` 是文字/边框 ink；3px 信号带、关联告警信号带、KPI/Triage 比例条段必须改用 `--color-sev1-signal..sev4-signal`。现有 `severityBandClass()`、Triage 比例条段和图表里若引用了 `bg-sevN`，一并切到 `-signal`；告警时序/趋势的严重折线仍用 `--color-danger` `#A51F15`。
- **严重级别徽标统一**：所有 `severityBadge()` 与资产关键级别 `criticalityMeta()` 改为方角薄边 `sevN-bg` 底 + `sevN-line` 边 + `sevN-ink` 文字（可加 2px 左 `sevN-signal` 条），不再使用实心 `bg-sev1 text-on-primary`（避免白字配浅底和新 token 下的同色问题）。必须同步 `web/src/lib/alerts/format.ts:9-38`、`web/src/lib/assets/model.ts:96-124` 及对应单测（见 8.3）；`assets/profile.ts` 与列表/抽屉组件通过这两个函数复用，不要另写一套颜色。
- **danger hover（两类，不要全改实心）**：新 token 下 `--color-danger` 与 `--color-sev1` 同为 `#A51F15`，旧 `hover:bg-sev1` 会失去 hover 反馈。新增 `--color-danger-hover: #7F1710`（白字 10.33:1）与浅底 `--color-danger-hover-bg: #FAD9D4`（`#7F1710` 压在其上实算 7.84:1）。
  - **实心危险确认按钮**：基线 `b43d974` 共 **9 个文件 10 处**涉及危险 hover 迁移：8 个 Svelte 文件的 10 处 `bg-danger text-on-primary hover:bg-sev1` 实心按钮改为 `.btn-danger-solid`（`hover:bg-danger-hover`，保留实心底），另有 `app.css` 的 `.btn-danger` tint 规则由旧 `hover:bg-sev1-bg` 迁移。10 处位置（基线行号）：`components/settings/ServiceControlPanel.svelte:381,509`（含 PR #13）、`routes/assets/+page.svelte:721`、`routes/rules/+page.svelte:553`、`routes/settings/+page.svelte:550`、`components/settings/SettingsUsersPanel.svelte:655,732`、`components/settings/SettingsTransferPanel.svelte:411`、`components/settings/SettingsVersionsPanel.svelte:368`、`components/settings/SettingsTokensPanel.svelte:451`。其中 `ServiceControlPanel.svelte:381` 的触发按钮「重启 Sentinel 服务」按 tint 触发按钮处理为 `.btn-danger`，`:509` 的「确认重启」保持实心 `.btn-danger-solid`。
  - **`.btn-danger`（tint 触发按钮，源码约 34 处，如重试/重置/清除/移除）**：hover 保持浅底，不改成实心；改为 `border-color/color: var(--color-danger-hover)` + `background: var(--color-danger-hover-bg)`（对应类名 `hover:border-danger-hover hover:text-danger-hover hover:bg-danger-hover-bg`）。两类在 §4.1、§7.2 与 8.2 迁移说明同步。
- **图表色板**：`web/src/lib/dashboard/charts.ts` 的图表色是 ECharts option 里的 JS 字符串，无法直接读 CSS 变量。集中放在该文件的常量中，并在注释里标明与 `app.css` 的 `--color-chart-*` / Sankey 分类映射保持一致。色板扩展为 `chart-1..10`，保持 `EVENT_TYPE_PALETTE_INDEX` 现有索引顺序（`charts.ts:50-61`），完整映射如下：

  | chart token | 色值 | event_type key | 中文标签 |
  | --- | --- | --- | --- |
  | `chart-1` | `#0B6E4F` | `scan_probe` | 扫描探测 |
  | `chart-2` | `#1F5FBF` | `brute_force` | 暴力破解 |
  | `chart-3` | `#B04A0B` | `network_attack` | 网络攻击 |
  | `chart-4` | `#8A6200` | `malware_c2` | 恶意软件 / C2 |
  | `chart-5` | `#3D5A73` | `anomalous_service` | 异常服务 |
  | `chart-6` | `#6B4FA3` | `anomalous_traffic` | 异常通讯 |
  | `chart-7` | `#0F7C89` | `exfiltration` | 数据外传 |
  | `chart-8` | `#8B3A62` | `dns_event` | DNS 事件 |
  | `chart-9` | `#7A5C2E` | `mining` | 挖矿 |
  | `chart-10` | `#4B5563` | `other` | 其他 |

  未知类型回退算法保持现有实现（`charts.ts:64-74`）：对 `eventType` 逐字符计算 `hash = (hash * 31 + charCode) >>> 0`，取 `EVENT_TYPE_PALETTE[hash % EVENT_TYPE_PALETTE.length]`；用 `Object.hasOwn` 防原型链键误命中；`EVENT_TYPE_PALETTE` 顺序同步为 `chart-1..10`。`charts.test.ts` 需补充每个已知 key 的精确映射、未知类型确定性回退与 10 色数组断言（当前 97-103 只断言按数组索引取色）。

- **Sankey 未分组修正**：`SANKEY_KIND_META` 只保留 `source`/`event_type`/`target`/`asset_group` 四项，不要给 `SANKEY_KIND_META` 新增 ungrouped 键；固定分类色为来源 `#B04A0B`、事件类型 `#1F5FBF`、受害目标 `#8A6200`、资产组 `#0B6E4F`。`buildSankeyOption` 逐节点取色时，按 `node.kind === 'asset_group' && sankeyNodeDisplayLabel(node) === '未分组'` 特判为 `#5B6B78`（`sankeyNodeDisplayLabel` 仅在 `asset_group` 且 label 为空或 `__ungrouped__` 时返回「未分组」，见 `dashboard/format.ts:134-139`；不要仅凭显示 label 判等），其余节点使用 `sankeyKindMeta(node.kind).color`；未知 kind 的 fallback「其他」保持独立（现有 `SANKEY_FALLBACK_META`，颜色 `#94A3AE`，不并入未分组）。补测试：未分组节点 `itemStyle.color === '#5B6B78'`，未知 kind 仍回退到 fallback 且标签为「其他」。
- **ECharts tooltip 统一**（双主题后颜色取 `chartPalette(theme)`，结构仍统一）：所有 tooltip（Sankey、事件类型环图、趋势、告警时序）加 `borderRadius: 0` 与 `extraCssText: 'border-radius:0;box-shadow:none;'`；表面底（浅色 `surface #FFFFFF`/深色 `surface #0B1723`，由 `chartPalette(theme).tooltipBg` 提供）、1px 边框（浅色 `line #D7DFE7`、深色 `line-strong #54738A`）、无阴影；图表色板统一由 `web/src/lib/theme/palette.ts` 的 `chartPalette(theme)` 给出并由组件通过 `$chartThemeStore`（打印时回落浅色）重绘（见 §1.2）。`charts.ts` 与 `lib/alerts/chart.ts` 中旧的轴/标签/提示硬编码色同步替换为新 token 值（轴/分割线 `#D7DFE7`/`#E4E9EE`、轴标与提示次要文字 `#52616E`、标签文字 `#33424F`）。趋势图 `option.color` 同步为 `['#2E7D5B', '#A51F15']`，系列 `itemStyle`/`lineStyle` 同步 `chart-trend #2E7D5B` 与 `danger #A51F15`（`alerts/chart.ts` 同样处理并更新 `alerts/chart.test.ts:37`）。
- **状态色与 `triageStatusMeta()`**：`--color-st-*` 仅用于状态 LED、KPI 顶条/进度段（以及 `TRIAGE_STATUS_COLORS` 图表色），不承担正文文字。`alerts/format.ts:236-260` 的 `triageStatusMeta()` 的 `className` 不再输出 `text-st-*` 正文类，改为 LED 圆点映射 `bg-st-ack/closed/fp/open`（代码中不得再出现 `text-st-*` 文字类）；`alerts/+page.svelte:214` 的本地 `statusDot` 与 `AlertDrawer.svelte:525` 的本地 `statusDotClass` 均保留并输出同一组 `bg-st-*`（用于 6px LED），组件也可改为直接消费 `triageStatusMeta().className`，但不得再承担正文文字色；`TRIAGE_STATUS_COLORS` 仍供 `dashboard/format.ts` 导入（不是本地常量），其值同步为 `#B45309/#1F5FBF/#5B6B78/#0B6E4F`。

### 2.2 对比度实测

按 WCAG 2.x 相对亮度公式用 Node 实算：`L = 0.2126R + 0.7152G + 0.0722B`（sRGB 先反伽马），`ratio = (Lmax + 0.05) / (Lmin + 0.05)`。下表是本文 token 的实测结果（含 2026-12-20 修复后的补充行）；所有文字组合均 ≥ 4.5:1，最低为 sev2/sev3 ink 在 canvas 上的 4.87:1、4.88:1，没有为了视觉效果降低门槛。

| 组合 | 前景 / 背景 | 实测 | 结论 |
| --- | --- | --- | --- |
| 正文 · 白底 | `#0C1720` on `#FFFFFF` | 18.12:1 | 通过 |
| 正文 · 画布 | `#0C1720` on `#EEF2F6` | 16.11:1 | 通过 |
| 正文 · 下沉底 | `#0C1720` on `#F6F8FA` | 17.02:1 | 通过 |
| ink-2 · 白底 | `#33424F` on `#FFFFFF` | 10.33:1 | 通过 |
| ink-2 · 画布 | `#33424F` on `#EEF2F6` | 9.18:1 | 通过 |
| ink-3 · 白底 | `#52616E` on `#FFFFFF` | 6.38:1 | 通过 |
| ink-3 · 画布 | `#52616E` on `#EEF2F6` | 5.67:1 | 通过 |
| ink-4 · 白底 | `#5B6B78` on `#FFFFFF` | 5.50:1 | 通过 |
| ink-4 · 画布 | `#5B6B78` on `#EEF2F6` | 4.89:1 | 通过 |
| 主色绿 · 白底 | `#0B6E4F` on `#FFFFFF` | 6.25:1 | 通过 |
| 主色绿 · 画布 | `#0B6E4F` on `#EEF2F6` | 5.56:1 | 通过 |
| 主色绿 · 浅绿底 | `#0B6E4F` on `#E6F4ED` | 5.52:1 | 通过 |
| 白字 · 主色按钮 | `#FFFFFF` on `#0B6E4F` | 6.25:1 | 通过 |
| 白字 · 主色 hover | `#FFFFFF` on `#095940` | 8.35:1 | 通过 |
| 链接蓝 · 白底 | `#175DA8` on `#FFFFFF` | 6.63:1 | 通过 |
| 链接蓝 · 画布 | `#175DA8` on `#EEF2F6` | 5.89:1 | 通过 |
| 链接蓝 · 浅蓝底 | `#175DA8` on `#EAF2FB` | 5.87:1 | 通过 |
| 链接 hover · 白底 | `#104A87` on `#FFFFFF` | 8.93:1 | 通过 |
| ok 文字 · ok 浅底 | `#0B6E4F` on `#E6F4ED` | 5.52:1 | 通过 |
| warn 文字 · warn 浅底 | `#8A6200` on `#FFF7D6` | 5.10:1 | 通过 |
| danger 文字 · danger 浅底 | `#A51F15` on `#FDECEA` | 6.54:1 | 通过 |
| 白字 · danger hover | `#FFFFFF` on `#7F1710` | 10.33:1 | 通过 |
| danger hover 文字 · danger hover 浅底 | `#7F1710` on `#FAD9D4` | 7.84:1 | 通过 |
| sev1 ink · 白底 | `#A51F15` on `#FFFFFF` | 7.48:1 | 通过 |
| sev2 ink · 白底 | `#B04A0B` on `#FFFFFF` | 5.48:1 | 通过 |
| sev3 ink · 白底 | `#8A6200` on `#FFFFFF` | 5.49:1 | 通过 |
| sev4 ink · 白底 | `#3D5A73` on `#FFFFFF` | 7.22:1 | 通过 |
| sev1 ink · 画布 | `#A51F15` on `#EEF2F6` | 6.65:1 | 通过 |
| sev2 ink · 画布 | `#B04A0B` on `#EEF2F6` | 4.87:1 | 通过 |
| sev3 ink · 画布 | `#8A6200` on `#EEF2F6` | 4.88:1 | 通过 |
| sev4 ink · 画布 | `#3D5A73` on `#EEF2F6` | 6.42:1 | 通过 |
| sev1 ink · sev1 浅底 | `#A51F15` on `#FDECEA` | 6.54:1 | 通过 |
| sev2 ink · sev2 浅底 | `#B04A0B` on `#FFF2E6` | 4.99:1 | 通过 |
| sev3 ink · sev3 浅底 | `#8A6200` on `#FFF7D6` | 5.10:1 | 通过 |
| sev4 ink · sev4 浅底 | `#3D5A73` on `#EDF2F6` | 6.41:1 | 通过 |
| 顶栏主文字 · topbar（浅色） | `#0C1720` on `#F8FAFC` | 17.32:1 | 通过 |
| 顶栏次要文字 · topbar（浅色） | `#4B5C69` on `#F8FAFC` | 6.62:1 | 通过 |
| 顶栏强调绿 · topbar（浅色） | `#0B6E4F` on `#F8FAFC` | 5.98:1 | 通过 |
| 顶栏主文字 · topbar-line（浅色） | `#0C1720` on `#CBD6E0` | 12.28:1 | 通过 |
| 顶栏次要文字 · topbar-line（浅色） | `#4B5C69` on `#CBD6E0` | 4.69:1 | 通过 |
| 顶栏搜索文字 · topbar-field（浅色） | `#0C1720` on `#FFFFFF` | 18.12:1 | 通过 |
| 顶栏搜索占位 · topbar-field（浅色） | `#4B5C69` on `#FFFFFF` | 6.92:1 | 通过 |
| 顶栏文字/强调（深色，未变） | `#F1F5F9`/`#9FB0BE`/`#3BF0B0` on `#08111A`、`#0B1723` | 仍由 `tokens.test.ts` 校验 | 通过 |
| 品牌图标折线 · brand | `#07130D` on `#149D66` | 5.46:1 | 通过 |
| 终端正文 · term-bg | `#D7E1EA` on `#0C141C` | 13.99:1 | 通过 |
| 终端次要文字 · term-bg | `#9FB0BE` on `#0C141C` | 8.33:1 | 通过 |
| 终端绿 · term-bg | `#5EE6A8` on `#0C141C` | 11.80:1 | 通过 |
| 终端警告 · term-bg | `#F0B45A` on `#0C141C` | 10.05:1 | 通过 |
| 终端危险 · term-bg | `#FF8A80` on `#0C141C` | 8.12:1 | 通过 |
| 终端正文 · term-surface | `#D7E1EA` on `#111B25` | 13.13:1 | 通过 |
| 终端次要文字 · term-surface | `#9FB0BE` on `#111B25` | 7.81:1 | 通过 |

#### 非文字对比度（WCAG 1.4.11）

非文字图形/控件边界按相对亮度复算如下（同一 Node 公式）；关键项目标 ≥ 3:1，明确例外在结论列标注：

| 项 | 前景 / 相邻背景 | 实测 | 结论 |
| --- | --- | --- | --- |
| 控件边框 `line-strong` | `#7B8B9A` / 白底 `#FFFFFF` | 3.50:1 | 达 3:1 |
| 控件边框 `line-strong` | `#7B8B9A` / 画布 `#EEF2F6` | 3.11:1 | 达 3:1 |
| 控件边框 `line-strong` | `#7B8B9A` / 下沉底 `#F6F8FA` | 3.29:1 | 达 3:1 |
| 装饰分隔线 `line` | `#D7DFE7` / 白底 | 1.35:1 | 明确例外：仅装饰分隔线，不作控件边界 |
| 装饰线 `hairline` / 登录网格 `grid` | `#E4E9EE` / 白底、画布 | 1.22:1 / 1.09:1 | 明确例外：仅装饰网格/分隔线 |
| `sev1-signal` | `#D92D20` / 白底、画布 | 4.83:1 / 4.29:1 | 达 3:1 |
| `sev2-signal` | `#C4510A` / 白底、画布 | 4.64:1 / 4.12:1 | 达 3:1 |
| `sev3-signal` | `#8A6200` / 白底、画布 | 5.49:1 / 4.88:1 | 达 3:1 |
| `sev4-signal` | `#3D5A73` / 白底、画布 | 7.22:1 / 6.42:1 | 达 3:1 |
| 趋势柱 `chart-trend` | `#2E7D5B` / 白底、画布 | 5.00:1 / 4.44:1 | 达 3:1 |
| 图表色板 `chart-1..10` | 10 色 / 白底、画布 | 白底 4.92–7.56:1；画布 4.38–6.72:1 | 达 3:1 |
| Sankey 固定分类色（来源/事件/目标/资产组/未分组） | `#B04A0B/#1F5FBF/#8A6200/#0B6E4F/#5B6B78` / 白底 | 5.48–6.25:1 | 达 3:1 |
| Sankey 未知 kind 回退「其他」 | `#94A3AE` / 白底 | 2.59:1 | 明确例外：仅未知 kind 回退，有「其他」文字标签 |
| 状态 LED 四色 | `#B45309/#1F5FBF/#5B6B78/#0B6E4F` / 白底、画布 | 5.02/6.09/5.50/6.25；画布 4.46/5.41/4.89/5.56 | 达 3:1；仅辅助，不作文本色 |
| 顶栏搜索聚焦边 `topbar-accent`（浅色） | `#0B6E4F` / `topbar-field`、`topbar` | 6.25:1 / 5.98:1 | 达 3:1 |
| 顶栏控件边框 `topbar-field-line`（浅色） | `#7B8B9A` / `topbar-field`、`topbar` | 3.50:1 / 3.34:1 | 达 3:1（`topbar-line #CBD6E0` 仅为装饰分隔线，不作控件边界） |
| 级别信号条 `sev1..4-signal` | 对 `line` 轨道（按主题的 `line` token：浅色 `#D7DFE7` / 深色 `#1C3142`，深浅主题均校验） | 各 ≥3:1（`tokens.test.ts` 断言） | 达 3:1 |
| 筛选 chip 移除按钮 hover | `on-primary` on `primary`（浅色 `#FFFFFF` on `#0B6E4F` 6.25:1；深色 `#04140D` on `#3BF0B0`） | ≥4.5:1 | 达 4.5:1 |
| 品牌方块 `brand` | `#149D66` / 白底、画布、浅色顶栏 | 3.47:1 / 3.09:1 / 3.32:1（深色顶栏 5.42:1） | 达 3:1 |

LED 圆点仅作辅助提示：所有告警级别、处置状态和健康状态都同时有中文级别名/状态文字（3px 信号带、四段比例条也配文字与数字），颜色不是唯一信息。状态色（`st-open` 在画布上 4.46:1 等）不作为正文文字颜色使用。

### 2.3 字体与字号

- 继续使用 `--font-sans` 与 `--font-mono` 系统栈，不加载外部字体、不增加字体文件；sans 栈补 Linux 中文回退 `WenQuanYi Zen Hei`（放在 `Noto Sans SC` 后）。
- 数字、ID、时间、IP、端口、协议、日志、代码统一使用 `.num` 或 `font-mono tabular-nums`；中文正文保持 sans。
- 字号层级：
  - 微标签：10.5–11px / 16，仅用于 Latin 大写缩写、协议名、路径标签或必要的小提示；不对每个中文小标题加英文 eyebrow。
  - 密表：12.5px / 18；正文 13px / 20；分节标题 14px / 20 semibold；页标题 20px / 28 semibold。
  - 页面级独立读数：28px / 32 semibold mono（Triage 待处理、驾驶舱四 KPI 等）；数值统一 `text-ink`。密集指标网格中的 `SensorStat` 固定 15px / 20 semibold mono；其他列表/卡片内读数与正文同级 12–15px。
- 中文小标题用正常的 sans 14px semibold，不做全大写，不做装饰性 letter-spacing。仅顶栏品牌词 `SENTINEL` 和极少量 Latin 微标签使用 tracking。

### 2.4 圆角、阴影、动效与焦点

- 圆角：`--radius-sm/md/lg: 0px`。所有按钮、输入、徽标、卡片、表格、标签页、抽屉、对话框、进度条、ECharts 柱统一去掉圆角。唯一例外：6px 状态指示灯圆点使用 `rounded-full`；环图/桑基图的圆形或曲线语义形状由 ECharts 自带。
- 进度条：一律方角，不再使用 `rounded-full`。设置页与规则页操作区的复选框/单选框统一使用 `.check-row` 容器与 `.checkbox`/`.radio` 方角重绘（`appearance-none`，未选 `border-line-strong` + `bg-surface`，选中 `border-primary` + `bg-primary` + `--color-on-primary` 勾/点，聚焦保留 2px 可见 outline 并使容器边框 `primary`，禁用 60% 透明）；告警页复选框仍保留原生方角外观与全局 `accent-color: var(--color-primary)`（含 `.chk-input:indeterminate`），不改为自定义控件。设置页 `SettingsForm` 的 boolean 字段使用外层 `.field-label` 在上 + 下方 `.check-row.check-row-field`（与 `.input` 同高 32px、状态文本 `已启用`/`未启用`），其余 `.check-row` 使用处保持原结构（见 §4.1）。
- 阴影：仅 AlertDrawer 使用 `--shadow-drawer`，alertdialog/dialog 使用 `--shadow-dialog`；其他面板、下拉、按钮、卡片无阴影。选中态/当前项的 2px 内嵌条是硬线，不算阴影。
- 动效：仅颜色/边线/背景 `transition-colors duration-150`（或 120ms）；不加位移动画、缩放、发光动画。保留 `app.css:171-179` 的 reduced-motion 降级。**唯一功能性例外**：告警抽屉头部「攻击流向」区的流向轨（打开时 600ms 从源描到目标、之后虚线/脉冲沿源→目标 2.6s 循环）是传达攻击方向的功能动效，允许用纯 CSS/SVG 实现且不引入新依赖；`prefers-reduced-motion: reduce` 下退为静态基线 + 箭头，不播描线/dash/脉冲。
- 焦点：`:focus-visible` 2px 实线 `--color-primary`，`outline-offset: 2px`；输入聚焦时边框变 `--color-primary` 并加 2px 硬边外框替代旧的 3px 半透明 ring。现有 `app.css:114-116` 的 `.input:focus-visible { outline:none }` 以及 `.input` 里的 `focus:outline-none focus:ring-[3px]` 必须删除/改写，恢复 2px 可见 focus outline（或同等可见方案，兼容 Windows 高对比模式）。顶栏内的控件（浅色与深色主题）使用 `--color-topbar-accent`（浅色 `#0b6e4f` / 深色 `#3bf0b0`）作焦点色，确保可见。

---

## 3. 外壳与品牌（`AppShell.svelte`）

保留路由结构、`nav[aria-label="主导航"]`（2026-12-20 顶部导航起全站唯一，单行顶栏改造后与品牌/右侧区同行）、`role="search"`、`#global-search`（位于搜索浮层内）、退出登录、匿名/角色 badge 文案与 `aria-current`；只换外观和图标；保存队列面板 `SavePanel` 常驻应用壳（在 header 内、跨路由保持）并新增退出确认/保存中提示对话框。2026-12-20 的外壳变更：改为单一 sticky `<header>` 并删除左侧栏与 lg 以下换行导航（§3.1、§3.2）；单行顶栏改造把原两行收为一行并把统一检索改为放大镜按钮 + 绝对定位浮层（§3.1）；导航顺序/文案的唯一增量见 §3.2（「总览」第一，其余 7 项不变）；品牌可见文案变更（需用户确认）：`Sentinel` → `SENTINEL`、`安全驾驶舱` → `被动网络安全监测 · 监听台`；页面 `<title>` 字符串（如 `登录 · Sentinel`）保持，例外是总览页 `<title>总览 · Sentinel</title>`（§5.3）；E2E 未断言旧品牌字串（已核对 `web/e2e` 无 `Sentinel`/`安全驾驶舱` 断言）。

### 3.1 顶栏

- `header`：单一 sticky 顶部容器（`sticky top-0 z-30`），背景 `--color-topbar`，底部 1px `--color-topbar-line`；无圆角、无渐变、无阴影。内部只有一行（`flex min-h-14 items-center gap-1.5 px-2 sm:gap-3 sm:px-4`，**不使用 `flex-wrap`**）：左侧品牌链接 → 中间全站唯一 `nav[aria-label="主导航"]`（`flex h-14 min-w-0 flex-1 items-stretch gap-1 overflow-x-auto`，与品牌同行、无独立分隔顶线）→ 右侧区（`flex shrink-0 items-center gap-1 sm:gap-2`，顺序为统一检索按钮 → `ThemeToggle variant="topbar"` → `SaveButton`（保存 + 队列按钮）→ 开放模式 badge 或用户名/角色/退出）。2026-12-20 单行顶栏改造取代此前两行结构（原第一行品牌/检索/主题/账号 + 第二行导航），检索常驻输入框也不再占顶栏宽度。
- 断点与退化：品牌链接 `hidden shrink-0 items-center gap-2 sm:flex`，即 `<sm` 隐藏品牌以保留导航宽度、`sm+` 显示 30×30 图标与 `aria-label="SENTINEL 总览"`；词标容器 `hidden flex-col leading-tight md:flex`，`md+` 显示 `SENTINEL` 词标、`wide+`（1440px）才显示副标题 `被动网络安全监测 · 监听台`；导航 1440/1080 完整显示（图标仅 `wide+` 显示，`hidden h-4 w-4 shrink-0 wide:block`），更窄宽度只在导航容器内 `overflow-x-auto` 横向滚动，不折行、不产生页面级横向溢出；320 无页面级溢出。
- 跳过链接「跳到主要内容」→ `#main-content`：`sr-only`，聚焦时可见（`focus:not-sr-only focus:fixed`，方角、`topbar` 系配色、`focus-visible:outline-topbar-accent`），键盘用户可直接跳过顶栏进入主内容；`<main>` 的滚动落点由 `let headerHeight = $state(0)` 配合 `<header ... bind:clientHeight={headerHeight}>`（Svelte 5 维度绑定，ResizeObserver 驱动）实测 sticky header 高度，测量后写 inline `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（`headerHeight` 为 0 时不写，使用兜底类名 `scroll-mt-20`），320 与经典滚动条占用等情况下也不会被顶栏遮挡。
- 品牌区：
  - 左侧 30×30 直角方块的绿底品牌图标，右侧两行文字：第一行 `SENTINEL`（`--color-topbar-ink`，13px semibold，`tracking-[0.08em]`），第二行 `被动网络安全监测 · 监听台`（11px，`--color-topbar-muted`）。响应式退化见上：`<sm` 隐藏品牌区、`sm+` 图标、`md+` 词标、`wide+` 副标题；不要截断品牌图标。
  - 图标使用内联 SVG，禁止外部图片和 `currentColor` 误用到品牌绿：

```html
<svg viewBox="0 0 30 30" width="30" height="30" aria-hidden="true" focusable="false">
	<rect width="30" height="30" fill="var(--color-brand)" />
	<path d="M21 8H9v5h12v4H9v5h12" fill="none" stroke="var(--color-brand-ink)" stroke-width="2.5" />
</svg>
```

  - 登录页同款图标放大为 32×32，`viewBox` 与路径不变，不另画一套标志；图标填充/描边使用 `var(--color-brand)` / `var(--color-brand-ink)`，不硬编码 hex。

- 统一检索（2026-12-20 改为图标按钮 + 浮层）：
  - 触发按钮位于右侧区最左（`ThemeToggle` 之前）：`type="button"`，32×32 方角图标按钮（`inline-flex h-8 w-8`），底 `bg-topbar-field`、边 `border-topbar-field-line`（展开时 `border-topbar-accent bg-topbar-line/40`）、文字 `text-topbar-ink`、hover `border-topbar-accent bg-topbar-line/40`、`focus-visible:outline-topbar-accent`；16×16 内联放大镜 SVG（`aria-hidden="true" focusable="false"`）。可访问性：`aria-label="统一检索"`、`title="统一检索"`、`aria-expanded={searchOpen}`、`aria-controls={searchOpen ? 'global-search-panel' : undefined}`（仅展开时指向面板）。默认收起，不常驻输入框或提交按钮。
  - 展开/收起：点击按钮切换；展开时在 `header` 内、按钮下方渲染绝对定位浮层 `{#if searchOpen}`：`absolute inset-x-2 top-full z-40 mt-1 border border-topbar-field-line bg-topbar p-2 sm:inset-x-auto sm:right-4 sm:w-[28rem] sm:p-2.5`。浮层内为 `form id="global-search-panel" role="search" aria-label="统一检索"`，含 `sr-only` 标签 `for="global-search"`、输入框 `#global-search`（`type="search"`，36px，底 `bg-topbar-field`、边 `border-topbar-field-line`、文字 `topbar-ink`、占位符 `topbar-muted`、无圆角，聚焦边框/outline `topbar-accent`）、提交按钮 `btn btn-primary btn-md`（保持 `检索/跳转中…` 文案与 disabled 行为）、关闭按钮（32×32、`aria-label="关闭检索"`、`title="关闭检索"`，点击 `closeSearch(true)` 归还焦点到触发按钮）。
  - 焦点与收起：展开时等待 `tick()` 后聚焦并全选 `#global-search`；全局 `keydown` 捕获监听（仅展开时，忽略 `isComposing` 与 `defaultPrevented`）：`Escape` 仅在焦点位于浮层内或触发按钮上时 `preventDefault()` + `stopPropagation()` 并收起、把焦点还给触发按钮；焦点在页面其他位置时只收起浮层、不阻止事件传播，让告警抽屉/对话框等页面的 `Esc` 继续生效；`pointerdown` 捕获监听：目标不在浮层和触发按钮内时收起（不归还焦点）；`afterNavigate` 在路由变化（含浏览器前进/后退）时自动收起浮层。
  - 提交与错误：提交逻辑不变（`parseSearchQuery(searchInput)`，六种输入与既有跳转映射不变，见 §3/README）；跳转成功后收起浮层并把焦点归还触发按钮，跳转失败设置 `searchError = '页面跳转失败，请重试'`；输入变化清除 `searchError`。`searchError` 只在浮层内显示（`role="alert"`、左 3px `warn` 条、带「关闭」按钮清除），关闭浮层（`closeSearch`）会同时清空 `searchError`；已移除 header 下方的外部错误条，避免开/关浮层时主内容布局跳动。`goto` 失败/中止仅当 `searchOpen` 仍为真时才设置 `searchError`（避免浮层已关闭后留下不可见陈旧错误），重新展开搜索（`toggleSearch`）时也清空旧 `searchError`；检索错误同一时刻仅在浮层内显示一处 `role="alert"`，`logoutError` 横幅独立、不共存于正常检索流程，仍显示在 header 下方，均随主题用语义表面色。
- 账号区：
  - 匿名 badge：`border-topbar-line bg-transparent text-topbar-muted`，方角，保留 `开放模式 · 匿名` 全文。
  - 用户名：`hidden max-w-24 truncate text-xs font-medium text-topbar-ink sm:inline xl:max-w-32`（`<sm` 隐藏；1080 宽度上限 `max-w-24`，`xl` 起 `max-w-32`）；角色 badge：`border-topbar-line bg-topbar-line/40 text-topbar-ink` 方角薄边，保留角色中文标签；跨角色时 `账号角色 …` 仅 `wide+`（1440）显示（1080 不显示该附加文案）。
  - 退出按钮：`btn btn-ghost btn-sm px-2 text-topbar-muted hover:bg-topbar-line/40 hover:text-topbar-ink focus-visible:outline-topbar-accent`，保留 `退出中…/退出登录` 文案与失败提示。
- **`ThemeToggle`（2026-12-20）**：顶栏右侧区 `ThemeToggle variant="topbar"`（`web/src/lib/components/ThemeToggle.svelte`，位于检索按钮之后、账号区之前）：方角次按钮，显示当前主题「深色/浅色」文字与 14px 内联 SVG 图标（仅 `variant === 'topbar'` 时文字 `hidden text-[12px] leading-none sm:inline`、`<sm` 仅图标；登录页 `variant="page"` 在所有宽度保留「深色/浅色」文字），带 `aria-pressed`（`true` 表示深色）、`aria-label`/`title`（「当前为深色主题，切换到浅色主题」等）与 `focus-visible:outline-topbar-accent`，键盘可达；登录页右上角放 `variant="page"`（`outline-primary`、`hover:bg-sunken`、`border-line-strong`）。切换调用 `toggleTheme()` 写 `localStorage['sentinel.theme.v1']`，`html data-theme` 与 `meta[name=theme-color]`（浅色 `#F8FAFC` / 深色 `#071019`）同步更新；默认深色。
- **保存按钮与保存队列（统一暂存内核）**：顶栏 `SaveButton.svelte` 在 `ThemeToggle` 之后、账号区之前，包含保存按钮 `data-testid="topbar-save"`（`data-save-state` 为 `idle`/`staged`/`saving`/`applying`/`restarting`/`success`/`partial-failure`/`error`，`data-pending-count`/`data-failed-count`/`data-blocked-count`，`aria-busy`、`aria-expanded`/`aria-controls="save-panel"`，中文 `aria-label` 随状态/计数变化）与队列按钮 `data-testid="topbar-save-queue"`（`aria-label="查看保存队列"`）；保存文字 `<sm` 隐藏，窄屏保存按钮保留图标与状态圆点（失败/阻塞/待保存着色），保存队列按钮在各宽度保持 28px 紧凑图标按钮可见，桌面显示数量角标。
- **`SavePanel`（保存队列面板）**：位于 `header` 内、顶栏下方的绝对定位非模态浮层（`role="dialog"`、`aria-modal="false"`、`tabindex="-1"`、`max-h-[min(70vh,34rem)] overflow-auto`、`sm:right-4 sm:w-[28rem]`），跨路由保持；打开时聚焦面板，`Escape`（忽略 `isComposing`/`defaultPrevented` 与确认框打开时）仅在焦点在面板内或保存/队列按钮上时阻止并归还焦点，外部 `pointerdown`/再次点击队列按钮收起。关键 testid：`save-panel`/`save-panel-close`、`save-overview`（待保存/失败/阻塞计数）、`save-queue`/`save-item`（`data-item-status`/`data-domain`/`data-item-danger`）、`save-item-locate`/`save-item-undo`、`save-discard-all`/`save-discard-all-dialog`/`save-discard-all-confirm`、`save-retry-failed`/`save-discard-failed`/`save-refresh-baseline`、`save-danger-summary`、`save-restart-hint`/`save-restart-note`/`save-restart-watch`/`save-continue-wait`/`save-retry-check`/`save-restart-diagnostics`、`save-stage-progress`（8 阶段 `data-stage`/`data-stage-state`）、`save-busy-note`/`save-checking-note`/`save-operation`、`save-global-notice`（`data-notice-kind`）、`save-summary`/`save-empty`。面板显示分组队列、阶段进度、危险项汇总、重启期间最长约 90 秒不可用与勿关闭提示、失败重试/丢弃/刷新基线；重启等待支持继续等待、重试检查与诊断。
- **退出确认**：`AppShell` 在队列非空时点击退出弹出 `logout-discard-dialog`（`role="alertdialog"`，取消保留队列，确认后丢弃并退出）；保存/重启检查进行中点击退出弹出 `logout-busy-dialog`（提示等待保存完成、可关闭但不退出）。

### 3.2 顶部导航

- 导航是 `<header>` 单行内的全站唯一 `nav[aria-label="主导航"]`（`AppShell.svelte`），位于品牌与右侧区之间、`flex-1` 占满中间宽度，不再是独立第二行、也没有 `border-t` 分隔线；容器 `flex h-14 min-w-0 flex-1 items-stretch gap-1 overflow-x-auto`（`items-stretch` 让导航链接自适应容器高度）。2026-12-20 顶部导航改造已删除桌面侧栏（原 `aside w-48`）与 lg 以下的第二套换行导航，单行顶栏改造再把导航并入品牌同行；DOM 中只有这一套 `nav`。
- 9 个导航项 href 与中文标签（2026-12-20 总览改动后顺序如下；2026-12-24 追踪清单切片在资产与传感器之间新增「追踪」`/tracking`，共 9 项）：**总览**（`/dashboard`，第一项）、告警处置（`/alerts`）、流量（`/flows`）、事件（`/events`）、规则（`/rules`）、资产（`/assets`）、追踪（`/tracking`）、传感器（`/sensor`）、设置（`/settings`）；「总览」取代原「统计」，其余项顺序、href、文案不变。`navItems` 与 `isNavActive(pathname, href)` 均在 `web/src/lib/nav.ts`；`isNavActive` 匹配精确路径与嵌套子路径（`/dashboard/...`），不把前缀相似的兄弟路径（如 `/alertsx`）判为当前项。
- 默认落地：`/`、登录成功默认、`DEFAULT_LANDING` 均为 `/dashboard`（`routes/+page.svelte`、`routes/+layout.svelte`、`lib/auth/login.ts`）；`redirectTo` 仍优先。品牌区链接指向 `/dashboard`。
- 每项含 16×16 细线内联 SVG 图标（`width=16 height=16 viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"`，`AppShell.svelte` 的 `navIcons` 按 href 映射），与文字间距 6px；图标 `hidden h-4 w-4 shrink-0 wide:block` 仅在 `wide+`（1440px）显示，文字标签始终显示；图标序列：
  - 总览：三根高低柱；
  - 告警处置：脉冲折线；
  - 流量：双向箭头；
  - 事件：三行列表；
  - 规则：花括号 `{ }`；
  - 资产：方盒/立方体轮廓；
  - 追踪：同心圆靶心 + 四向准星；
  - 传感器：波形折线；
  - 设置：三条滑杆。
- 导航链接不再固定 `h-14`，由导航容器 `h-14` + `items-stretch` 自适应高度（缓解经典滚动条占用容器底部导致文字裁切），仍 `shrink-0`、`whitespace-nowrap`，方角，13px，`px-2 sm:px-2.5`。当前项由 `isNavActive(page.url.pathname, item.href)` 判定并写 `aria-current="page"`：底部 2px `topbar-accent` 信号条 + `bg-topbar-line/40` 半透明底 + `font-semibold text-topbar-ink`；非当前 `text-topbar-muted`，hover `bg-topbar-line/30 text-topbar-ink`；`focus-visible` outline 用 `topbar-accent`（负偏移 `-outline-offset-2`）。
- 窄屏/移动端策略：1440/1080 视口 9 项完整显示；更窄时在导航容器内 `overflow-x-auto` 横向滚动，不折行、不遮挡内容、不产生页面级横向溢出（320×640 下同样可滚到「设置」并点击）；不使用汉堡折叠菜单（取舍：全部入口始终可见、不引入开合状态与新交互，并兼容 E2E 的 `nav[aria-label="主导航"] a:visible` 选择器）。
- `nav.ts` 的 `pending` 标记保留；建设中的页面在导航项旁显示方角小标签「建设中」（不用胶囊样式）。

### 3.3 主内容与页脚

- 主线为 `<main id="main-content" tabindex="-1">`，兜底类名 `mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-20 p-3 sm:p-4 lg:p-6`，并在 `headerHeight > 0` 时写 inline `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（未测量时用 `scroll-mt-20` 兜底），保证 skip link 落点不被 sticky header 遮挡；作为 skip link「跳到主要内容」的落点可被程序聚焦。
- 页脚为 `AppFooter.svelte`（由 `AppShell.svelte` 与 `/about` 匿名独立框架两处渲染）：`bg-surface`、1px 顶线 `border-line`、`text-ink-4`，随主题；只展示产品名 `Sentinel`、「关于与许可」(`/about`) 链接与 MaxMind 完整署名句/DB-IP 链接（锚文本「IP Geolocation by DB-IP」，指向 <https://db-ip.com>）。原 `SENTINEL P3 · WebUI` 与规则源许可长摘要已移除；完整第三方许可、规则源署名与 GeoIP 说明统一在公开只读 `/about`（匿名/登录/开放模式/后端不可达均可访问），登录页底部提供「关于与许可」入口。

---

## 4. 通用组件与终端块

### 4.1 `app.css:97-169` 语义类迁移

- `.panel`：`rounded-none border border-line bg-surface`，无阴影。
- `.panel-sunken`：`rounded-none border border-line bg-sunken`。
- `.field-label`：12px，统一 `block text-[12px] leading-snug font-medium text-ink-2`（不再由各组件重复 `font-medium` 或颜色）。
- `.input`：方角，`h-8 w-full border border-line-strong bg-surface px-2 text-[13px] text-ink transition-colors duration-150 placeholder:text-ink-4 focus:border-primary focus-visible:border-primary disabled:opacity-60`；聚焦 `border-primary` + 全局 2px 可见 `outline`（`outline-offset: 2px`，无圆角、无半透明 3px ring）；删除旧的 `.input:focus-visible { outline:none }` 与 `focus:outline-none focus:ring-[3px]`，确保 Windows 高对比模式下仍有可见焦点；禁用保持 60% 透明。顶栏搜索框高 36px 使用 `bg-topbar-field border-topbar-field-line focus-visible:outline-topbar-accent`；登录页输入 36px。
- 共享表单控件语义类（设置页统一使用，不新增 JS 表单组件）：`.input-sm`（`h-7 w-auto ... px-2 py-0 text-[12px]`，28px 紧凑行内选择/输入，如用户角色下拉）；`.input-area`（`block min-h-20 w-full resize-y px-2 py-1.5 text-[12px] leading-relaxed`，多行文本域/密钥覆盖）；`.check-row`（`flex min-h-8 min-w-0 cursor-pointer items-start gap-2 rounded-none border border-line-strong bg-surface px-2 py-1.5 text-[13px] leading-snug text-ink transition-colors duration-150`，作为设置页所有 checkbox/radio 的勾选行容器，与 `.input` 的边框/背景/方角/高度/字号对齐；`hover` 在 `@media (hover: hover)` 可用时改 `bg-sunken`，`checked` 与 `:has(input:focus-visible)` 改 `border-primary`，`:has(input:disabled)` 用 `cursor-not-allowed opacity-60`，错误态在容器上叠加 `border-danger`）；`.check-row-field`（`h-8 min-h-8 items-center py-0`，仅用于设置页 boolean 字段行：与 `.input` 同高 32px、同边框/背景，使勾选行占满控件高度并水平居中对齐；外层上方 `.field-label`、下方 help/error，checkbox 不带 `mt-0.5`）；`.checkbox` 与 `.radio`（`relative h-3.5 w-3.5 shrink-0 cursor-pointer appearance-none rounded-none border border-line-strong bg-surface transition-colors duration-150`，未选如上、选中 `border-primary bg-primary` 并用 `--color-on-primary` 绘制方角勾/点，hover 可用时 `border-primary`，禁用 `cursor-not-allowed` 且由 `.check-row` 统一 60% 透明）；上述类都带 `transition-colors duration-150` 与一致的 focus/disabled 语义，聚焦仍保留全局 2px `primary` outline。
- `.btn`：去 `rounded-sm`，改方角，13px medium，保留 `btn-sm` 28px、`btn-md` 32px；主按钮绿底白字 hover 深绿；次按钮白底 1px `line-strong`，hover `sunken`；ghost 透明，hover `sunken`；`.btn-danger`（tint 触发按钮）用 `danger-bg` + `danger` 文字/边框，hover 保持浅底改为 `bg-danger-hover-bg border-danger-hover text-danger-hover`（`#7F1710` on `#FAD9D4` 7.84:1）；实心危险确认按钮单独用 `bg-danger text-on-primary hover:bg-danger-hover`，两类不要混改。
- `.badge`：方角，高 20px（草图同样改为 20px），1px 边，12px medium，无胶囊；状态、角色用方角 badge；告警页折叠组桌面协议列与展开后原始告警行的协议改为普通文本（不得使用 badge/边框/底色/内边距），告警抽屉、`/flows`、`/events` 的协议展示不变。告警严重级别与资产关键级别统一为方角薄边 `sevN-bg` 底 + `sevN-line` 边 + `sevN-ink` 文字（可加 2px 左 `sevN-signal` 条），禁止实心 `bg-sev1 text-on-primary`。
- `.tab`：保留 36px 高与下划线条；默认 `text-ink-3`，hover `text-ink`；`.tab-active` → 蓝字 `text-link` + `border-link` 2px 下划线（不再用主色绿）。所有页面的 `role="tablist"`/`role="tab"` 语义保留。
- `.dialog-backdrop`：`bg-overlay`（浅色 `rgba(6,12,18,.48)`、深色 `rgba(2,6,10,.68)`）；`.dialog-panel`：方角、1px `line`、`shadow-dialog`，无其他阴影。
- 新增可复用终端块语义类（可以放在 `@layer components`，不增加 JS 组件）：
  - `.term-block`：`bg-term-bg border border-term-line text-term-ink font-mono text-[12px] leading-[18px]`，方角；
  - `.term-bar`：`bg-term-surface border-b border-term-line px-2.5 py-1.5 text-[11px] text-term-muted`，左侧可放 1px 小色条；
  - `.term-body`：`overflow-auto p-2.5`，长行在 TOML/JSON 中可横向滚动或 `break-all`/`whitespace-pre-wrap`，以不撑破 720px 页面为准；
  - `.term-danger`/`.term-warn`/`.term-accent` 用对应终端色。所有终端块 `role`/`aria-label` 和现有 `<pre>` 选择器保持。
- 表格：表头统一 32px 高、`bg-sunken`、12px `text-ink-3`、1px 底线；数字列右对齐 mono；行 hover 统一用 `hover:bg-row-hover`（浅色 `#F3FAF6`、深色 `#10202D`；2026-12-20 已把 16 处硬编码 `hover:bg-[#F3FAF6]` 迁到该 token，不要用 primary-tint 透明度叠加，浅色下 40% 叠白实算为 `#F5FBF8` 而非 `#F3FAF6`），选中行 `bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]`（2px primary 内嵌左条）；列表行分隔从 `divide-line` 保持 1px hairline/line。只给实际存在的表头行加此规格（例如 `AssetProfilePanel`、用户/令牌/版本/apply 列表没有表头，不要硬造 32px 表头）。
- 提示条：保留左 3px 语义条（`border-l-[3px]`）、方角、各自语义底/边/文字；不要改成圆角横幅或整块高饱和色。
- Toast：统一为表面提示（`bg-surface` + 1px `border-line-strong` + 左 3px 语义条：成功/通过用 `primary`，失败/危险用 `danger`），方角；颜色随主题 token，不另起一套暗色 toast 样式。所有页面的硬编码浅色背景已换成语义 token，双主题自动适配。
- 进度条：统一方角轨道 `bg-line`，填充方角，不再 `rounded-full`。

### 4.2 暗色终端块的允许范围

只允许以下四处使用 `.term-block`，其余页面/面板使用语义 token 表面：

1. AlertDrawer 内的终端块（使用 `.term-block` 或同一套 `--color-term-*` 样式，随双主题切换）：原始告警记录（`.term-block` + `.term-bar`「原始告警记录」）、默认收起的「原始数据」JSON（`.term-block`，无 `.term-bar`）、交互内容的触发报文载荷（可读文本与 Hex + ASCII，`.term-block` + `.term-bar`）、响应摘录（可读文本，`.term-block` + `.term-bar`）、抓包卡的 SHA-256 `<pre>`（无 `.term-block` 类，用方角边框 + `border-term-line`/`bg-term-bg`/`text-term-ink` 同套终端色）以及 AI 研判「查看本次发送的上下文」（`.term-block`）；抽屉内其余区块（证据字段格、时间线、关联、处置/AI 判决卡、地理/扩展信息等）仍用语义表面，不新增装饰性深色块；原始告警记录不再是唯一深色终端块；
2. `/settings` 导入导出中的 TOML 展示与输入（`SettingsTransferPanel` 导出的脱敏 TOML、导入 TOML 文本框、可选 secrets 行输入若紧邻 TOML 可同风格）；
3. `/settings` 的导入/导出配置 TOML 只读预览（界面展示经清洗、上游地址显示「上游地址见关于与许可」；用 `<details class="term-block">` + `.term-bar` 展示；原版本历史/详情组件 `SettingsVersionsPanel` 已随 settings-simple 删除）；
4. `/rules` 版本历史里的原始规则文本/diff（可选，若当前没有原始文本接口则不做；做了也用终端块，不把普通状态摘要改成深色）。

终端块内文字使用 `--color-term-ink`，次要提示 `--color-term-muted`，错误 `--color-term-danger`，成功/强调 `--color-term-accent`，警告 `--color-term-warn`。不要在普通表单里嵌入大面积深色背景作为装饰。

双主题下 `.term-*` 仍只在上述允许位置使用，但边界 token 做了调整：浅色 `term-bg #0C141C`/`term-surface #111B25`/`term-line #2A3948` 保持原样；深色时终端底比面板更沉（`term-bg #060D14`、`term-surface #0B1723`），`term-line` 提亮为 `#4C6B82` 以与面板保持 ≥3:1 边界（`tokens.test.ts` 校验）。`--color-overlay`、`--color-term-*` 均在 `@theme static` 定义。文档/JSON/TOML 等终端块不因主题切换改变用途，不要借此把普通内容改成终端块（`SettingsDiff` 已随 settings-simple 删除）。

### 4.3 `InfoHint` 说明浮层（`InfoHint.svelte`）

用途：把区块标题或字段旁原本常显的次要说明（安全提示、保存路径、格式约束）收进圆圈感叹号（`!`）图标触发器（内联 SVG：圆圈 + 竖线 + 点），默认不占版面，按需展开；正文仍完整保留，需要读屏/字段描述时同时保留不可见文本节点。当前试点为设置页「时间同步」标签页 `NtpPanel.svelte`：`NTP 服务器配置` 标题旁（原常显保存/安全提示）与每行 NTP 服务器输入框右侧（原常显格式帮助；行内保留 `sr-only` 文本节点供 `aria-describedby` 引用）。

API（props）：
- `text: string | Snippet`（空字符串/纯空白不渲染 DOM；snippet 直接渲染；字符串内容额外渲染常驻 `<span id="${resolvedId}-desc" class="sr-only">{text}</span>`）；
- `label?: string`（触发器 `aria-label` 为 `查看「${label}」说明`，未提供时为 `查看说明`）；
- `placement?: 'top' | 'bottom'`（默认 `bottom`，空间不足自动翻转；浮层输出 `data-placement` 为实际 `bottom`/`top`）；
- `variant?: 'default' | 'topbar'`（默认语义 token；topbar 变体用 `topbar-*` token）；
- `id?: string`（空或纯空白回落 `info-hint-${$props.id()}`）、`class?: string`（根 span 追加类名）、`title?: string`（原生 title 透传；仅作简短补充/兼容，避免与浮现文案重复，不要用它承载完整说明）。

结构与交互：
- 根为 `<span class="relative inline-flex items-center align-middle">`（稳定 marker `data-info-hint-root`）；触发器是 `type="button"` 的 24×24 按钮（`data-info-hint-trigger`、`h-6 w-6`，内联 14px SVG；`aria-expanded`、`aria-controls` 仅在打开时指向浮层 `id`；`aria-describedby` 对字符串常驻指向 `${resolvedId}-desc` 的 `sr-only` 描述，snippet 仅在打开时指向浮层 `id`）。
- 浮层为 `div role="tooltip"`（`data-info-hint-tooltip`、`data-placement`），通过 `use:portal` Svelte action 挂载时 `document.body.appendChild(node)`、卸载时 `node.remove()`，在源码中与根 span 平级（根 span 不再包含 `div`）。这样 `z-[60]` 不受 sticky 顶栏 `z-30` 等父级堆叠上下文限制，也不受祖先 `overflow`/`transform`/`contain` 形成的 fixed 包含块或裁剪影响。`fixed`、`pointer-events-none`、`w-[min(18rem,calc(100vw-16px))]`（不写内联宽度覆盖）、`text-[12px]`、`leading-snug`、`break-words`、方角无阴影、`print:hidden`。
- hover/focus 显示；点击切换常显（`pinned`，移开鼠标保持），再点关闭；键盘焦点离开根 span（blur/focusout 的 `relatedTarget` 不在 root 内）**一律关闭（包括 pinned）**，避免浮层压在对话框/抽屉上或残留 capture 监听；外部 `pointerdown`（trigger/root/tooltip 之外）、`scroll`、`resize` 关闭（打开后 100ms 内的滚动事件忽略，避免聚焦/定位把触发器滚入视口时立即关掉刚打开的浮层）；动态 `text` 变空时自动关闭并清理监听；全页单实例通过 `window` 的 `sentinel:infohint-open` CustomEvent 关闭其它实例。
- Escape 仅在浮层打开期间注册 `window` capture `keydown`，顺序检查 `open`、`isComposing`、`Escape`、`event.defaultPrevented`，且**仅当焦点在 trigger 或 root 内**时才 `preventDefault` + `stopPropagation` + `stopImmediatePropagation` 并关闭归还焦点到触发器；焦点在外部（对话框/抽屉/搜索浮层）时只关闭浮层，不阻止事件、不抢焦点，由外层处理 Escape。关闭或卸载时移除监听，不残留 capture 状态。
- 位置由 `infohint-position.ts` 的 `computeInfoHintPosition` 计算：组件以 `getBoundingClientRect()` 实测 trigger 与 tooltip 的宽高（text/snippet 变化重新测量），视口取 `document.documentElement.clientWidth/clientHeight`；边距 8px、触发器间距 6px，四种方向夹取，下方空间不足翻到上方；纯函数在传入实测 `tooltip.width` 时用实测宽度做水平夹紧（仅未测量时回退 CSS 公式 `min(288px, viewport-16px)`），因此根字号 20px（浮层 `18rem = 360px`）下 320/1024 视口也不溢出。

主题与无障碍：
- 默认变体用 `border-line-strong bg-surface text-ink`，触发器 `text-ink-3 hover:text-ink focus-visible:text-ink focus-visible:outline-primary`；topbar 变体用 `border-topbar-field-line bg-topbar-field text-topbar-ink` / `text-topbar-muted` / `topbar-accent`，深浅主题随语义 token 切换。
- 浮层 `role="tooltip"`；字符串内容常驻 `aria-describedby` 指向 `sr-only` 描述 span（不增加可见 tooltip 计数），snippet 打开时指向 `role="tooltip"`；行内需要读屏帮助时保留不可见描述节点（`sr-only`），不要只把帮助放进浮层。
- **不得把触发器放进 `<label>` 内部**（button 会被当作 label 的可交互内容并可能误触发关联控件）。字段标签应拆开，触发器和 label 平级、由 `for`/`id` 关联，并保留 `aria-describedby` 指向的帮助文本节点：

```svelte
<div>
	<div class="flex items-center gap-1">
		<label for="x">标题</label>
		<InfoHint text={help} label="标题" />
	</div>
	<input id="x" class="input" aria-describedby="x-help" />
	<span id="x-help" class="sr-only">{help}</span>
</div>
```

何时用/不用：
- 用：次要说明（安全、保存与生效路径、格式约束）、字段/区块旁且不影响主流程文案；同一时间全页只允许一个浮层。
- 不用：错误信息（保留常显 `role="alert"` 与 `aria-describedby` 指向错误节点）、操作确认/危险提示、需要立即阅读的阻塞性提示、表格行内长文本；不要用浮层隐藏主标题/必填说明，也不要改既有错误态逻辑。迁移时保持既有文案逐字不变与原有 `id`/`aria-describedby` 契约。
- 测试：单测 `web/src/lib/components/infohint.test.ts`（24 个用例：锚定 `data-info-hint-*` 的触发器/浮层契约、portal、Escape 焦点策略、焦点离开关闭、动态空文本、滚动守卫、位置纯函数含实测 `width=360` 在 1024 视口夹到 `left=656` 与未测量回退）；E2E `web/e2e/specs/info-hint.spec.ts`（15 个常规用例 + `SENTINEL_INFOHINT_SHOTS_DIR` 控制的截图用例）覆盖试点两处、sr-only 描述与 `aria-controls`、hover/focus/click/Escape/外部点击/单实例/深浅主题/多视口与裁剪、焦点移出后按 Escape 不被吞且不抢焦点、NtpPanel 真实确认对话框与浮层共存时 Escape 正常关闭并归还打开按钮、滚动后键盘聚焦屏外触发器仍保持浮层（100ms 守卫）、短视口底部翻转 `data-placement="top"` 与 6px 间距、8px 水平夹紧/居中、20px 根字号下 320/1024 不溢出、12 张截图（`infohint-{theme}-{width}x{height}-{title|server}.png`）。

---

## 5. 逐页改法

以下每页的「保留」指结构和可访问性/测试钩子不动，「改法」只涉及样式、层级和允许的终端块。不要改页面文案、请求逻辑、时间逻辑（继续显示北京时间 Asia/Shanghai）、路由 query 和键盘快捷键。

> 2026-12-20 双主题增量：所有页面颜色改由语义 token 承载，深浅主题自动适配；下文出现的「白底/浅色」等描述指**浅色主题默认值**（即原「监听栅格」外观），深色主题对应 token 见 §1.2。硬编码浅色已清理：16 处 `hover:bg-[#F3FAF6]` 换 `hover:bg-row-hover`、`TRIAGE_STATUS_COLORS` 改为 `var(--color-st-*)`、`AppShell` `bg-white/5` 换语义 token；图表颜色全部改为 `chartPalette(theme)` 经 `$chartThemeStore`（主题+打印状态）重绘。

### 5.1 `/alerts`（`routes/alerts/+page.svelte`）

2026-12-24 起默认改为**折叠组列表**：首屏调 `GET /api/v1/alerts/groups`，筛选先于分组，按 `(sensor_id, src_ip, dst_ip, dst_port, proto)` 折叠；组行下方两级展开（事件为固定 UTC 60 秒桶 → 原始告警行 → 原 AlertDrawer）。旧的扁平 `li > button` 告警行、`alert-mobile-summary`/`alert-mobile-count`/`alert-mobile-status` 与按告警行多选/批量结构已替换为下列组结构。

布局保留：页头（标题、副标、已加载组数、列显示、刷新、SSE 状态）、处置读数条 → 新告警横幅 → 只读提示 → 错误/通知 → 筛选区 → 告警组列表/分页 → 粘性组批量条 → AlertDrawer。

- **页头**：标题 20px/28 semibold（`data-testid="alerts-heading"`、`tabindex="-1"`）；副标 `text-ink-3` 显示「告警组视图 · 筛选条件同步 URL · 点击组行展开事件，再展开事件查看原始告警」与快捷键提示（`/` 搜索、`j/k` 选组、`Enter` 展开/收起组、`a/c` 整组确认/关闭、`Esc` 关闭抽屉）；右侧保留 SSE 状态（「实时已连接」等）、「已加载 N 组 / 共 M 组」、列显示菜单与刷新按钮。不改北京时间文案；错误/通知条用方角 1px 边框 + 左 3px 语义条。
- **处置读数条**：
  - 保留 `section aria-label="处置概览"`、`min-h-16` 方角 `.panel`，内部用 1px 竖线分隔三组信息（`divide-x divide-line`），不嵌套卡片。
  - 左侧保留 28px/32 semibold mono 待处理数与「待处理 / 当前已加载告警条数」标签；大数字颜色统一 `text-ink`（待处理为 0 时可用 `text-ink-3`），不再用状态色/橙色作正文。
  - 中间保留四段比例条（严重/高危/中危/低危）：比例条统一 **8px 高（`h-2`）** 方角、轨道 `bg-line`，四段使用 `bg-sev1-signal`…`bg-sev4-signal`，段间用 1px 白缝（每段 `border-r border-surface`，末段 `last:border-r-0`），不用圆角。**严重级别按组内最高级别 × 告警条数折算**（非逐条告警精确分布），界面固定显示说明「组最高级别构成 · 按告警条数折算（非逐条告警精确分布）」与「严重级别按组内最高级别折算，每组的全部告警条数计入该组最高级别」，容器 `title` 与 `aria-label` 同步说明口径。
  - 在比例条下方加一条 **8px 高刻度尺**（仅此页）：内联 SVG `height=8`（`viewBox="0 0 1000 8"`、`preserveAspectRatio="none"`），底线 1px `line-strong`；按 **1% 细刻度**绘制共 **101 条**竖线（0%–100% 每 1% 一条），其中每 10% 一条主刻度（11 条）更高/更深：主刻度 6px 高、`line-strong`，次刻度 3px 高、`line`；竖线宽 1px（`vector-effect="non-scaling-stroke"`），`aria-hidden="true"`，不用 CSS 渐变模拟。刻度尺与比例条同宽，下方仍保留「严重 N / 高危 N / 中危 N / 低危 N」文案与小方角色块图例（`h-2 w-2` 方块 + 中文级别名/数字）。
  - 右侧保留已确认/已关闭计数，数字 mono、文本 `text-ink-3`；整体不加胶囊（与既有缺口一致，不展示误报）。
- **筛选区**：`panel-sunken` 方角；保留「筛选」「已启用 N 项筛选」「重置筛选」及所有输入，**新增协议 `proto` 输入框**（空值/超长 64 字节本地校验提示，错误文案「协议不能为空」/「协议过长（按 UTF-8 最多 64 字节）」）。预设时间与级别切换钮用方角分段按钮，选中项统一 `border-primary bg-primary-tint text-primary`（保留 `aria-pressed`）；**`/alerts` 初始筛选保持全保留期（空 `from`/`to`）**，不自动写入时间预设；告警时序默认独立显示最近 7 天。输入框统一 `.input` 方角；本地校验同步后端字节上限：`sensor_id` ≤256B、`event_type` 每项 ≤128B、`asset` 每项 ≤1024B（另有 `proto` ≤64B、`asset_name` ≤1024B、`asset_group` ≤256B、多值字段最多 100 项），URL 原始空 token/超长值同样在前端拒绝；`q` 的后端忽略说明保留。筛选区底部分隔线 `border-line`。
- **告警组列表**：
  - 状态筛选超过后端全局 1000 上限时，列表/事件/原始告警/组处置统一经 `describeApiError`/`groupStateErrorMessage` 映射为中文可操作提示「状态筛选命中的历史处置记录超过 1000 条（全局上限），折叠组视图暂不支持该状态筛选，请清除状态筛选后重试」，不显示英文原文。
  - 外层 `.panel` 方角；表头 `data-testid="alerts-list-columns"`、`data-column=time/severity/signature/count/endpoints/protocol/status/assignee`，8 个列定义（`columns.ts`：时间/级别/规则签名/事件 / 告警/源 → 目的/协议/处置状态/负责人 / 更新时间），默认可见前 7 列（`assignee` 默认隐藏），偏好存 `localStorage['sentinel.alerts.columns.v1']` 且至少保留一列；桌面表头与行在 `md` 及以上以 CSS grid 显示（不再有旧 1080 隐藏列的 7/6 列分支），时间/计数/协议/端点列用 `.num` 或 mono。协议列在 `md` 起显示为普通文本（`data-column="protocol"`：`num hidden min-w-0 truncate text-[12px] leading-4 text-ink-2 md:block` + `title={protocolText}`，文本由 `formatProtocolValue(group.proto)` 生成，保留 72px 截断，无 badge/边框/底色/内边距）。
  - 组 `li[data-testid="alert-group-item"]`（`data-group-key`）内左侧保留 3px 级别信号带 `w-[3px] bg-sevN-signal`（关闭/误报可保持透明度但不能移除语义文本）；hover `hover:bg-row-hover`，选中组 `bg-primary-tint` + 2px 主色内嵌左条，保持 120–150ms 颜色过渡。
  - 组行按钮 `button[data-testid="alert-group-row"]`（`aria-expanded`、`aria-controls="alert-group-panel-{index}"`、选中 `aria-current="true"`、`title`/`sr-only` 为展开事件/收起事件）渲染：时间列（最近时间 + 首次时间；两者格式化文本相等时桌面与移动摘要不渲染「首次」行，时间块 `title` 为 `最近 …` 或 `最近 … / 首次 …`）、级别 badge（组内最高严重级别，`title` 说明数值越小级别越高，`aria-label="组内最高严重级别：…"`）、规则签名列（逐条 `data-testid="alert-group-rule"`：`data-testid="alert-signature-label"` 中文/原文 + `data-testid="alert-group-rule-source"` 中性来源徽标 + `×N` 次数；来源中文名：通用威胁检测规则/恶意证书指纹规则/恶意软件情报规则/恶意 URL 拦截规则/恶意扫描 IP 规则/本地自定义规则，未知或空来源显示「其他规则」）、`事件 / 告警` 列（`事件 ×N` badge + `告警 N 条`，`GROUP_COUNT_HINT` 说明事件为去重 60 秒桶数、告警为原始行数）、源 → 目的（`src_ip → dst_ip:dst_port` + 传感器）、协议普通文本（`title` 为完整值）、处置状态（统一状态 LED + 文本；混合时 `data-testid="alert-group-mixed-detail"` 显示「待处理 N · 已确认 M …」）、负责人列（显示「—」，`title` 说明展开后单条查看）。
  - 复选框（组行内）方角、原生 checkbox + `accent-primary`；`aria-label` 为 `选择告警组 {规则主标签或端点}`，选中状态保存在 `selectedGroupKeys`（组键 JSON 自包含 5 字段；跨页/静默刷新后由 `resolveSelectedGroupSelectors`/`parseGroupKey` 直接解析提交，不依赖已加载行；无法解析的键会被移除并提示重新确认；筛选/URL 变化清空选择）。设置页与规则页操作区的勾选行统一走 `.check-row`/`.checkbox`/`.radio`（见 §4.1），不改变本节告警复选框。粘性批量条的「全选已加载（N 组）」checkbox 需设置 `indeterminate`（部分选中时为 true），并补 `:indeterminate` 方角样式（浅绿底 `primary-tint` + `primary` 边 + 中间短横；短横用方角实色绘制，不引入 data URI 或圆角）。
  - 级别 badge 用统一规则：方角薄边 `sevN-bg` 底 + `sevN-line` 边 + `sevN-ink` 文字（由 `severityBadge()` 输出，见 2.1/8.3）；来源徽标为方角薄边 `border border-line bg-sunken`，不改成胶囊。
  - 移动端摘要 `data-testid="alert-group-mobile-summary"` 在 `md` 以下始终渲染（`md:hidden`），包含 `alert-group-mobile-count` 与 `alert-group-mobile-status`，内容遵循列偏好，保持可读、无横向溢出。
- **两级展开**：
  - 展开面板 `div[data-testid="alert-group-expanded"]`（`aria-controls` 目标）顶部为整组处置区 `data-testid="alert-group-actions"`：可写账号显示四个按钮 `data-testid="alert-group-action-{status}"`（已确认/已关闭/标记为误报/重新打开）+ 可选备注输入（aria-label「整组处置备注」）、忙碌态「处置中…」与 `alert-group-action-error` 错误条；只读账号显示只读原因且不渲染动作按钮。
  - 事件加载态/空态 `alert-group-events-loading`/`alert-group-events-empty`、重试与加载更多；事件容器 `data-testid="alert-group-events"` 按时间倒序显示「共 N 个事件 · 按时间倒序」；事件行 `button[data-testid="alert-group-event-row"]`（`aria-expanded`/`aria-controls`）显示事件真实告警时间（`data-testid="alert-group-event-time"`，`formatEventTime(event)` 基于 `event.first_ts`/`event.last_ts`：同秒 `YYYY-MM-DD HH:mm:ss`、同天不同秒 `YYYY-MM-DD HH:mm:ss–HH:mm:ss`、跨天 `YYYY-MM-DD HH:mm:ss–YYYY-MM-DD HH:mm:ss`，`title` 为 `首 至 尾`，缺失/无效回退 `event_start`；不再显示 60 秒桶起始时间）、告警条数 badge 与逐条规则 `data-testid="alert-group-event-rule"`（中文签名 + 来源徽标 + `×N`）。
  - 事件展开容器 `data-testid="alert-group-event-alerts"` 按时间列出原始告警行 `button[data-testid="alert-group-alert-row"]`（`data-alert-row-id=alert_id`、`aria-current`），显示级别 badge、北京时间、签名、`src_ip:src_port → dst_ip:dst_port`、协议普通文本（`data-testid="alert-group-alert-protocol"`，`protocolLabel(alert)`，`whitespace-nowrap`，`title` 为完整值，无 badge/边框/底色/内边距）、状态 LED/文本与事件类型；支持游标「加载更多原始告警」。点击原始告警行打开原 AlertDrawer（抽屉结构与焦点契约见 §5.2），地理信息、关联告警、时间线、导出 JSON 与 `/raw` 原始告警记录保持原行为。
  - 分页/加载更多失败保留已加载列表与游标，底部显示可重试错误条（`role="alert"`）；首屏错误可重试。
- **粘性组批量条** `data-testid="alert-group-batch-bar"`：保留 `sticky`、全选已加载（N 组）、已选 N 组、清空选择、批量状态下拉、负责人输入、备注输入与提交按钮 `data-testid="alert-group-batch-submit"`（文案「批量处置（N 组）」）；最多 200 组，超过时显示 `alert-group-batch-limit`「单次批量处置最多 200 个告警组，请减少选择」并禁用提交；`status=open`（重新打开）时负责人清空并禁用；空白备注提交前二次确认会清空原备注；只读账号显示「只读账号不可批量处置」。提交调用 `POST /api/v1/alerts/groups/state`（原始数组上限 1000、去重后 1–200 组、单请求最多 2000 条告警，后端全有或全无）；控件方角，主按钮绿色，次按钮白底薄边。
  - 处置/刷新后的缓存策略：已展开组保持展开，事件/原始告警子级缓存清空并按第一页重载（子级展开态复位），已折叠组缓存同样清空、重新展开重新请求，已消失组的缓存被裁剪；当前选中抽屉状态保留。
  - 并发与错误清理：列表/加载更多用请求票据，组事件与原始告警用展开代次 `expandedEpoch` + 每键令牌，组/批量处置用代次守卫 `mutationGuardCurrent`，过滤切换或重叠刷新时丢弃过期响应及其副作用；筛选切换、手动刷新与批量成功后清理组级处置错误（`clearGroupTriageErrors`），单组成功后仅清理该组错误。
- **告警时序图**（`AlertTimeseries.svelte` + `lib/alerts/chart.ts`）：保留 7/15/30 天切换、`AlertTimeseries` 容器与空态；默认选中「最近 7 天」（独立于筛选区初始空 `from`/`to`），并联动当前筛选（含 `proto`）；范围按钮在标题栏右侧（不在下方），副标题随当前选择显示「固定 5 分钟粒度 · 最近 {days} 天 · 柱为告警总数，线为严重（severity = 1）数量 · 联动当前筛选」；面板与空态/错误占位改方角（去 `rounded-sm`），去 `borderRadius: [2,2,0,0]`（改 0），柱使用 `chart-trend` `#2E7D5B`，严重折线用 `danger` `#A51F15`；tooltip 加 `borderRadius: 0` 与 `extraCssText: 'border-radius:0;box-shadow:none;'`，白底 1px `line` 方角无阴影；轴线/分割线 `line`/`hairline` 1px、分割线虚线，轴标 11px mono `ink-3`；`option.color` 与系列 `itemStyle`/`lineStyle` 统一为 `['#2E7D5B','#A51F15']`，不保留渐变。

测试约束：表头 `data-testid="alerts-list-columns"` 8 个列定义（默认 7 列顺序 `['时间','级别','规则签名','事件 / 告警','源 → 目的','协议','处置状态']`，负责人列可开关）、`data-column=count/severity/status/protocol`、组 testid `alert-group-item/row/expanded/rule/rule-source/mixed-detail/mobile-summary/mobile-count/mobile-status/action-*/events/event-row/event-rule/event-alerts/alert-row/batch-bar/batch-limit/batch-submit`、`#alert-note`、`role=status` 文案不重复（不得出现「已已确认」等）、localStorage `sentinel.alerts.columns.v1`、导出 JSON/查看原始告警记录全部保留；`alert-group-alert-row` 点击与 `Enter` 展开组由 E2E 覆盖；事件行真实时间/组头首次去重/协议普通文本另由 `alerts-groups.test.ts` 源码契约、`format.test.ts` 时间 helper 用例与 `alert-groups.spec.ts` 断言覆盖（新增 `data-testid="alert-group-event-time"`/`alert-group-alert-protocol`）。

### 5.2 告警抽屉（`AlertDrawer.svelte`）

保留：抽屉最大宽度 `min(94vw, 680px)`（桌面 680px，移动端保留 6vw 边距）、右侧滑出、`role="dialog"`/`aria-modal="true"`/`aria-label="告警详情"`、所有按钮文案与既有可访问名称、`#alert-note`、`p[role="status"]`、状态操作（open/acknowledged/closed/false_positive）、抑制表单、PCAP 下载、快捷键行为、只读提示。

布局与交互（2026-12-28 抽屉重构为固定摘要 + 5 页签）：

- 结构自上而下：3px 级别信号带 → 固定顶部摘要（级别 badge、状态徽标/状态 LED、签名标题与原文、单行 mono meta `时间 · sensor_id · alert_id`、导出 JSON/关闭）→ 固定攻击流向区（`AlertFlowRail.svelte`：威胁来源 → 事件类型 → 受害目标三栏、流向线/虚线/脉冲与底部流量带）→ 固定提示区（主机失陷横幅、详情/导出错误）→ 固定页签条（`role="tablist"`，5 个 `role="tab"`：交互内容、时间线、关联、处置与 AI、详情）→ 唯一可滚动内容区（`overflow-y-auto`，5 个 `role="tabpanel"`，默认选中「交互内容」）。
- 顶部摘要固定不随页签滚动，保持紧凑（`px-3 py-2.5 sm:px-4 sm:py-3`），元信息允许换行且不挤压右侧「导出 JSON」「关闭」；标题 `h2`（17px/1.4 semibold，`data-drawer-title`、`tabindex="-1"`），时间/sensor/alert_id 单行 mono + `.num`。状态徽标（`data-testid="alert-triage-badge"`）复用 `triage_status` 文案与 `bg-st-*` LED。五元组与规则方向不再写在摘要文本中，改由攻击流向区承担。
- **攻击流向区**（`AlertFlowRail.svelte` + `flowRailView`，`web/src/lib/alerts/flow.ts`）：三栏展示告警自身五元组——威胁来源（IP 18px mono/600 + 内联小号 `:端口`（13px/500 `ink-2`，端口缺失/为 0 只显示 IP 不带冒号），下方只留 `国家 · AS`，空字段省略）、事件类型徽标（`eventTypeLabel`，其下 `severity · 告警方向`）与受害目标（`dest_ip` + 同规则内联小号 `:dest_port`，下方 `资产 · 资产组` 与 `国家 · AS`，空字段省略且资产/资产组都空时整行省略；未指定地址显示 `—`）；颜色用 `--color-sankey-source/event/target/group`（浅色对齐 chart-3/2/4/1、深色对齐 signal-cyan/signal/signal-amber/ink-3）。流向线打开时 600ms 描线、之后虚线 1.15s 与脉冲 2.6s 循环（唯一功能性动效例外，reduced-motion 下静态箭头）。流量带（`flowSummaryView` 口径）：`flow_id=0` 显示「无流记录」；无 `flow_summary` 显示「无流量统计」；详情返回前显示「正在加载流量统计…」。有数据时展示 4px 比例条（上行 sankey-source / 下行 ink-4；`role="img"`，默认字节比例，0 字节回退包数比例）、mono 指标 `上行 … · N 包` / `下行 … · N 包` / `持续 n s · flowStateLabel`，以及可见口径行 `发起方 → 响应方` 或 `发起方 <ip> → 响应方 <ip>` ·「按流首包方向」· 来源（告警原始记录 / 流记录表）；回包方向告警不要把告警 `src→dest` 当作流方向。
- 面板方角、表面色，唯一允许的 `--shadow-drawer` 阴影；左边界 1px `line`；遮罩 `--color-overlay`。分节 1px 细线分隔，分节标题 13px semibold `ink`，节内边距 `px-3 py-3.5 sm:px-4 sm:py-4`，不套圆角卡片和阴影。
- 页签键盘：roving `tabindex`（当前 0，其余 -1），`tablist` 上 `ArrowLeft`/`ArrowRight`/`Home`/`End` 使用共享 `web/src/lib/ui/tabs.ts` 的 `nextTabIndex`，`preventDefault` 后切页签并聚焦 `#alert-tab-<key>`。切告警时抽屉由页面按 key 重挂载，页签回到默认「交互内容」并重置加载态/过期响应（请求 token 丢弃旧响应）。
- **交互内容**（`AlertInteractionTab.svelte`，默认页签）：进入即自动请求 `GET /api/v1/alerts/{alert_id}/payload`（成功后审计 `alert.payload` 一次；无 payload/旧告警/行为异常告警返回 `has_payload=false` 并显示原因）。顺序为 行为/协议异常证据（条件渲染）→ 触发报文载荷 → 响应内容 → 抓包取证。报文载荷标题行显示 `载荷长度：… / 4 KB` 进度细条（上限 4096，按实际长度）与「触发报文的载荷（单报文，上限 4KB）」，默认可读文本（仅 `payload_printable`，已脱敏；Base64 不解码不脱敏），可切 Hex + ASCII（term-block 3 列 offset/hex/ascii，320px 内换行不溢出）；无 Base64 与非法 Base64 分别显示不同提示。行为检测证据为 2×2 紧凑信号格 + 摘要块，`entries` 收进默认收起的 `<details>`（summary「查看全部 N 项特征」）；协议异常证据为 2 列紧凑字段格（按存在渲染 + 跨列描述）；响应内容保持 `alert-response-*` 与既有文案，紧凑字段格 + term-block；抓包卡显示首末包时间、大小/包数/短流 id 与下载按钮，SHA-256 收进默认收起 `<details>`（`alert-pcap-section`）。
- **时间线**（`AlertTimelineTab.svelte`）：窗口切换 5 分钟 / 1 小时 / 24 小时（`window_seconds` 300/3600/86400，切换即重新请求）；窗口行旁显示事件类型计数（告警/流/DNS/HTTP/TLS，loading/error 时隐藏）与 1px 迷你时间轴（事件刻度、当前告警刻度高亮、首尾时间标签）；结构化条目按 kind 渲染（alert/flow/dns/http/tls，旧响应回退 `summary`），跨天条目时间列拆成日期/时间两行（`timelineEntryTimeLines`，自适应列宽不压正文），当前告警高亮（`data-current="true"`）并带「当前告警」chip，告警条目点击经详情接口复用 `onOpenAlert` 切换；`truncated` 提示「较早记录已截断（每类最多 200 条）」（loading/error 时头部不显示旧截断态），`flow_id=0` 显示「该告警没有关联流，无时间线」且隐藏窗口按钮/不发请求。保留前 5 条预览 + 每次 20 条增量展开与末批焦点回位，`ol` 不再有独立滚动条。
- **关联**（`AlertRelatedTab.svelte`）：内容与既有四组关联/摘要带/折叠与增量展开一致（见下），不再与其它区块嵌套滚动。
- **处置与 AI**（`AlertTriageAiTab.svelte`、`AlertAiPanel.svelte`）：处置区显示当前状态行（`alert-triage-current`）、只读提示、备注 textarea 与已保存备注回显、更新时间/处理人；已确认/已关闭/标记为误报始终显示、重新打开仅非 open 显示，动作按钮均带 `aria-pressed`，非 open 时匹配动作高亮（误报 active 为 `btn-danger-solid`）；`#alert-note`、`p[role="status"]` 契约不变。新建抑制表单收进默认收起的 `<details><summary>新建抑制规则</summary>`，现有抑制规则列表改两行主次布局。`AlertAiPanel`（见 §2.4）判决头行为 verdict 徽标 + 置信度百分比 + 水平置信度条，理由/建议动作浅底块/缺失证据/meta 行/对话按新层级排版，所有 `alert-ai-*` testid 与文案保持。
- **详情**（`AlertDetailTab.svelte`）：基本信息（时间/事件类型/分类/动作/协议 `protocolLabel`）、地理信息（来源/目的两卡三行 IP/国家地区/ASN + 查看 IP 画像）、扩展信息按 标识 / 规则与 MITRE / 资产 / 处置 分组（保留 `rule_direction`，不再重复事件类型/动作/五元组/国家 ASN）、原始告警记录（`/raw` 按钮，`alert-raw-section`）与默认收起的原始数据 JSON（`alert-raw-data-section`，term-block）；原始记录/原始数据 `pre` 直接换行、不使用 `max-h-*`/`overflow-auto`。
- 全抽屉仅内容区一个 `overflow-y-auto`；已移除时间线 `ol`、抑制 `ul`、原始记录/原始数据 `pre` 与 AI 面板 `pre` 的嵌套滚动/高度限制，长内容通过换行或折叠展开处理。
- **地理信息**：位于详情页签「基本信息」之后、「扩展信息」之前；`section` 带 `aria-labelledby="alert-geo-heading"`、标题「地理信息」与 `<dl>`，来源/目的两组各显示原始 IP（`.num break-all`）、国家/地区与 ASN。国家/地区由 `formatCountryLabel(country, ip)` 生成 `中文名（CODE）`（已知 ISO alpha-2）、`内网地址，无地理归属`（国家为空且私网/保留地址）或 `未知`（公网无记录/未知或占位代码）；ASN 由 `formatAsn(asn)` 生成 `ASxxxxx` 或 `—`。空值/私网不隐藏、不伪造，原始 IP 保留对照；使用中性文案「地理信息」「国家/地区」，不出现上游品牌词；扩展信息不再重复国家/ASN 行。
- **关联告警**：
  - 标题旁 `InfoHint` 说明四组口径、同一告警可跨组重复计数与每组 200 条上限。
  - 摘要带为四格并列（固定顺序「同流 / 同五元组 / 同源 / 同目标」，含 0 条，`sm` 以下 2×2），每格显示短名、计数与按最大组归一的占比细条；窗口 `±N 秒` 只在区块顶部显示一次；计数行（`related-summary-note`）显示 `四组合计 M 条 · 去重后 U 条（同一告警可同时属于多组） · 重叠 K 条`（无重叠时 `共 M 条`）与 `结果已截断（每组最多 200 条）`。去重键为 `sensor_id + alert_id + ts`，不做跨组重复渲染时计数误导。
  - 组头按钮下方展示前 2 名签名分布条与文字（`related-sig-dist-*`，折叠分组时仍可见）；关联行两行展示（级别徽标 + 签名 + 时间，第二行 `源:端口 → 目标:端口 · 事件类型 · 处置状态`）。
  - 每组为可折叠分组：组头是原生 `<button>`，带 `aria-expanded`、`aria-controls`（指向 `related-<key>-panel`），支持 Enter/Space；组头显示组名、条数、主要签名（该组数量最多的签名及计数，平局取最新一条）与最近一条北京时间。默认展开，只渲染按时间倒序的前 3 条代表性记录；≤3 条时直接全显，组头仍可收起/展开。
  - 展开增量：首次显示 3 条，之后每次 20 条；剩余不超过 20 时按钮文案「展开其余 N 条」，否则「再显示 20 条（剩余 N 条）」，最多到后端 200 条上限，不一次渲染 200 行。收起分组时面板 `hidden` 且内容不渲染。
  - 行样式保留 3px 级别信号带 + 级别 badge + 签名 + 北京时间（窄屏时间落在签名下方，`sm+` 同行右对齐），整行是 `<button>`，点击调用 `onOpenAlert` 切换告警并由页面按 key 重挂载抽屉。
  - 空组不渲染；四组全空只在分组区域显示一处「窗口内未发现关联告警。」（`relatedSummaryNote` 在 0 条时返回空串，组件不渲染计数行，避免重复空态）；加载与错误态保留中文原提示。DOM 测试锚点与面板 id 用中性 key（`flow` / `five-tuple` / `src` / `dst`，即 `related-count-*`、`related-group-*`、`related-<key>-panel`），不把后端 `/related` 字段名写进 DOM；聚合内部仍按后端键映射。
  - 展开到最后一批（按钮消失）后焦点移到新显示的末行按钮（时间线为最后一条 `li`），不落回 `<body>`。
  - 纯函数在 `web/src/lib/alerts/related.ts`：`buildRelatedSummary`（固定组顺序、组内时间倒序、主要签名、最新时间、四组合计/去重/重叠、截断）、`sortAlertsNewestFirst`、`primarySignature`、`relatedSummaryNote`、`visibleCountFromSteps`、`relatedVisibleCount`、`timelineVisibleCount`、`expandRemainingLabel`、`relatedExpandLabel`、`timelineExpandLabel`，由 `related.test.ts` 覆盖。
- **测试锚点**：页签 `role="tab"`（id `alert-tab-content|timeline|related|triage|detail`）、`data-testid="alert-drawer-scroll"`、`alert-flow-rail`/`alert-flow-src-ip`/`alert-flow-src-port`/`alert-flow-src-meta`/`alert-flow-dst-ip`/`alert-flow-dst-port`/`alert-flow-dst-asset`/`alert-flow-dst-location`/`alert-flow-event-badge`/`alert-flow-kind-sub`/`alert-flow-summary`（`data-state="ready"|"no-stats"|"no-flow"`，加载中另有 `alert-flow-loading`）/`alert-flow-provenance`/`alert-flow-ratio`、`alert-payload-section`/`alert-payload-meter`/`alert-payload-text`/`alert-payload-hex`、`alert-response-section`、`alert-timeline-list`/`alert-timeline-entry`（`data-kind`/`data-current`）/`alert-timeline-counts`/`alert-timeline-mini`/`alert-timeline-time`/`alert-timeline-body`、`alert-related-section`/`related-summary`/`related-summary-note`/`related-count-*`/`related-group-*`/`related-sig-dist-*`、`alert-triage-section`/`alert-triage-current`、`alert-basic-section`/`alert-geo-section`/`alert-extended-section`/`alert-raw-section`/`alert-raw-data-section` 等；旧「扩展信息与原始告警记录」折叠 summary 已移除，`原始数据` 默认收起。
- **可访问性与焦点**：`web/src/lib/ui/dialog.ts` 的 `modalFocus` action 负责抽屉模态焦点：打开后聚焦标题（不落在处置按钮上避免误触），Tab/Shift+Tab 在面板内可聚焦元素间循环（modal 专用选择器包含原生 `<summary>`，共享 `FOCUSABLE_SELECTOR` 保持原样供 `dialogFocus` 使用；排除关闭细节内隐藏项、嵌套 closed `<details>` 内容与禁用/无尺寸元素）。`Escape` 在 `window` 捕获阶段先检查焦点/事件目标是否位于打开的 InfoHint（`[data-info-hint-root]` 内且触发器 `aria-expanded="true"`）：是则不 `preventDefault`/`stopPropagation`、不关闭抽屉，交由 InfoHint 关闭浮层并归还触发器焦点；否则 `preventDefault` + `stopPropagation` 调 `onClose`，页面级快捷键不会二次关闭。抽屉打开时页面级快捷键全部屏蔽，只保留 `Esc` 关闭抽屉。关闭或销毁时焦点归还最初打开抽屉的触发元素/原始告警行（`/alerts` 页面记住触发元素、原始 `alert_id` 与原组键；关联行切换重挂载后最终关闭仍回到最初位置，直接关闭由 `modalFocus` 与页面同时归还同一行）；原始告警行已因刷新、处置或筛选消失时回退到原组行（按 `data-group-key` 查找 `alert-group-row`），该组也不在时回退到当前列表首组行，最后回退到页面标题 `[data-testid="alerts-heading"]`（或 `main h1[tabindex="-1"]`），不再停留 `<body>`。状态操作、备注与快捷键行为不变，`p[role="status"]` 仍保持唯一且不出现「已已确认」类重复文案。
- **主题、响应式与动效**：全部使用语义 token（不写死颜色）；除攻击流向轨的功能性描线/脉冲例外（`prefers-reduced-motion: reduce` 下静态箭头）外，动效仅 `transition-colors duration-150` 并尊重 `prefers-reduced-motion`；头部与摘要带在 1440/720/320 均无横向溢出，320 下头部元信息正常换行、摘要四格与操作按钮不挤压溢出。
- **已知限制**：抽屉内关联列表仅展示 `/related` 返回的四组（每组上限 200 条，无游标分页）；同一告警跨组重复出现时仍会在各分组内分别列出，仅在摘要与计数行做去重说明。

### 5.3 `/dashboard`（`routes/dashboard/+page.svelte` 与总览/筛选组件）

2026-12-20 改写为登录后第一眼的「总览」：标题 `h1`「总览」+ 副标「被动监听态势」，`<title>总览 · Sentinel</title>`；原筛选面板 `DashboardFilterBar.svelte` 已删除，原统计驾驶舱内容保留在「筛选视图」中。设计推演见 `web/DESIGN_OVERVIEW.md`。

- **页头（`OverviewHeader`）**：北京时间窗口范围（`formatOverviewRange`）与数据时间分布条（`OverviewTimeline.svelte` + `lib/overview/timeline.ts`）：`viewBox="0 0 1000 40"` 三层布局，上层 y 0..22 告警堆叠小柱（按 `severity_counts` sev1..4 从下到上，颜色 `--color-sev1-signal`…`--color-sev4-signal`；`alertTotal = max(count, sum(severity_counts))`，`count < sum` 时以 sum 为总数，`count > sum` 的差额作为中性色 `--color-ink-4` 的「其他级别」段 `data-severity="other"` 堆在最上层，各段高度之和等于柱高，全未知桶也可见并参与窗口最大值缩放；高度按桶 `alertTotal` 相对窗口最大 `alertTotal` 缩放，最大 22px、非零最小 2px），中层 y 24..30 流量细柱（独立低位带，`--color-signal-cyan`，高度按桶流记录相对窗口最大流记录缩放，最大 6px、非零最小 1px；bytes 只在 tooltip 与窗口汇总给出），下层 y 32..40 刻度轴。桶按真实时间区间裁剪到窗口比例（首尾部分桶较窄，覆盖整个窗口）；同网格重复告警/流量点累加、乱序输入排序、窗口外点过滤、6 位微秒 RFC3339 可解析；防御上限 `TIMELINE_MAX_BUCKETS=60`/`TIMELINE_MAX_TICKS=400`，超限时桶返回空（显示空基线与「当前视图暂无时间分布数据」汇总）、刻度返回空数组并回退原相对刻度，正常预设最多 25 桶/61 刻度不会触发；有 `from`/`to` 时按 epoch 网格生成对齐刻度（1h 1 分钟细/5 分钟主、24h 30 分钟/1 小时、7d 6 小时/24 小时，包含窗口左右端点，7d UTC 日桶边界显示为北京时间 08:00），无窗口回退原相对刻度。根节点不再 `aria-hidden`（`role="group" aria-label="时间分布"`），SVG `aria-hidden`，每桶为透明可聚焦 button（完整中文 `aria-label` 含北京时间范围、告警总数与四级别、流记录/字节，存在未知时追加「其他级别 N」）并有 sr-only 窗口级汇总（前缀「时间分布（北京时间）：」）；hover 进入显示 tooltip、纯 hover 移出关闭；click 聚焦桶按钮，焦点仍在按钮上时 mouseleave 不关闭，blur 或 Escape 关闭；键盘 Tab 聚焦显示、blur/Escape 关闭；tooltip 相对根节点定位在左右端时间行下方（不遮挡端点），内层 `w-[min(18rem,100%)]`，left 用 CSS `clamp(0%, calc(center% - 9rem), calc(100% - 18rem))` 限制容器内，`role="tooltip"`、`id="overview-timeline-tooltip"`，激活桶设置 `aria-describedby`，`pointer-events-none`、`print:hidden`，focus-visible 轮廓、激活桶淡色高亮、`motion-reduce:transition-none`、打印回落浅色 token。无数据或全零时柱高为 0，仅保留两条平基线、刻度轴与窗口端点时间（全零但存在桶仍可聚焦查看 0 值，无桶/超限无按钮）。总览模式传当前 overview 的 `alerts.trend`/`traffic.trend`/`from`/`to`/`bucket_seconds`，筛选视图传 null（显示刻度与平基线，不混入旧总览数据），显式自定义 `from/to` 的筛选视图仍隐藏整条时间轴与窗口分段；不新增网络请求或依赖。状态 LED 组（采集状态、事件延迟、最新事件时间、入库队列，来自 `/api/v1/sensor`，采集正常/异常由 `interface_up` 与 `event.capture.eve_connected` 推导）；右侧窗口分段「1 小时 / 24 小时 / 7 天」（URL 参数 `window=1h|24h|7d`，默认 `24h` 省略不写）、「刷新」、「自动 60s」开关（`aria-pressed`；60s 定时仅在标签页可见且无在途请求时触发，`lib/overview/requests.ts`）。手动刷新、切换窗口、切换视图或筛选都会重置 60s 倒计时（`autoRefreshResetKey`：viewMode/preset/filterKey/manualNonce），不会在操作后立刻再触发自动刷新。
- **总览模式（无告警筛选参数）**：一次 `GET /api/v1/overview?window=…` 取回 `window`、`alerts`、`traffic`、`events`，并行请求现有 `/api/v1/rules` 与 `/api/v1/sensor`；切换窗口时清空旧窗口数据（转骨架/错误，不会把旧窗口数据配新预设），同窗口手动刷新失败才保留上次数据并显示内联错误条。模块：
  1. KPI 四联（`OverviewKpi`）：待处理告警、总告警、高危告警、处置进度（4 状态分段条 + 处置率；`triage_truncated=true` 显示 5000 条截断提示）；**保留网格类名链** `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4` 与 4 个直接子卡；空态显示 0 与「窗口内无告警」。
  2. 告警趋势（`OverviewTrend`）：ECharts 堆叠柱严重级别 1–4，桶宽 1h=300s、24h=3600s、7d=86400s（桶按 epoch 对齐，首桶标签取 `window.from`；页头时间分布条使用同一 `alerts.trend` 网格）；空态虚线框「窗口内没有告警，监听运行中」；若某桶 `count` 大于严重级别 1–4 之和（存在未知级别），图下加小注「部分告警的严重级别不在常规范围内，仅计入总数，未显示在堆叠柱中。」（此说明仅针对告警趋势图，未知级别在趋势图中**不**单独堆叠；页头时间分布条另将差额堆为「其他级别」中性段，见上条）。
  3. 告警级别分布 + 处置状态（`OverviewSeverity`）：DOM 四行 LED/数量/占比/细条 + 处置四段条；`severityDistributionRows` 在 1–4 之外按 `total - sev1..4 之和` 追加一行「未知」（占比按 `total`，使用 `bg-ink-4`），保证占比与 KPI 总数对得上；空窗口只显示四行 0。
  4. 攻击关系 Sankey（复用 `DashboardSankey`，标题「攻击关系」）：来源 → 事件类型 → 目标 → 资产组，图表节点点击写筛选；关系上限 500 条，每列按流量最多 8 个真实节点 + 1 个「其他（合并）」节点（每列 ≤9、四列 ≤36），合并节点不可点击/不可筛选；卡片内另为 `asset_group` 节点渲染可聚焦的 DOM 下钻按钮（`role="group" aria-label="按资产组下钻"`，排除合成未分组节点 `group:__ungrouped__`（`isUngroupedSankeyNode`）与四个合成合并节点精确 id `src:__other__`/`type:__other__`/`target:__other__`/`group:__other__`（`isOtherSankeyNode`），真实资产组同名「未分组」或以 `:__other__` 结尾的真实组名仍可下钻），键盘可写 `asset_group`；事件类型/来源/目标通过对应排行榜 DOM 按钮下钻，Sankey 图本体仍为鼠标点击。
  5. 事件类型分布（`OverviewEventTypes`）：Top 10（含占比条）点击写 `event_type`。
  6. 高频规则签名（`OverviewSignatures`）：Top 10，级别点、中文/英文规则签名（`signature_zh` 回退原文），点击按规则编号筛选。
  7. Top 威胁来源（`OverviewSources`）：点击写 `src_ip`。
  8. Top 受害目标（`OverviewTargets`）：点击写 `dst_ip` + `dst_port`。
  9. 流量与协议（`OverviewTraffic`）：流记录数、字节、数据包数 + 后端返回的全部协议分组（最多 12 条，`overviewProtocolRows` 不再截断为 6），标题按实际条数动态显示「Top N 协议」；流记录为 0 显示「未采集到流量记录」，有流记录无协议显示「暂无协议明细」；提示流记录保留 14 天。页头时间分布的流量层与汇总同口径，来自接口新增的 `traffic.trend`（每点 `{ bucket, flows, bytes }`），同网格重复点累加、窗口外点忽略，totals 由同一批按桶聚合的原始桶行求和，`packets` 只进汇总；协议色板沿用 10 色循环，第 11/12 条会复用第 1/2 条颜色（文本与计数仍可区分，限制见 `docs/KNOWN_ISSUES.md` §4.6）。
  10. 应用层信号（`OverviewAppEvents`）：DNS/TLS/HTTP 计数与各 Top 3 域名/SNI/Host（dns/tls/http 保留 90 天）；`count=0` 显示「未采集到记录」，`count>0` 但 `top` 为空分别显示「暂无有效域名」「暂无有效 SNI」「暂无有效 Host」。
  11. Top 目的端口（`OverviewPorts`）：Top 10 横条，点击写 `dst_port`。
  12. 最近告警（`OverviewRecentHigh`）：窗口内所有级别，最多 10 条，北京时间、严重级别徽标、规则签名、源→目标:端口、事件类型、状态；点击跳 `/alerts?…&alert_id=` 打开详情抽屉（无 `alert_id` 时跳告警页）。
  13. 规则与规则源（`OverviewRules`）：来自 `/api/v1/rules`，独立错误/重试。
  14. 传感器与采集健康（`OverviewSensorHealth`）：来自 `/api/v1/sensor`，接口状态、捕获 pps、内核丢包、事件延迟、入库队列、最新事件时间、磁盘/存储、传感器身份；不展示接口没有的 CPU/内存/带宽，也不画 sparkline（接口无历史序列）。
- **数据口径与窗口**：`overview` 端点只接受 `window` 查询参数，严格枚举 `1h`/`24h`/`7d`（精确匹配、不 trim、区分大小写（不做大小写折叠）；省略默认 `24h`；非法值或重复 `window` 返回 400 `invalid_argument` `field=window`；`from/to` 与筛选参数等未知参数被忽略），一次请求内 `alerts`/`traffic`/`events` 三组 `tokio::join!` 并发，共用 `storage.clickhouse.operation_timeout_ms` 预算（超时/不可达统一 503 `clickhouse is unavailable`）；同一 preset 的并发 miss 共享一次 in-flight 装载，所有等待者收到同一结果（成功、错误或空结果都会共享一次）；装载结束即清除 in-flight，错误/空结果不持久缓存，下一次请求可重试；只有非空成功结果从装载完成时刻起缓存 30s。每个请求的 `query_timeout` 覆盖等待加加载全过程；发起请求被取消或超时时，守卫立即清除 in-flight 并以固定 503 `clickhouse is unavailable` 唤醒等待者（不挂起、不缓存）；不同 preset 的槽位独立、互不阻塞、互不驱逐。共享错误仍映射：503 固定文案，其它 500 `internal server error`（500 路径等待请求可能各自记录一次日志）。趋势桶名义数量 1h=12、24h=24、7d=7，因按 epoch 对齐可能为 13/25/8（与 `/api/v1/dashboard` 同口径）；`alerts.trend` 与 `traffic.trend` 共用同一网格、零填充、最旧桶在前，首桶标签为 `window.from`；`bucket` 为 UTC RFC3339 微秒，界面按北京时间显示。flows 总量查询已替换为一条按桶聚合查询（返回 flows/bytes/packets 原始桶行，totals 从原始行求和，`packets` 不进 `trend`），协议分布查询不变，flows 扫描仍为 2 次；`MAX_TREND_BUCKETS=366`，1h/24h/7d 最多 13/25/8 个桶，均远小于 366。前端自动刷新 60s。告警按 180 天保留、flows 14 天、dns/tls/http 90 天、sensor_stats 7 天；窗口超过保留期时对应数据不可查。总览没有环比列。
- **空态与错误态**：0 条告警保留页头状态与监听 LED；趋势空网格文案；级别/处置暗显；Sankey 占位与说明；各 Top 列表「暂无…」；流量/应用层见上；规则/传感器显示真实状态（「尚未加载规则」「暂无传感器状态」）。总览加载失败显示错误条 + 重试；切换窗口失败清空旧数据进入错误/骨架；同窗口刷新失败保留上次数据并显示内联错误条；加载中保留 KPI 骨架与分区骨架。
- **筛选视图与 URL 兼容**：URL 带任一告警筛选参数（15 个 `q/from/to/sensor_id/signature_id/severity/event_type/asset/asset_name/src_ip/dst_ip/dst_port/proto/asset_group/status`，或非法筛选值）即进入筛选视图：`proto` 与既有参数共用 `AlertFilters`/`alerts/filters.ts` 校验（区分大小写、非空且 ≤64 UTF-8 字节），`/dashboard`、`/alerts/timeseries` 与 `/api/v1/alerts` 同样接受该参数，使用 `src/lib/overview/filters.ts` 的 chips 展示「协议」；调用 `GET /api/v1/dashboard`（旧契约不变、忽略 `status`），显示 `OverviewFilterBar`（标题「筛选视图」、中文 chips 可单个移除，「重置筛选」、「在告警页查看当前筛选」；无筛选输入控件；`status=untriaged` chip 显示「未处置」）。
  - **筛选视图窗口语义**：URL 无显式 `from/to` 时，按当前 `window` 预设从同一时刻起算换算为 RFC3339 `[from, to]` 发给 `/api/v1/dashboard`（`windowPresetRange`/`buildDashboardWindowQuery`，24h 也显式下发）；在筛选视图内切换窗口会重新请求 `/api/v1/dashboard`（重载 key 含 preset 与规范化筛选，含显式 `from/to`）。URL 显式带 `from/to`（任一）时以显式范围为请求窗口，页头隐藏窗口分段并显示「自定义时间范围」徽标（同时不显示时间轴）；移除「时间范围」chip 后回到预设窗口。使用预设窗口的筛选视图仍显示时间分布条，但 `timeline` 传 null，只显示刻度轴与平基线，不混入总览数据（读屏汇总为「当前视图暂无时间分布数据」）。
  - 筛选视图只渲染可筛选的告警模块（`DashboardWorkbench` KPI、Sankey、趋势、事件类型环图/表、Top 10 来源/目标、最近事件）与规则/传感器；流量、应用层、Top 目的端口、最近告警仅在总览显示，并显示一行说明「清除筛选后回到总览」。
  - 非法参数保留「筛选条件无效」错误态与「清除筛选并重试」。旧 `/dashboard?筛选参数` 分享链接、前进后退与 `window` 默认 24h 兼容。
  - 切换窗口/筛选/视图或校验失败时清空旧 `dashboard` 数据（转错误/骨架，不会保留旧窗口数据配新预设）；仅同 key 的刷新失败保留旧数据并提示。自动刷新倒计时同样在切换窗口/筛选/手动刷新后重置。
- **点击下钻**：总览点击事件类型（图例/表/事件类型节点）、签名、来源、目标、目的端口、Sankey 节点或「按资产组下钻」按钮 → 写对应筛选参数并保留当前 `window`，进入筛选视图；从筛选视图点最近事件仍跳 `/alerts?...&alert_id=`。
- **视觉与媒体**：面板使用 `.ov-panel`（`border-line bg-surface` + 右上/左下 8px L 形角标，纯装饰）；**不写死深色块**，颜色全部来自语义 token——默认深色主题呈现方向 A 甲板（`canvas #071019`/`surface #0b1723`/`line #1c3142`/`signal #3bf0b0`），浅色主题呈现方向 B 仪器台；发光只用于 6px 状态 LED、级别点/徽标、细进度线与 ≤12% 填充；无大面积发光/扫描线/循环动画。ECharts/DOM 调色板取 `chartPalette($chartThemeStore)`，主题切换或进入打印媒体（`resolveChartTheme` 强制浅色）即重绘；`prefers-reduced-motion: reduce` 由 `applyMotionPreference` 强制 `animation: false`。
- **保留/移除**：KPI 网格类名链与 4 直接子卡保留；Sankey、事件类型、趋势、排名、最近事件的点击写 URL 与 `alert_id` 深链保留；`DashboardFilterBar.svelte` 已删除，不再保留；筛选视图的「重置筛选」「在告警页查看当前筛选」保留。

### 5.4 `/flows`（`routes/flows/+page.svelte`）

保留：页头、筛选区、表格/移动卡片、加载更多、错误状态、时间与端点 mono、URL 同步。

- 外层筛选 `.panel-sunken` 改方角，输入 `.input` 方角，按钮方角；错误横幅改方角 1px 边框 + 左 3px danger 条。
- 表格 `.panel` 方角；表头 32px `bg-sunken`；行 hover 用 `hover:bg-row-hover`，选中 `bg-primary-tint` + 2px primary 内嵌左条；IP/端口/流 ID/时间/协议 `.num` 或 mono；协议 chip 方角；无 `rounded-sm/md/full`。
- 分页/加载更多仍为次按钮方角；空态占位改方角虚线框或纯文本，不加阴影。
- 页面无暗色终端块；原始流数据仍按现有详情/展示方式，不新增深色代码块。

### 5.5 `/events`（`routes/events/+page.svelte`）

保留：DNS/TLS/HTTP 事件类型标签页、筛选区、表格/移动卡片、空态/错误、分页，以及现有 `role="tablist"`/`role="tab"`/`aria-selected` 与标签文案。实际实现没有 `role="tabpanel"`/`aria-controls`，作为已知缺口记录（见 §8.1），不改动现有 tab 角色与文案。

- 事件类型 tab 使用 `.tab`/`.tab-active`：当前项蓝字 `text-link` + 2px 蓝底线；非当前 `text-ink-3` hover `text-ink`；标签栏底 1px `line`；不要用胶囊 segmented。
- 筛选面板方角 `.panel-sunken`，所有输入与按钮方角；域名字段可 mono。
- 表格表头 32px `bg-sunken`、行分隔 1px、行 hover 用 `hover:bg-row-hover`、选中行 `bg-primary-tint` + 2px primary 内嵌左条；DNS 域名、TLS 指纹/SNI、HTTP host/URL 等机器值用 mono 并在窄屏 `break-all`，避免 720px 横向溢出；协议/类型 chip 方角。
- 页面无暗色终端块。

### 5.6 `/rules`（`routes/rules/+page.svelte` + 3 个 rules 组件）

保留：3 个标签页（**第一个 tab 保持「概览与更新」不改名**，另有「有效性」「版本历史」）、`role="tablist"`/`role="tab"`/`role="tabpanel"`、概览 4 卡、操作区与只读原因、更新/回滚按钮及两步确认、`role="alertdialog"` 回滚确认、RuleSourcesPanel 的只读源列表（功能化中文名、说明与 `/about` 许可入口）展示、RuleEffectivenessPanel 筛选/迷你趋势柱、RuleVersionsPanel diff 与状态，以及全部接口逻辑与轮询。

- 页头/分节标题按全站层级；3 个 tab 改蓝字 + 2px 蓝底线（当前项），未选灰字。
- 概览 4 卡：`.panel` 方角，去掉 `rounded-md`，指标数字 mono；状态 badge 用 ok/warn/danger tint 方角。
- 操作区：保留「仅检查（check=true，只读计算差异）」与「强制更新（force=true，跳过最小规则比例检查）」两个 checkbox 选项（不是独立按钮）；更新按钮仍为方角主操作绿（文案随选项变为 `更新规则/仅检查规则/强制更新规则`）；「回滚到上一版本…」保留 `btn-danger` 危险语义（不得写成白底次按钮），两步确认的回滚确认对话框方角 + `shadow-dialog` + overlay，确认按钮用实心 `bg-danger text-on-primary hover:bg-danger-hover`；保留 alertdialog 语义与焦点行为。
- **RuleSourcesPanel**：按实际实现只是只读规则源状态展示（无表单/访问密钥、无具名 `role="list"` 规则源列表）；`section.panel` 方角，表头 32px `bg-sunken`；源名以功能化中文名展示并附简短中文说明（`text-[11px] leading-snug text-ink-3 break-words`，未知源不显示），源类型按 `format` 映射为中文标签（检测规则/规则归档/CSV 威胁列表/IP / CIDR 列表），并链接到 `/about` 许可与署名入口；不再展示上游 URL 与品牌许可长摘要。状态 badge 方角，保留源列表展示与现有文本/data-testid，不改 grid 列模板；注意与另一会话并行改规则源时先 rebase，只重放样式。
- **访问密钥（Auth-Key）实际归属**：`role="list"` 名「规则源列表」、访问密钥输入（`type=password`、`autocomplete="new-password"`、`aria-label`、`aria-describedby`、错误提示与清除勾选；配置字段 `auth_key`）位于 `web/src/lib/components/settings/SettingsForm.svelte:440-545`（输入与错误提示 440-515，清除勾选 518-545；规则源以功能化中文名/说明及源类型只读展示、不展示上游 URL 与许可摘要，访问密钥为空值不回显而不是回显掩码 value），E2E 见 `web/e2e/flows.ts:60-74`；草图在 `group-rules`（设置-规则调度分组）展示；保留要求见 5.9 的 SettingsForm，不要误写进 RuleSourcesPanel。
- **RuleEffectivenessPanel**：筛选分段按钮/输入方角；verdict badge 方角，保留 `verdictMeta().className` 中含 `ink` 的语义类（例如 `text-ink`/`text-ink-3`，不要改成仅颜色类导致单测失配）；迷你趋势柱改方角（去掉圆角），柱色使用 `chart-1`/`chart-trend`（`#2E7D5B`），轴/标签 mono，悬停信息保持可读；面板 `.panel` 方角。
- 有效性来源筛选与搜索：来源筛选输入框支持中文显示名或原始标识（`sourceKeyFromDisplayName` 把中文名映射回后端源 key，未知值按原文精确匹配）；搜索 `q` 同样接受规则源中文显示名或原始标识，界面来源列继续以功能化中文名展示。
- **RuleVersionsPanel**：版本列表/详情用 1px 分隔、状态 badge 方角；diff 的 +/- 行保持浅色 tint（新增 `ok-bg`、删除 `danger-bg`、note `warn-bg`、header `sunken` 粗体，未变/上下文行白底正常字），版本原始规则文本/diff 若当前/后续有接口，放在 `.term-block` 中（可选，不强制新增数据接口）；无原始文本时保持浅色 diff 卡片。

### 5.7 `/assets`（`routes/assets/+page.svelte` + 3 个 assets 组件）

保留：资产列表 `article` + `h2` 卡片结构、搜索/分页（如已有）、资产画像、网段列表/增删、新增/编辑表单、删除资产确认 `role="alertdialog"`、只读/管理员权限与所有模型校验错误映射。

- 资产 `article` 改 `.panel` 方角，`h2` 14px semibold `text-ink`，卡片间 1px 或 8px 间距；去掉所有 `rounded-md/sm`；资产关键级别由 `criticalityMeta()` 统一为薄边方角 `sevN-bg/line/ink` badge（不再实心 `bg-sev1 text-on-primary`），IP/CIDR/ID 用 mono。
- `AssetForm` / `AssetNetworks`：输入、标签、网段 chip 全部方角；表单分组用 1px 细线分割，不再嵌套圆角盒；`AssetNetworks` 的网段移除使用行内「确认移除？」+「确认」/「取消」按钮组（不是 dialog/alertdialog），保持方角按钮与错误文案；只有删除资产使用 `role="alertdialog"` 的方角 `.dialog-panel` + `shadow-dialog`，删除资产确认按钮 `hover:bg-danger-hover`。
- `AssetProfilePanel`：按真实实现是「无 32px 表头」的指标块/列表/分节结构：顶部 4 个 `panel-sunken` 指标块（告警总数、作为源、作为目标、高危；数值 15px mono，高危用 `sev1` ink），随后按严重级别（级别 badge + 方角占比条）、按事件类型、Top 签名/端口/目标列表，以及流量/DNS/TLS/HTTP 事件小卡；全部改方角、1px 分隔、badge 走统一薄边规则，不硬造表格头；无暗色终端块。
- **被动发现标签页与主机画像抽屉**（`PassiveDiscoveryPanel.svelte`、`HostProfileDrawer.svelte`）：
  - 顶层「手工资产 / 被动发现」与「被动发现类型」均为 WAI-ARIA 横向 tablist：复用既有 `.tab`/`.tab-active` 方角样式与 2px 选中信号条，roving `tabindex`（仅当前项 `0`）、`ArrowLeft`/`ArrowRight`/`Home`/`End` 切换并把焦点移到新标签；`aria-controls`/`aria-labelledby` 成对关联面板。
  - 列表沿用方角 `.panel` 搜索/控制条与 `panel-sunken` 卡片（无圆角、无阴影、无硬编码色，全部语义 token）；搜索框/时间窗/每页数量为 `.input`，错误/截断提示用 3px 左语义条与 `text-[11px] text-ink-3` 常显文字（不藏进 InfoHint）。长域名、URL、证书指纹、主题/颁发者、IPv6 地址使用 `break-all`/`break-words` 与 `.num`，320/700 与 720/900 视口无页面级横向滚动，卡片网格在窄屏降为单列/两列换行。
  - 中性徽标：内网/外部、手工关联「已手工录入：<名称>」、服务角色「外联/监听」、规则来源中文功能名（未知归「其他规则」）均用 1px 薄边方角 badge，不出现上游品牌或原始规则来源 key；原始观测字段（域名/URL/证书主题等）按数据原样显示，不套用签名脱敏。
  - 主机画像抽屉复用告警抽屉视觉语言：唯一 `--shadow-drawer`、左侧 1px `line`、3px 顶部 `bg-primary` 信号带、`max-w-[min(96vw,760px)]`、分节 1px 细线；头部标题 `h2` 15px semibold（`data-drawer-title`、`tabindex="-1"`）配合 `modalFocus`（打开聚焦标题、Tab 循环、Esc/关闭归还焦点），遮罩点击关闭；关闭仅从 URL 移除 `host`，保留其余被动筛选与 `hash`。
  - 截断提示放在对应区块标题下方或列表底部（服务列表底部），文案格式统一「仅显示前 N 条/最近 N 条，结果已截断」与 triage「处置状态统计基于最近 5000 条告警，更早记录已省略」；窗口与保留期说明固定在画像底部分节，不遮挡数据。
  - 颜色只用语义 token：严重级别占比条用 `bg-sev{1..4}-signal`，状态圆点用既有 triage token；深浅主题与打印回落沿用全局规则，不新增大面积发光/渐变/动效。

### 5.8 `/sensor`（`routes/sensor/+page.svelte` + `SensorStat.svelte`）

保留：总体健康 badge、各分组（采集、事件采集与存储管线、待写入缓存、存储/抓包、模式/预算/目录占用等）、传感器身份、`GET /api/v1/sensor` 实际字段展示、刷新与 3/5/10 秒轮询、`pcap=null` 空态、异常结构提示、警告信息与所有文案；不再显示原始 JSON 折叠区，异常结构只显示结构异常提示文字。

- `SensorStat` 卡片方角，标签 11–12px `text-ink-3`，数值固定 15px/20 semibold mono（密集网格统一字号；只有页面级独立读数才用大字号），单位小字；同组卡片用统一 1px 边线和 2px/4px 间距，不圆角。
- 队列/占用/待写入缓存进度条全部改方角，轨道 `bg-line`，填充用主色绿或 warn/danger 语义色；比例说明与阈值文本保留。
- 警告/错误提示保留左 3px 语义条，方角；累计计数器告警着色保留语义色但正文尽量 ink/语义 ink，满足对比度。
- `/sensor` 不再显示原始 JSON 折叠区（正常/异常响应均不展示）；`formatSensorJson` 已删除，异常结构只显示结构异常提示文字。

### 5.9 `/settings`（`routes/settings/+page.svelte` + 10 个 settings 组件，含 `NtpPanel`）

保留：非管理员拒绝视图（「仅管理员可访问配置管理」、角色说明、返回 `/alerts` 链接）、**6 个顶层 tab**（配置编辑 / 时间同步 / 导入导出 / 用户 / 审计日志 / API 令牌）及 `role="tab"`、配置编辑摘要卡（drift「生成文件状态」与「需要重启才能生效」）、drift 警告与一键「重新生成配置文件」（`regenerate=true`，整份替换入队，确认后替换暂存字段）、`SettingsForm` 的 7 个分组 tab 与 `role="tab"`、底部状态/重置条（`重置更改` / `放弃更改并加载最新配置`）、所有用户/令牌/导入/重新生成的 `role="alertdialog"` 确认框、审计筛选占位符「例如 保存配置」、审计动作/对象/结果与详情中文可读（未知详情字段显示「其他信息」，`match_type`/`weekdays`/`reason` 中文化并清洗内部原因）、用户角色纯中文显示、权限/匿名限制说明、用户面板错误中文 fallback（不回显后端英文详情或原始异常）、所有字段标签与错误映射。保存成功提示在顶栏保存面板/队列项显示，设置页摘要卡显示 drift 与待重启项；热生效键/待重启键与生成文件哈希（`applied_runtime`/`needs_restart`/`files`）在 apply/import 接口响应中返回；审计日志仅记录操作与结果，不记录这些明细；已删除「应用与版本」tab、`SettingsVersionsPanel`（版本历史/详情/回滚）、`SettingsApplyResultPanel` 与无调用方的 `SettingsDiff`，页面不展示应用结果列表、生成文件列表或 diff 面板；用户可见中文不含配置版本历史/草稿/差异/配置回滚入口与措辞（规则版本字段与历史审计翻译除外；表单内部 `draft` 变量名可保留）。

新交互契约（统一暂存）：配置与 NTP 字段编辑即时进入仅浏览器内存队列（`settings:config` 一个合并项；NTP 通过 `contributions.ntp` 并入，SavePanel 显示「保存设置更改（N 项）」）；顶栏「保存」触发阶段管线（校验→业务写入→配置→重启→配置后动作→规则任务→一次性凭据→完成），配置阶段 `PATCH` 后自动 apply、按需自动重启一次并等待健康恢复；危险操作（服务重启/重载、NTP 显式下发/重新同步、导入、重新生成/drift 修复）确认在入队时，保存不再二次确认；导入/重新生成与 drift 修复作为整份替换项入队，与字段暂存互斥，确认后替换（`replace-conflict-dialog`）；导入 secrets 支持中文别名模板带入与还原，密钥只留内存；`data-anchor` 提供定位目标（`settings-drift`、`service-control-panel`、`syslog-test-panel`，NTP 用表单字段 testid），队列项「定位」跨路由返回设置页并切到对应标签页/字段/锚点；保存/重启检查中锁定各面板控件与标签切换；未迁移的用户/令牌/审计保持即时写。NtpPanel 独立“时间同步”标签页（状态卡、刷新、`ntp_push`/`ntp_resync` 入队动作、显式下发使用当前生效配置）。

- 页头/汇总卡：摘要卡方角 `.panel`，数值 mono，状态 badge 方角；drift 警告保留左 3px 条和浅色语义底，方角；保存/导入等按钮方角主/次/危险。
- 6 个顶层 tab（配置编辑 / 时间同步 / 导入导出 / 用户 / 审计日志 / API 令牌）：`.tab` 当前项蓝字 + 2px 蓝底线；tab 栏 1px 底线；移动端使用 `flex-wrap` 换行且不得横向溢出（保持 720px `scrollWidth <= innerWidth + 1`）；不使用 `overflow-x-auto` 裁切 `.tab` 的 2px 焦点环。
- **SettingsForm**：分组 tab 同样蓝线/方角；表单字段使用共享 `.input`/`.input-sm`/`.input-area`/`.check-row`/`.checkbox`/`.radio`/`.field-label` 类（不重复内联 label 字重/颜色或紧凑 select hack）；`field.kind === 'boolean'` 字段外层 `.field-label` 在上（同普通字段 12px/medium）、下方 `<label class="check-row check-row-field mt-1 ...">`（`.check-row-field` 为 `h-8 min-h-8 items-center py-0`，与 `.input` 同高 32px/同边框/同背景，checkbox 不再 `mt-0.5`，带状态文本 `已启用`/`未启用`），help/error 在控件下方，外层 `data-testid` 保留；密码三态 radio 与规则源清除勾选等其余 `.check-row` 容器保持原结构（错误态容器叠加 `border-danger`、禁用行 60% 透明且不可交互，与 `.input` 对齐），分组容器用 1px 边线/分隔，不再用多个圆角边框盒；bootstrap 只读列表方角；底部 sticky 条保留状态文案/重置（`重置更改` / `放弃更改并加载最新配置`）/disabled/脏状态逻辑；整份替换冲突用 `replace-conflict-dialog` 确认替换；字段定位支持打开对应分组/输入并聚焦。规则源区块（`SettingsForm.svelte:440-545`；访问密钥输入与错误 440-515，清除勾选 518-545）保留 `role="list"` 名「规则源列表」、访问密钥输入 `type="password"`、`autocomplete="new-password"`、`aria-label`（`规则源 <功能名> 访问密钥`，清除勾选为 `清除规则源 <功能名> 的访问密钥`）、`aria-describedby` 与错误提示；规则源启停只读，以功能化中文名与说明展示并链接 `/about` 许可入口（不展示上游 URL 与许可摘要）；访问密钥保持 write-only/不回显（空值不回显、不是掩码 value；已保存值不显示、留空不变、填写覆盖、勾选清除），不把该表单写进 RuleSourcesPanel；草图在 `group-rules`（设置-规则调度分组）展示；与另一会话并行改规则源时先 rebase 本文件。设置 DOM 属性安全化：移除 `data-config-key`/`data-rule-source` 等原始配置键/源属性，字段帮助与错误 `id` 使用索引化 `field-<index>-*`，`data-testid` 以 `setting-` 为前缀并经功能化前缀映射（如 `storage_clickhouse_*`→`storage-db-*`、`ingest_eve_*`→`ingest-event-*`、`capture_ring_dir`→`capture-cache-dir`、`pcap_ring_*`→`pcap-cache-*`、`geoip_*`→`geo-*`，其余字段转连字符），DOM 属性不再暴露原始配置键或上游开源名。
- **SettingsDiff / 差异展示（已删除）**：`SettingsDiff.svelte` 已随 settings-simple 删除，设置页不展示草稿/版本差异面板；`settings/diff.ts` 仅保留导入导出清洗等纯函数。导入/导出预览默认展示清洗后内容（上游地址显示「上游地址见关于与许可」），导出复制/下载保留原始上游地址（仅密钥脱敏）的既有语义不变；导出响应不再含 `version` 字段，导出文件名不带版本号。
- **SettingsTransferPanel**：导出 TOML 展示 `<pre>` 和导入 TOML `<textarea>` 改 `.term-block` / 终端输入风格（深色底 `term-bg`、浅字 `term-ink`、1px `term-line`、mono、方角；聚焦时边框 `focus:border-term-accent`，`focus-visible` 外框用 `outline-primary` 保证浅色画布上的可见焦点）；下载/复制/导入按钮和确认 alertdialog 仍浅色方角，确认按钮 `hover:bg-danger-hover`。导入 secrets 行输入统一 `.input-area num`（多行文本域/密钥覆盖），中文别名模板由 `secretsTemplateDisplay` 生成、`resolveSecretAliases` 提交前还原；导出/复制/下载仍是只读即时操作，导入确认后作为整份替换入队并替换暂存字段；状态/错误提示仍浅色，不放进深色块。不要把其他表单改成暗色。
- **用户 / 审计 / 令牌 / syslog 面板**：按实际结构改，不要泛称「全部 32px 表头」。`SettingsAuditPanel` 有 32px `bg-sunken` 网格表头与窄屏卡片降级；用户列表、令牌列表是 1px 分隔列表/方角卡片与 `<dl>` 字段，无 32px 表头（`SettingsApplyResultPanel` 已随 settings-simple 删除，页面不展示热生效键/生成文件列表或 diff 面板，相关详情在 apply/import 接口响应中返回，审计日志仅记录操作与结果、不记录这些明细）；导入/导出脱敏配置 TOML 预览用 `.term-block` + `.term-bar` 的 `<details>` 展示（原 `SettingsVersionsPanel` 版本快照已随去版本/回滚移除）；syslog 测试面板是表单卡片；行/列表 hover 用 `hover:bg-row-hover` 或 `sunken`，数字/时间/IP/token ID mono。`ServiceControlPanel` 的触发按钮用 `.btn-danger` tint、确认按钮用 `.btn-danger-solid` 实心。tokens、用户禁用/重置、导入/重新生成（入队整份替换）等 `alertdialog` 用 `.dialog-panel` 方角 + `shadow-dialog` + overlay，确认按钮 `hover:bg-danger-hover`；保留 `aria-label`、`role="alertdialog"`、占位符与屏蔽 secret 的行为；导入/重新生成确认后只入队、顶栏保存才执行。审计日志窄屏不得溢出；一次性 token 明文区域可用浅色 ok 提示 + mono 文本（不强制终端块）。
- 不改任何 secret 掩码/三态语义、Bootstrap 校验、版本数据逻辑、审计筛选快照和权限逻辑；仅把配置域写入入口改为入队与统一保存，未迁移面板（用户/令牌/审计）保持即时写并用共享控件类。

### 5.10 登录页（`routes/login/+page.svelte`）

保留：`#username`、`#password`、`autocomplete`、`required`、表单校验/错误文案、`登录 / 登录中…` 按钮、提交逻辑、`max-w-[360px]` 容器与标题 `<title>登录 · Sentinel</title>`。

- 全屏背景仍为 `bg-canvas`，叠加极淡 24px 网格：使用绝对定位的内联 `<svg>` + `<pattern>` 绘制 1px 网格，颜色 `var(--color-grid)`、整体 `opacity: .35`，放在装饰层 `aria-hidden="true"`、`pointer-events-none`；不使用 CSS 渐变、不引入外部资源，也不依赖 data URI，避免 CSP 额外放行。
- 顶部品牌区与 AppShell 同款：32×32 绿色方块 S 图标 + `SENTINEL` + `被动网络安全监测 · 监听台`；图标用 `var(--color-brand)`/`var(--color-brand-ink)`，不再用 `rounded-sm` 的 S 方块。品牌文案 `Sentinel`/`安全驾驶舱` 的变更是需用户确认的例外，页面 `<title>登录 · Sentinel</title>` 不变。
- 登录卡片 `.panel` 方角，顶部 2px 主色绿硬线（不是阴影）；内边距约 20px；`h1 登录` 20px/28 semibold；说明文字 `text-ink-3`；输入 36px 高方角，按钮方角铺满；错误提示方角 danger 左 3px 条；底部「使用本地账号安全登录」保持 `text-ink-3`。
- 登录页右上角放 `ThemeToggle variant="page"`（绝对定位 `top-3 right-3`，方角次按钮，所有宽度保留「深色/浅色」文字标签、`aria-pressed`/`aria-label`，键盘可达）；默认深色，切换持久化到 `localStorage['sentinel.theme.v1']`。
- 不使用固定暗色装饰块；背景网格与面板颜色均来自主题 token，浅色主题沿用原 24px 网格与 `#eef2f6` 画布，不得干扰表单对比度。

### 5.11 安全态势大屏 `/screen`（视觉例外）

`/screen` 是唯一固定的深色信号风格页面（不随全站双主题切换），所有样式限定在 `web/src/lib/components/screen/screen.css` 的 `.sc-*` 作用域内，不影响其他页面的语义 token：

- **固定深色与布局**：`position: fixed; inset: 0; overflow: hidden`，深色信号底/青色点阵/琥珀与红色告警色仅作用于 `.sc-root` 及子孙；无 AppShell 导航、页脚合规区与 skip link。1920×1080、1440×900、1280×720 无横向或整页纵向滚动。
- **页头时钟（两行结构化，2026-12-24）**：`.sc-header-clock` 保留 `aria-label="北京时间"`，容器改为垂直居中的两行 `flex-direction: column` 列（`gap: 3px`、`padding-left: 14px`、`border-left: 1px solid var(--sc-line)`、`white-space: nowrap`）；第一行 `.sc-header-clock-meta`（`display: flex; align-items: baseline; gap: 8px; line-height: 1`）依次放 `.sc-header-zone`（「北京时间」，11px、`line-height: 1`、`letter-spacing: .08em`、`--sc-ink-3`）与 `.sc-header-date.sc-num`（12px、`line-height: 1`、`letter-spacing: .02em`、`--sc-ink-2`）；第二行 `.sc-header-time.sc-num`（26px、600、`line-height: 1`、`letter-spacing: 0`、`#eafff8`，mono + `tabular-nums`，秒变化不抖动）。去掉旧单行 `align-items: baseline`、`gap: 12px` 与 time 的 `letter-spacing: .06em`；`formatBeijingClock`/`formatBeijingDate` 数据与格式不变。响应式：`max-width: 1440px` 下 `padding-left: 10px`；`max-height: 820px` 下 `.sc-header-time` 21px 且列间距 `gap: 2px`；`max-width: 1100px` 仍隐藏时钟。
- **允许的科技感**：仅在 `.sc-*` 作用域使用信号光晕（状态 LED 脉冲）、渐变（趋势柱/地球表面与图例线）、脉冲高亮（新事件 flash、地球目标标记/弧线脉冲）与滚动流动（底部事件条 `sc-ticker-move`）；这些效果不扩散到其他页面。
- **降级**：`prefers-reduced-motion: reduce` 下地球停止自转与脉冲（静态渲染）、事件条标记 `data-static` 并停止滚动、feed flash 动画禁用；WebGL 不可用或上下文丢失时显示中文降级提示并隐藏 canvas/标签，其余面板继续更新。
- **去痕与署名**：大屏可见文本、DOM 属性与 `document.head` 不出现 `cobe`/`--cobe-` 等库名痕迹（cobe marker/arc 不传 `id`，标签由自建投影定位）；`cobe`（MIT）与地图纹理（作者 Crates，CC BY-SA 4.0）署名集中在 `/about`。

### 5.12 `/tracking`（`routes/tracking/+page.svelte` + `lib/watchlist/*` + `components/watchlist/*`）

保留：筛选栏（搜索/类型/分组/关注级别/启用状态/命中筛选/统计窗口）、列表与卡片双形态、新建/编辑/删除确认、分组管理、导入导出、详情抽屉与快捷链接；页面文案与 320/720/1440 无页面级横向溢出。

- 布局沿用方角 `.panel` / `panel-sunken` 卡片与 `.input` 控件（无圆角/阴影/硬编码色，全部语义 token）；顶部读数条显示统计窗口、统计时间、统计状态与已加载数量；命中筛选与统计窗口窄屏自适应为单列/两列换行；表格容器 `lg` 起显示且仅在自身 `overflow-x-auto` 内滚动，`lg` 以下降级为卡片列表；目标值/名称/备注/标签用 `break-all`/`break-words` 与 `.num`。
- 命中状态/关注级别/告警与流量列使用既有关联语义的薄边方角 badge（临界使用 `sev1`、高 `sev2`、普通 `sev4`、低中性）；不可用/不适用与样本截断用 `text-ink-3` 常显提示，不藏进 InfoHint；只读角色横幅使用 `border-line bg-sunken text-ink-2`。
- 对话框（新建/编辑、分组管理、导入导出、删除确认）沿用 `.dialog-panel` 方角 + `shadow-dialog` + overlay；`modalFocus`/`dialogFocus` 负责标题初始焦点、Tab 循环、Esc/取消关闭与焦点归还；导入校验报告表格在窄屏仅在自身容器内横向滚动，issues 行号/字段/值/原因可读，颜色只用语义 token。
- 详情抽屉复用告警抽屉视觉语言：左侧 1px `line`、3px 顶部 `bg-primary` 信号带、唯一 `--shadow-drawer`、分节 1px 细线；头部 `h2` 15px semibold（`data-drawer-title`、`tabindex="-1"`）；命中概览为 2×2/4 列方角指标块，告警/流量小节列表与样本块遵循列表卡片规范；被动摘要与快捷链接用次按钮方角样式；窗口 7/14/30/90 分段与重查状态保留。
- 关联页面：`/alerts` 与 `/flows` 在 URL 带 `cidr` 时显示可清除的「已应用 CIDR 筛选」chip（3px 左语义条 + 次按钮清除），不新增筛选输入控件；追踪抽屉快捷链接按目标类型带当前窗口 `from`/`to` 跳转。
- 主题/可达性：深浅主题均由语义 token 适配；所有按钮/对话框/抽屉焦点环沿用 2px primary/topbar-accent；表格与卡片切换不丢筛选与 URL 参数。

---

## 6. 「科幻现代」细节清单

可落地且克制：

1. 数字/ID/时间/IP/端口/协议/日志一律等宽 + tabular-nums；数值列右对齐。
2. 方角徽标与芯片：级别、状态、协议、角色、版本状态都用 1px 边线方角，不用胶囊。
3. 1px 细线框和 hairline 分隔：面板/表格/分节优先用线而不是阴影。
4. 2px 硬边选中条：顶部导航当前项底边、选中行左条、顶部/底部导航下划线；不用模糊光晕。
5. 处置比例条下的 8px 高刻度尺（1% 细刻度共 101 条，每 10% 主刻度更高/更深；主刻度 6px `line-strong`、次刻度 3px `line`，底线 1px）：仅 `/alerts` 使用；SVG 实现，不用渐变；比例条 8px 高、段间 1px 白缝（`border-r border-surface`，末段 `last:border-r-0`）。
6. hover 只变边色/底色，120–150ms；不位移、不放大。
7. 焦点环 2px 实线，高对比；顶栏使用 topbar-accent 焦点色。
8. 终端块标题条：`term-surface` 条 + 1px 底线 + mono 小标题，内容区 `term-bg`。
9. 图表：1px 轴线、虚线细网格、mono 轴标、方角柱、无渐变填充；tooltip 主题化——背景/边框/文字取 `chartPalette(theme)`（浅色 `surface #FFFFFF`/`line #D7DFE7`，深色 `surface #0B1723`/`line-strong #54738A`），方角（ECharts 统一 `borderRadius: 0` + `extraCssText: 'border-radius:0;box-shadow:none;'`）。
10. 状态 LED：6px 圆点，不加脉冲；旁边始终有中文状态文本。总览页允许极克制的发光感（仅 LED/级别点/细线/≤12% 填充），不做大面积发光。
11. 登录页极淡 24px 网格：内联 SVG 实现，仅作背景层，颜色 `--color-grid`。
12. 顶栏品牌 `SENTINEL` 小字距，是唯一允许的 Latin 品牌化大写。
13. Toast：表面提示（`surface` + 1px `line-strong` + 左 3px 绿/红语义条），方角，颜色随主题 token，不另设例外样式。
14. **双主题（2026-12-20 已纳入并经用户确认）**：默认深色甲板 + 可切换浅色监听栅格，只在语义 token 层分深浅（§1.2）；总览的科幻细节限制在 LED、级别点、细线、角标、≤12% 填充与小号 mono 数据标签；不得借此扩大到大面积渐变/发光。
15. **打印与减弱动效**：打印媒体下 CSS token（`@media screen` 包裹深色覆盖）与 ECharts/DOM 调色板（`chartThemeStore`/`resolveChartTheme`）一起回落浅色，不留深色图表；`prefers-reduced-motion: reduce` 下 CSS 动画降级且 `EChart.svelte` 通过 `applyMotionPreference` 强制 `animation: false`。打印调色板有 Vitest 单测，但 Linux 系统打印/PDF 与真实打印机未做人工复核（见 §8.1、`docs/KNOWN_ISSUES.md` §4.6/§4.7）。

明确禁止：

- 任何 `box-shadow` 发光、`filter: drop-shadow` 光晕、霓虹描边、渐变背景/文字/按钮、玻璃拟态、backdrop blur（遮罩除外）；
- 扫描线、脉冲、闪烁、呼吸灯、堆叠/入场动画、数字滚动动画；
- 胶囊标签、大圆角（>0px 的任何 UI 容器/控件）、卡片悬浮抬起；
- 过量英文 eyebrow、装饰性 HUD 刻度/网格铺满页面、图标字体或外部 SVG/CDN；
- 外部字体或 CDN、新前端依赖或新图表库；主题功能已纳入，禁止的是未经 token 的第二套 CSS / 局部写死颜色 / 大面积发光或霓虹。

---

## 7. 保留 / 替换对照

### 7.1 保留（细化为新外观，不删除）

- **信号带语言**：
  - 处置读数条与 28px 待处理数 + 四段比例条 + 已确认/已关闭计数；
  - 告警列表每行 3px 级别信号带；
  - 抽屉关联告警 3px 级别带；
  - 各页错误/警告/成功提示的 3px 左侧语义提示带；
  - 总览/驾驶舱 4 个 KPI 顶部 3px 色条（KPI 网格类名链与 4 直接子卡仍是测试契约）；
  - 列表选中态 2px 内嵌条；顶部导航当前项 2px 底边信号条。
- **数据与排版**：`.num` 等宽数字、高密度方角布局、响应式策略（5 个自动视口 + S5 对 flows/events/login 的手测 720–1920）、所有表格移动端卡片降级；总览 KPI 断点 1440/1920 四列、1366/1080 2×2、720 单列。
- **结构与语义**：路由结构与 AppShell 的核心语义契约（2026-12-20 顶部导航起为单一 sticky `<header>`；单行顶栏改造后为单行不换行 header、唯一 `nav[aria-label="主导航"]`、`role=search` 浮层 `#global-search-panel` 内 `#global-search`、skip link「跳到主要内容」→ `#main-content` 与动态 `scroll-margin-top`）、导航 href（顺序/文案按 2026-12-20 变更：总览第一、默认落地 `/dashboard`，见 §3.2）、所有 `role=search`/`role=tab`/`role=alertdialog`/`role=status`/`aria-label`/`aria-pressed`/`aria-expanded`/`aria-controls`、`data-testid`、`data-column`、`li>button`、`article h2`、`#global-search`、`#username/#password`、`#alert-note`、`localStorage` key（含新增 `sentinel.theme.v1`）、快捷键与 URL 深链逻辑。
- **文案与时间**：所有中文标题/按钮/提示/许可、实时连接与条数文案、北京时间（Asia/Shanghai）显示逻辑、后端接口契约。
- **页面 `<title>`**：`<title>登录 · Sentinel</title>` 等保持；例外是总览页 `<title>总览 · Sentinel</title>`（随 h1 由「统计驾驶舱」改为「总览」，2026-12-20）。品牌可见文案的例外见 7.2。

### 7.2 替换

| 旧实现 | 新实现 |
| --- | --- |
| 蓝色主色 `#0e5a8a` 管导航/按钮/当前项/焦点 | 绿色主色 `#0B6E4F` 管导航/主按钮/焦点/通过态；蓝色 `#175DA8` 只做链接、信息提示和当前标签页下划线 |
| 圆角 4px/6px（`rounded-sm/md`）与进度条/标签 `rounded-full` | 全部 UI 圆角 0px；仅 6px 状态 LED 圆点和语义图形保留圆形 |
| 圆点/胶囊进度条 | 方角轨道 + 方角填充，必要时用 1px 白缝分段 |
| 白色 sticky 顶栏 | 单行 56px sticky 顶栏（浅色主题 `#F8FAFC`、深色主题 `#08111A`），1px `topbar-line`；统一检索为放大镜图标按钮 + 绝对定位浮层（输入框/提交按钮样式 `topbar-field` 系），不再常驻顶栏输入框 |
| 品牌可见文案 `Sentinel` / `安全驾驶舱`（需用户确认；页面 `<title>` 不变） | `SENTINEL` / `被动网络安全监测 · 监听台`（页脚为 `AppFooter` 的产品名 `Sentinel` +「关于与许可」链接，原 `SENTINEL P3 · WebUI` 已移除）；E2E 未断言旧品牌字串 |
| 品牌 S 文字方块 | 30×30（登录 32×32）内联 SVG 绿方块 + 近黑折线 S 路径，使用 `brand`/`brand-ink` token |
| 无图标侧栏 | 单行顶栏内横向导航（唯一 `nav[aria-label="主导航"]`，`flex-1` 与品牌/右侧区同行）+ 16px 1.5px 细线内联 SVG 图标（仅 `wide+` 显示），导航链接不固定 `h-14`（容器 `items-stretch` 自适应高度）；删除 192px 侧栏与 lg 以下换行导航（窄屏导航容器内横向滚动） |
| 抽屉 `-16px 0 40px`、下拉/对话框潜在阴影 | 抽屉 `-12px 0 32px rgba(7,13,20,.22)`、对话框 `0 18px 48px rgba(7,13,20,.22)`，其余无阴影 |
| 旧弱化文字 `#7a8995`（白底仅约 3.5:1） | `ink-4 #5B6B78`（白底 5.50:1、画布 4.89:1）；控件边框 `line-strong #7B8B9A`（白底 3.50:1、画布 3.11:1） |
| 告警级别仅一个色值同时做文字与信号带 | 级别 ink（文字/边框/浅底）与信号 signal 色分离；3px 带与比例条用 signal；级别徽标统一方角薄边 `sevN-bg/line/ink`（不再实心 `bg-sev1 text-on-primary`） |
| 实心危险确认按钮 `bg-danger hover:bg-sev1`（基线 b43d974 共 9 个文件 10 处，含 PR #13 `ServiceControlPanel.svelte:381,509`；新 token 下 danger==sev1 无 hover 变化） | 保留 `bg-danger text-on-primary`，改为 `.btn-danger-solid` 的 `hover:bg-danger-hover`（`#7F1710`，白字 10.33:1）；`ServiceControlPanel` 触发按钮改 tint `.btn-danger`、确认按钮保持实心 |
| `.btn-danger` tint 触发按钮（约 34 处：重试/重置/清除/移除等） | 保持浅底 `danger-bg`，hover 改 `border-color/color: var(--color-danger-hover)` + `background: var(--color-danger-hover-bg)`（`#FAD9D4`，`#7F1710` 对比 7.84:1），不改成实心 |
| 旧图表色：`#0e5a8a/#b42318/#9fc3dc`、旧 Sankey 分类色、旧环图 10 色 | `chart-1..10` 新色板、`chart-trend #2E7D5B`、新 Sankey 分类色（来源 `#B04A0B`、事件类型 `#1F5FBF`、目标 `#8A6200`、资产组 `#0B6E4F`、未分组特判 `#5B6B78`；未知 kind 回退「其他」独立） |
| 白色背景上的扁平提示条 / 暗色 toast 草图 | 保留浅色语义底 + 1px `line-strong` 边 + 左 3px 语义条，方角；机器数据仅允许列出的终端块；Toast 统一浅色表面提示 |
| 状态用彩色文字表示 | 6px LED 圆点 + ink 文字，颜色不单独承载语义；状态色不作文本色 |
| 单主题浅色 + 禁止暗黑/主题切换；固定 `hover:bg-[#F3FAF6]`；硬编码 ECharts 色值 | 语义 token 双主题（默认深色甲板、浅色监听栅格；`localStorage['sentinel.theme.v1']`、`ThemeToggle`、`app.html` 预绘脚本）；`hover:bg-row-hover` 与 `TRIAGE_STATUS_COLORS` 变量化；ECharts/DOM 用 `chartPalette(theme)` 经 `$chartThemeStore`（主题+打印）重绘（§1.2） |
| `/dashboard`「统计驾驶舱」+ `DashboardFilterBar` 筛选面板、默认落地 `/alerts`、导航「告警 Triage」第一 | `/dashboard`「总览」：页头窗口分段/刷新/自动 60s/状态 LED + 12+ 模块；15 个筛选参数（新增 `proto`）进「筛选视图」复用 `/api/v1/dashboard` 与 chips/重置按钮；`DashboardFilterBar` 删除；`/`、登录成功与 `DEFAULT_LANDING` 改 `/dashboard`；导航「总览」第一（§5.3、§3.2） |

---

## 8. 不改项、风险与实施

### 8.1 不改项与测试契约

阶段 1 产物为设计文档 `web/DESIGN_SCIFI.md` 与自包含草图 HTML `web/design-preview/scifi-console.html`；阶段 2 已在基线 `b43d974` 上按第 8.5 节完成 7 个提交（`bd726e0`、`a9e4cde`、`8ca16e8`、`04a6f59`、`325d3e5`、`aeaac31`、`a7a9fcf`）。按用户要求，草图 `web/design-preview/scifi-console.html` 保留在阶段 2 分支与 PR 中，随业务改动一并提交；旧 `web/DESIGN_PROPOSAL.md` 已被本提案取代但不修改旧文件；`CONTEXT.md` 未在本变更中修改。不加依赖。阶段 2 实施不改以下逻辑/契约：

- **响应式**：`web/e2e/specs/responsive.spec.ts` 固定 1920×1080 / 1440×900 / 1366×768 / 1080×1080 / 720×900，断言 `scrollWidth <= innerWidth + 1`；自动矩阵页面只有 `/alerts`、`/dashboard`、`/settings`、`/rules`、`/assets`、`/sensor` 六页（`PAGES` 数组）。`/flows`、`/events`、`/login` 不在自动矩阵，**S5 必须手测 720–1920**（或扩展测试需另议）；必须保持六页及手测页（含表格、tab 栏、终端块、长 URL/IPv6）不产生页面级横向滚动。**KPI 网格类名链 `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4` 与 4 个直接子卡仍保留**（总览模式 `OverviewKpi` 与筛选视图 `DashboardWorkbench` 都是同一类名链）；行分组容差 2px 的断言不改。**顶部导航（2026-12-20）**：`web/e2e/specs/top-nav.spec.ts`（当前 6 个用例，含新增单行几何与认证 1080 几何用例）：桌面断言唯一 `nav[aria-label="主导航"]`、9 项顺序与 href、`aria-current="page"` 随点击切换、品牌链接回 `/dashboard`；视口覆盖 1920/1440/1080/720 无页面级横向溢出，以及 720 与 320×640 窄视口中「设置」位于导航可视范围并可点击（320×640 显式断言导航 `scrollWidth > clientWidth` 且可滚到 `scrollLeft > 0`，不再条件跳过；页面无横向溢出）；键盘用例覆盖 skip link「跳到主要内容」→ `#main-content` 与 Tab 顺序经过全部 9 个导航链接且焦点可见，`readScrollMargin`/`expectScrollMarginCoversHeader` 与 `readSkipLinkState`/`expectSkipLinkSettled` 通过 `expect.poll` 断言 `scrollMarginTop > 0 && >= headerHeight + 2`、hash/焦点落到主内容、`scrollY < scrolledFromTop`、`mainTop >= headerBottom - 2`；顶栏既有元素（主题切换、用户名/角色/退出登录、开放模式匿名 badge）在 1440/720/320×640 两种模式下断言；1080×1080 认证态断言完整导航、角色 badge 与右侧控件同行且导航不滚动；320×640 已登录场景补充页面无横向溢出断言并跑完整 skip-link 流程。导航容器内的 `overflow-x-auto` 只产生局部横向滚动，不算页面级溢出。E2E spec 此前合并总数为 21 个（#21 新增 `rule-source-labels.spec.ts`、单行顶栏改造新增 `topbar-search.spec.ts`、总览时间分布条新增 `overview-timeline.spec.ts`、InfoHint 新增 `info-hint.spec.ts`、关于与许可页新增 `about-license.spec.ts`、无上游开源名断言新增 `no-upstream-names.spec.ts`、告警详情抽屉重排新增 `alert-detail-layout.spec.ts`、签名中文化新增 `signature-localization.spec.ts`），本轮统一保存新增 `save-flow.spec.ts` 与大屏单分支新增 `screen.spec.ts`；合并 #29/#30 与大屏后共 23 个 spec / 100 passed（各分支基线均为 22 个）。统一保存后顶栏右侧区新增保存/队列按钮（`<sm` 保存按钮只显图标与状态圆点、队列按钮保持紧凑图标按钮可见、品牌区 `<sm` 隐藏），设置页控件统一使用 `.input`/`.input-sm`/`.input-area`/`.checkbox`/`.radio` 与 `.field-label`；保存队列面板与退出确认由 `save-flow.spec.ts` 覆盖。**单行顶栏（2026-12-20）**：新增 `web/src/lib/components/appshell-topbar.test.ts`（Vitest/node 读源码，**9 个用例**）锁定单行 header（唯一 `<header>`、无 `flex-wrap`、唯一 `<nav>` 无 `border-t`、`flex-1` 同行）、品牌响应式退化（`<md` 隐藏词标、副标题 `wide:block`）、导航链接不固定 `h-14`（容器 `items-stretch` 自适应）与图标 `wide:block`、右侧区顺序（搜索按钮 → `ThemeToggle` → 账号区）、用户名 `max-w-24 xl:max-w-32` 与「账号角色 …」仅 `wide:inline`（非 `md:inline`）、搜索浮层 `absolute`/aria 契约（`aria-controls` 仅展开时指向面板、`form role="search" aria-label="统一检索"`）与焦点/键盘/外部点击/`afterNavigate` 收起/错误仅浮层内处理、skip link 与动态 `scroll-margin-top`（`scroll-mt-20`）以及无硬编码色值。E2E 已新增 `web/e2e/specs/topbar-search.spec.ts`（8 个用例：默认收起、1440/720/640/320 展开聚焦与浮层在视口内、Esc 仅在焦点位于浮层/触发按钮时阻止并归还焦点（焦点移出时 window 冒泡探针验证页面级监听收到未 `defaultPrevented` 的 Escape）、关闭按钮点击并归还焦点、外部 pointerdown 与再次点击触发按钮关闭、有效 IP/域名提交跳转并收起且触发按钮重新获得焦点、非法输入保留浮层内 `role="alert"`（正常检索流程页面仅一处，`logoutError` 横幅独立）并可修正、错误态关闭后重新展开无残留 alert/旧错误文本、路由/历史后浮层关闭），`top-nav.spec.ts`（6 个用例）与 `theme.spec.ts`（2 个用例）同步单行布局与浅/深顶栏断言；E2E spec 总数 13 → 14（合并 #21 的 `rule-source-labels.spec.ts`）→ 15（本次 `topbar-search.spec.ts`）→ 16（总览时间分布条 `overview-timeline.spec.ts`）→ 17（InfoHint `info-hint.spec.ts` / 关于与许可页 `about-license.spec.ts`，两分支各自加入）→ 合并后 18（静态计数）→ 19（新增 `no-upstream-names.spec.ts`）→ 20（告警详情抽屉重排新增 `alert-detail-layout.spec.ts`）→ 21（签名中文化新增 `signature-localization.spec.ts`）→ 22（统一保存新增 `save-flow.spec.ts`）→ 大屏单分支新增 `screen.spec.ts` 亦为 22 → 合并 #29/#30 与大屏后共 23 个 spec。2026-12-20 审查修复后复测：`scripts/ci.sh web openapi` 退出码 0（lint 通过、svelte-check 0 errors / 2 条既有 `AlertDrawer.svelte` warning、Vitest **57 个测试文件 / 675 个用例全部通过**（新增 1 条 token 断言，并入 #21 规则源说明测试，并含 #23 时间分布条与布局/契约用例）、OpenAPI contract up to date）；`scripts/ci.sh e2e` 退出码 0（Playwright **51 passed**，约 1.9m，含 `rule-source-labels.spec.ts` 2 个用例与 `overview-timeline.spec.ts` 8 个常规用例，无失败、无 ClickHouse 超时）；`scripts/ci.sh embed` 合并前退出码 0（web build 成功、release 构建通过，`_app/immutable/entry/start.DzDS_K1M.js` 嵌入 `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）；最终复测日志保存在受控测试环境（上一轮日志亦保留）；合并 #29/#30 后最终门禁：Vitest 67 个测试文件 / 881 个用例全部通过，Playwright E2E 22 个 spec / 92 passed（含 `no-upstream-names.spec.ts`、`alert-detail-layout.spec.ts`、`signature-localization.spec.ts` 与 `save-flow.spec.ts` 8 个用例）。加入 `/screen` 后合并 #29/#30 与大屏后最终门禁：Vitest 73 个测试文件 / 941 个用例全部通过，Playwright E2E 23 个 spec / 100 passed（约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed；`playwright test --list` 默认 23 files / 100 tests、设 `SENTINEL_SCREEN_SHOTS_DIR` 时 23 files / 101 tests）；`?demo=1`、WebGL 降级与去痕契约由 `screen.spec.ts`/单测覆盖（大屏单分支基线：Vitest 66 个测试文件 / 806 个用例全部通过，Playwright E2E 22 个 spec / 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 93 passed）。 告警详情地理信息小节（2026-12-23）最终门禁：Vitest **75 个测试文件 / 956 个用例**全部通过；Playwright E2E **23 个 spec / 102 passed**（设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时含截图用例 103 passed；`playwright test --list` 默认 23 files / 102 tests、设 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 时 23 files / 103 tests）；`alert-detail-layout.spec.ts` 增补地理信息小节顺序、国家/ASN 展示与空国家私网提示用例。settings-simple（2026-12-23）历史门禁：Vitest **75 个测试文件 / 947 个用例**全部通过、Playwright E2E **23 个 spec / 102 passed**（约 3.5m）、Rust `cargo test --workspace` **848 passed / 0 failed / 23 ignored**，`cargo fmt`/`clippy -D warnings`/`openapi-check`/`svelte-check`（0 errors / 0 warnings）/`embed` 通过；设置页 6 张深浅主题视口截图（1440×900 / 720×900 / 320×700）验证通过。告警聚合合并 main #36 后当前计数：Rust `cargo test --workspace` **865 passed / 0 failed / 26 ignored**（`alert_groups` ignored **3 passed**）、Vitest **77 个测试文件 / 990 个用例**全部通过、Playwright E2E **24 个 spec / 110 passed**（约 4.1m；设 `SENTINEL_ALERT_GROUP_SHOTS_DIR` 时含 7 张截图用例共 111 passed；`playwright test --list` 默认 24 files / 110 tests、设变量时 24 files / 111 tests）；Alerts 相关新单测 `alerts/group.test.ts` 与组件契约 `components/alerts/alerts-groups.test.ts`，E2E 新增 `alert-groups.spec.ts`（5 常规 + 1 截图用例，含收起组→处置→重新展开缓存刷新用例）并适配 `alerts-list`/`alert-detail-layout`/`auth-flow`/`roles`/`signature-localization`/`z-alerts-triage`；测试计数以最终门禁复验为准。
- **告警列表（组视图）**：`alert-groups.spec.ts` 覆盖真实种子与插入告警的折叠组规则中文/来源徽标/命中次数、事件 ×N 与告警 N 条、同签名不同端口独立组、无 `rule_source`/上游品牌 DOM 与可见文本、两级展开（事件 → 原始告警 → 原抽屉）、单条处置后的「混合状态」与计数、整组/批量 POST `/api/v1/alerts/groups/state`、`from`+`proto` 筛选重算计数、1440/720/320 无横向溢出与移动摘要、收起组→批量处置→重新展开/展开事件时事件与原始告警重新请求新状态；`alerts-list.spec.ts` 断言 8 列定义下默认 7 列表头 `['时间','级别','规则签名','事件 / 告警','源 → 目的','协议','处置状态']`、`md` 起桌面表头（无旧 1080 隐藏列分支）、协议列 `md` 起显示、`data-column=count/severity/status/protocol`、组 testid（`alert-group-item/row/rule/rule-source/mixed-detail/expanded/events/event-row/event-alerts/alert-row/mobile-summary/mobile-count/mobile-status/batch-bar/batch-submit/batch-limit`）、`#alert-note`、`role=status` 文案不重复（如不得出现「已已确认」）、`localStorage['sentinel.alerts.columns.v1']`、导出 JSON 与 `/raw` 原始告警记录全部保留。`alert-groups.spec.ts` 另含 Group C 单条组（`ALERT_IDS` 11→12）、`expectPlainProtocol` 样式/文本断言（组协议列与原始行协议普通文本、组协议列宽 ≤72px）、组头首次去重/`title` 与事件真实时间范围断言（现 6 个常规用例 + 截图用例）；新增 `settings-form-layout.spec.ts`（2 个用例：1440 深浅几何与颜色对比；320/720/1440×深浅主题遍历含 boolean 分组标签/控件高度 32px/help 位置/无溢出）。
- **告警处置**：`z-alerts-triage.spec.ts` 按组多选（`aria-label` 为 `选择告警组 {规则中文主标签}`，不再使用英文规则签名 label）、批量处置文案与 `POST /api/v1/alerts/groups/state`、`localStorage` key `sentinel.alerts.columns.v1`、导出 JSON/查看原始告警记录保留；告警处置/批量处置/抑制错误统一中文映射（未知后端详情不回显英文原文、内部路径或实现名）。
- **认证与页面文案**：`auth-flow.spec.ts` 的登录 `#username/#password`、筛选 `aria-pressed`、「实时已连接」、北京时间文案、抽屉、热点 title 前缀不改；告警页文案改为「已加载 N 组」（4 条种子告警折叠为 3 组），并在组视图展开原始告警后打开抽屉；`roles.spec.ts` 只读/分析员提示全文与角色 badge 不改。2026-12-20 的明确变更：总览标题由「统计驾驶舱」改为「总览」（`h1`「总览」、副标「被动监听态势」、`<title>总览 · Sentinel</title>`）；导航第一项由「统计」改为「总览」；`/`、登录成功默认落地与 `DEFAULT_LANDING` 改为 `/dashboard`（`login.test.ts` 与 E2E 同步）；总览页强调色/级别/状态均走语义 token，浅/深主题共用一套断言。E2E 断言已更新（`auth-flow`/`open-mode`/`responsive`/`theme` 等；`theme.spec.ts` 验证默认深色、切换持久化与图表重绘，`auth-flow` 增加 1h/7d 下钻与筛选视图切窗口断言，`responsive` 覆盖五视口与 KPI 网格）；完整门禁见 `scripts/ci.sh`（含 `SENTINEL_TEST_CLICKHOUSE=1` 的 clickhouse/e2e 阶段），本文不在此记录门禁通过数字。页面 `<title>登录 · Sentinel</title>` 等其余 title 字符串保持不变；品牌可见文案 `Sentinel`/`安全驾驶舱` → `SENTINEL`/`被动网络安全监测 · 监听台`（含页脚）是既有例外。
- **设置与规则源**：设置 6 tab 与分组 tab 的 `role=tab`、导入/重新生成 `role=alertdialog`、审计占位符「例如 保存配置」保留（「应用与版本」/版本历史/回滚入口已随 settings-simple 移除）；统一保存后配置/时间同步字段入队、服务控制/syslog/导入/重新生成以确认入队和顶栏保存执行，保存队列面板与退出确认的 testid/aria 契约新增；审计动作/对象/结果与详情中文可读（未知详情字段显示「其他信息」，`match_type`/`weekdays`/`reason` 中文化并清洗内部原因），用户角色纯中文显示（管理员/分析员/只读），用户面板错误中文 fallback。设置表单移除 `data-config-key`/`data-rule-source` 原始属性，字段帮助/错误 `id` 使用 `field-<index>-*`，`data-testid` 经功能化前缀映射；`no-upstream-names.spec.ts` 在 `/login`、`/dashboard`、`/alerts`（含抽屉）、`/rules`（三个页签）、`/sensor`、`/settings`（各标签页）、`/assets`、`/flows`、`/events` 扫描可见文案与相关 DOM 属性，排除 `/about` 与页脚合规区。`role=list` 名「规则源列表」（已在本次修复中为 `SettingsForm.svelte` 规则源 `<ul>` 补齐显式 `role="list"`）、访问密钥输入 `type=password`/`autocomplete=new-password`、`aria-label`（规则源功能显示名 `<功能名>`）`/`aria-describedby`、错误提示与清除勾选实际在 `SettingsForm.svelte:440-545`（输入与错误 440-515、清除 518-545；E2E 见 `web/e2e/flows.ts:60-74`）并全部保留；规则源以功能化中文名与说明展示并链接 `/about` 许可入口（不展示上游 URL 与许可摘要），访问密钥保持 write-only/不回显（空值不回显，不是掩码 value）；`RuleSourcesPanel` 只是只读源状态展示，不承担表单/访问密钥/`role=list`；`needs_auth_key` 消息提示“需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。”。设置导入/导出预览默认清洗（上游地址显示「上游地址见关于与许可」；设置页不再提供版本历史/差异/回滚），导出复制/下载保留原始上游地址（仅密钥脱敏）的既有语义不变；响应不再含 `version` 字段，导出文件名不带版本号。`assets.spec.ts` 的 `article h2` 保留。E2E 时区仍固定 `America/New_York`，界面继续显示北京时间文案，不改时间逻辑。
- **键盘/可达性**：`/` 聚焦搜索、`j/k` 选组、`Enter` 展开/收起组、`a/c` 整组确认/关闭、`Esc` 关闭抽屉（抽屉打开时页面级快捷键屏蔽）、dialog 焦点管理与关闭回退（原始告警行 → 原组行 → 首组行 → `alerts-heading`）、`aria-current`/`role`/label 全部保留；焦点环 2px 实线满足可见性，顶栏与导航项焦点使用 `topbar-accent`；skip link「跳到主要内容」→ `#main-content`（sr-only、聚焦可见，Enter 后主内容不被 sticky header 遮挡：`<header bind:clientHeight={headerHeight}>` 实测高度后由 `<main>` inline `scroll-margin-top: ${Math.ceil(headerHeight) + 16}px` 保证，未测量时用 `scroll-mt-20` 兜底）；Tab 顺序：skip link（首个 Tab）→ 品牌链接 → 8 个导航链接 → 搜索触发按钮 → `ThemeToggle` → 账号操作，全部焦点可见；打开浮层后浮层 DOM 位于 header 末尾；颜色不单独承载信息。**顶部导航（2026-12-20）**：`nav[aria-label="主导航"]` 为全站唯一导航（删除侧栏与旧换行导航，单行顶栏改造后与品牌同行），当前项 `aria-current="page"` 由 `isNavActive` 判定；窄屏导航容器内横向滚动，不折行、不遮挡内容；`ThemeToggle` 仅顶栏变体文字 `<sm` 隐藏（仅图标；登录页 `variant="page"` 所有宽度保留文字），保留 `aria-label`/`title`/`aria-pressed`。**搜索浮层可达性（2026-12-20）**：触发按钮 `aria-label="统一检索"`、`aria-expanded`、`aria-controls` 仅展开时指向 `global-search-panel`；`form role="search"` 带 `aria-label="统一检索"`；展开自动聚焦并全选 `#global-search`；`Esc` 仅在焦点位于浮层内或触发按钮上时 `preventDefault`+`stopPropagation` 并归还焦点，其他焦点位置只收起不阻止传播（忽略 `isComposing`/`defaultPrevented`）；点击外部收起；关闭按钮 `aria-label="关闭检索"` 归还焦点并清空 `searchError`；路由/历史变化经 `afterNavigate` 自动收起；提交成功收起并归还焦点；检索错误只在浮层内显示一处（`role="alert"`；`logoutError` 横幅独立，不共存于正常检索流程）。单测见 `appshell-topbar.test.ts`（9 个用例）；E2E 由 `top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例）、`theme.spec.ts`（2 个用例）与新增 `topbar-search.spec.ts`（8 个用例）覆盖（合并 #21 后 spec 总数 15），合并 #21 后实测 Playwright 43 passed（合并前分支 41 passed），合并 #23 后 spec 总数 16、Playwright 51 passed（约 1.9m）；新增 InfoHint 后 spec 总数 17、Playwright 66 passed（15 个 info-hint 常规用例，含对话框 Escape 与屏外滚动守卫）。
- **颜色不是唯一语义**：级别、告警状态、通过/警告/错误、当前 tab/导航都必须有中文文本或数字；LED/信号带只辅助。
- **总览与双主题契约（2026-12-20）**：
  - 保留：KPI 网格类名链与 4 直接子卡；筛选视图的点击写 URL、`alert_id` 深链、「在告警页查看当前筛选」、前进/后退与 URL 往返；15 个筛选参数（含 `proto`）仍兼容（带任一参数打开筛选视图，复用 `/api/v1/dashboard` 与同一套 `alerts/filters.ts` 校验）。
  - 变更：`DashboardFilterBar` 已删除，其筛选输入框契约不再保留，改为筛选视图的 chips（可单删）、「重置筛选」、「在告警页查看当前筛选」按钮；`/dashboard` 标题改「总览」；导航「总览」第一且为默认落地 `/dashboard`；总览无筛选输入控件。
  - 新增：`window=1h|24h|7d`（默认 24h 省略；URL 由前端解析/回退，API 严格枚举、精确匹配、不 trim、重复 `window` 400、`from/to` 与筛选参数忽略）、`/api/v1/overview`（401/400/503、RBAC；三个固定 preset 槽互不驱逐；同 preset 并发共享一次 in-flight 装载，等待+加载受每请求 `query_timeout` 约束，发起请求取消/超时立即清除 in-flight 并以固定 503 唤醒等待者；只有非空成功结果从装载完成起缓存 30s，错误/空不持久缓存、下次可重试；共享错误 503 固定文案/其它 500 `internal server error`）、`sentinel.theme.v1` 主题持久化与 `ThemeToggle`（`aria-pressed` + 可见标签 + 键盘可达）、默认深色。
  - 筛选视图：无显式 `from/to` 时 `window` 预设换算为同刻起算的 RFC3339 `[from,to]` 发给 `/api/v1/dashboard`（24h 也显式下发）；筛选视图切换窗口会重新请求；显式 `from/to` 优先于预设，页头隐藏窗口分段并显示「自定义时间范围」徽标（移除时间范围 chip 回到预设）；切换窗口/筛选失败清空旧数据转错误/骨架，仅同窗口刷新失败保留旧数据；手动刷新/切换窗口/筛选重置 60s 自动刷新计时（`autoRefreshResetKey`）。
  - 显示细节：级别分布对 1–4 之外的告警按 `total - 已知` 追加「未知」行（占比按 total）；告警趋势图存在未知级别时加小注说明仅计入总数、未单独堆叠（此说明只针对趋势图，页头时间分布条另堆「其他级别」段）；流量协议展示后端最多 12 条、标题动态「Top N 协议」；应用层 `count>0 && top 为空` 显示「暂无有效域名/SNI/Host」；`status=untriaged` chip 显示「未处置」；总览 Sankey 卡片为 `asset_group` 节点提供可聚焦 DOM 下钻按钮（关系上限 500 条、每列按流量最多 8 个真实节点 + 1 个「其他（合并）」节点且合并节点不可点击/筛选；按钮排除合成节点 `group:__ungrouped__` 与四个合成合并节点 `src:__other__`/`type:__other__`/`target:__other__`/`group:__other__`，真实同名「未分组」或以 `:__other__` 结尾的真实组名仍可下钻；事件类型/来源/目标走对应排行 DOM 按钮，Sankey 本体鼠标点击）。
  - 打印/减弱动效：打印媒体下 CSS 与 ECharts/DOM 调色板一起回落浅色（`initPrintTheme`/`printingStore`/`chartThemeStore`/`resolveChartTheme`）；`prefers-reduced-motion: reduce` 下 `applyMotionPreference` 强制 `animation: false`。已有单测，但未做 Linux 系统打印/PDF 与真实打印机人工复核。
  - 页头时间分布条（2026-12-20）：根节点 `role="group" aria-label="时间分布"`（不再 `aria-hidden`），SVG 装饰 `aria-hidden`，每桶透明可聚焦 button 带完整中文 `aria-label`（北京时间范围、告警总数与四级别、流记录/字节，存在未知时追加「其他级别 N」），另有 sr-only 窗口级汇总（前缀「时间分布（北京时间）：」）；视觉三层 y 0..22 告警堆叠（`--color-sev1-signal`…`--color-sev4-signal` 加未知级别 `--color-ink-4` 的 `data-severity="other"` 顶段；`alertTotal = max(count, sum)`，`count<sum` 取 sum，各段高度和等于柱高，全未知桶可见并参与最大缩放；最大 22px/非零最小 2px）、y 24..30 流量细柱（`--color-signal-cyan`，按 flows 缩放，最大 6px/非零最小 1px，bytes 仅 tooltip/汇总）、y 32..40 epoch 对齐刻度（1h 1m/5m、24h 30m/1h、7d 6h/24h，含端点，7d UTC 日桶边界显示北京时间 08:00）；同网格重复点累加、乱序排序、窗口外点过滤、6 位微秒 RFC3339；防御上限 60 桶/400 刻度，超限回退空桶/原相对刻度，正常预设最多 25 桶/61 刻度；hover 进入显示、纯 hover 移出关闭，click 聚焦按钮且焦点在按钮时 mouseleave 不关闭，blur 或 Escape 关闭，键盘 Tab 聚焦显示、blur/Escape 关闭；tooltip 相对根节点在左右端时间行下方（不遮挡端点），`id="overview-timeline-tooltip"`、`role="tooltip"`、激活桶 `aria-describedby`，`w-[min(18rem,100%)]`、left `clamp(0%, calc(center% - 9rem), calc(100% - 18rem))`，`pointer-events-none`、`print:hidden`，`motion-reduce:transition-none`，打印回落浅色 token；无数据或全零保留基线/刻度/端点，全零桶仍可聚焦，无桶/超限无按钮；总览模式传当前 overview 数据，筛选视图传 null（刻度+平基线），自定义 `from/to` 隐藏整条时间轴；不新增请求/依赖。
- **顶部导航契约（2026-12-20）**：
  - 外壳为单一 sticky `<header>` 单行（`flex min-h-14 items-center gap-1.5 px-2 sm:gap-3 sm:px-4`，无 `flex-wrap`）：左侧品牌链接 → `/dashboard`（`aria-label="SENTINEL 总览"`；`<md` 仅 30×30 图标，`md+` 显示 `SENTINEL` 词标，`wide+` 显示副标题 `被动网络安全监测 · 监听台`，`shrink-0`）→ 中间全站唯一 `nav[aria-label="主导航"]`（`flex h-14 min-w-0 flex-1 items-stretch gap-1 overflow-x-auto`，9 项顺序与中文标签：总览、告警处置、流量、事件、规则、资产、追踪、传感器、设置；`shrink-0`/`whitespace-nowrap`（不固定 `h-14`，由导航容器 `h-14` + `items-stretch` 自适应高度），图标 `wide:block` 仅 1440+ 显示，`pending` 项显示「建设中」；当前项 `aria-current="page"`，激活样式为底部 2px `topbar-accent` 信号条 + `bg-topbar-line/40` + `font-semibold text-topbar-ink`，非当前 `text-topbar-muted`，`focus-visible` 使用 `topbar-accent` 负偏移）→ 右侧区（`flex shrink-0 items-center gap-1 sm:gap-2`，顺序：搜索放大镜按钮 → `ThemeToggle variant="topbar"` → 开放模式 badge「开放模式 · 匿名」或用户名+角色 badge（管理员/分析员/只读）+ 仅 `wide+`（1440）的「账号角色 …」+「退出登录」/「退出中…」；用户名 `<sm` 隐藏，类 `max-w-24 truncate ... xl:max-w-32`）。
  - 单行响应式：1440/1080 视口品牌词标 + 9 项导航完整显示；更窄时导航只在自身容器内横向滚动，不折行、不遮挡内容、无页面级横向溢出，320 无页面级溢出；不使用汉堡折叠菜单（入口始终可见、无开合状态、兼容 `nav[aria-label="主导航"] a:visible`）。
  - 统一检索（浮层）：触发按钮 `type="button"` 32×32（`aria-label="统一检索"`、`title="统一检索"`、`aria-expanded={searchOpen}`、`aria-controls` 仅展开时指向 `global-search-panel`）；展开时 header 内渲染 `absolute inset-x-2 top-full z-40 mt-1 sm:inset-x-auto sm:right-4 sm:w-[28rem]` 浮层，内含 `form id="global-search-panel" role="search" aria-label="统一检索"` + `sr-only` label + `#global-search`（`type="search"`，36px，`bg-topbar-field border-topbar-field-line`）+「检索」/「跳转中…」提交按钮 + 关闭按钮（`aria-label="关闭检索"`）；展开自动聚焦并全选输入；`Esc` 仅在焦点位于浮层内或触发按钮上时 `preventDefault`+`stopPropagation` 并归还焦点，焦点在其他位置时只收起不阻止传播（忽略 `isComposing`/`defaultPrevented`）；点击外部收起；关闭按钮归还焦点并清空 `searchError`；`afterNavigate` 在路由/历史变化时自动收起浮层；提交保留 `parseSearchQuery(searchInput)` 与既有六种输入跳转，成功后收起并聚焦触发按钮，失败设 `searchError`（`goto` 失败/中止仅在 `searchOpen` 仍为真时设置，重新展开 `toggleSearch` 清空旧错误）；检索错误只在浮层内显示一处（`role="alert"`，关闭浮层清空；`logoutError` 横幅独立、不共存于正常检索流程），`logoutError` 仍在 header 下方。
  - skip link「跳到主要内容」→ `#main-content`，`<main id="main-content" tabindex="-1">` 兜底类名 `mx-auto w-full min-w-0 max-w-[1600px] flex-1 scroll-mt-20 p-3 sm:p-4 lg:p-6`，并由 `<header bind:clientHeight={headerHeight}>` 实测单行 sticky header 高度后写 inline `style="scroll-margin-top: ${Math.ceil(headerHeight) + 16}px"`（`headerHeight` 为 0 时不写，用 `scroll-mt-20` 兜底），确保 Enter 后滚动落点在 header 下方（320 同样保留）；页脚为 `AppFooter`（产品名 +「关于与许可」链接 + MaxMind/DB-IP 署名，由 `AppShell` 与 `/about` 匿名独立框架渲染），完整许可与规则源署名在 `/about`，登录页底部有 `/about` 入口。顶栏不新增传感器/摄取状态指示（仍在总览页 `OverviewHeader`）。
  - 主题与 token：浅色顶栏 token 改为 `topbar #f8fafc / topbar-line #cbd6e0 / topbar-ink #0c1720 / topbar-muted #4b5c69 / topbar-accent #0b6e4f / topbar-field #ffffff / topbar-field-line #7b8b9a`，深色覆盖不变（`#08111a/#1c3142/#f1f5f9/#9fb0be/#3bf0b0/#0b1723/#54738a`）；`THEME_COLORS.light = '#F8FAFC'`，`app.html` 预绘脚本 light theme-color `#F8FAFC`、dark `#071019`；`ThemeToggle` 仅顶栏变体（`variant === 'topbar'`）文字 `<sm` 隐藏（仅图标；登录页 `variant="page"` 所有宽度保留文字），其余 aria 不变。
  - 纯逻辑与单测：`isNavActive(pathname, href)` 在 `web/src/lib/nav.ts`（`nav.test.ts`）；新增 `web/src/lib/components/appshell-topbar.test.ts`（9 个用例，读 Svelte 源码锁定单行布局/响应式退化/右侧区顺序/浮层与 a11y/无硬编码色值）；更新 `theme/tokens.test.ts`（浅色顶栏 token、深色 7 个 topbar token 精确值与 `topbar-accent` on `topbar-field` ≥4.5、对比度、`topbar-line #cbd6e0`、`app.html` `#F8FAFC`）与 `theme/theme.test.ts`（`THEME_COLORS` light `#F8FAFC` 与 `theme-color` 同步）。未新增语义 token 名称；后端/API/OpenAPI 未改。
- **已核对但本阶段不修的已知缺口（记录于此）**：
  - `/alerts` 初始筛选保持全保留期（空 `from`/`to`），不自动写入时间预设；告警时序默认独立显示最近 7 天。这是为保持 `auth-flow.spec.ts:107-110`「重置筛选后 URL search 为空」契约的已确认偏差，不把两者统一到最近 7 天。
  - `/events` 事件类型标签页目前只有 `role="tablist"`/`role="tab"`/`aria-selected`，没有 `role="tabpanel"`/`aria-controls`；文档只承诺保留现有 tab 角色与文案。
  - **筛选激活态**：`/alerts`、`/events`、`/flows`、总览/筛选视图页头窗口分段及告警时序范围按钮的激活 chip 使用 `border-primary-line`（浅绿细边），未统一为文档示例中的 `border-primary`；本次不改代码，记为已知偏差。
  - **数字列右对齐**：表格数字/ID/时间等已使用 mono/tabular-nums，但 `num` 列右对齐尚未覆盖 `/alerts` 的「事件 / 告警」列与 `/flows` 的字节列。
  - `/alerts` 的处置读数条不展示误报（`false_positive`），只在驾驶舱处置进度中展示；时间预设目前是 `aria-pressed` 按钮组，不是完整 radiogroup。
  - `/flows`、`/events`、`/login` 不在 `responsive.spec.ts` 自动矩阵，S5 需手测 720–1920 或另议扩展测试；除顶部导航由 `top-nav.spec.ts` 覆盖 320×640 外，1280 宽、其余页面 320/375 窄屏与部分窄屏组合未人工复查。
  - 筛选视图 URL 显式带 `from/to` 时，页头不再显示窗口分段控件，需要移除「时间范围」chip 才能回到预设窗口切换；总览告警趋势图的未知级别不单独堆叠（仅总数与图下注记；页头时间分布条另以中性色「其他级别」段展示）。
  - 流量协议最多 12 条但 `chartPalette.eventType` 仅 10 色，第 11/12 条循环复用第 1/2 色（不影响文本/计数区分；如需唯一色需扩展色板 token）。
  - 真实浏览器打印预览/PDF 的 `beforeprint` 到 ECharts 重绘时序、Linux 打印/PDF 与真实打印机未做人工端到端验证（打印调色板与 motion 只有单测与 CSS `@media screen` 回落）。
  - 显式 `from/to` 的「自定义时间范围」UI、Sankey 资产组 DOM 按钮键盘操作、`prefers-reduced-motion` 下 ECharts 重绘无专门 E2E（由单测/静态覆盖）；现有 responsive E2E 为 1920/1440/1366/1080/720 五视口六页面无横向溢出 + KPI 网格断言；顶部导航与单行顶栏由 `top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例）覆盖（1920/1440/1080/720 视口、1440/1080 控件同行与完整导航、720 与 320×640 窄视口中「设置」位于导航可视范围内并可点击、320 显式断言导航容器 `scrollWidth > clientWidth`/`scrollLeft > 0`、导航顺序/`aria-current`/点击、Tab 顺序、skip link hash/焦点与 `mainTop >= headerBottom - 2`/`scrollMarginTop >= headerHeight + 2`、顶栏既有元素 1440/720/320 包含搜索/主题/退出/开放模式与 skip-link 流程）；搜索浮层由 `topbar-search.spec.ts`（8 个用例，含关闭按钮、640×900 视口、路由/历史关闭浮层与错误提示总数）覆盖；主题由 `theme.spec.ts`（2 个用例）覆盖浅/深顶栏颜色与搜索输入背景；规则源显示由 `rule-source-labels.spec.ts` 覆盖设置页/规则页功能化中文名与说明、`/about` 许可入口、禁用/未配置访问密钥源仍显示与 1920/720 深浅主题无溢出；总览时间分布条由 `overview-timeline.spec.ts`（11 个常规用例 + 1 个受 `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例）覆盖 24h 高低峰与非对齐 13/25/8 桶、窗口切换、全零与筛选视图空态、tooltip 键盘/click+mouseleave 定位、未知级别 other 段、深浅主题与 1440/1080/720 视口无横向溢出、选中时间窗按钮四边边框与右边界命中（含键盘聚焦相邻按钮时 inset 焦点轮廓 `focus-visible:outline-offset-[-2px]` 与选中态四边边框共存，不依赖抬高 z-index）、刷新中页头控件与时间轴几何稳定（深浅主题，可控制挂起/放行响应）、预设与自动 60s 切换时页头控件宽度稳定；InfoHint 说明浮层由 `info-hint.spec.ts`（15 个常规用例 + 1 个截图用例）覆盖试点两处、sr-only 常驻描述、portal、Escape 焦点策略（焦点移出后事件不被吞）、NtpPanel 真实确认对话框共存、滚动守卫、8px 水平夹紧/居中与短视口翻转、20px 根字号 320/1024 不溢出；关于与许可页由 `about-license.spec.ts`（5 个用例）覆盖 `/about` 匿名/登录/开放模式、页脚精简与后端不可达/503 降级；告警详情抽屉重排与地理信息小节由 `alert-detail-layout.spec.ts`（11 个常规用例 + 1 个受 `SENTINEL_ALERT_DETAIL_SHOTS_DIR` 控制的截图用例）覆盖四组摘要/中性 DOM key/折叠与增量展开末批焦点、标题初始焦点与 Tab 循环、抽屉打开时页面级快捷键屏蔽、InfoHint 优先消费第一次 Escape、空关联单处提示、关联行切换后关闭焦点归还列表行、时间线末批焦点与 1440/720/320 深浅主题无横向溢出；签名中文化由 `signature-localization.spec.ts` 覆盖真实 ThreatFox 模板中文与模板未命中带品牌英文告警、抽屉“原始数据”展开与原始告警记录加载后可见文本/DOM 属性无禁词、规则有效性中文搜索；E2E spec 此前合并共 21 个（含 `no-upstream-names.spec.ts`，断言关键页面不出现开源名，排除 `/about` 与页脚合规区），本轮新增统一保存 `save-flow.spec.ts`（8 个用例 + `e2e/mocks.ts` 重启/operations/health mock，既有 `ntp-settings`/`service-control`/`rules-auth-key`/`auth-flow`/`open-mode`/`top-nav` 更新为队列语义）后共 22 个 spec；大屏单分支新增 `screen.spec.ts` 亦为 22 个 spec；合并 #29/#30 与大屏后最终门禁：Vitest 73 个测试文件 / 941 个用例全部通过、Playwright E2E 23 个 spec / 100 passed（设 `SENTINEL_SCREEN_SHOTS_DIR` 时 101 passed）（历史基线：合并 #29/#30 后最终 Playwright 22 个 spec / 92 passed、Vitest 67 个测试文件 / 881 个用例；大屏单分支 Vitest 66 个测试文件 / 806 个用例、Playwright 22 个 spec / 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 93 passed）。已知缺口：角色不一致（`effective_role !== role`）的种子账号 E2E 未覆盖（靠 `wide:inline` 断点与源码断言保证 1080 隐藏）；Firefox/Windows 经典滚动条环境未实测（导航链接靠容器 `items-stretch` 自适应高度缓解裁切）；`Esc` 与告警抽屉/对话框同时在焦点的组合场景：搜索浮层靠实现与 `window` 冒泡探针覆盖（InfoHint 与 NtpPanel 确认对话框的共存已由 `info-hint.spec.ts` 覆盖），告警抽屉的初始焦点/Tab 循环/Escape 单次关闭/焦点归还已由 `alert-detail-layout.spec.ts` 覆盖；抽屉与搜索浮层同时打开的组合仍未专门覆盖。统一暂存队列仅存在浏览器内存（刷新/关闭会丢失未保存更改，`beforeunload` 不保证弹窗），真实重启与 NTP 主机下发在 E2E 用路由 mock 覆盖。安全态势大屏已知缺口：三维地球依赖 WebGL（无 WebGL/上下文丢失时显示中文降级），国家标签最多 10 个且可能重叠，SSE 重连竞态由首次 `open`/补拉兜底但无专门真实断连 E2E，固定全屏布局仅按 1280×720 及以上视口验证。
  - 以上不把未验证项写成已验证，后续需要单独开变更。
  - 告警 UI 三处修复（2026-12-24）实际验证：`pnpm -C web lint` 0 errors、`svelte-check` 0 errors / 0 warnings、全量 Vitest **79 个测试文件 / 1016 个用例**全部通过、定向 Playwright `alert-groups` + `settings-form-layout` **8 passed（57.5s）**；全量 E2E 本次未重跑（测试服务器负载受控），不要写成全量通过。

**2026-12-21 增量：统一暂存内核与顶栏保存的单测/E2E 与已知缺口**

- 新增单测：`web/src/lib/pending/queue-core.test.ts`（同组字段合并/后写覆盖、配置与 NTP 并项、secret 三态透传、整份替换与互斥、动作目录/去重/依赖、成功清除与失败保留、重置 epoch、用户属主切换、`beforeunload` 守卫仅浏览器且幂等、不持久化契约）、`executor.test.ts`（固定阶段顺序、PATCH→apply→重启→健康恢复→配置后动作、无重启快速路径、手动重启与 `needs_restart` 合并一次、导入/重新生成无需 patch、重载 202 轮询、部分失败阻塞依赖与 syslog 独立执行、5xx/网络重试、apply 未知结果按 `last_apply`/`applied_version` 核对/被拒绝判失败、基线不可用保守重试、429 短等待重试一次、401/CSRF/断网全局停止、重启 150 秒超时后续跑不二次 POST、健康降级恢复、重启 409、校验本地拒绝、`business`/`rule-tasks`/`credentials` 占位阶段与自定义 handler、重启未知宽限窗口、401 暂停与恢复、epoch 竞态守卫、健康探测超时）、`save-contract.test.ts`（单飞控制器固定导出、仅内存与真实 API 适配、固定阶段标签、暂停/竞态/探测超时契约）、`save-ui.test.ts`（顶栏按钮 data/aria、中文状态、面板非模态 `role=dialog`、阶段与关键 testid、控制器接线、重启检查锁定、复制/分组、不渲染/持久化 payload、无上游名或原始字段、运行时生命周期与退出阻断）、`settings-pending.test.ts`（迁移组件不再直接调用写 API、配置/NTP 入队与替换冲突/定位、本地重置、NTP/服务/syslog 动作入队、导入/重新生成整份替换、刷新 stale、密钥模板中文别名与还原、共享控件类、既有 testid/InfoHint 保留、文案无上游名/路径）、`settings-controls.test.ts`（`.input-sm`/`.input-area`/`.checkbox`/`.radio` 与 `.field-label` 定义、用户/令牌/审计未迁移面板共享类）。
- 新增 E2E：`web/e2e/mocks.ts`（`fulfillJson`/`errorBody` 与 `installRestartMocks`：mock 重启 POST/operations/health，避免触发宿主机控制 helper；NTP apply 不在真实后端执行）与 `web/e2e/specs/save-flow.spec.ts`（8 个用例：入队零写请求→顶栏保存→PATCH→apply→按需自动重启 mock→health 恢复；撤销同步；失败保留重试；跨路由定位；退出确认；危险操作入队与保存执行）；更新 `ntp-settings.spec.ts`（队列语义/保存面板错误/定位）、`service-control.spec.ts`（确认仅入队、保存执行 mock）、`rules-auth-key.spec.ts`（入队保存/自动重启 mock/校验失败定位）、`auth-flow.spec.ts`、`open-mode.spec.ts`、`top-nav.spec.ts`（保存/队列按钮默认状态）与 `info-hint.spec.ts`。
- 计数与门禁：Vitest **67 个测试文件 / 881 个用例**全部通过（新增 `format.test.ts` 2 个用例）；Playwright E2E **22 个 spec / 92 passed**（含 `save-flow.spec.ts` 8 个用例）；`scripts/ci.sh web openapi e2e embed` 通过（lint 通过、svelte-check 0 errors / 0 warnings、OpenAPI contract up to date、embed 退出码 0）。
- 已知缺口/风险：暂存队列仅浏览器内存、不持久化，刷新/关闭会丢失未保存更改（`beforeunload` 不保证所有浏览器弹窗）；真实服务重启与真实 NTP 主机下发在 E2E 用路由 mock（避免触发宿主机 helper），真实重启恢复/超时/阻塞由 Vitest 与后续 manual/验证覆盖；重启健康等待约 150 秒，优雅停止可能更久，需用户继续等待/重试检查；apply 结果未知且基线完全不可用时保守重试可能重复应用一次（不会误判成功）；健康探测/重启检查期间设置页控件与标签锁定；未迁移域（告警处置/抑制、资产/网段、用户/令牌、规则页动作）仍即时写，后续可接入 `business`/`rule-tasks`（规则 202 任务）/`credentials`（一次性凭据）阶段与 `actionHandlers`；settings-simple 已删除版本/回滚 API 并调整响应字段（见增量 2026-12-23），内部 `config_versions` 保持不变。
- 截图：本轮深浅主题 1440/720/320 设置页与保存队列面板截图另行留存，不随仓库提交。

### 8.2 风险与并行协作

1. **颜色/类名断言单测需阶段 2 同步更新**：不是改 E2E 选择器，而是把硬编码旧色更新为新 token；具体见 8.3。E2E 不应为视觉改版改断言结构。
2. **设置与规则源并行改动**：另两个会话正在改 settings/rules 与规则源；合入后先 rebase 本分支，再落 S3/S4。冲突重点在 `SettingsForm.svelte`（Auth-Key/规则源表单）和 `RuleSourcesPanel.svelte`（只读展示）；`RuleSourcesPanel` 只重放展示列表样式，不搬入 Auth-Key；尽量把纯 token/类名替换与业务变更分开提交，冲突时以对方最新逻辑为准，只重放样式。
3. **danger hover 迁移（两类）**：新 token 下 `danger == sev1`，实心确认按钮必须逐处替换旧 `hover:bg-sev1` 为 `hover:bg-danger-hover`，基线 `b43d974` 共 9 个文件 10 处位置（含 PR #13 `ServiceControlPanel.svelte:381,509`，见 2.1 与 8.5 的逐文件标注）；`ServiceControlPanel` 的触发按钮用 tint `.btn-danger`、确认按钮用实心 `.btn-danger-solid`；`.btn-danger`（约 34 处 tint 触发按钮）保持浅底，只改 `border-color/color: var(--color-danger-hover)` + `background: var(--color-danger-hover-bg)`（新增 `--color-danger-hover-bg: #FAD9D4`），不要全改实心；不能只改 token 不改按钮类。
4. **单行顶栏与响应式退化**：header 固定单行不换行（禁止 `flex-wrap`、禁止裁切或把文字缩成不可读）；品牌按断点退化（`<md` 仅图标、`md+` 词标、`wide+` 副标题），导航图标仅 `wide+` 显示，1440/1080 完整显示、更窄只在导航容器内 `overflow-x-auto` 横向滚动，不能把页面撑出横向滚动条；统一检索改由放大镜按钮展开绝对定位浮层，不再占用顶栏宽度（不删 `role="search"`/`#global-search`/提交按钮，输入框只在浮层展开时渲染）；导航链接不固定 `h-14`（容器 `items-stretch` 自适应高度，缓解经典滚动条占用底部导致裁切）；`ThemeToggle` 仅顶栏变体文字 `<sm` 隐藏（登录页 `variant="page"` 所有宽度保留文字），保留按钮的 `aria-label`/`title`。实现后必须在 1920/1440/1080/720/320 检查无页面级溢出且 skip link 落点正确。
5. **长内容撑宽**：TOML/JSON/规则 diff、IPv6 端点、长 URL、tab 栏和审计表是 720px 溢出高风险点；统一 `min-w-0`、`break-words`/`break-all`、终端块内部 `overflow-auto`，容器不能向外溢出。
6. **终端块范围**：严格限制在第 4.2 节四处；双主题下普通页面/面板由语义 token 自动变深或变浅，不要借主题切换把设置 diff、日志摘要或抽屉整块改终端块。AlertDrawer 允许原始告警记录、原始数据 JSON、载荷/响应的文本与 Hex、抓包 SHA-256 与 AI 上下文使用 `.term-block`（其余区块保持语义表面）；终端块内也要满足 ≥4.5:1 文字对比度。
7. **Tailwind `rounded-*` 残留**：`--radius-sm/md/lg` 归零不会消掉 `rounded-full`；需全局检查并逐项保留仅允许的 LED / 语义圆形。装载骨架 `animate-pulse` 是否保留为现有加载状态可保留，但不新增装饰动画。
8. **CSP 与 data URI**：不新增 JS 库、不引入外部字体/图标库/CDN；SVG 全部内联；ECharts 仍按现有动态 import 加载。实现阶段避免 CSS/data URI 背景和图标，草图 `scifi-console.html` 自包含所用的 data URI 仅草图使用，不复制进生产代码；登录页网格用内联 SVG，避免 CSP 额外放行。`app.html` 的主题预绘内联脚本依赖 CSP 现状的 `'unsafe-inline'`，未来收紧需 hash/nonce 或外置（`docs/KNOWN_ISSUES.md` §2.2）。
9. **ECharts tooltip 实现**：所有 tooltip option 统一加 `borderRadius: 0` + `extraCssText: 'border-radius:0;box-shadow:none;'`（Sankey/环图/趋势/告警时序），并把 `dashboard/charts.ts` 趋势 `option.color` 同步 `['#2E7D5B','#A51F15']`、`alerts/chart.ts` 同步 `['#2E7D5B','#A51F15']` 及系列色；对应 `charts.test.ts`/`chart.test.ts` 同步断言。
10. **`.input:focus-visible` 覆盖**：`app.css:114-116` 的 `outline:none` 与 `.input` 的 `focus:outline-none focus:ring-[3px]` 必须删除/改写，恢复 2px 可见 focus outline（兼容 Windows 高对比）；所有输入/按钮的 focus-visible 都走同一可见方案。
11. **工作量与清点口径**：逐项清点为 38 个 Svelte 文件（含 PR #13 的 `ServiceControlPanel.svelte`）+ `web/src/app.css` + 4 个必改 TS 模块 + 3 个必改单测 = **46 个必改路径**；另有 5 个条件检查路径（`lib/dashboard/format.ts`、`lib/rules/effectiveness.ts`、`lib/rules/effectiveness.test.ts`、`lib/alerts/format.test.ts`、`lib/assets/model.test.ts`），共 **51 个核心路径**；`PlaceholderPage.svelte` 与 `app.html` 为合入后确认的可选文件，不计入（详见 8.5）。预计 **7–9 人日**：S0 0.5–0.75、S1 1–1.5、S2 1.5–1.75、S3 1.5–2、S4 1.75–2、S5 0.75–1；S2/S3 因 dashboard 10 文件与 rules/assets/sensor 徽标/面板逐文件核对、图表与单测同步而偏重，风险仍在响应式回归、两个并行组件 rebase、危险按钮 hover 遗漏与 E2E 视口核查。

### 8.3 单测颜色/类名断言更新清单

阶段 2 需同步更新这些断言（仅期望值，不改测试意图）；3 个必改单测与 3 个条件检查单测分开列出：

**必改单测（3）**

| 文件 | 当前断言 | 新期望 |
| --- | --- | --- |
| `web/src/lib/alerts/chart.test.ts:37` | `option.color` 为 `['#0e5a8a', '#b42318']` | `['#2E7D5B', '#A51F15']`（chart-trend、danger），并保留系列名/类型/数据断言；可补 tooltip `borderRadius: 0`/`extraCssText` 断言 |
| `web/src/lib/dashboard/format.test.ts:53-58` | 四状态段色 `['#c56a00','#0e5a8a','#6b7b88','#1e7a4d']` | `['#B45309','#1F5FBF','#5B6B78','#0B6E4F']`（st-open/ack/closed/fp）；来源是 `alerts/format.ts` 的 `TRIAGE_STATUS_COLORS` 导入，不是本地常量 |
| `web/src/lib/dashboard/charts.test.ts:113-124,240-252` | 断言 Sankey 节点颜色/标签、环图 `eventTypeColor` 与标签；依赖 `EVENT_TYPE_PALETTE` 索引 | 标签不变；补全 10 个已知 event_type → `chart-1..10` 精确映射、未知类型确定性回退；未分组节点 `itemStyle.color === '#5B6B78'`；未知 kind 仍用 `SANKEY_FALLBACK_META`（「其他」）；趋势 `option.color === ['#2E7D5B','#A51F15']`、tooltip `borderRadius: 0`/`extraCssText`；继续通过导出的常量断言更稳 |

**条件检查单测（3，仅当实现触及对应输出时同步）**

| 文件 | 当前断言/现状 | 同步要求 |
| --- | --- | --- |
| `web/src/lib/alerts/format.test.ts:44-52,121-133` | 只断言 `triageStatusMeta`/`statusActionLabel`/`triageNoticeLabel` 的 label，未断言 `severityBadge` 或 `className` | 若新增/修改 `severityBadge().className` 或 `triageStatusMeta().className`（去掉 `text-st-*`）断言则同步；至少保证现有 label 断言不改 |
| `web/src/lib/assets/model.test.ts:20-28` | 只断言 `criticalityMeta` 的 label | 若断言 `criticalityMeta` 的 className 则同步薄边 `border-sev1-line bg-sev1-bg text-sev1` 等，不得再出现 `bg-sev1 text-on-primary` |
| `web/src/lib/rules/effectiveness.test.ts:60-65` | `verdictMeta('no_hits').className` 含 `ink` | 保持 className 含 `ink`（如 `text-ink`/`text-ink-3`），避免断言失配；不改测试意图 |

同时 `web/src/lib/alerts/format.ts:228-234` 的 `TRIAGE_STATUS_COLORS` 与新 `--color-st-*` 对齐（`#B45309/#1F5FBF/#5B6B78/#0B6E4F`）；`web/src/lib/dashboard/format.ts` 从 `alerts/format.ts` 导入 `TRIAGE_STATUS_COLORS`，不要复制本地常量；`web/src/lib/dashboard/charts.ts` 的 `EVENT_TYPE_PALETTE`（`chart-1..10`）/Sankey 色（含未分组特判）/坐标轴色/tooltip 与 `web/src/lib/alerts/chart.ts` 的 ECharts 样式同步新 token。

**2026-12-20 增量：双主题与总览单测（新增/更新；此前隔离远端 `pnpm test` 真实输出为 51 文件 / 587 tests，最终全量门禁由 `scripts/ci.sh` 验证）**

- `web/src/lib/theme/theme.test.ts`：默认深色、key `sentinel.theme.v1`、`normalize/parse/apply/set/toggle/sync` 与存储异常回退、`theme-color` 同步；print-aware 用例覆盖 `resolveChartTheme` 打印强制浅色、`chartThemeStore` 派生、`initPrintTheme` 监听 `matchMedia('print')`/`beforeprint`/`afterprint`、幂等与无 window 安全空操作。
- `web/src/lib/theme/motion.test.ts`：`applyMotionPreference` 在 reduced motion 下返回 `animation: false` 且不修改原 option、非浏览器环境安全。
- `web/src/lib/theme/tokens.test.ts`：解析 `app.css` 与 `app.html`，校验浅/深 token 完整性与对齐、`@media screen` 作用域、`color-scheme`、浅/深 `chartPalette` 与 token 一致、两套 WCAG 对比度阈值（正文/语义文字、按钮与 chip hover、级别对徽标底、信号条对表面与 `line` 轨道、`topbar-field-line` 对 `topbar-field`、`topbar-line` 装饰值等，见 §1.2）及 `app.html` 主题预绘脚本（默认深色、theme-color、无外链脚本、位于 `%sveltekit.head%` 前）。该测试**不**校验 `prefers-contrast` 或打印样式（打印由 `theme.test.ts` 覆盖）。
- `web/src/lib/theme/palette.test.ts`：`chartPalette()` 默认深色、深浅分布、全部 hex 合法、10 个事件类型色互异、状态/级别键完整。
- `web/src/lib/theme/contrast.ts`：WCAG 相对亮度/对比度 helper（供 token/palette 测试）。
- `web/src/lib/overview/{window,mode,format,filters,charts,requests}.test.ts`：窗口枚举解析/序列化（默认 24h 省略）、总览/筛选模式判定（15 个参数任一非空或校验失败进筛选视图，含 `proto`）、中文 chips 与单删（`untriaged`→「未处置」）、格式化（北京时间、事件延迟、协议标签、级别行标签、采集状态、刻度轴、未知级别「未知」行/趋势注判断、`overviewProtocolRows` 保留 12 条不截断、应用层空 top 文案）、堆叠趋势图 option（深浅色板/空数据）、自动刷新 tick 与 `autoRefreshResetKey`（视图/窗口/筛选/手动刷新触发重置）。
- 更新：`dashboard/charts.test.ts`（色板随 theme 参数、Sankey 深浅映射、tooltip 颜色/方角）、`alerts/chart.test.ts`（告警时序双主题）、`alerts/format.test.ts`（`TRIAGE_STATUS_COLORS` 改 `var(--color-st-*)`）、`dashboard/format.test.ts`（状态段色为 CSS 变量）、`dashboard/params.test.ts`（`window` 与旧参数共存、`windowPresetRange` 1h/24h/7d 精确 RFC 3339 范围、`buildDashboardWindowQuery` 无显式 from/to 时下发预设范围/显式 from/to 优先、`dashboardFilterKey` 含 preset 与显式范围）、`auth/login.test.ts`（`DEFAULT_LANDING='/dashboard'`）。

**2026-12-20 增量：顶部导航单测**

- 新增 `web/src/lib/nav.test.ts`：9 项导航顺序与中文标签（总览、告警处置、流量、事件、规则、资产、追踪、传感器、设置）、href 唯一且每项有描述；`isNavActive` 覆盖精确路径、嵌套子路径肯定断言单列（`/alerts/alert-123`、`/dashboard/`、`/dashboard/overview`、`/settings/users`）、相似前缀兄弟路径不误判（`/alertsx`、`/dashboardx`、`/flows-archive`、`/sensored`）、根路径与 `/login` 不激活总览、无关目标不激活。本轮 Vitest 通过（合并 #19 的 `layout.test.ts` 后；合并 #21 与单行顶栏改造后全量为 56 文件 / 642 用例全部通过，合并 #23 后为 57 文件 / 675 用例全部通过；新增 InfoHint 后为 58 文件 / 699 用例全部通过；关于与许可页后为 58 文件 / 681 用例全部通过；最终为 59 文件 / 731 用例全部通过；合并 #29/#30 与 /screen 后 Vitest 73 个测试文件 / 941 个用例全部通过）。E2E `top-nav.spec.ts` 当前 6 个用例（合并 #21 `rule-source-labels.spec.ts`、单行顶栏新增 `topbar-search.spec.ts`、总览时间分布条 `overview-timeline.spec.ts`、InfoHint `info-hint.spec.ts`、关于与许可页 `about-license.spec.ts` 与 `no-upstream-names.spec.ts` 后 spec 合并共 19 个，最终 19 spec / 72 passed；告警详情抽屉重排新增 `alert-detail-layout.spec.ts` 后 20 个（20 spec / 81 passed）；该结果为签名中文化切片前结果，新增 `signature-localization.spec.ts` 后 21 个 spec，合并后 Playwright 21 个 spec / 84 passed；合并 #29/#30 后加入 `screen.spec.ts` 共 23 个 spec，Playwright 23 个 spec / 100 passed（测试服务器 20.99 隔离目录实跑约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed）；Vitest 73 个测试文件 / 941 个用例全部通过）。

**2026-12-20 增量：单行顶栏与顶栏主题单测**

- 新增 `web/src/lib/components/appshell-topbar.test.ts`（9 个用例，Vitest/node 读取 `AppShell.svelte`/`ThemeToggle.svelte` 源码）：顶部布局契约 3 项（唯一 sticky header token 类与 `bind:clientHeight`、唯一 `nav[aria-label="主导航"]` 无 `border-t`、header 行无 `flex-wrap` 且品牌/导航/右侧区同排、品牌 `<md` 隐藏词标与副标题 `wide:block`、导航链接不固定 `h-14`（容器 `items-stretch`）与图标 `wide:block`、右侧区顺序与退出按钮 `px-2`、用户名 `max-w-24`/`xl:max-w-32` 且无 `max-w-32`、「账号角色 …」`wide:inline` 且无 `md:inline`、skip link/`#main-content`/动态 `scroll-margin-top`/`scroll-mt-20`）；搜索浮层契约 4 项（放大镜触发按钮 `aria-label`/`title`/`aria-expanded`/`aria-controls` 仅展开时指向面板、浮层 `absolute`/`top-full`/`sm:w-[28rem]` 与 `form role="search" aria-label="统一检索"`/`#global-search`/关闭按钮、复用 `parseSearchQuery`/`resolve('/flows')`/`resolve('/events')`、不存在外部错误条（无 header 下方 `searchError` 渲染分支）、`afterNavigate` 与 `closeSearch` 清空 `searchError`、`tick()` 自动聚焦与 `select()`、`Escape` 忽略 `isComposing`/`defaultPrevented` 且仅焦点在浮层/触发按钮时阻止并归还、其他焦点 `closeSearch(false)`、`pointerdown` 外部点击、清理监听）；无硬编码色值 2 项（AppShell/ThemeToggle 不含 hex/rgb/oklch；ThemeToggle `labelClass` 按 `variant === 'topbar'` 区分、顶栏 token 类与 aria 属性）。
- 更新 `web/src/lib/theme/tokens.test.ts`：浅色 topbar token 期望改为 `#f8fafc/#cbd6e0/#0c1720/#4b5c69/#0b6e4f/#ffffff/#7b8b9a`；新增深色 7 个 topbar token 精确值断言（`#08111a/#1c3142/#f1f5f9/#9fb0be/#3bf0b0/#0b1723/#54738a`）；`topbar-field-line` 同时断言对 `topbar-field` 与 `topbar` ≥3:1；`topbar-ink`/`topbar-muted` 对 `topbar-field` ≥4.5:1；`topbar-accent` on `topbar-field` ≥4.5:1；新增浅色顶栏与黑底 >10:1、深色顶栏与白底 >10:1 且两者不同；`topbar-line` 装饰值断言 `#cbd6e0`；`app.html` 预绘脚本 theme-color 断言 `#F8FAFC`。
- 更新 `web/src/lib/theme/theme.test.ts`：`THEME_COLORS` 为 `{ dark: '#071019', light: '#F8FAFC' }`，`themeColor('light')`、`applyTheme('light')`、init/toggle/sync 后 `meta[name=theme-color]` 均断言 `#F8FAFC`。
- 计数：本轮新增/修改的 Vitest 共涉及上述 3 个测试文件（`appshell-topbar.test.ts` 新增 9 个用例，`tokens.test.ts` 新增 1 条 token 断言并更新浅/深顶栏校验、`theme.test.ts` 同步）；2026-12-20 审查修复后复测：`scripts/ci.sh web openapi` 退出码 0（lint 通过、svelte-check 0 errors / 2 条既有 `AlertDrawer.svelte` warning、Vitest **57 个测试文件 / 675 个用例全部通过**（新增 1 条 token 断言，并入 #21 规则源说明测试，并含 #23 时间分布条与布局/契约用例）、OpenAPI contract up to date）；`scripts/ci.sh e2e` 退出码 0（Playwright **51 passed**，约 1.9m，含 `rule-source-labels.spec.ts` 2 个用例与 `overview-timeline.spec.ts` 8 个常规用例，无失败、无 ClickHouse 超时）；`scripts/ci.sh embed` 合并前退出码 0（web build 成功、release 构建通过，`_app/immutable/entry/start.DzDS_K1M.js` 嵌入 `target/release/sentinel` 且无 `NO_WEB_BUILD` 占位）；最终复测日志保存在受控测试环境（上一轮日志亦保留；最终为 Vitest 59 文件 / 731 用例、Playwright 19 spec / 72 passed 的签名中文化切片前结果，告警详情抽屉重排新增 `alert-detail-layout.spec.ts` 后为 20 spec / 81 passed，新增 `signature-localization.spec.ts` 后 21 个 spec，合并后 Vitest 60 个测试文件 / 746 个用例、Playwright 21 个 spec / 84 passed；合并 #29/#30 与 /screen 后共 23 个 spec，Vitest 73 个测试文件 / 941 个用例全部通过，Playwright 23 个 spec / 100 passed（测试服务器 20.99 隔离目录实跑约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed），见 §4.3 与文末增量）。

**2026-12-20 增量：总览页头时间分布条单测与 E2E**

- 新增 `web/src/lib/overview/timeline.test.ts`：覆盖告警与流量点按 epoch 网格合并与部分首尾桶裁剪（13/25/8 及对齐 12/24/7）、同网格重复点累加、乱序输入排序、窗口外点过滤、6 位微秒 RFC3339 解析、60 桶/400 刻度防御上限（超限回退空桶/空刻度）、告警堆叠按 sev1..4 自下而上与 22px/2px 高度、未知级别「其他级别」顶段（部分未知、全未知、`count < sum` 取 sum、重复同网格 + 未知组合，各段高度和等于柱高）、流量按 flows 缩放 6px/1px（不受 bytes 影响）、全零桶高度与 `timelineIsEmpty`、1h/24h/7d 对齐刻度与端点、7d UTC 日桶边界显示北京时间 08:00、tooltip 字段与中文 `aria-label`（存在未知时追加其他级别）、窗口级汇总文案前缀「时间分布（北京时间）：」（含全零/无流量/无数据/仅流量）。前端 Vitest `pnpm -C web test` 在时间分布条切片为 57 test files / 675 passed（`timeline.test.ts` 28 个用例，含重复同网格 + 未知组合）；最终为 59 test files / 731 passed（含 `infohint.test.ts` 与 `no-upstream-names.spec.ts`）。
- 更新 `web/src/lib/components/overview/layout.test.ts`：时间条静态契约覆盖根节点 `role="group"`/非 `aria-hidden`、`data-testid` 钩子、SVG `aria-hidden`、`focus-visible`/Escape/鼠标与焦点事件、主题 token（含 `--color-ink-4`）、tooltip `id="overview-timeline-tooltip"`/`aria-describedby`/`w-[min(18rem,100%)]`/`top-full`/`pointer-events-none`/`print:hidden`、`motion-reduce:transition-none`、无 echarts 依赖、`OverviewHeader` 仅在非 customRange 传 `timeline`、`dashboard/+page.svelte` 仅总览模式传当前 overview 的 trend/window。
- 后端覆盖：`crates/sentinel/src/api/overview.rs` 单测补对齐/非对齐窗口桶数、固定预设桶数小于 `MAX_TREND_BUCKETS=366`、零填充、乱序桶与 totals 求和；`crates/sentinel/tests/overview.rs` 的 ignored 真 ClickHouse 用例补 `traffic.trend` 与 `alerts.trend` 同网格、7d UTC 午夜桶、1h 300s 对齐、桶求和等于 totals 及 `[from, to)` 半开边界（经 `#[doc(hidden)] load_traffic_overview_window`）。
- E2E：新增 `web/e2e/specs/overview-timeline.spec.ts`（8 个常规用例 + 1 个受 `SENTINEL_TIMELINE_SHOTS_DIR` 控制的截图用例），当时 `web/e2e/specs/` 共 16 个 spec（InfoHint 加入后共 17 个）；隔离远端全量 `scripts/ci.sh e2e` Playwright 51 passed（约 1.9m；新增 8 个时间条用例 + 既有 15 spec 43 个用例无回归），`pnpm -C web lint`、`pnpm -C web build` 通过。覆盖 24h 高低峰与最小高度、非对齐 1h/24h/7d 的 13/25/8 桶与首尾窄桶、窗口切换、全零与筛选视图空态、tooltip 键盘 Tab/Escape/blur/click+mouseleave 与端点行下方定位、未知级别 other 段与 tooltip/aria、深浅主题 fill/stroke、1440×900/1080×1080/720×900 无横向溢出与 pageerror；截图用例 mock `/api/v1/overview` 场景输出 8 张截图到 `本机临时截图目录`。

### 8.4 分片实施计划

| 片 | 内容 | 主要文件 |
| --- | --- | --- |
| S0 | 新 token → 语义类（含 danger-hover、焦点覆盖修正）→ AppShell 顶栏/横向导航/图标/搜索/账号 → 登录页 | `app.css`、`AppShell.svelte`、`routes/login/+page.svelte` |
| S1 | `/alerts` 全页 + AlertDrawer + AlertTimeseries + 告警图表色/严重徽标/状态色 + 单测 | `routes/alerts/+page.svelte`、`AlertDrawer.svelte`、`AlertTimeseries.svelte`、`lib/alerts/chart.ts`、`lib/alerts/format.ts`、`lib/alerts/chart.test.ts`（条件：`format.test.ts`） |
| S2 | `/dashboard` 页面与 9 个组件 + `chart-1..10`/Sankey/趋势/tooltip + 单测；`/flows`、`/events`（偏重） | `routes/dashboard/+page.svelte`、`components/dashboard/*`（9）、`lib/dashboard/charts.ts`、`lib/dashboard/format.ts`（条件）、`lib/dashboard/charts.test.ts`、`lib/dashboard/format.test.ts`、`routes/flows/+page.svelte`、`routes/events/+page.svelte` |
| S3 | `/rules`（+3 组件）与 `/assets`（+3 组件）与 `/sensor`（+SensorStat）+ 严重/关键级别徽标 + 危险按钮 hover（偏重）；合入前先 rebase 规则源改动 | `routes/rules/+page.svelte`、`components/rules/*`、`lib/rules/effectiveness.ts`（条件）及单测（条件）、`routes/assets/+page.svelte`、`components/assets/*`、`lib/assets/model.ts` 及单测（条件）、`routes/sensor/+page.svelte`、`components/sensor/SensorStat.svelte` |
| S4 | `/settings` 与 11 个 settings 组件（含 `NtpPanel`）+ Auth-Key/终端块/diff/危险按钮 hover（含 `ServiceControlPanel`）；合入前先 rebase settings 改动 | `routes/settings/+page.svelte`、`components/settings/*`（11） |
| S5 | 自动矩阵 720–1920 核查（6 页）+ 手测 `/flows`、`/events`、`/login` 720–1920、E2E/视觉回归、修正残留圆角/阴影/溢出与危险按钮漏改 | 全站 + `web/e2e/specs/*` 只跑不改语义；色值单测已在 S1–S4 更新 |

### 8.5 预计改动文件清单

按目录分组，区分 **必改（46）** 与 **条件检查（5）**，共 **51 个核心路径**；末尾 2 个可选确认文件不计入。标「S0–S4」为实施片，`app.css` 属 S0 并贯穿全站。

**样式与外壳（3 必改）**

- `web/src/app.css` — S0 新 token（含 `danger-hover`/`danger-hover-bg`/`line-strong`/signal/chart-1..10/topbar-field/grid/brand）、语义类（含 `.check-row`/`.check-row-field` 与方角重绘的 `.checkbox`/`.radio`）、终端类、圆角/阴影、删除 `.input:focus-visible { outline:none }`
- `web/src/lib/components/AppShell.svelte` — S0 顶栏、品牌 SVG token、账号区、顶部横向导航（唯一 `nav[aria-label="主导航"]`）；2026-12-20 单行顶栏改造：单行不换行 header（品牌响应式退化 + 导航同行 `flex-1` 横向滚动 + 右侧区搜索放大镜/ThemeToggle/账号顺序）、统一检索改为绝对定位浮层（自动聚焦、Esc/外部点击/关闭按钮、焦点归还、错误条位置）、skip link 与 `#main-content`（`bind:clientHeight` 实测 header 高度写 inline `scroll-margin-top`，兜底 `scroll-mt-20`）、页脚改为 `AppFooter`（产品名 +「关于与许可」+ MaxMind/DB-IP 署名，完整许可在 `/about`）
- `web/src/routes/login/+page.svelte` — S0 品牌 token/文案（需确认）、`--color-grid` 网格背景、方角登录卡片、36px 输入

**告警（5 必改 + 1 必改单测 + 1 条件检查 = 7）**

- `web/src/routes/alerts/+page.svelte` — S1 页头、告警处置（8px 比例条 + 8px 刻度尺）、筛选、表格/批量条、signal 带、`text-ink` 大数字、hover 用 `hover:bg-row-hover`
- `web/src/lib/components/alerts/AlertDrawer.svelte` — S1 抽屉、时间线、关联带 signal；重设计后含 `AlertFlowRail.svelte`（流向区）及抽屉内允许的终端块（原始告警记录、默认收起的原始数据 JSON、载荷/响应文本与 Hex、抓包 SHA-256、AI 上下文）
- `web/src/lib/components/alerts/AlertTimeseries.svelte` — S1 方角面板/空态与错误态、新色
- `web/src/lib/alerts/chart.ts` — S1 时序图 `option.color ['#2E7D5B','#A51F15']`、系列色、tooltip `borderRadius: 0`/`extraCssText`、轴/标签色
- `web/src/lib/alerts/format.ts` — S1 `TRIAGE_STATUS_COLORS` 新值、`severityBadge` 薄边方角（去 `bg-sev1 text-on-primary`）、`triageStatusMeta` 去 `text-st-*`
- `web/src/lib/alerts/chart.test.ts` — S1 必改单测：颜色期望与 tooltip 断言
- `web/src/lib/alerts/format.test.ts` — S1 条件检查：新增/修改 severity/status className 断言时同步（现有 label 断言不改）

**驾驶舱（10 必改 Svelte + 1 必改 TS + 1 条件 TS + 2 必改单测 = 14）**

- `web/src/routes/dashboard/+page.svelte` — S2 页头、筛选、布局、状态提示
- `web/src/lib/components/dashboard/DashboardWorkbench.svelte` — S2 KPI 四卡（顶条 st-open/primary/danger/line-strong、数值 text-ink）与方角进度条
- `web/src/lib/components/dashboard/DashboardSankey.svelte` — S2 Sankey 面板/图例与 tooltip
- `web/src/lib/components/dashboard/DashboardTrend.svelte` — S2 趋势面板/空态
- `web/src/lib/components/dashboard/DashboardEventDistribution.svelte` — S2 环图/图例
- `web/src/lib/components/dashboard/DashboardEventTypeTable.svelte` — S2 类型表
- `web/src/lib/components/dashboard/DashboardRankings.svelte` — S2 来源/目标排名
- `web/src/lib/components/dashboard/DashboardRecentEvents.svelte` — S2 最近事件、薄边严重 badge
- `web/src/lib/components/dashboard/DashboardFilterBar.svelte` — S2 筛选栏（**2026-12-20 已删除**，由 `web/src/lib/components/overview/OverviewFilterBar.svelte` 的 chips/按钮取代，见 §5.3 与 §8.5 增量清单）
- `web/src/lib/components/dashboard/EChart.svelte` — S2 占位/错误态方角
- `web/src/lib/dashboard/charts.ts` — S2 必改：`chart-1..10` 映射与未知回退、Sankey 未分组特判 `#5B6B78`/fallback 独立、趋势 `option.color ['#2E7D5B','#A51F15']`、所有 tooltip `borderRadius: 0`+`extraCssText`、轴/标签色
- `web/src/lib/dashboard/format.ts` — S2 条件检查：确认从 `alerts/format.ts` 导入 `TRIAGE_STATUS_COLORS`，无本地色值常量
- `web/src/lib/dashboard/format.test.ts` — S2 必改单测：四状态段色新期望
- `web/src/lib/dashboard/charts.test.ts` — S2 必改单测：10 类型映射/回退、Sankey 未分组色、fallback、趋势色与 tooltip

**流量与事件（2 必改）**

- `web/src/routes/flows/+page.svelte` — S2 筛选/表格/卡片方角、hover 浅绿、语义色
- `web/src/routes/events/+page.svelte` — S2 DNS/TLS/HTTP tab 蓝下划线、筛选/表格

**规则（4 必改 Svelte + 2 条件检查 = 6）**

- `web/src/routes/rules/+page.svelte` — S3 「概览与更新」tab 名称不变、4 卡、仅检查/强制 checkbox、回滚 `btn-danger`、确认按钮 `hover:bg-danger-hover`
- `web/src/lib/components/rules/RuleSourcesPanel.svelte` — S3 只读源列表展示/表头样式（功能化中文名、说明与 `/about` 许可入口；无访问密钥/`role=list`；rebase 后改）
- `web/src/lib/components/rules/RuleEffectivenessPanel.svelte` — S3 筛选、方角迷你柱、verdict badge
- `web/src/lib/components/rules/RuleVersionsPanel.svelte` — S3 版本列表/diff（浅色 tint 规则）、可选终端块
- `web/src/lib/rules/effectiveness.ts` — S3 条件检查：`verdictMeta().className` 保持含 `ink`（现状 `text-ink-3`，无改动则不动）
- `web/src/lib/rules/effectiveness.test.ts` — S3 条件检查：保持 `verdictMeta('no_hits').className` 含 `ink` 断言

**资产（5 必改 + 1 条件检查 = 6）**

- `web/src/routes/assets/+page.svelte` — S3 资产 `article h2`、删除 alertdialog 确认按钮 `hover:bg-danger-hover`
- `web/src/lib/components/assets/AssetForm.svelte` — S3 方角表单与关键级别薄边 badge
- `web/src/lib/components/assets/AssetNetworks.svelte` — S3 网段方角 chip/操作
- `web/src/lib/components/assets/AssetProfilePanel.svelte` — S3 实际指标块/列表/分节（无 32px 表头）、方角条、薄边 badge
- `web/src/lib/assets/model.ts` — S3 必改：`criticalityMeta()` 改方角薄边 `sevN-bg/line/ink`，去实心 `bg-sev1 text-on-primary`
- `web/src/lib/assets/model.test.ts` — S3 条件检查：若新增/调整 className 断言则同步

**传感器（2 必改）**

- `web/src/routes/sensor/+page.svelte` — S3 分组、进度条、提示（不再含原始 JSON 终端块）
- `web/src/lib/components/sensor/SensorStat.svelte` — S3 指标卡方角、固定 15px/20 mono 数值

**设置（11 必改）**

- `web/src/routes/settings/+page.svelte` — S4 摘要卡（settings-simple 后仅 drift/需重启 2 卡）、6 tab（含时间同步）、底部状态/重置条、入队提示、确认按钮 `hover:bg-danger-hover`
- `web/src/lib/components/settings/ServiceControlPanel.svelte` — S4 服务控制面板（PR #13 基线）：重启 Sentinel 触发按钮用 tint `.btn-danger`、确认重启用实心 `.btn-danger-solid`，重载检测规则确认按钮 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsForm.svelte` — S4 分组 tab、表单方角、sticky 保存条、规则源列表 `role="list"` 与访问密钥 write-only 保留（rebase 后改）
- `web/src/lib/components/settings/SettingsDiff.svelte` — S4 浅色 diff（add ok-bg / del danger-bg / note warn-bg / header sunken 粗体；未变白底；settings-simple 后无调用方已删除，纯函数保留在 `settings/diff.ts`）
- `web/src/lib/components/settings/SettingsApplyResultPanel.svelte` — S4 apply 结果卡片/键列表（无 32px 表头；settings-simple 后已删除，保存成功提示由顶栏保存面板显示，页面不展示热生效键/生成文件列表）
- `web/src/lib/components/settings/SettingsTransferPanel.svelte` — S4 导出/导入 TOML 终端块、确认 dialog 与 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsVersionsPanel.svelte` — S4 版本历史/详情列表/卡片、`config_toml` 脱敏快照 `.term-block`、回滚 dialog 与 `hover:bg-danger-hover`（settings-simple 后已删除）
- `web/src/lib/components/settings/SettingsAuditPanel.svelte` — S4 审计筛选/32px 网格表头与窄屏卡片
- `web/src/lib/components/settings/SettingsUsersPanel.svelte` — S4 用户列表/卡片、确认 dialog、两处 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsTokensPanel.svelte` — S4 令牌列表/卡片/一次性明文/吊销 dialog、`hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsSyslogTestPanel.svelte` — S4 测试按钮与提示

**可选/阶段 2 合入后确认（2，不计入 51）**

- `web/src/lib/components/PlaceholderPage.svelte` — 若仍有残留占位使用方角样式则同步；否则不动
- `web/src/app.html` — 只有需要补 `theme-color` 时才改；默认不改

计数核对：必改按组为样式外壳 3、告警 6（5 代码 + 1 单测）、驾驶舱 13（10 Svelte + `charts.ts` 1 + 2 单测）、流量事件 2、规则 4、资产 5、传感器 2、设置 11 = **46**；条件检查为告警 1、驾驶舱 1、规则 2、资产 1 = **5**；合计 **51**。其中 38 个 Svelte + `app.css` + 4 个必改 TS 模块（`alerts/chart.ts`、`alerts/format.ts`、`dashboard/charts.ts`、`assets/model.ts`）+ 3 个必改单测（`alerts/chart.test.ts`、`dashboard/charts.test.ts`、`dashboard/format.test.ts`）= 46。

**2026-12-20 增量文件清单（总览与全站双主题）**

- 样式与主题：`web/src/app.css`（`@theme static`、深色覆盖、`row-hover`/`signal*`、`.ov-panel`、对比度增强、审查修调 `topbar-field-line`/`sev3-signal`/`sev4-signal`）、`web/src/app.html`（`data-theme="dark"`、`theme-color`、预绘内联脚本）、新增 `web/src/lib/theme/{theme,palette,contrast,motion}.ts` 与 `{theme,tokens,palette,motion}.test.ts`、`web/src/lib/components/ThemeToggle.svelte`。
- 总览/筛选：`web/src/routes/dashboard/+page.svelte`（重写为总览+筛选视图双模式）、`web/src/lib/components/overview/`（`OverviewHeader`、`OverviewTimeline`、`OverviewKpi`、`OverviewTrend`、`OverviewSeverity`、`OverviewEventTypes`、`OverviewSignatures`、`OverviewSources`、`OverviewTargets`、`OverviewTraffic`、`OverviewAppEvents`、`OverviewPorts`、`OverviewRecentHigh`、`OverviewRules`、`OverviewSensorHealth`、`OverviewFilterBar`）、新增 `web/src/lib/overview/{window,mode,format,filters,charts,requests}.ts` 与对应单测、**删除** `web/src/lib/components/dashboard/DashboardFilterBar.svelte`。
- 复用/主题化：`web/src/lib/components/dashboard/*`（Sankey/趋势/环图/表/排名/最近事件接收 `$chartThemeStore` 色板并随主题/打印重绘；`DashboardWorkbench` 保留网格链；`DashboardSankey` 增加资产组 DOM 下钻按钮；`EChart` 接入 `applyMotionPreference`）、`web/src/lib/dashboard/{charts,links,params,format}.ts`、`web/src/lib/alerts/{chart,format}.ts`、`web/src/lib/components/AppShell.svelte`、`web/src/routes/login/+page.svelte`、`web/src/routes/+layout.svelte`、`web/src/routes/+page.svelte`、`web/src/lib/auth/login.ts`、`web/src/lib/nav.ts`、16 处列表 hover 改用 `hover:bg-row-hover` 的页面/组件。
- API/契约：新增 `crates/sentinel/src/api/overview.rs`、`crates/sentinel/tests/overview.rs`；改 `crates/sentinel/src/api/mod.rs`（路由/OpenAPI/契约断言）、`crates/sentinel/src/api/dashboard.rs`（抽共用 helper，`/api/v1/dashboard` 行为不变）、`crates/sentinel/tests/api_surface.rs`；再生成 `docs/openapi.json` 与 `web/src/lib/api/schema.ts`；`web/src/lib/api/client.ts` 加 `listOverview`。
- 测试与文档：`web/src/lib/auth/login.test.ts`、`web/src/lib/dashboard/{params,charts,format}.test.ts`、`web/src/lib/alerts/{chart,format}.test.ts`；E2E 断言已更新（`auth-flow`/`open-mode`/`responsive`/`theme` 等，完整门禁见 `scripts/ci.sh`）；文档 `web/DESIGN_OVERVIEW.md`、`web/DESIGN_SCIFI.md`、`web/README.md`、`docs/{USER,KNOWN_ISSUES,PLAN,CHANGELOG}.md`、`CONTEXT.md`。

**2026-12-20 增量文件清单（单行顶栏与浅色顶栏修复）**

- 样式与主题：`web/src/app.css`（`@theme static` 浅色 topbar token 改为 `#f8fafc/#cbd6e0/#0c1720/#4b5c69/#0b6e4f/#ffffff/#7b8b9a`，深色覆盖不变）、`web/src/app.html`（预绘脚本 light theme-color `#F8FAFC`）、`web/src/lib/theme/theme.ts`（`THEME_COLORS.light = '#F8FAFC'`）。
- 外壳与检索：`web/src/lib/components/AppShell.svelte`（单行 header、品牌/导航响应式退化、右侧区顺序、导航链接自适应高度、搜索按钮 + 浮层与焦点/路由收起/错误处理、`scroll-mt-20` 兜底）、`web/src/lib/components/ThemeToggle.svelte`（按 `variant` 区分：仅顶栏变体文字 `hidden sm:inline`、`<sm` 仅图标，登录页变体始终显示文字）。
- 单测：新增 `web/src/lib/components/appshell-topbar.test.ts`（9 个用例）；更新 `web/src/lib/theme/tokens.test.ts`、`web/src/lib/theme/theme.test.ts`。
- E2E：`web/e2e/specs/top-nav.spec.ts`（6 个用例，含新增单行几何与认证 1080 几何用例）、`web/e2e/specs/theme.spec.ts`（2 个用例，`expect.poll` 仅等待 `header` 子树内目标上的动画/过渡结束（不受页面骨架 `animate-pulse` 影响，无固定 sleep），登录页 320 仍显示文字标签）同步更新，新增 `web/e2e/specs/topbar-search.spec.ts`（8 个用例：默认收起、1440/720/640/320 展开聚焦与浮层在视口内、Esc 仅在焦点位于浮层/触发按钮时阻止并归还焦点（焦点移出时 window 冒泡探针验证页面级监听收到未 `defaultPrevented` 的 Escape）、关闭按钮点击并归还焦点、外部 pointerdown/再次点击关闭、有效查询跳转关闭且触发按钮重新获得焦点、非法输入浮层内 `role=alert`（正常检索流程页面仅一处，`logoutError` 横幅独立）、错误态关闭后重新展开无残留 alert/旧错误文本、路由/历史后浮层关闭）；E2E spec 总数 13 → 14（合并 #21 的 `rule-source-labels.spec.ts`）→ 15（本次 `topbar-search.spec.ts`）→ 16（总览时间分布条 `overview-timeline.spec.ts`）→ 17（InfoHint `info-hint.spec.ts` / 关于与许可页 `about-license.spec.ts`，两分支各自加入）→ 合并后 18（静态计数）→ 19（新增 `no-upstream-names.spec.ts`）→ 20（告警详情抽屉重排新增 `alert-detail-layout.spec.ts`，20 spec / 81 passed）→ 21（签名中文化新增 `signature-localization.spec.ts`）；签名中文化切片前最终 Playwright 19 个 spec / 72 passed（Vitest 59 个测试文件 / 731 个用例全部通过）；告警详情抽屉重排后 Playwright 20 个 spec / 81 passed，合并 #27 与签名中文化后最终 Vitest 60 个测试文件 / 746 个用例、Playwright E2E 21 个 spec / 84 passed；合并 #29/#30 与 /screen 后 Vitest 73 个测试文件 / 941 个用例全部通过，Playwright E2E 23 个 spec / 100 passed（测试服务器 20.99 隔离目录实跑约 3.6m；设 `SENTINEL_SCREEN_SHOTS_DIR` 时含截图用例 101 passed）。
- 2026-12-23 增量文件清单（安全态势大屏）：新增 `web/src/routes/screen/+page.svelte`、`web/src/lib/components/screen/{ScreenGlobe,ScreenHeader,ScreenLiveFeed,ScreenStatsPanel,ScreenTicker,ScreenTypePanel}.svelte`、`web/src/lib/components/screen/screen.css`、`web/src/lib/screen/{aggregate,aggregate.test,countries,demo,demo.test,format,format.test,geo,geo.test,globe,globe.test,index,screen-contract.test}.ts`、`web/src/lib/screen/README.md`、`web/e2e/specs/screen.spec.ts`；修改 `web/src/routes/+layout.svelte`（`/screen` 独立渲染分支）、`web/src/lib/components/overview/OverviewHeader.svelte`（「大屏展示」入口）、`web/src/routes/about/+page.svelte`（cobe/地图纹理署名）、`web/package.json`/`web/pnpm-lock.yaml`（`cobe` 2.2.1）、`web/src/lib/components/about-footer.test.ts`、`web/e2e/specs/about-license.spec.ts`、`web/e2e/ch.ts`（`SeedAlert` 可选国家码列）；测试服务器 20.99 隔离目录实跑 `scripts/ci.sh web openapi e2e embed` 全部通过（Vitest 66 文件 / 806 用例、eslint/svelte-check 0 错、`vite build` 成功、Playwright 22 spec / 92 passed，设 `SENTINEL_SCREEN_SHOTS_DIR` 时 93 passed；release 二进制嵌入 WebUI）与 `sbom.py --check` 通过（606 components）。
- 截图与文档：真实截图仍为 `本机临时截图目录`（共 16 张：`topbar-v2-{dark,light}-{1920,1440,1080,720,320}.png` 10 张 dashboard、`topbar-v2-search-{dark,light}-{1440,320}.png` 4 张搜索展开态、`topbar-v2-auth-{dark,light}-1440.png` 2 张登录态；远端与本机一致，审查修复未改变顶栏/主题在截图视口的呈现）；文档 `web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`、`web/README.md`、`docs/USER.md`、`docs/CHANGELOG.md`、`CONTEXT.md`。

**2026-12-20 增量文件清单（总览页头时间分布条）**

- 后端/契约：`crates/sentinel/src/api/overview.rs`（`TrafficTrendPoint`、`TrafficOverview.trend`、共用 `trend_bucket_starts`/`trend_bucket_label`、`build_traffic_trend`、按桶聚合查询替换 totals 查询、单测）、`crates/sentinel/src/api/mod.rs`（注册 `TrafficTrendPoint` 与契约断言）、`crates/sentinel/tests/overview.rs`（`traffic.trend` 同网格/边界桶/求和断言）、`docs/openapi.json`、`web/src/lib/api/schema.ts`（均再生成）。
- 前端：`web/src/lib/overview/timeline.ts`（新增：桶合并/裁剪与缩放、重复点累加/乱序/窗口外过滤/微秒解析、60 桶/400 刻度上限、未知级别 other 段、对齐刻度、tooltip/aria/窗口汇总）、`web/src/lib/overview/timeline.test.ts`（新增）、`web/src/lib/components/overview/OverviewTimeline.svelte`（三层分布图/按钮/tooltip/空态）、`web/src/lib/components/overview/OverviewHeader.svelte`（透传 `timeline`）、`web/src/lib/components/overview/layout.test.ts`（时间条静态契约）、`web/src/routes/dashboard/+page.svelte`（仅总览模式构造 `timelineData`）、`web/e2e/specs/overview-timeline.spec.ts`（新增：8 个常规用例 + `SENTINEL_TIMELINE_SHOTS_DIR` 截图用例）；不新增网络请求或依赖。
- 文档：`CONTEXT.md`、`docs/USER.md`、`web/DESIGN_OVERVIEW.md`、`web/DESIGN_SCIFI.md`、`docs/CHANGELOG.md`、`docs/KNOWN_ISSUES.md`。

**2026-12-21 增量文件清单（统一暂存内核与顶栏保存）**

- 暂存内核：`web/src/lib/pending/types.ts`、`queue-core.ts`、`queue.svelte.ts`、`executor.ts`、`save.svelte.ts` 及对应测试 `queue-core.test.ts`、`executor.test.ts`、`save-contract.test.ts`。
- 保存 UI 与外壳：`web/src/lib/components/save/{SaveButton.svelte,SavePanel.svelte,save-display.ts,save-ui.test.ts}`、`web/src/lib/components/AppShell.svelte`（挂载保存面板、退出确认/保存中提示、队列属主与 `beforeunload` 生命周期、窄屏品牌退化）、`web/src/app.css`（`.field-label`/`.input`/`.input-sm`/`.input-area`/`.check-row`/`.checkbox`/`.radio`）。
- 设置域：`web/src/routes/settings/+page.svelte`（定位锚点/队列替换/网格样式）、`NtpPanel.svelte`、`SettingsForm.svelte`、`SettingsTransferPanel.svelte`、`SettingsVersionsPanel.svelte`（settings-simple 后已删除）、`ServiceControlPanel.svelte`、`SettingsSyslogTestPanel.svelte` 改入队；`SettingsUsersPanel.svelte`、`SettingsTokensPanel.svelte`、`SettingsAuditPanel.svelte` 保持即时写并统一共享控件类；新增 `settings-pending.test.ts`、`settings-controls.test.ts`。
- 服务/API 客户端调整：`web/src/lib/auth/session.ts`（重启后静默刷新会话）、`web/src/lib/ntp/ntp.ts`、`web/src/lib/system/control.ts`、`web/src/lib/settings/{model,format}.ts` 及对应测试；无后端/API/迁移变更。
- E2E：新增 `web/e2e/mocks.ts` 与 `web/e2e/specs/save-flow.spec.ts`；更新 `web/e2e/flows.ts` 与 `ntp-settings`/`service-control`/`rules-auth-key`/`auth-flow`/`open-mode`/`top-nav`/`info-hint` 等 spec。
- 已知缺口/风险：暂存队列仅浏览器内存（刷新/关闭丢失未保存更改，`beforeunload` 不保证弹窗）；E2E 的真实重启与 NTP 主机下发用 `e2e/mocks.ts`/路由 mock（避免触发宿主机 helper，NTP apply 不在真实后端执行）；重启超时约 150 秒且优雅停止可能更久，需继续等待/重试检查；结果未知 apply 在基线完全不可用时保守重试可能重复应用一次；健康探测/重启检查期间设置页控件锁定；未迁移域（告警处置/抑制、资产/网段、用户/令牌、规则页动作）仍即时写，后续接入 `business`/`rule-tasks`/`credentials` 阶段与 `actionHandlers`；无后端/API/迁移变更。
- 文档：`docs/USER.md`、`docs/CHANGELOG.md`、`docs/KNOWN_ISSUES.md`、`docs/ADMIN.md`、`docs/INSTALL.md`、`docs/UPGRADE.md`、`docs/RUNBOOK.md`、`web/README.md`、`web/DESIGN_SCIFI.md`、`web/DESIGN_OVERVIEW.md`、`CONTEXT.md`。

**2026-12-24 增量文件清单（告警时间/协议展示与设置布尔控件布局）**

- 前端：`web/src/routes/alerts/+page.svelte`（事件真实时间 `formatEventTime`、组头首次去重、协议普通文本与 `title`/72px 截断、`data-testid="alert-group-event-time"`/`alert-group-alert-protocol`）、`web/src/lib/alerts/format.ts`（`formatEventTimeRange`/`formatEventTime`）、`web/src/lib/components/settings/SettingsForm.svelte`（boolean `.field-label` 在上 + `.check-row-field`、状态文本 `已启用`/`未启用`、help/error 在下、`fieldInputId`）、`web/src/app.css`（`.check-row-field { @apply h-8 min-h-8 items-center py-0; }`）。
- 单测：`web/src/lib/alerts/format.test.ts`（事件时间 helper 用例）、`web/src/lib/components/alerts/alerts-groups.test.ts`（事件真实时间/首次去重/协议普通文本源码契约）、`web/src/lib/components/settings/settings-controls.test.ts`、`web/src/lib/components/settings/settings-pending.test.ts`。
- E2E：`web/e2e/specs/alert-groups.spec.ts`（Group C 单条组、`expectPlainProtocol`、组头去重/事件时间范围断言，6 常规 + 截图用例）、新增 `web/e2e/specs/settings-form-layout.spec.ts`（2 用例）。
- 验证：`pnpm -C web lint` 0 errors、`svelte-check` 0 errors / 0 warnings、Vitest **79 个测试文件 / 1016 个用例**、定向 Playwright **8 passed（57.5s）**；全量 E2E 未重跑；改前/改后在隔离测试环境采集截图与量测（16 张 PNG + `metrics-after.json`，未入库）。

---

## 9. 草图与截图

阶段 1 产物是设计文档 `web/DESIGN_SCIFI.md` 与自包含草图 HTML `web/design-preview/scifi-console.html`；阶段 2 已按第 8.5 节落地业务代码与文档更新，缺口记录在本文档 §8.1。本轮（统一暂存与顶栏保存）的深浅主题 1440/720/320 设置页与保存面板截图另行留存，不随仓库提交。按用户要求，`web/design-preview/scifi-console.html` 保留在当前分支与 PR 中，不再按「不随业务提交」处理；静态草图与截图仍是设计验证产物，草图自包含的 data URI 仅草图使用，生产实现避免 CSS data URI（见 8.2）。

- HTML 草图（自包含、无外部资源）：`web/design-preview/scifi-console.html`（阶段 2 全站草图）；2026-12-20 总览设计静态草图：`web/design-preview/overview-console.html`（单文件，支持 `?dir=deck|daylight&scene=demo|empty&window=1h|24h|7d&filtered=0|1` 切换方向/场景/窗口/筛选条，全部为合成演示数据）。
- 真实构建截图（2026-12-20 总览与双主题）：输出目录 `本机临时截图目录`（由截图任务在真实构建上产出；覆盖深/浅主题的 1440 首屏与全页、1080、720、筛选视图、告警/设置/登录及各导航页，最终文件名以该目录实际内容为准）。这些截图对应已实施的页面；静态草图仅用于设计确认，与实现对不上的地方以本文 token、§5.3 与 §8.1 契约为准。截图未覆盖 1280 宽、320/375 窄屏、打印/PDF 或真实打印机输出，这些项也未做人工复核；打印预览的 `beforeprint`→ECharts 重绘时序同样未做人工端到端验证。
- 真实构建截图（2026-12-20 单行顶栏与顶栏主题修复）：输出 `本机临时截图目录`（共 16 张：`topbar-v2-{dark,light}-{1920,1440,1080,720,320}.png` 10 张 dashboard、`topbar-v2-search-{dark,light}-{1440,320}.png` 4 张搜索展开态、`topbar-v2-auth-{dark,light}-1440.png` 2 张登录态；远端与本机一致；审查修复未改变这些视口的顶栏/主题呈现，沿用同一批截图）。
- 时间分布条截图（2026-12-20 已生成）：目录 `本机临时截图目录`，由真实构建 WebUI + 真实 sentinel/Playwright 环境、mock `/api/v1/overview` 场景生成，实际尺寸：`dark-1440x900-24h-peaks.png`（1440×2531）、`light-1440x900-24h-peaks.png`（1440×2531）、`dark-1080x1080-1h-peak.png`（1080×2826）、`light-1080x1080-1h-peak.png`（1080×2826）、`dark-720x900-24h-empty.png`（720×4695）、`light-720x900-24h-empty.png`（720×4695）、`dark-1440x900-24h-tooltip.png`（1440×2531，tooltip 显示在端点时间行下方、未遮挡端点，已目视确认）、`light-720x900-7d.png`（720×4676）。未对全部截图逐张做人工视觉审查。
- InfoHint 试点截图（2026-12-21 重新生成）：目录 `本机临时截图目录`（远端生成后已 scp 覆盖本机旧图），12 张：`infohint-{dark,light}-{1440x900,720x900,320x720}-{title,server}.png`，尺寸分别 1440×900 / 720×900 / 320×720，均非空（约 49–145 KB），由真实构建 WebUI + 真实 sentinel/Playwright、mock `/api/v1/settings` 与 `/api/v1/system/ntp/status` 生成；截图未逐张人工视觉审查。
- 告警详情抽屉截图（2026-12-23 生成，共 20 张）：`alert-detail-{dark,light}-{1440x900,720x900,320x700}-{preview,expanded}.png` 12 张覆盖深浅主题、桌面/平板/窄屏与关联分组展开前后，`alert-geo-private-{dark,light}-{1440x900,320x700}.png` 4 张滚动到地理信息小节展示空国家私网提示与原始 IP，`alert-geo-{dark,light}-{1440x900,320x700}.png` 4 张同样滚动到地理信息小节展示「美国（US）/中国（CN）」与 ASN；均由真实构建 WebUI + 真实 sentinel/Playwright、mock `/related` 与详情地理字段生成；截图未逐张人工视觉审查。
- 截图已生成，均位于 `本机临时截图目录`。1440 视口首屏截图均为 1000 高（1440×1000）；全页截图高度按内容。以下尺寸为实际文件尺寸。
- 告警页首屏（1440×1000）：`alerts-1440.png`
- 告警页全页（1440×1077）：`alerts-1440-full.png`
- 告警抽屉（1440×1000）：`drawer-1440.png`
- 驾驶舱（1440×1000）：`dashboard-1440.png`
- 驾驶舱全页（1440×1881）：`dashboard-1440-full.png`
- 对话框（1440×1000）：`dialog-1440.png`
- 设置页（1440×1000）：`settings-1440.png`
- 设置导入导出（1440×1000）：`settings-transfer-1440.png`
- 设置-规则调度分组（`group-rules`，1440×1000）：`settings-rules-1440.png` — 展示只读规则源 URL、空 Auth-Key 输入（不回显）+ 已配置 badge + 清除勾选，用于证明 Auth-Key 归属与不回显
- 告警页（720×900）：`alerts-720.png`
- 告警页全页（720×1392）：`alerts-720-full.png`
- 驾驶舱（720×900）：`dashboard-720.png`
- 驾驶舱全页（720×2830）：`dashboard-720-full.png`
- 设置导入导出（720×900）：`settings-transfer-720.png`
- 告警页 1080 宽抽查（1080×900；E2E 1080 视口为 1080×1080）：`alerts-1080.png`
- 告警页 E2E 视口（1440×900）：`alerts-1440x900.png`

- 告警组视图截图（2026-12-24，由 `web/e2e/specs/alert-groups.spec.ts` 的受控截图用例在设置 `SENTINEL_ALERT_GROUP_SHOTS_DIR` 时输出，共 7 张）：`alert-groups-collapsed-1440x900.png`、`alert-groups-events-1440x900.png`、`alert-groups-event-alerts-1440x900.png`、`alert-groups-drawer-1440x900.png`、`alert-groups-mixed-1440x900.png`、`alert-groups-narrow-320x700.png`、`alert-groups-narrow-720x900.png`；覆盖折叠组列表、展开事件、展开事件内原始告警、打开详情抽屉、单条处置后混合状态与 320/720 窄屏。截图未逐张人工视觉审查。
- 告警时间/协议与设置布尔控件修复截图（2026-12-24）：改前/改后在隔离测试环境由真实构建采集（16 张 PNG + `metrics-after.json`），用于核对三处修复后的几何与颜色，未入库。
对照草图时以本文 token 与第 5 节测试/结构约束为准：草图只用于确认视觉语言，不替代现有 DOM、文案、交互和响应式断言；草图与文档如有出入，以本文 token 和 8.1 契约为准。
