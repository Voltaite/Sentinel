# Sentinel WebUI 视觉重构设计方案（阶段 1）

> 状态：草案，待确认后进入实现。本轮不改业务代码。
> 依据：`web/src/**`、`web/e2e/specs/**`、`docs/PLAN.md` §6.9 / §12.5 的静态调研（未在本轮运行构建与截图）。

## 0. 结论

- **主推：方向 A「信号带 Signal Strip」**。冷白仪器面板观感，用极细分隔线、墨色层级和一条连续的严重级别信号带组织信息，色彩只出现在信号（级别/状态/图表）上。密度和层级都强于现状，最贴合"告警 triage 优先、浅色驾驶舱"。
- **备选：方向 B「安静驾驶舱 Quiet Cockpit」**。保留现有卡片语法的渐进精修版：统一 token、修对比度、换主色、收敛语义色、抽公共控件类。改动更小，观感提升幅度也小一些。

两个方向共用同一套底线：浅色、中文、北京时间、键盘快捷方式、`720–1920` 无横向溢出、所有 E2E 断言的文案/角色/测试 id 原样保留。本文档 §6 是两方向共用的"不改清单"和测试边界。

---

## 1. 现状诊断（证据摘要）

1. 全局样式只有 20 行，唯一 token 是 `--breakpoint-wide: 90rem`（`web/src/app.css:1-20`）；颜色/圆角/阴影全靠页面内联 Tailwind 类，`text-slate-500` 316 处、`rounded-md` 401 处、`shadow-sm` 74 处。
2. 主交互色 `sky` 与"低危"级别同色系（`web/src/lib/alerts/format.ts:20` 对 `AppShell.svelte:105`、`settings/+page.svelte` 等多处 `sky-600`），一屏常见 red/orange/amber/emerald/sky/slate 六色并排。
3. 辅助文字偏小偏浅：`text-slate-400` 214 处，`text-[10px]/[11px]` 大量用于说明（`AppShell.svelte:202,228`、`DashboardWorkbench.svelte:69`、`DashboardSankey.svelte:74`），白底对比偏低。
4. 表面层级单一：几乎每块都是"白卡 + `border-slate-200` + `rounded-lg` + `shadow-sm` + `p-3`"，主区/次区/告警区没有区分。
5. 告警页把 SSE 横幅、只读提示、triage 说明、12 字段筛选、时序图、批量条、列表全部纵向 `space-y-3` 平铺（`alerts/+page.svelte:824-1541`），首屏最该看的待处理数量和列表不在第一眼。
6. 筛选区、按钮、输入框、徽标、对话框、标签页无公共封装，同样控件在 alerts/dashboard/flows/events/assets/settings 各写一份且尺寸不一。
7. 图表色硬编码（`web/src/lib/dashboard/charts.ts:37-48,83-95,321-364`、`web/src/lib/alerts/chart.ts:46-102`），和 UI 体系不对齐；坐标轴字号 10/11px。
8. 文档和说明性长句直接占页面（`dashboard/+page.svelte:255` 露出 `GET /api/v1/dashboard`、`DashboardSankey.svelte:42-44` 整段点击规则），视觉噪音大。

---

## 2. 两个方向共用的设计原则

1. **级别用徽标，处置状态用圆点加文字**。色彩预算集中在严重级别，状态只给一个小圆点，避免同屏六色。
2. **层级靠字号、字重、墨色和 1px 分隔线，不靠阴影和卡片堆叠**。A 基本取消阴影，B 保留极浅阴影。
3. **数字和标识符用等宽 + 等宽数字**（`font-variant-numeric: tabular-nums`）：时间、IP、端口、计数、告警次数、百分比。中文正文用系统无衬线栈，不引入外部字体。
4. **不造新组件库**：Tailwind v4 `@theme` 定义 token，`@layer components` 里放一小层语义类（`.card` `.field` `.btn` `.btn-primary` `.btn-ghost` `.badge` `.tab` `.dialog` `.dot`），页面里继续用工具类做布局。不引入依赖，不改 Svelte 5 runes 写法。
5. **文案零改动**：所有被测试断言的标题、按钮、提示、placeholder、状态词原样保留；只调整它们的视觉权重和位置。
6. **响应式**：断点沿用 `sm 640 / md 768 / lg 1024 / xl 1280 / wide 1440`，主内容 `max-w-[1600px]`；等宽字比正文宽，720 宽下重点检查 IP/时间列是否溢出。

---

## 3. 方向 A（主推）：信号带 Signal Strip

### 3.1 概念

一台校准过的网络监测仪器的读数面板。页面底色是冷白，分隔是 1px 蓝灰细线，文字是墨色阶梯；颜色只跟随"信号"出现——告警级别、处置状态、图表数据。最显眼的元素只有一处：告警列表行左侧 3px 的**级别信号带**，以及首屏顶部一条紧凑的**triage 读数条**（待处理大数字 + 按级别分段的细条）。其余一切克制、安静、对齐。

气质关键词：冷白、精密、连续、无阴影、等宽读数。

### 3.2 颜色系统（Tailwind v4 `@theme` token）

```css
@theme {
  --breakpoint-wide: 90rem;

  /* 表面与线 */
  --color-canvas:        #f3f5f7;  /* 页面底 */
  --color-surface:       #ffffff;  /* 主表面 */
  --color-sunken:        #f7f9fa;  /* 表头 / 筛选条 / 内嵌块 */
  --color-line:          #dde4e9;  /* 1px 分隔线 */
  --color-line-strong:   #c3ced6;  /* 输入框 / 强调分隔 */

  /* 墨色 */
  --color-ink:           #0e1b25;  /* 标题、正文主色 */
  --color-ink-2:         #36454f;  /* 正文次色 */
  --color-ink-3:         #566673;  /* 标签、辅助文字 */
  --color-ink-4:         #7a8995;  /* 仅装饰/占位/禁用，不承载关键信息 */

  /* 交互主色：深青蓝 */
  --color-primary:       #0e5a8a;
  --color-primary-hover: #0b4870;
  --color-primary-tint:  #e9f2f8;
  --color-primary-line:  #bcd6e7;
  --color-on-primary:    #ffffff;

  /* 严重级别（1 严重 / 2 高危 / 3 中危 / 4 低危） */
  --color-sev1:      #a51f15;  --color-sev1-bg: #fdeceb;  --color-sev1-line: #f1bdb6;
  --color-sev2:      #b04a0b;  --color-sev2-bg: #fff2e8;  --color-sev2-line: #f2c9a8;
  --color-sev3:      #8a6200;  --color-sev3-bg: #fff7dd;  --color-sev3-line: #e9d28f;
  --color-sev4:      #4b5b68;  --color-sev4-bg: #eff3f6;  --color-sev4-line: #d4dee5;

  /* 语义 */
  --color-ok:      #1c7a4b;  --color-ok-bg: #e9f5ee;      --color-ok-line: #b9ddc8;
  --color-warn:    #8a6200;  --color-warn-bg: #fff7dd;    --color-warn-line: #e9d28f;
  --color-danger:  #b42318;  --color-danger-bg: #fdeceb;  --color-danger-line: #f1bdb6;

  /* 字体 */
  --font-sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", "PingFang SC",
               "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", "Cascadia Mono", Menlo, Consolas,
               "Liberation Mono", monospace;

  /* 圆角与阴影 */
  --radius-sm: 4px;   /* 输入、按钮、徽标、内嵌块 */
  --radius-md: 6px;   /* 卡片、对话框、抽屉 */
  --shadow-drawer: -16px 0 40px rgba(14, 27, 37, 0.14);
}
```

级别色分级用法：
- 严重（1）：实心徽标 `bg-sev1 text-white`，行信号带满色 `sev1`。
- 高危（2）：`bg-sev2-bg text-sev2 border-sev2-line`。
- 中危（3）：`bg-sev3-bg text-sev3 border-sev3-line`。
- 低危（4）：中性灰蓝 `bg-sev4-bg text-sev4 border-sev4-line`，不占彩色预算。

对比度（按 WCAG 相对亮度计算）：
| 组合 | 对比度 |
|---|---|
| ink / surface | 17.47 |
| ink-2 / surface | 9.90 |
| ink-3 / surface | 5.93 |
| ink-3 / sunken | 5.61 |
| primary / surface | 7.37 |
| white / primary | 7.37 |
| primary / primary-tint | 6.50 |
| sev1 / sev1-bg | 6.55 |
| sev2 / sev2-bg | 4.99 |
| sev3 / sev3-bg | 5.12 |
| sev4 / sev4-bg | 6.28 |
| ok / ok-bg | 4.77 |
| danger / surface | 6.57 |
| white / sev1（实心徽标） | 6.57 |

`ink-4 / surface` 为 3.60，仅用于装饰、禁用、占位，不用于要读的正文。

图表色（写入 `charts.ts` / `alerts/chart.ts` 常量，并同步单测断言）：
- 趋势柱 `#9fc3dc`，趋势线（高危）`#b42318`，第二序列/主色 `#0e5a8a`。
- Sankey 种类：source `#b42318`、event_type `#0e5a8a`、target `#b77400`、asset_group `#0e7c6b`、fallback `#94a3ae`；连线 `opacity .18`。
- 事件类型 10 色：`#0e5a8a, #c25e1a, #b42318, #6b4fa8, #0e7c6b, #9a7412, #a63d73, #3f5ea8, #2f7d3c, #5b6b78`。
- 处置进度堆叠：open `#c56a00`、ack `#0e5a8a`、closed `#6b7b88`、false_positive `#1e7a4d`。
- 坐标轴文字 11px `#566673`，分割线 `#e6ebef`，tooltip 白底 + 1px `line` 边框。

### 3.3 字体与字号层级

| 层级 | 字号/行高 | 字重 | 字体 |
|---|---|---|---|
| 页面标题 h1 | 20 / 28（大屏可 22） | 600 | sans |
| 区块标题 | 13 / 18 | 600 | sans |
| 正文/表格单元 | 13 / 18 | 400（强调 500） | sans |
| 辅助说明/标签 | 12 / 17 | 400/500 | sans |
| 微型 meta（表头、坐标轴） | 11 / 16 | 500 | sans |
| 读数大数字（KPI、待处理计数） | 26–28 / 32 | 600 | mono，tabular-nums |
| IP / 时间 / 端口 / 计数 | 12 / 16 | 400/500 | mono，tabular-nums |

- 不出现 `10px`；最低 `11px`，且只用于表头、图例、许可声明。
- 中文正文 `letter-spacing: 0`，标题可 `-0.01em`；等宽数字统一 `font-variant-numeric: tabular-nums`。
- 行宽：说明性文字限制 `max-w-[72ch]`。

### 3.4 组件与布局规则

- **间距**：4px 基数。页面 `p-4 lg:p-6`，区块间距 16px（`space-y-4`），卡片内边距 12–16px（`p-3` / `p-4`），表格行高：告警列表 44px，其他列表 36–40px，表头 32px。
- **表面**：卡片 = `bg-surface border border-line rounded-[6px]`，默认无阴影；嵌套块 = `bg-sunken rounded-[4px]`。不要卡片里再套带阴影的卡片。
- **表头**：`bg-sunken`，11–12px、`text-ink-3`、字重 500，上下 1px 线，不用大写字母。
- **行**：行间 1px `line` 分隔，不用斑马纹；hover `bg-sunken`；选中 `bg-primary-tint` + 左侧 2px primary。
- **按钮**：默认高 32px（小号 28px），`rounded-[4px]`，13px、500。
  - 主按钮：`bg-primary text-white hover:bg-primary-hover`。
  - 次按钮：`bg-surface border border-line-strong text-ink-2 hover:bg-sunken`。
  - 幽灵：无边框，hover `bg-sunken`。
  - 危险：`text-danger border border-danger-line bg-danger-bg`，实心确认才用 `bg-danger text-white`。
- **输入/选择**：高 32px，13px，`bg-surface border border-line-strong rounded-[4px]`；focus `border-primary + ring 3px rgba(14,90,138,.18)`；标签在上方 12px `text-ink-3`；placeholder `ink-4`。
- **徽标**：高 20–22px，12px，`rounded-[4px]`，1px 同色系边框 + 浅底；严重级别实心仅 `严重` 一档。
- **状态点**：6px 圆点 + 12px 文字；open `#c56a00`、ack `#0e5a8a`、closed `#6b7b88`、false_positive `#1e7a4d`。
- **标签页**：下划线式（`border-b border-line`，激活项 `text-primary border-b-2 border-primary`，高 36px），替换现有 `rounded-lg bg-slate-50` 胶囊组；保留 `role=tab` 与文案。
- **抽屉**：右侧贴边、无圆角，`max-w-[560px]` 宽，`bg-surface border-l border-line shadow-drawer`；遮罩 `rgba(14,27,37,.32)`；头部 sticky 56px，底部操作条 sticky，1px 上边线。
- **对话框（alertdialog）**：遮罩 `rgba(14,27,37,.32)`；面板 440px，`bg-surface border border-line rounded-[6px]`，标题 15px 600，正文 13px `ink-2`，按钮右对齐。统一抽成一个 `.dialog` 样式类，不抽 JS 组件也能先统一外观。
- **提示条**：`bg-primary-tint border border-primary-line` 左 3px primary；警告/错误用 `warn`/`danger` 对应浅底 + 左 3px 同色。
- **焦点**：全局 `:focus-visible { outline: 2px solid var(--color-primary); outline-offset: 2px; }`，输入框用 ring 表达。
- **动效**：hover/active 120ms `ease-out`；抽屉 160ms 滑入；SSE 新告警横幅 180ms 淡入下滑；`prefers-reduced-motion: reduce` 时全部取消。不做页面级入场动画。

### 3.5 主要页面改法

#### 告警处置（首屏核心，`routes/alerts/+page.svelte` + `AlertTimeseries.svelte` + `AlertDrawer.svelte`）

1. **页头**（保持 h1 "告警处置"）：h1 20px 600；右侧一行 inline meta：SSE 圆点 + "实时已连接"、"已加载 N 条"、"列显示"、刷新按钮，全部 12px / 32px 高，不使用彩色横幅。
2. **处置读数条**（新增视觉块，数据取自已加载列表）：一个 64px 高、`bg-surface border-line rounded-[6px]` 的横条，左侧"待处理"标签 12px `ink-3` + 待处理数 28px mono 600（颜色 `#c56a00` 仅当 >0）；右侧按级别四段的 8px 细条（每段宽度按计数占比，颜色 sev1–sev4）+ 各段下方计数标签 11px；末尾给"已确认 / 已关闭"两个小读数。语义写明"当前已加载范围"避免误读为全量。
3. **SSE 横幅、只读提示、triage 提示**：SSE 横幅改 36px 细条（primary-tint + 左 3px primary），操作按钮 28px；只读提示与快捷键说明降到 12px `ink-3`，可合并为一行。
4. **筛选区**：`bg-sunken border border-line rounded-[6px] p-3`，无阴影。标题行左侧"筛选"13px 600，右侧"重置筛选"幽灵按钮；字段网格沿用 6 列与所有现有 label/placeholder/字段顺序（E2E 直接按 label 填值，不能折叠）。输入高 32px。严重级别按钮组用分段式（选中：`严重` 用 sev1 浅底 + sev1 边框；其余各自级别色），保留 `aria-pressed` 与"严重"精确按钮文本。时间预设 28px chip。`q 已透传` 警告降到 12px `ink-3` 行内说明。
5. **告警时序**：卡片 `p-3`，标题行"告警时序"13px 600 + 7/15/30 天分段控件（激活 `bg-primary-tint text-primary border-primary-line`），图高 200px；轴线/配色按 §3.2。
6. **批量条**：改为 `sticky bottom-0` 的白色横条（`border-t border-line`，无阴影），左侧"已选 N 条" mono，右侧 select/input/批量处置按钮；保留全部 label（"批量处置状态"、"批量处置备注"）与按钮文案。
7. **列表**：外层 `bg-surface border border-line rounded-[6px]`，无阴影。
   - 表头：32px `bg-sunken`，12px `ink-3` 500；列定义与 `data-column`、`data-testid="alerts-list-columns"`、列宽保持现状（`lib/alerts/columns.ts:25-45`）。
   - 行：44px 高（`lg` 起），`relative`，最左 3px 严重级别信号带（严重/高危满色，中危、低危同色系；已关闭行带降到 35% 透明度）；文本 13px；时间列 `12-19 12:04:57` mono 12px（日期可小一号 `ink-3`）；规则签名列 13px，严重/高危 500；源→目的 mono 12px，箭头 `ink-4`；协议 11px mono 描边小标签；处置状态 = 圆点 + 文字；负责人 12px `ink-3`。
   - 行内按钮仍是 `main li button` 结构；`alert-mobile-summary` / `alert-mobile-count` / `alert-mobile-status` 保留；720 卡片摘要同步用信号带 + mono 时间。
   - 加载更多按钮：幽灵按钮居中，保留文案。
8. **告警抽屉**：宽 560px，贴右无圆角；头部 sticky：严重级别徽标 + 规则签名 15px 600 + 告警 id mono 12px `ink-3` + "关闭"；处置按钮组（已确认 / 已关闭 / 重新打开）保持文本与顺序；各 section 之间 1px 线 + 12px `ink-3` 小节标题（不用全大写、不用装饰标签）；基本字段双列 dl，值中的 IP/时间/端口 mono；"关联告警"行风格同主列表；"时间线"用 2px 竖线 + 6px 节点，时间 mono；"PCAP 取证"按钮 32px；原始告警记录用 `sunken` 块 + mono 12px 可滚动；`#alert-note`、保存备注、`p[role=status]`、导出 JSON、标记为误报、下载 PCAP 全部保留。

#### 驾驶舱（`routes/dashboard/+page.svelte` + `lib/components/dashboard/*`）

- 页头 h1 "统计驾驶舱" 20px；副标题 12px `ink-3`；`数据源 GET /api/v1/dashboard` 这类实现细节降到 11px `ink-4` mono 或放进 title 提示（不删信息）。
- 筛选栏与告警页共用样式（`DashboardFilterBar` 同步改造，但字段与行为不动）。
- 窗口信息条 12px `ink-3`，行内以 1px 竖线分隔。
- **工作台 KPI**：必须保留 `div.grid.grid-cols-1.gap-2.md:grid-cols-2.wide:grid-cols-4` 这条类名链和 4 个直接子 div（`responsive.spec.ts:110-112`）。子卡改为仪器读数格：白底、1px 线、`rounded-[6px]`、顶部 3px 色条（待处理 `#c56a00`、总告警 `primary`、高危 `#b42318`、处置进度 `line-strong`）；标签 12px `ink-3`、数值 28px mono 600、增量 12px；处置进度条 6px + 8px 图例点。
- **Sankey**：全宽，图高 300/380 不变；节点 10px `ink-2`，连线 opacity .18；颜色按 §3.2；截断提示 12px `ink-3`；点击规则说明收进标题旁的 `?` 提示或降到 12px 一行。
- **趋势 7 / 环图 5 栅格**：保持栅格；卡片无阴影；环图中心"告警总数" 13px `ink-3` + 数值 mono；右侧图例列表项高 28px，色块 8px，数值 mono 右对齐。
- **事件类型统计表 / Top10 排行榜 / 最近事件**：表头 `bg-sunken` 11–12px；行高 34px，1px 线；数字列 mono 右对齐；hover `sunken`；"最近事件"行可点击，保留现有按钮与跳转文案。

#### 流量（`routes/flows/+page.svelte`）与事件（`routes/events/+page.svelte`）

- 页头与告警页同款；筛选面板与告警筛选同款 6 列紧凑布局（30 个同构输入框的重复 class 串收敛到 `.field` 与 `.input` 类）。
- 结果列表：白底细线表格，时间/IP/端口/字节数全部 mono 12px、数字右对齐；长 JSON/详情展开用 `sunken` 块。
- 事件页 DNS/TLS/HTTP 切换：从现在的 `bg-sky-600 text-white` 实心按钮改为下划线标签页；保留三个标签文本与行为。

#### 规则（`routes/rules/+page.svelte` + `lib/components/rules/*`）

- h1 "规则管理"；三个标签页改为下划线式（概览与更新 / 有效性 / 版本历史）。
- 概览 4 张统计卡改为读数格（同 KPI 规则，无阴影）；"后台任务 / 最近更新 / 操作 / 契约缺口"区块统一 13px 标题 + 1px 线。
- 规则源列表（`RuleSourcesPanel`）：行高 40px；只读规则源状态展示，源名使用功能化中文名并附简短中文说明，源类型按 `format` 显示中文标签（检测规则 / 规则归档 / CSV 威胁列表 / IP / CIDR 列表），并提供到 `/about`（「关于与许可」）的许可与署名入口；不展示上游 URL 与品牌许可长摘要。状态词（正常 / 未变更 / 缓存回退 / 需要访问密钥 / 失败 / 已禁用 / 未知）原样保留，仅换样式与按钮层级。
- 有效性（`RuleEffectivenessPanel`）：判词卡用语义徽标（`verdictMeta` 的 className 需要同步到新 token，单测断言 `'slate'` 要更新）；统计小卡改 `sunken` 格；命中趋势表头 `sunken`。
- 版本历史（`RuleVersionsPanel`）：diff 删除行 `bg-danger-bg`（`#fdeceb`）字色 `#a51f15`，新增行 `bg-ok-bg`（`#e9f5ee`）字色 `#1c7a4b`，行内 mono 12px；不再用 40% 透明红绿底。

#### 资产（`routes/assets/+page.svelte` + `lib/components/assets/*`）

- 必须保留每张卡的 `<article>` 与其中 `<h2>`（E2E 用 `article h2` 收集名称）。
- 卡片：`bg-surface border border-line rounded-[6px] p-4`；h2 15px 600；类型/关键级别徽标；"画像/编辑/删除" 28px 次按钮/幽灵按钮；说明行 12px `ink-3`。
- 搜索表单与分页条：紧凑 32px 控件；分页条保留 "上一页 / 第 N 页 · 本页 M 个资产 / 下一页" 与每页数量 select。
- 画像面板：统计块用 `sunken` 格 + mono 数值；"查看该资产相关告警" 用主按钮样式。
- 删除确认框走统一 `.dialog`（`role=alertdialog` 不动）。

#### 设置（`routes/settings/+page.svelte` + `lib/components/settings/*`）

- h1 "系统设置"；4 张 summary 卡改读数格；drift 红/amber 提示区改成浅底 + 左 3px 状态条的面板；6 个标签页改下划线式。
- 表单（`SettingsForm`）：字段标签 12px `ink-3` 在上，输入/选择 32px，字段按 `sunken` 分组块，组标题 13px 600；只读值 mono；底部保存条 `sticky bottom-0 bg-surface border-t border-line`（去掉模糊和阴影）。
- 导入导出 / 用户 / 审计 / 令牌面板：表格化行 36–40px、hairline、mono 时间；一次性明文令牌与 TOML 用 `sunken` + mono 12px 块；确认框统一 `.dialog`（保留标题如"确认回滚配置版本"与"确认回滚"按钮）。
- 审计筛选表单紧凑化；空态文案不变。

#### 传感器（`routes/sensor/+page.svelte` + `SensorStat.svelte`）

- 每个 section 改平面卡片（无阴影）；区块标题 13px 600；`SensorStat` 改 `sunken` 格：标签 11px `ink-3`、值 15px mono 600、提示 11px `ink-3`，tone 色只作用在数值上（danger/warn/ok 用新 token）。
- 顶部总体健康徽标沿用语义色；自动刷新 select 与刷新按钮 32px。

#### 导航 / 顶栏 / 登录（`AppShell.svelte`、`routes/login/+page.svelte`）

- 顶栏高 52px，白底，`border-b border-line`，去掉 `backdrop-blur`（非必须）；Logo 保持；统一检索框高 32px、`bg-sunken border-line rounded-[4px]`，focus 变白底 + primary 边框，宽度 `lg:max-w-md`。
- 右侧用户区：角色徽标 12px 浅底，退出用幽灵按钮。
- 侧栏宽 176px / xl 192px，白底，`border-r border-line`；项高 32px、13px `ink-2`；激活项 `bg-primary-tint text-primary font-medium` + 左侧 2px primary 竖条（用 `box-shadow: inset 2px 0 0 var(--color-primary)`）；hover `bg-sunken`。导航项保持平铺，不加分组和图标（设计期 8 项；2026-12-24 追踪清单切片后为 9 项，含「追踪」`/tracking`）。
- 小屏横向导航：32px 高 chip，激活 primary-tint；保持两套 nav 共用 `aria-label="主导航"`（`flows.ts:25-31` 靠 `:visible` 区分）。
- 页脚许可声明降到 11px `ink-4`，单行居中/换行，文案不动。
- 登录页：居中卡片 360px，`bg-surface border border-line rounded-[6px]`，无阴影；输入高 36px；主按钮全宽 36px；`#username` `#password` 与"登录"按钮不动。

---

## 4. 方向 B（备选）：安静驾驶舱 Quiet Cockpit

### 4.1 概念

在现有"白卡 + 浅灰底"的语法上做精修：不改整体布局节奏，把散落的颜色收敛成一套 token，把主色从 sky 换成靛蓝，把低危从 sky 改成中性灰，把阴影压到几乎看不见，把字号对比度和控件尺寸统一。改动最保守，回归风险最低。

### 4.2 token 与差异

```css
@theme {
  --breakpoint-wide: 90rem;
  --color-canvas: #f5f6f8;
  --color-surface: #ffffff;
  --color-sunken: #f8f9fb;
  --color-line: #e2e6ec;
  --color-line-strong: #cbd2dc;
  --color-ink: #101828;
  --color-ink-2: #344054;
  --color-ink-3: #5c6779;
  --color-ink-4: #8a94a6;
  --color-primary: #274c9c;
  --color-primary-hover: #1f3d7f;
  --color-primary-tint: #eef2fb;
  --color-primary-line: #c3cfea;
  /* 级别 */
  --color-sev1: #b42318;  /* 实心白字 */
  --color-sev2: #b54708; --color-sev2-bg: #fff4e5;
  --color-sev3: #8a6200; --color-sev3-bg: #fff7dd;
  --color-sev4: #475467; --color-sev4-bg: #eef2f6;
  --color-ok: #1c7a4b; --color-ok-bg: #e9f5ee;
  --color-danger: #b42318; --color-danger-bg: #fdeceb;
  --radius-sm: 6px; --radius-md: 8px;
  --shadow-card: 0 1px 2px rgba(16,24,40,.06);
  --shadow-drawer: -12px 0 32px rgba(16,24,40,.12);
}
```

对比度：ink/canvas 16.41、ink-2/surface 10.46、ink-3/surface 5.72、primary/surface 8.08、white/primary 8.08、primary/primary-tint 7.20、danger/surface 6.57。

与 A 的差别：
- 字号基准 14px（A 13px），页面标题 24px；行高 48px（A 44px）；卡片内边距 16px（A 12–16px）。
- 圆角 8px、保留极浅 `shadow-card`；KPI 仍是 4 张独立卡片（保留现有 `gap-2` 网格），顶部无 3px 色条，只用数值颜色区分类别。
- 级别徽标用胶囊（`rounded-full`），状态用圆点；严重级别仍是实心仅"严重"。
- 标签页保留下划线式，或用 `bg-primary-tint` 的选中胶囊（实现更省事）。
- 筛选区保持白卡 + 6 列网格，只统一输入高度 34px 与标签样式。
- 图表：柱 `#c7d5f4`、线 `#b42318`、主色 `#274c9c`；Sankey 种类色与事件 10 色沿用 A 的色值（主色位换靛蓝）。
- 抽屉宽 600px，左上右下 8px 圆角。
- 新增内容与 A 相同（可选 triage 读数条可不做，或做成 4 个紧凑统计格）。

工作量比 A 少约 30%，观感提升集中在配色收敛、对比度、控件统一；缺少 A 的信号带和读数条那种一眼可辨的特征。

---

## 5. 两方向对比

| 项 | A 信号带 | B 安静驾驶舱 |
|---|---|---|
| 气质 | 冷白仪器面板，细线、读数、信号带 | 现有卡片语法的精修版 |
| 主色 | 深青蓝 `#0e5a8a` | 靛蓝 `#274c9c` |
| 密度 | 高（13px 正文、44px 行） | 中（14px 正文、48px 行） |
| 阴影 | 无（抽屉除外） | 极浅卡片阴影 |
| 记忆点 | 级别信号带 + triage 读数条 | 一致性、克制 |
| 回归风险 | 中（行结构、抽屉、导航都动样式，但 DOM 契约不变） | 低 |
| 估算 | 5.5–7 人日 | 3.5–4.5 人日 |
| 推荐 | 是 | 作为降风险备选 |

---

## 6. 明确不改

- 功能、信息架构、路由、URL 查询参数、localStorage key `sentinel.alerts.columns.v1`。
- 中文界面与北京时间显示、时间格式；签名中文映射。
- 告警列表列顺序、`data-column` 取值、`data-testid`（`alerts-list-columns`、`alert-mobile-summary`、`alert-mobile-count`、`alert-mobile-status`）、`main li button` 行结构、`article h2` 资产卡结构。
- 工作台网格类名链 `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4` 与 4 个直接子 div。
- `nav[aria-label="主导航"]` 两套 nav 结构、`role=dialog aria-label="告警详情"`、`role=alertdialog` 及名称、`role=tab`、`p[role=status]`、`[aria-live=polite]`。
- `#alert-note`、`#username`、`#password`、所有被断言的按钮/标题/占位/状态文案（见调研 §6）。
- 访问密钥输入框（label、`aria-describedby`、状态词、不回显明文）；筛选字段集合与顺序（筛选区不默认折叠）。
- 键盘快捷方式（`/ j k Enter a c Esc`）、SSE 行为、URL 筛选回填、导出/下载文件名。
- 不引入外部字体、CDN、新 UI 框架或依赖；不改 `docs/PLAN.md`；不引入暗色主题。
- 不改后端与 API 类型。

---

## 7. 实施范围、风险与工作量

### 7.1 要动的文件

- 全局：`web/src/app.css`（token + 语义类 + focus/reduced-motion）、`web/src/app.html`（body 背景类换 token）、`web/src/lib/components/AppShell.svelte`。
- 页面：`web/src/routes/login/+page.svelte`、`alerts/+page.svelte`、`dashboard/+page.svelte`、`flows/+page.svelte`、`events/+page.svelte`、`rules/+page.svelte`、`assets/+page.svelte`、`tracking/+page.svelte`（2026-12-24 新增）、`sensor/+page.svelte`、`settings/+page.svelte`（以及 `+/layout.svelte` 居中占位屏的配色）。
- 组件：`web/src/lib/components/alerts/*`、`dashboard/*`、`assets/*`、`rules/*`、`settings/*`、`sensor/SensorStat.svelte`。
- 颜色映射：`web/src/lib/alerts/format.ts`、`alerts/chart.ts`、`dashboard/format.ts`、`dashboard/charts.ts`、`assets/model.ts`、`rules/format.ts`（或 `effectiveness` 相关）、`settings/format.ts`、`settings/users.ts`、`sensor/format.ts`，以及各 `className` 辅助函数。
- 测试同步：`web/src/lib/alerts/chart.test.ts:37`、`web/src/lib/dashboard/format.test.ts:54-57`、`web/src/lib/rules/effectiveness.test.ts:65`（断言 `'slate'`）。
- 不需要改 TS 类型/接口结构；不需要新依赖。可选新增 `web/src/lib/ui/classes.ts` 放重复的 className 串（非必须）。
- 草图（非业务代码）：`web/design-preview/a-*.html`、`b-*.html`。

### 7.2 测试/E2E 影响

- 唯一被断言依赖的 Tailwind 类名链是工作台网格（`responsive.spec.ts:110-112`），必须保留。
- 文案、角色、id 全部不动，则 `auth-flow`、`alerts-list`、`z-alerts-triage`、`roles`、`open-mode`、`assets`、`rules-auth-key` 应无改动通过；单测只需更新 3 处色值/类名断言。
- 溢出断言（`responsive.spec.ts` 5 视口 × 6 页面）是最大风险：等宽字体更宽、抽屉并非该测试对象但筛选网格/表格列在 720/1080 宽可能挤出；实现时每个页面改完立刻跑 `responsive.spec.ts`，必要时对 IP 列加 `min-w-0 truncate` 或降低 mono 字号到 11px。
- `flows`、`events`、`login` 不在溢出矩阵里，但需手测 720 宽。
- 工作台 `wide:grid-cols-4` 依赖 `wide=90rem` token，保留。

### 7.3 工作量估算（一名实现者，含自测）

| 块 | A | B |
|---|---|---|
| token/语义类 + AppShell + 登录 | 0.75 | 0.5 |
| 告警列表 + 时序 + 批量条 | 1.5 | 1.0 |
| 告警抽屉 | 1.0 | 0.5 |
| 驾驶舱（筛选栏 + KPI + 图 + 表） | 1.25 | 0.75 |
| flows + events | 0.5 | 0.4 |
| rules（三面板 + 规则源访问密钥） | 0.5 | 0.35 |
| assets + sensor | 0.5 | 0.35 |
| settings（6 标签 + 弹窗统一） | 1.0 | 0.6 |
| 测试同步 + 窄屏/对比度/截图核对 | 0.5 | 0.35 |
| 合计 | 5.5–7 人日 | 3.5–4.5 人日 |

---

## 8. 草图

静态 HTML 草图（无业务逻辑、无外部资源，示例数据取自现有种子：db-1、10.0.0.5 → 10.0.0.10:443 等）：
- `web/design-preview/direction-a.html`：告警列表、告警抽屉、驾驶舱三个屏（顶部分屏切换）。
- `web/design-preview/direction-b.html`：同样三个屏的 B 方案。

直接浏览器打开即可，按 1440 宽设计；窄屏行为以本文档规则为准。

---

## 9. 待确认

1. 选 A（推荐）还是 B；或 A 的配色 + B 的卡片语法（成本介于两者）。
2. triage 读数条是新增的视觉块（只读已加载数据，不改接口，不影响测试）——A 里是否保留。
3. 页脚许可声明是否可以从主内容下方挪到侧栏底部/设置页"关于"区（文案不变，位置变）；保守做法是留在原位只是降级到 11px。
