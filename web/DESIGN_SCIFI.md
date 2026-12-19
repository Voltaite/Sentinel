# SENTINEL 前端改版设计提案：SENTINEL / 监听栅格（SIGNAL GRID）

状态：阶段 2 已实施，实施基线为 main `b43d974`（含 PR #13 服务重启 UI；设计方向基于 `5d3053e` 的「方向 A 信号带」浅色驾驶舱）。本文记录方向、token、组件规则、逐页改法、实施偏差与已知缺口；阶段 2 由 7 个提交 `bd726e0`（设计提案与静态草图）、`a9e4cde`（token 与外壳/登录页）、`8ca16e8`（告警 Triage 与抽屉）、`04a6f59`（驾驶舱与流量/事件）、`325d3e5`（资产与传感器）、`aeaac31`（规则页与规则源列表）、`a7a9fcf`（设置页与服务控制）完成。旧 `web/DESIGN_PROPOSAL.md` 已被本提案取代（不修改旧文件）。

实现顺序建议：先读第 2、4、7 节建立 token 与迁移口径，再按第 5 节逐页落地，最后用第 9 节清单核对测试契约。

## 1. 概念与视觉原则

一句话定位：**把 SENTINEL 做成一台安静的网络监听仪——深色机架顶栏、浅色仪表画布，信号带是唯一的彩色线索。**

设计原则：

1. **仪器优先，不做卡片 SaaS。** 页面首先是工作台：高密度、可扫描、可定位。白底面板用 1px 细线分割，不靠大圆角、大阴影和层层浮起制造层级。
2. **颜色只表达信号和语义。** 主色绿负责当前导航、主操作和通过状态；信息蓝负责链接与标签页；告警四级色只出现在 3px 信号带、图例色块和少量 tint；其余区域保持近黑、白、蓝灰。
3. **硬边与细线。** 所有容器、按钮、输入、徽标、表格、标签页、抽屉、对话框、进度条和图表柱一律直角。层级由底色、1px 边线和 2px 硬边选中条表达。
4. **原始机器数据进终端块。** 只有原始 EVE、JSON、TOML、规则文本/diff 这类机器输出使用深色终端块；普通配置、表单、提示和 diff 摘要保持浅色。
5. **克制科技感。** 科技感来自等宽数字、刻度尺、细线框、终端标题条和紧凑的信息密度，不来自发光、渐变、玻璃拟态或动画。
6. **记忆点只放在「信号栅格」。** 两处：Triage 四段比例条下方的一条 1px 刻度尺，以及告警列表每行左侧的 3px 级别信号带。刻度尺不铺到其他页面，避免变成装饰语言。

### 1.1 自我审查：删掉的通用 AI 模板装饰

以下元素在探索阶段考虑过，已明确删除：

- 暗黑整页主题、霓虹描边、外发光、文字发光、扫描线动画、脉冲呼吸灯；
- 渐变按钮、渐变标题、彩色光晕背景、玻璃拟态/毛玻璃卡片；
- 胶囊形状态标签、大圆角卡片、悬浮阴影卡片、每块内容都包一张独立卡片；
- 全站英文 eyebrow（如 `TELEMETRY / OVERVIEW / STATUS`）、装饰性编号和大面积全大写；
- 把仪表盘做成「科技大屏」：装饰网格铺满全页、斜切角、HUD 圆环、地图装饰；
- 动效堆叠：入场淡入、数字滚动、柱状图逐条生长、hover 放大。仅保留 120ms 颜色/边线过渡和 ECharts 必要绘制。

保留的「科幻现代」只有可落地的克制细节：方角、1px 细线、2px 硬边选中条、等宽数字、Triage 刻度尺、终端块标题条、状态 LED 圆点、登录页极淡的 24px 背景网格。

---

## 2. 设计 token

### 2.1 `web/src/app.css` 的 `@theme` token

沿用现有 `--color-*` 命名，方便 Tailwind 类名平滑迁移；新增顶栏、链接、终端、告警 signal 和图表色板。现有 `app.css:3-73` 的 token 整体替换为下表，保留 `--breakpoint-wide: 90rem`。

```css
@theme {
	/* 90rem = 1440px: four workbench cards at 1440/1920, 2x2 at 1366/1080. */
	--breakpoint-wide: 90rem;

	/* 机架顶栏 */
	--color-topbar: #0b1219;
	--color-topbar-line: #24313e;
	--color-topbar-ink: #f1f5f9;
	--color-topbar-muted: #9fb0be;
	--color-topbar-accent: #34d399;
	--color-topbar-field: #0f1a24;
	--color-topbar-field-line: #2a3946;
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
	--color-sev3-signal: #a97900;
	--color-sev3-bg: #fff7d6;
	--color-sev3-line: #e3cb7d;
	--color-sev4: #3d5a73;
	--color-sev4-signal: #5b86a8;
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

- `--color-line` 与 `--color-hairline` 只作装饰分隔线（白底 1.35:1 / 1.22:1）；输入框、按钮等可交互控件边界统一使用 `--color-line-strong` `#7B8B9A`（对白底 3.50:1、对画布 3.11:1、对下沉底 3.29:1）。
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
- **ECharts tooltip 统一**：所有 tooltip（Sankey、事件类型环图、趋势、告警时序）加 `borderRadius: 0` 与 `extraCssText: 'border-radius:0;box-shadow:none;'`；白底、1px `--color-line`（`#D7DFE7`）边框、无阴影。`charts.ts` 与 `lib/alerts/chart.ts` 中旧的轴/标签/提示硬编码色同步替换为新 token 值（轴/分割线 `#D7DFE7`/`#E4E9EE`、轴标与提示次要文字 `#52616E`、标签文字 `#33424F`）。趋势图 `option.color` 同步为 `['#2E7D5B', '#A51F15']`，系列 `itemStyle`/`lineStyle` 同步 `chart-trend #2E7D5B` 与 `danger #A51F15`（`alerts/chart.ts` 同样处理并更新 `alerts/chart.test.ts:37`）。
- **状态色与 `triageStatusMeta()`**：`--color-st-*` 仅用于状态 LED、KPI 顶条/进度段（以及 `TRIAGE_STATUS_COLORS` 图表色），不承担正文文字。`alerts/format.ts:236-260` 的 `triageStatusMeta()` 的 `className` 不再输出 `text-st-*` 正文类，改为 LED 圆点映射 `bg-st-ack/closed/fp/open`（代码中不得再出现 `text-st-*` 文字类）；`alerts/+page.svelte:214` 的本地 `statusDot` 与 `AlertDrawer.svelte:525` 的本地 `statusDotClass` 均保留并输出同一组 `bg-st-*`（用于 6px LED），组件也可改为直接消费 `triageStatusMeta().className`，但不得再承担正文文字色；`TRIAGE_STATUS_COLORS` 仍供 `dashboard/format.ts` 导入（不是本地常量），其值同步为 `#B45309/#1F5FBF/#5B6B78/#0B6E4F`。

### 2.2 对比度实测

按 WCAG 2.x 相对亮度公式用 Node 实算：`L = 0.2126R + 0.7152G + 0.0722B`（sRGB 先反伽马），`ratio = (Lmax + 0.05) / (Lmin + 0.05)`。下表共 50 行，是本文 token 的实测结果；所有文字组合均 ≥ 4.5:1，最低为 sev2/sev3 ink 在 canvas 上的 4.87:1、4.88:1，没有为了视觉效果降低门槛。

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
| 顶栏主文字 · topbar | `#F1F5F9` on `#0B1219` | 17.20:1 | 通过 |
| 顶栏次要文字 · topbar | `#9FB0BE` on `#0B1219` | 8.46:1 | 通过 |
| 顶栏强调绿 · topbar | `#34D399` on `#0B1219` | 9.80:1 | 通过 |
| 顶栏主文字 · topbar-line | `#F1F5F9` on `#24313E` | 12.10:1 | 通过 |
| 顶栏次要文字 · topbar-line | `#9FB0BE` on `#24313E` | 5.95:1 | 通过 |
| 顶栏搜索文字 · topbar-field | `#F1F5F9` on `#0F1A24` | 16.06:1 | 通过 |
| 顶栏搜索占位 · topbar-field | `#9FB0BE` on `#0F1A24` | 7.90:1 | 通过 |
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
| `sev3-signal` | `#A97900` / 白底、画布 | 3.87:1 / 3.44:1 | 达 3:1 |
| `sev4-signal` | `#5B86A8` / 白底、画布 | 3.87:1 / 3.44:1 | 达 3:1 |
| 趋势柱 `chart-trend` | `#2E7D5B` / 白底、画布 | 5.00:1 / 4.44:1 | 达 3:1 |
| 图表色板 `chart-1..10` | 10 色 / 白底、画布 | 白底 4.92–7.56:1；画布 4.38–6.72:1 | 达 3:1 |
| Sankey 固定分类色（来源/事件/目标/资产组/未分组） | `#B04A0B/#1F5FBF/#8A6200/#0B6E4F/#5B6B78` / 白底 | 5.48–6.25:1 | 达 3:1 |
| Sankey 未知 kind 回退「其他」 | `#94A3AE` / 白底 | 2.59:1 | 明确例外：仅未知 kind 回退，有「其他」文字标签 |
| 状态 LED 四色 | `#B45309/#1F5FBF/#5B6B78/#0B6E4F` / 白底、画布 | 5.02/6.09/5.50/6.25；画布 4.46/5.41/4.89/5.56 | 达 3:1；仅辅助，不作文本色 |
| 顶栏搜索聚焦边 `topbar-accent` | `#34D399` / `topbar-field`、`topbar` | 9.15:1 / 9.80:1 | 达 3:1 |
| 顶栏搜索静止边框 `topbar-field-line` | `#2A3946` / `topbar-field`、`topbar` | 1.48:1 / 1.59:1 | 明确例外：低于 3:1；由聚焦时 2px `topbar-accent` 边和 ≥4.5 的文字/占位符弥补，若评审要求严格 1.4.11 需另行调整该 token |
| 品牌方块 `brand` | `#149D66` / 白底、画布、顶栏 | 3.47:1 / 3.09:1 / 5.42:1 | 达 3:1 |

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
- 进度条：一律方角，不再使用 `rounded-full`。复选框不强制自定义圆角，复用原生方角外观并设 `accent-color: var(--color-primary)`。
- 阴影：仅 AlertDrawer 使用 `--shadow-drawer`，alertdialog/dialog 使用 `--shadow-dialog`；其他面板、下拉、按钮、卡片无阴影。选中态/当前项的 2px 内嵌条是硬线，不算阴影。
- 动效：仅颜色/边线/背景 `transition-colors duration-150`（或 120ms）；不加位移动画、缩放、发光动画。保留 `app.css:171-179` 的 reduced-motion 降级。
- 焦点：`:focus-visible` 2px 实线 `--color-primary`，`outline-offset: 2px`；输入聚焦时边框变 `--color-primary` 并加 2px 硬边外框替代旧的 3px 半透明 ring。现有 `app.css:114-116` 的 `.input:focus-visible { outline:none }` 以及 `.input` 里的 `focus:outline-none focus:ring-[3px]` 必须删除/改写，恢复 2px 可见 focus outline（或同等可见方案，兼容 Windows 高对比模式）。深色顶栏内的控件使用 `--color-topbar-accent` 作焦点色，确保可见。

---

## 3. 外壳与品牌（`AppShell.svelte`）

保留现有 DOM 骨架、路由结构、导航顺序、`nav[aria-label="主导航"]`、`role="search"`、`#global-search`、退出登录、匿名/角色 badge 文案与 `aria-current`；只换外观和图标。品牌可见文案变更（需用户确认）：`Sentinel` → `SENTINEL`、`安全驾驶舱` → `被动网络 IDS · 监听台`；页面 `<title>` 字符串（如 `登录 · Sentinel`）保持不变；E2E 未断言旧品牌字串（已核对 `web/e2e` 无 `Sentinel`/`安全驾驶舱` 断言）。

### 3.1 顶栏

- `header`：sticky 顶部，桌面高度 56px，背景 `--color-topbar`，1px 底边 `--color-topbar-line`；无圆角、无渐变、无阴影。
- ≤1023px 允许换行，禁止 `overflow-hidden` 裁切；搜索框可换行到第二行。保留 `flex-wrap`，把 `min-h-[52px]` 改为 `min-h-14`（56px），`py-1.5` 改 `py-2`。
- 品牌区：
  - 左侧 30×30 直角方块的绿底品牌图标，右侧两行文字：第一行 `SENTINEL`（白色 `--color-topbar-ink`，13px semibold，`tracking-[0.08em]`），第二行 `被动网络 IDS · 监听台`（11px，`--color-topbar-muted`）。在窄屏可以只留第一行和图标，但不要截断品牌图标。
  - 图标使用内联 SVG，禁止外部图片和 `currentColor` 误用到品牌绿：

```html
<svg viewBox="0 0 30 30" width="30" height="30" aria-hidden="true" focusable="false">
	<rect width="30" height="30" fill="var(--color-brand)" />
	<path d="M21 8H9v5h12v4H9v5h12" fill="none" stroke="var(--color-brand-ink)" stroke-width="2.5" />
</svg>
```

  - 登录页同款图标放大为 32×32，`viewBox` 与路径不变，不另画一套标志；图标填充/描边使用 `var(--color-brand)` / `var(--color-brand-ink)`，不硬编码 hex。

- 统一检索表单：输入框改深色终端风格——底 `bg-topbar-field`、1px 边 `border-topbar-field-line`、文字 `--color-topbar-ink`、占位符 `--color-topbar-muted`、无圆角、高度 36px；聚焦边框 `--color-topbar-accent`。提交按钮方角主色绿底白字 `btn btn-primary btn-md`，保持 `检索/跳转中…` 文案和 disabled 行为。
- 账号区：
  - 匿名 badge：深色顶栏适配，`border-topbar-line bg-transparent text-topbar-muted`，方角，保留 `开放模式 · 匿名` 全文。
  - 用户名：`text-topbar-ink`；角色 badge：方角薄边，例如 `border-topbar-line bg-topbar-line/40 text-topbar-ink`，或角色为只读时用 `text-topbar-muted`，保留角色中文标签。
  - 退出按钮改深色 ghost：`text-topbar-muted hover:text-topbar-ink hover:bg-white/5`，方角；保留 `退出中…/退出登录` 文案与失败提示。
  - `searchError`/`logoutError` 提示条仍在顶栏下方，方角、左 3px 语义条，浅色背景放在深色顶栏下方，不要改成深色。

### 3.2 侧栏与导航

- lg 及以上左侧栏宽度固定为 `w-48`（192px），白底 `bg-surface`，右侧 1px `border-line`；底部文案随品牌可见文案改为 `SENTINEL P3 · WebUI`（需用户确认），上方用 1px 顶线分隔。
- 分组标题仍是「导航」，样式为 11px `text-ink-4`，左对齐，不加英文。
- 8 个导航项顺序、href、中文标签不变：告警 Triage、统计、流量、事件、规则、资产、传感器、设置。
- 每项新增 16px 细线内联 SVG 图标（`width=16 height=16 viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"`），与文字间距 8px：
  - 告警 Triage：脉冲折线叠盾形（或脉冲折线）；
  - 统计：三根高低柱；
  - 流量：双向/右向箭头；
  - 事件：三行列表；
  - 规则：花括号 `{ }`；
  - 资产：方盒/立方体轮廓；
  - 传感器：波形折线；
  - 设置：三条滑杆。
- 导航项统一 36px 高（`h-9`），方角。当前项：`bg-primary-tint text-primary font-medium shadow-[inset_2px_0_0_var(--color-primary)]`（浅绿底 + 2px 绿左竖条 + 绿字）；非当前：`text-ink-2 hover:bg-sunken hover:text-ink`。保留 `aria-current="page"`。
- lg 以下横向导航：方角，当前项浅绿底 + 2px 绿色底边（`border-b-2 border-primary`），非当前灰字，保留 `flex-wrap`，不裁切。
- `nav.ts` 的 `pending` 标记保留原样，若仍有页面处于建设中有同样的方角小标签，不用胶囊样式。

### 3.3 主内容与页脚

- 主线仍为 `mx-auto w-full min-w-0 max-w-[1600px] flex-1 p-3 sm:p-4 lg:p-6`。
- 页脚保留现有 GeoIP 与规则源许可全部文案和外链，改白底、1px 顶线 `border-line`、`text-ink-4`，不删许可说明。

---

## 4. 通用组件与终端块

### 4.1 `app.css:97-169` 语义类迁移

- `.panel`：`rounded-none border border-line bg-surface`，无阴影。
- `.panel-sunken`：`rounded-none border border-line bg-sunken`。
- `.field-label`：12px，`text-ink-3`。
- `.input`：方角，`h-8 border border-line-strong bg-surface px-2 text-[13px] text-ink placeholder:text-ink-4`；聚焦 `border-primary` + 2px 可见 `outline`（`outline-offset: 2px`，无圆角、无半透明 3px ring）；删除 `app.css:114-116` 的 `.input:focus-visible { outline:none }` 与 `focus:outline-none focus:ring-[3px]`，确保 Windows 高对比模式下仍有可见焦点；禁用保持 60% 透明。顶栏搜索框高 36px 使用 `bg-topbar-field border-topbar-field-line focus-visible:outline-topbar-accent`；登录页输入 36px。
- `.btn`：去 `rounded-sm`，改方角，13px medium，保留 `btn-sm` 28px、`btn-md` 32px；主按钮绿底白字 hover 深绿；次按钮白底 1px `line-strong`，hover `sunken`；ghost 透明，hover `sunken`；`.btn-danger`（tint 触发按钮）用 `danger-bg` + `danger` 文字/边框，hover 保持浅底改为 `bg-danger-hover-bg border-danger-hover text-danger-hover`（`#7F1710` on `#FAD9D4` 7.84:1）；实心危险确认按钮单独用 `bg-danger text-on-primary hover:bg-danger-hover`，两类不要混改。
- `.badge`：方角，高 20px（草图同样改为 20px），1px 边，12px medium，无胶囊；状态、协议、角色都用方角 badge。告警严重级别与资产关键级别统一为方角薄边 `sevN-bg` 底 + `sevN-line` 边 + `sevN-ink` 文字（可加 2px 左 `sevN-signal` 条），禁止实心 `bg-sev1 text-on-primary`。
- `.tab`：保留 36px 高与下划线条；默认 `text-ink-3`，hover `text-ink`；`.tab-active` → 蓝字 `text-link` + `border-link` 2px 下划线（不再用主色绿）。所有页面的 `role="tablist"`/`role="tab"` 语义保留。
- `.dialog-backdrop`：`rgba(6,12,18,.48)`；`.dialog-panel`：方角、1px `line`、`shadow-dialog`，无其他阴影。
- 新增可复用终端块语义类（可以放在 `@layer components`，不增加 JS 组件）：
  - `.term-block`：`bg-term-bg border border-term-line text-term-ink font-mono text-[12px] leading-[18px]`，方角；
  - `.term-bar`：`bg-term-surface border-b border-term-line px-2.5 py-1.5 text-[11px] text-term-muted`，左侧可放 1px 小色条；
  - `.term-body`：`overflow-auto p-2.5`，长行在 TOML/JSON 中可横向滚动或 `break-all`/`whitespace-pre-wrap`，以不撑破 720px 页面为准；
  - `.term-danger`/`.term-warn`/`.term-accent` 用对应终端色。所有终端块 `role`/`aria-label` 和现有 `<pre>` 选择器保持。
- 表格：表头统一 32px 高、`bg-sunken`、12px `text-ink-3`、1px 底线；数字列右对齐 mono；行 hover 统一用固定浅绿 `#F3FAF6`（`hover:bg-[#F3FAF6]`，替代旧的 sunken hover；不要用 primary-tint 透明度叠加，40% 叠白实算为 `#F5FBF8` 而非 `#F3FAF6`），选中行 `bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]`（2px primary 内嵌左条）；列表行分隔从 `divide-line` 保持 1px hairline/line。只给实际存在的表头行加此规格（例如 `AssetProfilePanel`、用户/令牌/版本/apply 列表没有表头，不要硬造 32px 表头）。
- 提示条：保留左 3px 语义条（`border-l-[3px]`）、方角、各自语义底/边/文字；不要改成圆角横幅或整块高饱和色。
- Toast：统一为浅色表面提示（`bg-surface` + 1px `border-line-strong` + 左 3px 语义条：成功/通过用 green `primary`，失败/危险用 `danger`），方角；不增加暗色 toast 例外。
- 进度条：统一方角轨道 `bg-line`，填充方角，不再 `rounded-full`。

### 4.2 暗色终端块的允许范围

只允许以下五处使用 `.term-block`，其余页面/面板都是浅色：

1. AlertDrawer 的原始 EVE 展示（唯一深色终端块；原始 JSON（API 返回字段）保留现有嵌套 `<details>` 与浅色 `panel-sunken` `<pre>`，标题不改，不新增第二个深色块）；
2. `/settings` 导入导出中的 TOML 展示与输入（`SettingsTransferPanel` 导出的脱敏 TOML、导入 TOML 文本框、可选 secrets 行输入若紧邻 TOML 可同风格）；
3. `/settings` 版本历史详情中的脱敏配置快照（`SettingsVersionsPanel` 的 `config_toml`，已去除所有 secret 值；用 `<details class="term-block">` + `.term-bar` 展示）；
4. `/sensor` 的原始 JSON `<details>`（正常响应与结构异常时的原始响应）；
5. `/rules` 版本历史里的原始规则文本/diff（可选，若当前没有原始文本接口则不做；做了也用终端块，不把普通状态摘要改成深色）。

终端块内文字使用 `--color-term-ink`，次要提示 `--color-term-muted`，错误 `--color-term-danger`，成功/强调 `--color-term-accent`，警告 `--color-term-warn`。不要在浅色表单里嵌入大面积深色背景作为装饰。

---

## 5. 逐页改法

以下每页的「保留」指结构和可访问性/测试钩子不动，「改法」只涉及样式、层级和允许的终端块。不要改页面文案、请求逻辑、时间逻辑（继续显示北京时间 Asia/Shanghai）、路由 query 和键盘快捷键。

### 5.1 `/alerts`（`routes/alerts/+page.svelte`）

布局保留：页头（标题、刷新、SSE 状态「实时已连接」文案）、Triage 读数条 → 新告警横幅 → 只读提示 → 错误/通知 → 筛选区 → 告警列表/分页 → 粘性批量条 → AlertDrawer。

- **页头**：标题 20px/28 semibold；次要说明 `text-ink-3`；主操作仍是方角次按钮/主按钮；不改 `实时已连接`、`已加载 N 条`、北京时间文案。错误/通知条用方角 1px 边框 + 左 3px 语义条。
- **Triage 读数条**：
  - 保留 `section aria-label="Triage 概览"`、`min-h-16`，改成白底方角 `.panel`，内部用 1px 竖线分隔三组信息（`divide-x divide-line`），不嵌套卡片。
  - 左侧保留 28px/32 semibold mono 待处理数与「待处理 / 当前已加载范围」标签；大数字颜色统一 `text-ink`（待处理为 0 时可用 `text-ink-3`），不再用状态色/橙色作正文。
  - 中间保留四段比例条（严重/高危/中危/低危）：比例条统一 **8px 高（`h-2`）** 方角、轨道 `bg-line`，四段使用 `bg-sev1-signal`…`bg-sev4-signal`，段间用 1px 白缝（实际实现为每段 `border-r border-surface`，末段 `last:border-r-0`），不用圆角。
  - 在比例条下方加一条 **8px 高刻度尺**（仅此页）：用内联 SVG `height=8`（`viewBox="0 0 1000 8"`，`preserveAspectRatio="none"`），底线 1px `line-strong`；按 **1% 细刻度**绘制共 **101 条**竖线（0%–100% 每 1% 一条），其中每 10% 一条主刻度（11 条）更高/更深：主刻度 6px 高、`line-strong`，次刻度 3px 高、`line`；竖线宽 1px（`vector-effect="non-scaling-stroke"`），`aria-hidden="true"`，不要用 CSS 渐变模拟。刻度尺与比例条同宽，下方仍保留「严重 N / 高危 N / 中危 N / 低危 N」文案；再加一排小方角色块图例（`h-2 w-2` 方块 + 中文级别名/数字），色块为装饰，文本承担语义。
  - 右侧保留已确认/已关闭计数，数字 mono、文本 `text-ink-3`；整体不加胶囊。
- **筛选区**：`panel-sunken` 改方角；保留「筛选」「已启用 N 项筛选」「重置筛选」及所有输入。预设时间与级别切换钮用方角分段按钮，选中项统一 `border-primary bg-primary-tint text-primary`（不用链接蓝填充，保留 `aria-pressed`）；**`/alerts` 初始筛选保持全保留期（空 `from`/`to`），不自动写入时间预设**；告警时序默认独立显示最近 7 天。这是为保持 URL/重置筛选/E2E 契约的已确认偏差（详见 §8.1），不把「默认时间筛选」与告警时序统一到最近 7 天；输入框统一 `.input` 方角；`q` 的后端忽略说明保留。筛选区底部分隔线 `border-line`。
- **列表表格**：
  - 外层 `.panel` 方角；表头保留 `data-testid="alerts-list-columns"`、`data-column=time/severity/signature/count/endpoints/protocol/status/assignee`、1440 7 列 / 1080 6 列 / 720 隐藏表头逻辑和所有列文字，只把表头高度 32px、背景 `bg-sunken`、12px `text-ink-3`、底线 1px；时间/计数/协议/端点列加 `.num` 或 mono。
  - 行保留 `li > button`、左侧 3px 级别信号带 `w-[3px] bg-sevN-signal`（关闭/误报可保持 0.35 透明度但不能移除语义文本）；hover 用固定浅绿 `#F3FAF6`（`hover:bg-[#F3FAF6]`；不要用 primary-tint 透明度叠加，40% 叠白实算为 `#F5FBF8` 而非 `#F3FAF6`），选中行用 `bg-primary-tint` + 2px 主色内嵌左条，保持 120–150ms 颜色过渡。
  - 复选框改方角（原生 checkbox + `accent-primary`，不要圆角外框）；`aria-label="选择告警 ..."` 保留。粘性批量条的「全选当前页」checkbox 需设置 `indeterminate`（部分选中时为 true），并补 `:indeterminate` 方角样式（浅绿底 `primary-tint` + `primary` 边 + 中间短横；短横用方角实色绘制，不引入 data URI 或圆角）。
  - 级别 badge 用统一规则：方角薄边 `sevN-bg` 底 + `sevN-line` 边 + `sevN-ink` 文字（可加 2px 左 `sevN-signal` 条），不再用实心 `bg-sev1 text-on-primary`（由 `severityBadge()` 输出，见 2.1/8.3）；协议 chip 用方角 mono（如 `protocol` 文本放 `font-mono text-[11px] border border-line bg-sunken px-1`），不改成胶囊。
  - 确认状态列保留 6px 状态 LED 圆点 + 状态文字（文字用 ink，不用状态色作正文，`triageStatusMeta()` 不再输出 `text-st-*`）；`data-testid="alert-mobile-summary"`、`alert-mobile-count`、`alert-mobile-status` 保留。移动端摘要保持可读、无横向溢出。
  - 按钮、徽标、下拉、列显示菜单全部无圆角；列显示下拉仍可有 1px 边线，但去掉圆角/大阴影，改用细边线或轻遮罩。
- **粘性批量条**：保留 `sticky`、多选逻辑、英文签名 label、批量处置文案和控件；改为白底/浅色条、顶部 1px `line`，有选中项时变为 2px `primary` 顶线（取代粗阴影）；控件方角，主按钮绿色，次按钮白底薄边。
- **告警时序图**（`AlertTimeseries.svelte` + `lib/alerts/chart.ts`）：保留 7/15/30 天切换、`AlertTimeseries` 容器与空态；默认选中「最近 7 天」（独立于筛选区初始空 `from`/`to`），并联动当前筛选；范围按钮在标题栏右侧（不在下方），副标题随当前选择显示「固定 5 分钟粒度 · 最近 {days} 天 · 柱为告警总数，线为严重（severity = 1）数量 · 联动当前筛选」；面板与空态/错误占位改方角（去 `rounded-sm`），去 `borderRadius: [2,2,0,0]`（改 0），柱使用 `chart-trend` `#2E7D5B`，严重折线用 `danger` `#A51F15`；tooltip 加 `borderRadius: 0` 与 `extraCssText: 'border-radius:0;box-shadow:none;'`，白底 1px `line` 方角无阴影；轴线/分割线 `line`/`hairline` 1px、分割线虚线，轴标 11px mono `ink-3`；`option.color` 与系列 `itemStyle`/`lineStyle` 统一为 `['#2E7D5B','#A51F15']`，不保留渐变。

测试约束：1440 表头 7 列文字数组与顺序、1080 6 列、720 隐藏表头、`data-column=count/severity/status/protocol`、`data-testid=alert-mobile-summary/alert-mobile-count`、`li>button`、`#alert-note`、`role=status` 文案不重复（不得出现「已已确认」等）、localStorage `sentinel.alerts.columns.v1`、导出 JSON/查看原始 EVE 全部保留。

### 5.2 告警抽屉（`AlertDrawer.svelte`）

保留：560px 宽度、右侧滑出、`role="dialog"`/`aria-modal="true"`、所有按钮文案与 `aria-label`、`#alert-note`、`role="status"`、状态操作（open/acknowledged/closed/false_positive）、抑制表单、PCAP 下载、快捷键行为、只读提示。

改法：

- 面板方角，白底，唯一允许的 `--shadow-drawer` 阴影；左边界 1px `line`。遮罩 `--color-overlay`。
- 顶部固定一条 3px 级别信号带（`h-[3px] bg-sevN-signal`，横跨抽屉顶部；不使用左侧带）；标题 14–16px semibold，ID/时间/五元组用 mono + `.num`。
- 分节之间改 1px 细线（`border-line`/`hairline`），保留滚动区与 `max-h`；不要在抽屉内部再套圆角卡片。
- 状态操作按钮方角，主操作绿、危险操作 danger tint；状态 LED 圆点 6px，文字保持 ink；备注 textarea 方角，进入 2px focus 边。
- 关联告警保留 3px 级别色带、每行 1px 分隔；时间线使用方点（小方块而非圆点）或 6px 可见状态点，线为 1px `line`，不发光、不加动画。
- 「扩展字段与原始数据」：

  - 按真实实现，抽屉只保留原始 EVE（JSON）这一个深色终端块：原始 EVE 用 `.term-block`，标题条 `.term-bar` 写「原始 EVE」或沿用现有文案区，内容 `<pre>` 用 `term-ink`，保留 `查看原始 EVE` 按钮（可保留浅色次按钮），加载/空态/错误文案不改；`aria` 与 `<details>` 语义保留。
  - 原始 JSON（API 返回字段）保留现有嵌套 `<details>`、标题「原始 JSON（API 返回字段）」和浅色 `panel-sunken` `<pre>`（等宽），不改文案、不再加第二个深色终端块，也不要把整个抽屉改成暗色。
  - `pre` 的 `max-h-64 overflow-auto` 保留，窄屏不撑出横向滚动。

### 5.3 `/dashboard`（`routes/dashboard/+page.svelte` 与 9 个 dashboard 组件）

保留：页头说明（次要统计视图、数据源、窗口/环比/粒度/查询时间）、筛选栏与 URL 联动、四卡工作台网格类名链 **必须原样保留** `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4` 与 4 个直接子卡；Sankey、事件分布环图、趋势、事件类型表、Top10 来源/目标、最近事件、点击筛选/深链和空态/错误态。

- 页头标题与说明样式同全站；筛选栏（`DashboardFilterBar`）改方角 `.panel-sunken`，分段按钮和输入方角，活跃筛选 chip 用 `border-primary bg-primary-tint text-primary`（不用链接蓝填充），保留全部 `aria-pressed`/字段。
- **工作台四卡（`DashboardWorkbench.svelte`）**：外层网格类名不改；4 个直接子卡保留 `relative overflow-hidden border border-line bg-surface p-3`，去掉 `rounded-md`。每卡顶部 3px 色条保留：待处理 `bg-st-open`、总告警 `bg-primary`、高危 `bg-danger`、处置进度 `bg-line-strong`；数值 28px mono semibold `text-ink`；说明 12px `text-ink-3`。处置进度条改方角（轨道 `bg-line`，四段使用状态新色，去掉 `rounded-full`）；图例圆点改 8px 方角色块或 6px LED，标签 ink、数字 mono；`triage_truncated` 提示保持 warn 左 3px 条方角。
- **Sankey（`DashboardSankey.svelte` + `charts.ts`）**：面板 `.panel` 方角；图例色块改小方块（无圆角）；节点/连线使用新 Sankey 分类色（来源 `#B04A0B`、事件类型 `#1F5FBF`、目标 `#8A6200`、资产组 `#0B6E4F`）；「未分组」不是 `SANKEY_KIND_META` 新键，而是在 `buildSankeyOption` 里对 `node.kind === 'asset_group' && sankeyNodeDisplayLabel(node) === '未分组'` 的节点特判 `#5B6B78`（不只凭 label 判等）；未知 kind 的 fallback「其他」保持独立；节点边框白色 1px，标签 `ink-2`，tooltip 白底 1px `line` 方角且 `borderRadius: 0` + `extraCssText: 'border-radius:0;box-shadow:none;'`；不要用渐变连线或发光。
- **趋势（`DashboardTrend.svelte` + `charts.ts`）**：面板方角；柱 `chart-trend #2E7D5B` 方角（`borderRadius: 0`），高危折线 `danger #A51F15`，`option.color` 同步 `['#2E7D5B','#A51F15']`；轴线 `line` 1px、分割线 `hairline` 虚线、轴标 mono 11px `ink-3`；tooltip 加 `borderRadius: 0` + `extraCssText: 'border-radius:0;box-shadow:none;'`，白底 1px `line`；空态方角虚线框。
- **事件类型环图与表（`DashboardEventDistribution.svelte`、`DashboardEventTypeTable.svelte`）**：环图使用 `chart-1..10` 新色板与已知 10 个事件类型稳定映射（表见 2.1），未知类型回退哈希算法不变；保留 `radius: ['58%','82%']` 语义与可点击图例；图例色块改方角小色块，选中项 `bg-primary-tint text-primary` 方角；中心总数 mono；tooltip 方角无圆角；表格表头 32px `bg-sunken`，行 hover 固定 `#F3FAF6`、选中/点击反馈、1px 分隔、数字 mono、badge 方角。
- **Top 10 排名（`DashboardRankings.svelte`）**：保留两组表、表头 32px `bg-sunken`、行可点击跳转与 URL 筛选；数字列 mono，行 hover 固定 `#F3FAF6`，无圆角无阴影。
- **最近事件（`DashboardRecentEvents.svelte`）**：保留表头 32px `bg-sunken`、移动端多行标签卡片降级、深链 `/alerts`；链接/行点击用 `link` 蓝或 ink 下划线，不改变可点击区域语义；数字/ID/时间 mono；级别 badge 通过 `severityBadge()` 统一薄边样式。
- `EChart.svelte`：加载/错误占位改方角 `border-line bg-sunken`，错误按钮方角；不要改动态 import、ResizeObserver 清理逻辑与 aria。

测试约束：工作台网格类名链与 4 个直接子卡、行分组容差 2px、点击写 URL/深链逻辑不变；单元测试色值更新见第 8.3 节。

### 5.4 `/flows`（`routes/flows/+page.svelte`）

保留：页头、筛选区、表格/移动卡片、加载更多、错误状态、时间与端点 mono、URL 同步。

- 外层筛选 `.panel-sunken` 改方角，输入 `.input` 方角，按钮方角；错误横幅改方角 1px 边框 + 左 3px danger 条。
- 表格 `.panel` 方角；表头 32px `bg-sunken`；行 hover 固定浅绿 `#F3FAF6`（`hover:bg-[#F3FAF6]`），选中 `bg-primary-tint` + 2px primary 内嵌左条；IP/端口/流 ID/时间/协议 `.num` 或 mono；协议 chip 方角；无 `rounded-sm/md/full`。
- 分页/加载更多仍为次按钮方角；空态占位改方角虚线框或纯文本，不加阴影。
- 页面无暗色终端块；原始流数据仍按现有详情/展示方式，不新增深色代码块。

### 5.5 `/events`（`routes/events/+page.svelte`）

保留：DNS/TLS/HTTP 事件类型标签页、筛选区、表格/移动卡片、空态/错误、分页，以及现有 `role="tablist"`/`role="tab"`/`aria-selected` 与标签文案。实际实现没有 `role="tabpanel"`/`aria-controls`，作为已知缺口记录（见 §8.1），不改动现有 tab 角色与文案。

- 事件类型 tab 使用 `.tab`/`.tab-active`：当前项蓝字 `text-link` + 2px 蓝底线；非当前 `text-ink-3` hover `text-ink`；标签栏底 1px `line`；不要用胶囊 segmented。
- 筛选面板方角 `.panel-sunken`，所有输入与按钮方角；域名字段可 mono。
- 表格表头 32px `bg-sunken`、行分隔 1px、行 hover 固定浅绿 `#F3FAF6`（`hover:bg-[#F3FAF6]`）、选中行 `bg-primary-tint` + 2px primary 内嵌左条；DNS 域名、TLS 指纹/SNI、HTTP host/URL 等机器值用 mono 并在窄屏 `break-all`，避免 720px 横向溢出；协议/类型 chip 方角。
- 页面无暗色终端块。

### 5.6 `/rules`（`routes/rules/+page.svelte` + 3 个 rules 组件）

保留：3 个标签页（**第一个 tab 保持「概览与更新」不改名**，另有「有效性」「版本历史」）、`role="tablist"`/`role="tab"`/`role="tabpanel"`、概览 4 卡、操作区与只读原因、更新/回滚按钮及两步确认、`role="alertdialog"` 回滚确认、RuleSourcesPanel 的只读源列表文案与展示、RuleEffectivenessPanel 筛选/迷你趋势柱、RuleVersionsPanel diff 与状态，以及全部接口逻辑与轮询。

- 页头/分节标题按全站层级；3 个 tab 改蓝字 + 2px 蓝底线（当前项），未选灰字。
- 概览 4 卡：`.panel` 方角，去掉 `rounded-md`，指标数字 mono；状态 badge 用 ok/warn/danger tint 方角。
- 操作区：保留「仅检查（check=true，只读计算差异）」与「强制更新（force=true，跳过最小规则比例检查）」两个 checkbox 选项（不是独立按钮）；更新按钮仍为方角主操作绿（文案随选项变为 `更新规则/仅检查规则/强制更新规则`）；「回滚到上一版本…」保留 `btn-danger` 危险语义（不得写成白底次按钮），两步确认的回滚确认对话框方角 + `shadow-dialog` + overlay，确认按钮用实心 `bg-danger text-on-primary hover:bg-danger-hover`；保留 alertdialog 语义与焦点行为。
- **RuleSourcesPanel**：按实际实现只是只读规则源状态展示（无表单/Auth-Key、无具名 `role="list"` 规则源列表）；`section.panel` 方角，表头 32px `bg-sunken`，源 URL 用 mono 并允许换行/截断不撑宽；状态 badge 方角，保留源列表展示与现有文本/data-testid，不改结构；注意与另一会话并行改规则源时先 rebase，只重放样式。
- **Auth-Key 实际归属**：`role="list"` 名「规则源列表」、Auth-Key 输入（`type=password`、`autocomplete="new-password"`、`aria-label`、`aria-describedby`、错误提示与清除勾选）位于 `web/src/lib/components/settings/SettingsForm.svelte:440-545`（输入与错误提示 440-515，清除勾选 518-545；规则源 URL 只读，Auth-Key 为空值不回显而不是回显掩码 value），E2E 见 `web/e2e/flows.ts:60-74`；草图在 `group-rules`（设置-规则调度分组）展示；保留要求见 5.9 的 SettingsForm，不要误写进 RuleSourcesPanel。
- **RuleEffectivenessPanel**：筛选分段按钮/输入方角；verdict badge 方角，保留 `verdictMeta().className` 中含 `ink` 的语义类（例如 `text-ink`/`text-ink-3`，不要改成仅颜色类导致单测失配）；迷你趋势柱改方角（去掉圆角），柱色使用 `chart-1`/`chart-trend`（`#2E7D5B`），轴/标签 mono，悬停信息保持可读；面板 `.panel` 方角。
- **RuleVersionsPanel**：版本列表/详情用 1px 分隔、状态 badge 方角；diff 的 +/- 行保持浅色 tint（新增 `ok-bg`、删除 `danger-bg`、note `warn-bg`、header `sunken` 粗体，未变/上下文行白底正常字），版本原始规则文本/diff 若当前/后续有接口，放在 `.term-block` 中（可选，不强制新增数据接口）；无原始文本时保持浅色 diff 卡片。

### 5.7 `/assets`（`routes/assets/+page.svelte` + 3 个 assets 组件）

保留：资产列表 `article` + `h2` 卡片结构、搜索/分页（如已有）、资产画像、网段列表/增删、新增/编辑表单、删除资产确认 `role="alertdialog"`、只读/管理员权限与所有模型校验错误映射。

- 资产 `article` 改 `.panel` 方角，`h2` 14px semibold `text-ink`，卡片间 1px 或 8px 间距；去掉所有 `rounded-md/sm`；资产关键级别由 `criticalityMeta()` 统一为薄边方角 `sevN-bg/line/ink` badge（不再实心 `bg-sev1 text-on-primary`），IP/CIDR/ID 用 mono。
- `AssetForm` / `AssetNetworks`：输入、标签、网段 chip 全部方角；表单分组用 1px 细线分割，不再嵌套圆角盒；`AssetNetworks` 的网段移除使用行内「确认移除？」+「确认」/「取消」按钮组（不是 dialog/alertdialog），保持方角按钮与错误文案；只有删除资产使用 `role="alertdialog"` 的方角 `.dialog-panel` + `shadow-dialog`，删除资产确认按钮 `hover:bg-danger-hover`。
- `AssetProfilePanel`：按真实实现是「无 32px 表头」的指标块/列表/分节结构：顶部 4 个 `panel-sunken` 指标块（告警总数、作为源、作为目标、高危；数值 15px mono，高危用 `sev1` ink），随后按严重级别（级别 badge + 方角占比条）、按事件类型、Top 签名/端口/目标列表，以及流量/DNS/TLS/HTTP 事件小卡；全部改方角、1px 分隔、badge 走统一薄边规则，不硬造表格头；无暗色终端块。

### 5.8 `/sensor`（`routes/sensor/+page.svelte` + `SensorStat.svelte`）

保留：总体健康 badge、各分组（采集、EVE 管线、spool、存储/PCAP、模式/预算/目录占用等）、传感器身份、全部原始字段与 `GET /api/v1/sensor` 原始响应折叠、刷新与 3/5/10 秒轮询、`pcap=null` 空态、异常结构提示、警告信息与所有文案。

- `SensorStat` 卡片方角，标签 11–12px `text-ink-3`，数值固定 15px/20 semibold mono（密集网格统一字号；只有页面级独立读数才用大字号），单位小字；同组卡片用统一 1px 边线和 2px/4px 间距，不圆角。
- 队列/占用/spool 进度条全部改方角，轨道 `bg-line`，填充用主色绿或 warn/danger 语义色；比例说明与阈值文本保留。
- 警告/错误提示保留左 3px 语义条，方角；累计计数器告警着色保留语义色但正文尽量 ink/语义 ink，满足对比度。
- 原始 JSON `<details>`：正常响应与结构异常（`malformedResponse`）的 `<pre>` 改 `.term-block`（标题条 + 终端内容）；`formatSensorJson` 逻辑、`details/summary` 文案和折叠行为不变；不要改整个页面背景。

### 5.9 `/settings`（`routes/settings/+page.svelte` + 10 个 settings 组件）

保留：非管理员拒绝视图（「仅管理员可访问配置管理」、角色说明、返回 `/alerts` 链接）、4 个汇总卡、drift / draft_pending 警告与一键 regenerate、apply 结果（版本/热生效键/待重启/diff）、6 个顶层 tab（配置编辑 / 应用与版本 / 导入导出 / 用户 / 审计日志 / API 令牌）及 `role="tab"`、`SettingsForm` 的 7 个分组 tab 与 `role="tab"`、保存条、`SettingsDiff`、所有用户/令牌/导入导出/回滚的 `role="alertdialog"` 确认框、审计筛选占位符「例如 settings.apply」、权限/匿名限制说明、所有字段标签与错误映射。

- 页头/汇总卡：4 卡改方角 `.panel`，数值 mono，状态 badge 方角；drift/draft 警告保留左 3px 条和浅色语义底，方角；apply/回滚按钮方角主/次/危险。
- 6 个顶层 tab：`.tab` 当前项蓝字 + 2px 蓝底线；tab 栏 1px 底线；移动端使用 `flex-wrap` 换行且不得横向溢出（保持 720px `scrollWidth <= innerWidth + 1`）；不使用 `overflow-x-auto` 裁切 `.tab` 的 2px 焦点环。
- **SettingsForm**：分组 tab 同样蓝线/方角；表单字段 `.input` 方角；分组容器用 1px 边线/分隔，不再用多个圆角边框盒；密码三态控件方角；bootstrap 只读列表方角；底部 sticky 保存条白底、1px 顶线、方角按钮，保留按钮文案/disabled/脏状态逻辑。规则源区块（`SettingsForm.svelte:440-545`；Auth-Key 输入与错误 440-515，清除勾选 518-545）保留 `role="list"` 名「规则源列表」、Auth-Key 输入 `type="password"`、`autocomplete="new-password"`、`aria-label`（`规则源 <name> Auth-Key`）、`aria-describedby` 与错误提示；规则源 URL 与启停只读；Auth-Key 保持 write-only/不回显（空值不回显、不是掩码 value；已保存值不显示、留空不变、填写覆盖、勾选清除），不把该表单写进 RuleSourcesPanel；草图在 `group-rules`（设置-规则调度分组）展示；与另一会话并行改规则源时先 rebase 本文件。
- **SettingsDiff**：保留浅色 diff（不得改成深色终端块）；新增行 `ok-bg` 底、删除行 `danger-bg` 底、note 行 `warn-bg` 底、header 行 `bg-sunken` 粗体；标签 badge 方角；未变/上下文行保持白底正常字（现状无背景），滚动区不横向溢出。
- **SettingsTransferPanel**：导出 TOML 展示 `<pre>` 和导入 TOML `<textarea>` 改 `.term-block` / 终端输入风格（深色底 `term-bg`、浅字 `term-ink`、1px `term-line`、mono、方角；聚焦时边框 `focus:border-term-accent`，`focus-visible` 外框用 `outline-primary` 保证浅色画布上的可见焦点）；下载/复制/导入按钮和确认 alertdialog 仍浅色方角，确认按钮 `hover:bg-danger-hover`。导入 secrets 行输入可保持浅色 `.input` 或与 TOML 一致的终端输入；状态/错误提示仍浅色，不放进深色块。不要把其他表单改成暗色。
- **用户 / 审计 / 令牌 / 版本 / syslog / apply 结果面板**：按实际结构改，不要泛称「全部 32px 表头」。`SettingsAuditPanel` 有 32px `bg-sunken` 网格表头与窄屏卡片降级；用户列表、令牌列表、版本历史/详情、apply 结果（热生效/待重启键 chips、diff）是 1px 分隔列表/方角卡片与 `<dl>` 字段，无 32px 表头；`SettingsVersionsPanel` 版本详情中的脱敏配置快照（`config_toml`，已去除所有 secret 值）用 `.term-block` + `.term-bar` 的 `<details>` 展示；syslog 测试面板是表单卡片；行/列表 hover 用固定 `#F3FAF6` 或 `sunken`，数字/时间/IP/token ID mono。`ServiceControlPanel` 的触发按钮用 `.btn-danger` tint、确认按钮用 `.btn-danger-solid` 实心。tokens、用户禁用/重置、版本回滚、apply/回滚等 `alertdialog` 用 `.dialog-panel` 方角 + `shadow-dialog` + overlay，确认按钮 `hover:bg-danger-hover`；保留 `aria-label`、`role="alertdialog"`、占位符与屏蔽 secret 的行为。审计日志窄屏不得溢出；一次性 token 明文区域可用浅色 ok 提示 + mono 文本（不强制终端块）。
- 不改任何 secret 掩码/三态、Bootstrap 校验、版本逻辑、审计筛选快照和权限逻辑。

### 5.10 登录页（`routes/login/+page.svelte`）

保留：`#username`、`#password`、`autocomplete`、`required`、表单校验/错误文案、`登录 / 登录中…` 按钮、提交逻辑、`max-w-[360px]` 容器与标题 `<title>登录 · Sentinel</title>`。

- 全屏背景仍为 `bg-canvas`，叠加极淡 24px 网格：使用绝对定位的内联 `<svg>` + `<pattern>` 绘制 1px 网格，颜色 `var(--color-grid)`、整体 `opacity: .35`，放在装饰层 `aria-hidden="true"`、`pointer-events-none`；不使用 CSS 渐变、不引入外部资源，也不依赖 data URI，避免 CSP 额外放行。
- 顶部品牌区与 AppShell 同款：32×32 绿色方块 S 图标 + `SENTINEL` + `被动网络 IDS · 监听台`；图标用 `var(--color-brand)`/`var(--color-brand-ink)`，不再用 `rounded-sm` 的 S 方块。品牌文案 `Sentinel`/`安全驾驶舱` 的变更是需用户确认的例外，页面 `<title>登录 · Sentinel</title>` 不变。
- 登录卡片 `.panel` 方角，顶部 2px 主色绿硬线（不是阴影）；内边距约 20px；`h1 登录` 20px/28 semibold；说明文字 `text-ink-3`；输入 36px 高方角，按钮方角铺满；错误提示方角 danger 左 3px 条；底部「本地会话认证 · Cookie + CSRF」保持 `text-ink-3`。
- 无其他暗色块；背景网格不得干扰表单对比度。

---

## 6. 「科幻现代」细节清单

可落地且克制：

1. 数字/ID/时间/IP/端口/协议/日志一律等宽 + tabular-nums；数值列右对齐。
2. 方角徽标与芯片：级别、状态、协议、角色、版本状态都用 1px 边线方角，不用胶囊。
3. 1px 细线框和 hairline 分隔：面板/表格/分节优先用线而不是阴影。
4. 2px 硬边选中条：侧栏当前项左竖条、选中行左条、顶部/底部导航下划线；不用模糊光晕。
5. Triage 比例条下的 8px 高刻度尺（1% 细刻度共 101 条，每 10% 主刻度更高/更深；主刻度 6px `line-strong`、次刻度 3px `line`，底线 1px）：仅 `/alerts` 使用；SVG 实现，不用渐变；比例条 8px 高、段间 1px 白缝（`border-r border-surface`，末段 `last:border-r-0`）。
6. hover 只变边色/底色，120–150ms；不位移、不放大。
7. 焦点环 2px 实线，高对比；深色顶栏使用 topbar-accent 焦点色。
8. 终端块标题条：`term-surface` 条 + 1px 底线 + mono 小标题，内容区 `term-bg`。
9. 图表：1px 轴线、虚线细网格、mono 轴标、方角柱、无渐变填充；tooltip 白底 1px 线方角（ECharts 统一 `borderRadius: 0` + `extraCssText: 'border-radius:0;box-shadow:none;'`）。
10. 状态 LED：6px 圆点，不加发光、不加脉冲；旁边始终有中文状态文本。
11. 登录页极淡 24px 网格：内联 SVG 实现，仅作背景层，颜色 `--color-grid`。
12. 顶栏品牌 `SENTINEL` 小字距，是唯一允许的 Latin 品牌化大写。
13. Toast：浅色表面提示（`surface` + 1px `line-strong` + 左 3px 绿/红语义条），方角，不设暗色例外。

明确禁止：

- 任何 `box-shadow` 发光、`filter: drop-shadow` 光晕、霓虹描边、渐变背景/文字/按钮、玻璃拟态、backdrop blur（遮罩除外）；
- 扫描线、脉冲、闪烁、呼吸灯、堆叠/入场动画、数字滚动动画；
- 胶囊标签、大圆角（>0px 的任何 UI 容器/控件）、卡片悬浮抬起；
- 过量英文 eyebrow、装饰性 HUD 刻度/网格铺满页面、图标字体或外部 SVG/CDN；
- 暗黑模式、主题切换器、外部字体、新前端依赖或新图表库。

---

## 7. 保留 / 替换对照

### 7.1 保留（细化为新外观，不删除）

- **信号带语言**：
  - Triage 读数条与 28px 待处理数 + 四段比例条 + 已确认/已关闭计数；
  - 告警列表每行 3px 级别信号带；
  - 抽屉关联告警 3px 级别带；
  - 各页错误/警告/成功提示的 3px 左侧语义提示带；
  - Dashboard 4 个 KPI 顶部 3px 色条；
  - 侧栏/列表选中态 2px 内嵌条。
- **数据与排版**：`.num` 等宽数字、高密度方角布局、响应式策略（5 个自动视口 + S5 对 flows/events/login 的手测 720–1920）、所有表格移动端卡片降级。
- **结构与语义**：AppShell DOM 骨架、导航顺序/href/文案、所有 `role=search`/`role=tab`/`role=alertdialog`/`role=status`/`aria-label`/`aria-pressed`、`data-testid`、`data-column`、`li>button`、`article h2`、`#global-search`、`#username/#password`、`#alert-note`、`localStorage` key、快捷键与 URL 深链逻辑。
- **文案与时间**：所有中文标题/按钮/提示/许可、实时连接与条数文案、北京时间（Asia/Shanghai）显示逻辑、后端接口契约。
- **页面 `<title>` 保留**：`<title>登录 · Sentinel</title>` 等所有页面 title 字符串不改；品牌可见文案的例外见 7.2（需用户确认）。

### 7.2 替换

| 旧实现 | 新实现 |
| --- | --- |
| 蓝色主色 `#0e5a8a` 管导航/按钮/当前项/焦点 | 绿色主色 `#0B6E4F` 管导航/主按钮/焦点/通过态；蓝色 `#175DA8` 只做链接、信息提示和当前标签页下划线 |
| 圆角 4px/6px（`rounded-sm/md`）与进度条/标签 `rounded-full` | 全部 UI 圆角 0px；仅 6px 状态 LED 圆点和语义图形保留圆形 |
| 圆点/胶囊进度条 | 方角轨道 + 方角填充，必要时用 1px 白缝分段 |
| 白色 sticky 顶栏 | 56px 近黑顶栏 `#0B1219`，1px `topbar-line`，深色终端风搜索框与方角绿提交按钮 |
| 品牌可见文案 `Sentinel` / `安全驾驶舱`（需用户确认；页面 `<title>` 不变） | `SENTINEL` / `被动网络 IDS · 监听台`（侧栏页脚 `SENTINEL P3 · WebUI`）；E2E 未断言旧品牌字串 |
| 品牌 S 文字方块 | 30×30（登录 32×32）内联 SVG 绿方块 + 近黑折线 S 路径，使用 `brand`/`brand-ink` token |
| 无图标侧栏 | 192px 白底侧栏 + 16px 1.5px 细线内联 SVG 图标，导航项 36px 高 |
| 抽屉 `-16px 0 40px`、下拉/对话框潜在阴影 | 抽屉 `-12px 0 32px rgba(7,13,20,.22)`、对话框 `0 18px 48px rgba(7,13,20,.22)`，其余无阴影 |
| 旧弱化文字 `#7a8995`（白底仅约 3.5:1） | `ink-4 #5B6B78`（白底 5.50:1、画布 4.89:1）；控件边框 `line-strong #7B8B9A`（白底 3.50:1、画布 3.11:1） |
| 告警级别仅一个色值同时做文字与信号带 | 级别 ink（文字/边框/浅底）与信号 signal 色分离；3px 带与比例条用 signal；级别徽标统一方角薄边 `sevN-bg/line/ink`（不再实心 `bg-sev1 text-on-primary`） |
| 实心危险确认按钮 `bg-danger hover:bg-sev1`（基线 b43d974 共 9 个文件 10 处，含 PR #13 `ServiceControlPanel.svelte:381,509`；新 token 下 danger==sev1 无 hover 变化） | 保留 `bg-danger text-on-primary`，改为 `.btn-danger-solid` 的 `hover:bg-danger-hover`（`#7F1710`，白字 10.33:1）；`ServiceControlPanel` 触发按钮改 tint `.btn-danger`、确认按钮保持实心 |
| `.btn-danger` tint 触发按钮（约 34 处：重试/重置/清除/移除等） | 保持浅底 `danger-bg`，hover 改 `border-color/color: var(--color-danger-hover)` + `background: var(--color-danger-hover-bg)`（`#FAD9D4`，`#7F1710` 对比 7.84:1），不改成实心 |
| 旧图表色：`#0e5a8a/#b42318/#9fc3dc`、旧 Sankey 分类色、旧环图 10 色 | `chart-1..10` 新色板、`chart-trend #2E7D5B`、新 Sankey 分类色（来源 `#B04A0B`、事件类型 `#1F5FBF`、目标 `#8A6200`、资产组 `#0B6E4F`、未分组特判 `#5B6B78`；未知 kind 回退「其他」独立） |
| 白色背景上的扁平提示条 / 暗色 toast 草图 | 保留浅色语义底 + 1px `line-strong` 边 + 左 3px 语义条，方角；机器数据仅允许列出的终端块；Toast 统一浅色表面提示 |
| 状态用彩色文字表示 | 6px LED 圆点 + ink 文字，颜色不单独承载语义；状态色不作文本色 |

---

## 8. 不改项、风险与实施

### 8.1 不改项与测试契约

阶段 1 产物为设计文档 `web/DESIGN_SCIFI.md` 与自包含草图 HTML `web/design-preview/scifi-console.html`；阶段 2 已在基线 `b43d974` 上按第 8.5 节完成 7 个提交（`bd726e0`、`a9e4cde`、`8ca16e8`、`04a6f59`、`325d3e5`、`aeaac31`、`a7a9fcf`）。按用户要求，草图 `web/design-preview/scifi-console.html` 保留在阶段 2 分支与 PR 中，随业务改动一并提交；旧 `web/DESIGN_PROPOSAL.md` 已被本提案取代但不修改旧文件；`CONTEXT.md` 未在本变更中修改。不加依赖。阶段 2 实施不改以下逻辑/契约：

- **响应式**：`web/e2e/specs/responsive.spec.ts` 固定 1920×1080 / 1440×900 / 1366×768 / 1080×1080 / 720×900，断言 `scrollWidth <= innerWidth + 1`；自动矩阵页面只有 `/alerts`、`/dashboard`、`/settings`、`/rules`、`/assets`、`/sensor` 六页（`PAGES` 数组）。`/flows`、`/events`、`/login` 不在自动矩阵，**S5 必须手测 720–1920**（或扩展测试需另议）；必须保持六页及手测页（含表格、tab 栏、终端块、长 URL/IPv6）不产生页面级横向滚动。Dashboard 工作台网格类名链 `grid grid-cols-1 gap-2 md:grid-cols-2 wide:grid-cols-4` 与 4 个直接子卡不改；行分组容差 2px 的断言不改。
- **告警列表**：`alerts-list.spec.ts` 1440 7 列 `['时间','级别','签名','告警次数','源 → 目的','协议','确认状态']`、1080 6 列、720 隐藏表头；`data-column=count/severity/status/protocol`、`data-testid=alert-mobile-summary/alert-mobile-count`、`li>button`、`#alert-note`、`role=status` 文案不重复（如不得出现「已已确认」）全部保留。
- **Triage**：`z-alerts-triage.spec.ts` 多选 label 用英文签名、批量处置文案、`localStorage` key `sentinel.alerts.columns.v1`、导出 JSON/查看原始 EVE 保留。
- **认证与页面文案**：`auth-flow.spec.ts` 的登录 `#username/#password`、筛选 `aria-pressed`、「实时已连接」、「已加载 N 条」、北京时间文案、抽屉、驾驶舱标题与热点 title 前缀不改；`roles.spec.ts` 只读/分析员提示全文与角色 badge 不改。页面 `<title>登录 · Sentinel</title>` 等 title 字符串保持不变；品牌可见文案 `Sentinel`/`安全驾驶舱` → `SENTINEL`/`被动网络 IDS · 监听台`（含页脚）是明确例外，E2E 未断言旧品牌字串，落实前需用户确认。
- **设置与规则源**：设置 6 tab 与分组 tab 的 `role=tab`、回滚 `role=alertdialog`、审计占位符「例如 settings.apply」保留。`role=list` 名「规则源列表」（已在本次修复中为 `SettingsForm.svelte` 规则源 `<ul>` 补齐显式 `role="list"`）、Auth-Key `type=password`/`autocomplete=new-password`、`aria-label`/`aria-describedby`、错误提示与清除勾选实际在 `SettingsForm.svelte:440-545`（输入与错误 440-515、清除 518-545；E2E 见 `web/e2e/flows.ts:60-74`）并全部保留，规则源 URL 只读，Auth-Key 保持 write-only/不回显（空值不回显，不是掩码 value）；`RuleSourcesPanel` 只是只读源状态展示，不承担表单/Auth-Key/`role=list`。`assets.spec.ts` 的 `article h2` 保留。E2E 时区仍固定 `America/New_York`，界面继续显示北京时间文案，不改时间逻辑。
- **键盘/可达性**：`/` 聚焦搜索、`j/k/Enter/a/c/Esc` 快捷键、dialog 焦点管理、`aria-current`/`role`/label 全部保留；焦点环 2px 实线满足可见性；颜色不单独承载信息。
- **颜色不是唯一语义**：级别、告警状态、通过/警告/错误、当前 tab/导航都必须有中文文本或数字；LED/信号带只辅助。
- **已核对但本阶段不修的已知缺口（记录于此）**：
  - `/alerts` 初始筛选保持全保留期（空 `from`/`to`），不自动写入时间预设；告警时序默认独立显示最近 7 天。这是为保持 `auth-flow.spec.ts:107-110`「重置筛选后 URL search 为空」契约的已确认偏差，不把两者统一到最近 7 天。
  - **AlertDrawer 焦点**：目前没有初始焦点移入和关闭后焦点归还，依赖 `/alerts` 页面的 Esc 处理与既有 DOM 结构；模态焦点由 `lib/ui/dialog.ts` 做最小实现（打开移入焦点、Esc 取消、关闭恢复触发元素），没有完整 focus trap。
  - `/events` 事件类型标签页目前只有 `role="tablist"`/`role="tab"`/`aria-selected`，没有 `role="tabpanel"`/`aria-controls`；文档只承诺保留现有 tab 角色与文案。
  - **筛选激活态**：`/alerts`、`/events`、`/flows`、驾驶舱筛选栏及告警时序范围按钮的激活 chip 使用 `border-primary-line`（浅绿细边），未统一为文档示例中的 `border-primary`；本次不改代码，记为已知偏差。
  - **数字列右对齐**：表格数字/ID/时间等已使用 mono/tabular-nums，但 `num` 列右对齐尚未覆盖 `/alerts` 的告警次数列与 `/flows` 的字节列。
  - `/alerts` 的 Triage 读数条不展示误报（`false_positive`），只在驾驶舱处置进度中展示；时间预设目前是 `aria-pressed` 按钮组，不是完整 radiogroup。
  - `/flows`、`/events`、`/login` 不在 `responsive.spec.ts` 自动矩阵，S5 需手测 720–1920 或另议扩展测试。
  - 以上不把未验证项写成已验证，后续需要单独开变更。

### 8.2 风险与并行协作

1. **颜色/类名断言单测需阶段 2 同步更新**：不是改 E2E 选择器，而是把硬编码旧色更新为新 token；具体见 8.3。E2E 不应为视觉改版改断言结构。
2. **设置与规则源并行改动**：另两个会话正在改 settings/rules 与规则源；合入后先 rebase 本分支，再落 S3/S4。冲突重点在 `SettingsForm.svelte`（Auth-Key/规则源表单）和 `RuleSourcesPanel.svelte`（只读展示）；`RuleSourcesPanel` 只重放展示列表样式，不搬入 Auth-Key；尽量把纯 token/类名替换与业务变更分开提交，冲突时以对方最新逻辑为准，只重放样式。
3. **danger hover 迁移（两类）**：新 token 下 `danger == sev1`，实心确认按钮必须逐处替换旧 `hover:bg-sev1` 为 `hover:bg-danger-hover`，基线 `b43d974` 共 9 个文件 10 处位置（含 PR #13 `ServiceControlPanel.svelte:381,509`，见 2.1 与 8.5 的逐文件标注）；`ServiceControlPanel` 的触发按钮用 tint `.btn-danger`、确认按钮用实心 `.btn-danger-solid`；`.btn-danger`（约 34 处 tint 触发按钮）保持浅底，只改 `border-color/color: var(--color-danger-hover)` + `background: var(--color-danger-hover-bg)`（新增 `--color-danger-hover-bg: #FAD9D4`），不要全改实心；不能只改 token 不改按钮类。
4. **顶栏换行**：56px 顶栏在 720/1080 视口放不下品牌 + 搜索 + 账号时允许换行，禁止裁切或把所有文字缩成不可读。实现后必须在 720×900 检查；必要时在 `lg` 以下隐藏品牌副标题、缩短搜索框宽度（不删 role/输入）。
5. **长内容撑宽**：TOML/JSON/规则 diff、IPv6 端点、长 URL、tab 栏和审计表是 720px 溢出高风险点；统一 `min-w-0`、`break-words`/`break-all`、终端块内部 `overflow-auto`，容器不能向外溢出。
6. **暗色块范围**：严格限制在第 4.2 节五处；不要因为终端块好看就把设置 diff、日志摘要或抽屉整块改暗色。AlertDrawer 仅原始 EVE 一个深色块，原始 JSON（API 返回字段）保持浅色；终端块内也要满足 ≥4.5:1 文字对比度。
7. **Tailwind `rounded-*` 残留**：`--radius-sm/md/lg` 归零不会消掉 `rounded-full`；需全局检查并逐项保留仅允许的 LED / 语义圆形。装载骨架 `animate-pulse` 是否保留为现有加载状态可保留，但不新增装饰动画。
8. **CSP 与 data URI**：不新增 JS 库、不引入外部字体/图标库/CDN；SVG 全部内联；ECharts 仍按现有动态 import 加载。实现阶段避免 CSS/data URI 背景和图标，草图 `scifi-console.html` 自包含所用的 data URI 仅草图使用，不复制进生产代码；登录页网格用内联 SVG，避免 CSP 额外放行。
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

### 8.4 分片实施计划

| 片 | 内容 | 主要文件 |
| --- | --- | --- |
| S0 | 新 token → 语义类（含 danger-hover、焦点覆盖修正）→ AppShell 顶栏/侧栏/图标/搜索/账号 → 登录页 | `app.css`、`AppShell.svelte`、`routes/login/+page.svelte` |
| S1 | `/alerts` 全页 + AlertDrawer + AlertTimeseries + 告警图表色/严重徽标/状态色 + 单测 | `routes/alerts/+page.svelte`、`AlertDrawer.svelte`、`AlertTimeseries.svelte`、`lib/alerts/chart.ts`、`lib/alerts/format.ts`、`lib/alerts/chart.test.ts`（条件：`format.test.ts`） |
| S2 | `/dashboard` 页面与 9 个组件 + `chart-1..10`/Sankey/趋势/tooltip + 单测；`/flows`、`/events`（偏重） | `routes/dashboard/+page.svelte`、`components/dashboard/*`（9）、`lib/dashboard/charts.ts`、`lib/dashboard/format.ts`（条件）、`lib/dashboard/charts.test.ts`、`lib/dashboard/format.test.ts`、`routes/flows/+page.svelte`、`routes/events/+page.svelte` |
| S3 | `/rules`（+3 组件）与 `/assets`（+3 组件）与 `/sensor`（+SensorStat）+ 严重/关键级别徽标 + 危险按钮 hover（偏重）；合入前先 rebase 规则源改动 | `routes/rules/+page.svelte`、`components/rules/*`、`lib/rules/effectiveness.ts`（条件）及单测（条件）、`routes/assets/+page.svelte`、`components/assets/*`、`lib/assets/model.ts` 及单测（条件）、`routes/sensor/+page.svelte`、`components/sensor/SensorStat.svelte` |
| S4 | `/settings` 与 10 个 settings 组件 + Auth-Key/终端块/diff/危险按钮 hover（含 `ServiceControlPanel`）；合入前先 rebase settings 改动 | `routes/settings/+page.svelte`、`components/settings/*`（10） |
| S5 | 自动矩阵 720–1920 核查（6 页）+ 手测 `/flows`、`/events`、`/login` 720–1920、E2E/视觉回归、修正残留圆角/阴影/溢出与危险按钮漏改 | 全站 + `web/e2e/specs/*` 只跑不改语义；色值单测已在 S1–S4 更新 |

### 8.5 预计改动文件清单

按目录分组，区分 **必改（46）** 与 **条件检查（5）**，共 **51 个核心路径**；末尾 2 个可选确认文件不计入。标「S0–S4」为实施片，`app.css` 属 S0 并贯穿全站。

**样式与外壳（3 必改）**

- `web/src/app.css` — S0 新 token（含 `danger-hover`/`danger-hover-bg`/`line-strong`/signal/chart-1..10/topbar-field/grid/brand）、语义类、终端类、圆角/阴影、删除 `.input:focus-visible { outline:none }`
- `web/src/lib/components/AppShell.svelte` — S0 顶栏、品牌 SVG token、搜索框 token/36px、账号区、侧栏、36px 导航图标项、移动导航、页脚品牌文案（需确认）
- `web/src/routes/login/+page.svelte` — S0 品牌 token/文案（需确认）、`--color-grid` 网格背景、方角登录卡片、36px 输入

**告警（5 必改 + 1 必改单测 + 1 条件检查 = 7）**

- `web/src/routes/alerts/+page.svelte` — S1 页头、Triage（8px 比例条 + 8px 刻度尺）、筛选、表格/批量条、signal 带、`text-ink` 大数字、hover 固定 `#F3FAF6`
- `web/src/lib/components/alerts/AlertDrawer.svelte` — S1 抽屉、时间线、关联带 signal、原始 EVE 唯一深色终端块、原始 JSON（API 返回字段）浅色保留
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
- `web/src/lib/components/dashboard/DashboardFilterBar.svelte` — S2 筛选栏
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
- `web/src/lib/components/rules/RuleSourcesPanel.svelte` — S3 只读源列表展示/表头样式（无 Auth-Key/`role=list`；rebase 后改）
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

- `web/src/routes/sensor/+page.svelte` — S3 分组、进度条、提示、原始 JSON 终端块
- `web/src/lib/components/sensor/SensorStat.svelte` — S3 指标卡方角、固定 15px/20 mono 数值

**设置（11 必改）**

- `web/src/routes/settings/+page.svelte` — S4 4 卡、drift/draft、6 tab、保存条、提示、确认按钮 `hover:bg-danger-hover`
- `web/src/lib/components/settings/ServiceControlPanel.svelte` — S4 服务控制面板（PR #13 基线）：重启 Sentinel 触发按钮用 tint `.btn-danger`、确认重启用实心 `.btn-danger-solid`，重载 Suricata 规则确认按钮 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsForm.svelte` — S4 分组 tab、表单方角、sticky 保存条、规则源列表 `role="list"` 与 Auth-Key write-only 保留（rebase 后改）
- `web/src/lib/components/settings/SettingsDiff.svelte` — S4 浅色 diff（add ok-bg / del danger-bg / note warn-bg / header sunken 粗体；未变白底）
- `web/src/lib/components/settings/SettingsApplyResultPanel.svelte` — S4 apply 结果卡片/键列表（无 32px 表头）
- `web/src/lib/components/settings/SettingsTransferPanel.svelte` — S4 导出/导入 TOML 终端块、确认 dialog 与 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsVersionsPanel.svelte` — S4 版本历史/详情列表/卡片、`config_toml` 脱敏快照 `.term-block`、回滚 dialog 与 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsAuditPanel.svelte` — S4 审计筛选/32px 网格表头与窄屏卡片
- `web/src/lib/components/settings/SettingsUsersPanel.svelte` — S4 用户列表/卡片、确认 dialog、两处 `hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsTokensPanel.svelte` — S4 令牌列表/卡片/一次性明文/吊销 dialog、`hover:bg-danger-hover`
- `web/src/lib/components/settings/SettingsSyslogTestPanel.svelte` — S4 测试按钮与提示

**可选/阶段 2 合入后确认（2，不计入 51）**

- `web/src/lib/components/PlaceholderPage.svelte` — 若仍有残留占位使用方角样式则同步；否则不动
- `web/src/app.html` — 只有需要补 `theme-color` 时才改；默认不改

计数核对：必改按组为样式外壳 3、告警 6（5 代码 + 1 单测）、驾驶舱 13（10 Svelte + `charts.ts` 1 + 2 单测）、流量事件 2、规则 4、资产 5、传感器 2、设置 11 = **46**；条件检查为告警 1、驾驶舱 1、规则 2、资产 1 = **5**；合计 **51**。其中 38 个 Svelte + `app.css` + 4 个必改 TS 模块（`alerts/chart.ts`、`alerts/format.ts`、`dashboard/charts.ts`、`assets/model.ts`）+ 3 个必改单测（`alerts/chart.test.ts`、`dashboard/charts.test.ts`、`dashboard/format.test.ts`）= 46。

---

## 9. 草图与截图

阶段 1 产物是设计文档 `web/DESIGN_SCIFI.md` 与自包含草图 HTML `web/design-preview/scifi-console.html`；阶段 2 已按第 8.5 节落地业务代码与文档更新，缺口记录在本文档 §8.1。按用户要求，`web/design-preview/scifi-console.html` 保留在当前分支与 PR 中，不再按「不随业务提交」处理；静态草图与截图仍是设计验证产物，草图自包含的 data URI 仅草图使用，生产实现避免 CSS data URI（见 8.2）。

- HTML 草图（自包含、无外部资源）：`web/design-preview/scifi-console.html`
- 截图已生成，均位于 `/tmp/opencode/scifi-preview/`。1440 视口首屏截图均为 1000 高（1440×1000）；全页截图高度按内容。以下尺寸为实际文件尺寸。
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

对照草图时以本文 token 与第 5 节测试/结构约束为准：草图只用于确认视觉语言，不替代现有 DOM、文案、交互和响应式断言；草图与文档如有出入，以本文 token 和 8.1 契约为准。
