# Sentinel WebUI

SvelteKit 2 + Svelte 5 + Tailwind 4 的静态 SPA，产物输出到 `web/build/`，供 Rust 二进制嵌入。常用命令：`pnpm install` 安装依赖，`pnpm dev` 本地开发，`pnpm lint` 跑 ESLint，`pnpm check` 跑 svelte-check 类型检查，`pnpm test` 跑 Vitest，`pnpm build` 生成静态站点（`build/index.html`、`build/alerts.html`、`build/login.html`、`build/200.html` 回退页）。`/` 重定向到 `/alerts`，登录页 `/login` 走本地会话 cookie + CSRF；`require_auth=false` 时 `/auth/me` 返回匿名身份，应用壳直接可用。

`pnpm gen:api` 读取仓库根的 `docs/openapi.json`，用 `openapi-typescript` 覆盖 `src/lib/api/schema.ts`；`src/lib/api/client.ts` 用 `openapi-fetch` 基于该类型创建客户端。契约文件尚未产出时，`gen:api` 会以非零退出码报出缺失路径，不会静默成功。

`/alerts` 是登录后的首屏 triage 队列：筛选条件（`q`/`from`/`to`/`sensor_id`/`signature_id`/`severity`/`event_type`/`asset`）与后端参数同名并写入 URL；SSE `/api/v1/stream/alerts` 只累计“新告警”提示，不自动跳转或打断当前操作；点击告警打开右侧详情抽屉（关联、时间线、状态处置/备注、抑制、PCAP、扩展字段），快捷键为 `/`、`j/k`、`Enter`、`a`、`c`、`Esc`。纯逻辑在 `src/lib/alerts/`，单测覆盖筛选序列化、SSE 重连/计数、快捷键、角色权限与 triage 请求。

`/dashboard` 是次要统计驾驶舱，数据来自 `GET /api/v1/dashboard`，筛选参数与 `/alerts` 完全一致并复用 `src/lib/alerts/filters.ts`（薄封装在 `src/lib/dashboard/params.ts`），筛选写入 URL；页面展示有效窗口/趋势粒度/查询时间、工作台四卡与处置进度（含 `triage_truncated` 提示）、来源→事件类型→目标→资产组 Sankey、事件类型环图与统计表（环比 null 显示“—”）、时间趋势、Top 10 来源/目标表及最近事件表。图表用 ECharts（`onMount` 动态加载、SVG 渲染），纯 option/格式化函数在 `src/lib/dashboard/` 并由 Vitest 覆盖；点击事件类型图例/扇区/表格行/Sankey 节点切换 `event_type` 筛选；最近事件跳转 `/alerts?...&alert_id=...`，`/alerts` 支持 `alert_id` 深链打开详情抽屉。后端没有 `src_ip`/`dst_ip`/`asset_group` 筛选参数，排行行只跳转当前窗口告警列表，Sankey 非事件类型节点不可筛选。

已知限制：后端当前忽略 `q`；详情接口不返回原始 EVE，抽屉展示 API 原始 JSON；关联分组只有同流/同五元组/同源/同目标四组，与 PLAN 的同手法等分组有差异；列表不显示未打开告警的持久状态；抑制与 PCAP 列表只取前 50 条；统计页没有 `src_ip`/`dst_ip`/`asset_group` 过滤参数，相关排行/节点只能跳转当前窗口；暂无浏览器 E2E，ClickHouse 数据面未冒烟；`svelte-check` 有 2 个原有的 `state_referenced_locally` 警告。

Tailwind 配置走 `@tailwindcss/vite`，入口是 `src/app.css` 里的 `@import 'tailwindcss'`；路由用文件式约定，`src/routes/+layout.ts` 开启全量预渲染，`svelte.config.js` 用 `@sveltejs/adapter-static` 并输出 `200.html` fallback。构建在 Node 24 LTS 上验证。
