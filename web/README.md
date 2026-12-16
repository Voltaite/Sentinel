# Sentinel WebUI

SvelteKit 2 + Svelte 5 + Tailwind 4 的静态 SPA，产物输出到 `web/build/`，供 Rust 二进制嵌入。常用命令：`pnpm install` 安装依赖，`pnpm dev` 本地开发，`pnpm lint` 跑 ESLint，`pnpm check` 跑 svelte-check 类型检查，`pnpm test` 跑 Vitest，`pnpm build` 生成静态站点（`build/index.html`、`build/alerts.html`、`build/login.html`、`build/200.html` 回退页）。`/` 重定向到 `/alerts`，登录页 `/login` 走本地会话 cookie + CSRF；`require_auth=false` 时 `/auth/me` 返回匿名身份，应用壳直接可用。

`pnpm gen:api` 读取仓库根的 `docs/openapi.json`，用 `openapi-typescript` 覆盖 `src/lib/api/schema.ts`；`src/lib/api/client.ts` 用 `openapi-fetch` 基于该类型创建客户端。契约文件尚未产出时，`gen:api` 会以非零退出码报出缺失路径，不会静默成功。

`/alerts` 是登录后的首屏 triage 队列：筛选条件（`q`/`from`/`to`/`sensor_id`/`signature_id`/`severity`/`event_type`/`asset`）与后端参数同名并写入 URL；SSE `/api/v1/stream/alerts` 只累计“新告警”提示，不自动跳转或打断当前操作；点击告警打开右侧详情抽屉（关联、时间线、状态处置/备注、抑制、PCAP、扩展字段），快捷键为 `/`、`j/k`、`Enter`、`a`、`c`、`Esc`。纯逻辑在 `src/lib/alerts/`，单测覆盖筛选序列化、SSE 重连/计数、快捷键、角色权限与 triage 请求。

`/dashboard` 是次要统计驾驶舱，数据来自 `GET /api/v1/dashboard`，筛选参数与 `/alerts` 完全一致并复用 `src/lib/alerts/filters.ts`（薄封装在 `src/lib/dashboard/params.ts`），筛选写入 URL；页面展示有效窗口/趋势粒度/查询时间、工作台四卡与处置进度（含 `triage_truncated` 提示）、来源→事件类型→目标→资产组 Sankey、事件类型环图与统计表（环比 null 显示“—”）、时间趋势、Top 10 来源/目标表及最近事件表。图表用 ECharts（`onMount` 动态加载、SVG 渲染），纯 option/格式化函数在 `src/lib/dashboard/` 并由 Vitest 覆盖；点击事件类型图例/扇区/表格行/Sankey 节点切换 `event_type` 筛选；最近事件跳转 `/alerts?...&alert_id=...`，`/alerts` 支持 `alert_id` 深链打开详情抽屉。后端没有 `src_ip`/`dst_ip`/`asset_group` 筛选参数，排行行只跳转当前窗口告警列表，Sankey 非事件类型节点不可筛选。

`/rules` 调用 `GET /api/v1/rules` 与 `GET /api/v1/rules/sources`，展示当前版本、规则数、调度、连续失败、最近更新与源状态；管理员可触发后台更新/只读检查（`check=true`）/强制更新（`force=true`）与回滚（`POST /api/v1/rules/rollback`），任务运行期间每 1.5 秒轮询状态；非管理员显示只读并禁用操作。版本历史列表、可用回滚版本查询、逐条规则 diff 明细/规则级历史（后端仅有 `last_update` 计数与 `task.message` 摘要）、本地覆盖规则与源类型字段后端暂未提供，页面内明确标注。

`/assets` 调用 `GET/POST /api/v1/assets` 与 `GET/PUT/PATCH/DELETE /api/v1/assets/{id}`、`POST/DELETE /api/v1/assets/{id}/networks`；后端无分页参数，页面一次展示全部资产（按名称排序）。仅 `admin` 可写，校验名称、类型/关键级别枚举与 IPv4/IPv6/CIDR 形状，删除资产/网段需确认；保存/删除/网段操作期间卡片级写按钮冻结，资产表单输入/提交/取消也一并禁用。后端 `400` 会返回 `field:"name"`/`"asset_type"`/`"criticality"`/`"cidr"`，分别映射到对应表单字段；未知字段或 `field:"body"` 作为表单/页级中文错误展示。编辑时保留原始 `tags` 数组，仅当标签输入与初始显示文本不同才按逗号/换行重新拆分（改回原文仍保留原数组）。纯逻辑在 `src/lib/assets/model.ts`。

`/sensor` 调用 `GET /api/v1/sensor`，分组展示采集计数、EVE 管线、spool、存储与可选 PCAP 指标，带总体健康徽标、队列/spool 占用条、手动刷新与 3/5/10 秒自动轮询（组件销毁清理定时器）以及原始 JSON 折叠；渲染前检查顶层块是否存在，异常结构显示缺块/结构错误提示与原始 JSON。瞬时 pps/带宽/EVE 延迟/磁盘剩余字段后端未提供，页面的平均包速率由累计计数器推算并已注明；u64 计数器经 JSON number 传输超过 2^53 会丢精度，空或无效时间显示为“—”。

已知限制：后端当前忽略 `q`；详情接口不返回原始 EVE，抽屉展示 API 原始 JSON；关联分组只有同流/同五元组/同源/同目标四组，与 PLAN 的同手法等分组有差异；列表不显示未打开告警的持久状态；抑制与 PCAP 列表只取前 50 条；统计页没有 `src_ip`/`dst_ip`/`asset_group` 过滤参数，相关排行/节点只能跳转当前窗口；暂无浏览器 E2E，ClickHouse 数据面未冒烟；`svelte-check` 保留原有 `AlertDrawer.svelte` 的 2 个 `state_referenced_locally` 警告（S7 新组件无警告）；规则历史（含逐条 diff 明细）/本地覆盖、资产分页、传感器瞬时速率/带宽/EVE 延迟/磁盘字段受后端契约限制未实现；传感器 u64 计数精度与无效时间统一显示为“—”同为已知技术债。

Tailwind 配置走 `@tailwindcss/vite`，入口是 `src/app.css` 里的 `@import 'tailwindcss'`；路由用文件式约定，`src/routes/+layout.ts` 开启全量预渲染，`svelte.config.js` 用 `@sveltejs/adapter-static` 并输出 `200.html` fallback。构建在 Node 24 LTS 上验证。
