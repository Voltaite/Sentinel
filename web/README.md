# Sentinel WebUI

SvelteKit 2 + Svelte 5 + Tailwind 4 的静态 SPA，产物输出到 `web/build/`，供 Rust 二进制嵌入。常用命令：`pnpm install` 安装依赖，`pnpm dev` 本地开发，`pnpm lint` 跑 ESLint，`pnpm check` 跑 svelte-check 类型检查，`pnpm test` 跑 Vitest，`pnpm build` 生成静态站点（`build/index.html`、`build/alerts.html`、`build/login.html`、`build/200.html` 回退页）。`/` 重定向到 `/alerts`，登录页 `/login` 走本地会话 cookie + CSRF；`require_auth=false` 时 `/auth/me` 返回匿名身份，应用壳直接可用。

`pnpm gen:api` 读取仓库根的 `docs/openapi.json`，用 `openapi-typescript` 覆盖 `src/lib/api/schema.ts`；`src/lib/api/client.ts` 用 `openapi-fetch` 基于该类型创建客户端。契约文件尚未产出时，`gen:api` 会以非零退出码报出缺失路径，不会静默成功。

`/alerts` 是登录后的首屏 triage 队列：筛选条件（`q`/`from`/`to`/`sensor_id`/`signature_id`/`severity`/`event_type`/`asset`）与后端参数同名并写入 URL；SSE `/api/v1/stream/alerts` 只累计“新告警”提示，不自动跳转或打断当前操作；点击告警打开右侧详情抽屉（关联、时间线、状态处置/备注、抑制、PCAP、扩展字段），快捷键为 `/`、`j/k`、`Enter`、`a`、`c`、`Esc`。纯逻辑在 `src/lib/alerts/`，单测覆盖筛选序列化、SSE 重连/计数、快捷键、角色权限与 triage 请求。

已知限制：后端当前忽略 `q`；详情接口不返回原始 EVE，抽屉展示 API 原始 JSON；关联分组只有同流/同五元组/同源/同目标四组，与 PLAN 的同手法等分组有差异；列表不显示未打开告警的持久状态；抑制与 PCAP 列表只取前 50 条；暂无浏览器 E2E，ClickHouse 数据面未冒烟；`svelte-check` 有 2 个 `state_referenced_locally` 警告。

Tailwind 配置走 `@tailwindcss/vite`，入口是 `src/app.css` 里的 `@import 'tailwindcss'`；路由用文件式约定，`src/routes/+layout.ts` 开启全量预渲染，`svelte.config.js` 用 `@sveltejs/adapter-static` 并输出 `200.html` fallback。构建在 Node 24 LTS 上验证。
