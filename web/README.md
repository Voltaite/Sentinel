# Sentinel WebUI

SvelteKit 2 + Svelte 5 + Tailwind 4 的静态 SPA，产物输出到 `web/build/`，供 Rust 二进制嵌入。常用命令：`pnpm install` 安装依赖，`pnpm dev` 本地开发，`pnpm lint` 跑 ESLint，`pnpm check` 跑 svelte-check 类型检查，`pnpm test` 跑 Vitest，`pnpm build` 生成静态站点（`build/index.html`、`build/alerts.html`、`build/login.html`、`build/200.html` 回退页）。`/` 重定向到 `/alerts`，登录页 `/login` 走本地会话 cookie + CSRF；`require_auth=false` 时 `/auth/me` 返回匿名身份，应用壳直接可用。

`pnpm gen:api` 读取仓库根的 `docs/openapi.json`，用 `openapi-typescript` 覆盖 `src/lib/api/schema.ts`；`src/lib/api/client.ts` 用 `openapi-fetch` 基于该类型创建客户端。契约文件尚未产出时，`gen:api` 会以非零退出码报出缺失路径，不会静默成功。

Tailwind 配置走 `@tailwindcss/vite`，入口是 `src/app.css` 里的 `@import 'tailwindcss'`；路由用文件式约定，`src/routes/+layout.ts` 开启全量预渲染，`svelte.config.js` 用 `@sveltejs/adapter-static` 并输出 `200.html` fallback。构建在 Node 24 LTS 上验证。
