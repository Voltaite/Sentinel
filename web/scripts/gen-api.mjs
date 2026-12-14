#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const input = path.resolve(webRoot, '..', 'docs', 'openapi.json');
const output = path.resolve(webRoot, 'src', 'lib', 'api', 'schema.ts');

if (!existsSync(input)) {
	console.error(`[gen:api] OpenAPI 契约文件不存在: ${input}`);
	console.error('[gen:api] 契约由后端切片生成 docs/openapi.json 后再运行 pnpm gen:api。');
	process.exit(1);
}

const result = spawnSync('openapi-typescript', [input, '--output', output], {
	cwd: webRoot,
	stdio: 'inherit'
});

if (result.error) {
	console.error(`[gen:api] 无法执行 openapi-typescript: ${result.error.message}`);
	process.exit(1);
}

process.exit(result.status ?? 1);
