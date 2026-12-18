import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { assertSafeTestDatabase, dropTestDatabase, isSafeTestDatabase } from './ch';
import { sleep, stopProcess } from './process';
import { clickHouseFromEnv, type E2EState } from './types';

function assertSafeRunDir(runDir: string): string {
	const resolved = path.resolve(runDir);
	const tmpRoot = path.resolve(process.env.SENTINEL_E2E_HOST_TMPDIR ?? os.tmpdir());
	const base = path.basename(resolved);
	if (!resolved.startsWith(`${tmpRoot}${path.sep}`) || !base.startsWith('sentinel-e2e-run-')) {
		throw new Error(`refusing to remove unexpected path ${resolved}`);
	}
	return resolved;
}

async function withRetries(
	label: string,
	attempts: number,
	operation: () => Promise<void> | void
): Promise<string | null> {
	let lastError: unknown = null;
	for (let attempt = 1; attempt <= attempts; attempt += 1) {
		try {
			await operation();
			return null;
		} catch (error) {
			lastError = error;
			if (attempt < attempts) await sleep(200 * attempt);
		}
	}
	const message = `${label} failed after ${attempts} attempts: ${
		lastError instanceof Error ? lastError.message : String(lastError)
	}`;
	console.error(`[e2e-teardown] ${message}`);
	return message;
}

export default async function globalTeardown(): Promise<void> {
	const stateFile =
		process.env.SENTINEL_E2E_STATE_FILE ??
		path.join(process.env.SENTINEL_E2E_RUN_DIR ?? '', 'state.json');
	const failures: string[] = [];

	let raw: string | null;
	try {
		raw = fs.readFileSync(stateFile, 'utf8');
	} catch {
		raw = null;
	}

	let state: Partial<E2EState> | null = null;
	if (raw) {
		try {
			state = JSON.parse(raw) as Partial<E2EState>;
		} catch (error) {
			const message = `cannot parse state file ${stateFile}: ${String(error)}`;
			console.warn(`[e2e-teardown] ${message}`);
			failures.push(message);
		}
	}

	const pids = new Set<number>();
	for (const pid of state?.pids ?? []) pids.add(pid);
	if (state?.auth?.pid) pids.add(state.auth.pid);
	if (state?.open?.pid) pids.add(state.open.pid);
	if (state?.rules?.pid) pids.add(state.rules.pid);
	let stopped = 0;
	for (const pid of pids) {
		const error = await withRetries(`stop pid ${pid}`, 3, () => stopProcess(pid));
		if (error) failures.push(error);
		else stopped += 1;
	}
	if (stopped > 0) console.log(`[e2e-teardown] stopped ${stopped} sentinel serve process(es)`);

	const clickhouse = state?.clickhouse ?? clickHouseFromEnv();
	const database = state?.dbName ?? process.env.SENTINEL_E2E_DB;
	if (database) {
		if (!isSafeTestDatabase(database)) {
			const message = `refusing to drop unsafe database name ${JSON.stringify(database)}`;
			console.error(`[e2e-teardown] ${message}`);
			failures.push(message);
		} else {
			const error = await withRetries(`drop ClickHouse database ${database}`, 3, async () => {
				assertSafeTestDatabase(database);
				await dropTestDatabase(clickhouse, database);
			});
			if (error) failures.push(error);
			else console.log(`[e2e-teardown] dropped ClickHouse database ${database}`);
		}
	}

	const runDir = state?.runDir ?? process.env.SENTINEL_E2E_RUN_DIR;
	if (runDir) {
		try {
			const safeDir = assertSafeRunDir(runDir);
			const error = await withRetries(`remove ${safeDir}`, 3, () => {
				fs.rmSync(safeDir, { recursive: true, force: true });
				if (fs.existsSync(safeDir)) {
					throw new Error(`directory still exists after removal: ${safeDir}`);
				}
			});
			if (error) failures.push(error);
			else console.log(`[e2e-teardown] removed ${safeDir}`);
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			console.error(`[e2e-teardown] ${message}`);
			failures.push(message);
		}
	}

	if (failures.length > 0) {
		throw new Error(`E2E teardown failed:\n- ${failures.join('\n- ')}`);
	}
}
