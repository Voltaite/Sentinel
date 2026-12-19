#!/usr/bin/env node
/**
 * Wrapper for the browser E2E suite.
 *
 * Creates a private 0700 /tmp run directory and a unique, validated ClickHouse
 * test database name, runs Playwright asynchronously, and cleans up on normal
 * exit, failure and SIGINT/SIGTERM: terminate the Playwright process group,
 * stop any recorded sentinel serve pids, drop the test database and remove the
 * temp tree. Cleanup failures are retried and make the wrapper exit non-zero.
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEST_DATABASE_PATTERN = /^sentinel_p3_e2e_[0-9a-f]{8}$/;
const hostTmpDir = os.tmpdir();
const runDir = fs.mkdtempSync(path.join(hostTmpDir, 'sentinel-e2e-run-'));
fs.chmodSync(runDir, 0o700);
const tmpDir = path.join(runDir, 'tmp');
fs.mkdirSync(tmpDir, { mode: 0o700 });
fs.chmodSync(tmpDir, 0o700);
const stateFile = path.join(runDir, 'state.json');
const dbName = `sentinel_p3_e2e_${crypto.randomBytes(4).toString('hex')}`;

if (!TEST_DATABASE_PATTERN.test(dbName)) {
	console.error(`[e2e] refusing unsafe test database name ${JSON.stringify(dbName)}`);
	fs.rmSync(runDir, { recursive: true, force: true });
	process.exit(1);
}

const env = { ...process.env };
delete env.SENTINEL_SECRET_DIR;
delete env.CREDENTIALS_DIRECTORY;
Object.assign(env, {
	SENTINEL_E2E_RUN_DIR: runDir,
	SENTINEL_E2E_STATE_FILE: stateFile,
	SENTINEL_E2E_DB: dbName,
	SENTINEL_E2E_HOST_TMPDIR: hostTmpDir,
	TMPDIR: tmpDir,
	TEMP: tmpDir,
	TMP: tmpDir
});

let child = null;
let interruptedSignal = null;
let cleanupPromise = null;

function sleep(ms) {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

function alive(pid) {
	if (!Number.isInteger(pid) || pid <= 1) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

async function stopPid(pid) {
	if (!Number.isInteger(pid) || pid <= 1) {
		throw new Error(`refusing to stop invalid pid ${String(pid)}`);
	}
	if (!alive(pid)) return;
	try {
		process.kill(pid, 'SIGTERM');
	} catch (error) {
		if (!alive(pid)) return;
		throw new Error(
			`failed to send SIGTERM to pid ${pid}: ${error instanceof Error ? error.message : String(error)}`,
			{ cause: error }
		);
	}
	const deadline = Date.now() + 8000;
	while (Date.now() < deadline && alive(pid)) await sleep(100);
	if (!alive(pid)) return;
	try {
		process.kill(pid, 'SIGKILL');
	} catch (error) {
		if (!alive(pid)) return;
		throw new Error(
			`failed to send SIGKILL to pid ${pid}: ${error instanceof Error ? error.message : String(error)}`,
			{ cause: error }
		);
	}
	const killDeadline = Date.now() + 2000;
	while (Date.now() < killDeadline && alive(pid)) await sleep(50);
	if (alive(pid)) {
		throw new Error(`process ${pid} did not exit after SIGTERM (8000ms) and SIGKILL (2000ms)`);
	}
}

function killChildGroup(signal) {
	if (!child?.pid || process.platform === 'win32') return;
	try {
		process.kill(-child.pid, signal);
	} catch {
		// group already gone
	}
}

function terminateChild() {
	if (!child || child.exitCode !== null || child.signalCode !== null) return;
	killChildGroup('SIGTERM');
	try {
		child.kill('SIGTERM');
	} catch {
		// already gone
	}
	const timer = setTimeout(() => {
		if (child && child.exitCode === null && child.signalCode === null) {
			killChildGroup('SIGKILL');
			try {
				child.kill('SIGKILL');
			} catch {
				// already gone
			}
		}
	}, 5000);
	timer.unref();
}

function onSignal(signal) {
	if (interruptedSignal) return;
	interruptedSignal = signal;
	console.error(`[e2e] received ${signal}; stopping Playwright and cleaning up`);
	terminateChild();
}

process.on('SIGINT', () => onSignal('SIGINT'));
process.on('SIGTERM', () => onSignal('SIGTERM'));

async function dropDatabase(database) {
	if (!TEST_DATABASE_PATTERN.test(database)) {
		throw new Error(`refusing to drop unsafe database name ${JSON.stringify(database)}`);
	}
	const url = new URL(process.env.SENTINEL_TEST_CLICKHOUSE_URL ?? 'http://127.0.0.1:8123');
	url.searchParams.set('user', process.env.SENTINEL_TEST_CLICKHOUSE_USER ?? 'default');
	const password = process.env.SENTINEL_TEST_CLICKHOUSE_PASSWORD ?? '';
	if (password) url.searchParams.set('password', password);
	let lastError = 'unknown error';
	for (let attempt = 1; attempt <= 3; attempt += 1) {
		try {
			const response = await fetch(url, {
				method: 'POST',
				body: `DROP DATABASE IF EXISTS \`${database}\``
			});
			const body = await response.text();
			if (response.ok) return;
			lastError = `HTTP ${response.status}: ${body.slice(0, 200)}`;
		} catch (error) {
			lastError = error instanceof Error ? error.message : String(error);
		}
		await sleep(250 * attempt);
	}
	throw new Error(`DROP DATABASE \`${database}\` failed after 3 attempts: ${lastError}`);
}

async function removeRunDir() {
	const resolved = path.resolve(runDir);
	const tmpRoot = path.resolve(hostTmpDir);
	if (
		!resolved.startsWith(`${tmpRoot}${path.sep}`) ||
		!path.basename(resolved).startsWith('sentinel-e2e-run-')
	) {
		throw new Error(`refusing to remove unexpected path ${resolved}`);
	}
	let lastError = 'unknown error';
	for (let attempt = 1; attempt <= 3; attempt += 1) {
		try {
			fs.rmSync(resolved, { recursive: true, force: true });
			if (!fs.existsSync(resolved)) return;
			lastError = `directory still exists after removal: ${resolved}`;
		} catch (error) {
			lastError = error instanceof Error ? error.message : String(error);
		}
		await sleep(200 * attempt);
	}
	throw new Error(`remove ${resolved} failed after 3 attempts: ${lastError}`);
}

function readRecordedState() {
	try {
		return JSON.parse(fs.readFileSync(stateFile, 'utf8'));
	} catch {
		return null;
	}
}

async function stopRecordedPids(pids) {
	const failures = [];
	const unique = [...new Set(pids)].filter((pid) => Number.isInteger(pid));
	for (const pid of unique) {
		let stopped = false;
		let lastError = null;
		for (let attempt = 1; attempt <= 3; attempt += 1) {
			if (!alive(pid)) {
				stopped = true;
				break;
			}
			try {
				await stopPid(pid);
				stopped = true;
				break;
			} catch (error) {
				lastError = error;
				await sleep(200 * attempt);
			}
		}
		if (!stopped && alive(pid)) {
			failures.push(
				`stop pid ${pid} failed after 3 attempts: ${
					lastError instanceof Error ? lastError.message : String(lastError)
				}`
			);
		}
	}
	return failures;
}

async function cleanup() {
	if (cleanupPromise) return cleanupPromise;
	cleanupPromise = (async () => {
		const failures = [];
		// Kill any lingering process in Playwright's detached group (chromium).
		killChildGroup('SIGKILL');

		const state = readRecordedState();
		const pids = [];
		if (Array.isArray(state?.pids)) pids.push(...state.pids);
		if (state?.auth?.pid) pids.push(state.auth.pid);
		if (state?.open?.pid) pids.push(state.open.pid);
		if (state?.rules?.pid) pids.push(state.rules.pid);
		const databaseNames = new Set([dbName]);
		if (state?.dbName !== undefined) {
			if (TEST_DATABASE_PATTERN.test(state.dbName)) databaseNames.add(state.dbName);
			else failures.push(`refusing unsafe database name in state file: ${JSON.stringify(state.dbName)}`);
		}

		failures.push(...(await stopRecordedPids(pids)));
		for (const database of databaseNames) {
			let lastError = null;
			let dropped = false;
			for (let attempt = 1; attempt <= 3; attempt += 1) {
				try {
					await dropDatabase(database);
					dropped = true;
					break;
				} catch (error) {
					lastError = error;
					await sleep(200 * attempt);
				}
			}
			if (!dropped) {
				failures.push(
					`drop database ${database} failed: ${
						lastError instanceof Error ? lastError.message : String(lastError)
					}`
				);
			}
		}

		let lastRemoveError = null;
		let removed = false;
		for (let attempt = 1; attempt <= 3; attempt += 1) {
			try {
				await removeRunDir();
				removed = true;
				break;
			} catch (error) {
				lastRemoveError = error;
				await sleep(200 * attempt);
			}
		}
		if (!removed) {
			failures.push(
				`remove run directory failed: ${
					lastRemoveError instanceof Error ? lastRemoveError.message : String(lastRemoveError)
				}`
			);
		}
		return { failures, databaseNames: [...databaseNames] };
	})();
	return cleanupPromise;
}

const cli = path.join(webDir, 'node_modules', '.bin', 'playwright');
if (!fs.existsSync(cli)) {
	console.error(`[e2e] playwright CLI not found at ${cli}; run \`pnpm -C web install\` first`);
	fs.rmSync(runDir, { recursive: true, force: true });
	process.exit(1);
}

let exitInfo;
try {
	child = spawn(
		cli,
		['test', '--config', 'playwright.config.ts', ...process.argv.slice(2)],
		{
			cwd: webDir,
			env,
			stdio: 'inherit',
			detached: process.platform !== 'win32'
		}
	);
	const result = await new Promise((resolve) => {
		let settled = false;
		const finish = (value) => {
			if (settled) return;
			settled = true;
			resolve(value);
		};
		child.once('error', (error) => finish({ error }));
		child.once('close', (code, signal) => finish({ code, signal }));
		if (interruptedSignal) terminateChild();
	});
	if (result.error) {
		console.error(
			`[e2e] failed to start Playwright: ${
				result.error instanceof Error ? result.error.message : String(result.error)
			}`
		);
		exitInfo = { code: 1 };
	} else {
		exitInfo = result;
	}
} catch (error) {
	console.error(`[e2e] Playwright run failed: ${error instanceof Error ? error.message : String(error)}`);
	exitInfo = { code: 1 };
}

const cleanupResult = await cleanup();
let status;
if (interruptedSignal) {
	status = 128 + (interruptedSignal === 'SIGINT' ? 2 : 15);
} else if (exitInfo.error) {
	status = 1;
} else if (typeof exitInfo.code === 'number') {
	status = exitInfo.code;
} else {
	status = 1;
}
if (cleanupResult.failures.length > 0) {
	console.error(`[e2e] cleanup failed:\n- ${cleanupResult.failures.join('\n- ')}`);
	if (status === 0) status = 1;
} else {
	console.log(
		`[e2e] cleaned ${runDir} and database(s) ${cleanupResult.databaseNames.join(', ')}`
	);
}
process.exit(status);
