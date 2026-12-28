import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
	applyMigrations,
	assertSafeTestDatabase,
	dropTestDatabase,
	insertAlert,
	insertCompromisedAlert,
	insertFlow,
	insertPcapRow
} from './ch';
import { sleep, stopProcess } from './process';
import {
	ADMIN,
	ANALYST,
	ASSETS,
	DNS_ALERT,
	HIGH_ALERT,
	PCAP_CONTENT,
	RELATED_ALERT,
	SCAN_ALERT,
	SENSOR_ID,
	VIEWER
} from './seed-data';
import { clickHouseFromEnv, type ClickHouseSettings, type E2EState, type ServerState } from './types';

const e2eDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(e2eDir, '..');
const repoRoot = path.resolve(webDir, '..');

function log(message: string): void {
	console.log(`[e2e-setup] ${message}`);
}

/** Do not let the child servers/CLI read or write the host's production secret directory. */
function cleanEnv(): NodeJS.ProcessEnv {
	const env = { ...process.env };
	delete env.SENTINEL_SECRET_DIR;
	delete env.CREDENTIALS_DIRECTORY;
	return env;
}

function privateDir(pathname: string): void {
	fs.mkdirSync(pathname, { recursive: true, mode: 0o700 });
	fs.chmodSync(pathname, 0o700);
}

function hostTempRoot(): string {
	return path.resolve(process.env.SENTINEL_E2E_HOST_TMPDIR ?? os.tmpdir());
}

/** True only for the suite's own /tmp/sentinel-e2e-run-* temp directory. */
function isExpectedTempRunDir(candidate: string): boolean {
	const resolved = path.resolve(candidate);
	const tmpRoot = hostTempRoot();
	return (
		resolved.startsWith(`${tmpRoot}${path.sep}`) &&
		path.basename(resolved).startsWith('sentinel-e2e-run-')
	);
}

/** True when candidate lives inside a /tmp/sentinel-e2e-run-* tree. */
function isInsideExpectedTempRunDir(candidate: string): boolean {
	const resolved = path.resolve(candidate);
	const tmpRoot = hostTempRoot();
	if (!resolved.startsWith(`${tmpRoot}${path.sep}`)) return false;
	const firstSegment = path.relative(tmpRoot, resolved).split(path.sep)[0] ?? '';
	return firstSegment.startsWith('sentinel-e2e-run-');
}

function tomlString(value: string): string {
	return JSON.stringify(value);
}

function findBinary(): string {
	const configured = process.env.SENTINEL_E2E_BIN;
	const candidate = configured ?? path.join(repoRoot, 'target', 'debug', 'sentinel');
	if (!fs.existsSync(candidate)) {
		throw new Error(
			`sentinel binary not found at ${candidate}; build it with \`cargo build -p sentinel\` or set SENTINEL_E2E_BIN`
		);
	}
	return candidate;
}

async function freePort(): Promise<number> {
	return await new Promise((resolve, reject) => {
		const server = net.createServer();
		server.once('error', reject);
		server.listen(0, '127.0.0.1', () => {
			const port = (server.address() as AddressInfo).port;
			server.close(() => resolve(port));
		});
	});
}

function makeServerDirs(root: string): void {
	for (const dir of [
		root,
		path.join(root, 'data'),
		path.join(root, 'log'),
		path.join(root, 'run'),
		path.join(root, 'pcap'),
		path.join(root, 'pcap', 'ring'),
		path.join(root, 'rules'),
		path.join(root, 'rules', 'sources'),
		path.join(root, 'rules', 'staging'),
		path.join(root, 'rules', 'overrides'),
		path.join(root, 'geoip')
	]) {
		privateDir(dir);
	}
}

function writeConfig(options: {
	dir: string;
	bindPort: number;
	webRoot: string;
	flowsDir: string;
	database: string;
	clickhouse: ClickHouseSettings;
	requireAuth: boolean;
}): string {
	const { dir, bindPort, webRoot, flowsDir, database, clickhouse, requireAuth } = options;
	const configPath = path.join(dir, 'sentinel.toml');
	const text = `[server]
bind = ${tomlString(`127.0.0.1:${bindPort}`)}
web_root = ${tomlString(webRoot)}

[sensor]
id = ${tomlString(SENSOR_ID)}
interface = "lo"

[capture]
ring_dir = ${tomlString(path.join(dir, 'pcap', 'ring'))}

[pcap]
enabled = false
flows_dir = ${tomlString(flowsDir)}
retention_days = 90

[syslog]
enabled = false
host = "127.0.0.1"
port = 6514

[storage.sqlite]
path = ${tomlString(path.join(dir, 'data', 'sentinel.db'))}

[storage.clickhouse]
url = ${tomlString(clickhouse.url)}
database = ${tomlString(database)}
user = ${tomlString(clickhouse.user)}
password = ${tomlString(clickhouse.password)}
flush_interval_ms = 1000
flush_max_rows = 10000
spool_dir = ${tomlString(path.join(dir, 'spool'))}

[paths]
data_dir = ${tomlString(path.join(dir, 'data'))}
log_dir = ${tomlString(path.join(dir, 'log'))}
run_dir = ${tomlString(path.join(dir, 'run'))}
pcap_dir = ${tomlString(path.join(dir, 'pcap'))}

[suricata]
eve_socket = ${tomlString(path.join(dir, 'run', 'eve.sock'))}
command_socket = ${tomlString(path.join(dir, 'run', 'suricata-command.socket'))}

[rules]
enabled = false
sources_dir = ${tomlString(path.join(dir, 'rules', 'sources'))}
rules_dir = ${tomlString(path.join(dir, 'rules'))}
staging_dir = ${tomlString(path.join(dir, 'rules', 'staging'))}
overrides_dir = ${tomlString(path.join(dir, 'rules', 'overrides'))}

[[rules.sources]]
name = ${tomlString('e2e-rules')}
url = ${tomlString('https://example.test/e2e.rules')}
enabled = false
format = "rules"

[geoip]
enabled = false
dir = ${tomlString(path.join(dir, 'geoip'))}

[auth]
require_auth = ${requireAuth ? 'true' : 'false'}
cookie_secure = false
argon2_memory_kib = 8192
argon2_iterations = 1
password_min_length = 8
`;
	fs.writeFileSync(configPath, text, { encoding: 'utf8', mode: 0o600 });
	fs.chmodSync(configPath, 0o600);
	return configPath;
}

function runCli(binary: string, args: string[], input?: string): void {
	const result = spawnSync(binary, ['--config', ...args], {
		cwd: repoRoot,
		encoding: 'utf8',
		input,
		env: cleanEnv()
	});
	if (result.error) throw result.error;
	if (result.status !== 0) {
		throw new Error(
			`sentinel ${args.join(' ')} failed (exit ${result.status}):\n${result.stdout}\n${result.stderr}`
		);
	}
}

function createUsers(binary: string, configPath: string): void {
	for (const user of [
		{ ...ADMIN, role: 'admin' },
		{ ...VIEWER, role: 'viewer' },
		{ ...ANALYST, role: 'analyst' }
	]) {
		runCli(
			binary,
			[configPath, 'user', 'add', user.username, '--role', user.role, '--password-stdin'],
			`${user.password}\n`
		);
	}
}

function createAssets(binary: string, configPath: string): void {
	for (const asset of ASSETS) {
		runCli(binary, [
			configPath,
			'asset',
			'add',
			'--name',
			asset.name,
			'--type',
			asset.assetType,
			'--group',
			asset.group,
			'--owner',
			asset.owner,
			'--criticality',
			asset.criticality,
			'--cidr',
			asset.cidr,
			'--description',
			asset.description
		]);
	}
}

function spawnServer(
	binary: string,
	configPath: string,
	logPath: string
): { child: ChildProcess; pid: number } {
	const fd = fs.openSync(logPath, 'a');
	const child = spawn(binary, ['--config', configPath, 'serve'], {
		cwd: repoRoot,
		stdio: ['ignore', fd, fd],
		env: cleanEnv()
	});
	fs.closeSync(fd);
	child.unref();
	if (child.pid === undefined) {
		throw new Error(`failed to spawn sentinel serve for ${configPath}`);
	}
	return { child, pid: child.pid };
}

async function waitForHealth(server: { child: ChildProcess; pid: number }, url: string, logPath: string): Promise<void> {
	const deadline = Date.now() + 25_000;
	let lastError = 'not started';
	while (Date.now() < deadline) {
		if (server.child.exitCode !== null) {
			const tail = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8').slice(-4000) : '';
			throw new Error(`sentinel serve exited early (code ${server.child.exitCode}):\n${tail}`);
		}
		try {
			const response = await fetch(`${url}/api/v1/health`, {
				signal: AbortSignal.timeout(2000)
			});
			if (response.ok) {
				const body = (await response.json()) as {
					status?: string;
					schema_ready?: boolean;
					clickhouse?: string;
				};
				if (body.status === 'ok' && body.schema_ready === true && body.clickhouse === 'ok') {
					return;
				}
				lastError = JSON.stringify(body);
			} else {
				lastError = `HTTP ${response.status}`;
			}
		} catch (error) {
			lastError = error instanceof Error ? error.message : String(error);
		}
		await sleep(200);
	}
	const tail = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8').slice(-4000) : '';
	throw new Error(`sentinel serve did not become healthy (${url}): ${lastError}\n${tail}`);
}

function writeStateFile(stateFile: string, state: Partial<E2EState>): void {
	const stateDir = path.dirname(stateFile);
	if (isExpectedTempRunDir(stateDir)) privateDir(stateDir);
	else fs.mkdirSync(stateDir, { recursive: true });
	fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), {
		encoding: 'utf8',
		mode: 0o600
	});
	if (isInsideExpectedTempRunDir(stateFile)) fs.chmodSync(stateFile, 0o600);
}

async function removeRunDirWithRetries(runDir: string): Promise<void> {
	for (let attempt = 1; attempt <= 3; attempt += 1) {
		fs.rmSync(runDir, { recursive: true, force: true });
		if (!fs.existsSync(runDir)) return;
		await sleep(200 * attempt);
	}
	if (fs.existsSync(runDir)) {
		throw new Error(`could not remove temp directory ${runDir}`);
	}
}

export default async function globalSetup(): Promise<void> {
	const clickhouse = clickHouseFromEnv();
	const dbName =
		process.env.SENTINEL_E2E_DB ??
		`sentinel_p3_e2e_${crypto.randomBytes(4).toString('hex')}`;
	assertSafeTestDatabase(dbName);

	const runDir =
		process.env.SENTINEL_E2E_RUN_DIR ??
		fs.mkdtempSync(path.join(hostTempRoot(), 'sentinel-e2e-run-'));
	if (isExpectedTempRunDir(runDir)) privateDir(runDir);
	else fs.mkdirSync(runDir, { recursive: true });
	const stateFile = process.env.SENTINEL_E2E_STATE_FILE ?? path.join(runDir, 'state.json');
	process.env.SENTINEL_E2E_RUN_DIR = runDir;
	process.env.SENTINEL_E2E_STATE_FILE = stateFile;

	const binary = findBinary();
	const webRoot = path.join(webDir, 'build');
	if (!fs.existsSync(path.join(webRoot, 'index.html'))) {
		throw new Error(
			`${path.join(webRoot, 'index.html')} is missing; build the WebUI with \`pnpm -C web build\` first`
		);
	}

	const pids: number[] = [];

	writeStateFile(stateFile, { runDir, dbName, clickhouse, pids });

	try {
		log(`run directory: ${runDir}`);
		log(`ClickHouse database: ${dbName}`);

		await dropTestDatabase(clickhouse, dbName);
		await applyMigrations(
			clickhouse,
			dbName,
			path.join(repoRoot, 'crates', 'sentinel', 'migrations', 'clickhouse')
		);

		const authDir = path.join(runDir, 'auth');
		const openDir = path.join(runDir, 'open');
		const rulesDir = path.join(runDir, 'rules-isolated');
		makeServerDirs(authDir);
		makeServerDirs(openDir);
		makeServerDirs(rulesDir);
		const flowsDir = path.join(runDir, 'flows');
		fs.mkdirSync(flowsDir, { recursive: true });

		const alertTime = new Date(Date.now() - 5 * 60_000);
		const datePath = alertTime.toISOString().slice(0, 10).replaceAll('-', '/');
		const relativePcap = `${datePath}/${HIGH_ALERT.flowId}.pcap.zst`;
		const pcapPath = path.join(flowsDir, relativePcap);
		fs.mkdirSync(path.dirname(pcapPath), { recursive: true });
		fs.writeFileSync(pcapPath, Buffer.from(PCAP_CONTENT, 'utf8'));
		const pcapBytes = fs.readFileSync(pcapPath);
		const pcapSha256 = crypto.createHash('sha256').update(pcapBytes).digest('hex');

		const authPort = await freePort();
		const openPort = await freePort();
		const rulesPort = await freePort();
		const authConfig = writeConfig({
			dir: authDir,
			bindPort: authPort,
			webRoot,
			flowsDir,
			database: dbName,
			clickhouse,
			requireAuth: true
		});
		const openConfig = writeConfig({
			dir: openDir,
			bindPort: openPort,
			webRoot,
			flowsDir,
			database: dbName,
			clickhouse,
			requireAuth: false
		});
		const rulesConfig = writeConfig({
			dir: rulesDir,
			bindPort: rulesPort,
			webRoot,
			flowsDir,
			database: dbName,
			clickhouse,
			requireAuth: false
		});

		createUsers(binary, authConfig);
		createAssets(binary, authConfig);
		createAssets(binary, openConfig);

		const highTs = alertTime;
		const relatedTs = new Date(alertTime.getTime() + 10_000);
		const dnsTs = new Date(alertTime.getTime() + 60_000);
		const scanTs = new Date(alertTime.getTime() + 120_000);

		await insertAlert(clickhouse, dbName, {
			ts: highTs,
			alertId: HIGH_ALERT.alertId,
			flowId: HIGH_ALERT.flowId,
			signature: HIGH_ALERT.signature,
			signatureId: HIGH_ALERT.signatureId,
			eventType: HIGH_ALERT.eventType,
			severity: HIGH_ALERT.severity,
			srcIp: HIGH_ALERT.srcIp,
			srcPort: 40000,
			dstIp: HIGH_ALERT.dstIp,
			dstPort: HIGH_ALERT.dstPort,
			proto: 'TCP',
			appProto: 'http',
			category: 'Attempted Administrator Privilege Gain',
			action: 'blocked',
			dstAsset: HIGH_ALERT.dstAsset,
			assetGroup: HIGH_ALERT.assetGroup,
			criticality: 'critical',
			pcapRef: relativePcap,
			tags: ['e2e', 'exploit']
		});
		await insertAlert(clickhouse, dbName, {
			ts: relatedTs,
			alertId: RELATED_ALERT.alertId,
			flowId: RELATED_ALERT.flowId,
			signature: RELATED_ALERT.signature,
			signatureId: 9000002,
			eventType: RELATED_ALERT.eventType,
			severity: RELATED_ALERT.severity,
			srcIp: HIGH_ALERT.srcIp,
			srcPort: 40000,
			dstIp: HIGH_ALERT.dstIp,
			dstPort: HIGH_ALERT.dstPort,
			proto: 'TCP',
			appProto: 'http',
			category: 'Attempted Administrator Privilege Gain',
			action: 'blocked',
			dstAsset: HIGH_ALERT.dstAsset,
			assetGroup: HIGH_ALERT.assetGroup,
			criticality: 'critical',
			tags: ['e2e']
		});
		await insertAlert(clickhouse, dbName, {
			ts: dnsTs,
			alertId: DNS_ALERT.alertId,
			flowId: DNS_ALERT.flowId,
			signature: DNS_ALERT.signature,
			signatureId: DNS_ALERT.signatureId,
			eventType: DNS_ALERT.eventType,
			severity: DNS_ALERT.severity,
			srcIp: DNS_ALERT.srcIp,
			srcPort: 5353,
			dstIp: DNS_ALERT.dstIp,
			dstPort: DNS_ALERT.dstPort,
			proto: 'UDP',
			appProto: 'dns',
			category: 'Potential DNS Tunneling',
			dstAsset: DNS_ALERT.dstAsset,
			assetGroup: DNS_ALERT.assetGroup,
			criticality: 'high',
			tags: ['e2e', 'dns']
		});
		await insertAlert(clickhouse, dbName, {
			ts: scanTs,
			alertId: SCAN_ALERT.alertId,
			flowId: SCAN_ALERT.flowId,
			signature: SCAN_ALERT.signature,
			signatureId: SCAN_ALERT.signatureId,
			eventType: SCAN_ALERT.eventType,
			severity: SCAN_ALERT.severity,
			srcIp: SCAN_ALERT.srcIp,
			srcPort: 51000,
			dstIp: SCAN_ALERT.dstIp,
			dstPort: SCAN_ALERT.dstPort,
			proto: 'TCP',
			appProto: 'ssh',
			category: 'Detection of a Network Scan',
			tags: ['e2e', 'scan']
		});
		await insertFlow(clickhouse, dbName, {
			ts: highTs,
			alertId: HIGH_ALERT.alertId,
			flowId: HIGH_ALERT.flowId,
			signature: HIGH_ALERT.signature,
			signatureId: HIGH_ALERT.signatureId,
			eventType: HIGH_ALERT.eventType,
			severity: HIGH_ALERT.severity,
			srcIp: HIGH_ALERT.srcIp,
			srcPort: 40000,
			dstIp: HIGH_ALERT.dstIp,
			dstPort: HIGH_ALERT.dstPort,
			proto: 'TCP',
			appProto: 'http',
			category: 'flow',
			pcapRef: relativePcap
		});
		await insertPcapRow(clickhouse, dbName, {
			ts: highTs,
			flowId: HIGH_ALERT.flowId,
			signatureId: HIGH_ALERT.signatureId,
			filePath: pcapPath,
			size: pcapBytes.length,
			sha256: pcapSha256
		});
		// Deterministic host-compromise judgements for the seeded flow-backed
		// alerts; the background task also scans the same rows after startup.
		await insertCompromisedAlert(clickhouse, dbName, {
			ts: highTs,
			alertId: HIGH_ALERT.alertId,
			flowId: HIGH_ALERT.flowId,
			flowState: 'closed',
			srcAsset: HIGH_ALERT.srcAsset,
			dstAsset: HIGH_ALERT.dstAsset
		});
		await insertCompromisedAlert(clickhouse, dbName, {
			ts: relatedTs,
			alertId: RELATED_ALERT.alertId,
			flowId: RELATED_ALERT.flowId,
			flowState: 'closed',
			srcAsset: HIGH_ALERT.srcAsset,
			dstAsset: HIGH_ALERT.dstAsset
		});
		log(`seeded ClickHouse alerts, flow, PCAP (${pcapPath}) and compromised judgements`);

		const authLog = path.join(authDir, 'serve.log');
		const openLog = path.join(openDir, 'serve.log');
		const rulesLog = path.join(rulesDir, 'serve.log');
		const startedAuth = spawnServer(binary, authConfig, authLog);
		pids.push(startedAuth.pid);
		writeStateFile(stateFile, { runDir, dbName, clickhouse, pids });
		const startedOpen = spawnServer(binary, openConfig, openLog);
		pids.push(startedOpen.pid);
		writeStateFile(stateFile, { runDir, dbName, clickhouse, pids });
		const startedRules = spawnServer(binary, rulesConfig, rulesLog);
		pids.push(startedRules.pid);
		writeStateFile(stateFile, { runDir, dbName, clickhouse, pids });

		const authUrl = `http://127.0.0.1:${authPort}`;
		const openUrl = `http://127.0.0.1:${openPort}`;
		const rulesUrl = `http://127.0.0.1:${rulesPort}`;
		await Promise.all([
			waitForHealth(startedAuth, authUrl, authLog),
			waitForHealth(startedOpen, openUrl, openLog),
			waitForHealth(startedRules, rulesUrl, rulesLog)
		]);
		log(`servers ready: auth=${authUrl} open=${openUrl} rules=${rulesUrl}`);

		const authServer: ServerState = {
			url: authUrl,
			dir: authDir,
			configPath: authConfig,
			logPath: authLog,
			pid: startedAuth.pid
		};
		const openServer: ServerState = {
			url: openUrl,
			dir: openDir,
			configPath: openConfig,
			logPath: openLog,
			pid: startedOpen.pid
		};
		const rulesServer: ServerState = {
			url: rulesUrl,
			dir: rulesDir,
			configPath: rulesConfig,
			logPath: rulesLog,
			pid: startedRules.pid
		};
		const state: E2EState = {
			runDir,
			dbName,
			clickhouse,
			auth: authServer,
			open: openServer,
			rules: rulesServer,
			flowsDir,
			pcapPath,
			pcapSize: pcapBytes.length,
			pcapSha256,
			admin: ADMIN,
			viewer: VIEWER,
			analyst: ANALYST,
			seedAlertCount: 4,
			pids
		};
		writeStateFile(stateFile, state);
	} catch (error) {
		log(`setup failed: ${error instanceof Error ? error.message : String(error)}`);
		for (const pid of pids) {
			try {
				await stopProcess(pid);
			} catch (stopError) {
				log(`cleanup stop pid ${pid} failed: ${String(stopError)}`);
			}
		}
		try {
			await dropTestDatabase(clickhouse, dbName);
		} catch (dropError) {
			log(`cleanup drop database failed: ${String(dropError)}`);
		}
		if (isExpectedTempRunDir(runDir)) {
			try {
				await removeRunDirWithRetries(runDir);
			} catch (rmError) {
				log(`cleanup remove run directory failed: ${String(rmError)}`);
			}
		} else {
			log(`not removing non-temp run directory ${runDir}`);
		}
		throw error;
	}
}
