export interface ClickHouseSettings {
	url: string;
	user: string;
	password: string;
}

export interface ServerState {
	url: string;
	dir: string;
	configPath: string;
	logPath: string;
	pid: number;
}

export interface E2EState {
	runDir: string;
	dbName: string;
	clickhouse: ClickHouseSettings;
	auth: ServerState;
	open: ServerState;
	/** Isolated open-mode server for the rules Auth-Key spec (no shared settings state). */
	rules: ServerState;
	flowsDir: string;
	pcapPath: string;
	pcapSize: number;
	pcapSha256: string;
	admin: { username: string; password: string };
	viewer: { username: string; password: string };
	analyst: { username: string; password: string };
	seedAlertCount: number;
	pids: number[];
}

export function clickHouseFromEnv(): ClickHouseSettings {
	return {
		url: process.env.SENTINEL_TEST_CLICKHOUSE_URL ?? 'http://127.0.0.1:8123',
		user: process.env.SENTINEL_TEST_CLICKHOUSE_USER ?? 'default',
		password: process.env.SENTINEL_TEST_CLICKHOUSE_PASSWORD ?? ''
	};
}
