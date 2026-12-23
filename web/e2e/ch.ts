import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import type { ClickHouseSettings } from './types';

export const TEST_DATABASE_PATTERN = /^sentinel_p3_e2e_[0-9a-f]{8}$/;

export function isSafeTestDatabase(database: string): boolean {
	return TEST_DATABASE_PATTERN.test(database);
}

/** Reject any database name that is not one of this suite's unique test databases. */
export function assertSafeTestDatabase(database: string): void {
	if (!isSafeTestDatabase(database)) {
		throw new Error(
			`refusing unsafe E2E ClickHouse database name ${JSON.stringify(database)}; ` +
				`expected ${TEST_DATABASE_PATTERN}`
		);
	}
}

function databaseIdentifier(database: string): string {
	assertSafeTestDatabase(database);
	return `\`${database}\``;
}

export function sqlString(value: string): string {
	return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

export function chTimestamp(date: Date): string {
	const iso = date.toISOString();
	return `${iso.replace('T', ' ').replace('Z', '')}000`;
}

async function request(
	clickhouse: ClickHouseSettings,
	sql: string,
	database?: string
): Promise<string> {
	if (database !== undefined) assertSafeTestDatabase(database);
	const url = new URL(clickhouse.url);
	url.searchParams.set('user', clickhouse.user);
	if (clickhouse.password) url.searchParams.set('password', clickhouse.password);
	if (database) url.searchParams.set('database', database);
	const response = await fetch(url, {
		method: 'POST',
		headers: { 'content-type': 'text/plain; charset=utf-8' },
		body: sql
	});
	const body = await response.text();
	if (!response.ok) {
		throw new Error(`ClickHouse HTTP ${response.status} for SQL: ${sql.slice(0, 200)}: ${body}`);
	}
	return body;
}

export async function chExec(
	clickhouse: ClickHouseSettings,
	sql: string,
	database?: string
): Promise<string> {
	return request(clickhouse, sql, database);
}

export async function dropTestDatabase(
	clickhouse: ClickHouseSettings,
	database: string
): Promise<void> {
	await chExec(clickhouse, `DROP DATABASE IF EXISTS ${databaseIdentifier(database)}`);
}

function hasExecutableSql(statement: string): boolean {
	return statement
		.split('\n')
		.some((line) => {
			const trimmed = line.trimStart();
			return trimmed.length > 0 && !trimmed.startsWith('--');
		});
}

/** Apply the checked-in ClickHouse migrations the same way the Rust runner does. */
export async function applyMigrations(
	clickhouse: ClickHouseSettings,
	database: string,
	migrationsDir: string
): Promise<void> {
	const db = databaseIdentifier(database);
	const files = fs
		.readdirSync(migrationsDir)
		.filter((name) => name.endsWith('.sql'))
		.sort();
	for (const file of files) {
		const raw = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
		const statements = raw
			.split(';')
			.map((statement) => statement.trim())
			.filter(hasExecutableSql)
			.map((statement) => statement.replaceAll('{{database}}', db));
		for (const statement of statements) {
			await chExec(clickhouse, statement);
		}
	}
	await chExec(
		clickhouse,
		`CREATE TABLE IF NOT EXISTS ${db}.schema_migrations ` +
			`(version String, applied_at DateTime DEFAULT now(), checksum String) ` +
			'ENGINE = ReplacingMergeTree(applied_at) ORDER BY version'
	);
	for (const file of files) {
		const raw = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
		const checksum = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
		await chExec(
			clickhouse,
			`INSERT INTO ${db}.schema_migrations (version, checksum) VALUES ` +
				`(${sqlString(file)}, ${sqlString(checksum)})`
		);
	}
}

export interface SeedAlert {
	ts: Date;
	alertId: string;
	flowId: string;
	signature: string;
	signatureId: number;
	eventType: string;
	severity: number;
	srcIp: string;
	srcPort: number;
	dstIp: string;
	dstPort: number;
	proto: string;
	appProto: string;
	category: string;
	ruleSource?: string;
	raw?: string;
	action?: string;
	dstAsset?: string;
	assetGroup?: string;
	criticality?: string;
	pcapRef?: string;
	tags?: string[];
	srcCountry?: string;
	dstCountry?: string;
}

function ipv6(ip: string): string {
	return `toIPv6(${sqlString(`::ffff:${ip}`)})`;
}

/** Insert one alert row through a direct ClickHouse INSERT (keeps full u64 precision). */
export async function insertAlert(
	clickhouse: ClickHouseSettings,
	database: string,
	alert: SeedAlert
): Promise<void> {
	const db = databaseIdentifier(database);
	const columns = [
		'ts',
		'sensor_id',
		'alert_id',
		'flow_id',
		'community_id',
		'src_ip',
		'src_port',
		'dest_ip',
		'dest_port',
		'proto',
		'app_proto',
		'signature_id',
		'signature',
		'category',
		'severity',
		'action',
		'event_type',
		'rule_source',
		'rule_direction',
		'tags',
		'cve',
		'src_asset',
		'dst_asset',
		'asset_group',
		'criticality',
		'pcap_ref',
		'raw',
		'src_country',
		'dst_country'
	];
	const values = [
		`toDateTime64(${sqlString(chTimestamp(alert.ts))}, 6, 'UTC')`,
		sqlString('sensor-e2e'),
		alert.alertId,
		alert.flowId,
		sqlString('1:e2e'),
		ipv6(alert.srcIp),
		String(alert.srcPort),
		ipv6(alert.dstIp),
		String(alert.dstPort),
		sqlString(alert.proto),
		sqlString(alert.appProto),
		String(alert.signatureId),
		sqlString(alert.signature),
		sqlString(alert.category),
		String(alert.severity),
		sqlString(alert.action ?? 'allowed'),
		sqlString(alert.eventType),
		sqlString(alert.ruleSource ?? 'e2e/rules'),
		sqlString('to_server'),
		`[${(alert.tags ?? ['e2e']).map(sqlString).join(', ')}]`,
		`[${sqlString('CVE-2026-0001')}]`,
		sqlString(''),
		sqlString(alert.dstAsset ?? ''),
		sqlString(alert.assetGroup ?? ''),
		sqlString(alert.criticality ?? ''),
		sqlString(alert.pcapRef ?? ''),
		sqlString(alert.raw ?? '{}'),
		sqlString(alert.srcCountry ?? ''),
		sqlString(alert.dstCountry ?? '')
	];
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.alerts (${columns.join(', ')}) VALUES (${values.join(', ')})`
	);
}

/** Delete specific seeded alert rows and wait until the mutation is visible to reads. */
export async function deleteAlerts(
	clickhouse: ClickHouseSettings,
	database: string,
	alertIds: string[]
): Promise<void> {
	if (alertIds.length === 0) return;
	for (const id of alertIds) {
		if (!/^\d+$/.test(id)) throw new Error(`invalid alert_id ${JSON.stringify(id)}`);
	}
	const db = databaseIdentifier(database);
	const ids = alertIds.join(', ');
	await chExec(
		clickhouse,
		`ALTER TABLE ${db}.alerts DELETE WHERE sensor_id = ${sqlString('sensor-e2e')} ` +
			`AND alert_id IN (${ids})`
	);
	const deadline = Date.now() + 10_000;
	let remaining = Number.NaN;
	while (Date.now() < deadline) {
		const body = await chExec(
			clickhouse,
			`SELECT count() FROM ${db}.alerts WHERE sensor_id = ${sqlString('sensor-e2e')} ` +
				`AND alert_id IN (${ids})`
		);
		remaining = Number(body.trim());
		if (remaining === 0) return;
		await new Promise((resolve) => setTimeout(resolve, 100));
	}
	throw new Error(`alerts ${ids} still present after delete (count=${String(remaining)})`);
}

export async function insertFlow(
	clickhouse: ClickHouseSettings,
	database: string,
	alert: SeedAlert
): Promise<void> {
	const db = databaseIdentifier(database);
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.flows (ts, sensor_id, flow_id, community_id, src_ip, src_port, ` +
			'dest_ip, dest_port, proto, app_proto, flow_state, bytes_toserver, bytes_toclient, ' +
			'packets_toserver, packets_toclient, flow_start, flow_end, pcap_ref, raw) VALUES (' +
			[
				`toDateTime64(${sqlString(chTimestamp(alert.ts))}, 6, 'UTC')`,
				sqlString('sensor-e2e'),
				alert.flowId,
				sqlString('1:e2e'),
				ipv6(alert.srcIp),
				String(alert.srcPort),
				ipv6(alert.dstIp),
				String(alert.dstPort),
				sqlString(alert.proto),
				sqlString(alert.appProto),
				sqlString('closed'),
				'1200',
				'3400',
				'8',
				'12',
				`toDateTime64(${sqlString(chTimestamp(alert.ts))}, 6, 'UTC')`,
				`toDateTime64(${sqlString(chTimestamp(alert.ts))}, 6, 'UTC')`,
				sqlString(alert.pcapRef ?? ''),
				sqlString('{}')
			].join(', ') +
			')'
	);
}

export async function insertPcapRow(
	clickhouse: ClickHouseSettings,
	database: string,
	options: {
		ts: Date;
		flowId: string;
		signatureId: number;
		filePath: string;
		size: number;
		sha256: string;
	}
): Promise<void> {
	const db = databaseIdentifier(database);
	const ts = `toDateTime64(${sqlString(chTimestamp(options.ts))}, 6, 'UTC')`;
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.pcap (ts, sensor_id, flow_id, signature_id, path, size, ` +
			'sha256, first_pkt_ts, last_pkt_ts, packets, truncated) VALUES (' +
			[
				ts,
				sqlString('sensor-e2e'),
				options.flowId,
				String(options.signatureId),
				sqlString(options.filePath),
				String(options.size),
				sqlString(options.sha256),
				ts,
				ts,
				'3',
				'0'
			].join(', ') +
			')'
	);
}
