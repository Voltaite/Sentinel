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
	ruleDirection?: string;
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
		sqlString(alert.ruleDirection ?? 'to_server'),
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

export interface SeedCompromised {
	ts: Date;
	alertId: string;
	flowId: string;
	flowState?: string;
	srcAsset?: string;
	dstAsset?: string;
}

/** Insert one persisted host-compromise judgement row. */
export async function insertCompromisedAlert(
	clickhouse: ClickHouseSettings,
	database: string,
	hit: SeedCompromised
): Promise<void> {
	for (const [label, id] of [
		['alert_id', hit.alertId],
		['flow_id', hit.flowId]
	] as const) {
		if (!/^\d+$/.test(id)) throw new Error(`invalid ${label} ${JSON.stringify(id)}`);
	}
	const db = databaseIdentifier(database);
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.compromised_alerts ` +
			'(ts, sensor_id, alert_id, flow_id, flow_state, src_asset, dst_asset) VALUES (' +
			[
				`toDateTime64(${sqlString(chTimestamp(hit.ts))}, 6, 'UTC')`,
				sqlString('sensor-e2e'),
				hit.alertId,
				hit.flowId,
				sqlString(hit.flowState ?? 'closed'),
				sqlString(hit.srcAsset ?? ''),
				sqlString(hit.dstAsset ?? '')
			].join(', ') +
			')'
	);
}

/** Delete seeded host-compromise rows and wait until the mutation is visible to reads. */
export async function deleteCompromisedAlerts(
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
		`ALTER TABLE ${db}.compromised_alerts DELETE WHERE sensor_id = ${sqlString('sensor-e2e')} ` +
			`AND alert_id IN (${ids})`
	);
	const deadline = Date.now() + 10_000;
	let remaining = Number.NaN;
	while (Date.now() < deadline) {
		const body = await chExec(
			clickhouse,
			`SELECT count() FROM ${db}.compromised_alerts WHERE sensor_id = ${sqlString('sensor-e2e')} ` +
				`AND alert_id IN (${ids})`
		);
		remaining = Number(body.trim());
		if (remaining === 0) return;
		await new Promise((resolve) => setTimeout(resolve, 100));
	}
	throw new Error(
		`compromised alerts ${ids} still present after delete (count=${String(remaining)})`
	);
}

export interface SeedAlertResponse {
	ts: Date;
	alertId: string;
	flowId?: string;
	httpStatus?: number;
	contentType?: string;
	responseLength?: number;
	excerpt?: string;
	truncated?: boolean;
}

/** Insert one persisted flow response excerpt row for an alert. */
export async function insertAlertResponse(
	clickhouse: ClickHouseSettings,
	database: string,
	response: SeedAlertResponse
): Promise<void> {
	for (const [label, id] of [
		['alert_id', response.alertId],
		['flow_id', response.flowId ?? '0']
	] as const) {
		if (!/^\d+$/.test(id)) throw new Error(`invalid ${label} ${JSON.stringify(id)}`);
	}
	const db = databaseIdentifier(database);
	const columns = [
		'ts',
		'sensor_id',
		'alert_id',
		'flow_id',
		'http_status',
		'content_type',
		'response_length',
		'excerpt',
		'truncated'
	];
	const values = [
		`toDateTime64(${sqlString(chTimestamp(response.ts))}, 6, 'UTC')`,
		sqlString('sensor-e2e'),
		response.alertId,
		response.flowId ?? '0',
		String(response.httpStatus ?? 0),
		sqlString(response.contentType ?? ''),
		String(response.responseLength ?? 0),
		sqlString(response.excerpt ?? ''),
		response.truncated ? '1' : '0'
	];
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.alert_responses (${columns.join(', ')}) VALUES (${values.join(', ')})`
	);
}

/** Delete seeded response excerpt rows and wait until the mutation is visible to reads. */
export async function deleteAlertResponses(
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
		`ALTER TABLE ${db}.alert_responses DELETE WHERE sensor_id = ${sqlString('sensor-e2e')} ` +
			`AND alert_id IN (${ids})`
	);
	const deadline = Date.now() + 10_000;
	let remaining = Number.NaN;
	while (Date.now() < deadline) {
		const body = await chExec(
			clickhouse,
			`SELECT count() FROM ${db}.alert_responses WHERE sensor_id = ${sqlString('sensor-e2e')} ` +
				`AND alert_id IN (${ids})`
		);
		remaining = Number(body.trim());
		if (remaining === 0) return;
		await new Promise((resolve) => setTimeout(resolve, 100));
	}
	throw new Error(
		`alert responses ${ids} still present after delete (count=${String(remaining)})`
	);
}

export interface SeedDns {
	ts: Date;
	flowId?: string;
	srcIp: string;
	srcPort?: number;
	dstIp: string;
	dstPort?: number;
	proto?: string;
	query: string;
	answers?: string[];
	queryType?: string;
	rcode?: string;
}

/** Insert one DNS observation row (uses the suite's sensor id). */
export async function insertDns(
	clickhouse: ClickHouseSettings,
	database: string,
	entry: SeedDns
): Promise<void> {
	const db = databaseIdentifier(database);
	const columns = [
		'ts',
		'sensor_id',
		'flow_id',
		'community_id',
		'src_ip',
		'src_port',
		'dest_ip',
		'dest_port',
		'proto',
		'app_proto',
		'tx_id',
		'query',
		'query_type',
		'rcode',
		'answers',
		'authoritative',
		'rtt_ms',
		'pcap_ref',
		'raw'
	];
	const values = [
		`toDateTime64(${sqlString(chTimestamp(entry.ts))}, 6, 'UTC')`,
		sqlString('sensor-e2e'),
		entry.flowId ?? '0',
		sqlString('1:e2e'),
		ipv6(entry.srcIp),
		String(entry.srcPort ?? 53000),
		ipv6(entry.dstIp),
		String(entry.dstPort ?? 53),
		sqlString(entry.proto ?? 'UDP'),
		sqlString('dns'),
		'0',
		sqlString(entry.query),
		sqlString(entry.queryType ?? 'A'),
		sqlString(entry.rcode ?? 'NOERROR'),
		`[${(entry.answers ?? []).map(sqlString).join(', ')}]`,
		'0',
		'0',
		sqlString(''),
		sqlString('{}')
	];
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.dns (${columns.join(', ')}) VALUES (${values.join(', ')})`
	);
}

export interface SeedHttp {
	ts: Date;
	flowId?: string;
	srcIp: string;
	srcPort?: number;
	dstIp: string;
	dstPort?: number;
	proto?: string;
	hostname: string;
	uri: string;
	method?: string;
	status?: number;
	userAgent?: string;
}

/** Insert one HTTP observation row (uses the suite's sensor id). */
export async function insertHttp(
	clickhouse: ClickHouseSettings,
	database: string,
	entry: SeedHttp
): Promise<void> {
	const db = databaseIdentifier(database);
	const columns = [
		'ts',
		'sensor_id',
		'flow_id',
		'community_id',
		'src_ip',
		'src_port',
		'dest_ip',
		'dest_port',
		'proto',
		'app_proto',
		'hostname',
		'url',
		'uri',
		'method',
		'user_agent',
		'status',
		'referrer',
		'http_version',
		'request_body_len',
		'response_body_len',
		'pcap_ref',
		'raw'
	];
	const values = [
		`toDateTime64(${sqlString(chTimestamp(entry.ts))}, 6, 'UTC')`,
		sqlString('sensor-e2e'),
		entry.flowId ?? '0',
		sqlString('1:e2e'),
		ipv6(entry.srcIp),
		String(entry.srcPort ?? 54000),
		ipv6(entry.dstIp),
		String(entry.dstPort ?? 80),
		sqlString(entry.proto ?? 'TCP'),
		sqlString('http'),
		sqlString(entry.hostname),
		sqlString(`http://${entry.hostname}${entry.uri}`),
		sqlString(entry.uri),
		sqlString(entry.method ?? 'GET'),
		sqlString(entry.userAgent ?? 'sentinel-e2e'),
		String(entry.status ?? 200),
		sqlString(''),
		sqlString('HTTP/1.1'),
		'0',
		'0',
		sqlString(''),
		sqlString('{}')
	];
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.http (${columns.join(', ')}) VALUES (${values.join(', ')})`
	);
}

export interface SeedTls {
	ts: Date;
	flowId?: string;
	srcIp: string;
	srcPort?: number;
	dstIp: string;
	dstPort?: number;
	proto?: string;
	sni?: string;
	tlsVersion?: string;
	ja3?: string;
	ja3s?: string;
	ja4?: string;
	fingerprint?: string;
	subject?: string;
	issuer?: string;
	notBefore?: Date;
	notAfter?: Date;
	subjectAltNames?: string[];
}

/** Insert one TLS observation row (uses the suite's sensor id). */
export async function insertTls(
	clickhouse: ClickHouseSettings,
	database: string,
	entry: SeedTls
): Promise<void> {
	const db = databaseIdentifier(database);
	const notBefore = entry.notBefore ?? entry.ts;
	const notAfter = entry.notAfter ?? new Date(entry.ts.getTime() + 30 * 24 * 60 * 60 * 1000);
	const columns = [
		'ts',
		'sensor_id',
		'flow_id',
		'community_id',
		'src_ip',
		'src_port',
		'dest_ip',
		'dest_port',
		'proto',
		'app_proto',
		'sni',
		'tls_version',
		'ja3',
		'ja3s',
		'ja4',
		'fingerprint',
		'subject',
		'issuer',
		'not_before',
		'not_after',
		'subject_alt_names',
		'pcap_ref',
		'raw'
	];
	const values = [
		`toDateTime64(${sqlString(chTimestamp(entry.ts))}, 6, 'UTC')`,
		sqlString('sensor-e2e'),
		entry.flowId ?? '0',
		sqlString('1:e2e'),
		ipv6(entry.srcIp),
		String(entry.srcPort ?? 55000),
		ipv6(entry.dstIp),
		String(entry.dstPort ?? 443),
		sqlString(entry.proto ?? 'TCP'),
		sqlString('tls'),
		sqlString(entry.sni ?? ''),
		sqlString(entry.tlsVersion ?? 'TLSv1.3'),
		sqlString(entry.ja3 ?? ''),
		sqlString(entry.ja3s ?? ''),
		sqlString(entry.ja4 ?? ''),
		sqlString(entry.fingerprint ?? ''),
		sqlString(entry.subject ?? ''),
		sqlString(entry.issuer ?? ''),
		`toDateTime64(${sqlString(chTimestamp(notBefore))}, 6, 'UTC')`,
		`toDateTime64(${sqlString(chTimestamp(notAfter))}, 6, 'UTC')`,
		`[${(entry.subjectAltNames ?? []).map(sqlString).join(', ')}]`,
		sqlString(''),
		sqlString('{}')
	];
	await chExec(
		clickhouse,
		`INSERT INTO ${db}.tls (${columns.join(', ')}) VALUES (${values.join(', ')})`
	);
}

type EventTable = 'dns' | 'http' | 'tls' | 'flows';

/** Delete rows matching a SQL predicate and wait until the mutation is visible. */
async function deleteEventRows(
	clickhouse: ClickHouseSettings,
	database: string,
	table: EventTable,
	predicate: string
): Promise<void> {
	const db = databaseIdentifier(database);
	const where = `sensor_id = ${sqlString('sensor-e2e')} AND (${predicate})`;
	await chExec(clickhouse, `ALTER TABLE ${db}.${table} DELETE WHERE ${where}`);
	const deadline = Date.now() + 10_000;
	let remaining = Number.NaN;
	while (Date.now() < deadline) {
		const body = await chExec(
			clickhouse,
			`SELECT count() FROM ${db}.${table} WHERE ${where}`
		);
		remaining = Number(body.trim());
		if (remaining === 0) return;
		await new Promise((resolve) => setTimeout(resolve, 100));
	}
	throw new Error(`${table} rows still present after delete (count=${String(remaining)})`);
}

export async function deleteDnsByQuery(
	clickhouse: ClickHouseSettings,
	database: string,
	query: string
): Promise<void> {
	await deleteEventRows(clickhouse, database, 'dns', `query = ${sqlString(query)}`);
}

export async function deleteHttpByHostname(
	clickhouse: ClickHouseSettings,
	database: string,
	hostname: string
): Promise<void> {
	await deleteEventRows(clickhouse, database, 'http', `hostname = ${sqlString(hostname)}`);
}

export async function deleteTlsBySni(
	clickhouse: ClickHouseSettings,
	database: string,
	sni: string
): Promise<void> {
	await deleteEventRows(clickhouse, database, 'tls', `sni = ${sqlString(sni)}`);
}

export async function deleteFlowsByFlowIds(
	clickhouse: ClickHouseSettings,
	database: string,
	flowIds: string[]
): Promise<void> {
	if (flowIds.length === 0) return;
	for (const id of flowIds) {
		if (!/^\d+$/.test(id)) throw new Error(`invalid flow_id ${JSON.stringify(id)}`);
	}
	await deleteEventRows(clickhouse, database, 'flows', `flow_id IN (${flowIds.join(', ')})`);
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
