import {
	ApiError,
	describeApiError,
	type Me,
	type SettingsPatch,
	type SettingsRuleSource,
	type SettingsSummary
} from '../api/client';
import { translateNtpControlError } from '../ntp/ntp';
import { configKeyLabel, UNKNOWN_CONFIG_KEY_LABEL } from './labels';

export const SECRET_MASK = '***';
/** Backend import limits (`MAX_IMPORT_CONFIG_BYTES` / `MAX_SECRET_ACTIONS`). */
export const MAX_IMPORT_CONFIG_BYTES = 256 * 1024;
export const MAX_IMPORT_SECRET_ENTRIES = 128;
const utf8Encoder = new TextEncoder();

/** UTF-8 byte length, matching Rust's `String::len()` checks. */
export function utf8ByteLength(text: string): number {
	return utf8Encoder.encode(text).length;
}

/** True unless every character is visible ASCII (`0x20..=0x7e`, matching `HeaderValue::from_str`). */
function hasNonVisibleAscii(text: string): boolean {
	for (const char of text) {
		const code = char.codePointAt(0) ?? 0;
		if (code < 0x20 || code > 0x7e) return true;
	}
	return false;
}
export type PasswordMode = 'keep' | 'set' | 'clear';

export type SettingsGroupId =
	| 'capture'
	| 'pcap'
	| 'storage'
	| 'syslog'
	| 'geoip'
	| 'behavior'
	| 'anomaly'
	| 'ai'
	| 'rules'
	| 'auth';

export interface SettingsGroupDef {
	id: SettingsGroupId;
	label: string;
	description: string;
}

export const SETTINGS_GROUPS: SettingsGroupDef[] = [
	{ id: 'capture', label: '采集与传感器', description: '传感器标识、采集网卡与事件接收管线参数' },
	{ id: 'pcap', label: '抓包提取', description: '抓包模式、输出目录、容量预算与时间窗口' },
	{ id: 'storage', label: '数据存储', description: '写入地址、凭据、超时与缓存预算' },
	{ id: 'syslog', label: 'syslog 外发', description: '收集端、TLS、队列与重试策略' },
	{ id: 'geoip', label: '地理位置数据补充', description: '地理位置数据开关、目录与过期预警' },
	{
		id: 'behavior',
		label: '行为检测',
		description: '周期行为分析总开关、检测模型阈值与告警冷却'
	},
	{
		id: 'anomaly',
		label: '协议异常',
		description: '协议异常告警开关、分层收录、忽略事件与告警去重限流'
	},
	{
		id: 'ai',
		label: 'AI 研判',
		description: '告警详情 AI 研判的模型服务与调用参数；调用会按模型服务计费'
	},
	{ id: 'rules', label: '规则调度', description: '每日规则更新与规则版本目录' },
	{ id: 'auth', label: '认证与安全', description: '认证开关与凭据有效期' }
];

export type FieldKind =
	| 'text'
	| 'path'
	| 'optionalPath'
	| 'number'
	| 'float'
	| 'boolean'
	| 'select'
	| 'uids'
	| 'list';

export interface SelectOption {
	value: string;
	label: string;
}

export interface SettingsFieldDef {
	key: string;
	configKey: string;
	label: string;
	group: SettingsGroupId;
	kind: FieldKind;
	options?: SelectOption[];
	help?: string;
	placeholder?: string;
	min?: number;
	max?: number;
	step?: number;
	/** Text fields that may be left blank (for example optional model endpoints). */
	allowEmpty?: boolean;
}

export const CAPTURE_MODE_OPTIONS: SelectOption[] = [
	{ value: 'auto', label: '自动（auto）' },
	{ value: 'af-xdp', label: 'AF_XDP（af-xdp）' },
	{ value: 'af-packet', label: 'AF_PACKET（af-packet）' }
];

export const PCAP_MODE_OPTIONS: SelectOption[] = [
	{ value: 'alerts', label: '仅告警触发（alerts）' },
	{ value: 'all', label: '全流量缓存（all）' },
	{ value: 'off', label: '关闭（off）' }
];

export const SYSLOG_PROTOCOL_OPTIONS: SelectOption[] = [
	{ value: 'tls', label: 'TLS（tls）' },
	{ value: 'tcp', label: 'TCP（tcp）' },
	{ value: 'udp', label: 'UDP（udp）' }
];

export const SYSLOG_FACILITY_OPTIONS: SelectOption[] = [
	{ value: 'kern', label: '内核（kern）' },
	{ value: 'user', label: '用户（user）' },
	{ value: 'mail', label: '邮件（mail）' },
	{ value: 'daemon', label: '守护进程（daemon）' },
	{ value: 'auth', label: '认证（auth）' },
	{ value: 'syslog', label: '系统日志（syslog）' },
	{ value: 'lpr', label: '打印（lpr）' },
	{ value: 'news', label: '新闻（news）' },
	{ value: 'uucp', label: 'UUCP（uucp）' },
	{ value: 'cron', label: '定时任务（cron）' },
	{ value: 'authpriv', label: '认证私有（authpriv）' },
	{ value: 'ftp', label: 'FTP（ftp）' },
	{ value: 'local0', label: '本地 0（local0）' },
	{ value: 'local1', label: '本地 1（local1）' },
	{ value: 'local2', label: '本地 2（local2）' },
	{ value: 'local3', label: '本地 3（local3）' },
	{ value: 'local4', label: '本地 4（local4）' },
	{ value: 'local5', label: '本地 5（local5）' },
	{ value: 'local6', label: '本地 6（local6）' },
	{ value: 'local7', label: '本地 7（local7）' }
];

export const SETTINGS_FIELDS = [
	// --- capture / ingest ---
	{
		key: 'sensor_id',
		configKey: 'sensor.id',
		label: '传感器 ID',
		group: 'capture',
		kind: 'text',
		placeholder: '例如 sensor-1',
		help: '写入数据存储的传感器编号；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'capture_interface',
		configKey: 'capture.interface',
		label: '采集网卡',
		group: 'capture',
		kind: 'text',
		placeholder: '例如 eth0',
		help: '空值会被拒绝；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'capture_mode',
		configKey: 'capture.mode',
		label: '采集模式',
		group: 'capture',
		kind: 'select',
		options: CAPTURE_MODE_OPTIONS,
		help: '自动模式按配置自动选择采集方式。'
	},
	{
		key: 'capture_threads',
		configKey: 'capture.threads',
		label: '采集线程数',
		group: 'capture',
		kind: 'number',
		min: 1,
		max: 1024
	},
	{
		key: 'capture_promisc',
		configKey: 'capture.promisc',
		label: '混杂模式（promisc）',
		group: 'capture',
		kind: 'boolean'
	},
	{
		key: 'capture_ring_dir',
		configKey: 'capture.ring_dir',
		label: '采集缓存目录',
		group: 'capture',
		kind: 'path',
		placeholder: '例如缓存目录路径'
	},
	{
		key: 'ingest_queue_capacity',
		configKey: 'ingest.queue_capacity',
		label: '事件队列容量（行）',
		group: 'capture',
		kind: 'number',
		min: 1,
		max: 10_000_000
	},
	{
		key: 'ingest_eve_max_line_bytes',
		configKey: 'ingest.eve_max_line_bytes',
		label: '事件单行上限（字节）',
		group: 'capture',
		kind: 'number',
		min: 1,
		max: 268_435_456
	},
	{
		key: 'ingest_accept_uids',
		configKey: 'ingest.accept_uids',
		label: '允许连接的 UID 列表',
		group: 'capture',
		kind: 'uids',
		placeholder: '留空表示不限制；多个 UID 用逗号或空格分隔',
		help: '留空表示不限制连接方 UID；多个 UID 用逗号或空格分隔。'
	},

	// --- pcap ---
	{
		key: 'pcap_mode',
		configKey: 'pcap.mode',
		label: '抓包模式',
		group: 'pcap',
		kind: 'select',
		options: PCAP_MODE_OPTIONS,
		help: '仅告警触发：只保存告警触发的流；全流量：写入全流量缓存并按保留策略清理；关闭：停止缓存与提取。'
	},
	{
		key: 'pcap_flows_dir',
		configKey: 'pcap.flows_dir',
		label: '抓包输出目录',
		group: 'pcap',
		kind: 'path'
	},
	{
		key: 'pcap_ring_dir',
		configKey: 'pcap.ring_dir',
		label: '抓包缓存目录（可选覆盖）',
		group: 'pcap',
		kind: 'optionalPath',
		placeholder: '留空表示复用采集缓存目录',
		help: '留空会清除该覆盖项，与采集共用缓存目录。'
	},
	{
		key: 'pcap_retention_days',
		configKey: 'pcap.retention_days',
		label: '保留天数',
		group: 'pcap',
		kind: 'number',
		min: 1,
		max: 36_500
	},
	{
		key: 'pcap_max_bytes',
		configKey: 'pcap.max_bytes',
		label: '总容量预算（字节）',
		group: 'pcap',
		kind: 'number',
		min: 1
	},
	{
		key: 'pcap_per_flow_max_bytes',
		configKey: 'pcap.per_flow_max_bytes',
		label: '单流上限（字节）',
		group: 'pcap',
		kind: 'number',
		min: 1,
		help: '必须大于 0 且不超过总容量预算。'
	},
	{
		key: 'pcap_disk_high_watermark',
		configKey: 'pcap.disk_high_watermark',
		label: '磁盘高水位阈值（0–1）',
		group: 'pcap',
		kind: 'float',
		step: 0.01,
		placeholder: '例如 0.9',
		help: '磁盘占用比例达到该值时停止提取，取值范围 (0, 1]。'
	},
	{
		key: 'pcap_extract_before_sec',
		configKey: 'pcap.extract_before_sec',
		label: '触发前保留秒数',
		group: 'pcap',
		kind: 'number',
		min: 0,
		max: 86_400
	},
	{
		key: 'pcap_extract_after_sec',
		configKey: 'pcap.extract_after_sec',
		label: '触发后保留秒数',
		group: 'pcap',
		kind: 'number',
		min: 0,
		max: 86_400
	},
	{
		key: 'pcap_ring_file_bytes',
		configKey: 'pcap.ring_file_bytes',
		label: '缓存单文件上限（字节）',
		group: 'pcap',
		kind: 'number',
		min: 4_194_304,
		help: '最小 4 MiB（4194304 字节）；单文件上限 × 每采集线程文件数不能超过缓存总容量预算。'
	},
	{
		key: 'pcap_ring_max_files',
		configKey: 'pcap.ring_max_files',
		label: '缓存每采集线程文件数',
		group: 'pcap',
		kind: 'number',
		min: 1,
		help: '修改后需重启 Sentinel 服务并重新生成检测引擎配置。'
	},
	{
		key: 'pcap_ring_budget_bytes',
		configKey: 'pcap.ring_budget_bytes',
		label: '缓存总容量预算（字节）',
		group: 'pcap',
		kind: 'number',
		min: 1,
		help: '全流量模式下留存清理的缓存预算，必须至少为单文件上限 × 文件数。'
	},

	// --- storage.clickhouse ---
	{
		key: 'storage_clickhouse_url',
		configKey: 'storage.clickhouse.url',
		label: '数据存储地址',
		group: 'storage',
		kind: 'text',
		placeholder: 'http://127.0.0.1:8123',
		help: '必须以 http:// 或 https:// 开头，且不能内嵌账号密码。'
	},
	{
		key: 'storage_database',
		configKey: 'storage.clickhouse.database',
		label: '数据库名',
		group: 'storage',
		kind: 'text',
		placeholder: 'sentinel',
		help: '只能包含字母、数字和下划线。'
	},
	{
		key: 'storage_clickhouse_user',
		configKey: 'storage.clickhouse.user',
		label: '用户名',
		group: 'storage',
		kind: 'text',
		placeholder: 'default'
	},
	{
		key: 'storage_operation_timeout_ms',
		configKey: 'storage.clickhouse.operation_timeout_ms',
		label: '操作超时（毫秒）',
		group: 'storage',
		kind: 'number',
		min: 1
	},
	{
		key: 'storage_clickhouse_flush_interval_ms',
		configKey: 'storage.clickhouse.flush_interval_ms',
		label: '写入刷新间隔（毫秒）',
		group: 'storage',
		kind: 'number',
		min: 1
	},
	{
		key: 'storage_clickhouse_flush_max_rows',
		configKey: 'storage.clickhouse.flush_max_rows',
		label: '批量刷新行数',
		group: 'storage',
		kind: 'number',
		min: 1
	},
	{
		key: 'storage_clickhouse_spool_max_bytes',
		configKey: 'storage.clickhouse.spool_max_bytes',
		label: '缓存字节上限',
		group: 'storage',
		kind: 'number',
		min: 1
	},
	{
		key: 'storage_clickhouse_spool_max_files',
		configKey: 'storage.clickhouse.spool_max_files',
		label: '缓存文件上限',
		group: 'storage',
		kind: 'number',
		min: 1
	},
	{
		key: 'storage_clickhouse_spool_dir',
		configKey: 'storage.clickhouse.spool_dir',
		label: '缓存目录',
		group: 'storage',
		kind: 'path'
	},

	// --- syslog ---
	{
		key: 'syslog_enabled',
		configKey: 'syslog.enabled',
		label: '启用 syslog 外发',
		group: 'syslog',
		kind: 'boolean',
		help: '修改后热生效；syslog 关闭时无法发送测试消息。'
	},
	{
		key: 'syslog_host',
		configKey: 'syslog.host',
		label: '收集端主机',
		group: 'syslog',
		kind: 'text',
		placeholder: '例如 siem.internal'
	},
	{
		key: 'syslog_port',
		configKey: 'syslog.port',
		label: '收集端端口',
		group: 'syslog',
		kind: 'number',
		min: 1,
		max: 65_535
	},
	{
		key: 'syslog_protocol',
		configKey: 'syslog.protocol',
		label: '传输协议',
		group: 'syslog',
		kind: 'select',
		options: SYSLOG_PROTOCOL_OPTIONS
	},
	{
		key: 'syslog_facility',
		configKey: 'syslog.facility',
		label: 'Facility',
		group: 'syslog',
		kind: 'select',
		options: SYSLOG_FACILITY_OPTIONS
	},
	{
		key: 'syslog_tls_ca',
		configKey: 'syslog.tls_ca',
		label: 'CA 证书路径（可选）',
		group: 'syslog',
		kind: 'optionalPath',
		placeholder: '留空使用系统内置受信任根证书',
		help: '留空会清除该配置；私有 CA 必须显式指定。'
	},
	{
		key: 'syslog_tls_cert',
		configKey: 'syslog.tls_cert',
		label: '客户端证书路径（可选）',
		group: 'syslog',
		kind: 'optionalPath',
		help: '留空会清除；证书与私钥需同时设置或同时省略。'
	},
	{
		key: 'syslog_tls_key',
		configKey: 'syslog.tls_key',
		label: '客户端私钥路径（可选）',
		group: 'syslog',
		kind: 'optionalPath',
		help: '留空会清除；证书与私钥需同时设置或同时省略。'
	},
	{
		key: 'syslog_queue_capacity',
		configKey: 'syslog.queue_capacity',
		label: '队列容量',
		group: 'syslog',
		kind: 'number',
		min: 1,
		max: 1_000_000
	},
	{
		key: 'syslog_timeout_ms',
		configKey: 'syslog.timeout_ms',
		label: '发送超时（毫秒）',
		group: 'syslog',
		kind: 'number',
		min: 1,
		max: 300_000
	},
	{
		key: 'syslog_alert_url_template',
		configKey: 'syslog.alert_url_template',
		label: '详情 URL 模板',
		group: 'syslog',
		kind: 'text',
		placeholder: 'http://sentinel.local/alerts?alert_id={alert_id}',
		help: '支持 {alert_id} 占位符。'
	},
	{
		key: 'syslog_send_test_on_start',
		configKey: 'syslog.send_test_on_start',
		label: '启动时发送测试消息',
		group: 'syslog',
		kind: 'boolean',
		help: '仅用于部署验证，生产通常关闭。'
	},
	{
		key: 'syslog_retry_attempts',
		configKey: 'syslog.retry_attempts',
		label: '重试次数',
		group: 'syslog',
		kind: 'number',
		min: 1,
		max: 64
	},
	{
		key: 'syslog_retry_backoff_ms',
		configKey: 'syslog.retry_backoff_ms',
		label: '重试退避（毫秒）',
		group: 'syslog',
		kind: 'number',
		min: 1,
		max: 300_000
	},

	// --- geoip ---
	{
		key: 'geoip_enabled',
		configKey: 'geoip.enabled',
		label: '启用地理位置数据补充',
		group: 'geoip',
		kind: 'boolean'
	},
	{
		key: 'geoip_dir',
		configKey: 'geoip.dir',
		label: '地理位置库目录',
		group: 'geoip',
		kind: 'path'
	},
	{
		key: 'geoip_warning_days',
		configKey: 'geoip.warning_days',
		label: '过期预警天数',
		group: 'geoip',
		kind: 'number',
		min: 1
	},

	// --- behavior ---
	{
		key: 'behavior_enabled',
		configKey: 'behavior.enabled',
		label: '启用行为检测',
		group: 'behavior',
		kind: 'boolean',
		help: '总体开关，默认关闭；修改后需重启 Sentinel 服务，启用后会按周期分析事件。'
	},
	{
		key: 'behavior_interval_secs',
		configKey: 'behavior.interval_secs',
		label: '行为分析周期（秒）',
		group: 'behavior',
		kind: 'number',
		min: 30,
		max: 3600,
		help: '每隔该周期执行一次行为分析；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_lookback_secs',
		configKey: 'behavior.lookback_secs',
		label: '行为分析回溯窗口（秒）',
		group: 'behavior',
		kind: 'number',
		min: 300,
		max: 86_400,
		help: '每次分析统计最近这段时间内的事件；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_cooldown_secs',
		configKey: 'behavior.cooldown_secs',
		label: '行为告警冷却时间（秒）',
		group: 'behavior',
		kind: 'number',
		min: 60,
		max: 604_800,
		help: '同一行为模型在冷却时间内不重复告警；scan 模型实际冷却取 max(cooldown_secs, 86400)；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_query_timeout_ms',
		configKey: 'behavior.query_timeout_ms',
		label: '行为分析查询超时（毫秒）',
		group: 'behavior',
		kind: 'number',
		min: 1000,
		max: 60_000,
		help: '单次行为分析查询的超时时间；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_max_alerts_per_run',
		configKey: 'behavior.max_alerts_per_run',
		label: '单次分析最多告警数',
		group: 'behavior',
		kind: 'number',
		min: 1,
		max: 200,
		help: '每次分析最多产生的行为告警数量；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_beacon_enabled',
		configKey: 'behavior.beacon_enabled',
		label: '启用周期信标检测',
		group: 'behavior',
		kind: 'boolean',
		help: '周期信标模型开关；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_beacon_min_connections',
		configKey: 'behavior.beacon_min_connections',
		label: '信标检测最少连接数',
		group: 'behavior',
		kind: 'number',
		min: 4,
		max: 1000,
		help: '窗口内至少出现多少次连接才判定为周期信标；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_beacon_max_jitter',
		configKey: 'behavior.beacon_max_jitter',
		label: '信标检测最大抖动比例',
		group: 'behavior',
		kind: 'float',
		min: 0.01,
		max: 1,
		step: 0.01,
		help: '允许的连接间隔抖动比例上限，取值范围 0.01 到 1；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_dns_tunnel_enabled',
		configKey: 'behavior.dns_tunnel_enabled',
		label: '启用 DNS 隧道检测',
		group: 'behavior',
		kind: 'boolean',
		help: 'DNS 隧道模型开关；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_dns_tunnel_min_queries',
		configKey: 'behavior.dns_tunnel_min_queries',
		label: 'DNS 隧道检测最少查询数',
		group: 'behavior',
		kind: 'number',
		min: 5,
		max: 10_000,
		help: '窗口内至少出现多少次查询才判定为 DNS 隧道；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_dns_tunnel_min_entropy',
		configKey: 'behavior.dns_tunnel_min_entropy',
		label: 'DNS 隧道检测最小熵值',
		group: 'behavior',
		kind: 'float',
		min: 0,
		max: 8,
		step: 0.1,
		help: '子域名平均信息熵下限，取值范围 0 到 8；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_mining_enabled',
		configKey: 'behavior.mining_enabled',
		label: '启用疑似挖矿检测',
		group: 'behavior',
		kind: 'boolean',
		help: '疑似挖矿模型开关；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_mining_min_connections',
		configKey: 'behavior.mining_min_connections',
		label: '挖矿检测最少连接数',
		group: 'behavior',
		kind: 'number',
		min: 2,
		max: 1000,
		help: '窗口内至少出现多少次连接才判定为疑似挖矿；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_discovery_scan_enabled',
		configKey: 'behavior.discovery_scan_enabled',
		label: '启用内网发现与端口扫描检测',
		group: 'behavior',
		kind: 'boolean',
		help: '内网发现与端口扫描模型开关；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_scan_min_ports',
		configKey: 'behavior.scan_min_ports',
		label: '端口扫描最少端口数',
		group: 'behavior',
		kind: 'number',
		min: 5,
		max: 65_535,
		help: '同一目的地址在时间窗口内命中的最少端口数；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_scan_min_hosts',
		configKey: 'behavior.scan_min_hosts',
		label: '扫描检测最少来源数',
		group: 'behavior',
		kind: 'number',
		min: 3,
		max: 100_000,
		help: '时间窗口内扫描同一目的地址的最少来源数；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_scan_window_secs',
		configKey: 'behavior.scan_window_secs',
		label: '扫描检测时间窗口（秒）',
		group: 'behavior',
		kind: 'number',
		min: 10,
		max: 3600,
		help: '扫描统计时间窗口，不能大于行为分析回溯窗口；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_new_domain_enabled',
		configKey: 'behavior.new_domain_enabled',
		label: '新增域名基线',
		group: 'behavior',
		kind: 'boolean',
		help: '新增域名基线模型开关，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_new_asn_enabled',
		configKey: 'behavior.new_asn_enabled',
		label: '新增外联 ASN 基线',
		group: 'behavior',
		kind: 'boolean',
		help: '新增外联 ASN 基线模型开关，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_new_fingerprint_enabled',
		configKey: 'behavior.new_fingerprint_enabled',
		label: '新增 TLS 指纹基线',
		group: 'behavior',
		kind: 'boolean',
		help: '新增 TLS 指纹基线模型开关，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_self_signed_enabled',
		configKey: 'behavior.self_signed_enabled',
		label: '自签证书检测',
		group: 'behavior',
		kind: 'boolean',
		help: '自签证书检测模型开关，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_exfil_enabled',
		configKey: 'behavior.exfil_enabled',
		label: '长连接大流量外传检测',
		group: 'behavior',
		kind: 'boolean',
		help: '长连接大流量外传检测模型开关，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_exfil_min_duration_secs',
		configKey: 'behavior.exfil_min_duration_secs',
		label: '外传最小持续时间（秒）',
		group: 'behavior',
		kind: 'number',
		min: 60,
		max: 86_400,
		help: '长连接大流量外传判定所需的最小持续时间，默认 1800 秒，取值范围 60 到 86400；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_exfil_min_bytes',
		configKey: 'behavior.exfil_min_bytes',
		label: '外传最小上行字节数',
		group: 'behavior',
		kind: 'number',
		min: 1_048_576,
		max: 10_737_418_240,
		help: '长连接大流量外传判定所需的最小上行字节数，默认 104857600（100 MiB），取值范围 1048576 到 10737418240；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_exfil_min_ratio',
		configKey: 'behavior.exfil_min_ratio',
		label: '外传最小出站占比',
		group: 'behavior',
		kind: 'float',
		min: 0.5,
		max: 1,
		step: 0.01,
		help: '长连接大流量外传判定所需的最小出站字节占比，默认 0.8，取值范围 0.5 到 1；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'behavior_baseline_seed_window_secs',
		configKey: 'behavior.baseline_seed_window_secs',
		label: '基线冷启动播种窗口（秒）',
		group: 'behavior',
		kind: 'number',
		min: 3600,
		max: 604_800,
		help: '新增域名、ASN 与 TLS 指纹基线首次运行的冷启动播种窗口，默认 86400 秒，取值范围 3600 到 604800，且不能小于行为分析回溯窗口；修改后需重启 Sentinel 服务。'
	},

	// --- anomaly ---
	{
		key: 'anomaly_enabled',
		configKey: 'anomaly.enabled',
		label: '启用协议异常告警',
		group: 'anomaly',
		kind: 'boolean',
		help: '协议异常告警总开关，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'anomaly_decode_enabled',
		configKey: 'anomaly.decode_enabled',
		label: '收录解码层异常',
		group: 'anomaly',
		kind: 'boolean',
		help: '收录报文解码层异常（如报文截断、首部错误），默认关闭；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'anomaly_stream_enabled',
		configKey: 'anomaly.stream_enabled',
		label: '收录流层异常',
		group: 'anomaly',
		kind: 'boolean',
		help: '收录流状态异常（如流重组与协议状态异常），默认关闭；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'anomaly_applayer_enabled',
		configKey: 'anomaly.applayer_enabled',
		label: '收录应用层异常',
		group: 'anomaly',
		kind: 'boolean',
		help: '收录应用层协议解析与未归类事件异常，默认开启；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'anomaly_ignore_events',
		configKey: 'anomaly.ignore_events',
		label: '忽略的事件列表',
		group: 'anomaly',
		kind: 'list',
		placeholder: '留空表示不过滤；多个事件名用逗号或空格分隔',
		help: '按事件标识忽略指定异常（匹配前 trim，ASCII 大小写不敏感，点与下划线归一化，applayer 前缀不会省略）；默认忽略 4 类高噪声应用层解析事件（带与不带前缀共 8 项）；留空表示不过滤；最多 256 项，单项不超过 128 个字符；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'anomaly_dedupe_window_secs',
		configKey: 'anomaly.dedupe_window_secs',
		label: '去重冷却窗口（秒）',
		group: 'anomaly',
		kind: 'number',
		min: 0,
		max: 86_400,
		help: '同一异常在窗口内只入库一次，默认 300 秒；填 0 表示关闭去重；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'anomaly_max_alerts_per_minute',
		configKey: 'anomaly.max_alerts_per_minute',
		label: '每分钟入库上限（条）',
		group: 'anomaly',
		kind: 'number',
		min: 0,
		max: 100_000,
		help: '每分钟最多入库的协议异常告警条数，默认 20；填 0 表示不限制；修改后需重启 Sentinel 服务。'
	},

	// --- ai ---
	{
		key: 'ai_enabled',
		configKey: 'ai.enabled',
		label: '启用 AI 研判',
		group: 'ai',
		kind: 'boolean',
		help: '开启后可在告警详情页发起 AI 研判与追问；调用会按模型服务计费。保存并应用后生效。'
	},
	{
		key: 'ai_base_url',
		configKey: 'ai.base_url',
		label: '模型服务地址（Base URL）',
		group: 'ai',
		kind: 'text',
		allowEmpty: true,
		placeholder: 'https://api.example.com/v1',
		help: 'OpenAI 兼容的 chat/completions 前缀，需包含 /v1；不能内嵌凭据、查询参数或片段。调用会按模型服务计费。'
	},
	{
		key: 'ai_model',
		configKey: 'ai.model',
		label: '模型名称',
		group: 'ai',
		kind: 'text',
		allowEmpty: true,
		placeholder: '例如 gpt-4o-mini',
		help: '发送给模型服务的模型名；启用 AI 研判时不能为空。调用会按模型服务计费。'
	},
	{
		key: 'ai_timeout_secs',
		configKey: 'ai.timeout_secs',
		label: '模型请求超时（秒）',
		group: 'ai',
		kind: 'number',
		min: 5,
		max: 600,
		help: '单次模型请求的超时时间，默认 60 秒，取值范围 5 到 600。'
	},
	{
		key: 'ai_max_output_tokens',
		configKey: 'ai.max_output_tokens',
		label: '最大输出 Token 数',
		group: 'ai',
		kind: 'number',
		min: 64,
		max: 8192,
		help: '向模型请求的最大输出 Token 数，默认 1024，取值范围 64 到 8192。'
	},

	// --- rules ---
	{
		key: 'rules_enabled',
		configKey: 'rules.enabled',
		label: '启用每日规则更新',
		group: 'rules',
		kind: 'boolean',
		help: '关闭时 Sentinel 服务不启动每日调度，手动更新仍可用。'
	},
	{
		key: 'rules_dir',
		configKey: 'rules.rules_dir',
		label: '规则版本目录',
		group: 'rules',
		kind: 'path'
	},

	// --- auth ---
	{
		key: 'auth_require_auth',
		configKey: 'auth.require_auth',
		label: '要求认证',
		group: 'auth',
		kind: 'boolean',
		help: '关闭后以匿名管理员放行，仅用于本地开发；修改后需重启 Sentinel 服务。'
	},
	{
		key: 'auth_session_ttl_minutes',
		configKey: 'auth.session_ttl_minutes',
		label: '会话有效期（分钟）',
		group: 'auth',
		kind: 'number',
		min: 1,
		max: 525_600
	},
	{
		key: 'auth_token_ttl_days',
		configKey: 'auth.token_ttl_days',
		label: '令牌有效期（天）',
		group: 'auth',
		kind: 'number',
		min: 1,
		max: 3_650
	}
] as const satisfies readonly SettingsFieldDef[];

export type FormFieldKey = (typeof SETTINGS_FIELDS)[number]['key'];
export type FormFieldDef = Omit<SettingsFieldDef, 'key'> & { key: FormFieldKey };
export type FieldValue = string | boolean;

export const PASSWORD_FIELD_KEY = 'storage_clickhouse_password' as const;
export const PASSWORD_CONFIG_KEY = 'storage.clickhouse.password' as const;
export const AI_API_KEY_FIELD_KEY = 'ai_api_key' as const;
export const AI_API_KEY_CONFIG_KEY = 'ai.api_key' as const;

export const SETTINGS_FIELD_BY_KEY: Record<string, SettingsFieldDef> = Object.fromEntries(
	SETTINGS_FIELDS.map((field) => [field.key, field])
);

export function fieldsForGroup(group: SettingsGroupId): FormFieldDef[] {
	return SETTINGS_FIELDS.filter((field) => field.group === group) as FormFieldDef[];
}

export const RULE_AUTH_KEY_PREFIX = 'rule_source_auth_keys.';
/** Maximum secret length accepted by the backend (`MAX_SECRET_LENGTH`). */
export const MAX_SECRET_LENGTH = 4096;
export type RuleAuthKeyIntent = 'keep' | 'set' | 'clear';
export const RULE_AUTH_KEY_INTENT_LABELS: Record<RuleAuthKeyIntent, string> = {
	keep: '保持不变',
	set: '本次将设置',
	clear: '清除'
};

/** Form/error key for one rule source's write-only Auth-Key input. */
export function ruleAuthKeyFieldKey(sourceName: string): string {
	return `${RULE_AUTH_KEY_PREFIX}${sourceName}`;
}

const RULE_AUTH_KEY_SLOT_PREFIX = 'source:';

/**
 * Stable draft slot for a source name. The prefix keeps names such as
 * `__proto__` away from inherited object properties.
 */
export function ruleAuthKeySlot(sourceName: string): string {
	return `${RULE_AUTH_KEY_SLOT_PREFIX}${sourceName}`;
}

function sourceNameFromSlot(slot: string): string | null {
	if (!slot.startsWith(RULE_AUTH_KEY_SLOT_PREFIX)) return null;
	const name = slot.slice(RULE_AUTH_KEY_SLOT_PREFIX.length);
	return name === '' ? null : name;
}

export interface SettingsDraft {
	fields: Record<FormFieldKey, FieldValue>;
	passwordMode: PasswordMode;
	passwordValue: string;
	aiApiKeyMode: PasswordMode;
	aiApiKeyValue: string;
	ruleAuthKeyValues: Record<string, string>;
	ruleAuthKeyClear: Record<string, boolean>;
}

export interface SettingsFormErrorMap {
	[key: string]: string;
}

export function emptyDraft(): SettingsDraft {
	const fields = {} as Record<FormFieldKey, FieldValue>;
	for (const field of SETTINGS_FIELDS) {
		fields[field.key] = field.kind === 'boolean' ? false : '';
	}
	return {
		fields,
		passwordMode: 'keep',
		passwordValue: '',
		aiApiKeyMode: 'keep',
		aiApiKeyValue: '',
		ruleAuthKeyValues: {},
		ruleAuthKeyClear: {}
	};
}

/** Fresh form draft after a reset; never carries secret input values. */
export function resetDraftToInitial(initial: SettingsDraft): SettingsDraft {
	return {
		fields: { ...initial.fields },
		passwordMode: 'keep',
		passwordValue: '',
		aiApiKeyMode: 'keep',
		aiApiKeyValue: '',
		ruleAuthKeyValues: { ...initial.ruleAuthKeyValues },
		ruleAuthKeyClear: { ...initial.ruleAuthKeyClear }
	};
}

function rawToFieldValue(field: SettingsFieldDef, raw: unknown): FieldValue {
	if (field.kind === 'boolean') return Boolean(raw);
	if (field.kind === 'uids' || field.kind === 'list') {
		return Array.isArray(raw) ? raw.map(String).join(', ') : '';
	}
	if (raw === null || raw === undefined) return '';
	return String(raw);
}

export function settingsToDraft(settings: SettingsSummary): SettingsDraft {
	const fields = {} as Record<FormFieldKey, FieldValue>;
	for (const field of SETTINGS_FIELDS) {
		const raw = (settings as unknown as Record<string, unknown>)[field.key];
		fields[field.key] = rawToFieldValue(field, raw);
	}
	const ruleAuthKeyValues: Record<string, string> = {};
	const ruleAuthKeyClear: Record<string, boolean> = {};
	const sources = Array.isArray(settings.rule_sources) ? settings.rule_sources : [];
	for (const source of sources) {
		// Write-only: never prefill from the API; leave blank to keep.
		const slot = ruleAuthKeySlot(source.name);
		ruleAuthKeyValues[slot] = '';
		ruleAuthKeyClear[slot] = false;
	}
	return {
		fields,
		passwordMode: 'keep',
		passwordValue: '',
		aiApiKeyMode: 'keep',
		aiApiKeyValue: '',
		ruleAuthKeyValues,
		ruleAuthKeyClear
	};
}

export function ruleAuthKeyValue(
	draft: Pick<SettingsDraft, 'ruleAuthKeyValues'>,
	sourceName: string
): string {
	return draft.ruleAuthKeyValues[ruleAuthKeySlot(sourceName)] ?? '';
}

export function ruleAuthKeyClearChecked(
	draft: Pick<SettingsDraft, 'ruleAuthKeyClear'>,
	sourceName: string
): boolean {
	return draft.ruleAuthKeyClear[ruleAuthKeySlot(sourceName)] === true;
}

/** Current intended action for one rule source's Auth-Key control. */
export function ruleAuthKeyIntent(
	source: Pick<SettingsRuleSource, 'name'>,
	draft: Pick<SettingsDraft, 'ruleAuthKeyValues' | 'ruleAuthKeyClear'>
): RuleAuthKeyIntent {
	if (ruleAuthKeyClearChecked(draft, source.name)) return 'clear';
	if (ruleAuthKeyValue(draft, source.name) !== '') return 'set';
	return 'keep';
}

/** Whether a rule source URL template needs an Auth-Key that is not saved yet. */
export function ruleSourceNeedsAuthKey(
	url: string,
	authKeyConfigured: boolean,
	enabled = true
): boolean {
	return enabled && url.includes('{auth_key}') && !authKeyConfigured;
}

export const RULE_SOURCE_NEEDS_AUTH_KEY_HINT =
	'需要访问密钥：请在下方填写后保存并应用，应用后需重启 Sentinel 服务生效。';
export const RULE_SOURCE_PENDING_AUTH_KEY_HINT =
	'需要访问密钥：已填写新值，保存并应用后需重启 Sentinel 服务生效。';

/**
 * Inline Auth-Key guidance for one rule source row.
 *
 * Server-side `auth_key_configured` drives the "needs key" state; a pending
 * clear intent keeps the existing intent badge and suppresses the hint.
 */
export function ruleSourceAuthKeyHint(
	source: Pick<SettingsRuleSource, 'name' | 'url' | 'auth_key_configured'> & {
		enabled?: boolean;
	},
	draft: Pick<SettingsDraft, 'ruleAuthKeyValues' | 'ruleAuthKeyClear'>
): string | null {
	if (!ruleSourceNeedsAuthKey(source.url, source.auth_key_configured, source.enabled ?? true)) {
		return null;
	}
	const intent = ruleAuthKeyIntent(source, draft);
	if (intent === 'clear') return null;
	return intent === 'set' ? RULE_SOURCE_PENDING_AUTH_KEY_HINT : RULE_SOURCE_NEEDS_AUTH_KEY_HINT;
}

export function isRuleAuthKeyDirty(
	sourceName: string,
	initial: SettingsDraft,
	draft: SettingsDraft
): boolean {
	const initClear = ruleAuthKeyClearChecked(initial, sourceName);
	const draftClear = ruleAuthKeyClearChecked(draft, sourceName);
	if (initClear !== draftClear) return true;
	if (draftClear) return false;
	return ruleAuthKeyValue(initial, sourceName) !== ruleAuthKeyValue(draft, sourceName);
}

function normalizeStringField(field: SettingsFieldDef, raw: string): string {
	if (field.key === 'syslog_alert_url_template') return raw;
	return raw.trim();
}

export const MAX_LIST_ITEMS = 256;
export const MAX_LIST_ITEM_LENGTH = 128;

function hasControlCharacters(text: string): boolean {
	for (const char of text) {
		const code = char.codePointAt(0) ?? 0;
		if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
	}
	return false;
}

function parseList(raw: string): { values?: string[]; error?: string } {
	if (hasControlCharacters(raw)) {
		return { error: '不能包含控制字符。' };
	}
	const trimmed = raw.trim();
	if (!trimmed) return { values: [] };
	const tokens = trimmed.split(/[\s,，]+/).filter(Boolean);
	if (tokens.length > MAX_LIST_ITEMS) {
		return { error: `事件名数量不能超过 ${MAX_LIST_ITEMS} 项。` };
	}
	for (const token of tokens) {
		if (Array.from(token).length > MAX_LIST_ITEM_LENGTH) {
			return { error: `单个事件名长度不能超过 ${MAX_LIST_ITEM_LENGTH} 个字符。` };
		}
	}
	return { values: tokens };
}

function parseUids(raw: string): { values?: number[]; error?: string } {
	const trimmed = raw.trim();
	if (!trimmed) return { values: [] };
	const tokens = trimmed.split(/[\s,，]+/).filter(Boolean);
	const values: number[] = [];
	for (const token of tokens) {
		if (!/^\d+$/.test(token)) {
			return { error: '必须是逗号或空格分隔的非负整数列表。' };
		}
		const value = Number(token);
		if (!Number.isSafeInteger(value) || value > 4_294_967_295) {
			return { error: 'UID 必须是 0 到 4294967295 之间的整数。' };
		}
		values.push(value);
	}
	return { values };
}

/** Canonical comparable form of one field value, used for dirty detection. */
export function canonicalFieldValue(field: SettingsFieldDef, raw: FieldValue): string {
	if (field.kind === 'boolean') return raw === true ? 'true' : 'false';
	const text = String(raw ?? '');
	switch (field.kind) {
		case 'number':
		case 'float': {
			const trimmed = text.trim();
			if (trimmed === '') return '';
			const parsed = Number(trimmed);
			return Number.isFinite(parsed) ? String(parsed) : trimmed;
		}
		case 'uids': {
			const parsed = parseUids(text);
			if (parsed.values) return parsed.values.join(',');
			return text.trim();
		}
		case 'list': {
			const parsed = parseList(text);
			if (parsed.values) return parsed.values.join(',');
			return text.trim();
		}
		case 'optionalPath':
		case 'select':
		case 'path':
		case 'text':
			return normalizeStringField(field, text);
		default:
			return text;
	}
}

export function isFieldDirty(
	field: FormFieldDef,
	initial: SettingsDraft,
	draft: SettingsDraft
): boolean {
	return canonicalFieldValue(field, draft.fields[field.key]) !==
		canonicalFieldValue(field, initial.fields[field.key]);
}

export function dirtyFieldsByGroup(
	initial: SettingsDraft,
	draft: SettingsDraft
): Record<SettingsGroupId, number> {
	const counts: Record<SettingsGroupId, number> = {
		capture: 0,
		pcap: 0,
		storage: 0,
		syslog: 0,
		geoip: 0,
		behavior: 0,
		anomaly: 0,
		ai: 0,
		rules: 0,
		auth: 0
	};
	for (const field of SETTINGS_FIELDS) {
		if (isFieldDirty(field, initial, draft)) {
			counts[field.group] += 1;
		}
	}
	if (draft.passwordMode !== 'keep') counts.storage += 1;
	if (draft.aiApiKeyMode !== 'keep') counts.ai += 1;
	for (const name of ruleAuthKeyNames(initial, draft)) {
		if (isRuleAuthKeyDirty(name, initial, draft)) counts.rules += 1;
	}
	return counts;
}

function ruleAuthKeyNames(
	initial: SettingsDraft,
	draft: SettingsDraft,
	ruleSources?: ReadonlyArray<Pick<SettingsRuleSource, 'name'>>
): string[] {
	const names = new Set<string>();
	for (const source of ruleSources ?? []) names.add(source.name);
	for (const map of [
		initial.ruleAuthKeyValues,
		initial.ruleAuthKeyClear,
		draft.ruleAuthKeyValues,
		draft.ruleAuthKeyClear
	]) {
		for (const slot of Object.keys(map)) {
			const name = sourceNameFromSlot(slot);
			if (name !== null) names.add(name);
		}
	}
	return [...names];
}

export type ValidatedFieldValue = string | number | boolean | number[] | string[];

export interface ValidatedField {
	value: ValidatedFieldValue;
}

export function validateFieldValue(
	field: SettingsFieldDef,
	raw: FieldValue
): { value?: ValidatedFieldValue; error?: string } {
	if (field.kind === 'boolean') {
		return { value: raw === true };
	}
	const text = String(raw ?? '');
	if (field.kind === 'number') {
		const trimmed = text.trim();
		if (!/^\d+$/.test(trimmed)) {
			return { error: '必须是非负整数。' };
		}
		const value = Number(trimmed);
		if (!Number.isSafeInteger(value)) {
			return { error: '数值超出浏览器安全整数范围。' };
		}
		if (field.min !== undefined && value < field.min) {
			return { error: `不能小于 ${field.min}。` };
		}
		if (field.max !== undefined && value > field.max) {
			return { error: `不能超过 ${field.max}。` };
		}
		return { value };
	}
	if (field.kind === 'float') {
		const trimmed = text.trim();
		if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(trimmed)) {
			return { error: '必须是数字。' };
		}
		const value = Number(trimmed);
		if (!Number.isFinite(value)) {
			return { error: '必须是有效数字。' };
		}
		if (field.key === 'pcap_disk_high_watermark' && !(value > 0 && value <= 1)) {
			return { error: '必须大于 0 且不能超过 1。' };
		}
		if (field.min !== undefined && value < field.min) {
			return { error: `不能小于 ${field.min}。` };
		}
		if (field.max !== undefined && value > field.max) {
			return { error: `不能超过 ${field.max}。` };
		}
		return { value };
	}
	if (field.kind === 'uids') {
		const parsed = parseUids(text);
		if (parsed.error) return { error: parsed.error };
		return { value: parsed.values ?? [] };
	}
	if (field.kind === 'list') {
		const parsed = parseList(text);
		if (parsed.error) return { error: parsed.error };
		return { value: parsed.values ?? [] };
	}
	if (field.kind === 'select') {
		const trimmed = text.trim();
		const allowed = field.options?.map((option) => option.value) ?? [];
		if (!allowed.includes(trimmed)) {
			return { error: `必须是以下值之一：${allowed.join('、')}。` };
		}
		return { value: trimmed };
	}
	// string kinds: text, path, optionalPath
	const normalized = normalizeStringField(field, text);
	if (field.kind === 'optionalPath') {
		return { value: normalized };
	}
	if (normalized === '') {
		if (field.allowEmpty) return { value: normalized };
		return { error: '不能为空。' };
	}
	if (field.key === 'storage_clickhouse_url') {
		if (!/^(?:http|https):\/\//.test(normalized)) {
			return { error: '必须以小写 http:// 或 https:// 开头。' };
		}
		if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*@/.test(normalized)) {
			return { error: '不能在 URL 中内嵌 user:pass@ 凭据，请改用用户名与密码字段。' };
		}
	}
	if (field.key === 'ai_base_url') {
		const safety = validateAiBaseUrlSafety(normalized);
		if (safety) return { error: safety };
	}
	if (field.key === 'storage_database' && !/^[A-Za-z0-9_]+$/.test(normalized)) {
		return { error: '只能包含字母、数字和下划线。' };
	}
	if (field.key === 'syslog_host' && utf8ByteLength(normalized) > 255) {
		return { error: '长度不能超过 255 个字符。' };
	}
	if (field.key === 'syslog_alert_url_template' && utf8ByteLength(normalized) > 4096) {
		return { error: '长度不能超过 4096 个字符。' };
	}
	return { value: normalized };
}

/**
 * Safety rules applied by Rust to every non-empty `ai.base_url`, regardless
 * of `ai.enabled`: no embedded userinfo, query string or fragment.
 */
export function validateAiBaseUrlSafety(url: string): string | null {
	const trimmed = url.trim();
	const schemeIndex = trimmed.indexOf('://');
	if (schemeIndex >= 0) {
		const rest = trimmed.slice(schemeIndex + 3);
		const authorityEnd = rest.search(/[/?#]/);
		const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
		if (authority.includes('@')) return '不能内嵌凭据；请改用 AI API 密钥字段。';
	}
	if (trimmed.includes('?')) return '不能包含查询参数（?）。';
	if (trimmed.includes('#')) return '不能包含片段（#）。';
	return null;
}

/**
 * Local validation mirroring `validate_ai_base_url` in Rust: absolute
 * http(s) URL with a host and no whitespace/control characters, embedded
 * credentials, query string or fragment. Empty is handled by the caller
 * because it is only required when `ai.enabled` is true.
 */
export function validateAiBaseUrl(url: string): string | null {
	const trimmed = url.trim();
	const rest = trimmed.startsWith('https://')
		? trimmed.slice('https://'.length)
		: trimmed.startsWith('http://')
			? trimmed.slice('http://'.length)
			: null;
	if (rest === null) return '必须以 http:// 或 https:// 开头。';
	for (const char of trimmed) {
		const code = char.codePointAt(0) ?? 0;
		if (/\s/.test(char) || code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
			return '不能包含空白或控制字符。';
		}
	}
	const safety = validateAiBaseUrlSafety(trimmed);
	if (safety) return safety;
	const authorityEnd = rest.search(/[/?#]/);
	const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
	if (authority === '') return '必须是包含主机名的绝对 URL。';
	return null;
}

export function validateAiApiKeyDraft(
	draft: Pick<SettingsDraft, 'aiApiKeyMode' | 'aiApiKeyValue'>,
	aiApiKeyConfigured: boolean
): { value?: string; error?: string; changed: boolean } {
	const mode = draft.aiApiKeyMode ?? 'keep';
	if (mode === 'keep') {
		return { changed: false };
	}
	if (mode === 'clear') {
		if (!aiApiKeyConfigured) {
			return { changed: true, error: '当前未配置 AI API 密钥，无需清除。' };
		}
		return { value: '', changed: true };
	}
	const value = draft.aiApiKeyValue ?? '';
	if (value === '') {
		return { changed: true, error: '请输入新的 API 密钥；如需清除已有密钥请选择“清除”。' };
	}
	if (value === SECRET_MASK) {
		return {
			changed: true,
			error: '新 API 密钥不能是 ***；如需保持现有密钥请选择“保持不变”。'
		};
	}
	if (value.length > MAX_SECRET_LENGTH) {
		return { changed: true, error: `API 密钥长度不能超过 ${MAX_SECRET_LENGTH} 个字符。` };
	}
	return { value, changed: true };
}

export function validatePasswordDraft(
	draft: SettingsDraft,
	passwordConfigured: boolean
): { value?: string; error?: string; changed: boolean } {
	if (draft.passwordMode === 'keep') {
		return { changed: false };
	}
	if (draft.passwordMode === 'clear') {
		if (!passwordConfigured) {
			return { changed: true, error: '当前未配置数据存储密码，无需清除。' };
		}
		return { value: '', changed: true };
	}
	const value = draft.passwordValue;
	if (value === '') {
		return { changed: true, error: '请输入新密码；如需清除已有密码请选择“清除”。' };
	}
	if (value === SECRET_MASK) {
		return {
			changed: true,
			error: '新密码不能是 ***；如需保持现有密码请选择“保持不变”。'
		};
	}
	if (value.length > MAX_SECRET_LENGTH) {
		return { changed: true, error: `密码长度不能超过 ${MAX_SECRET_LENGTH} 个字符。` };
	}
	return { value, changed: true };
}

/**
 * Local Auth-Key validation mirroring `crates/sentinel/src/config.rs`.
 *
 * - both modes: at most 4096 bytes, visible ASCII only, no `{` or `}`;
 * - `{auth_key}` templates: ASCII letters/digits and `-._~` only, not `.`/`..`
 *   (rejects whitespace, `/`, `?`, `#`, `%`, etc so a key stays one complete
 *   path segment).
 */
export function validateRuleAuthKeyValue(value: string, sourceUrl?: string): string | null {
	if (value.length > MAX_SECRET_LENGTH) {
		return `访问密钥长度不能超过 ${MAX_SECRET_LENGTH} 个字符。`;
	}
	if (value.includes('{') || value.includes('}')) {
		return '访问密钥不能包含花括号 { 或 }。';
	}
	if (hasNonVisibleAscii(value)) {
		return '访问密钥只能包含可见 ASCII 字符，不能包含控制字符、换行或非 ASCII 字符。';
	}
	if (sourceUrl?.includes('{auth_key}')) {
		if (value === '.' || value === '..') {
			return '规则源地址含密钥占位符时，访问密钥不能是 . 或 ..。';
		}
		if (!/^[A-Za-z0-9._~-]+$/.test(value)) {
			return '规则源地址含密钥占位符时，访问密钥只能包含 ASCII 字母、数字和 -._~（不能包含空格、斜杠、问号、#、% 等）。';
		}
	}
	return null;
}

export interface PatchBuildResult {
	patch: SettingsPatch;
	errors: SettingsFormErrorMap;
	/** Dirty keys (form fields plus `storage_clickhouse_password` when changed). */
	changed: string[];
	passwordAction: PasswordMode;
}

export interface BuildPatchOptions {
	passwordConfigured: boolean;
	aiApiKeyConfigured?: boolean;
	ruleSources?: ReadonlyArray<
		Pick<SettingsRuleSource, 'name' | 'auth_key_configured'> & { url?: string }
	>;
}

export function buildPatch(
	initial: SettingsDraft,
	draft: SettingsDraft,
	options: BuildPatchOptions
): PatchBuildResult {
	const patch: SettingsPatch = {};
	const errors: SettingsFormErrorMap = {};
	const changed: string[] = [];

	for (const field of SETTINGS_FIELDS) {
		if (!isFieldDirty(field, initial, draft)) continue;
		changed.push(field.key);
		const result = validateFieldValue(field, draft.fields[field.key]);
		if (result.error) {
			errors[field.key] = result.error;
			continue;
		}
		(patch as Record<string, unknown>)[field.key] = result.value;
	}

	const perFlowDef = SETTINGS_FIELD_BY_KEY.pcap_per_flow_max_bytes;
	const maxBytesDef = SETTINGS_FIELD_BY_KEY.pcap_max_bytes;
	const perFlow = validateFieldValue(perFlowDef, draft.fields.pcap_per_flow_max_bytes);
	const maxBytes = validateFieldValue(maxBytesDef, draft.fields.pcap_max_bytes);
	if (
		!perFlow.error &&
		!maxBytes.error &&
		typeof perFlow.value === 'number' &&
		typeof maxBytes.value === 'number' &&
		perFlow.value > maxBytes.value
	) {
		errors.pcap_per_flow_max_bytes =
			'单流上限不能大于总容量预算。';
		delete patch.pcap_per_flow_max_bytes;
	}

	const ringFileDef = SETTINGS_FIELD_BY_KEY.pcap_ring_file_bytes;
	const ringFilesDef = SETTINGS_FIELD_BY_KEY.pcap_ring_max_files;
	const ringBudgetDef = SETTINGS_FIELD_BY_KEY.pcap_ring_budget_bytes;
	const ringFile = validateFieldValue(ringFileDef, draft.fields.pcap_ring_file_bytes);
	const ringFiles = validateFieldValue(ringFilesDef, draft.fields.pcap_ring_max_files);
	const ringBudget = validateFieldValue(ringBudgetDef, draft.fields.pcap_ring_budget_bytes);
	if (
		!ringFile.error &&
		!ringFiles.error &&
		!ringBudget.error &&
		typeof ringFile.value === 'number' &&
		typeof ringFiles.value === 'number' &&
		typeof ringBudget.value === 'number' &&
		ringFile.value * ringFiles.value > ringBudget.value
	) {
		type RingFieldKey =
			| 'pcap_ring_file_bytes'
			| 'pcap_ring_max_files'
			| 'pcap_ring_budget_bytes';
		const ringKeys: RingFieldKey[] = [
			'pcap_ring_file_bytes',
			'pcap_ring_max_files',
			'pcap_ring_budget_bytes'
		];
		const message =
			'缓存总容量预算不能小于单文件上限 × 每采集线程文件数。';
		const dirtyKeys = ringKeys.filter((key) =>
			isFieldDirty(SETTINGS_FIELD_BY_KEY[key] as FormFieldDef, initial, draft)
		);
		const targets: RingFieldKey[] =
			dirtyKeys.length > 0 ? dirtyKeys : ['pcap_ring_budget_bytes'];
		for (const key of targets) {
			errors[key] = message;
			delete (patch as Record<string, unknown>)[key];
		}
	}

	const lookbackDef = SETTINGS_FIELD_BY_KEY.behavior_lookback_secs;
	const scanWindowDef = SETTINGS_FIELD_BY_KEY.behavior_scan_window_secs;
	const lookback = validateFieldValue(lookbackDef, draft.fields.behavior_lookback_secs);
	const scanWindow = validateFieldValue(scanWindowDef, draft.fields.behavior_scan_window_secs);
	if (
		!lookback.error &&
		!scanWindow.error &&
		typeof lookback.value === 'number' &&
		typeof scanWindow.value === 'number' &&
		scanWindow.value > lookback.value
	) {
		type BehaviorWindowKey = 'behavior_scan_window_secs' | 'behavior_lookback_secs';
		const windowKeys: BehaviorWindowKey[] = [
			'behavior_scan_window_secs',
			'behavior_lookback_secs'
		];
		const dirtyKeys = windowKeys.filter((key) =>
			isFieldDirty(SETTINGS_FIELD_BY_KEY[key] as FormFieldDef, initial, draft)
		);
		const targets: BehaviorWindowKey[] =
			dirtyKeys.length > 0 ? dirtyKeys : ['behavior_scan_window_secs'];
		for (const key of targets) {
			errors[key] = '扫描检测时间窗口不能大于行为分析回溯窗口。';
			delete (patch as Record<string, unknown>)[key];
		}
	}

	const seedWindowDef = SETTINGS_FIELD_BY_KEY.behavior_baseline_seed_window_secs;
	const seedWindow = validateFieldValue(
		seedWindowDef,
		draft.fields.behavior_baseline_seed_window_secs
	);
	if (
		!lookback.error &&
		!seedWindow.error &&
		typeof lookback.value === 'number' &&
		typeof seedWindow.value === 'number' &&
		seedWindow.value < lookback.value
	) {
		type BehaviorSeedWindowKey =
			| 'behavior_baseline_seed_window_secs'
			| 'behavior_lookback_secs';
		const seedWindowKeys: BehaviorSeedWindowKey[] = [
			'behavior_baseline_seed_window_secs',
			'behavior_lookback_secs'
		];
		const dirtyKeys = seedWindowKeys.filter((key) =>
			isFieldDirty(SETTINGS_FIELD_BY_KEY[key] as FormFieldDef, initial, draft)
		);
		const targets: BehaviorSeedWindowKey[] =
			dirtyKeys.length > 0 ? dirtyKeys : ['behavior_baseline_seed_window_secs'];
		for (const key of targets) {
			errors[key] = '基线冷启动播种窗口不能小于行为分析回溯窗口。';
			delete (patch as Record<string, unknown>)[key];
		}
	}

	if (draft.fields.ai_enabled === true) {
		const baseUrl = String(draft.fields.ai_base_url ?? '').trim();
		const baseUrlProblem =
			baseUrl === '' ? '启用 AI 研判时模型服务地址不能为空。' : validateAiBaseUrl(baseUrl);
		if (baseUrlProblem) {
			errors.ai_base_url = baseUrlProblem;
			delete patch.ai_base_url;
		}
		const model = String(draft.fields.ai_model ?? '').trim();
		if (model === '') {
			errors.ai_model = '启用 AI 研判时模型名称不能为空。';
			delete patch.ai_model;
		}
	}

	const password = validatePasswordDraft(draft, options.passwordConfigured);
	if (password.changed) {
		changed.push(PASSWORD_FIELD_KEY);
		if (password.error) {
			errors[PASSWORD_FIELD_KEY] = password.error;
		} else {
			patch.storage_clickhouse_password = password.value ?? '';
		}
	}

	const aiApiKey = validateAiApiKeyDraft(draft, options.aiApiKeyConfigured === true);
	if (aiApiKey.changed) {
		changed.push(AI_API_KEY_FIELD_KEY);
		if (aiApiKey.error) {
			errors[AI_API_KEY_FIELD_KEY] = aiApiKey.error;
		} else {
			patch.ai_api_key = aiApiKey.value ?? '';
		}
	}

	const configuredByName = new Map<string, boolean>();
	const urlByName = new Map<string, string>();
	for (const source of options.ruleSources ?? []) {
		configuredByName.set(source.name, source.auth_key_configured);
		if (source.url !== undefined) urlByName.set(source.name, source.url);
	}
	// Null prototype so source names like `__proto__` become normal own keys.
	const ruleAuthKeysPatch: Record<string, string> = Object.create(null);
	for (const name of ruleAuthKeyNames(initial, draft, options.ruleSources)) {
		if (!isRuleAuthKeyDirty(name, initial, draft)) continue;
		const fieldKey = ruleAuthKeyFieldKey(name);
		changed.push(fieldKey);
		if (options.ruleSources && !configuredByName.has(name)) {
			errors[fieldKey] = '未找到该规则源（可能已从配置中移除）。';
			continue;
		}
		if (ruleAuthKeyClearChecked(draft, name)) {
			if (configuredByName.get(name) === false) {
				errors[fieldKey] = '当前未配置访问密钥，无需清除。';
				continue;
			}
			ruleAuthKeysPatch[name] = '';
			continue;
		}
		const value = ruleAuthKeyValue(draft, name);
		if (value === '') continue;
		if (value === SECRET_MASK) {
			errors[fieldKey] = '访问密钥不能是 ***；如需保持现有值请留空。';
			continue;
		}
		const problem = validateRuleAuthKeyValue(value, urlByName.get(name));
		if (problem) {
			errors[fieldKey] = problem;
			continue;
		}
		ruleAuthKeysPatch[name] = value;
	}
	if (Object.keys(ruleAuthKeysPatch).length > 0) {
		patch.rule_source_auth_keys = ruleAuthKeysPatch;
	}

	return { patch, errors, changed, passwordAction: draft.passwordMode };
}

// --- permissions -----------------------------------------------------------

export function canAccessSettings(user: Pick<Me, 'effective_role'> | null | undefined): boolean {
	return user?.effective_role === 'admin';
}

export function settingsAccessMessage(user: Pick<Me, 'effective_role'> | null | undefined): string {
	if (!user) return '未登录或会话不可用，仅管理员可访问配置管理。';
	if (user.effective_role === 'admin') return '';
	if (user.effective_role === 'viewer') {
		return '当前账号为只读，仅管理员可访问配置管理与审计日志。';
	}
	return '当前账号为分析员，仅管理员可访问配置管理与审计日志。';
}

export function isAnonymousIdentity(
	user: Pick<Me, 'auth' | 'effective_role'> | null | undefined
): boolean {
	return user?.auth === 'anonymous';
}

export function canManageTokens(
	user: Pick<Me, 'auth' | 'effective_role'> | null | undefined
): boolean {
	return canAccessSettings(user) && !isAnonymousIdentity(user);
}

/** Short reason shown when token writes are unavailable. */
export function tokensUnavailableReason(
	user: Pick<Me, 'auth' | 'effective_role'> | null | undefined
): string {
	if (!user) return '未登录或会话不可用。';
	if (isAnonymousIdentity(user)) {
		return '开放模式匿名身份不能管理 API 令牌；请登录具名管理员账号。';
	}
	if (!canAccessSettings(user)) return '仅管理员可管理 API 令牌。';
	return '';
}

// --- server error mapping --------------------------------------------------

function stripIndexSuffix(field: string): string {
	return field.replace(/\[[^\]]*]\s*$/, '').trim();
}

/**
 * Map a backend `error.field` (flat patch key, dotted config key, special
 * field or compound message) to a form field key. Returns `null` for
 * page-level errors.
 */
export function settingsFieldKeyForError(
	field: string | null | undefined
): string | null {
	if (!field) return null;
	const raw = field.trim();
	if (!raw) return null;
	if (raw === 'storage.clickhouse.password' || raw === PASSWORD_FIELD_KEY) {
		return PASSWORD_FIELD_KEY;
	}
	if (raw === AI_API_KEY_CONFIG_KEY || raw === AI_API_KEY_FIELD_KEY) {
		return AI_API_KEY_FIELD_KEY;
	}
	if (raw === 'syslog.tls_cert and syslog.tls_key') {
		return 'syslog_tls_cert';
	}
	if (raw === 'ntp.servers' || raw === 'ntp_servers') return 'ntp_servers';
	if (raw === 'ntp.enabled' || raw === 'ntp_enabled') return 'ntp_enabled';
	if (raw.startsWith(RULE_AUTH_KEY_PREFIX) && raw.length > RULE_AUTH_KEY_PREFIX.length) {
		return raw;
	}
	if (SETTINGS_FIELD_BY_KEY[raw]) return raw;
	for (const def of SETTINGS_FIELDS) {
		if (def.configKey === raw) return def.key;
	}
	const withoutIndex = stripIndexSuffix(raw);
	if (SETTINGS_FIELD_BY_KEY[withoutIndex]) return withoutIndex;
	for (const def of SETTINGS_FIELDS) {
		if (def.configKey === withoutIndex) return def.key;
	}
	return null;
}

/** Map an API error's field to a form key for patch/settings/import forms. */
export function errorFieldErrors(error: unknown): SettingsFormErrorMap {
	if (!(error instanceof ApiError) || error.status !== 400 || !error.field) return {};
	const mapped = settingsFieldKeyForError(error.field);
	if (!mapped) return {};
	const message = error.detail || error.message || '';
	return { [mapped]: translateValidationDetail(message) };
}

const validationRules: Array<{
	pattern: RegExp;
	format: (match: RegExpExecArray) => string;
}> = [
	{
		pattern: /^config_toml must be at most (\d+) bytes$/i,
		format: (match) =>
			`配置 TOML 大小不能超过 ${match[1]} 字节（上限 256 KiB）。`
	},
	{
		pattern: /^secrets must have at most (\d+) entries$/i,
		format: (match) => `密钥覆盖项数不能超过 ${match[1]} 条。`
	},
	{
		pattern: /^([a-z0-9_.]+)\s+is a bootstrap-only key/i,
		format: (match) =>
			`${labelAndKey(match[1])}属于启动期只读项，不能通过设置或导入修改；请修改配置文件并重启 Sentinel 服务。`
	},
	{
		pattern: /^(.+?): must be a valid (?:visible-ASCII )?HTTP header value$/i,
		format: (match) =>
			`${labelAndKey(match[1])}必须是有效的可见 ASCII 文本（不能包含控制字符、换行或非 ASCII 字符）。`
	},
	{
		pattern: /^(.+?): must not be empty when set$/i,
		format: (match) => `${labelAndKey(match[1])}设置时不能为空。`
	},
	{
		pattern: /^ai\.model: must not be empty when ai\.enabled is true$/i,
		format: () => '启用 AI 研判时模型名称不能为空。'
	},
	{
		pattern: /^ai\.base_url: must not be empty when ai\.enabled is true$/i,
		format: () => '启用 AI 研判时模型服务地址不能为空。'
	},
	{
		pattern: /^(.+?): must not contain whitespace or control characters$/i,
		format: (match) => `${labelAndKey(match[1])}不能包含空白或控制字符。`
	},
	{
		pattern: /^(.+?): must not include a query string$/i,
		format: (match) => `${labelAndKey(match[1])}不能包含查询参数（?）。`
	},
	{
		pattern: /^(.+?): must not include a fragment$/i,
		format: (match) => `${labelAndKey(match[1])}不能包含片段（#）。`
	},
	{
		pattern: /^(.+?): must be an absolute URL with a host$/i,
		format: (match) => `${labelAndKey(match[1])}必须是包含主机名的绝对 URL。`
	},
	{
		pattern: /^ai\.base_url: must not embed credentials; set ai\.api_key instead$/i,
		format: () => '模型服务地址（Base URL）不能内嵌凭据；请改用 AI API 密钥字段。'
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must not be \. or \.\. when the URL contains \{auth_key\}$/i,
		format: () => '规则源地址含密钥占位符时，访问密钥不能是 . 或 ..。'
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must not contain '\{' or '\}'$/i,
		format: () => '访问密钥不能包含花括号 { 或 }。'
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must use \{auth_key\} as a complete path segment$/i,
		format: (match) =>
			`${labelAndKey(match[1])}中的密钥占位符必须作为完整路径段出现一次，不能嵌在其他路径段、域名、查询参数或片段中。`
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must contain \{auth_key\} at most once$/i,
		format: (match) => `${labelAndKey(match[1])}中密钥占位符最多出现一次。`
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must not contain braces other than the \{auth_key\} placeholder$/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能包含除密钥占位符以外的花括号。`
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must not contain braces$/i,
		format: (match) => `${labelAndKey(match[1])}不能包含花括号 { 或 }。`
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must use only ASCII letters, digits and -._~ when the URL contains \{auth_key\}$/i,
		format: () =>
			'规则源地址含密钥占位符时，访问密钥只能包含 ASCII 字母、数字和 -._~（不能包含空格、斜杠、问号、#、% 等）。'
	},
	{
		pattern: /^(.+?): must be at most (\d+) bytes$/i,
		format: (match) => `${labelAndKey(match[1])}长度不能超过 ${match[2]} 字节。`
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?must not contain control characters$/i,
		format: (match) => `${labelAndKey(match[1])}不能包含控制字符。`
	},
	{
		pattern: /^(.+?): must not be empty$/i,
		format: (match) => `${labelAndKey(match[1])}不能为空。`
	},
	{
		pattern: /^(.+?): must be greater than 0$/i,
		format: (match) => `${labelAndKey(match[1])}必须大于 0。`
	},
	{
		pattern: /^(.+?): must have at most (\d+) entries$/i,
		format: (match) => `${labelAndKey(match[1])}条目数不能超过 ${match[2]}。`
	},
	{
		pattern: /^(.+?): must be at most (\d+) characters$/i,
		format: (match) => `${labelAndKey(match[1])}长度不能超过 ${match[2]} 个字符。`
	},
	{
		pattern:
			/^(.+?):\s*(?:\S+\s+)?must be at most behavior\.lookback_secs(?:\s*\([^)]*\))?$/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能超过${labelAndKey('behavior.lookback_secs')}。`
	},
	{
		pattern:
			/^(.+?):\s*(?:\S+\s+)?(?:must not exceed|must be less than or equal to) behavior\.lookback_secs(?:\s*\([^)]*\))?$/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能超过${labelAndKey('behavior.lookback_secs')}。`
	},
	{
		pattern:
			/^(.+?):\s*(?:\S+\s+)?(?:must be at least|must be greater than or equal to) behavior\.lookback_secs(?:\s*\([^)]*\))?$/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能小于${labelAndKey('behavior.lookback_secs')}。`
	},
	{
		pattern: /^(.+?): must be at most (\d+)(.*)$/i,
		format: (match) => `${labelAndKey(match[1])}不能超过 ${match[2]}${match[3] ?? ''}。`
	},
	{
		pattern: /^(.+?): must be at least (\d+) \(Suricata pcap-log limit minimum\)$/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能小于 ${match[2]} 字节（检测引擎最小 4 MiB）。`
	},
	{
		pattern: /^(.+?): must be at least (\d+)(.*)$/i,
		format: (match) => `${labelAndKey(match[1])}不能小于 ${match[2]}${match[3] ?? ''}。`
	},
	{
		pattern: /^(.+?):\s*(?:\S+\s+)?must be between ([0-9.]+) and ([0-9.]+)$/i,
		format: (match) => `${labelAndKey(match[1])}必须在 ${match[2]} 到 ${match[3]} 之间。`
	},
	{
		pattern: /^(.+?):\s*(?:\S+\s+)?must be in \(([^)]+)\]$/i,
		format: (match) => `${labelAndKey(match[1])}必须在 (${match[2]}] 范围内。`
	},
	{
		pattern: /^(.+?):\s*(?:[^:]+?\s+)?must be in \(([^)]+)\)$/i,
		format: (match) => `${labelAndKey(match[1])}必须在 (${match[2]}) 范围内。`
	},
	{
		pattern: /^(.+?): must be auto, af-xdp or af-packet$/i,
		format: (match) => `${labelAndKey(match[1])}必须为 auto、af-xdp 或 af-packet。`
	},
	{
		pattern: /^(.+?): must be tls, tcp or udp$/i,
		format: (match) => `${labelAndKey(match[1])}必须为 tls、tcp 或 udp。`
	},
	{
		pattern: /^(.+?): must be alerts, all or off$/i,
		format: (match) => `${labelAndKey(match[1])}必须为 alerts、all 或 off。`
	},
	{
		pattern: /^pcap\.mode conflicts with pcap_enabled/i,
		format: () => '抓包模式与旧版启用开关冲突；请只设置抓包模式。'
	},
	{
		pattern: /^pcap\.mode conflicts with pcap_full_capture_ring/i,
		format: () =>
			'抓包模式与旧版全流量开关冲突；请只设置抓包模式。'
	},
	{
		pattern: /^(.+?): must be at least pcap\.ring_file_bytes \* pcap\.ring_max_files \((\d+)\)$/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能小于单文件上限 × 每采集线程文件数（至少 ${match[2]} 字节）。`
	},
	{
		pattern: /^(.+?): unknown syslog facility$/i,
		format: (match) => `${labelAndKey(match[1])}不是有效的 syslog facility。`
	},
	{
		pattern: /^(.+?): must start with http:\/\/ or https:\/\//i,
		format: (match) => `${labelAndKey(match[1])}必须以 http:// 或 https:// 开头。`
	},
	{
		pattern: /^(.+?): must not embed credentials/i,
		format: (match) =>
			`${labelAndKey(match[1])}不能内嵌凭据；请改用用户名/密码或规则源的访问密钥字段。`
	},
	{
		pattern: /^(.+?):\s*(?:(.+?)\s+)?query must not carry credential\/secret parameters/i,
		format: () =>
			'规则源 URL 的查询参数不能携带凭据或密钥类参数，请改用访问密钥字段。'
	},
	{
		pattern: /^(.+?): must be set together or both omitted$/i,
		format: (match) => `${labelAndKey(match[1])}必须同时设置或同时省略。`
	},
	{
		pattern: /^(.+?): must be at least 2 to allow rollback$/i,
		format: (match) => `${labelAndKey(match[1])}至少为 2 才能支持回滚。`
	},
	{
		pattern: /^(.+?): "?([^"]+)"? is not a CIDR network$/i,
		format: (match) => `${labelAndKey(match[1])}的值不是有效的 CIDR 网段。`
	},
	{
		pattern: /^(.+?): "?([^"]+)"? must be an IP address or CIDR network$/i,
		format: (match) => `${labelAndKey(match[1])}的值必须是 IP 地址或 CIDR 网段。`
	},
	{
		pattern: /^(.+?): "?([^"]+)"? must be non-empty and use only A-Z, a-z, 0-9 or _$/i,
		format: (match) => `${labelAndKey(match[1])}不能为空，且只能包含字母、数字和下划线。`
	},
	{
		pattern: /^(.+?):\s*is not a valid hostname or IP address$/i,
		format: (match) => `${labelAndKey(match[1])}不是有效的主机名或 IP 地址。`
	},
	{
		pattern: /^(.+?):\s*too many servers \(max (\d+)\)$/i,
		format: (match) => `最多配置 ${match[2]} 个 NTP 服务器。`
	},
	{
		pattern: /^(.+?):\s*at least one server is required when ntp is enabled$/i,
		format: () => '启用时间同步时至少需要 1 个 NTP 服务器。'
	},
	{
		pattern: /^(.+?):\s*duplicate server$/i,
		format: () => '服务器地址不能重复。'
	}
];

function labelAndKey(key: string): string {
	const label = configKeyLabel(key.split(/\s+and\s+/)[0] ?? key);
	return label === UNKNOWN_CONFIG_KEY_LABEL ? '该配置项' : label;
}

/** Translate one backend validation detail (possibly `; `-joined) into Chinese. */
export function translateValidationDetail(detail: string): string {
	const trimmed = detail.trim();
	if (!trimmed) return '配置校验未通过。';
	if (/^ai\.base_url: must not embed credentials; set ai\.api_key instead$/i.test(trimmed)) {
		return '模型服务地址（Base URL）不能内嵌凭据；请改用 AI API 密钥字段。';
	}
	if (/^ai\.base_url: must not be empty when ai\.enabled is true$/i.test(trimmed)) {
		return '启用 AI 研判时模型服务地址不能为空。';
	}
	if (/is a bootstrap-only key/i.test(trimmed)) {
		const match = /^([a-z0-9_.]+)\s+is a bootstrap-only key/i.exec(trimmed);
		const key = match?.[1];
		if (key) {
			return `${configKeyLabel(key)}属于启动期只读项，不能通过设置或导入修改；请修改配置文件并重启 Sentinel 服务。`;
		}
		return '包含启动期只读项，不能通过设置或导入修改；请修改配置文件并重启 Sentinel 服务。';
	}
	if (/not valid TOML/i.test(trimmed)) {
		return 'TOML 格式无效，请检查语法与字段名。';
	}
	if (/unsupported secret key/i.test(trimmed)) {
		return '包含不支持的密钥项。';
	}
	if (/secret .* value is too long/i.test(trimmed)) {
		return '密钥值过长（最多 4096 个字符）。';
	}
	if (/unknown rule source/i.test(trimmed)) {
		return '未找到该规则源（名称未知）。';
	}
	const bareMaxCharacters = /^must be at most (\d+) characters$/i.exec(trimmed);
	if (bareMaxCharacters) {
		return `长度不能超过 ${bareMaxCharacters[1]} 个字符。`;
	}
	if (/^must not contain control characters$/i.test(trimmed)) {
		return '不能包含控制字符。';
	}
	if (/^must not be empty$/i.test(trimmed)) {
		return '不能为空。';
	}
	const bareMaxEntries = /^must have at most (\d+) entries$/i.exec(trimmed);
	if (bareMaxEntries) {
		return `条目数不能超过 ${bareMaxEntries[1]}。`;
	}
	const bareBetween = /^must be between ([0-9.]+) and ([0-9.]+)$/i.exec(trimmed);
	if (bareBetween) {
		return `必须在 ${bareBetween[1]} 到 ${bareBetween[2]} 之间。`;
	}
	if (/^must be a valid (?:visible-ASCII )?HTTP header value$/i.test(trimmed)) {
		return '必须是有效的可见 ASCII 文本（不能包含控制字符、换行或非 ASCII 字符）。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must use only ASCII letters, digits and -._~ when the URL contains \{auth_key\}$/i.test(trimmed)) {
		return '规则源地址含密钥占位符时，访问密钥只能包含 ASCII 字母、数字和 -._~（不能包含空格、斜杠、问号、#、% 等）。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must use \{auth_key\} as a complete path segment$/i.test(trimmed)) {
		return '规则源 URL 中的密钥占位符必须作为完整路径段出现一次，不能嵌在其他路径段、域名、查询参数或片段中。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must not be \. or \.\. when the URL contains \{auth_key\}$/i.test(trimmed)) {
		return '规则源地址含密钥占位符时，访问密钥不能是 . 或 ..。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must not contain '\{' or '\}'$/i.test(trimmed)) {
		return '访问密钥不能包含花括号 { 或 }。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must contain \{auth_key\} at most once$/i.test(trimmed)) {
		return '规则源 URL 中密钥占位符最多出现一次。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must not contain braces other than the \{auth_key\} placeholder$/i.test(trimmed)) {
		return '规则源 URL 不能包含除密钥占位符以外的花括号。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?query must not carry credential\/secret parameters/i.test(trimmed)) {
		return '规则源 URL 的查询参数不能携带凭据或密钥类参数，请改用访问密钥字段。';
	}
	if (/^(?:.+?:\s*(?:.+?\s+)?)?must be at most \d+ bytes$/i.test(trimmed)) {
		return '长度不能超过 4096 字节。';
	}
	if (/configuration could not be serialised to TOML/i.test(trimmed)) {
		return '配置无法序列化为 TOML。';
	}
	if (/stored configuration is not valid TOML/i.test(trimmed)) {
		return '已保存的配置快照不是有效 TOML。';
	}
	if (
		/^invalid type:|^missing field|^unknown field|^invalid value|^trailing characters|^expected/i.test(
			trimmed
		)
	) {
		return '请求体格式无效，请检查填写内容。';
	}
	const parts = trimmed
		.split('; ')
		.map((part) => part.trim())
		.filter(Boolean);
	const translated = parts.map((part) => {
		for (const rule of validationRules) {
			const match = rule.pattern.exec(part);
			if (match) return rule.format(match);
		}
		return /[\u4e00-\u9fff]/.test(part) ? part : '配置校验未通过，请检查填写内容。';
	});
	return translated.join('；');
}

export function sanitizeSettingsDetail(detail: string): string | null {
	let text = detail
		.replace(/https?:\/\/[^\s"'<>]+/gi, '服务地址')
		.replace(/\/(?:etc|var|run|usr|opt|srv|home|tmp|root|proc|sys|dev|lib|mnt|media|data)(?:\/[^\s,;:)]*)?/gi, '本地路径')
		.replace(/\b[\w.-]+\.(?:conf|sh|service|socket|sock|yaml|yml|toml|json|rules)\b/gi, '配置文件')
		.replace(/\bsentinel-control\.socket\b/gi, '服务控制组件')
		.replace(/\bsystemd-timesyncd\b|\bchronyc\b|\bchronyd?\b|\bntpsec\b/gi, '主机时间同步服务')
		.replace(/\btimedatectl\b/gi, '主机时间同步服务')
		.replace(/\bsystemctl\b/gi, '系统服务')
		.replace(/\bhelper\b/gi, '服务控制组件')
		.replace(/\bsuricata\b/gi, '检测引擎')
		.replace(/\bclickhouse\b/gi, '数据存储')
		.replace(/\bconnection refused\b/gi, '连接被拒绝')
		.replace(/\bconnection reset by peer\b/gi, '连接被重置')
		.replace(/\bpermission denied\b/gi, '权限不足')
		.replace(/\bno such file or directory\b/gi, '文件或目录不存在')
		.replace(/\bfailed to fetch\b|\bfetch failed\b|\bnetwork error\b/gi, '网络请求失败')
		.replace(/\btimed? out\b|\btimeout\b/gi, '超时')
		.replace(/\bfailed\b/gi, '失败')
		.replace(/\berror\b/gi, '错误')
		.replace(/\s+/g, ' ')
		.trim();
	text = text.replace(/^[:：\s]+/, '').replace(/[。.;；\s]+$/, '');
	if (!text || !/[\u4e00-\u9fff]/.test(text)) return null;
	const withoutAllowed = text.replace(
		/\b(?:Sentinel|NTP|HTTP|HTTPS|TLS|URL|CSV|IP|API|TOML|Syslog|ASCII)\b/gi,
		''
	);
	if (/[A-Za-z]{2,}/.test(withoutAllowed)) return null;
	return text;
}

export type SettingsErrorContext =
	| 'load'
	| 'patch'
	| 'apply'
	| 'export'
	| 'import'
	| 'syslogTest'
	| 'audit'
	| 'tokens';

/** Chinese error description for settings, audit, token and syslog calls. */
export function settingsErrorMessage(
	error: unknown,
	context: SettingsErrorContext = 'load'
): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return describeApiError(error);
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'anonymous') {
				return '开放模式匿名身份不能执行此操作，请登录具名管理员账号。';
			}
			return '当前账号无权执行配置管理操作（仅管理员）。';
		}
		if (error.status === 404) {
			if (context === 'tokens') return '令牌不存在或已被吊销。';
			return '请求的资源不存在或已被删除。';
		}
		if (error.status === 409) {
			const conflictDetail = (error.detail || '').trim();
			if (
				/^pending settings (?:draft|changes) must be applied before pushing NTP configuration to the host$/i.test(
					conflictDetail
				)
			) {
				return '存在尚未保存生效的配置更改，请先保存配置后再下发到主机。';
			}
			if (context === 'syslogTest') {
				return 'syslog 未启用：请先在配置中启用 syslog 并应用，再发送测试消息。';
			}
			return '操作冲突，请刷新后重试。';
		}
		if (error.status === 500) {
			if (error.code === 'apply_failed') {
				return '配置未应用，已保留当前生效配置；请修正后重试。';
			}
			return '服务暂不可用，请稍后重试。';
		}
		if (error.status === 503) {
			if (error.code === 'host_control_failed') {
				const reason = translateNtpControlError(error.detail || error.message);
				return `NTP 配置未应用到主机：${reason}（已保留当前生效配置；主机控制失败详情见审计日志）。`;
			}
			if (context === 'syslogTest') {
				const rawDetail = (error.detail || '').replace(/^test message failed:\s*/i, '');
				const detail = sanitizeSettingsDetail(rawDetail);
				return detail
					? `syslog 测试发送失败或收集端不可达：${detail}`
					: 'syslog 测试发送失败或收集端不可达。';
			}
			return '服务暂不可用，请稍后重试。';
		}
		if (error.status === 400) {
			const translated = translateValidationDetail(error.detail || error.message);
			if (context === 'import') return `导入校验失败：${translated}`;
			if (context === 'syslogTest') return `请求无效：${translated}`;
			return `校验失败：${translated}`;
		}
		return `请求失败（HTTP ${error.status}），请稍后重试。`;
	}
	if (error instanceof Error) return '无法连接服务，请确认服务已启动或联系管理员。';
	return '请求失败，请稍后重试。';
}
