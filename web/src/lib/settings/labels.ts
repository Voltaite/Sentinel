/**
 * Chinese labels for TOML sections, configuration keys and audit actions.
 * Only depends on the rule-source display helper so the diff parser and
 * formatters can share them.
 */
import { sourceDisplayName } from '../rules/format';

export const CONFIG_SECTION_LABELS: Record<string, string> = {
	server: '服务器（只读启动配置）',
	paths: '路径（只读启动配置）',
	'sensor': '传感器',
	capture: '采集',
	ingest: '事件采集管线',
	pcap: '抓包提取',
	'storage.sqlite': '本地存储（只读启动配置）',
	'storage.clickhouse': '数据存储',
	syslog: 'syslog 外发',
	geoip: '地理位置数据补充',
	behavior: '行为检测',
	anomaly: '协议异常',
	ai: 'AI 研判',
	rules: '规则调度',
	'rules.sources': '规则源',
	ntp: 'NTP 时间同步',
	suricata: '检测引擎（只读启动配置）',
	doctor: '诊断（只读启动配置）',
	auth: '认证与安全'
};

export const CONFIG_KEY_LABELS: Record<string, string> = {
	'sensor.id': '传感器 ID',
	'sensor.interface': '默认采集网卡',
	'sensor.home_net': '家庭网段',
	'server.bind': '监听地址（只读启动配置）',
	'server.web_root': 'Web 静态目录（只读启动配置）',
	'paths.data_dir': '数据目录（只读启动配置）',
	'paths.log_dir': '日志目录（只读启动配置）',
	'paths.run_dir': '运行目录（只读启动配置）',
	'paths.pcap_dir': '抓包根目录（只读启动配置）',
	'storage.sqlite.path': '本地存储文件路径（只读启动配置）',
	'suricata.binary': '检测引擎程序路径（只读启动配置）',
	'suricata.eve_socket': '事件接收地址（只读启动配置）',
	'suricata.socket_group': '事件接收属组（只读启动配置）',
	'suricata.command_socket': '控制通道地址（只读启动配置）',
	'suricata.config_path': '检测引擎配置文件路径（只读启动配置）',
	'suricata.reload_command': '重载命令（只读启动配置）',
	'doctor': '诊断阈值（只读启动配置）',

	'capture.interface': '采集网卡',
	'capture.mode': '采集模式',
	'capture.threads': '采集线程数',
	'capture.promisc': '混杂模式',
	'capture.ring_dir': '采集缓存目录',
	'ingest.queue_capacity': '事件队列容量',
	'ingest.eve_max_line_bytes': '事件单行上限（字节）',
	'ingest.accept_uids': '允许连接的 UID 列表',

	'pcap.mode': '抓包模式',
	'pcap.enabled': '启用抓包提取（旧字段）',
	'pcap.flows_dir': '抓包输出目录',
	'pcap.ring_dir': '抓包缓存目录（覆盖）',
	'pcap.retention_days': '保留天数',
	'pcap.max_bytes': '总容量预算（字节）',
	'pcap.per_flow_max_bytes': '单流上限（字节）',
	'pcap.disk_high_watermark': '磁盘高水位阈值',
	'pcap.extract_before_sec': '触发前保留秒数',
	'pcap.extract_after_sec': '触发后保留秒数',
	'pcap.full_capture_ring': '全流量缓存模式（旧字段）',
	'pcap.ring_file_bytes': '缓存单文件上限（字节）',
	'pcap.ring_max_files': '缓存每采集线程文件数',
	'pcap.ring_budget_bytes': '缓存总容量预算（字节）',

	'storage.clickhouse.url': '数据存储地址',
	'storage.clickhouse.database': '数据存储数据库',
	'storage.clickhouse.user': '数据存储用户',
	'storage.clickhouse.password': '数据存储密码',
	'storage.clickhouse.operation_timeout_ms': '操作超时（毫秒）',
	'storage.clickhouse.flush_interval_ms': '写入刷新间隔（毫秒）',
	'storage.clickhouse.flush_max_rows': '批量刷新行数',
	'storage.clickhouse.spool_max_bytes': '缓存字节上限',
	'storage.clickhouse.spool_max_files': '缓存文件上限',
	'storage.clickhouse.spool_dir': '缓存目录',

	'syslog.enabled': '启用 syslog 外发',
	'syslog.host': '收集端主机',
	'syslog.port': '收集端端口',
	'syslog.protocol': '传输协议',
	'syslog.facility': 'Facility',
	'syslog.tls_ca': 'CA 证书路径',
	'syslog.tls_cert': '客户端证书路径',
	'syslog.tls_key': '客户端私钥路径',
	'syslog.queue_capacity': '队列容量',
	'syslog.timeout_ms': '发送超时（毫秒）',
	'syslog.alert_url_template': '详情 URL 模板',
	'syslog.send_test_on_start': '启动时发送测试消息',
	'syslog.retry_attempts': '重试次数',
	'syslog.retry_backoff_ms': '重试退避（毫秒）',

	'geoip.enabled': '启用地理位置数据补充',
	'geoip.dir': '地理位置库目录',
	'geoip.warning_days': '过期预警天数',

	'behavior.enabled': '启用行为检测',
	'behavior.interval_secs': '行为分析周期（秒）',
	'behavior.lookback_secs': '行为分析回溯窗口（秒）',
	'behavior.cooldown_secs': '行为告警冷却时间（秒）',
	'behavior.query_timeout_ms': '行为分析查询超时（毫秒）',
	'behavior.max_alerts_per_run': '单次分析最多告警数',
	'behavior.beacon_enabled': '启用周期信标检测',
	'behavior.beacon_min_connections': '信标检测最少连接数',
	'behavior.beacon_max_jitter': '信标检测最大抖动比例',
	'behavior.dns_tunnel_enabled': '启用 DNS 隧道检测',
	'behavior.dns_tunnel_min_queries': 'DNS 隧道检测最少查询数',
	'behavior.dns_tunnel_min_entropy': 'DNS 隧道检测最小熵值',
	'behavior.mining_enabled': '启用疑似挖矿检测',
	'behavior.mining_min_connections': '挖矿检测最少连接数',
	'behavior.discovery_scan_enabled': '启用内网发现与端口扫描检测',
	'behavior.scan_min_ports': '端口扫描最少端口数',
	'behavior.scan_min_hosts': '扫描检测最少来源数',
	'behavior.scan_window_secs': '扫描检测时间窗口（秒）',
	'behavior.new_domain_enabled': '新增域名基线',
	'behavior.new_asn_enabled': '新增外联 ASN 基线',
	'behavior.new_fingerprint_enabled': '新增 TLS 指纹基线',
	'behavior.self_signed_enabled': '自签证书检测',
	'behavior.exfil_enabled': '长连接大流量外传检测',
	'behavior.exfil_min_duration_secs': '外传最小持续时间（秒）',
	'behavior.exfil_min_bytes': '外传最小上行字节数',
	'behavior.exfil_min_ratio': '外传最小出站占比',
	'behavior.baseline_seed_window_secs': '基线冷启动播种窗口（秒）',

	'anomaly.enabled': '启用协议异常告警',
	'anomaly.decode_enabled': '收录解码层异常',
	'anomaly.stream_enabled': '收录流层异常',
	'anomaly.applayer_enabled': '收录应用层异常',
	'anomaly.ignore_events': '忽略的事件列表',
	'anomaly.dedupe_window_secs': '去重冷却窗口（秒）',
	'anomaly.max_alerts_per_minute': '每分钟入库上限（条）',

	'ai.enabled': '启用 AI 研判',
	'ai.base_url': '模型服务地址（Base URL）',
	'ai.model': '模型名称',
	'ai.timeout_secs': '模型请求超时（秒）',
	'ai.max_output_tokens': '最大输出 Token 数',
	'ai.api_key': 'AI API 密钥',

	'rules.enabled': '启用每日规则更新',
	'rules.rules_dir': '规则版本目录',
	'rules.sources.name': '规则源名称',
	'rules.sources.url': '规则源 URL',
	'rules.sources.enabled': '规则源启用',
	'rules.sources.format': '规则源格式',
	'rules.sources.auth_key': '规则源访问密钥',
	'rules.sources_dir': '规则源缓存目录',
	'rules.staging_dir': '规则暂存目录',
	'rules.overrides_dir': '规则覆盖目录',
	'rules.daily_at': '每日更新时间',
	'rules.timezone': '调度时区',
	'rules.max_versions': '保留版本数',
	'rules.check_timeout_ms': '检查超时（毫秒）',
	'rules.min_rules_ratio': '最小规则比例',
	'rules.reload_settle_ms': '规则重载等待（毫秒）',
	'rules.reload_timeout_ms': '规则重载总超时（毫秒）',

	'ntp.enabled': '启用系统时间同步',
	'ntp.servers': 'NTP 服务器列表',

	'auth.require_auth': '要求认证',
	'auth.session_ttl_minutes': '会话有效期（分钟）',
	'auth.token_ttl_days': '令牌有效期（天）',
	'auth.cookie_secure': 'Cookie Secure',
	'auth.login_max_attempts': '登录失败上限',
	'auth.login_window_secs': '登录限速窗口（秒）',
	'auth.login_lockout_secs': '登录锁定时长（秒）',
	'auth.argon2_memory_kib': '口令校验内存（KiB）',
	'auth.argon2_iterations': '口令校验迭代次数',
	'auth.trusted_proxies': '可信代理'
};

export const UNKNOWN_CONFIG_KEY_LABEL = '配置项';

/** Human label for a dotted TOML key; unknown keys fall back to a generic label. */
export function configKeyLabel(key: string): string {
	const trimmed = key.trim();
	if (!trimmed) return UNKNOWN_CONFIG_KEY_LABEL;
	if (CONFIG_SECTION_LABELS[trimmed]) return CONFIG_SECTION_LABELS[trimmed];
	if (CONFIG_KEY_LABELS[trimmed]) return CONFIG_KEY_LABELS[trimmed];
	const unindexedKey = trimmed.replace(/\[\d+]$/, '');
	if (unindexedKey !== trimmed && CONFIG_KEY_LABELS[unindexedKey]) {
		return CONFIG_KEY_LABELS[unindexedKey];
	}
	const indexedSource = /^rules\.sources\[\d+]\.([a-z_]+)$/.exec(trimmed);
	if (indexedSource) {
		const mapped = CONFIG_KEY_LABELS[`rules.sources.${indexedSource[1]}`];
		if (mapped) return mapped;
	}
	// Diff/secret notes name the source directly, e.g.
	// `rules.sources.abuse.ch/feodotracker.auth_key`.
	const namedSource = /^rules\.sources\.(.+)\.([a-z_]+)$/.exec(trimmed);
	if (namedSource) {
		const mapped = CONFIG_KEY_LABELS[`rules.sources.${namedSource[2]}`];
		if (mapped) {
			if (namedSource[2] === 'auth_key') {
				const displayName = ruleSourceDisplayName(namedSource[1] ?? '');
				return displayName ? `${mapped}（${displayName}）` : mapped;
			}
			return mapped;
		}
	}
	return UNKNOWN_CONFIG_KEY_LABEL;
}

function ruleSourceDisplayName(name: string): string {
	const trimmed = name.trim();
	if (!trimmed) return '';
	const aliases: Record<string, string> = {
		et: 'et/open',
		et_open: 'et/open'
	};
	const candidate = aliases[trimmed] ?? trimmed;
	const direct = sourceDisplayName(candidate);
	if (direct && direct !== candidate) return direct;
	const underscore = candidate.replaceAll('_', '/');
	const normalized = sourceDisplayName(underscore);
	if (normalized && normalized !== underscore) return normalized;
	return '';
}

/** Label for a settings key reported by `applied_runtime` / `needs_restart`. */
export function settingKeyLabel(key: string): string {
	return configKeyLabel(key);
}

/** Known audit actions: raw backend `action` value plus customer-facing Chinese label. */
export const AUDIT_ACTIONS: ReadonlyArray<{ value: string; label: string }> = [
	{ value: 'auth.login', label: '登录' },
	{ value: 'auth.logout', label: '退出登录' },
	{ value: 'token.create', label: '创建 API 令牌' },
	{ value: 'token.delete', label: '吊销 API 令牌' },
	{ value: 'user.create', label: '创建用户' },
	{ value: 'user.password', label: '修改口令' },
	{ value: 'user.disable', label: '禁用用户' },
	{ value: 'user.reset', label: '重置用户口令（运维）' },
	{ value: 'user.reset_password', label: '管理员重置口令' },
	{ value: 'user.update', label: '更新用户' },
	{ value: 'alert.state', label: '告警处置' },
	{ value: 'alert.export', label: '导出告警' },
	{ value: 'alert.raw', label: '查看原始告警记录' },
	{ value: 'alert.payload', label: '查看告警载荷' },
	{ value: 'alert.ai.analyze', label: 'AI 研判' },
	{ value: 'alert.ai.ask', label: 'AI 追问' },
	{ value: 'alert.ai.clear', label: '清空 AI 研判' },
	{ value: 'suppression.create', label: '创建抑制规则' },
	{ value: 'suppression.delete', label: '删除抑制规则' },
	{ value: 'pcap.download', label: '下载抓包文件' },
	{ value: 'rules.update', label: '更新规则' },
	{ value: 'rules.check', label: '检查规则' },
	{ value: 'rules.rollback', label: '回滚规则' },
	{ value: 'system.restart_sentinel', label: '重启 Sentinel 服务' },
	{ value: 'system.reload_suricata', label: '重载检测规则' },
	{ value: 'system.ntp_apply', label: '应用时间同步配置' },
	{ value: 'system.ntp_resync', label: '重新同步主机时间' },
	{ value: 'settings.update', label: '保存配置' },
	{ value: 'settings.apply', label: '应用配置' },
	{ value: 'settings.rollback', label: '回滚配置' },
	{ value: 'settings.export', label: '导出配置' },
	{ value: 'settings.import', label: '导入配置' },
	{ value: 'settings.syslog_test', label: '测试 syslog' },
	{ value: 'asset.create', label: '创建资产' },
	{ value: 'asset.update', label: '更新资产' },
	{ value: 'asset.delete', label: '删除资产' },
	{ value: 'asset.network.add', label: '添加资产网段' },
	{ value: 'asset.network.remove', label: '移除资产网段' }
];

const AUDIT_ACTION_LABELS = new Map(AUDIT_ACTIONS.map((item) => [item.value, item.label]));

/** Chinese label for audit actions; unknown actions never expose their raw code. */
export function auditActionLabel(action: string): string {
	return AUDIT_ACTION_LABELS.get(action) ?? '其他操作';
}

/**
 * Resolve a customer-typed action filter (Chinese label or raw action value)
 * to the raw value used in the request. Unknown input is passed through.
 */
export function auditActionFilterValue(input: string): string {
	const trimmed = input.trim();
	if (!trimmed) return '';
	const byValue = AUDIT_ACTIONS.find((item) => item.value === trimmed);
	if (byValue) return byValue.value;
	const byLabel = AUDIT_ACTIONS.find((item) => item.label === trimmed);
	return byLabel ? byLabel.value : trimmed;
}

/** Bootstrap-only keys that cannot be changed through settings or import. */
export const BOOTSTRAP_READONLY_KEYS: { key: string; label: string }[] = [
	{ key: 'paths.data_dir', label: '数据目录' },
	{ key: 'paths.log_dir', label: '日志目录' },
	{ key: 'paths.run_dir', label: '运行目录' },
	{ key: 'paths.pcap_dir', label: '抓包根目录' },
	{ key: 'server.bind', label: '监听地址' },
	{ key: 'server.web_root', label: 'Web 静态目录' },
	{ key: 'storage.sqlite.path', label: '本地存储文件路径' },
	{ key: 'suricata.binary', label: '检测引擎程序路径' },
	{ key: 'suricata.eve_socket', label: '事件接收地址' },
	{ key: 'suricata.socket_group', label: '事件接收属组' },
	{ key: 'suricata.command_socket', label: '控制通道地址' },
	{ key: 'suricata.config_path', label: '检测引擎配置文件路径' },
	{ key: 'suricata.reload_command', label: '重载命令' },
	{ key: 'doctor', label: '诊断阈值' }
];
