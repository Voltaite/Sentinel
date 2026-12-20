/**
 * Chinese labels for TOML sections, configuration keys and audit actions.
 * Kept free of imports so the diff parser and formatters can share them.
 */

export const CONFIG_SECTION_LABELS: Record<string, string> = {
	server: '服务器（只读 bootstrap）',
	paths: '路径（只读 bootstrap）',
	'sensor': '传感器',
	capture: '采集',
	ingest: 'EVE 采集管线',
	pcap: 'PCAP 提取',
	'storage.sqlite': 'SQLite 存储（只读 bootstrap）',
	'storage.clickhouse': 'ClickHouse 存储',
	syslog: 'syslog 外发',
	geoip: 'GeoIP 富化',
	rules: '规则调度',
	'rules.sources': '规则源',
	ntp: 'NTP 时间同步',
	suricata: 'Suricata（只读 bootstrap）',
	doctor: '诊断（只读 bootstrap）',
	auth: '认证与安全'
};

export const CONFIG_KEY_LABELS: Record<string, string> = {
	'sensor.id': '传感器 ID',
	'sensor.interface': '默认采集网卡',
	'sensor.home_net': '家庭网段',
	'server.bind': '监听地址（bootstrap）',
	'server.web_root': 'Web 静态目录（bootstrap）',
	'paths.data_dir': '数据目录（bootstrap）',
	'paths.log_dir': '日志目录（bootstrap）',
	'paths.run_dir': '运行目录（bootstrap）',
	'paths.pcap_dir': 'PCAP 根目录（bootstrap）',
	'storage.sqlite.path': 'SQLite 文件路径（bootstrap）',
	'suricata.binary': 'Suricata 可执行文件（bootstrap）',
	'suricata.eve_socket': 'EVE socket（bootstrap）',
	'suricata.socket_group': 'Socket 属组（bootstrap）',
	'suricata.command_socket': '命令 socket（bootstrap）',
	'suricata.config_path': 'suricata.yaml 路径（bootstrap）',
	'suricata.reload_command': 'Reload 命令（bootstrap）',
	'doctor': '诊断阈值（bootstrap）',

	'capture.interface': '采集网卡',
	'capture.mode': '采集模式',
	'capture.threads': '采集线程数',
	'capture.promisc': '混杂模式',
	'capture.ring_dir': '采集 ring 目录',
	'ingest.queue_capacity': 'EVE 队列容量',
	'ingest.eve_max_line_bytes': 'EVE 单行上限（字节）',
	'ingest.accept_uids': '允许连接的 UID 列表',

	'pcap.mode': 'PCAP 模式',
	'pcap.enabled': '启用 PCAP 提取（旧字段）',
	'pcap.flows_dir': 'PCAP 输出目录',
	'pcap.ring_dir': 'PCAP ring 目录（覆盖）',
	'pcap.retention_days': '保留天数',
	'pcap.max_bytes': '总容量预算（字节）',
	'pcap.per_flow_max_bytes': '单流上限（字节）',
	'pcap.disk_high_watermark': '磁盘高水位阈值',
	'pcap.extract_before_sec': '触发前保留秒数',
	'pcap.extract_after_sec': '触发后保留秒数',
	'pcap.full_capture_ring': '全流量 ring 模式（旧字段）',
	'pcap.ring_file_bytes': 'ring 单文件上限（字节）',
	'pcap.ring_max_files': 'ring 每 worker 文件数',
	'pcap.ring_budget_bytes': 'ring 总容量预算（字节）',

	'storage.clickhouse.url': 'ClickHouse 地址',
	'storage.clickhouse.database': 'ClickHouse 数据库',
	'storage.clickhouse.user': 'ClickHouse 用户',
	'storage.clickhouse.password': 'ClickHouse 密码',
	'storage.clickhouse.operation_timeout_ms': '操作超时（毫秒）',
	'storage.clickhouse.flush_interval_ms': '写入刷新间隔（毫秒）',
	'storage.clickhouse.flush_max_rows': '批量刷新行数',
	'storage.clickhouse.spool_max_bytes': 'Spool 字节上限',
	'storage.clickhouse.spool_max_files': 'Spool 文件上限',
	'storage.clickhouse.spool_dir': 'Spool 目录',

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

	'geoip.enabled': '启用 GeoIP 富化',
	'geoip.dir': 'GeoIP 数据库目录',
	'geoip.warning_days': '过期预警天数',

	'rules.enabled': '启用每日规则更新',
	'rules.rules_dir': '规则版本目录',
	'rules.sources.name': '规则源名称',
	'rules.sources.url': '规则源 URL',
	'rules.sources.enabled': '规则源启用',
	'rules.sources.auth_key': '规则源 Auth-Key（密钥）',
	'rules.sources_dir': '规则源缓存目录',
	'rules.staging_dir': '规则暂存目录',
	'rules.overrides_dir': '规则覆盖目录',
	'rules.daily_at': '每日更新时间',
	'rules.timezone': '调度时区',
	'rules.max_versions': '保留版本数',
	'rules.check_timeout_ms': '检查超时（毫秒）',
	'rules.min_rules_ratio': '最小规则比例',
	'rules.reload_settle_ms': 'Reload 等待（毫秒）',

	'ntp.enabled': '启用系统时间同步',
	'ntp.servers': 'NTP 服务器列表',

	'auth.require_auth': '要求认证',
	'auth.session_ttl_minutes': '会话有效期（分钟）',
	'auth.token_ttl_days': '令牌有效期（天）',
	'auth.cookie_secure': 'Cookie Secure',
	'auth.login_max_attempts': '登录失败上限',
	'auth.login_window_secs': '登录限速窗口（秒）',
	'auth.login_lockout_secs': '登录锁定时长（秒）',
	'auth.argon2_memory_kib': 'Argon2 内存（KiB）',
	'auth.argon2_iterations': 'Argon2 迭代次数',
	'auth.trusted_proxies': '可信代理'
};

/** Human label for a dotted TOML key, or the key itself when unknown. */
export function configKeyLabel(key: string): string {
	const trimmed = key.trim();
	if (!trimmed) return key;
	if (CONFIG_SECTION_LABELS[trimmed]) return CONFIG_SECTION_LABELS[trimmed];
	if (CONFIG_KEY_LABELS[trimmed]) return CONFIG_KEY_LABELS[trimmed];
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
		if (mapped) return mapped;
	}
	return trimmed;
}

/** Label for a settings key reported by `applied_runtime` / `needs_restart`. */
export function settingKeyLabel(key: string): string {
	return configKeyLabel(key);
}

/** Chinese label for audit actions the backend currently records. */
export function auditActionLabel(action: string): string {
	switch (action) {
		case 'auth.login':
			return '登录';
		case 'auth.logout':
			return '退出登录';
		case 'token.create':
			return '创建 API 令牌';
		case 'token.delete':
			return '吊销 API 令牌';
		case 'user.create':
			return '创建用户';
		case 'user.password':
			return '修改密码';
		case 'user.disable':
			return '禁用用户';
		case 'user.reset':
			return '重置用户密码（CLI）';
		case 'user.reset_password':
			return '管理员重置口令';
		case 'user.update':
			return '更新用户';
		case 'alert.state':
			return '告警处置';
		case 'suppression.create':
			return '创建抑制规则';
		case 'suppression.delete':
			return '删除抑制规则';
		case 'pcap.download':
			return '下载 PCAP';
		case 'rules.update':
			return '更新规则';
		case 'rules.check':
			return '检查规则';
		case 'rules.rollback':
			return '回滚规则';
		case 'system.restart_sentinel':
			return '重启 Sentinel 服务';
		case 'system.reload_suricata':
			return '重载 Suricata 规则';
		case 'system.ntp_apply':
			return '下发 NTP 配置';
		case 'system.ntp_resync':
			return '重新同步主机时间';
		case 'settings.update':
			return '保存配置草稿';
		case 'settings.apply':
			return '应用配置';
		case 'settings.rollback':
			return '回滚配置';
		case 'settings.export':
			return '导出配置';
		case 'settings.import':
			return '导入配置';
		case 'settings.syslog_test':
			return '测试 syslog';
		case 'asset.create':
			return '创建资产';
		case 'asset.update':
			return '更新资产';
		case 'asset.delete':
			return '删除资产';
		case 'asset.network.add':
			return '添加资产网段';
		case 'asset.network.remove':
			return '移除资产网段';
		default:
			return action || '未知动作';
	}
}

/** Bootstrap-only keys that cannot be changed through settings or import. */
export const BOOTSTRAP_READONLY_KEYS: { key: string; label: string }[] = [
	{ key: 'paths.data_dir', label: '数据目录' },
	{ key: 'paths.log_dir', label: '日志目录' },
	{ key: 'paths.run_dir', label: '运行目录' },
	{ key: 'paths.pcap_dir', label: 'PCAP 根目录' },
	{ key: 'server.bind', label: '监听地址' },
	{ key: 'server.web_root', label: 'Web 静态目录' },
	{ key: 'storage.sqlite.path', label: 'SQLite 文件路径' },
	{ key: 'suricata.binary', label: 'Suricata 可执行文件' },
	{ key: 'suricata.eve_socket', label: 'EVE socket' },
	{ key: 'suricata.socket_group', label: 'Socket 属组' },
	{ key: 'suricata.command_socket', label: '命令 socket' },
	{ key: 'suricata.config_path', label: 'suricata.yaml 路径' },
	{ key: 'suricata.reload_command', label: 'Reload 命令' },
	{ key: 'doctor', label: '诊断阈值' }
];
