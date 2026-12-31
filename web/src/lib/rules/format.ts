import { ApiError, describeApiError, type Me, type RulesStatus } from '../api/client';

export interface BadgeMeta {
	label: string;
	className: string;
}

const neutral: BadgeMeta = {
	label: '未知',
	className: 'border border-line bg-sunken text-ink-3'
};

/** `RuleSourceView.status` values from the backend. */
export function sourceStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'success':
			return {
				label: '正常',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'not-modified':
			return { label: '未变更', className: 'border border-primary-line bg-primary-tint text-primary' };
		case 'cached':
			return {
				label: '缓存回退',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'needs_auth_key':
			return {
				label: '需要访问密钥',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'failed':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'disabled':
			return { label: '已禁用', className: neutral.className };
		case 'unknown':
			return { label: '未知', className: neutral.className };
		default:
			return { label: '未知', className: neutral.className };
	}
}

/** Stable DOM-safe token for a rule source status; never expose raw status keys. */
export function sourceStateToken(status: string): string {
	switch (status) {
		case 'success':
		case 'not-modified':
		case 'cached':
		case 'failed':
		case 'disabled':
			return status;
		case 'needs_auth_key':
			return 'needs-config';
		default:
			return 'unknown';
	}
}

/** Customer-facing functional name for a rule source key. */
export function sourceDisplayName(name: string): string {
	const trimmed = (name ?? '').trim();
	if (!trimmed) return '未知来源';
	switch (trimmed) {
		case 'et/open':
			return '通用威胁检测规则';
		case 'abuse.ch/sslbl-cert':
			return '恶意证书指纹规则';
		case 'abuse.ch/threatfox':
			return '恶意软件情报规则';
		case 'abuse.ch/urlhaus':
			return '恶意 URL 拦截规则';
		case 'pawpatrules':
			return '扩展检测规则';
		case 'the-hunters-ledger/open':
			return '威胁活动检测规则';
		case 'offseq/mirage':
			return '攻击者情报规则';
		case 'ipfire/dbl':
			return '恶意域名拦截规则';
		case 'julioliraup/antiphishing':
			return '钓鱼站点拦截规则';
		case 'ipsum':
			return '恶意扫描 IP 规则';
		case 'local':
			return '本地自定义规则';
		case 'abuse.ch/feodotracker':
			return '僵尸网络 C2 规则（历史兼容）';
		case 'abuse.ch/sslbl-ja3':
			return '恶意 TLS 指纹规则（历史兼容）';
		case 'behavior':
			return '行为检测规则';
		case 'protocol_anomaly':
			return '协议异常检测';
		default:
			return trimmed;
	}
}

const SOURCE_DISPLAY_KEYS = [
	'et/open',
	'abuse.ch/sslbl-cert',
	'abuse.ch/threatfox',
	'abuse.ch/urlhaus',
	'pawpatrules',
	'the-hunters-ledger/open',
	'offseq/mirage',
	'ipfire/dbl',
	'julioliraup/antiphishing',
	'ipsum',
	'local',
	'abuse.ch/feodotracker',
	'abuse.ch/sslbl-ja3',
	'behavior',
	'protocol_anomaly'
] as const;

export type RuleSourceCategory = 'ips' | 'url' | 'tool' | 'other';

/** Fixed display order for rule source groups; empty groups are omitted. */
export const RULE_SOURCE_CATEGORY_ORDER: readonly RuleSourceCategory[] = [
	'ips',
	'url',
	'tool',
	'other'
];

const RULE_SOURCE_CATEGORY_BY_NAME: Record<string, RuleSourceCategory> = {
	'et/open': 'ips',
	local: 'ips',
	pawpatrules: 'ips',
	'the-hunters-ledger/open': 'ips',
	'abuse.ch/urlhaus': 'url',
	'ipfire/dbl': 'url',
	'julioliraup/antiphishing': 'url',
	'abuse.ch/threatfox': 'tool',
	'abuse.ch/sslbl-cert': 'tool',
	'offseq/mirage': 'tool',
	ipsum: 'tool',
	'abuse.ch/feodotracker': 'tool',
	'abuse.ch/sslbl-ja3': 'tool'
};

/** Group a rule source key into one of the four customer-facing categories. */
export function ruleSourceCategory(name: string): RuleSourceCategory {
	const trimmed = (name ?? '').trim();
	return RULE_SOURCE_CATEGORY_BY_NAME[trimmed] ?? 'other';
}

export function ruleSourceCategoryLabel(category: RuleSourceCategory): string {
	switch (category) {
		case 'ips':
			return 'IPS 规则';
		case 'url':
			return 'URL';
		case 'tool':
			return '恶意工具';
		default:
			return '其他';
	}
}

export interface RuleSourceGroupEntry<T> {
	source: T;
	index: number;
}

export interface RuleSourceGroup<T> {
	category: RuleSourceCategory;
	label: string;
	entries: RuleSourceGroupEntry<T>[];
}

/**
 * Group configured sources in the fixed category order, keeping the original
 * source index for row test ids and omitting categories with no sources.
 */
export function groupRuleSources<T extends { name: string }>(
	sources: readonly T[]
): RuleSourceGroup<T>[] {
	const buckets = new Map<RuleSourceCategory, RuleSourceGroup<T>>();
	for (const category of RULE_SOURCE_CATEGORY_ORDER) {
		buckets.set(category, {
			category,
			label: ruleSourceCategoryLabel(category),
			entries: []
		});
	}
	sources.forEach((source, index) => {
		const bucket = buckets.get(ruleSourceCategory(source.name));
		bucket?.entries.push({ source, index });
	});
	return RULE_SOURCE_CATEGORY_ORDER.map((category) => buckets.get(category)).filter(
		(group): group is RuleSourceGroup<T> => Boolean(group && group.entries.length > 0)
	);
}

/** Resolve a customer-facing source display name back to its raw source key. */
export function sourceKeyFromDisplayName(name: string): string | null {
	const trimmed = (name ?? '').trim();
	if (!trimmed) return null;
	for (const key of SOURCE_DISPLAY_KEYS) {
		if (sourceDisplayName(key) === trimmed) return key;
	}
	return null;
}

/**
 * Short functional description for a known rule source, shown under the source
 * name in the settings and rules pages. Unknown or custom sources return
 * `null` so the UI renders nothing instead of guessing.
 */
export function sourceDescription(name: string): string | null {
	const trimmed = (name ?? '').trim();
	if (!trimmed) return null;
	switch (trimmed) {
		case 'et/open':
			return '覆盖常见攻击与恶意行为的通用检测规则';
		case 'abuse.ch/sslbl-cert':
			return '按 TLS 证书指纹拦截已知恶意证书';
		case 'abuse.ch/threatfox':
			return '按 IP、域名、URL 等指标识别恶意软件活动';
		case 'abuse.ch/urlhaus':
			return '精确匹配并拦截恶意 URL';
		case 'pawpatrules':
			return '覆盖恶意工具、脆弱系统、横向移动与影子 IT 等可疑流量';
		case 'the-hunters-ledger/open':
			return '基于公开恶意活动调查补充威胁检测规则';
		case 'offseq/mirage':
			return '按蜜罐观测到的攻击者地址、请求路径与 User-Agent 匹配';
		case 'ipfire/dbl':
			return '按域名匹配恶意软件、钓鱼与不良内容站点';
		case 'julioliraup/antiphishing':
			return '按域名与 URL 匹配钓鱼站点';
		case 'ipsum':
			return '汇总高风险 IP，拦截扫描与滥用主机';
		case 'local':
			return '由部署方自行维护的本地规则';
		case 'abuse.ch/feodotracker':
			return '拦截僵尸网络命令与控制地址（历史兼容来源）';
		case 'abuse.ch/sslbl-ja3':
			return '按 TLS 客户端指纹拦截已知恶意程序（历史兼容来源）';
		case 'behavior':
			return '按通信行为特征识别周期信标、隧道、挖矿与扫描等异常活动';
		case 'protocol_anomaly':
			return '检测引擎对畸形报文、流状态异常和协议解析错误生成的告警，不依赖特征规则';
		default:
			return null;
	}
}

/** Human label for `RuleSourceView.format` / `SettingsRuleSource.format`. */
export function sourceFormatLabel(format: string): string {
	switch (format) {
		case 'rules':
			return '检测规则';
		case 'tar.gz':
			return '规则归档';
		case 'feodo-csv':
			return 'CSV 威胁列表';
		case 'ip-list':
			return 'IP / CIDR 列表';
		default:
			return '未知格式';
	}
}

const RULE_MESSAGE_FALLBACK = '操作失败，请检查服务状态或联系管理员';
const MAX_RULE_MESSAGE_INPUT = 1024;
const MAX_RULE_MESSAGE_OUTPUT = 320;

const RULE_SOURCE_KEYS = [
	'abuse.ch/sslbl-cert',
	'abuse.ch/feodotracker',
	'abuse.ch/threatfox',
	'abuse.ch/urlhaus',
	'abuse.ch/sslbl-ja3',
	'et/open',
	'pawpatrules',
	'the-hunters-ledger/open',
	'offseq/mirage',
	'ipfire/dbl',
	'julioliraup/antiphishing',
	'ipsum',
	'behavior',
	'protocol_anomaly'
] as const;

function escapeRegExp(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function replaceSourceKeys(text: string): string {
	let result = text;
	// Precise token boundaries stop short keys such as `et/open` from matching
	// inside `net/open`, and case-insensitive matching keeps the raw key hidden.
	for (const key of RULE_SOURCE_KEYS) {
		const pattern = new RegExp(
			`(?<![A-Za-z0-9_./-])${escapeRegExp(key)}(?![A-Za-z0-9_./-])`,
			'gi'
		);
		result = result.replace(pattern, sourceDisplayName(key));
	}
	// `local` is also an ordinary English word and a hostname prefix
	// (`localhost`), so only treat it as a source key in explicit `local: ...`
	// source-error contexts.
	result = result.replace(
		/(^|[\s(])local(?=\s*:)/gi,
		(_match, prefix: string) => `${prefix}${sourceDisplayName('local')}`
	);
	return result;
}

/** Specific lifecycle/source/sensor messages that must run before key mapping. */
const RULE_MESSAGE_PATTERNS: Array<[RegExp, string]> = [
	[/\bno rule difference;\s*current ruleset verified\b/gi, '规则无变化，当前规则集已验证'],
	[
		/\bno rule difference;\s*current ruleset is waiting for Suricata verification\b/gi,
		'规则无变化，当前规则集等待检测引擎验证'
	],
	[/\bno rule difference;\s*nothing to reload\b/gi, '规则无变化，无需重新加载'],
	[
		/\bcheck only:\s*\+(\d+)\s*-(\d+)\s*~(\d+)\s*SIDs?,\s*(\d+)\s*rules\b/gi,
		'仅检查：新增 $1、删除 $2、变更 $3 条规则，共 $4 条规则'
	],
	[
		/\bupdated to (\S+?):\s*\+(\d+)\s*-(\d+)\s*~(\d+)\s*SIDs?,\s*(\d+)\s*rules\b/gi,
		'已更新到版本 $1：新增 $2、删除 $3、变更 $4 条规则，共 $5 条规则'
	],
	[/\s*\[installed,\s*waiting for Suricata verification\]/gi, '（已安装，等待检测引擎验证）'],
	[/\s*\(forced\)/gi, '（强制更新）'],
	[/\brolled back to (\S+) but command socket failed(?::\s*[\s\S]*)?/gi, '已回滚到版本 $1，但服务控制通道不可用'],
	[/\brolled back to (\S+) but reload failed(?::\s*[\s\S]*)?/gi, '已回滚到版本 $1，但重新加载检测引擎失败'],
	[
		/\brolled back to (\S+) but (\d+) rules failed;\s*restoring [^;]*/gi,
		'已回滚到版本 $1，但有 $2 条规则校验失败，已恢复原版本'
	],
	[
		/\brolled back to ([^,;\s]+),\s*(\d+|\?) rules loaded,\s*(\d+) failed\b/gi,
		'已回滚到版本 $1，已加载 $2 条规则，$3 条失败'
	],
	[/\brolled back to ([^,;\s]+);\s*Suricata is not running\b/gi, '已回滚到版本 $1；检测引擎未运行'],
	[
		/\bSuricata is not running;\s*(\S+)\s+takes effect on the next start\b/gi,
		'检测引擎未运行，版本 $1 将在下次启动时生效'
	],
	[/\brolled back to (\S+)/gi, '已回滚到版本 $1'],
	[/\bno current ruleset to roll back from\b/gi, '当前没有可回滚的规则集'],
	[/\bno previous ruleset version is available\b/gi, '没有可用的上一版本'],
	[/\bno previous version;\s*removed current\b/gi, '没有上一版本，已移除当前版本'],
	[/\bthe local overrides removed every rule\b/gi, '本地覆盖移除了所有规则，请检查本地规则'],
	[/\bno source produced rules;\s*keeping the last good ruleset\b/gi, '所有规则源均未提供规则，已保留当前规则集'],
	[
		/\bno source produced rules:\s*enabled sources require an Auth-Key;\s*configure auth_key or disable the source\b/gi,
		'已启用的规则源需要配置访问密钥，请配置访问密钥或停用对应规则源'
	],
	[/\bno source produced rules\b/gi, '所有规则源均未提供规则'],
	[/\bno rule source is enabled\b/gi, '未启用任何规则源'],
	[/\bpayload contains no rules\b/gi, '未获取到有效规则'],
	[/\bno usable payload\b/gi, '未获取到可用内容'],
	[
		/\bcandidate has (\d+) rules,\s*below (\d+)% of the last accepted (\d+) \(minimum (\d+)\);\s*keeping last good\b/gi,
		'候选规则数量 $1 条，低于上次已接受版本 $3 条的 $2%（最低 $4 条），已保留当前规则'
	],
	[
		/source URL query carries a credential-like parameter;\s*move it to \[\[rules\.sources\]\] auth_key/gi,
		'规则源地址包含敏感参数，请改用访问密钥配置'
	],
	[/\bsource URL is not https:\/\/[^\n]*?\bfor a test mirror\)?/gi, '规则源地址必须使用 HTTPS'],
	[/\b304 Not Modified but no cached payload exists\b/gi, '规则源无新内容且没有可用缓存'],
	[/\b(\d+) bytes exceeds the (\d+) byte limit\b/gi, '规则源内容超过大小上限'],
	[/\brefusing archive member [^:]+:\s*/gi, '规则源压缩包包含不安全的文件，'],
	[/\binvalid archive:\s*/gi, '规则源压缩包无法解析：'],
	[/\binvalid source URL\b/gi, '规则源地址无效'],
	[/\binvalid redirect target\b/gi, '规则源重定向地址无效'],
	[/\bmore than \d+ redirects\b|\bredirect loop\b/gi, '规则源重定向异常'],
	[/\bauth_key is not valid for the \{\{?auth_key\}?\} URL placeholder\b/gi, '访问密钥格式不符合规则源地址要求'],
	[/\binvalid auth_key header value\b/gi, '访问密钥格式无效'],
	[/\bsource state:\s*/gi, '规则源状态记录异常：'],
	[/\bnot a Suricata rule\b/gi, '不是有效的检测规则'],
	[/\bsuricata -T reported (\d+) failed rules,\s*above rules\.max_failed_rules=(\d+)\b/gi, '规则校验发现 $1 条失败规则，超过允许上限 $2 条'],
	[/\bsuricata -T reported (\d+) failed rules(?:,[^.;]*)?/gi, '规则校验发现 $1 条失败规则'],
	[/\bsuricata -T could not run(?::\s*[\s\S]*)?/gi, '规则校验无法执行'],
	[/\bsuricata -T failed\b/gi, '规则校验失败'],
	[/\bsuricata -T rejected the candidate(?:\s*\(exit [^)]+\))?(?::\s*[\s\S]*)?/gi, '规则校验未通过'],
	[/\bcannot use the Suricata command socket(?::\s*[\s\S]*)?/gi, '无法使用检测引擎服务控制通道'],
	[/\breload failed(?::\s*[\s\S]*)?/gi, '重新加载检测引擎失败'],
	[/\brolling back\b/gi, '正在回滚'],
	[/\brules? update timed out after (\d+)s\b/gi, '规则更新超时（$1 秒）'],
	[/\brules? rollback timed out after (\d+)s\b/gi, '规则回滚超时（$1 秒）'],
	[/\bwaiting for Suricata verification\b/gi, '等待检测引擎验证'],
	[/\bcannot write version (\S+?):\s*[\s\S]*/gi, '无法写入版本 $1 的数据'],
	[/\bcannot switch current to (\S+?):\s*[\s\S]*/gi, '无法切换到版本 $1'],
	[/\bcannot mark (\S+?) accepted:\s*[\s\S]*/gi, '无法确认版本 $1 已接受'],

	// Sensor/runtime alert messages.
	[
		/\bSuricata kernel_drops=(\d+) in the latest stats record\b/gi,
		'检测引擎最近统计出现内核丢包（$1 次）'
	],
	[/\bno EVE events for (\d+)s \(last event at [^)]*\)/gi, '已有 $1 秒未收到事件'],
	[/\bno EVE events for (\d+)s\b/gi, '已有 $1 秒未收到事件'],
	[/\bno EVE events since observation started (\d+)s ago\b/gi, '自监控启动以来 $1 秒内未收到事件'],
	[/\bno EVE events have been recorded\b/gi, '尚未收到任何事件'],
	[/\bno EVE events\b/gi, '未收到事件'],
	[/\bGeoIP city\/ASN database is older than geoip\.warning_days\b/gi, '地理位置数据已过期，请更新地理位置数据'],
	[/\bcapture interface (\S+) is down\b/gi, '采集网卡 $1 异常断开'],
	[/\bdisk usage .*? is at or above the ([0-9.]+)% threshold\b/gi, '磁盘使用率已达到或超过 $1% 阈值'],
	[/\brule update\/reload failed:\s*/gi, '规则更新或重新加载失败：'],
	[/\bthe last rule update\/reload failed\b/gi, '最近一次规则更新或重新加载失败'],
	[/\bClickHouse is unavailable:\s*/gi, '数据存储暂不可用：'],
	[/\bClickHouse is unavailable\b/gi, '数据存储暂不可用'],
	[/\bschema error\s*\(required tables:[^)]*\)/gi, '数据结构未就绪'],
	[/\bschema error\b/gi, '数据结构未就绪'],
	[/\bClickHouse error:\s*/gi, '数据存储异常：']
];

/** Config keys, table names and remaining technical vocabulary. */
const RULE_TECH_PATTERNS: Array<[RegExp, string]> = [
	[/\brules\.sources(?:\[[^\]]*\])?(?:\.[A-Za-z0-9_.]+)?/gi, '规则源配置'],
	[/\bstorage\.clickhouse(?:\.[A-Za-z0-9_]+)?/gi, '数据存储配置'],
	[/\brules\.max_failed_rules\b/gi, '失败规则上限'],
	[/\brules\.min_rules_ratio\b/gi, '最小规则比例'],
	[/\brules\.allow_insecure_http\b/gi, '规则源安全策略'],
	[/\brules\.enabled\b/gi, '规则调度开关'],
	[/\brules\.reload_settle_ms\b/gi, '规则加载等待时间'],
	[/\brules\.reload_timeout_ms\b/gi, '规则重载总超时'],
	[/\brules\.check_timeout_ms\b/gi, '规则校验超时'],
	[/\bpcap\.disk_high_watermark\b/gi, '磁盘水位阈值'],
	[/\bgeoip\.warning_days\b/gi, '地理位置库有效期'],
	[/\b(?:pcap|capture)\.ring_dir\b/gi, '抓包缓存目录'],
	[/\bsystem\.(?:parts|disks)\b/gi, '存储空间信息'],
	[/\brule_sids\b/gi, '规则编号'],
	[/\brule_sources\b/gi, '规则源状态'],
	[/\brule_updates\b/gi, '规则更新记录'],
	[/\bschema_migrations\b/gi, '数据结构版本'],
	[/\bsensor_stats\b/gi, '传感器统计'],
	[/\bclickhouse_storage\b/gi, '数据存储状态'],
	[/\bkernel_drops\b/gi, '内核丢包'],
	[/\bmanifest\.json\b/gi, '版本摘要'],
	[/\brules\.jsonl\b/gi, '规则数据'],
	[/\bstatus\.json\b/gi, '状态记录'],
	[/\bsentinel\.rules\b/gi, '规则文件'],
	[/\bauth[-_ ]?key\b/gi, '访问密钥'],
	[/\b[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\b/gi, '相关配置'],
	[/\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/gi, '相关配置'],

	// Remaining technical vocabulary.
	[/\bsuricata -T\b/gi, '规则校验'],
	[/\bsuricata\b/gi, '检测引擎'],
	[/\bclickhouse\b/gi, '数据存储'],
	[/\beve\b/gi, '事件'],
	[/\bcommand socket\b/gi, '服务控制通道'],
	[/\bsocket\b/gi, '服务控制通道'],
	[/\bsids?\b/gi, '规则编号'],
	[/\bupdated\b/gi, '已更新'],
	[/\bupdates?\b/gi, '更新'],
	[/\brollback\b/gi, '回滚'],
	[/\breload\b/gi, '重新加载'],
	[/\brules?\b/gi, '规则'],
	[/\bsources?\b/gi, '规则源'],
	[/\bversions?\b/gi, '版本'],
	[/\bconfig(?:uration)?\b/gi, '配置'],
	[/\bfiles?\b/gi, '文件'],
	[/\bdirector(?:y|ies)\b/gi, '目录'],
	[/\bpaths?\b/gi, '路径'],
	[/\bupstream\b/gi, '上游'],
	[/\brequest failed\b/gi, '请求失败'],
	[/\bconnection refused\b|\bconnection failed\b/gi, '连接失败'],
	[/\bpermission denied\b|\bdenied\b/gi, '权限不足'],
	[/\bauthentication failed\b|\bauthentication\b/gi, '认证失败'],
	[/\bno such file or directory\b|\bnot found\b/gi, '未找到'],
	[/\btimed out\b|\btimeout\b/gi, '超时'],
	[/\brequest(?:ed)?\b/gi, '请求'],
	[/\bresponse\b/gi, '响应'],
	[/\bconnection\b/gi, '连接'],
	[/\bnetwork\b/gi, '网络'],
	[/\bunavailable\b/gi, '不可用'],
	[/\binvalid\b/gi, '无效'],
	[/\bmissing\b/gi, '缺失'],
	[/\bunsupported\b/gi, '不支持'],
	[/\bunknown\b/gi, '未知'],
	[/\brequired\b/gi, '需要'],
	[/\bunexpected\b/gi, '异常'],
	[/\bpanic\b/gi, '异常'],
	[/\bfailed to\b/gi, '无法'],
	[/\bfailed\b|\bfailure\b|\bfail\b/gi, '失败'],
	[/\berror\b/gi, '错误'],
	[/\bquery\b/gi, '查询'],
	[/\bpayload\b/gi, '内容'],
	[/\bexit\s+code\b/gi, '退出码'],
	[/\bexit\b/gi, '退出码'],
	[/\bno\b/gi, '无']
];

function translateRuleMessage(message: string): string {
	let text = message;

	// Strip upstream HTTP bodies before doing any other cleanup.
	text = text.replace(/\bHTTP\s+(\d{3})\s+without\s+Location\b/gi, '规则源重定向异常（状态码 $1）');
	text = text.replace(/\bHTTP\s+(\d{3})\s*:\s*[\s\S]*/i, '规则源请求失败（状态码 $1）');
	text = text.replace(/\bHTTP\s+(\d{3})\b/gi, '状态码 $1');

	// Full phrases first: key replacement must never rewrite "the local
	// overrides..." before the complete message mapping gets a chance to match.
	for (const [pattern, replacement] of RULE_MESSAGE_PATTERNS) {
		text = text.replace(pattern, replacement);
	}

	// Replace known source keys and upstream brand names with functional names.
	text = replaceSourceKeys(text);
	text = text.replace(/\b(?:abuse\.ch|et)\/[A-Za-z0-9._-]+/gi, '规则源');
	text = text.replace(/\b(?:et\s+open|emerging\s+threats|emergingthreats)\b/gi, '规则源');
	text = text.replace(/\b(?:urlhaus|threatfox|sslbl|feodotracker|feodo\s+tracker|ipsum|abuse\.ch)\b/gi, '规则源');
	text = text.replace(/\b(?:maxmind|geolite|db-?ip)\b/gi, '地理位置数据');

	for (const [pattern, replacement] of RULE_TECH_PATTERNS) {
		text = text.replace(pattern, replacement);
	}

	// Remove URLs, file paths and command lines.
	text = text.replace(/https?:\/\/[^\s"'<>]+/gi, '上游地址');
	text = text.replace(/\b(?:[a-z0-9-]+\.)+(?:ch|net|com|org|io|test)\b/gi, '上游地址');
	text = text.replace(
		/\/(?:var|etc|home|tmp|run|usr|opt|srv|root|proc|sys|dev|lib|mnt|media|data)(?:\/[^\s,;:)]+)*/gi,
		'本地文件'
	);
	text = text.replace(/[A-Za-z]:\\[^\s,;)]+/g, '本地文件');
	text = text.replace(
		/\b[\w.-]+(?:\/[\w.-]+)*\.(?:sh|py|rs|jsonl|yaml|yml|toml|conf|log|sock)\b/gi,
		'本地文件'
	);
	text = text.replace(/\b(?:systemctl|journalctl|pkill|killall|kill)\b[^\n.;,]*/gi, '服务控制命令');
	text = text.replace(/\b(?:sentinel|clickhouse-client|curl|wget|bash|sh|zstd)\b[^\n.;,]*/gi, '服务命令');
	text = text.replace(/\s--[a-z0-9-]+(?:=\S+)?/gi, '');

	text = text.replace(/\s+/g, ' ').trim();
	return text;
}

/**
 * Convert a backend rule/source message into a customer-facing Chinese string.
 * Known engine/database terms and technical details are replaced or removed;
 * anything that still looks like an implementation detail falls back to a
 * generic, visible failure message.
 */
export function displayRuleMessage(
	message: string | null | undefined,
	fallback = RULE_MESSAGE_FALLBACK
): string {
	if (!message) return '';
	const trimmed = message.trim();
	if (!trimmed) return '';
	const bounded =
		trimmed.length > MAX_RULE_MESSAGE_INPUT ? trimmed.slice(0, MAX_RULE_MESSAGE_INPUT) : trimmed;
	const cleaned = translateRuleMessage(bounded);
	if (!cleaned) return fallback;
	if (cleaned.length > MAX_RULE_MESSAGE_OUTPUT) return fallback;
	if (!/[\u3400-\u9fff]/.test(cleaned)) return fallback;
	const withoutAllowedAcronyms = cleaned.replace(/\b(?:HTTPS?|TLS|URL|CSV|IP|C2|DNS|API)\b/gi, '');
	const residualTechnical =
		/(?:suricata|clickhouse|\beve\b|auth[-_ ]?key|\bsocket\b|kernel_drops|rule_sids?|rule_sources?|rule_updates?|\bschema\b|manifest\.json|rules\.jsonl|status\.json|https?:\/\/|\/(?:var|etc|home|tmp|run|usr|opt)\/|[A-Za-z]:\\|[a-z][a-z0-9]*_[a-z0-9_]+|(?:^|[\s(])(?:error|failed|failure|invalid|cannot|timeout|query|exception|panic|stack|sqlx|reqwest|serde)\b)/i;
	const residualData =
		/(?:\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|\[?[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}\]?(?::\d+)?\b|\b\d{8,}\b|\b[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\.(?:json|jsonl|rules|yaml|yml|log|sock|sh|py|rs|toml|conf)\b|(?:^|[\s("'`])\/(?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]*)/i;
	const residualEnglish = /[A-Za-z]{2,}/;
	if (
		residualTechnical.test(cleaned) ||
		residualData.test(cleaned) ||
		residualEnglish.test(withoutAllowedAcronyms)
	) {
		return fallback;
	}
	return cleaned;
}

/** `RuleUpdateView.status` values from the backend. */
export function updateStatusMeta(status: string): BadgeMeta {
	switch (status) {
		case 'success':
			return {
				label: '成功',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'partial':
			return {
				label: '部分成功',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		case 'failed':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'error':
			return { label: '错误', className: 'border border-danger-line bg-danger-bg text-danger' };
		case 'rolled-back':
			return {
				label: '已回滚',
				className: 'border border-warn-line bg-warn-bg text-warn'
			};
		default:
			return { label: '未知', className: neutral.className };
	}
}

/** `RuleTaskView.state` values from the backend. */
export function taskStateMeta(state: string): BadgeMeta {
	switch (state) {
		case 'running':
			return { label: '进行中', className: 'border border-primary-line bg-primary-tint text-primary' };
		case 'success':
			return {
				label: '成功',
				className: 'border border-ok-line bg-ok-bg text-ok'
			};
		case 'failed':
			return { label: '失败', className: 'border border-danger-line bg-danger-bg text-danger' };
		default:
			return { label: '未知', className: neutral.className };
	}
}

export function taskKindLabel(kind: string): string {
	switch (kind) {
		case 'update':
			return '规则更新';
		case 'check':
			return '规则检查';
		case 'rollback':
			return '规则回滚';
		default:
			return '任务';
	}
}

/** Whether the page should keep polling `GET /api/v1/rules` for progress. */
export function shouldPollRules(status: RulesStatus | null | undefined): boolean {
	return status?.task?.state === 'running';
}

/**
 * Rule updates, checks and rollbacks are admin-only on the backend. The
 * effective role already applies token scope, so use `effective_role`.
 */
export function canManageRules(user: Pick<Me, 'effective_role'> | null | undefined): boolean {
	return user?.effective_role === 'admin';
}

export function rulesReadOnlyReason(
	user: Pick<Me, 'effective_role'> | null | undefined
): string {
	if (!user) return '未登录或会话不可用，无法执行规则更新与回滚。';
	if (user.effective_role === 'admin') return '';
	if (user.effective_role === 'viewer') {
		return '当前账号为只读账号，可查看规则集与源状态，仅管理员可执行规则更新、检查与回滚。';
	}
	return '当前账号为分析员账号，可查看规则集与源状态，仅管理员可执行规则更新、检查与回滚。';
}

/**
 * Shared refresh failure semantics: keep existing data and show an inline
 * error when data is already present, otherwise show the full error state.
 */
export function describeRefreshFailure(
	hadData: boolean,
	message: string
): { keepData: boolean; inlineError: string | null; fullError: string | null } {
	if (hadData) {
		return { keepData: true, inlineError: message, fullError: null };
	}
	return { keepData: false, inlineError: null, fullError: message };
}

/** Known actionable backend 4xx details mapped to customer-facing Chinese. */
function translateRuleApiDetail(status: number, detail: string): string | null {
	const lower = detail.trim().toLowerCase();
	if (!lower) return null;
	if (
		lower.includes('window contains more than') &&
		lower.includes('distinct signatures')
	) {
		return '命中规则范围过大，请缩小时间范围或按传感器筛选';
	}
	if (lower.includes('daily trend exceeds') && lower.includes('rows')) {
		return '每日趋势数据过多，请缩小时间范围或减小每页条数';
	}
	if (lower.includes('rule diff exceeds the supported limit')) {
		return '规则差异内容过多，请选择更接近的版本对比或使用管理员命令行';
	}
	if (lower.includes('is already running')) {
		return '已有规则或服务任务正在运行，请稍后重试';
	}
	if (
		lower.includes('was not found') ||
		lower.includes('is not readable') ||
		lower.includes('no current rule version')
	) {
		return '请求的规则版本不存在或已不可用';
	}
	if (status === 400) return '请求参数无效，请调整筛选条件后重试';
	if (status === 404) return '请求的内容不存在或已不可用';
	if (status === 409) return '操作冲突，请稍后重试';
	return '请求无法完成，请检查输入后重试';
}

/**
 * Customer-facing message for a rule/sensor API failure. Structured 4xx status
 * semantics are preserved while backend details are translated or replaced so
 * actionable 400/404/409 messages are not swallowed into a generic fallback.
 */
export function displayRuleApiError(
	error: unknown,
	fallback = RULE_MESSAGE_FALLBACK
): string {
	if (error instanceof ApiError) {
		if (error.status === 401) return '登录状态已失效，请重新登录';
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return '凭证已过期，请刷新页面或重新登录';
			return '当前账号无权执行此操作';
		}
		if (error.status === 503) return '数据服务暂不可用，请稍后重试';
		if (error.status >= 500) return fallback;
		if (error.status >= 400) {
			const translated =
				translateRuleApiDetail(error.status, error.detail || error.message) ??
				'请求无法完成，请检查输入后重试';
			return `请求失败（HTTP ${error.status}）：${translated}`;
		}
		return fallback;
	}
	if (
		error &&
		typeof error === 'object' &&
		'name' in error &&
		(error as { name?: unknown }).name === 'AbortError'
	) {
		return '请求已取消';
	}
	return fallback;
}

/** Chinese message for a failed rule action; 409 is the common busy conflict. */
export function ruleActionErrorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.status === 409) {
			return '已有规则更新或回滚任务正在运行，请等待完成后再试。';
		}
		if (error.status === 403) {
			if (error.code === 'csrf_failed') return describeApiError(error);
			if (error.code === 'forbidden') return '当前账号无权执行规则更新或回滚（仅管理员）。';
		}
	}
	return displayRuleApiError(error);
}
