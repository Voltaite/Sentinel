import { describe, expect, it } from 'vitest';

import { sanitizeConfigTomlForDisplay } from './diff';

describe('sanitizeConfigTomlForDisplay', () => {
	it('cleans sections, keys, values, secrets and paths for display', () => {
		const toml = [
			'[storage.clickhouse]',
			'url = "https://data.example.test:8123"',
			'password = "***"',
			'[rules.sources]',
			'name = "et/open"',
			'format = "tar.gz"',
			'url = "https://rules.emergingthreats.net/open/emerging.rules.tar.gz"',
			'[behavior]',
			'enabled = true',
			'interval_secs = 300',
			'beacon_max_jitter = 0.25',
			'scan_window_secs = 60',
			'[ai]',
			'api_key = "sk-should-be-masked"',
			'[suricata]',
			'config_path = "/etc/suricata/suricata.yaml"'
		].join('\n');
		const display = sanitizeConfigTomlForDisplay(toml);
		expect(display).toContain('[数据存储]');
		expect(display).toContain('数据存储地址 = "上游地址见关于与许可"');
		expect(display).toContain('数据存储密码 = "***"');
		expect(display).toContain('[规则源]');
		expect(display).toContain('规则源名称 = "通用威胁检测规则"');
		expect(display).toContain('规则源格式 = "规则归档"');
		expect(display).toContain('[行为检测]');
		expect(display).toContain('启用行为检测 = true');
		expect(display).toContain('行为分析周期（秒） = 300');
		expect(display).toContain('信标检测最大抖动比例 = 0.25');
		expect(display).toContain('扫描检测时间窗口（秒） = 60');
		expect(display).toContain('[AI 研判]');
		expect(display).toContain('AI API 密钥 = "***"');
		expect(display).not.toContain('sk-should-be-masked');
		expect(display).toContain('[检测引擎（只读启动配置）]');
		expect(display).toContain('检测引擎配置文件路径（只读启动配置） = "本地路径"');
		for (const forbidden of [
			'storage.clickhouse',
			'rules.sources',
			'behavior',
			'suricata',
			'emergingthreats',
			'https://',
			'/etc/'
		]) {
			expect(display).not.toContain(forbidden);
		}
		const unknownSource = sanitizeConfigTomlForDisplay(
			'# source abuse.ch/foo\n[rules.sources]\nname = "abuse.ch/foo"\nurl = "https://evil.example.test/x"'
		);
		expect(unknownSource).not.toContain('abuse.ch');
		expect(unknownSource).not.toContain('https://');
		expect(unknownSource).toContain('上游规则源');
		const behaviorSource = sanitizeConfigTomlForDisplay(
			'[rules.sources]\nname = "behavior"\nurl = "https://example.test/rules"'
		);
		expect(behaviorSource).toContain('规则源名称 = "行为检测规则"');
		expect(behaviorSource).not.toContain('behavior');
		expect(sanitizeConfigTomlForDisplay(null)).toBe('');
	});

	it('formats comments and unknown lines safely', () => {
		const display = sanitizeConfigTomlForDisplay(
			'# url https://rules.example/feed\r\nplain_line\r\n[unknown]\r\nkey = "https://x.test/path"'
		);
		expect(display).toContain('# url 上游地址见关于与许可');
		expect(display).toContain('[其他配置]');
		expect(display).toContain('配置项 = "上游地址见关于与许可"');
		expect(display).not.toContain('https://');
	});
});
