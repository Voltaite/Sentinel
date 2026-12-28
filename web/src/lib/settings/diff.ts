import { sourceDisplayName, sourceFormatLabel } from '../rules/format';
import { configKeyLabel, UNKNOWN_CONFIG_KEY_LABEL } from './labels';

const UPSTREAM_URL_PLACEHOLDER = '上游地址见关于与许可';

function displaySourceName(value: string): string {
	const trimmed = value.trim();
	if (!trimmed) return '规则源';
	const aliases: Record<string, string> = { et: 'et/open', et_open: 'et/open' };
	const candidate = aliases[trimmed] ?? trimmed;
	const direct = sourceDisplayName(candidate);
	if (direct && direct !== candidate) return direct;
	const normalized = sourceDisplayName(candidate.replaceAll('_', '/'));
	if (normalized && normalized !== candidate.replaceAll('_', '/')) return normalized;
	return '自定义规则源';
}

function sanitizeTechnicalText(text: string): string {
	return text
		.replace(/https?:\/\/[^\s"'<>]+/gi, UPSTREAM_URL_PLACEHOLDER)
		.replace(/\b(?:et\/open|et_open|abuse\.ch\/[A-Za-z0-9._-]+|ipsum)\b/gi, (match) => {
			const normalized = match.toLowerCase().replaceAll('_', '/');
			const display = sourceDisplayName(normalized);
			return display && display !== normalized ? display : '上游规则源（见关于与许可）';
		})
		.replace(
			/\b(?:abuse\.ch|urlhaus|threatfox|sslbl|feodotracker|emergingthreats|emerging\s+threats|et\s+open|maxmind|geolite|db-ip)\b/gi,
			'上游规则源（见关于与许可）'
		)
		.replace(/\brules\.sources\b/gi, '规则源配置')
		.replace(/\bstorage\.clickhouse\b/gi, '数据存储配置')
		.replace(/\bsuricata\b/gi, '检测引擎')
		.replace(/\bclickhouse\b/gi, '数据存储')
		.replace(/\beve\b/gi, '事件')
		.replace(/\b[A-Za-z]:\\[^\s,;)]+/g, '本地路径')
		.replace(
			/\/(?:etc|var|run|usr|opt|srv|home|tmp|root|proc|sys|dev|lib|mnt|media|data)(?:\/[^\s,;:)]*)?/gi,
			'本地路径'
		);
}

function formatDisplayValue(fullKey: string, valueText: string): string {
	const trimmed = valueText.trim();
	if (/(?:^|\.)(?:auth_key|password|api_key)$/i.test(fullKey)) {
		return trimmed ? '"***"' : '';
	}
	const quoted = /^"([^"]*)"$/.exec(trimmed) ?? /^'([^']*)'$/.exec(trimmed);
	if (quoted && /(?:^|\.)urls?$/i.test(fullKey)) {
		return `"${UPSTREAM_URL_PLACEHOLDER}"`;
	}
	if (quoted && /(?:^|\.)name$/i.test(fullKey) && fullKey.startsWith('rules.sources')) {
		return `"${displaySourceName(quoted[1] ?? '')}"`;
	}
	if (quoted && /(?:^|\.)format$/i.test(fullKey) && fullKey.startsWith('rules.sources')) {
		return `"${sourceFormatLabel(quoted[1] ?? '')}"`;
	}
	if (quoted) {
		const value = sanitizeTechnicalText(quoted[1] ?? '');
		return `"${value}"`;
	}
	return sanitizeTechnicalText(trimmed);
}

function sectionFromLine(content: string): string | null {
	const trimmed = content.trim();
	if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return null;
	let inner = trimmed.slice(1, -1);
	if (inner.startsWith('[') && inner.endsWith(']')) inner = inner.slice(1, -1);
	if (!inner || inner.includes('[') || inner.includes(']')) return null;
	return inner.trim() || null;
}

function displayConfigLine(text: string, fullKey: string | undefined): string {
	const section = sectionFromLine(text);
	if (section) {
		const label = configKeyLabel(section);
		const display = label === UNKNOWN_CONFIG_KEY_LABEL ? '其他配置' : label;
		return text.trim().startsWith('[[') ? `[[${display}]]` : `[${display}]`;
	}
	const keyMatch = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(.*)$/.exec(text);
	if (!keyMatch) return sanitizeTechnicalText(text);
	const rawKey = keyMatch[1] ?? '';
	const key = fullKey ?? rawKey;
	const mapped = configKeyLabel(key);
	const bare = configKeyLabel(rawKey);
	const label =
		mapped !== UNKNOWN_CONFIG_KEY_LABEL
			? mapped
			: bare !== UNKNOWN_CONFIG_KEY_LABEL
				? bare
				: UNKNOWN_CONFIG_KEY_LABEL;
	const value = formatDisplayValue(key, keyMatch[2] ?? '');
	return value ? `${label} = ${value}` : label;
}

/** Sanitized TOML preview for read-only display; never used for parsing. */
export function sanitizeConfigTomlForDisplay(toml: string | null | undefined): string {
	if (!toml) return '';
	let section: string | null = null;
	const output: string[] = [];
	for (const rawLine of toml.replace(/\r\n/g, '\n').split('\n')) {
		const trimmed = rawLine.trim();
		if (!trimmed) {
			output.push('');
			continue;
		}
		if (trimmed.startsWith('#')) {
			output.push(sanitizeTechnicalText(trimmed));
			continue;
		}
		const newSection = sectionFromLine(trimmed);
		if (newSection) {
			section = newSection;
			output.push(displayConfigLine(trimmed, undefined));
			continue;
		}
		const keyMatch = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(.*)$/.exec(rawLine);
		if (!keyMatch) {
			output.push(sanitizeTechnicalText(rawLine));
			continue;
		}
		const rawKey = keyMatch[1] ?? '';
		const fullKey = section ? `${section}.${rawKey}` : rawKey;
		output.push(displayConfigLine(rawLine, fullKey));
	}
	return output.join('\n');
}
