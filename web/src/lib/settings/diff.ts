import { sourceDisplayName, sourceFormatLabel } from '../rules/format';
import { configKeyLabel, UNKNOWN_CONFIG_KEY_LABEL } from './labels';

export type DiffLineKind = 'header' | 'note' | 'add' | 'del' | 'context' | 'empty';

export interface DiffLine {
	kind: DiffLineKind;
	/** Line content without the diff prefix. */
	text: string;
	/** Original line as returned by the backend. */
	raw: string;
	/** Chinese badge label (`新增`, `删除`, `未变`, `备注`, `版本头`). */
	label: string;
	/** Recognized configuration field/section label, when applicable. */
	fieldLabel?: string;
	/** Recognized dotted configuration key, when applicable. */
	key?: string;
}

export interface DiffSummary {
	added: number;
	removed: number;
	context: number;
	notes: number;
	lines: DiffLine[];
}

const KIND_LABELS: Record<DiffLineKind, string> = {
	header: '版本头',
	note: '备注',
	add: '新增',
	del: '删除',
	context: '未变',
	empty: ''
};

/** Localize the `# ...` notes emitted by the backend diff builder. */
export function localizeDiffNote(note: string): string {
	const text = note.replace(/^#\s?/, '').trim();
	if (!text) return '备注';
	if (text === 'no configuration changes') return '没有配置变更';
	const secret = /^secret (.+): (configured|updated \(\*\*\*\)|cleared)$/.exec(text);
	if (secret) {
		const label = configKeyLabel(secret[1]);
		const name = label === UNKNOWN_CONFIG_KEY_LABEL ? '密钥' : label;
		switch (secret[2]) {
			case 'configured':
				return `${name}：已配置`;
			case 'cleared':
				return `${name}：将清除`;
			default:
				return `${name}：已更新（值脱敏为 ***）`;
		}
	}
	if (/^rollback restores non-secret configuration only/i.test(text)) {
		return '回滚只恢复非敏感配置，已保存的密钥值保持不变';
	}
	if (/^regenerate requested/i.test(text)) {
		return '已请求重新生成生成文件';
	}
	if (/^diff omitted:\s*input too large/i.test(text)) {
		const sizes = /old (\d+) bytes\/(\d+) lines,\s*new (\d+) bytes\/(\d+) lines/i.exec(text);
		if (sizes) {
			return `差异明细已省略：配置内容过大（原 ${sizes[1]} 字节 / ${sizes[2]} 行，新 ${sizes[3]} 字节 / ${sizes[4]} 行）`;
		}
		return '差异明细已省略：配置内容过大';
	}
	if (/^diff truncated/i.test(text)) {
		return '差异输出过长，已截断';
	}
	return sanitizeTechnicalText(text);
}

function sectionFromLine(content: string): string | null {
	const trimmed = content.trim();
	if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return null;
	let inner = trimmed.slice(1, -1);
	if (inner.startsWith('[') && inner.endsWith(']')) inner = inner.slice(1, -1);
	if (!inner || inner.includes('[') || inner.includes(']')) return null;
	return inner.trim() || null;
}

function keyFromLine(content: string): string | null {
	const match = /^\s*([A-Za-z0-9_.-]+)\s*=/.exec(content);
	return match ? match[1].trim() : null;
}

function describeContent(
	content: string,
	section: string | null,
	sectionHeader: string | null
): { fieldLabel?: string; key?: string } {
	if (sectionHeader) {
		const label = configKeyLabel(sectionHeader);
		return {
			key: sectionHeader,
			fieldLabel: label === UNKNOWN_CONFIG_KEY_LABEL ? undefined : label
		};
	}
	const key = keyFromLine(content);
	if (!key) return {};
	const fullKey = section ? `${section}.${key}` : key;
	const label = configKeyLabel(fullKey);
	if (label !== UNKNOWN_CONFIG_KEY_LABEL) {
		return { key: fullKey, fieldLabel: label };
	}
	const bare = configKeyLabel(key);
	if (bare !== UNKNOWN_CONFIG_KEY_LABEL) return { key: fullKey, fieldLabel: bare };
	return { key: fullKey };
}

/**
 * Parse the unified-style line diff returned by `settings::build_diff`.
 *
 * The backend format has `--- applied` / `+++ desired` headers, optional
 * `# ...` notes, then `+`, `-` and space-prefixed lines (no hunks).
 */
export function parseDiff(diff: string | null | undefined): DiffSummary {
	const rawLines = (diff ?? '').replace(/\r\n/g, '\n').split('\n');
	// A trailing newline yields one empty trailing element; drop it.
	if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') rawLines.pop();

	const lines: DiffLine[] = [];
	let section: string | null = null;
	let added = 0;
	let removed = 0;
	let context = 0;
	let notes = 0;

	for (const raw of rawLines) {
		if (raw === '--- applied') {
			lines.push({
				kind: 'header',
				text: '已应用版本',
				raw,
				label: KIND_LABELS.header
			});
			continue;
		}
		if (raw === '+++ desired') {
			lines.push({
				kind: 'header',
				text: '草稿版本',
				raw,
				label: KIND_LABELS.header
			});
			continue;
		}
		if (raw.startsWith('#')) {
			notes += 1;
			lines.push({
				kind: 'note',
				text: localizeDiffNote(raw),
				raw,
				label: KIND_LABELS.note
			});
			continue;
		}

		let kind: DiffLineKind;
		let content: string;
		if (raw.startsWith('+')) {
			kind = 'add';
			content = raw.slice(1);
			added += 1;
		} else if (raw.startsWith('-')) {
			kind = 'del';
			content = raw.slice(1);
			removed += 1;
		} else if (raw.startsWith(' ')) {
			kind = 'context';
			content = raw.slice(1);
			context += 1;
		} else if (raw === '') {
			lines.push({ kind: 'empty', text: '', raw, label: '' });
			continue;
		} else {
			kind = 'context';
			content = raw;
			context += 1;
		}

		const newSection = sectionFromLine(content);
		if (newSection) section = newSection;
		const meta = describeContent(content, section, newSection);
		lines.push({
			kind,
			text: content,
			raw,
			label: KIND_LABELS[kind],
			fieldLabel: meta.fieldLabel,
			key: meta.key
		});
	}

	return { added, removed, context, notes, lines };
}

/** One-line summary such as `+3 / -1` for compact version rows. */
export function diffChangeSummary(diff: string | null | undefined): string {
	const summary = parseDiff(diff);
	if (summary.added === 0 && summary.removed === 0) return '无内容变更';
	return `+${summary.added} / -${summary.removed}`;
}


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
	if (/(?:^|\.)(?:auth_key|password)$/i.test(fullKey)) {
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

/** Customer-facing rendering of one parsed diff line; does not alter diff semantics. */
export function displayDiffLineText(line: Pick<DiffLine, 'kind' | 'text' | 'key'>): string {
	if (line.kind === 'header' || line.kind === 'note') return line.text;
	if (line.kind === 'empty') return '';
	return displayConfigLine(line.text, line.key);
}

/** Sanitized TOML snapshot for read-only display; never used for parsing or rollback. */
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
