import { configKeyLabel } from './labels';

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
		const name = label === secret[1] ? secret[1] : `${label}（${secret[1]}）`;
		switch (secret[2]) {
			case 'configured':
				return `密钥 ${name}：已配置`;
			case 'cleared':
				return `密钥 ${name}：将清除`;
			default:
				return `密钥 ${name}：已更新（值脱敏为 ***）`;
		}
	}
	if (/^rollback restores non-secret configuration only/i.test(text)) {
		return '回滚只恢复非敏感配置，已保存的密钥值保持不变';
	}
	if (/^regenerate requested/i.test(text)) {
		return '已请求重新生成运行时文件（regenerate=true）';
	}
	if (/^diff omitted: input too large/i.test(text)) {
		return `差异明细已省略：${text.replace(/^diff omitted:\s*/i, '')}`;
	}
	if (/^diff truncated/i.test(text)) {
		return '差异输出过长，已截断';
	}
	return text;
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
			fieldLabel: label === sectionHeader ? sectionHeader : `${label}（${sectionHeader}）`
		};
	}
	const key = keyFromLine(content);
	if (!key) return {};
	const fullKey = section ? `${section}.${key}` : key;
	const label = configKeyLabel(fullKey);
	if (label !== fullKey) {
		return { key: fullKey, fieldLabel: `${label}（${fullKey}）` };
	}
	const bare = configKeyLabel(key);
	if (bare !== key) return { key: fullKey, fieldLabel: `${bare}（${fullKey}）` };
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
				text: '已应用版本（applied）',
				raw,
				label: KIND_LABELS.header
			});
			continue;
		}
		if (raw === '+++ desired') {
			lines.push({
				kind: 'header',
				text: '目标/草稿版本（desired）',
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
