import { redactUpstreamDomains, redactUpstreamNames } from './format';

/** Customer-readable view of a protocol anomaly event; internal keys never leave this module. */
export interface AnomalyEvidenceView {
	typeLabel?: string;
	layerLabel?: string;
	event?: string;
	appProto?: string;
	code?: string;
	description?: string;
}

export const EVIDENCE_TEXT_MAX_LENGTH = 256;

const TYPE_LABELS: Record<string, string> = {
	decode: '解码',
	stream: '流',
	applayer: '应用层',
	unknown: '未知'
};

const LAYER_LABELS: Record<string, string> = {
	proto_detect: '协议识别',
	parser: '协议解析',
	proto_parser: '事务解析'
};

// Distinctive upstream names may be embedded next to letters or digits
// (`mySuricata`, `xsuricata`, `Suricata8`). `eve` keeps letter boundaries so
// ordinary technical words such as `event`, `even`, `every` and `decoder`
// stay intact while `.`, `_`, `-` and digits around it are still matched.
const STRONG_BRAND_TOKEN_PATTERN =
	/(?:suricata|clickhouse|threatfox|abuse\.ch|sslbl|urlhaus|feodotracker|feodo|ipsum|maxmind|geolite2?|db-?ip|emerging[ _-]?threats|et[_/-]open|pawpatrules|patrules|the-hunters-ledger|hunters-ledger|offseq|mirage|ipfire|julioliraup|antiphishing|(?<![A-Za-z])paw(?![A-Za-z])|(?<![A-Za-z])dbl(?![A-Za-z]))(?:\d+)?/gi;
const EVE_TOKEN_PATTERN = /(?<![A-Za-z])eve(?:\d+)?(?![A-Za-z])/gi;

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** True for raw alert sources that need the stored record loaded for evidence. */
export function needsRawEvidence(ruleSource: string | null | undefined): boolean {
	return ruleSource === 'behavior' || ruleSource === 'protocol_anomaly';
}

function isFormatOrBidiCode(code: number): boolean {
	if (code === 0x00ad || code === 0x061c || code === 0x180e) return true;
	if (code >= 0x200b && code <= 0x200f) return true;
	if (code >= 0x202a && code <= 0x202e) return true;
	if (code >= 0x2060 && code <= 0x206f) return true;
	if (code >= 0xfe00 && code <= 0xfe0f) return true;
	if (code === 0xfeff) return true;
	if (code >= 0xfff9 && code <= 0xfffb) return true;
	if (code === 0xe0001) return true;
	if (code >= 0xe0020 && code <= 0xe007f) return true;
	return code >= 0xe0100 && code <= 0xe01ef;
}

function isControlCode(code: number): boolean {
	return code < 0x20 || (code >= 0x7f && code <= 0x9f);
}

/**
 * Drop invisible format/zero-width characters so brand tokens such as
 * `suri\u200bcata` re-join before brand cleanup; C0/C1 controls become spaces.
 */
function stripControlCharacters(text: string): string {
	let result = '';
	for (const char of text) {
		const code = char.codePointAt(0) ?? 0;
		if (isFormatOrBidiCode(code)) continue;
		result += isControlCode(code) ? ' ' : char;
	}
	return result;
}

function isSeparator(char: string | undefined): boolean {
	return char === '.' || char === '_' || char === '-';
}

function isTokenChar(char: string | undefined): boolean {
	return char !== undefined && /[A-Za-z0-9]/.test(char);
}

function removeBrandTokens(text: string, pattern: RegExp): string {
	let result = '';
	let cursor = 0;
	pattern.lastIndex = 0;
	let match: RegExpExecArray | null;
	while ((match = pattern.exec(text)) !== null) {
		let start = match.index;
		let end = start + match[0].length;
		let leftStart = start;
		while (leftStart > 0 && isSeparator(text[leftStart - 1])) leftStart -= 1;
		let rightEnd = end;
		while (rightEnd < text.length && isSeparator(text[rightEnd])) rightEnd += 1;
		const hasLeftSep = leftStart < start;
		const hasRightSep = rightEnd > end;
		if (hasLeftSep && hasRightSep) {
			if (isTokenChar(text[leftStart - 1]) && isTokenChar(text[rightEnd])) {
				// Keep the right separator to join neighboring dotted evidence (`foo.bar`).
				start = leftStart;
			} else {
				start = leftStart;
				end = rightEnd;
			}
		} else if (hasLeftSep) {
			start = leftStart;
		} else if (hasRightSep) {
			end = rightEnd;
		}
		result += text.slice(cursor, start);
		cursor = end;
	}
	result += text.slice(cursor);
	return result;
}

function neutralizeBrands(text: string): string {
	// Remove known feed domains/URLs as a unit before token removal so
	// `https://rules.pawpatrules.fr/...` does not degrade into a host fragment.
	let result = redactUpstreamDomains(text);
	result = removeBrandTokens(result, STRONG_BRAND_TOKEN_PATTERN);
	result = removeBrandTokens(result, EVE_TOKEN_PATTERN);
	result = redactUpstreamNames(result);
	result = result.replace(/([._-]){2,}/g, '$1');
	return result.replace(/^[._-]+|[._-]+$/g, '');
}

function truncateText(text: string, maxLength: number): string {
	const chars = Array.from(text);
	if (chars.length <= maxLength) return text;
	return `${chars.slice(0, maxLength).join('')}…`;
}

function sanitizeEvidenceText(
	value: unknown,
	maxLength: number | null = EVIDENCE_TEXT_MAX_LENGTH
): string {
	if (typeof value === 'number') {
		if (!Number.isFinite(value)) return '';
		return truncateIfNeeded(String(value), maxLength);
	}
	if (typeof value !== 'string') return '';
	let text = stripControlCharacters(value);
	text = neutralizeBrands(text);
	text = text.replace(/\s+/g, ' ').trim();
	return truncateIfNeeded(text, maxLength);
}

function truncateIfNeeded(text: string, maxLength: number | null): string {
	if (maxLength === null) return text;
	return truncateText(text, maxLength);
}

function mapTypeLabel(value: unknown): string {
	const raw = sanitizeEvidenceText(value);
	if (!raw) return '';
	const key = raw.toLowerCase();
	if (Object.hasOwn(TYPE_LABELS, key)) return TYPE_LABELS[key];
	return '未知';
}

function mapLayerLabel(value: unknown): string {
	const raw = sanitizeEvidenceText(value);
	if (!raw) return '';
	const key = raw.toLowerCase();
	if (Object.hasOwn(LAYER_LABELS, key)) return LAYER_LABELS[key];
	return raw;
}

/**
 * Parse raw alert JSON (or an already-parsed object) and extract the anomaly
 * object as customer-readable evidence. Returns null when there is no anomaly
 * object, the JSON is invalid, or no displayable field remains.
 */
export function parseAnomalyEvidence(
	raw: string | Record<string, unknown> | null | undefined
): AnomalyEvidenceView | null {
	let parsed: unknown = raw;
	if (typeof raw === 'string') {
		const trimmed = raw.trim();
		if (!trimmed) return null;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			return null;
		}
	}
	if (!isRecord(parsed) || !isRecord(parsed.anomaly)) return null;
	const anomaly = parsed.anomaly;
	const typeLabel = mapTypeLabel(anomaly.type);
	const layerLabel = mapLayerLabel(anomaly.layer);
	const event = sanitizeEvidenceText(anomaly.event);
	const appProto = sanitizeEvidenceText(anomaly.app_proto);
	const code = sanitizeEvidenceText(anomaly.code, null);
	const description = sanitizeEvidenceText(anomaly.description);

	const view: AnomalyEvidenceView = {};
	if (typeLabel) view.typeLabel = typeLabel;
	if (layerLabel) view.layerLabel = layerLabel;
	if (event) view.event = event;
	if (appProto) view.appProto = appProto;
	if (code) view.code = code;
	if (description) view.description = description;
	return Object.keys(view).length > 0 ? view : null;
}
