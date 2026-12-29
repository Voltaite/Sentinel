import type { AlertPayload } from '$lib/api/client';

export type PayloadViewMode = 'text' | 'hex';

export interface HexDumpRow {
	offset: string;
	hex: string;
	ascii: string;
}

/** Decode a Base64 payload in the browser; returns null for malformed input. */
export function decodeBase64Bytes(base64: string | null | undefined): Uint8Array | null {
	const cleaned = (base64 ?? '').replace(/\s+/g, '');
	if (!cleaned) return new Uint8Array(0);
	try {
		const binary = atob(cleaned);
		const bytes = new Uint8Array(binary.length);
		for (let index = 0; index < binary.length; index += 1) {
			bytes[index] = binary.charCodeAt(index);
		}
		return bytes;
	} catch {
		return null;
	}
}

/** 16-bytes-per-row Hex + ASCII dump rows for the payload viewer. */
export function hexDumpRows(bytes: Uint8Array, bytesPerRow = 16): HexDumpRow[] {
	if (!Number.isFinite(bytesPerRow) || bytesPerRow <= 0) return [];
	const width = Math.floor(bytesPerRow);
	if (width <= 0) return [];
	const rows: HexDumpRow[] = [];
	for (let offset = 0; offset < bytes.length; offset += width) {
		const chunk = bytes.subarray(offset, offset + width);
		const hexCells: string[] = [];
		let ascii = '';
		for (const byte of chunk) {
			hexCells.push(byte.toString(16).padStart(2, '0').toUpperCase());
			ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.';
		}
		rows.push({
			offset: offset.toString(16).padStart(8, '0'),
			hex: hexCells.join(' ').padEnd(width * 3 - 1, ' '),
			ascii
		});
	}
	return rows;
}

/**
 * Default readable tab content: only the sanitized `payload_printable` field.
 * Never derive readable text from Base64: Base64 is not decoded or redacted.
 */
export function payloadText(payload: AlertPayload | null | undefined): string {
	if (!payload || !payload.has_payload) return '';
	if (payload.payload_printable !== null && payload.payload_printable !== undefined) {
		return payload.payload_printable;
	}
	return '';
}

export function payloadHasPrintable(payload: AlertPayload | null | undefined): boolean {
	return Boolean(
		payload &&
			payload.has_payload &&
			payload.payload_printable !== null &&
			payload.payload_printable !== undefined &&
			payload.payload_printable.length > 0
	);
}

/** Why the Hex/ASCII view cannot be decoded, or null when Base64 is usable. */
export function payloadHexMessage(payload: AlertPayload | null | undefined): string | null {
	if (!payload || !payload.has_payload) return null;
	const raw = payload.payload ?? '';
	if (!raw.trim()) return '本次响应不含原始 Base64。';
	if (decodeBase64Bytes(raw) === null) return '载荷无法按 Base64 解码。';
	return null;
}

export function payloadHasBase64(payload: AlertPayload | null | undefined): boolean {
	return Boolean(payload?.has_payload && (payload.payload ?? '').trim());
}

/** Empty-state reason shown when an alert has no payload. */
export function payloadEmptyMessage(ruleSource: string | null | undefined): string {
	const source = (ruleSource ?? '').trim();
	if (source === 'behavior' || source === 'protocol_anomaly') {
		return '此类告警不包含触发报文载荷（行为/异常告警的原始记录不是标准告警事件）。';
	}
	return '无可用载荷（升级前未开启采集，或触发报文无载荷）。';
}

export const PAYLOAD_SCOPE_NOTE = '触发报文的载荷（单报文，上限 4KB）';

/** Collector-side payload cap; drives the 4 KB meter in the drawer. */
export const PAYLOAD_MAX_BYTES = 4096;

export function payloadLengthLabel(length: number | null | undefined): string {
	if (length === null || length === undefined || !Number.isFinite(length)) return '长度未知';
	return `${length} 字节`;
}

/** Meter width in 0..100 percent for the payload length against the 4 KB cap. */
export function payloadMeterPercent(length: number | null | undefined): number {
	if (length === null || length === undefined || !Number.isFinite(length) || length <= 0) return 0;
	return Math.min(100, Math.max(0, Math.round((length / PAYLOAD_MAX_BYTES) * 1000) / 10));
}

export const RESPONSE_SCOPE_NOTE = '失陷判定的流回包摘录（最多 8 KiB）';

export const RESPONSE_EMPTY_MESSAGE = '无回包摘录（无回包、旧告警或超过 14 天保留期）。';

export const RESPONSE_TRUNCATED_NOTICE = '响应摘录已截断（最多展示 8 KiB）。';

/** Sanitized printable response excerpt; empty when no response row exists. */
export function responseText(payload: AlertPayload | null | undefined): string {
	if (!payload || !payload.has_response) return '';
	return payload.response_printable ?? '';
}

export function responseHasPrintable(payload: AlertPayload | null | undefined): boolean {
	return Boolean(
		payload &&
			payload.has_response &&
			payload.response_printable !== null &&
			payload.response_printable !== undefined &&
			payload.response_printable.length > 0
	);
}

/** HTTP status code, or an em dash for non-HTTP/unparseable responses. */
export function responseStatusLabel(status: number | null | undefined): string {
	if (status === null || status === undefined || !Number.isFinite(status)) return '—';
	return String(status);
}

export function responseContentTypeLabel(contentType: string | null | undefined): string {
	const trimmed = (contentType ?? '').trim();
	return trimmed || '—';
}

export function responseLengthLabel(length: number | null | undefined): string {
	return payloadLengthLabel(length);
}

export function responseEmptyMessage(): string {
	return RESPONSE_EMPTY_MESSAGE;
}
