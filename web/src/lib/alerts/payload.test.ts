import { describe, expect, it } from 'vitest';

import {
	decodeBase64Bytes,
	hexDumpRows,
	PAYLOAD_SCOPE_NOTE,
	payloadEmptyMessage,
	payloadHasBase64,
	payloadHasPrintable,
	payloadHexMessage,
	payloadLengthLabel,
	payloadText
} from './payload';

describe('payload base64 decoding', () => {
	it('decodes valid Base64 and rejects malformed input', () => {
		const bytes = decodeBase64Bytes('SGVsbG8=');
		expect(bytes).not.toBeNull();
		expect(Array.from(bytes ?? [])).toEqual([72, 101, 108, 108, 111]);
		expect(Array.from(decodeBase64Bytes(' SGVs\nbG8= ') ?? [])).toEqual([72, 101, 108, 108, 111]);
		expect(decodeBase64Bytes('***')).toBeNull();
		expect(Array.from(decodeBase64Bytes(null) ?? [])).toEqual([]);
	});
});

describe('payload hex + ASCII rows', () => {
	it('formats 16 bytes per row with padded hex and printable ASCII', () => {
		const bytes = decodeBase64Bytes('AAECA/9BQkNERUZHSElKS0xN') ?? new Uint8Array();
		const rows = hexDumpRows(bytes);
		expect(rows).toHaveLength(2);
		expect(rows[0]).toEqual({
			offset: '00000000',
			hex: '00 01 02 03 FF 41 42 43 44 45 46 47 48 49 4A 4B',
			ascii: '.....ABCDEFGHIJK'
		});
		expect(rows[1].offset).toBe('00000010');
		expect(rows[1].hex).toBe('4C 4D'.padEnd(16 * 3 - 1, ' '));
		expect(rows[1].ascii).toBe('LM');
	});

	it('returns no rows for fractional or non-positive row widths instead of looping', () => {
		const bytes = decodeBase64Bytes('SGVsbG8=') ?? new Uint8Array();
		expect(hexDumpRows(bytes, 0.5)).toEqual([]);
		expect(hexDumpRows(bytes, 0)).toEqual([]);
		expect(hexDumpRows(bytes, Number.NaN)).toEqual([]);
		expect(hexDumpRows(bytes, 1)).toHaveLength(5);
	});
});

describe('payload presentation', () => {
	it('uses only the sanitized printable text and never decodes Base64 as readable text', () => {
		expect(
			payloadText({
				alert_id: '1',
				has_payload: true,
				payload_printable: 'GET / HTTP/1.1\r\n'
			})
		).toBe('GET / HTTP/1.1\r\n');
		expect(
			payloadText({
				alert_id: '1',
				has_payload: true,
				payload: 'SGVsbG8='
			})
		).toBe('');
		expect(payloadHasPrintable({ alert_id: '1', has_payload: true, payload: 'SGVsbG8=' })).toBe(
			false
		);
		expect(
			payloadHasPrintable({
				alert_id: '1',
				has_payload: true,
				payload_printable: 'text'
			})
		).toBe(true);
		expect(
			payloadHasPrintable({
				alert_id: '1',
				has_payload: true,
				payload_printable: ''
			})
		).toBe(false);
		expect(
			payloadText({
				alert_id: '1',
				has_payload: false,
				payload: 'SGVsbG8='
			})
		).toBe('');
	});

	it('distinguishes missing Base64 from malformed Base64 for the Hex view', () => {
		expect(
			payloadHexMessage({
				alert_id: '1',
				has_payload: true,
				payload_printable: 'text',
				payload_length: 4
			})
		).toBe('本次响应不含原始 Base64。');
		expect(
			payloadHexMessage({
				alert_id: '1',
				has_payload: true,
				payload: '***'
			})
		).toBe('载荷无法按 Base64 解码。');
		expect(
			payloadHexMessage({
				alert_id: '1',
				has_payload: true,
				payload: 'SGVsbG8='
			})
		).toBeNull();
		expect(payloadHasBase64({ alert_id: '1', has_payload: true, payload: 'SGVsbG8=' })).toBe(
			true
		);
		expect(payloadHasBase64({ alert_id: '1', has_payload: true, payload_printable: 'x' })).toBe(
			false
		);
	});

	it('explains empty states differently for behavior/anomaly and ordinary alerts', () => {
		expect(payloadEmptyMessage('behavior')).toContain('行为/异常告警');
		expect(payloadEmptyMessage('protocol_anomaly')).toContain('行为/异常告警');
		expect(payloadEmptyMessage('et/open')).toContain('升级前未开启采集');
		expect(payloadEmptyMessage('et/open')).toContain('触发报文无载荷');
		expect(payloadLengthLabel(1024)).toBe('1024 字节');
		expect(payloadLengthLabel(null)).toBe('长度未知');
		expect(PAYLOAD_SCOPE_NOTE).toContain('单报文');
		expect(PAYLOAD_SCOPE_NOTE).toContain('4KB');
	});
});
