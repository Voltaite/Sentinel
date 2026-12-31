import { describe, expect, it } from 'vitest';

import {
	EVIDENCE_TEXT_MAX_LENGTH,
	needsRawEvidence,
	parseAnomalyEvidence
} from './anomaly';

function hasControlOrBidi(text: string): boolean {
	for (const char of text) {
		const code = char.codePointAt(0) ?? 0;
		if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
		if (code === 0x00ad || code === 0x061c || code === 0x180e) return true;
		if (code >= 0x200b && code <= 0x200f) return true;
		if (code >= 0x202a && code <= 0x202e) return true;
		if (code >= 0x2060 && code <= 0x206f) return true;
		if (code >= 0xfe00 && code <= 0xfe0f) return true;
		if (code === 0xfeff) return true;
		if (code >= 0xfff9 && code <= 0xfffb) return true;
		if (code === 0xe0001) return true;
		if (code >= 0xe0020 && code <= 0xe007f) return true;
		if (code >= 0xe0100 && code <= 0xe01ef) return true;
	}
	return false;
}

describe('needsRawEvidence', () => {
	it('requires stored raw records for behavior and protocol anomaly alerts', () => {
		expect(needsRawEvidence('behavior')).toBe(true);
		expect(needsRawEvidence('protocol_anomaly')).toBe(true);
		expect(needsRawEvidence('et/open')).toBe(false);
		expect(needsRawEvidence('')).toBe(false);
		expect(needsRawEvidence(null)).toBe(false);
		expect(needsRawEvidence(undefined)).toBe(false);
	});
});

describe('parseAnomalyEvidence', () => {
	it('parses a decode anomaly without five-tuple fields', () => {
		const raw = JSON.stringify({
			timestamp: '2026-12-16T00:00:00Z',
			event_type: 'anomaly',
			anomaly: {
				type: 'decode',
				event: 'decoder.ipv4.trunc_pkt'
			}
		});
		expect(parseAnomalyEvidence(raw)).toEqual({
			typeLabel: '解码',
			event: 'decoder.ipv4.trunc_pkt'
		});
		const view = parseAnomalyEvidence(raw);
		expect(view).not.toHaveProperty('layerLabel');
		expect(view).not.toHaveProperty('appProto');
		expect(view).not.toHaveProperty('code');
		expect(view).not.toHaveProperty('description');
	});

	it('parses an applayer anomaly with app_proto, mapped layer, code and description', () => {
		const view = parseAnomalyEvidence(
			JSON.stringify({
				event_type: 'anomaly',
				anomaly: {
					type: 'applayer',
					app_proto: 'http',
					event: 'APPLAYER_PROTO_DETECTION_FAILED',
					layer: 'proto_detect',
					code: 7,
					description: 'HTTP 协议识别失败'
				}
			})
		);
		expect(view).toEqual({
			typeLabel: '应用层',
			layerLabel: '协议识别',
			event: 'APPLAYER_PROTO_DETECTION_FAILED',
			appProto: 'http',
			code: '7',
			description: 'HTTP 协议识别失败'
		});
	});

	it('maps stream/unknown types and parser layer names', () => {
		expect(
			parseAnomalyEvidence({
				anomaly: { type: 'stream', event: 'stream.reassembly_gap', layer: 'parser' }
			})
		).toEqual({
			typeLabel: '流',
			layerLabel: '协议解析',
			event: 'stream.reassembly_gap'
		});
		expect(
			parseAnomalyEvidence({
				anomaly: { type: 'applayer', event: 'e', layer: 'proto_parser' }
			})
		).toEqual({
			typeLabel: '应用层',
			layerLabel: '事务解析',
			event: 'e'
		});
		expect(
			parseAnomalyEvidence({
				anomaly: { type: 'unknown', event: 'unknown.event' }
			})
		).toEqual({
			typeLabel: '未知',
			event: 'unknown.event'
		});
	});

	it('maps unknown type to 未知 and keeps unknown layer/code values as evidence', () => {
		const view = parseAnomalyEvidence({
			anomaly: {
				type: 'bogus_layer',
				layer: 'http',
				event: 'decoder.unknown',
				code: 'E_BAD_FRAME'
			}
		});
		expect(view).toEqual({
			typeLabel: '未知',
			layerLabel: 'http',
			event: 'decoder.unknown',
			code: 'E_BAD_FRAME'
		});
	});

	it('returns null for missing anomaly, bad JSON, empty raw or no displayable fields', () => {
		expect(parseAnomalyEvidence(null)).toBeNull();
		expect(parseAnomalyEvidence(undefined)).toBeNull();
		expect(parseAnomalyEvidence('')).toBeNull();
		expect(parseAnomalyEvidence('   ')).toBeNull();
		expect(parseAnomalyEvidence('{broken')).toBeNull();
		expect(parseAnomalyEvidence(JSON.stringify({ event_type: 'anomaly' }))).toBeNull();
		expect(
			parseAnomalyEvidence(JSON.stringify({ event_type: 'anomaly', anomaly: null }))
		).toBeNull();
		expect(parseAnomalyEvidence({ anomaly: {} })).toBeNull();
	});

	it('omits missing fields but keeps whatever evidence is present', () => {
		expect(
			parseAnomalyEvidence(JSON.stringify({ event_type: 'anomaly', anomaly: { type: 'decode' } }))
		).toEqual({ typeLabel: '解码' });
		expect(
			parseAnomalyEvidence(JSON.stringify({ event_type: 'anomaly', anomaly: { event: 'x' } }))
		).toEqual({ event: 'x' });
	});

	it('sanitizes upstream names, whitespace and control characters in evidence fields', () => {
		const view = parseAnomalyEvidence(
			JSON.stringify({
				anomaly: {
					type: 'applayer',
					layer: 'custom  suricata layer',
					event: '  EVE decoder\t event\n',
					app_proto: ' clickhouse http ',
					code: 'E\u0000CODE',
					description: 'alert from threatfox\u0007   with   spaces'
				}
			})
		);
		expect(view).toEqual({
			typeLabel: '应用层',
			layerLabel: 'custom layer',
			event: 'decoder event',
			appProto: 'http',
			code: 'E CODE',
			description: 'alert from with spaces'
		});
		const serialized = JSON.stringify(view);
		expect(serialized).not.toMatch(/suricata|clickhouse|threatfox/i);
		expect(hasControlOrBidi(serialized)).toBe(false);
	});

	it('neutralizes case variants and attached brand tokens without breaking technical fields', () => {
		const variants: Array<[string, string]> = [
			['eve', 'value'],
			['Eve', 'value'],
			['EVE.foo', 'value foo'],
			['foo.EVE', 'value foo'],
			['EVE_x', 'value x'],
			['x_EVE', 'value x'],
			['suricata8', 'value'],
			['suricata_v8', 'value v8'],
			['clickhouse-proxy', 'value proxy'],
			['threatfox_x', 'value x'],
			['mySuricata', 'value my'],
			['xsuricata', 'value x'],
			['Suricata8', 'value']
		];
		for (const [variant, expected] of variants) {
			const view = parseAnomalyEvidence({ anomaly: { description: `value ${variant}` } });
			expect(view, variant).not.toBeNull();
			const description = view?.description ?? '';
			expect(description, variant).toBe(expected);
			expect(description, variant).not.toMatch(/eve|suricata|clickhouse|threatfox/i);
			expect(description, variant).not.toMatch(/^[._-]|[._-]$/);
		}
		expect(
			parseAnomalyEvidence({ anomaly: { description: 'foo.EVE.bar' } })?.description
		).toBe('foo.bar');
		expect(
			parseAnomalyEvidence({
				anomaly: { description: 'http.request decoder.ipv4.trunc_pkt' }
			})?.description
		).toBe('http.request decoder.ipv4.trunc_pkt');
		expect(
			parseAnomalyEvidence({
				anomaly: {
					type: 'applayer',
					layer: 'proto_detect',
					event: 'APPLAYER_PROTO_DETECTION_FAILED',
					app_proto: 'http',
					code: 'E_CODE',
					description: 'decoder.ipv4.trunc_pkt event protocol'
				}
			})
		).toEqual({
			typeLabel: '应用层',
			layerLabel: '协议识别',
			event: 'APPLAYER_PROTO_DETECTION_FAILED',
			appProto: 'http',
			code: 'E_CODE',
			description: 'decoder.ipv4.trunc_pkt event protocol'
		});
	});

	it('neutralizes additional feed brands without corrupting ordinary words', () => {
		const description = parseAnomalyEvidence({
			anomaly: {
				description:
					'value PAW Patrules The Hunters Ledger offseq mirage ipfire dbl julioliraup antiphishing'
			}
		})?.description;
		expect(description).toBe('value');
		expect(description).not.toMatch(
			/pawpatrules|paw|hunters-ledger|offseq|mirage|ipfire|dbl|julioliraup|antiphishing/i
		);
		expect(parseAnomalyEvidence({ anomaly: { description: 'spawn shell' } })?.description).toBe(
			'spawn shell'
		);
		expect(
			parseAnomalyEvidence({
				anomaly: { description: 'value https://rules.pawpatrules.fr/a.tar.gz' }
			})?.description
		).toBe('value');
	});

	it('strips C0, C1, bidirectional, zero-width and format characters from evidence fields', () => {
		const view = parseAnomalyEvidence({
			anomaly: {
				type: 'decode',
				event: 'decoder\u0007.ipv4\u009f.trunc\u202epkt',
				code: 'E\u2066_CODE\u0000',
				description: 'desc\u200e\u061c end'
			}
		});
		expect(view).not.toBeNull();
		for (const value of [
			view?.typeLabel,
			view?.layerLabel,
			view?.event,
			view?.appProto,
			view?.code,
			view?.description
		]) {
			if (value !== undefined) expect(hasControlOrBidi(value)).toBe(false);
		}
		expect(view?.event).toBe('decoder .ipv4 .truncpkt');
		expect(view?.code).toBe('E_CODE');
		expect(view?.description).toBe('desc end');

		for (const mark of ['\u200b', '\ufeff', '\u00ad', '\u2060', '\ufe0f']) {
			const marked = parseAnomalyEvidence({
				anomaly: { description: `value a${mark}b` }
			});
			expect(marked?.description, mark).toBe('value ab');
			expect(hasControlOrBidi(marked?.description ?? ''), mark).toBe(false);
		}
	});

	it('removes brands joined by zero-width/format characters and leaves clean output', () => {
		const joined = parseAnomalyEvidence({
			anomaly: { description: 'value suri\u200bcata \u200bEVE' }
		});
		expect(joined).not.toBeNull();
		expect(joined?.description).toBe('value');
		expect(joined?.description).not.toMatch(/eve|suricata/i);
		expect(hasControlOrBidi(joined?.description ?? '')).toBe(false);
	});

	it('truncates display evidence text to 256 characters but keeps error codes intact', () => {
		const long = 'a'.repeat(EVIDENCE_TEXT_MAX_LENGTH + 44);
		const longCode = 'E'.repeat(EVIDENCE_TEXT_MAX_LENGTH + 44);
		const view = parseAnomalyEvidence({
			anomaly: {
				type: 'decode',
				layer: long,
				event: long,
				app_proto: long,
				code: longCode,
				description: long
			}
		});
		const truncated = `${'a'.repeat(EVIDENCE_TEXT_MAX_LENGTH)}…`;
		expect(view).toEqual({
			typeLabel: '解码',
			layerLabel: truncated,
			event: truncated,
			appProto: truncated,
			code: longCode,
			description: truncated
		});
		expect(Array.from(view?.description ?? '')).toHaveLength(EVIDENCE_TEXT_MAX_LENGTH + 1);
		const normal = 'b'.repeat(EVIDENCE_TEXT_MAX_LENGTH);
		expect(
			parseAnomalyEvidence({ anomaly: { description: normal } })?.description
		).toBe(normal);
	});
});
