import { describe, expect, it } from 'vitest';

import type { AlertItem, AlertRelated } from '../api/client';
import {
	RELATED_PAGE_SIZE,
	RELATED_PREVIEW_COUNT,
	TIMELINE_PREVIEW_COUNT,
	buildRelatedSummary,
	expandRemainingLabel,
	primarySignature,
	relatedExpandLabel,
	relatedSummaryNote,
	relatedVisibleCount,
	signatureDistribution,
	sortAlertsNewestFirst,
	timelineExpandLabel,
	timelineVisibleCount,
	visibleCountFromSteps
} from './related';

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
	return {
		alert_id: '100',
		ts: '2026-12-16T03:04:05.000000Z',
		sensor_id: 'sensor-a',
		flow_id: '9001',
		community_id: '1:abc',
		src_ip: '10.0.0.5',
		src_port: 40000,
		dest_ip: '10.0.0.10',
		dest_port: 443,
		proto: 'TCP',
		app_proto: 'http',
		signature_id: 9001,
		signature: 'ET TEST Alpha',
		signature_zh: '测试签名甲',
		category: 'Test',
		severity: 2,
		action: 'allowed',
		event_type: 'network_attack',
		rule_source: 'local',
		rule_direction: 'to_server',
		src_country: 'CN',
		src_asn: 64500,
		dst_country: 'CN',
		dst_asn: 64501,
		mitre_tactic_id: '',
		mitre_tactic_name: '',
		mitre_technique_id: '',
		mitre_technique_name: '',
		tags: [],
		cve: [],
		src_asset: '',
		dst_asset: 'db-1',
		asset_group: 'core',
		criticality: 'high',
		pcap_ref: '',
		host_compromised: false,
		triage_status: 'open',
		...overrides
	};
}

function makeRelated(overrides: Partial<AlertRelated> = {}): AlertRelated {
	return {
		base: makeAlert(),
		window_seconds: 3600,
		same_flow: [],
		same_five_tuple: [],
		same_src: [],
		same_dst: [],
		truncated: false,
		...overrides
	};
}

describe('sortAlertsNewestFirst', () => {
	it('orders newest first without mutating the input and keeps ties stable', () => {
		const older = makeAlert({ alert_id: '1', ts: '2026-12-16T03:00:00Z' });
		const newest = makeAlert({ alert_id: '2', ts: '2026-12-16T03:10:00Z' });
		const tieA = makeAlert({ alert_id: '3', ts: '2026-12-16T03:05:00Z' });
		const tieB = makeAlert({ alert_id: '4', ts: '2026-12-16T03:05:00Z' });
		const input = [older, newest, tieA, tieB];
		const sorted = sortAlertsNewestFirst(input);
		expect(sorted.map((item) => item.alert_id)).toEqual(['2', '3', '4', '1']);
		expect(input.map((item) => item.alert_id)).toEqual(['1', '2', '3', '4']);
	});

	it('puts missing or unparseable timestamps last', () => {
		const invalid = makeAlert({ alert_id: 'bad', ts: 'not-a-time' });
		const valid = makeAlert({ alert_id: 'ok', ts: '2026-12-16T03:00:00Z' });
		const empty = makeAlert({ alert_id: 'empty', ts: '' });
		const sorted = sortAlertsNewestFirst([invalid, empty, valid]);
		expect(sorted.map((item) => item.alert_id)).toEqual(['ok', 'bad', 'empty']);
	});
});

describe('primarySignature', () => {
	it('returns the most frequent signature label and picks the newest item on ties', () => {
		const items = [
			makeAlert({
				alert_id: '1',
				ts: '2026-12-16T03:00:00Z',
				signature_zh: '高频签名',
				signature: 'Raw High'
			}),
			makeAlert({
				alert_id: '2',
				ts: '2026-12-16T03:05:00Z',
				signature_zh: '低频签名',
				signature: 'Raw Low'
			}),
			makeAlert({
				alert_id: '3',
				ts: '2026-12-16T03:10:00Z',
				signature_zh: '高频签名',
				signature: 'Raw High'
			})
		];
		expect(primarySignature(items)).toEqual({ label: '高频签名', count: 2 });

		// Unsorted input with distinct timestamps: the newer signature wins the
		// tie even though it appears later in the input array.
		const tie = [
			makeAlert({
				alert_id: '1',
				ts: '2026-12-16T03:00:00Z',
				signature_zh: '旧签名',
				signature: 'Old'
			}),
			makeAlert({
				alert_id: '2',
				ts: '2026-12-16T03:10:00Z',
				signature_zh: '新签名',
				signature: 'New'
			})
		];
		expect(primarySignature(tie)).toEqual({ label: '新签名', count: 1 });
		// It does not require callers to pre-sort and agrees with sorted input.
		expect(primarySignature(tie)).toEqual(primarySignature(sortAlertsNewestFirst(tie)));
		expect(primarySignature(sortAlertsNewestFirst(tie))).toEqual({
			label: '新签名',
			count: 1
		});
		expect(tie.map((item) => item.alert_id)).toEqual(['1', '2']);
	});

	it('falls back to the raw signature and an em dash for blank labels', () => {
		expect(
			primarySignature([makeAlert({ signature: 'Raw Only', signature_zh: null })])
		).toEqual({ label: 'Raw Only', count: 1 });
		expect(
			primarySignature([makeAlert({ signature: '', signature_zh: '   ' })])
		).toEqual({ label: '—', count: 1 });
		expect(primarySignature([])).toBeNull();
	});
});

describe('buildRelatedSummary', () => {
	it('keeps fixed group order, sorts within groups, and reports overlap across groups', () => {
		const shared = makeAlert({
			alert_id: '10',
			ts: '2026-12-16T03:10:00Z',
			signature_zh: '关联流告警'
		});
		const older = makeAlert({
			alert_id: '11',
			ts: '2026-12-16T03:02:00Z',
			signature_zh: '关联流告警'
		});
		const srcOnly = makeAlert({
			alert_id: '12',
			ts: '2026-12-16T03:08:00Z',
			signature_zh: '同源签名'
		});
		const summary = buildRelatedSummary(
			makeRelated({
				window_seconds: 900,
				same_flow: [older, shared],
				same_five_tuple: [shared],
				same_src: [srcOnly, shared],
				same_dst: [],
				truncated: true
			})
		);
		expect(summary.windowSeconds).toBe(900);
		expect(summary.counts.map((group) => `${group.key}:${group.count}`)).toEqual([
			'same_flow:2',
			'same_five_tuple:1',
			'same_src:2',
			'same_dst:0'
		]);
		expect(summary.groups.map((group) => group.label)).toEqual([
			'同流记录',
			'同五元组',
			'同源地址',
			'同目标地址'
		]);
		expect(summary.counts.map((group) => group.domKey)).toEqual([
			'flow',
			'five-tuple',
			'src',
			'dst'
		]);
		expect(summary.groups.map((group) => group.domKey)).toEqual([
			'flow',
			'five-tuple',
			'src',
			'dst'
		]);
		const flow = summary.groups[0];
		expect(flow.items.map((item) => item.alert_id)).toEqual(['10', '11']);
		expect(flow.latestTs).toBe('2026-12-16T03:10:00Z');
		expect(flow.primarySignature).toEqual({ label: '关联流告警', count: 2 });
		expect(flow.signatureDistribution).toEqual([{ label: '关联流告警', count: 2 }]);
		expect(summary.groups[1].primarySignature).toEqual({ label: '关联流告警', count: 1 });
		expect(summary.total).toBe(5);
		expect(summary.unique).toBe(3);
		expect(summary.overlap).toBe(2);
		expect(summary.truncated).toBe(true);
		expect(relatedSummaryNote(summary)).toBe(
			'四组合计 5 条 · 去重后 3 条（同一告警可同时属于多组） · 重叠 2 条'
		);
	});

	it('ranks the top two signatures for the group distribution', () => {
		const items = [
			makeAlert({ alert_id: '1', ts: '2026-12-16T03:00:00Z', signature_zh: '低频' }),
			makeAlert({ alert_id: '2', ts: '2026-12-16T03:04:00Z', signature_zh: '高频' }),
			makeAlert({ alert_id: '3', ts: '2026-12-16T03:05:00Z', signature_zh: '高频' }),
			makeAlert({ alert_id: '4', ts: '2026-12-16T03:02:00Z', signature_zh: '中频' }),
			makeAlert({ alert_id: '5', ts: '2026-12-16T03:03:00Z', signature_zh: '中频' }),
			makeAlert({ alert_id: '6', ts: '2026-12-16T03:01:00Z', signature_zh: '低频' })
		];
		expect(signatureDistribution(items)).toEqual([
			{ label: '高频', count: 2 },
			{ label: '中频', count: 2 }
		]);
		expect(signatureDistribution(items, 1)).toEqual([{ label: '高频', count: 2 }]);
		expect(signatureDistribution([])).toEqual([]);
	});

	it('uses the plain total when no alert repeats across groups and handles empty input', () => {
		const a = makeAlert({ alert_id: '1', ts: '2026-12-16T03:01:00Z' });
		const b = makeAlert({ alert_id: '2', ts: '2026-12-16T03:02:00Z' });
		const summary = buildRelatedSummary(
			makeRelated({ same_flow: [a], same_src: [b] })
		);
		expect(summary.overlap).toBe(0);
		expect(relatedSummaryNote(summary)).toBe('共 2 条');

		const empty = buildRelatedSummary(makeRelated());
		expect(empty.total).toBe(0);
		expect(empty.unique).toBe(0);
		expect(empty.overlap).toBe(0);
		expect(empty.groups.every((group) => group.primarySignature === null)).toBe(true);
		expect(empty.groups.every((group) => group.latestTs === null)).toBe(true);
		expect(relatedSummaryNote(empty)).toBe('');
	});
});

describe('windowed expansion helpers', () => {
	it('reveals preview rows then adds fixed pages in related groups', () => {
		expect(RELATED_PREVIEW_COUNT).toBe(3);
		expect(RELATED_PAGE_SIZE).toBe(20);
		expect(relatedVisibleCount(0, 25)).toBe(3);
		expect(relatedVisibleCount(1, 25)).toBe(23);
		expect(relatedVisibleCount(2, 25)).toBe(25);
		expect(relatedVisibleCount(3, 25)).toBe(25);
		expect(relatedVisibleCount(0, 2)).toBe(2);
		expect(relatedVisibleCount(-1, 25)).toBe(3);
		expect(relatedVisibleCount(0, 200)).toBe(3);
		expect(relatedVisibleCount(1, 200)).toBe(23);
	});

	it('labels the next step as a batch or the final remainder', () => {
		expect(relatedExpandLabel(3, 25)).toBe(`再显示 20 条（剩余 22 条）`);
		expect(relatedExpandLabel(23, 25)).toBe('展开其余 2 条');
		expect(relatedExpandLabel(24, 25)).toBe('展开其余 1 条');
		expect(relatedExpandLabel(25, 25)).toBeNull();
		expect(expandRemainingLabel(10, 10)).toBeNull();
		expect(expandRemainingLabel(0, 5, 20)).toBe('展开其余 5 条');
		expect(expandRemainingLabel(0, 45, 20)).toBe('再显示 20 条（剩余 45 条）');
	});

	it('keeps the timeline preview long enough for the seeded flow event', () => {
		expect(TIMELINE_PREVIEW_COUNT).toBe(5);
		expect(timelineVisibleCount(0, 8)).toBe(5);
		expect(timelineVisibleCount(1, 8)).toBe(8);
		expect(timelineVisibleCount(0, 3)).toBe(3);
		expect(timelineExpandLabel(5, 25)).toBe('展开其余 20 条');
		expect(timelineExpandLabel(5, 26)).toBe('再显示 20 条（剩余 21 条）');
		expect(timelineExpandLabel(7, 25)).toBe('展开其余 18 条');
		expect(visibleCountFromSteps(1, 3, 10, 20)).toBe(10);
	});
});
