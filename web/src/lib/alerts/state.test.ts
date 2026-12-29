import { describe, expect, it } from 'vitest';

import type { AlertItem, AlertState } from '../api/client';
import { applyStateToAlert, mergeTriageStates, reconcileSelectedAlertIds } from './state';

function row(overrides: Partial<AlertItem> = {}): AlertItem {
	return {
		alert_id: '1',
		ts: '2026-12-16T03:04:05.123456Z',
		sensor_id: 'sensor-a',
		flow_id: '101',
		community_id: '1:abc',
		src_ip: '10.0.0.5',
		src_port: 12345,
		dest_ip: '192.168.1.10',
		dest_port: 443,
		proto: 'TCP',
		app_proto: 'tls',
		signature_id: 9001,
		signature: 'sig',
		category: 'cat',
		severity: 1,
		action: 'allowed',
		event_type: 'malware_c2',
		rule_source: 'local',
		rule_direction: 'to_server',
		src_country: '',
		src_asn: 0,
		dst_country: '',
		dst_asn: 0,
		mitre_tactic_id: '',
		mitre_tactic_name: '',
		mitre_technique_id: '',
		mitre_technique_name: '',
		tags: [],
		cve: [],
		src_asset: '',
		dst_asset: '',
		asset_group: '',
		criticality: '',
		pcap_ref: '',
		host_compromised: false,
		triage_status: 'open',
		assignee_id: null,
		triage_updated_at: null,
		...overrides
	};
}

function state(overrides: Partial<AlertState> = {}): AlertState {
	return {
		alert_id: '1',
		status: 'open',
		assignee_id: null,
		note: null,
		updated_at: null,
		found: false,
		...overrides
	};
}

describe('list triage state reconciliation', () => {
	it('prefers list triage_status over a stale cached state', () => {
		const previous = {
			'1': state({
				status: 'acknowledged',
				assignee_id: 'u-1',
				note: 'old note',
				updated_at: '2026-12-16T03:05:00.000Z',
				found: true
			}),
			stale: state({ alert_id: 'stale', status: 'closed', found: true })
		};
		const merged = mergeTriageStates(
			[
				row({
					alert_id: '1',
					triage_status: 'closed',
					assignee_id: 'u-2',
					triage_updated_at: '2026-12-16T04:00:00.000Z'
				})
			],
			previous
		);
		expect(Object.keys(merged)).toEqual(['1']);
		expect(merged['1']).toMatchObject({
			status: 'closed',
			assignee_id: 'u-2',
			updated_at: '2026-12-16T04:00:00.000Z',
			note: null,
			found: true
		});
	});

	it('keeps a cached note when list fields match and represents untriaged rows', () => {
		const previous = {
			'1': state({
				status: 'acknowledged',
				assignee_id: 'u-1',
				note: 'kept note',
				updated_at: '2026-12-16T03:05:00.000Z',
				found: true
			})
		};
		const merged = mergeTriageStates(
			[
				row({
					alert_id: '1',
					triage_status: 'acknowledged',
					assignee_id: 'u-1',
					triage_updated_at: '2026-12-16T03:05:00.000Z'
				}),
				row({ alert_id: '2' })
			],
			previous
		);
		expect(merged['1'].note).toBe('kept note');
		expect(merged['2']).toMatchObject({
			status: 'open',
			assignee_id: null,
			updated_at: null,
			note: null,
			found: false
		});
	});

	it('keeps the selected drawer alert state when the row leaves a filtered list', () => {
		const previous = {
			'1': state({
				status: 'false_positive',
				assignee_id: 'u-1',
				note: 'edited while filtered out',
				updated_at: '2026-12-16T05:00:00.000Z',
				found: true
			}),
			'2': state({ alert_id: '2', status: 'closed', found: true })
		};
		const withoutPreserve = mergeTriageStates([row({ alert_id: '3' })], previous);
		expect(withoutPreserve).not.toHaveProperty('1');
		expect(withoutPreserve).not.toHaveProperty('2');

		const preserved = mergeTriageStates([row({ alert_id: '3' })], previous, ['1']);
		expect(preserved['1']).toEqual(previous['1']);
		expect(preserved).not.toHaveProperty('2');
	});

	it('applies fresh triage state to a list row and prunes removed selections', () => {
		const updated = applyStateToAlert(
			row({ alert_id: '1' }),
			{
				status: 'false_positive',
				assignee_id: 'u-9',
				updated_at: '2026-12-16T05:00:00.000Z'
			}
		);
		expect(updated).toMatchObject({
			triage_status: 'false_positive',
			assignee_id: 'u-9',
			triage_updated_at: '2026-12-16T05:00:00.000Z'
		});
		expect(reconcileSelectedAlertIds(['1', '2'], [row({ alert_id: '1' })])).toEqual(['1']);
		expect(reconcileSelectedAlertIds([], [row({ alert_id: '1' })])).toEqual([]);
	});
});
