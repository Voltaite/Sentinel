import { afterEach, describe, expect, it, vi } from 'vitest';

import type { AlertItem } from '../api/client';
import {
	createAlertStream,
	parseAlertEventData,
	parseLagEventData,
	type AlertStreamStatus,
	type EventSourceLike
} from './stream';

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
	return {
		alert_id: '1234567890123456789',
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
		signature: 'ET MALWARE Test',
		category: 'Malware',
		severity: 1,
		action: 'allowed',
		event_type: 'malware_c2',
		rule_source: 'et/open',
		rule_direction: 'to_server',
		src_country: 'US',
		src_asn: 64500,
		dst_country: 'DE',
		dst_asn: 64501,
		mitre_tactic_id: 'TA0011',
		mitre_tactic_name: 'Command and Control',
		mitre_technique_id: 'T1071',
		mitre_technique_name: 'Application Layer Protocol',
		tags: ['malware', 'c2'],
		cve: ['CVE-2026-0001'],
		src_asset: 'web-1',
		dst_asset: 'db-1',
		asset_group: 'core',
		criticality: 'high',
		pcap_ref: '',
		host_compromised: false,
		triage_status: 'open',
		assignee_id: null,
		triage_updated_at: null,
		...overrides
	};
}

class FakeEventSource implements EventSourceLike {
	readyState = 0;
	closed = false;
	listeners = new Map<string, Array<(event: Event) => void>>();

	constructor(
		public url: string,
		private created: FakeEventSource[]
	) {
		created.push(this);
	}

	addEventListener(type: string, listener: (event: Event) => void): void {
		const list = this.listeners.get(type) ?? [];
		list.push(listener);
		this.listeners.set(type, list);
	}

	close(): void {
		this.closed = true;
		this.readyState = 2;
	}

	dispatch(type: string, data?: unknown): void {
		const event = data === undefined ? ({} as Event) : ({ data } as MessageEvent);
		for (const listener of this.listeners.get(type) ?? []) listener(event);
	}

	open(): void {
		this.readyState = 1;
		this.dispatch('open');
	}

	fail(readyState = 2): void {
		this.readyState = readyState;
		this.dispatch('error');
	}
}

function setup(probeAuth: () => Promise<'ok' | 'unauthorized' | 'error'> = async () => 'ok') {
	const created: FakeEventSource[] = [];
	const alerts: AlertItem[] = [];
	const lags: number[] = [];
	const statuses: AlertStreamStatus[] = [];
	let gaps = 0;
	const stream = createAlertStream({
		EventSourceImpl: class extends FakeEventSource {
			constructor(url: string) {
				super(url, created);
			}
		},
		probeAuth,
		backoffMs: [100, 200],
		onAlert: (alert) => alerts.push(alert),
		onLag: (skipped) => lags.push(skipped),
		onStatus: (status) => statuses.push(status),
		onReconnectGap: () => {
			gaps += 1;
		}
	});
	return {
		stream,
		created,
		alerts,
		lags,
		statuses,
		getGaps: () => gaps
	};
}

afterEach(() => {
	vi.useRealTimers();
});

describe('SSE message parsing', () => {
	it('parses alert event JSON and rejects malformed payloads', () => {
		const alert = makeAlert();
		expect(parseAlertEventData(JSON.stringify(alert))).toEqual(alert);
		expect(parseAlertEventData('not json')).toBeNull();
		expect(parseAlertEventData('{}')).toBeNull();
		expect(parseAlertEventData('{"alert_id":"1","ts":"t","sensor_id":"s"}')).toBeNull();
		expect(parseAlertEventData(null)).toBeNull();
	});

	it('parses lag events with a non-negative skipped count', () => {
		expect(parseLagEventData('{"skipped":7}')).toBe(7);
		expect(parseLagEventData('{"skipped":-1}')).toBeNull();
		expect(parseLagEventData('{"skipped":"x"}')).toBeNull();
		expect(parseLagEventData('nope')).toBeNull();
	});
});

describe('createAlertStream', () => {
	it('connects to the stream URL and dispatches alert and lag events', () => {
		const { stream, created, alerts, lags, statuses } = setup();
		stream.start();
		expect(created).toHaveLength(1);
		expect(created[0].url).toBe('/api/v1/stream/alerts');
		expect(statuses).toContain('connecting');

		created[0].open();
		expect(statuses.at(-1)).toBe('open');

		const alert = makeAlert();
		created[0].dispatch('alert', JSON.stringify(alert));
		created[0].dispatch('lag', '{"skipped":4}');
		created[0].dispatch('alert', 'bad json');
		expect(alerts).toEqual([alert]);
		expect(lags).toEqual([4]);

		stream.start();
		expect(created).toHaveLength(1);
	});

	it('reconnects after a closed connection and reports the gap once open', async () => {
		vi.useFakeTimers();
		const probe = vi.fn(async () => 'error' as const);
		const { stream, created, getGaps } = setup(probe);
		stream.start();
		created[0].open();
		created[0].fail(2);

		await Promise.resolve();
		expect(probe).toHaveBeenCalledTimes(1);
		expect(created).toHaveLength(1);

		await vi.advanceTimersByTimeAsync(100);
		expect(created).toHaveLength(2);
		created[1].open();
		expect(getGaps()).toBe(1);

		stream.close();
		expect(created[1].closed).toBe(true);
	});

	it('stops retrying when the auth probe says unauthorized', async () => {
		vi.useFakeTimers();
		const probe = vi.fn(async () => 'unauthorized' as const);
		const { stream, created, statuses } = setup(probe);
		stream.start();
		created[0].fail(2);
		await Promise.resolve();
		await vi.advanceTimersByTimeAsync(500);

		expect(probe).toHaveBeenCalledTimes(1);
		expect(created).toHaveLength(1);
		expect(statuses.at(-1)).toBe('closed');
	});

	it('keeps open-mode connections alive when the auth probe succeeds', async () => {
		vi.useFakeTimers();
		const probe = vi.fn(async () => 'ok' as const);
		const { stream, created } = setup(probe);
		stream.start();
		created[0].fail(2);
		await Promise.resolve();
		await vi.advanceTimersByTimeAsync(100);
		expect(created).toHaveLength(2);
		created[1].open();
		expect(stream).toBeTruthy();
		stream.close();
	});

	it('lets the browser auto-reconnect without creating a new EventSource', () => {
		const { stream, created, statuses, getGaps } = setup();
		stream.start();
		created[0].fail(0);
		expect(statuses.at(-1)).toBe('reconnecting');
		expect(created).toHaveLength(1);

		created[0].open();
		expect(statuses.at(-1)).toBe('open');
		expect(getGaps()).toBe(0);
	});

	it('ignores events and timers after close', async () => {
		vi.useFakeTimers();
		const { stream, created, alerts, statuses } = setup();
		stream.start();
		const first = created[0];
		stream.close();
		expect(statuses.at(-1)).toBe('closed');

		first.dispatch('alert', JSON.stringify(makeAlert()));
		expect(alerts).toEqual([]);

		first.fail(2);
		await Promise.resolve();
		await vi.advanceTimersByTimeAsync(1000);
		expect(created).toHaveLength(1);
	});
});
