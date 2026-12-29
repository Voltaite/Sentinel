import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	ApiError,
	alertFilterQuery,
	batchSetAlertState,
	clearCsrfToken,
	createApiClient,
	createSuppression,
	deleteSuppression,
	downloadAlertExport,
	downloadPcap,
	getAlert,
	getAlertExport,
	getAlertPayload,
	getAlertRaw,
	getAlertState,
	getAlertTimeseries,
	getAlertTimeline,
	getRelatedAlerts,
	listAlertGroupEvents,
	listAlertGroups,
	listAlerts,
	listPcap,
	listSuppressions,
	setAlertGroupsState,
	setAlertState,
	setBearerToken,
	setCsrfToken,
	type ApiClientOptions
} from '../api/client';

function makeClient(
	fetchMock: (request: Request) => Promise<Response>,
	options: Partial<ApiClientOptions> = {}
) {
	return createApiClient({
		baseUrl: 'http://sentinel.test',
		fetch: fetchMock,
		getOrigin: () => 'http://sentinel.test',
		...options
	});
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function errorResponse(status: number, code: string, message: string): Response {
	return jsonResponse({ error: { code, message, field: null } }, status);
}

function requestFrom(fetchMock: ReturnType<typeof vi.fn>, index = 0): Request {
	return fetchMock.mock.calls[index]?.[0] as Request;
}

const bigAlertId = '1234567890123456789';

const stateFixture = {
	alert_id: bigAlertId,
	status: 'acknowledged',
	assignee_id: 'u-1',
	note: 'triaged',
	updated_at: '2026-12-16T03:05:00.000Z',
	found: true
};

afterEach(() => {
	clearCsrfToken();
	setBearerToken(null);
});

describe('alert list filters', () => {
	it('forwards every filter with the backend parameter names', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
		await listAlerts(
			{
				limit: 50,
				q: 'ssh',
				from: '2026-12-16T00:00:00Z',
				to: '2026-12-16T12:00:00Z',
				sensor_id: 'sensor-a',
				signature_id: '2001,2002',
				severity: '1,3',
				event_type: 'scan_probe,brute_force',
				asset: 'web-1',
				src_ip: '10.0.0.5',
				dst_ip: '2001:db8::1',
				dst_port: '443',
				proto: 'TCP',
				asset_group: 'core',
				status: 'acknowledged'
			},
			makeClient(fetchMock)
		);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/alerts');
		expect(url.searchParams.get('limit')).toBe('50');
		expect(url.searchParams.get('q')).toBe('ssh');
		expect(url.searchParams.get('from')).toBe('2026-12-16T00:00:00Z');
		expect(url.searchParams.get('to')).toBe('2026-12-16T12:00:00Z');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('signature_id')).toBe('2001,2002');
		expect(url.searchParams.get('severity')).toBe('1,3');
		expect(url.searchParams.get('event_type')).toBe('scan_probe,brute_force');
		expect(url.searchParams.get('asset')).toBe('web-1');
		expect(url.searchParams.get('src_ip')).toBe('10.0.0.5');
		expect(url.searchParams.get('dst_ip')).toBe('2001:db8::1');
		expect(url.searchParams.get('dst_port')).toBe('443');
		expect(url.searchParams.get('proto')).toBe('TCP');
		expect(url.searchParams.get('asset_group')).toBe('core');
		expect(url.searchParams.get('status')).toBe('acknowledged');
	});
});

describe('alert filter query conversion', () => {
	it('converts a valid dst_port string to the numeric query value', () => {
		expect(alertFilterQuery({ proto: 'TCP', dst_port: '0443' })).toEqual({
			proto: 'TCP',
			dst_port: 443
		});
		expect(alertFilterQuery({ dst_port: '0' })).toEqual({ dst_port: 0 });
		expect(alertFilterQuery({ dst_port: 'not-a-port' })).toEqual({
			dst_port: 'not-a-port'
		});
	});
});

describe('alert group endpoints', () => {
	it('GET /alerts/groups forwards filters, proto and pagination', async () => {
		const responseBody = { items: [], next_cursor: 'next', total_groups: 0 };
		const fetchMock = vi.fn(async () => jsonResponse(responseBody));
		await expect(
			listAlertGroups(
				{
					limit: 50,
					cursor: 'prev',
					from: '2026-12-16T00:00:00Z',
					to: '2026-12-16T12:00:00Z',
					sensor_id: 'sensor-a',
					signature_id: '2001,2002',
					severity: '1,3',
					event_type: 'scan_probe',
					asset: 'web-1',
					asset_name: 'web,db',
					src_ip: '10.0.0.5',
					dst_ip: '10.0.0.10',
					dst_port: '443',
					proto: 'TCP',
					asset_group: 'core',
					status: 'open',
					q: 'ssh'
				},
				makeClient(fetchMock)
			)
		).resolves.toEqual(responseBody);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/alerts/groups');
		expect(url.searchParams.get('limit')).toBe('50');
		expect(url.searchParams.get('cursor')).toBe('prev');
		expect(url.searchParams.get('from')).toBe('2026-12-16T00:00:00Z');
		expect(url.searchParams.get('to')).toBe('2026-12-16T12:00:00Z');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('signature_id')).toBe('2001,2002');
		expect(url.searchParams.get('severity')).toBe('1,3');
		expect(url.searchParams.get('event_type')).toBe('scan_probe');
		expect(url.searchParams.get('asset')).toBe('web-1');
		expect(url.searchParams.get('asset_name')).toBe('web,db');
		expect(url.searchParams.get('src_ip')).toBe('10.0.0.5');
		expect(url.searchParams.get('dst_ip')).toBe('10.0.0.10');
		expect(url.searchParams.get('dst_port')).toBe('443');
		expect(url.searchParams.get('proto')).toBe('TCP');
		expect(url.searchParams.get('asset_group')).toBe('core');
		expect(url.searchParams.get('status')).toBe('open');
		expect(url.searchParams.get('q')).toBe('ssh');
	});

	it('GET /alerts/groups/events carries the required group key and scope', async () => {
		const responseBody = { items: [], next_cursor: null, total_events: 0 };
		const fetchMock = vi.fn(async () => jsonResponse(responseBody));
		await expect(
			listAlertGroupEvents(
				{
					sensor_id: 'sensor-a',
					src_ip: '10.0.0.5',
					dst_ip: '10.0.0.10',
					dst_port: 443,
					proto: 'TCP',
					limit: 20,
					cursor: 'next',
					from: '2026-12-16T00:00:00Z',
					to: '2026-12-16T12:00:00Z',
					signature_id: '2001',
					severity: '1,2',
					event_type: 'scan_probe',
					asset: 'web-1',
					asset_name: 'web,db',
					asset_group: 'core',
					status: 'open',
					q: 'ssh'
				},
				makeClient(fetchMock)
			)
		).resolves.toEqual(responseBody);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/alerts/groups/events');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('src_ip')).toBe('10.0.0.5');
		expect(url.searchParams.get('dst_ip')).toBe('10.0.0.10');
		expect(url.searchParams.get('dst_port')).toBe('443');
		expect(url.searchParams.get('proto')).toBe('TCP');
		expect(url.searchParams.get('limit')).toBe('20');
		expect(url.searchParams.get('cursor')).toBe('next');
		expect(url.searchParams.get('from')).toBe('2026-12-16T00:00:00Z');
		expect(url.searchParams.get('to')).toBe('2026-12-16T12:00:00Z');
		expect(url.searchParams.get('signature_id')).toBe('2001');
		expect(url.searchParams.get('severity')).toBe('1,2');
		expect(url.searchParams.get('event_type')).toBe('scan_probe');
		expect(url.searchParams.get('asset')).toBe('web-1');
		expect(url.searchParams.get('asset_name')).toBe('web,db');
		expect(url.searchParams.get('asset_group')).toBe('core');
		expect(url.searchParams.get('status')).toBe('open');
		expect(url.searchParams.get('q')).toBe('ssh');
	});

	it('keeps an explicit empty proto parameter for groups without a transport protocol', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				jsonResponse({ items: [], next_cursor: null, total_events: 0 })
			)
			.mockResolvedValueOnce(jsonResponse({ items: [], next_cursor: null }));
		const client = makeClient(fetchMock);
		await listAlertGroupEvents(
			{
				sensor_id: 'sensor-a',
				src_ip: '0.0.0.0',
				dst_ip: '0.0.0.0',
				dst_port: 0,
				proto: ''
			},
			client
		);
		await listAlerts({ proto: '', dst_port: '0' }, client);
		for (const index of [0, 1]) {
			const url = new URL(requestFrom(fetchMock, index).url);
			expect(url.searchParams.has('proto'), `request ${index}`).toBe(true);
			expect(url.searchParams.get('proto'), `request ${index}`).toBe('');
		}
		expect(alertFilterQuery({ proto: '' })).toEqual({ proto: '' });
	});

	it('POST /alerts/groups/state sends CSRF and the exact body', async () => {
		setCsrfToken('csrf-token');
		let seenBody: unknown;
		const responseBody = {
			updated: 3,
			groups: [
				{
					sensor_id: 'sensor-a',
					src_ip: '10.0.0.5',
					dst_ip: '10.0.0.10',
					dst_port: 443,
					proto: 'TCP',
					updated: 3,
					status: 'acknowledged'
				}
			]
		};
		const fetchMock = vi.fn(async (request: Request) => {
			seenBody = await request.clone().json();
			return jsonResponse(responseBody);
		});
		const body = {
			groups: [
				{
					sensor_id: 'sensor-a',
					src_ip: '10.0.0.5',
					dst_ip: '10.0.0.10',
					dst_port: 443,
					proto: 'TCP'
				}
			],
			scope: {
				from: '2026-12-16T00:00:00Z',
				to: '2026-12-16T12:00:00Z',
				status: 'open',
				proto: 'TCP',
				dst_port: 443,
				severity: [1, 2],
				signature_id: [2001]
			},
			status: 'acknowledged',
			assignee_id: 'u-1',
			note: 'bulk'
		};
		await expect(setAlertGroupsState(body, makeClient(fetchMock))).resolves.toEqual(responseBody);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(new URL(request.url).pathname).toBe('/api/v1/alerts/groups/state');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		expect(seenBody).toEqual(body);
	});
});

describe('alert detail and triage endpoints', () => {
	it('preserves the full u64 alert id in the path and forwards sensor_id', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ alert_id: bigAlertId }));
		await getAlert(bigAlertId, { sensor_id: 'sensor:a' }, makeClient(fetchMock));
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe(`/api/v1/alerts/${bigAlertId}`);
		expect(url.searchParams.get('sensor_id')).toBe('sensor:a');
		expect(requestFrom(fetchMock).method).toBe('GET');
	});

	it('requests related alerts and timeline with the alert id, sensor and window', async () => {
		const fetchMock = vi.fn(async (request: Request) => {
			if (request.url.includes('/related')) {
				return jsonResponse({
					base: { alert_id: bigAlertId },
					window_seconds: 3600,
					same_flow: [],
					same_five_tuple: [],
					same_src: [],
					same_dst: [],
					truncated: false
				});
			}
			return jsonResponse({
				alert_id: bigAlertId,
				sensor_id: 'sensor-a',
				flow_id: '101',
				window_seconds: 600,
				items: [],
				truncated: false
			});
		});
		const client = makeClient(fetchMock);
		await getRelatedAlerts(
			bigAlertId,
			{ sensor_id: 'sensor-a', window_seconds: 600 },
			client
		);
		await getAlertTimeline(bigAlertId, { sensor_id: 'sensor-a', window_seconds: 600 }, client);

		const relatedUrl = new URL(requestFrom(fetchMock, 0).url);
		expect(relatedUrl.pathname).toBe(`/api/v1/alerts/${bigAlertId}/related`);
		expect(relatedUrl.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(relatedUrl.searchParams.get('window_seconds')).toBe('600');

		const timelineUrl = new URL(requestFrom(fetchMock, 1).url);
		expect(timelineUrl.pathname).toBe(`/api/v1/alerts/${bigAlertId}/timeline`);
		expect(timelineUrl.searchParams.get('sensor_id')).toBe('sensor-a');
	});

	it('reads alert state', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(stateFixture));
		await expect(getAlertState(bigAlertId, makeClient(fetchMock))).resolves.toEqual(stateFixture);
		expect(new URL(requestFrom(fetchMock).url).pathname).toBe(
			`/api/v1/alerts/${bigAlertId}/state`
		);
	});

	it('PATCHes state with CSRF and the exact alert id', async () => {
		setCsrfToken('csrf-token');
		let seenBody: unknown;
		const fetchMock = vi.fn(async (request: Request) => {
			seenBody = await request.clone().json();
			return jsonResponse(stateFixture);
		});
		const client = makeClient(fetchMock);

		await expect(
			setAlertState(bigAlertId, { status: 'acknowledged', note: 'triaged' }, client)
		).resolves.toEqual(stateFixture);

		const request = requestFrom(fetchMock);
		expect(request.method).toBe('PATCH');
		expect(new URL(request.url).pathname).toBe(`/api/v1/alerts/${bigAlertId}/state`);
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		expect(seenBody).toEqual({ status: 'acknowledged', note: 'triaged' });
	});

	it('surfaces a 403 state write as ApiError without calling the 401 hook', async () => {
		const onUnauthorized = vi.fn();
		const client = makeClient(
			async () => errorResponse(403, 'forbidden', 'role viewer may not perform this operation'),
			{ onUnauthorized }
		);
		await expect(
			setAlertState(bigAlertId, { status: 'closed', note: null }, client)
		).rejects.toMatchObject({ status: 403, code: 'forbidden' });
		expect(onUnauthorized).not.toHaveBeenCalled();
	});
});

describe('suppression endpoints', () => {
	it('lists suppressions with pagination', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: 'next' }));
		await listSuppressions({ limit: 10, cursor: 'prev' }, makeClient(fetchMock));
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/suppressions');
		expect(url.searchParams.get('limit')).toBe('10');
		expect(url.searchParams.get('cursor')).toBe('prev');
	});

	it('creates a suppression with CSRF, window fields and parses 201', async () => {
		setCsrfToken('csrf-token');
		let seenBody: unknown;
		const created = {
			id: 'sup-1',
			match_type: 'cidr',
			match_value: '10.0.0.0/8',
			reason: 'noisy',
			expires_at: null,
			weekdays: [1, 3, 5],
			start_time: '22:00',
			end_time: '06:00',
			created_by: 'u-1',
			created_at: '2026-12-16T03:05:00Z'
		};
		const fetchMock = vi.fn(async (request: Request) => {
			seenBody = await request.clone().json();
			return jsonResponse(created, 201);
		});

		await expect(
			createSuppression(
				{
					match_type: 'cidr',
					match_value: '10.0.0.0/8',
					reason: 'noisy',
					expires_at: null,
					weekdays: [1, 3, 5],
					start_time: '22:00',
					end_time: '06:00'
				},
				makeClient(fetchMock)
			)
		).resolves.toEqual(created);

		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(new URL(request.url).pathname).toBe('/api/v1/suppressions');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		expect(seenBody).toEqual({
			match_type: 'cidr',
			match_value: '10.0.0.0/8',
			reason: 'noisy',
			expires_at: null,
			weekdays: [1, 3, 5],
			start_time: '22:00',
			end_time: '06:00'
		});
	});

	it('deletes a suppression only on 204 and sends CSRF', async () => {
		setCsrfToken('csrf-token');
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		await expect(deleteSuppression('sup-1', makeClient(fetchMock))).resolves.toBeUndefined();
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('DELETE');
		expect(new URL(request.url).pathname).toBe('/api/v1/suppressions/sup-1');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');

		const fail = makeClient(async () => errorResponse(403, 'forbidden', 'no'));
		await expect(deleteSuppression('sup-1', fail)).rejects.toBeInstanceOf(ApiError);
	});
});

describe('pcap endpoints', () => {
	it('lists captures for an alert, preserving the exact u64 alert id', async () => {
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
		await listPcap(
			{ alert_id: bigAlertId, sensor_id: 'sensor-a', limit: 50 },
			makeClient(fetchMock)
		);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/pcap');
		expect(url.searchParams.get('alert_id')).toBe(bigAlertId);
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('limit')).toBe('50');
	});

	it('lists captures by a 19-digit flow id without losing precision', async () => {
		const bigFlowId = '1234567890123456789';
		const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
		await listPcap({ flow_id: bigFlowId, limit: 10 }, makeClient(fetchMock));
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/pcap');
		expect(url.searchParams.get('flow_id')).toBe(bigFlowId);
	});

	it('downloads a pcap blob with filename and query sensor_id', async () => {
		const fetchMock = vi.fn(async () =>
			new Response(new Blob([new Uint8Array([1, 2, 3])]), {
				status: 200,
				headers: {
					'content-type': 'application/zstd',
					'content-disposition': 'attachment; filename="101.pcap.zst"'
				}
			})
		);
		const result = await downloadPcap(
			'101',
			{ sensor_id: 'sensor-a' },
			makeClient(fetchMock)
		);
		expect(result.filename).toBe('101.pcap.zst');
		expect(result.blob.size).toBe(3);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/pcap/101');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
	});

	it('downloads by a 19-digit flow id without converting it to a number', async () => {
		const bigFlowId = '1234567890123456789';
		const fetchMock = vi.fn(async () =>
			new Response(new Blob([new Uint8Array([1])]), {
				status: 200,
				headers: {
					'content-type': 'application/zstd',
					'content-disposition': `attachment; filename="${bigFlowId}.pcap.zst"`
				}
			})
		);
		const result = await downloadPcap(bigFlowId, {}, makeClient(fetchMock));
		expect(result.filename).toBe(`${bigFlowId}.pcap.zst`);
		expect(new URL(requestFrom(fetchMock).url).pathname).toBe(`/api/v1/pcap/${bigFlowId}`);
	});

	it('turns a 404 pcap download into ApiError', async () => {
		const fetchMock = vi.fn(async () =>
			errorResponse(404, 'not_found', 'no capture for flow 101')
		);
		await expect(downloadPcap('101', {}, makeClient(fetchMock))).rejects.toMatchObject({
			status: 404,
			code: 'not_found'
		});
	});
});

describe('alert timeseries, batch and export endpoints', () => {
	it('GET /alerts/timeseries forwards filters, status and bucket_seconds', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse({
				bucket_seconds: 300,
				from: '2026-12-09T00:00:00.000000Z',
				to: '2026-12-16T00:00:00.000000Z',
				items: []
			})
		);
		await getAlertTimeseries(
			{
				from: '2026-12-09T00:00:00Z',
				sensor_id: 'sensor-a',
				severity: '1,2',
				status: 'open',
				bucket_seconds: 300
			},
			makeClient(fetchMock)
		);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe('/api/v1/alerts/timeseries');
		expect(url.searchParams.get('from')).toBe('2026-12-09T00:00:00Z');
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(url.searchParams.get('severity')).toBe('1,2');
		expect(url.searchParams.get('status')).toBe('open');
		expect(url.searchParams.get('bucket_seconds')).toBe('300');
	});

	it('POST /alerts/batch-state sends CSRF and the exact body', async () => {
		setCsrfToken('csrf-token');
		let seenBody: unknown;
		const responseBody = {
			updated: 2,
			items: [stateFixture, { ...stateFixture, alert_id: '2' }]
		};
		const fetchMock = vi.fn(async (request: Request) => {
			seenBody = await request.clone().json();
			return jsonResponse(responseBody);
		});
		await expect(
			batchSetAlertState(
				{ alert_ids: [bigAlertId, '2'], status: 'acknowledged', note: 'bulk' },
				makeClient(fetchMock)
			)
		).resolves.toEqual(responseBody);
		const request = requestFrom(fetchMock);
		expect(request.method).toBe('POST');
		expect(new URL(request.url).pathname).toBe('/api/v1/alerts/batch-state');
		expect(request.headers.get('x-csrf-token')).toBe('csrf-token');
		expect(seenBody).toEqual({
			alert_ids: [bigAlertId, '2'],
			status: 'acknowledged',
			note: 'bulk'
		});
	});

	it('GET /alerts/{id}/export returns JSON or a downloadable blob with filename', async () => {
		const report = {
			exported_at: '2026-12-16T03:06:00.000000Z',
			alert: { alert_id: bigAlertId },
			raw: '{}',
			state: stateFixture,
			related: {
				window_seconds: 3600,
				same_flow: [],
				same_five_tuple: [],
				same_src: [],
				same_dst: [],
				truncated: false
			},
			timeline: { alert_id: bigAlertId, sensor_id: 's', flow_id: '1', window_seconds: 3600, items: [], truncated: false },
			pcap: { items: [], truncated: false }
		};
		const jsonMock = vi.fn(async () => jsonResponse(report));
		await expect(
			getAlertExport(bigAlertId, { sensor_id: 'sensor-a', window_seconds: 600 }, makeClient(jsonMock))
		).resolves.toEqual(report);
		const jsonUrl = new URL(requestFrom(jsonMock).url);
		expect(jsonUrl.pathname).toBe(`/api/v1/alerts/${bigAlertId}/export`);
		expect(jsonUrl.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(jsonUrl.searchParams.get('window_seconds')).toBe('600');

		const blobMock = vi.fn(async () =>
			new Response(new Blob([new Uint8Array([1, 2])]), {
				status: 200,
				headers: {
					'content-type': 'application/json',
					'content-disposition': `attachment; filename="alert-${bigAlertId}.json"`
				}
			})
		);
		const result = await downloadAlertExport(bigAlertId, {}, makeClient(blobMock));
		expect(result.filename).toBe(`alert-${bigAlertId}.json`);
		expect(result.blob.size).toBe(2);
		expect(new URL(requestFrom(blobMock).url).pathname).toBe(
			`/api/v1/alerts/${bigAlertId}/export`
		);
	});

	it('GET /alerts/{id}/raw returns the lightweight sanitized row', async () => {
		const body = { alert_id: bigAlertId, raw: '{"alert":{"signature":"sig"}}' };
		const fetchMock = vi.fn(async () => jsonResponse(body));
		await expect(
			getAlertRaw(bigAlertId, { sensor_id: 'sensor-a' }, makeClient(fetchMock))
		).resolves.toEqual(body);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe(`/api/v1/alerts/${bigAlertId}/raw`);
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(requestFrom(fetchMock).method).toBe('GET');
	});

	it('GET /alerts/{id}/payload returns the triggering payload shape', async () => {
		const body = {
			alert_id: bigAlertId,
			has_payload: true,
			payload_printable: 'GET / HTTP/1.1\r\n',
			payload: 'R0VUIC8gSFRUUC8xLjE=',
			payload_length: 16,
			has_response: true,
			response_status: 200,
			response_content_type: 'application/json',
			response_printable: '{"ok":true}',
			response_length: 11,
			response_truncated: false
		};
		const fetchMock = vi.fn(async () => jsonResponse(body));
		await expect(
			getAlertPayload(bigAlertId, { sensor_id: 'sensor-a' }, makeClient(fetchMock))
		).resolves.toEqual(body);
		const url = new URL(requestFrom(fetchMock).url);
		expect(url.pathname).toBe(`/api/v1/alerts/${bigAlertId}/payload`);
		expect(url.searchParams.get('sensor_id')).toBe('sensor-a');
		expect(requestFrom(fetchMock).method).toBe('GET');
	});
});
