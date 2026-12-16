import type { AlertItem } from '../api/client';

export const ALERT_STREAM_URL = '/api/v1/stream/alerts';

const CONNECTING_STATE = 0;
const CLOSED_STATE = 2;

export type AlertStreamStatus = 'connecting' | 'open' | 'reconnecting' | 'closed';
export type AuthProbeResult = 'ok' | 'unauthorized' | 'error';

/** Minimal EventSource surface used by the stream manager (easy to fake in tests). */
export interface EventSourceLike {
	readonly readyState: number;
	addEventListener(type: string, listener: (event: Event) => void): void;
	close(): void;
}

export interface AlertStreamOptions {
	url?: string;
	EventSourceImpl?: new (url: string) => EventSourceLike;
	/**
	 * Called when the browser-side EventSource reports a closed connection
	 * (401/403 or a non-SSE response). Returning `unauthorized` stops retries:
	 * the API client's 401 hook takes over and sends the user to /login. Open
	 * mode (`require_auth=false`) answers `/auth/me` with 200, so `ok` keeps
	 * the stream reconnecting.
	 */
	probeAuth?: () => Promise<AuthProbeResult>;
	onAlert: (alert: AlertItem) => void;
	onLag?: (skipped: number) => void;
	onStatus?: (status: AlertStreamStatus) => void;
	/** Fired after a manually re-created connection opens (no Last-Event-ID was sent). */
	onReconnectGap?: () => void;
	backoffMs?: number[];
}

export function parseAlertEventData(data: unknown): AlertItem | null {
	if (typeof data !== 'string' || !data) return null;
	try {
		const parsed: unknown = JSON.parse(data);
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
		const alert = parsed as Partial<AlertItem>;
		if (
			typeof alert.alert_id !== 'string' ||
			typeof alert.ts !== 'string' ||
			typeof alert.sensor_id !== 'string' ||
			typeof alert.signature !== 'string'
		) {
			return null;
		}
		return alert as AlertItem;
	} catch {
		return null;
	}
}

export function parseLagEventData(data: unknown): number | null {
	if (typeof data !== 'string' || !data) return null;
	try {
		const parsed: unknown = JSON.parse(data);
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
		const skipped = (parsed as { skipped?: unknown }).skipped;
		if (typeof skipped !== 'number' || !Number.isFinite(skipped) || skipped < 0) return null;
		return Math.floor(skipped);
	} catch {
		return null;
	}
}

export interface AlertStreamHandle {
	start(): void;
	close(): void;
}

export function createAlertStream(options: AlertStreamOptions): AlertStreamHandle {
	const url = options.url ?? ALERT_STREAM_URL;
	const delays = options.backoffMs ?? [1000, 2000, 5000, 10000, 30000];
	let source: EventSourceLike | null = null;
	let stopped = false;
	let started = false;
	let probing = false;
	let manualReconnect = false;
	let reconnectAttempt = 0;
	let timer: ReturnType<typeof setTimeout> | null = null;
	let lastStatus: AlertStreamStatus | null = null;

	function emitStatus(status: AlertStreamStatus): void {
		if (lastStatus === status) return;
		lastStatus = status;
		options.onStatus?.(status);
	}

	function closeSource(): void {
		if (!source) return;
		try {
			source.close();
		} catch {
			// Closing an already closed EventSource is harmless.
		}
		source = null;
	}

	function scheduleReconnect(): void {
		if (stopped || timer !== null) return;
		const delay = delays[Math.min(reconnectAttempt, delays.length - 1)] ?? 1000;
		reconnectAttempt += 1;
		timer = setTimeout(() => {
			timer = null;
			if (stopped) return;
			connect(true);
		}, delay);
	}

	async function handleClosedConnection(): Promise<void> {
		closeSource();
		emitStatus('reconnecting');
		if (probing) return;
		probing = true;
		try {
			const result = await (options.probeAuth
				? options.probeAuth()
				: Promise.resolve<AuthProbeResult>('ok'));
			if (stopped) return;
			if (result === 'unauthorized') {
				stopped = true;
				emitStatus('closed');
				return;
			}
			scheduleReconnect();
		} catch {
			if (!stopped) scheduleReconnect();
		} finally {
			probing = false;
		}
	}

	function connect(isManualReconnect: boolean): void {
		if (stopped) return;
		const Impl =
			options.EventSourceImpl ??
			(typeof EventSource !== 'undefined'
				? (EventSource as unknown as new (url: string) => EventSourceLike)
				: undefined);
		if (!Impl) {
			emitStatus('closed');
			return;
		}
		manualReconnect = isManualReconnect;
		emitStatus(isManualReconnect ? 'reconnecting' : 'connecting');
		let current: EventSourceLike;
		try {
			current = new Impl(url);
		} catch {
			emitStatus('reconnecting');
			scheduleReconnect();
			return;
		}
		source = current;

		current.addEventListener('alert', (event) => {
			if (stopped || source !== current) return;
			const alert = parseAlertEventData((event as MessageEvent).data);
			if (alert) options.onAlert(alert);
		});
		current.addEventListener('lag', (event) => {
			if (stopped || source !== current) return;
			const skipped = parseLagEventData((event as MessageEvent).data);
			if (skipped !== null) options.onLag?.(skipped);
		});
		current.addEventListener('open', () => {
			if (stopped || source !== current) return;
			reconnectAttempt = 0;
			emitStatus('open');
			if (manualReconnect) {
				manualReconnect = false;
				options.onReconnectGap?.();
			}
		});
		current.addEventListener('error', () => {
			if (stopped || source !== current) return;
			if (current.readyState === CONNECTING_STATE) {
				// The browser keeps this EventSource alive and resends Last-Event-ID.
				emitStatus('reconnecting');
				return;
			}
			if (current.readyState === CLOSED_STATE) {
				void handleClosedConnection();
			}
		});
	}

	return {
		start(): void {
			if (started || stopped) return;
			started = true;
			connect(false);
		},
		close(): void {
			if (stopped && !source && timer === null) return;
			stopped = true;
			if (timer !== null) {
				clearTimeout(timer);
				timer = null;
			}
			closeSource();
			emitStatus('closed');
		}
	};
}
