/**
 * Column visibility preferences for the `/alerts` list. Persisted in
 * localStorage as JSON; unknown keys and malformed values fall back to the
 * default layout so a stale or hand-edited value cannot hide every column.
 */
export type AlertColumnId =
	| 'time'
	| 'severity'
	| 'signature'
	| 'count'
	| 'endpoints'
	| 'protocol'
	| 'status'
	| 'assignee';

export type AlertColumnPrefs = Record<AlertColumnId, boolean>;

export interface AlertColumnDef {
	id: AlertColumnId;
	label: string;
	/** Inline CSS grid track for the md+ header/row layout. */
	track: string;
}

export const ALERT_COLUMN_DEFS: AlertColumnDef[] = [
	{ id: 'time', label: '时间', track: '150px' },
	{ id: 'severity', label: '级别', track: '64px' },
	{ id: 'signature', label: '规则签名', track: 'minmax(0,1fr)' },
	{ id: 'count', label: '事件 / 告警', track: 'minmax(96px,112px)' },
	{ id: 'endpoints', label: '源 → 目的', track: 'minmax(0,260px)' },
	{ id: 'protocol', label: '协议', track: '72px' },
	{ id: 'status', label: '处置状态', track: '84px' },
	{ id: 'assignee', label: '负责人 / 更新时间', track: '160px' }
];

export const DEFAULT_ALERT_COLUMNS: AlertColumnPrefs = {
	time: true,
	severity: true,
	signature: true,
	count: true,
	endpoints: true,
	protocol: true,
	status: true,
	assignee: false
};

export const ALERT_COLUMNS_STORAGE_KEY = 'sentinel.alerts.columns.v1';

function isColumnId(value: string): value is AlertColumnId {
	return ALERT_COLUMN_DEFS.some((column) => column.id === value);
}

/** Parse a stored preference string; missing or invalid input returns defaults. */
export function parseAlertColumnPrefs(raw: string | null | undefined): AlertColumnPrefs {
	const prefs: AlertColumnPrefs = { ...DEFAULT_ALERT_COLUMNS };
	if (!raw) return prefs;
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return prefs;
	}
	if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return prefs;
	for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
		if (isColumnId(key) && typeof value === 'boolean') {
			prefs[key] = value;
		}
	}
	// Keep at least one column visible; otherwise the list becomes unreadable.
	if (!ALERT_COLUMN_DEFS.some((column) => prefs[column.id])) {
		return { ...DEFAULT_ALERT_COLUMNS };
	}
	return prefs;
}

export function serializeAlertColumnPrefs(prefs: AlertColumnPrefs): string {
	const ordered: Record<string, boolean> = {};
	for (const column of ALERT_COLUMN_DEFS) {
		ordered[column.id] = prefs[column.id];
	}
	return JSON.stringify(ordered);
}

export interface ColumnStorage {
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
}

export function loadAlertColumnPrefs(storage: ColumnStorage | null | undefined): AlertColumnPrefs {
	if (!storage) return { ...DEFAULT_ALERT_COLUMNS };
	try {
		return parseAlertColumnPrefs(storage.getItem(ALERT_COLUMNS_STORAGE_KEY));
	} catch {
		return { ...DEFAULT_ALERT_COLUMNS };
	}
}

export function saveAlertColumnPrefs(
	storage: ColumnStorage | null | undefined,
	prefs: AlertColumnPrefs
): void {
	if (!storage) return;
	try {
		storage.setItem(ALERT_COLUMNS_STORAGE_KEY, serializeAlertColumnPrefs(prefs));
	} catch {
		// Storage may be unavailable (private mode/quota); preferences stay in memory.
	}
}

export function visibleAlertColumns(prefs: AlertColumnPrefs): AlertColumnDef[] {
	return ALERT_COLUMN_DEFS.filter((column) => prefs[column.id]);
}

export function alertGridTemplate(prefs: AlertColumnPrefs): string {
	return visibleAlertColumns(prefs)
		.map((column) => column.track)
		.join(' ');
}
