import { describe, expect, it } from 'vitest';

import {
	ALERT_COLUMNS_STORAGE_KEY,
	ALERT_COLUMN_DEFS,
	DEFAULT_ALERT_COLUMNS,
	alertGridTemplate,
	loadAlertColumnPrefs,
	parseAlertColumnPrefs,
	saveAlertColumnPrefs,
	serializeAlertColumnPrefs,
	visibleAlertColumns
} from './columns';

function memoryStorage() {
	const data = new Map<string, string>();
	return {
		data,
		getItem(key: string) {
			return data.get(key) ?? null;
		},
		setItem(key: string, value: string) {
			data.set(key, value);
		}
	};
}

describe('alert column preferences', () => {
	it('defaults to the existing columns plus visible status', () => {
		expect(DEFAULT_ALERT_COLUMNS.status).toBe(true);
		expect(DEFAULT_ALERT_COLUMNS.assignee).toBe(false);
		expect(parseAlertColumnPrefs(null)).toEqual(DEFAULT_ALERT_COLUMNS);
		expect(parseAlertColumnPrefs('not-json')).toEqual(DEFAULT_ALERT_COLUMNS);
		expect(parseAlertColumnPrefs('[]')).toEqual(DEFAULT_ALERT_COLUMNS);
		expect(visibleAlertColumns(DEFAULT_ALERT_COLUMNS).map((column) => column.id)).toContain(
			'status'
		);
		expect(alertGridTemplate(DEFAULT_ALERT_COLUMNS)).toContain('minmax(0,1fr)');
		expect(ALERT_COLUMN_DEFS.find((column) => column.id === 'count')?.label).toBe(
			'事件 / 告警'
		);
	});

	it('reads known boolean fields, ignores unknown keys and never hides every column', () => {
		const parsed = parseAlertColumnPrefs(
			JSON.stringify({ status: false, assignee: true, bogus: true, time: 'no' })
		);
		expect(parsed.status).toBe(false);
		expect(parsed.assignee).toBe(true);
		expect(parsed.time).toBe(true);
		expect(parsed).not.toHaveProperty('bogus');

		const noneVisible: Record<string, boolean> = {};
		for (const column of ALERT_COLUMN_DEFS) noneVisible[column.id] = false;
		expect(parseAlertColumnPrefs(JSON.stringify(noneVisible))).toEqual(DEFAULT_ALERT_COLUMNS);
	});

	it('round-trips through storage and survives storage failures', () => {
		const storage = memoryStorage();
		const prefs = { ...DEFAULT_ALERT_COLUMNS, status: false };
		saveAlertColumnPrefs(storage, prefs);
		expect(storage.data.get(ALERT_COLUMNS_STORAGE_KEY)).toBe(serializeAlertColumnPrefs(prefs));
		expect(loadAlertColumnPrefs(storage)).toEqual(prefs);

		expect(loadAlertColumnPrefs(null)).toEqual(DEFAULT_ALERT_COLUMNS);
		expect(
			loadAlertColumnPrefs({
				getItem() {
					throw new Error('blocked');
				},
				setItem() {
					throw new Error('blocked');
				}
			})
		).toEqual(DEFAULT_ALERT_COLUMNS);
		saveAlertColumnPrefs(
			{
				getItem: () => null,
				setItem() {
					throw new Error('quota');
				}
			},
			prefs
		);
	});
});
