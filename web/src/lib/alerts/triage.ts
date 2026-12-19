import type { AlertStateStatus } from '../api/client';
import { parseRfc3339Ms } from './filters';

export type TriageSeverity = 1 | 2 | 3 | 4;

/** Supported relative time presets on `/alerts` (hours). */
export const ALERT_TIME_PRESET_HOURS = [1, 24, 24 * 7, 24 * 30] as const;

const PRESET_TOLERANCE_HOURS = 2 / 60;

/**
 * Map a filter time range back to a relative preset button.
 * Only ranges with an empty `to` (open-ended "up to now") can match, and the
 * window must be within ±2 minutes of a preset so absolute custom ranges are
 * never highlighted by accident.
 */
export function derivePresetHours(
	from: string,
	to: string,
	now: number = Date.now()
): number | null {
	if (to !== '') return null;
	const fromMs = parseRfc3339Ms(from);
	if (fromMs === null) return null;
	if (!Number.isFinite(now) || now <= fromMs) return null;
	const hours = (now - fromMs) / 3_600_000;
	for (const presetHours of ALERT_TIME_PRESET_HOURS) {
		if (Math.abs(hours - presetHours) <= PRESET_TOLERANCE_HOURS) return presetHours;
	}
	return null;
}

export interface TriageReadoutItem {
	severity: number | null | undefined;
	status: string | null | undefined;
}

export interface TriageReadout {
	pending: number;
	acknowledged: number;
	closed: number;
	falsePositive: number;
	severityCounts: Record<TriageSeverity, number>;
	severityTotal: number;
}

function normalizeStatus(status: string | null | undefined): AlertStateStatus {
	switch (status) {
		case 'acknowledged':
		case 'closed':
		case 'false_positive':
		case 'open':
			return status;
		default:
			return 'open';
	}
}

function isTriageSeverity(value: number | null | undefined): value is TriageSeverity {
	return value === 1 || value === 2 || value === 3 || value === 4;
}

/**
 * Readout strip figures derived from the currently loaded alert list.
 * Unknown severities are excluded from the severity breakdown (and its total);
 * missing/unknown statuses count as open, matching the alert list default.
 */
export function buildTriageReadout(items: readonly TriageReadoutItem[]): TriageReadout {
	const severityCounts: Record<TriageSeverity, number> = { 1: 0, 2: 0, 3: 0, 4: 0 };
	let pending = 0;
	let acknowledged = 0;
	let closed = 0;
	let falsePositive = 0;

	for (const item of items) {
		if (isTriageSeverity(item.severity)) severityCounts[item.severity] += 1;
		switch (normalizeStatus(item.status)) {
			case 'acknowledged':
				acknowledged += 1;
				break;
			case 'closed':
				closed += 1;
				break;
			case 'false_positive':
				falsePositive += 1;
				break;
			case 'open':
			default:
				pending += 1;
				break;
		}
	}

	return {
		pending,
		acknowledged,
		closed,
		falsePositive,
		severityCounts,
		severityTotal:
			severityCounts[1] + severityCounts[2] + severityCounts[3] + severityCounts[4]
	};
}
