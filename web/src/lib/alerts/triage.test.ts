import { describe, expect, it } from 'vitest';

import { buildTriageReadout, derivePresetHours } from './triage';

describe('buildTriageReadout', () => {
	it('returns all zeros for an empty list', () => {
		expect(buildTriageReadout([])).toEqual({
			pending: 0,
			acknowledged: 0,
			closed: 0,
			falsePositive: 0,
			severityCounts: { 1: 0, 2: 0, 3: 0, 4: 0 },
			severityTotal: 0
		});
	});

	it('counts an all-closed list with no pending items', () => {
		const readout = buildTriageReadout([
			{ severity: 1, status: 'closed' },
			{ severity: 2, status: 'closed' },
			{ severity: 4, status: 'closed' }
		]);
		expect(readout.pending).toBe(0);
		expect(readout.acknowledged).toBe(0);
		expect(readout.closed).toBe(3);
		expect(readout.falsePositive).toBe(0);
		expect(readout.severityCounts).toEqual({ 1: 1, 2: 1, 3: 0, 4: 1 });
		expect(readout.severityTotal).toBe(3);
	});

	it('ignores unknown/missing severities and treats missing/unknown statuses as open', () => {
		const readout = buildTriageReadout([
			{ severity: 0, status: null },
			{ severity: 5, status: undefined },
			{ severity: null, status: 'open' },
			{ severity: undefined, status: 'bogus' },
			{ severity: Number.NaN, status: 'acknowledged' }
		]);
		expect(readout.pending).toBe(4);
		expect(readout.acknowledged).toBe(1);
		expect(readout.closed).toBe(0);
		expect(readout.falsePositive).toBe(0);
		expect(readout.severityCounts).toEqual({ 1: 0, 2: 0, 3: 0, 4: 0 });
		expect(readout.severityTotal).toBe(0);
	});

	it('falls back to single status when triage_counts is empty, all zero or invalid', () => {
		const readout = buildTriageReadout([
			{ severity: 1, status: 'closed', triage_counts: {} },
			{ severity: 2, status: 'acknowledged', triage_counts: { open: 0, closed: 0 } },
			{
				severity: 3,
				status: 'false_positive',
				triage_counts: { open: Number.NaN, closed: -3, acknowledged: 'bad' as unknown as number }
			},
			{ severity: 4, status: 'open', triage_counts: null }
		]);
		expect(readout.pending).toBe(1);
		expect(readout.acknowledged).toBe(1);
		expect(readout.closed).toBe(1);
		expect(readout.falsePositive).toBe(1);
		expect(readout.severityCounts).toEqual({ 1: 1, 2: 1, 3: 1, 4: 1 });
		expect(readout.severityTotal).toBe(4);
	});

	it('keeps valid positive counts when other entries are invalid', () => {
		const readout = buildTriageReadout([
			{
				severity: 1,
				status: 'mixed',
				triage_counts: { open: 3, closed: 0, acknowledged: Number.NaN, false_positive: -1 }
			}
		]);
		expect(readout.pending).toBe(3);
		expect(readout.severityCounts[1]).toBe(3);
	});

	it('weights grouped rows by their triage_counts and group severity', () => {
		const readout = buildTriageReadout([
			{ severity: 1, status: 'mixed', triage_counts: { open: 100, closed: 25 } },
			{ severity: 2, status: 'acknowledged', triage_counts: { acknowledged: 4 } },
			{ severity: 4, status: 'false_positive', triage_counts: { false_positive: 2, open: 1 } },
			{ severity: 0, status: 'open', triage_counts: { open: 3 } }
		]);
		expect(readout.pending).toBe(104);
		expect(readout.acknowledged).toBe(4);
		expect(readout.closed).toBe(25);
		expect(readout.falsePositive).toBe(2);
		expect(readout.severityCounts).toEqual({ 1: 125, 2: 4, 3: 0, 4: 3 });
		expect(readout.severityTotal).toBe(132);
	});

	it('aggregates mixed severities and statuses', () => {
		const readout = buildTriageReadout([
			{ severity: 1, status: 'open' },
			{ severity: 1, status: 'acknowledged' },
			{ severity: 2, status: 'closed' },
			{ severity: 2, status: 'false_positive' },
			{ severity: 3, status: 'open' },
			{ severity: 4, status: 'false_positive' },
			{ severity: 4, status: null }
		]);
		expect(readout.pending).toBe(3);
		expect(readout.acknowledged).toBe(1);
		expect(readout.closed).toBe(1);
		expect(readout.falsePositive).toBe(2);
		expect(readout.severityCounts).toEqual({ 1: 2, 2: 2, 3: 1, 4: 2 });
		expect(readout.severityTotal).toBe(7);
	});
});

describe('derivePresetHours', () => {
	const now = Date.UTC(2026, 11, 19, 12, 0, 0);
	const fromHoursAgo = (hours: number) => new Date(now - hours * 3_600_000).toISOString();

	it('matches relative presets when to is empty and the window is within tolerance', () => {
		expect(derivePresetHours(fromHoursAgo(1), '', now)).toBe(1);
		expect(derivePresetHours(fromHoursAgo(24), '', now)).toBe(24);
		expect(derivePresetHours(fromHoursAgo(24 * 7), '', now)).toBe(24 * 7);
		expect(derivePresetHours(fromHoursAgo(24 * 30), '', now)).toBe(24 * 30);
		// ±1 minute stays inside the ±2 minute tolerance.
		expect(derivePresetHours(fromHoursAgo(24 - 1 / 60), '', now)).toBe(24);
		expect(derivePresetHours(fromHoursAgo(24 + 1 / 60), '', now)).toBe(24);
	});

	it('does not match when to is non-empty even if the window equals a preset', () => {
		expect(derivePresetHours(fromHoursAgo(24), fromHoursAgo(0), now)).toBeNull();
		expect(
			derivePresetHours(
				'2026-12-18T12:00:00Z',
				'2026-12-19T12:00:00Z',
				now
			)
		).toBeNull();
	});

	it('does not match when the window deviates beyond tolerance', () => {
		expect(derivePresetHours(fromHoursAgo(24 + 3 / 60), '', now)).toBeNull();
		expect(derivePresetHours(fromHoursAgo(23 - 3 / 60), '', now)).toBeNull();
		expect(derivePresetHours(fromHoursAgo(2), '', now)).toBeNull();
	});

	it('returns null for invalid inputs', () => {
		expect(derivePresetHours('', '', now)).toBeNull();
		expect(derivePresetHours('not-a-time', '', now)).toBeNull();
		expect(derivePresetHours('2026-12-19T13:00:00Z', '', now)).toBeNull();
		expect(derivePresetHours(fromHoursAgo(0), '', now)).toBeNull();
		expect(derivePresetHours(fromHoursAgo(24), '', Number.NaN)).toBeNull();
	});
});
