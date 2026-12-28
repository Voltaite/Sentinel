import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readWebFile(relativePath: string): string {
	for (const candidate of [
		resolve(process.cwd(), relativePath),
		resolve(process.cwd(), 'web', relativePath)
	]) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

const drawer = readWebFile('src/lib/components/alerts/AlertDrawer.svelte');
const interaction = readWebFile('src/lib/components/alerts/AlertInteractionTab.svelte');
const detailTab = readWebFile('src/lib/components/alerts/AlertDetailTab.svelte');

describe('AlertInteractionTab behavior evidence contract', () => {
	it('auto-loads raw evidence through the shared source helper and reuses one request', () => {
		expect(drawer).toContain("import { parseBehaviorEvidence } from '$lib/alerts/behavior';");
		expect(drawer).toContain(
			"import { needsRawEvidence, parseAnomalyEvidence } from '$lib/alerts/anomaly';"
		);
		expect(drawer).toContain('if (needsRawEvidence(alert.rule_source))');
		expect(drawer).toContain('needsRawEvidence(fresh.rule_source) &&');
		expect(drawer).toContain('if (rawEveRequest) return rawEveRequest;');
		expect(drawer).toContain(
			"detail.rule_source === 'behavior' ? parseBehaviorEvidence(rawEve) : null"
		);
	});

	it('renders readable evidence while keeping the raw record section in the detail tab', () => {
		const start = interaction.indexOf('<!-- Behavior evidence -->');
		const end = interaction.indexOf('<!-- Protocol anomaly evidence -->');
		expect(start).toBeGreaterThanOrEqual(0);
		expect(end).toBeGreaterThan(start);
		const section = interaction.slice(start, end);
		expect(section).toContain('data-testid="alert-behavior-section"');
		expect(section).toContain('aria-labelledby="alert-behavior-heading"');
		expect(section).toContain('行为检测证据');
		expect(section).toContain('模型');
		expect(section).toContain('置信度');
		expect(section).toContain('评分');
		expect(section).toContain('behaviorEvidence.summary');
		expect(section).toContain('behaviorEvidence.entries');
		expect(section).not.toContain('entry.key');
		expect(section).toContain('onclick={onRetryRaw}');
		expect(detailTab).toContain('扩展信息');
		expect(detailTab).toContain('查看原始告警记录');
		expect(detailTab).toContain('原始数据');
	});
});
