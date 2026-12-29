import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { needsRawEvidence } from '../../alerts/anomaly';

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
const anomalyModule = readWebFile('src/lib/alerts/anomaly.ts');

describe('AlertInteractionTab protocol anomaly evidence contract', () => {
	it('auto-loads raw evidence for protocol anomaly alerts through the shared helper', () => {
		expect(needsRawEvidence('protocol_anomaly')).toBe(true);
		expect(needsRawEvidence('behavior')).toBe(true);
		expect(needsRawEvidence('et/open')).toBe(false);
		expect(anomalyModule).toContain(
			"return ruleSource === 'behavior' || ruleSource === 'protocol_anomaly';"
		);
		expect(drawer).toContain(
			"import { needsRawEvidence, parseAnomalyEvidence } from '$lib/alerts/anomaly';"
		);
		expect(drawer).toContain('if (needsRawEvidence(alert.rule_source))');
		expect(drawer).toContain('needsRawEvidence(fresh.rule_source) &&');
		expect(drawer).toContain(
			"detail.rule_source === 'protocol_anomaly' ? parseAnomalyEvidence(rawEve) : null"
		);
	});

	it('renders loading, error/retry, empty and evidence branches with Chinese labels', () => {
		const start = interaction.indexOf('<!-- Protocol anomaly evidence -->');
		const end = interaction.indexOf('<!-- Payload -->');
		expect(start).toBeGreaterThanOrEqual(0);
		expect(end).toBeGreaterThan(start);
		const section = interaction.slice(start, end);

		expect(section).toContain('<section');
		expect(section).toContain('data-testid="alert-anomaly-section"');
		expect(section).toContain('aria-labelledby="alert-anomaly-heading"');
		expect(section).toContain('id="alert-anomaly-heading"');
		expect(section).toContain('协议异常证据');
		expect(section).toContain('正在加载协议异常证据…');
		expect(section).toContain('协议异常证据加载失败。');
		expect(section).toContain('onclick={onRetryRaw}');
		expect(section).toContain('重试');
		expect(section).toContain('该告警没有可展示的协议异常证据。');

		for (const label of ['异常类型', '触发层级', '事件标识', '应用协议', '错误码', '描述']) {
			expect(section, label).toContain(label);
		}
		expect(section).toContain('anomalyEvidence.typeLabel');
		expect(section).toContain('anomalyEvidence.layerLabel');
		expect(section).toContain('anomalyEvidence.event');
		expect(section).toContain('anomalyEvidence.appProto');
		expect(section).toContain('anomalyEvidence.code');
		expect(section).toContain('anomalyEvidence.description');

		expect(section).not.toContain('{@html');
		expect(section).not.toContain('anomaly.type');
		expect(section).not.toContain('anomaly.event');
		expect(section).not.toContain('app_proto');
		expect(section).not.toContain('detail.raw');
	});

	it('sits after the behavior section and before the payload section', () => {
		const behavior = interaction.indexOf('<!-- Behavior evidence -->');
		const anomaly = interaction.indexOf('<!-- Protocol anomaly evidence -->');
		const payload = interaction.indexOf('<!-- Payload -->');
		expect(behavior).toBeGreaterThanOrEqual(0);
		expect(anomaly).toBeGreaterThan(behavior);
		expect(payload).toBeGreaterThan(anomaly);
	});
});
