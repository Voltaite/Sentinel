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

const overviewKpi = readWebFile('src/lib/components/overview/OverviewKpi.svelte');
const dashboardWorkbench = readWebFile(
	'src/lib/components/dashboard/DashboardWorkbench.svelte'
);
const drawer = readWebFile('src/lib/components/alerts/AlertDrawer.svelte');

describe('host compromise UI contracts', () => {
	for (const [label, source, value] of [
		['OverviewKpi', overviewKpi, 'alerts.compromised_hosts'],
		['DashboardWorkbench', dashboardWorkbench, 'workbench.compromised_hosts']
	] as const) {
		it(`${label} renders the fifth compromised-hosts card as a link after high alerts`, () => {
			expect(source).toContain('wide:grid-cols-5');
			expect(source).toContain('已失陷主机');
			expect(source).toContain(value);
			expect(source).toContain('响应命中高危内容 · 资产去重');
			expect(source).not.toContain('告警关联流已建立');
			expect(source).toContain('窗口内无告警');
			expect(source).toContain('bg-danger');
			const highIndex = source.indexOf('高危告警');
			const compromisedIndex = source.indexOf('已失陷主机');
			const progressIndex = source.indexOf('处置进度');
			expect(highIndex).toBeGreaterThanOrEqual(0);
			expect(compromisedIndex).toBeGreaterThan(highIndex);
			expect(progressIndex).toBeGreaterThan(compromisedIndex);
			const cardStart = source.lastIndexOf('<div', compromisedIndex);
			const cardEnd = source.indexOf('处置进度', compromisedIndex);
			const card = source.slice(cardStart, cardEnd);
			expect(card).toContain('<a');
			expect(card).toContain('href={compromisedHref}');
			expect(card).toContain('hover:bg-sunken');
			expect(source).toContain('compromisedHref');
		});
	}

	it('renders the drawer warning banner at the top of the scroll area', () => {
		expect(drawer).toContain('{#if detail.host_compromised}');
		expect(drawer).toContain('hostCompromisedBannerText(detail)');
		expect(drawer).toContain('data-testid="alert-host-compromised-banner"');
		expect(drawer).toContain('role="alert"');
		const bannerIndex = drawer.indexOf('alert-host-compromised-banner');
		const detailErrorIndex = drawer.indexOf('{#if detailError}');
		expect(bannerIndex).toBeGreaterThan(0);
		expect(detailErrorIndex).toBeGreaterThan(bannerIndex);
	});
});
