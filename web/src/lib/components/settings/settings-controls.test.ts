import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readWebFile(relativePath: string): string {
	for (const candidate of [resolve(process.cwd(), relativePath), resolve(process.cwd(), 'web', relativePath)]) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

const appCss = readWebFile('src/app.css');
const usersPanel = readWebFile('src/lib/components/settings/SettingsUsersPanel.svelte');
const tokensPanel = readWebFile('src/lib/components/settings/SettingsTokensPanel.svelte');
const auditPanel = readWebFile('src/lib/components/settings/SettingsAuditPanel.svelte');

describe('settings control classes', () => {
	it('defines shared input and choice semantic classes in app.css', () => {
		for (const selector of ['.input-sm', '.input-area', '.checkbox', '.radio']) {
			expect(appCss, `app.css should define ${selector}`).toMatch(
				new RegExp(`\\${selector}\\s*\\{`)
			);
		}
		expect(appCss).toMatch(/\.field-label\s*\{[^}]*font-medium[^}]*text-ink-2/s);
		expect(appCss).toMatch(/\.input\s*\{[^}]*transition-colors duration-150/s);
	});

	it('keeps the three non-migrated settings panels on the shared classes', () => {
		for (const [name, panel] of [
			['SettingsUsersPanel.svelte', usersPanel],
			['SettingsTokensPanel.svelte', tokensPanel],
			['SettingsAuditPanel.svelte', auditPanel]
		] as const) {
			expect(panel, `${name} should not keep the compact select hack`).not.toContain(
				'h-7 w-auto py-0 text-[12px]'
			);
			expect(panel, `${name} should not repeat field-label styling`).not.toContain(
				'field-label font-medium'
			);
			expect(panel, `${name} should not repeat field-label styling`).not.toContain(
				'field-label flex flex-wrap items-center gap-2 font-medium'
			);
		}
		expect(usersPanel).toContain('<select\n\t\t\t\t\t\t\t\t\tclass="input-sm"');
		expect(usersPanel).toContain('class="checkbox"');
		expect(usersPanel).toContain('class="checkbox mt-0.5"');
		expect(usersPanel).toContain('class="input mt-1 min-w-0 {resetErrors.password ? \'border-danger\' : \'\'}"');
		expect(tokensPanel).toContain('class="field-label">标签名称（可选）</span>');
		expect(auditPanel).toContain('class="input num mt-1 w-auto"');
	});

	it('keeps create buttons at the standard 32px height without h-fit', () => {
		for (const [name, panel] of [
			['SettingsUsersPanel.svelte', usersPanel],
			['SettingsTokensPanel.svelte', tokensPanel]
		] as const) {
			expect(panel, `${name} should not override btn-md height`).not.toContain('h-fit');
			expect(panel, `${name} should keep the create button bottom-aligned at content width`).toContain(
				'class="btn btn-md btn-primary self-end justify-self-start"'
			);
		}
		expect(appCss).toMatch(/\.btn-md\s*\{[^}]*h-8/s);
	});
});
