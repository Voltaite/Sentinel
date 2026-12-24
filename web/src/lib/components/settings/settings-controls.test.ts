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
const form = readWebFile('src/lib/components/settings/SettingsForm.svelte');
const usersPanel = readWebFile('src/lib/components/settings/SettingsUsersPanel.svelte');
const tokensPanel = readWebFile('src/lib/components/settings/SettingsTokensPanel.svelte');
const auditPanel = readWebFile('src/lib/components/settings/SettingsAuditPanel.svelte');
const rulesPage = readWebFile('src/routes/rules/+page.svelte');

describe('settings control classes', () => {
	it('defines shared input and choice semantic classes in app.css', () => {
		for (const selector of ['.input-sm', '.input-area', '.check-row']) {
			expect(appCss, `app.css should define ${selector}`).toMatch(
				new RegExp(`\\${selector}\\s*\\{`)
			);
		}
		expect(appCss, 'app.css should define .checkbox and .radio').toMatch(
			/\.checkbox\s*,\s*\.radio\s*\{/
		);
		expect(appCss).toMatch(/\.field-label\s*\{[^}]*font-medium[^}]*text-ink-2/s);
		expect(appCss).toMatch(/\.input\s*\{[^}]*transition-colors duration-150/s);
		expect(appCss).toMatch(
			/\.check-row\s*\{[^}]*rounded-none border border-line-strong bg-surface[^}]*text-\[13px\][^}]*text-ink[^}]*transition-colors duration-150/s
		);
		expect(appCss).toMatch(
			/\.check-row-field\s*\{[^}]*@apply h-8 min-h-8 items-center py-0;/s
		);
		expect(appCss).toMatch(/\.check-row:has\(input:checked\)\s*\{[^}]*border-primary/s);
		expect(appCss).toMatch(
			/\.check-row:has\(input:focus-visible\)\s*\{[^}]*border-primary/s
		);
		expect(appCss).toMatch(/\.check-row:has\(input:disabled\)\s*\{[^}]*opacity-60/s);
		expect(appCss).toMatch(
			/@media \(hover: hover\)[\s\S]*?\.check-row:not\(:has\(input:disabled\)\):hover\s*\{[^}]*bg-sunken/s
		);
		expect(appCss).toMatch(
			/@media \(hover: hover\)[\s\S]*?\.checkbox:hover:not\(:disabled\),\s*\.radio:hover:not\(:disabled\)\s*\{[^}]*border-primary/s
		);
		expect(appCss).toMatch(
			/\.checkbox,\s*\.radio\s*\{[^}]*appearance-none[^}]*border-line-strong[^}]*bg-surface/s
		);
		expect(appCss).toMatch(/\.checkbox:checked,\s*\.radio:checked\s*\{[^}]*bg-primary/s);
		const checkboxAfter = appCss.match(/\.checkbox:checked::after\s*\{([^}]*)\}/s)?.[1] ?? '';
		expect(checkboxAfter, '.checkbox:checked::after should draw the check with on-primary').toMatch(
			/border-right: 2px solid var\(--color-on-primary\)/
		);
		expect(checkboxAfter).toMatch(
			/border-bottom: 2px solid var\(--color-on-primary\)/
		);
		const radioAfter = appCss.match(/\.radio:checked::after\s*\{([^}]*)\}/s)?.[1] ?? '';
		expect(radioAfter, '.radio:checked::after should draw the dot with on-primary').toMatch(
			/background-color: var\(--color-on-primary\)/
		);
		expect(form).toContain(
			'<label class="field-label" for={fieldInputId(field.key)}>'
		);
		expect(form).toContain(
			'class="check-row check-row-field mt-1 {error ? \'border-danger\' : \'\'}"'
		);
		expect(form).toContain('id={fieldInputId(field.key)}');
		expect(form).toContain('class="checkbox"');
		expect(form).toContain("draft.fields[field.key] === true ? '已启用' : '未启用'");
		expect(form).not.toContain('class="check-row {error ? \'border-danger\' : \'\'}"');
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
		expect(usersPanel).toContain(
			'<label for="create-user-password" class="field-label">口令（可选）</label>'
		);
		expect(usersPanel).toContain('id="create-user-password"');
		expect(usersPanel).toContain('class="check-row mt-1.5"');
		expect(usersPanel).toContain('<label class="check-row">');
		expect(usersPanel).toContain('class="checkbox mt-0.5"');
		expect(usersPanel).toContain('class="input mt-1 min-w-0 {resetErrors.password ? \'border-danger\' : \'\'}"');
		expect(tokensPanel).toContain('class="field-label">标签名称（可选）</span>');
		expect(auditPanel).toContain('class="input num mt-1 w-auto"');
	});

	it('reuses check-row on the rules page action checkboxes', () => {
		for (const labelText of ['仅检查（只读计算差异）', '强制更新（跳过最小规则比例检查）']) {
			expect(rulesPage, `rules page should wrap ${labelText} in check-row`).toMatch(
				new RegExp(
					`<label class="check-row">\\s*<input[\\s\\S]*?class="checkbox mt-0\\.5"[\\s\\S]*?${labelText}[\\s\\S]*?</label>`
				)
			);
		}
		expect(rulesPage).not.toContain('h-3.5 w-3.5 accent-primary');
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
