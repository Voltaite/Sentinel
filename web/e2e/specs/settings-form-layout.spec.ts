import { expect, test, type Page } from '@playwright/test';

import { loginAs, selectSettingsGroup } from '../flows';
import { readState } from '../state';

const BOOLEAN_GROUPS = [
	{ label: '采集与传感器', testIds: ['setting-capture-promisc'] },
	{
		label: 'syslog 外发',
		testIds: ['setting-syslog-enabled', 'setting-syslog-send-test-on-start']
	},
	{ label: '地理位置数据补充', testIds: ['setting-geo-enabled'] },
	{
		label: '行为检测',
		testIds: [
			'setting-behavior-enabled',
			'setting-behavior-beacon-enabled',
			'setting-behavior-dns-tunnel-enabled',
			'setting-behavior-mining-enabled',
			'setting-behavior-discovery-scan-enabled',
			'setting-behavior-new-domain-enabled',
			'setting-behavior-new-asn-enabled',
			'setting-behavior-new-fingerprint-enabled',
			'setting-behavior-self-signed-enabled',
			'setting-behavior-exfil-enabled'
		]
	},
	{
		label: '协议异常',
		testIds: [
			'setting-anomaly-enabled',
			'setting-anomaly-decode-enabled',
			'setting-anomaly-stream-enabled',
			'setting-anomaly-applayer-enabled'
		]
	},
	{ label: 'AI 研判', testIds: ['setting-ai-enabled'] },
	{ label: '规则调度', testIds: ['setting-rules-enabled'] },
	{ label: '认证与安全', testIds: ['setting-auth-require-auth'] }
] as const;

const VIEWPORTS = [
	{ width: 320, height: 700 },
	{ width: 720, height: 900 },
	{ width: 1440, height: 900 }
] as const;

async function openSettingsConfig(page: Page, baseUrl: string): Promise<void> {
	await page.goto(`${baseUrl}/settings`);
	await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
	await expect(page.getByTestId('settings-page')).toBeVisible();
	await expect(page.getByText('正在加载系统配置…')).toHaveCount(0);
	const configTab = page
		.getByRole('tablist', { name: '系统设置分区' })
		.getByRole('tab', { name: '配置编辑' });
	if ((await configTab.getAttribute('aria-selected')) !== 'true') {
		await configTab.click();
	}
	await expect(configTab).toHaveAttribute('aria-selected', 'true');
}

async function ensureTheme(page: Page, theme: 'dark' | 'light'): Promise<void> {
	const html = page.locator('html');
	if ((await html.getAttribute('data-theme')) !== theme) {
		const label =
			theme === 'light'
				? '当前为深色主题，切换到浅色主题'
				: '当前为浅色主题，切换到深色主题';
		await page.getByRole('button', { name: label }).click();
		await expect(html).toHaveAttribute('data-theme', theme);
	}
	await page.mouse.move(0, 0);
}

async function nextLayoutFrame(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

async function waitForSettledStyles(page: Page, selectors: string[]): Promise<void> {
	let previous = '';
	await expect
		.poll(
			async () => {
				const current = await page.evaluate((targets) => {
					const elements = targets
						.map((selector) => document.querySelector(selector))
						.filter((element): element is Element => element instanceof Element);
					const values = elements.map((element) => {
						const style = getComputedStyle(element);
						return [
							style.borderTopColor,
							style.backgroundColor,
							style.color,
							style.height
						].join('|');
					});
					const running = document
						.getAnimations()
						.filter((animation) => {
							const target =
								(animation.effect as KeyframeEffect | null)?.target ?? null;
							return (
								target instanceof Element &&
								elements.some(
									(element) => element === target || element.contains(target)
								)
							);
						})
						.filter(
							(animation) =>
								animation.playState === 'running' ||
								animation.playState === 'pending'
						).length;
					return JSON.stringify({ values, running });
				}, selectors);
				const parsed = JSON.parse(current) as { running: number };
				const settled = current === previous && parsed.running === 0;
				previous = current;
				return settled;
			},
			{ timeout: 5_000, intervals: [50, 100, 100, 150, 200] }
		)
		.toBe(true);
}

test('settings boolean row matches the adjacent input geometry and resting colors', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openSettingsConfig(page, state.auth.url);
	await selectSettingsGroup(page, '采集与传感器');

	const panel = page.locator('[role="tabpanel"][aria-label="采集与传感器"]');
	const promisc = panel.getByTestId('setting-capture-promisc');
	const ringDir = panel.getByTestId('setting-capture-cache-dir');
	const row = promisc.locator(':scope > .check-row-field');
	const checkbox = row.locator('input[type="checkbox"]');
	const status = row.locator('span').first();
	await expect(row).toBeVisible();
	await expect(ringDir.locator(':scope > .input')).toBeVisible();

	const initiallyChecked = await checkbox.isChecked();
	await expect(status).toHaveText(initiallyChecked ? '已启用' : '未启用');
	if (initiallyChecked) {
		await checkbox.uncheck();
		await expect(status).toHaveText('未启用');
	} else {
		await checkbox.check();
		await expect(status).toHaveText('已启用');
		await checkbox.uncheck();
		await expect(status).toHaveText('未启用');
	}
	await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
	await page.mouse.move(0, 0);

	for (const theme of ['dark', 'light'] as const) {
		await ensureTheme(page, theme);
		await waitForSettledStyles(page, [
			'[data-testid="setting-capture-promisc"] > .check-row-field',
			'[data-testid="setting-capture-cache-dir"] > .input'
		]);
		const snapshot = await page.evaluate(() => {
			const promiscWrapper = document.querySelector('[data-testid="setting-capture-promisc"]');
			const ringWrapper = document.querySelector('[data-testid="setting-capture-cache-dir"]');
			if (
				!(promiscWrapper instanceof HTMLElement) ||
				!(ringWrapper instanceof HTMLElement)
			) {
				throw new Error('capture fields missing');
			}
			const promiscLabel = promiscWrapper.querySelector(':scope > .field-label');
			const ringLabel = ringWrapper.querySelector(':scope > .field-label');
			const checkRow = promiscWrapper.querySelector(':scope > .check-row-field');
			const input = ringWrapper.querySelector(':scope > .input');
			const checkboxEl = checkRow?.querySelector('input[type="checkbox"]');
			if (
				!(promiscLabel instanceof HTMLElement) ||
				!(ringLabel instanceof HTMLElement) ||
				!(checkRow instanceof HTMLElement) ||
				!(input instanceof HTMLElement) ||
				!(checkboxEl instanceof HTMLElement)
			) {
				throw new Error('capture field structure missing');
			}
			const box = (element: Element) => {
				const rect = element.getBoundingClientRect();
				return {
					top: rect.top,
					bottom: rect.bottom,
					left: rect.left,
					right: rect.right,
					width: rect.width,
					height: rect.height
				};
			};
			const style = (element: Element) => {
				const computed = getComputedStyle(element);
				return {
					fontSize: computed.fontSize,
					borderTopWidth: computed.borderTopWidth,
					borderTopColor: computed.borderTopColor,
					backgroundColor: computed.backgroundColor,
					paddingTop: computed.paddingTop,
					paddingBottom: computed.paddingBottom,
					alignItems: computed.alignItems
				};
			};
			const checkRowBox = box(checkRow);
			const checkboxBox = box(checkboxEl);
			const statusText = checkRow.querySelector('span')?.textContent?.trim() ?? '';
			return {
				promiscWrapper: { box: box(promiscWrapper) },
				ringWrapper: { box: box(ringWrapper) },
				promiscLabel: { box: box(promiscLabel), style: style(promiscLabel) },
				ringLabel: { box: box(ringLabel), style: style(ringLabel) },
				row: {
					box: checkRowBox,
					style: style(checkRow),
					scrollWidth: checkRow.scrollWidth,
					clientWidth: checkRow.clientWidth,
					centerY: (checkRowBox.top + checkRowBox.bottom) / 2
				},
				input: { box: box(input), style: style(input) },
				checkbox: {
					box: checkboxBox,
					centerY: (checkboxBox.top + checkboxBox.bottom) / 2
				},
				statusText
			};
		});

		expect(snapshot.promiscLabel.style.fontSize, `${theme} promisc label`).toBe('12px');
		expect(snapshot.ringLabel.style.fontSize, `${theme} ring label`).toBe('12px');
		expect(
			Math.abs(snapshot.promiscLabel.box.top - snapshot.ringLabel.box.top),
			`${theme}: labels should share the same top edge`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.promiscWrapper.box.height - 52.5),
			`${theme}: promisc wrapper height without help`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.ringWrapper.box.height - 52.5),
			`${theme}: ring wrapper height without help`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.promiscWrapper.box.height - snapshot.ringWrapper.box.height),
			`${theme}: wrapper heights should match`
		).toBeLessThanOrEqual(1);
		expect(snapshot.row.style.alignItems, `${theme} row alignment`).toBe('center');
		expect(snapshot.row.style.paddingTop, `${theme} row top padding`).toBe('0px');
		expect(snapshot.row.style.paddingBottom, `${theme} row bottom padding`).toBe('0px');
		expect(Math.abs(snapshot.row.box.height - 32), `${theme} row height`).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.input.box.height - 32),
			`${theme} input height`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.row.box.height - snapshot.input.box.height),
			`${theme}: row and input heights should match`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.row.box.top - snapshot.input.box.top),
			`${theme}: row and input top edges should match`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.row.box.bottom - snapshot.input.box.bottom),
			`${theme}: row and input bottom edges should match`
		).toBeLessThanOrEqual(1);
		expect(
			Math.abs(snapshot.row.box.width - snapshot.input.box.width),
			`${theme}: row and input widths should match`
		).toBeLessThanOrEqual(1);
		expect(snapshot.row.style.borderTopWidth, `${theme} border width`).toBe(
			snapshot.input.style.borderTopWidth
		);
		expect(snapshot.row.style.borderTopWidth, `${theme} row border width`).toBe('1px');
		expect(snapshot.row.style.borderTopColor, `${theme} border color`).toBe(
			snapshot.input.style.borderTopColor
		);
		expect(snapshot.row.style.backgroundColor, `${theme} background`).toBe(
			snapshot.input.style.backgroundColor
		);
		expect(
			Math.abs(snapshot.checkbox.centerY - snapshot.row.centerY),
			`${theme}: checkbox should be vertically centered`
		).toBeLessThanOrEqual(1);
		expect(
			snapshot.row.scrollWidth,
			`${theme}: row text should not overflow`
		).toBeLessThanOrEqual(snapshot.row.clientWidth + 1);
		expect(snapshot.statusText, `${theme} status text`).toBe('未启用');
	}

	if (initiallyChecked) {
		await checkbox.check();
		await expect(status).toHaveText('已启用');
	}
});

test('all boolean settings keep the label above a 32px control without overflow', async ({
	page
}) => {
	test.setTimeout(180_000);
	const state = readState();
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await openSettingsConfig(page, state.auth.url);

	for (const viewport of VIEWPORTS) {
		await page.setViewportSize({ width: viewport.width, height: viewport.height });
		await nextLayoutFrame(page);
		for (const theme of ['dark', 'light'] as const) {
			await ensureTheme(page, theme);
			await nextLayoutFrame(page);
			for (const group of BOOLEAN_GROUPS) {
				await selectSettingsGroup(page, group.label);
				const panel = page.locator(
					`[role="tabpanel"][aria-label="${group.label}"]`
				);
				await expect(panel).toBeVisible();
				for (const testId of group.testIds) {
					await expect(panel.getByTestId(testId)).toBeVisible();
				}

				const report = await panel.evaluate(
					(panelEl, ids) => {
						const tests = ids.map((id) => {
							const wrapper = panelEl.querySelector(`[data-testid="${id}"]`);
							if (!(wrapper instanceof HTMLElement)) {
								throw new Error(`missing wrapper for ${id}`);
							}
							const label = wrapper.querySelector(':scope > .field-label');
							const row = wrapper.querySelector(':scope > .check-row-field');
							if (
								!(label instanceof HTMLElement) ||
								!(row instanceof HTMLElement)
							) {
								throw new Error(`missing boolean structure for ${id}`);
							}
							const status = row.querySelector(':scope > span');
							if (!(status instanceof HTMLElement)) {
								throw new Error(`missing status text for ${id}`);
							}
							const labelRect = label.getBoundingClientRect();
							const rowRect = row.getBoundingClientRect();
							const help = wrapper.querySelector(':scope > [id$="-help"]');
							const helpRect =
								help instanceof HTMLElement
									? help.getBoundingClientRect()
									: null;
							return {
								id,
								wrapperHeight: wrapper.getBoundingClientRect().height,
								labelBottom: labelRect.bottom,
								labelFontSize: getComputedStyle(label).fontSize,
								rowTop: rowRect.top,
								rowBottom: rowRect.bottom,
								rowLeft: rowRect.left,
								rowHeight: rowRect.height,
								rowScrollWidth: row.scrollWidth,
								rowClientWidth: row.clientWidth,
								statusScrollWidth: status.scrollWidth,
								statusClientWidth: status.clientWidth,
								rowText: status.textContent?.trim() ?? '',
								helpTop: helpRect?.top ?? null,
								helpLeft: helpRect?.left ?? null,
								helpScrollWidth:
									help instanceof HTMLElement ? help.scrollWidth : null,
								helpClientWidth:
									help instanceof HTMLElement ? help.clientWidth : null
							};
						});
						return {
							tests,
							scrollWidth: document.documentElement.scrollWidth,
							innerWidth: window.innerWidth
						};
					},
					[...group.testIds]
				);

				const context = `${group.label} @ ${viewport.width}x${viewport.height} ${theme}`;
				expect(
					report.scrollWidth,
					`${context}: page horizontal overflow`
				).toBeLessThanOrEqual(report.innerWidth + 1);

				for (const item of report.tests) {
					expect(
						Math.abs(item.rowHeight - 32),
						`${context} ${item.id}: control height`
					).toBeLessThanOrEqual(1);
					expect(item.labelFontSize, `${context} ${item.id}: label font size`).toBe(
						'12px'
					);
					expect(
						item.labelBottom,
						`${context} ${item.id}: label should be above the control`
					).toBeLessThanOrEqual(item.rowTop + 1);
					expect(
						item.rowScrollWidth,
						`${context} ${item.id}: row text overflow`
					).toBeLessThanOrEqual(item.rowClientWidth + 1);
					expect(
						item.statusScrollWidth,
						`${context} ${item.id}: status text overflow`
					).toBeLessThanOrEqual(item.statusClientWidth + 1);
					expect(item.rowText, `${context} ${item.id}: status text`).toMatch(
						/^(已启用|未启用)$/
					);
					if (item.helpTop === null) {
						expect(
							Math.abs(item.wrapperHeight - 52.5),
							`${context} ${item.id}: wrapper height without help`
						).toBeLessThanOrEqual(1);
					}
					if (
						item.helpTop !== null &&
						item.helpLeft !== null &&
						item.helpScrollWidth !== null &&
						item.helpClientWidth !== null
					) {
						expect(
							item.helpTop,
							`${context} ${item.id}: help should sit below the control`
						).toBeGreaterThanOrEqual(item.rowBottom - 1);
						expect(
							Math.abs(item.helpLeft - item.rowLeft),
							`${context} ${item.id}: help should align with the control`
						).toBeLessThanOrEqual(1);
						expect(
							item.helpScrollWidth,
							`${context} ${item.id}: help text overflow`
						).toBeLessThanOrEqual(item.helpClientWidth + 1);
					}
				}
			}
		}
	}
});
