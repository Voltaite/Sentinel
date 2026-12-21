import { expect, test, type Page } from '@playwright/test';

import { readState } from '../state';

function searchTrigger(page: Page) {
	return page.getByRole('button', { name: '统一检索', exact: true });
}

function searchPanel(page: Page) {
	return page.locator('#global-search-panel');
}

function searchInput(page: Page) {
	return page.locator('#global-search');
}

function submitButton(page: Page) {
	return page.getByRole('button', { name: '检索', exact: true });
}

async function openDashboard(page: Page): Promise<void> {
	const state = readState();
	await page.goto(`${state.open.url}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(searchTrigger(page)).toBeVisible();
	await expect(searchInput(page)).toHaveCount(0);
}

test('unified search: collapsed by default behind the topbar magnifier trigger', async ({
	page
}) => {
	test.setTimeout(90_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	await expect(trigger).toBeVisible();
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
	await expect(trigger).not.toHaveAttribute('aria-controls', /.+/);
	await expect(searchInput(page)).toHaveCount(0);
	await expect(searchPanel(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
});

test('unified search: opens focused as an overlay fully inside the viewport at 1440, 720, 640 and 320', async ({
	page
}) => {
	test.setTimeout(150_000);
	for (const viewport of [
		{ width: 1440, height: 900 },
		{ width: 720, height: 900 },
		{ width: 640, height: 900 },
		{ width: 320, height: 640 }
	]) {
		const label = `${viewport.width}x${viewport.height}`;
		await page.setViewportSize(viewport);
		await openDashboard(page);

		const trigger = searchTrigger(page);
		await trigger.click();
		await expect(page.getByRole('search'), `${label}: role=search overlay`).toBeVisible();
		await expect(searchPanel(page), `${label}: search form`).toBeVisible();
		await expect(searchInput(page), `${label}: search input`).toBeVisible();
		await expect(searchInput(page), `${label}: search input auto-focus`).toBeFocused();
		await expect(submitButton(page), `${label}: submit button`).toBeVisible();
		await expect(trigger, `${label}: aria-expanded`).toHaveAttribute('aria-expanded', 'true');
		await expect(trigger, `${label}: aria-controls`).toHaveAttribute(
			'aria-controls',
			'global-search-panel'
		);

		const metrics = await page.evaluate(() => {
			const form = document.getElementById('global-search-panel');
			const panel = form?.parentElement;
			if (!form || !panel) throw new Error('search panel missing');
			const rect = panel.getBoundingClientRect();
			return {
				left: rect.left,
				right: rect.right,
				top: rect.top,
				bottom: rect.bottom,
				width: rect.width,
				height: rect.height,
				innerWidth: window.innerWidth,
				innerHeight: window.innerHeight,
				scrollWidth: document.documentElement.scrollWidth
			};
		});
		expect(metrics.width, `${label}: overlay width`).toBeGreaterThan(0);
		expect(metrics.height, `${label}: overlay height`).toBeGreaterThan(0);
		expect(metrics.left, `${label}: overlay left inside viewport`).toBeGreaterThanOrEqual(-1);
		expect(metrics.right, `${label}: overlay right inside viewport`).toBeLessThanOrEqual(
			metrics.innerWidth + 1
		);
		expect(metrics.top, `${label}: overlay top inside viewport`).toBeGreaterThanOrEqual(-1);
		expect(metrics.bottom, `${label}: overlay bottom inside viewport`).toBeLessThanOrEqual(
			metrics.innerHeight + 1
		);
		expect(
			metrics.scrollWidth,
			`${label}: page horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
		).toBeLessThanOrEqual(metrics.innerWidth + 1);

		await trigger.click();
		await expect(searchInput(page), `${label}: trigger click closes overlay`).toHaveCount(0);
		await expect(trigger, `${label}: aria-expanded after close`).toHaveAttribute(
			'aria-expanded',
			'false'
		);
	}
});

test('unified search: Escape closes the overlay and returns focus to the trigger', async ({
	page
}) => {
	test.setTimeout(90_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	await trigger.click();
	await expect(searchInput(page)).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toBeFocused();
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');

	// Escape while focus sits outside the overlay collapses it without
	// stealing focus back to the trigger (page-level Escape stays available).
	await trigger.click();
	await expect(searchInput(page)).toBeFocused();
	await page.evaluate(() => document.getElementById('main-content')?.focus());
	await expect
		.poll(() =>
			page.evaluate(() => document.activeElement?.id ?? '')
		)
		.toBe('main-content');
	// A page-level bubble-phase listener must still receive the Escape: the
	// overlay closes without preventing or stopping propagation.
	await page.evaluate(() => {
		const probe = window as Window & {
			__escapeKeydownCount?: number;
			__escapeKeydownDefaultPrevented?: boolean;
		};
		probe.__escapeKeydownCount = 0;
		probe.__escapeKeydownDefaultPrevented = false;
		window.addEventListener('keydown', (event) => {
			if (event.key !== 'Escape') return;
			probe.__escapeKeydownCount = (probe.__escapeKeydownCount ?? 0) + 1;
			if (event.defaultPrevented) probe.__escapeKeydownDefaultPrevented = true;
		});
	});
	await page.keyboard.press('Escape');
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
	await expect
		.poll(() =>
			page.evaluate(
				() => (window as Window & { __escapeKeydownCount?: number }).__escapeKeydownCount ?? 0
			)
		)
		.toBeGreaterThan(0);
	expect(
		await page.evaluate(
			() =>
				(window as Window & { __escapeKeydownDefaultPrevented?: boolean })
					.__escapeKeydownDefaultPrevented
		),
		'page-level Escape listener should see an unprevented event'
	).toBe(false);
	await expect
		.poll(() =>
			page.evaluate(() => document.activeElement?.id ?? '')
		)
		.toBe('main-content');

	// Re-open with focus inside the panel, Escape still returns focus to the trigger.
	await trigger.click();
	await expect(searchInput(page)).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(searchInput(page)).toHaveCount(0);
	await expect(trigger).toBeFocused();
});

test('unified search: the close button collapses the overlay and returns focus to the trigger', async ({
	page
}) => {
	test.setTimeout(90_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	await trigger.click();
	await expect(searchInput(page)).toBeFocused();
	await page.getByRole('button', { name: '关闭检索', exact: true }).click();
	await expect(searchInput(page)).toHaveCount(0);
	await expect(searchPanel(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toBeFocused();
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
});

test('unified search: outside pointerdown and a second trigger click close the overlay', async ({
	page
}) => {
	test.setTimeout(90_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	await trigger.click();
	await expect(searchInput(page)).toBeVisible();

	await page.getByRole('heading', { name: '总览', exact: true }).click();
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');

	await trigger.click();
	await expect(searchInput(page)).toBeVisible();
	await expect(searchInput(page)).toBeFocused();
	await trigger.click();
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
	await expect(trigger).toBeFocused();
});

test('unified search: valid IP and domain queries navigate and close the overlay', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	await trigger.click();
	await expect(searchInput(page)).toBeFocused();
	await searchInput(page).fill('10.0.0.1');
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/flows\?ip=10\.0\.0\.1$/);
	await expect(page.getByRole('heading', { name: '流量', exact: true })).toBeVisible();
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
	await expect(trigger).toBeFocused();

	await trigger.click();
	await expect(searchInput(page)).toBeFocused();
	await expect(searchInput(page)).toHaveValue('10.0.0.1');
	await searchInput(page).fill('example.com');
	await submitButton(page).click();
	await expect(page).toHaveURL(/\/events\?type=dns&domain=example\.com$/);
	await expect(page.getByRole('heading', { name: '事件', exact: true })).toBeVisible();
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('search')).toHaveCount(0);
	await expect(trigger).toBeFocused();
});

test('unified search: invalid input keeps the overlay open with an alert and can be corrected', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	const expectedError =
		'无法识别检索条件。支持：IP、端口、域名、IP 端口、IP>端口、IP:端口（如 10.0.0.1>443）';
	await trigger.click();
	await searchInput(page).fill('not-an-ip');
	await searchInput(page).press('Enter');
	await expect(page).toHaveURL(/\/dashboard$/);

	const panel = searchPanel(page);
	const alert = panel.getByRole('alert');
	await expect(alert).toBeVisible();
	await expect(alert.getByText(expectedError, { exact: true })).toBeVisible();
	await expect(panel).toBeVisible();
	await expect(searchInput(page)).toBeVisible();
	await expect(trigger).toHaveAttribute('aria-expanded', 'true');
	// Only the in-overlay alert is rendered; no duplicate external alert bar.
	await expect(page.getByRole('alert')).toHaveCount(1);

	await alert.getByRole('button', { name: '关闭', exact: true }).click();
	await expect(panel.getByRole('alert')).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(panel).toBeVisible();

	// Re-submit invalid input to raise the alert again, then correct the input.
	await searchInput(page).fill('still-not-an-ip');
	await searchInput(page).press('Enter');
	await expect(panel.getByRole('alert')).toBeVisible();
	await expect(page.getByRole('alert')).toHaveCount(1);
	await searchInput(page).fill('10.0.0.1');
	await expect(panel.getByRole('alert')).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);

	// Raise the error again, close the overlay with Escape, then reopen: the
	// stale alert must not reappear.
	await searchInput(page).fill('bad-again');
	await searchInput(page).press('Enter');
	await expect(panel.getByRole('alert')).toBeVisible();
	await expect(page.getByRole('alert')).toHaveCount(1);
	await page.keyboard.press('Escape');
	await expect(searchPanel(page)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(trigger).toBeFocused();
	await trigger.click();
	await expect(panel).toBeVisible();
	await expect(searchInput(page)).toBeFocused();
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(panel.getByText(expectedError, { exact: true })).toHaveCount(0);

	await searchInput(page).fill('10.0.0.1');
	await submitButton(page).click();
	await expect(page).toHaveURL(/\/flows\?ip=10\.0\.0\.1$/);
	await expect(searchInput(page)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
});

test('unified search: navigating to another route or via history closes the overlay', async ({
	page
}) => {
	test.setTimeout(120_000);
	await page.setViewportSize({ width: 1440, height: 900 });
	await openDashboard(page);

	const trigger = searchTrigger(page);
	await trigger.click();
	await expect(searchInput(page)).toBeVisible();

	// Programmatic click bypasses the outside pointerdown handler, so the
	// afterNavigate hook has to collapse the overlay.
	await page.evaluate(() => {
		const link = document.querySelector<HTMLElement>(
			'nav[aria-label="主导航"] a[href$="/settings"]'
		);
		if (!link) throw new Error('设置 nav link not found');
		link.click();
	});
	await expect(page).toHaveURL(/\/settings$/);
	await expect(page.getByRole('heading', { name: '系统设置', exact: true })).toBeVisible();
	await expect(searchPanel(page)).toHaveCount(0);
	await expect(searchInput(page)).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');

	await trigger.click();
	await expect(searchInput(page)).toBeVisible();
	await page.goBack();
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(searchInput(page)).toHaveCount(0);
	await expect(searchPanel(page)).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');

	await trigger.click();
	await expect(searchInput(page)).toBeVisible();
	await page.goForward();
	await expect(page).toHaveURL(/\/settings$/);
	await expect(searchInput(page)).toHaveCount(0);
	await expect(searchPanel(page)).toHaveCount(0);
	await expect(trigger).toHaveAttribute('aria-expanded', 'false');
});
