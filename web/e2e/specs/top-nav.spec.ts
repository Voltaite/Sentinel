import { expect, test, type Page } from '@playwright/test';

import { loginAs } from '../flows';
import { readState } from '../state';

const NAV_SELECTOR = 'nav[aria-label="主导航"]';
const DESKTOP_VIEWPORT = { width: 1440, height: 900 } as const;

const NAV_LABELS = [
	'总览',
	'告警处置',
	'流量',
	'事件',
	'规则',
	'资产',
	'追踪',
	'传感器',
	'设置'
];

const NAV_HREFS = [
	'/dashboard',
	'/alerts',
	'/flows',
	'/events',
	'/rules',
	'/assets',
	'/tracking',
	'/sensor',
	'/settings'
];

const THEME_BUTTON_NAME = /^当前为(深色|浅色)主题，切换到(浅色|深色)主题$/;

interface FocusInfo {
	tag: string;
	id: string;
	text: string;
	inNav: boolean;
	outlineStyle: string;
	outlineWidth: number;
	boxShadow: string;
	inViewport: boolean;
}

function navLink(page: Page, label: string) {
	return page.locator(NAV_SELECTOR).getByRole('link', { name: label, exact: true });
}

function brandLink(page: Page) {
	return page.locator('header').getByRole('link').filter({ hasText: 'SENTINEL' }).first();
}

async function expectActiveNav(page: Page, label: string): Promise<void> {
	const current = page.locator(`${NAV_SELECTOR} a[aria-current="page"]`);
	await expect(current).toHaveCount(1);
	await expect(current).toHaveText(label);
}

async function nextLayoutFrame(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

interface Rect {
	top: number;
	bottom: number;
	left: number;
	right: number;
	width: number;
	height: number;
}

interface NavLinkGeometry extends Rect {
	label: string;
	inNav: boolean;
	inViewport: boolean;
}

interface TopbarGeometry {
	viewportWidth: number;
	viewportHeight: number;
	scrollWidth: number;
	header: Rect;
	brand: Rect;
	nav: Rect & { scrollWidth: number; clientWidth: number; overflowX: string };
	search: Rect;
	theme: Rect;
	right: Rect;
	searchInRightGroup: boolean;
	links: NavLinkGeometry[];
	navIconVisible: boolean;
}

async function readTopbarGeometry(page: Page): Promise<TopbarGeometry> {
	return await page.evaluate(() => {
		function rectOf(element: Element): Rect {
			const rect = element.getBoundingClientRect();
			return {
				top: rect.top,
				bottom: rect.bottom,
				left: rect.left,
				right: rect.right,
				width: rect.width,
				height: rect.height
			};
		}
		const header = document.querySelector('header');
		const brand = header?.querySelector('a[aria-label="SENTINEL 总览"]');
		const nav = header?.querySelector<HTMLElement>('nav[aria-label="主导航"]');
		const search = header?.querySelector('button[aria-label="统一检索"]');
		const theme = header?.querySelector('button[aria-label^="当前为"]');
		if (!header || !brand || !nav || !search || !theme) {
			throw new Error('topbar elements missing');
		}
		const right = theme.parentElement;
		if (!right) throw new Error('right-side controls group missing');
		const headerRect = rectOf(header);
		const navRect = rectOf(nav);
		const links = Array.from(nav.querySelectorAll('a')).map((link) => {
			const rect = rectOf(link);
			return {
				...rect,
				label: (link.textContent ?? '').replace(/\s+/g, ' ').trim(),
				inNav:
					rect.width > 0 &&
					rect.height > 0 &&
					rect.left >= navRect.left - 1 &&
					rect.right <= navRect.right + 1 &&
					rect.top >= navRect.top - 1 &&
					rect.bottom <= navRect.bottom + 1,
				inViewport:
					rect.width > 0 &&
					rect.height > 0 &&
					rect.left >= -1 &&
					rect.right <= window.innerWidth + 1 &&
					rect.top >= -1 &&
					rect.bottom <= window.innerHeight + 1
			};
		});
		const icon = nav.querySelector('a svg');
		const iconRect = icon ? rectOf(icon) : null;
		const navIconVisible =
			icon !== null &&
			iconRect !== null &&
			iconRect.width > 0 &&
			iconRect.height > 0 &&
			getComputedStyle(icon).display !== 'none';
		return {
			viewportWidth: window.innerWidth,
			viewportHeight: window.innerHeight,
			scrollWidth: document.documentElement.scrollWidth,
			header: headerRect,
			brand: rectOf(brand),
			nav: {
				...navRect,
				scrollWidth: nav.scrollWidth,
				clientWidth: nav.clientWidth,
				overflowX: getComputedStyle(nav).overflowX
			},
			search: rectOf(search),
			theme: rectOf(theme),
			right: rectOf(right),
			searchInRightGroup: search.parentElement === right,
			links,
			navIconVisible
		};
	});
}

function assertSingleRowTopbar(geometry: TopbarGeometry, label: string): void {
	expect(
		geometry.scrollWidth,
		`${label}: page horizontal overflow (scrollWidth=${geometry.scrollWidth}, innerWidth=${geometry.viewportWidth})`
	).toBeLessThanOrEqual(geometry.viewportWidth + 1);
	expect(
		geometry.header.height,
		`${label}: header should stay single-row (height=${geometry.header.height})`
	).toBeLessThanOrEqual(65);
	expect(geometry.brand.width, `${label}: brand should be measurable`).toBeGreaterThan(0);
	expect(geometry.brand.top, `${label}: brand should overlap nav vertically`).toBeLessThan(
		geometry.nav.bottom
	);
	expect(geometry.brand.bottom, `${label}: brand should overlap nav vertically`).toBeGreaterThan(
		geometry.nav.top
	);
	expect(geometry.nav.top, `${label}: nav top should be inside header`).toBeGreaterThanOrEqual(
		geometry.header.top - 1
	);
	expect(
		geometry.nav.bottom,
		`${label}: nav bottom should be inside header`
	).toBeLessThanOrEqual(geometry.header.bottom + 1);
	expect(geometry.search.top, `${label}: search trigger top inside header`).toBeGreaterThanOrEqual(
		geometry.header.top - 1
	);
	expect(
		geometry.search.bottom,
		`${label}: search trigger bottom inside header`
	).toBeLessThanOrEqual(geometry.header.bottom + 1);
	expect(geometry.theme.top, `${label}: theme toggle top inside header`).toBeGreaterThanOrEqual(
		geometry.header.top - 1
	);
	expect(
		geometry.theme.bottom,
		`${label}: theme toggle bottom inside header`
	).toBeLessThanOrEqual(geometry.header.bottom + 1);
	const searchCenter = (geometry.search.top + geometry.search.bottom) / 2;
	const themeCenter = (geometry.theme.top + geometry.theme.bottom) / 2;
	expect(
		Math.abs(searchCenter - themeCenter),
		`${label}: search trigger and theme toggle should share a vertical centre ` +
			`(search=${searchCenter}, theme=${themeCenter})`
	).toBeLessThanOrEqual(2);
	expect(geometry.searchInRightGroup, `${label}: search trigger in right controls group`).toBe(
		true
	);
	expect(
		geometry.search.right,
		`${label}: search trigger should sit left of theme toggle ` +
			`(search.right=${geometry.search.right}, theme.left=${geometry.theme.left})`
	).toBeLessThanOrEqual(geometry.theme.left + 1);
	expect(
		geometry.nav.right,
		`${label}: nav should end before the search trigger ` +
			`(nav.right=${geometry.nav.right}, search.left=${geometry.search.left})`
	).toBeLessThanOrEqual(geometry.search.left + 1);
	for (const [name, control] of [
		['search trigger', geometry.search],
		['theme toggle', geometry.theme],
		['right controls group', geometry.right]
	] as const) {
		expect(control.width, `${label}: ${name} should be measurable`).toBeGreaterThan(0);
		expect(control.left, `${label}: ${name} should not overflow left`).toBeGreaterThanOrEqual(-1);
		expect(control.right, `${label}: ${name} should not overflow the viewport`).toBeLessThanOrEqual(
			geometry.viewportWidth + 1
		);
		expect(control.top, `${label}: ${name} should sit inside the header`).toBeGreaterThanOrEqual(
			geometry.header.top - 1
		);
		expect(
			control.bottom,
			`${label}: ${name} should sit inside the header`
		).toBeLessThanOrEqual(geometry.header.bottom + 1);
	}
}

async function expectSearchTriggerLeftOfThemeToggle(page: Page, label: string): Promise<void> {
	const trigger = page.getByRole('button', { name: '统一检索', exact: true });
	const themeToggle = page.getByRole('button', { name: THEME_BUTTON_NAME });
	await expect(trigger, `${label}: search trigger should be visible`).toBeVisible();
	await expect(themeToggle, `${label}: theme toggle should be visible`).toBeVisible();
	const triggerBox = await trigger.boundingBox();
	const themeBox = await themeToggle.boundingBox();
	expect(triggerBox, `${label}: search trigger should have a box`).not.toBeNull();
	expect(themeBox, `${label}: theme toggle should have a box`).not.toBeNull();
	expect(triggerBox!.width, `${label}: search trigger width`).toBeGreaterThan(0);
	expect(triggerBox!.height, `${label}: search trigger height`).toBeGreaterThan(0);
	expect(
		triggerBox!.x + triggerBox!.width,
		`${label}: search trigger should sit left of theme toggle`
	).toBeLessThanOrEqual(themeBox!.x + 1);
	expect(
		Math.abs(triggerBox!.y + triggerBox!.height / 2 - (themeBox!.y + themeBox!.height / 2)),
		`${label}: search trigger and theme toggle centres should align`
	).toBeLessThanOrEqual(2);
	const viewport = page.viewportSize();
	if (viewport) {
		expect(triggerBox!.x, `${label}: search trigger should stay in viewport`).toBeGreaterThanOrEqual(
			-1
		);
		expect(
			triggerBox!.x + triggerBox!.width,
			`${label}: search trigger should stay in viewport`
		).toBeLessThanOrEqual(viewport.width + 1);
	}
}

interface ScrollMarginInfo {
	headerHeight: number;
	scrollMarginTop: number;
	inlineStyle: string;
	ok: boolean;
}

async function readScrollMargin(page: Page): Promise<ScrollMarginInfo> {
	return await page.evaluate(() => {
		const main = document.getElementById('main-content');
		const header = document.querySelector('header');
		if (!main || !header) throw new Error('AppShell main or header missing');
		const headerHeight = header.getBoundingClientRect().height;
		const scrollMarginTop = Number.parseFloat(getComputedStyle(main).scrollMarginTop);
		return {
			headerHeight,
			scrollMarginTop: Number.isFinite(scrollMarginTop) ? scrollMarginTop : Number.NaN,
			inlineStyle: main.style.scrollMarginTop,
			ok:
				Number.isFinite(scrollMarginTop) &&
				scrollMarginTop > 0 &&
				scrollMarginTop >= headerHeight + 2
		};
	});
}

async function expectScrollMarginCoversHeader(page: Page, label: string): Promise<void> {
	await expect
		.poll(() => readScrollMargin(page), {
			message: `${label}: main scroll-margin-top should be >= sticky header height + 2px`
		})
		.toMatchObject({ ok: true });
}

interface SkipLinkState {
	activeId: string;
	hash: string;
	scrollY: number;
	mainTop: number | null;
	mainBottom: number | null;
	headerBottom: number | null;
	headerHeight: number | null;
	scrollMarginTop: number | null;
	innerHeight: number;
	ok: boolean;
}

async function readSkipLinkState(page: Page, scrolledFromTop: number): Promise<SkipLinkState> {
	return await page.evaluate((fromScrollY) => {
		const active = document.activeElement as HTMLElement | null;
		const main = document.getElementById('main-content');
		const header = document.querySelector('header');
		const mainRect = main?.getBoundingClientRect() ?? null;
		const headerRect = header?.getBoundingClientRect() ?? null;
		const scrollMarginTop = main
			? Number.parseFloat(getComputedStyle(main).scrollMarginTop)
			: Number.NaN;
		const state: SkipLinkState = {
			activeId: active?.id ?? '',
			hash: window.location.hash,
			scrollY: window.scrollY,
			mainTop: mainRect?.top ?? null,
			mainBottom: mainRect?.bottom ?? null,
			headerBottom: headerRect?.bottom ?? null,
			headerHeight: headerRect?.height ?? null,
			scrollMarginTop: Number.isFinite(scrollMarginTop) ? scrollMarginTop : null,
			innerHeight: window.innerHeight,
			ok: false
		};
		const movedToFragment = state.activeId === 'main-content' || state.hash === '#main-content';
		state.ok =
			movedToFragment &&
			state.scrollY < fromScrollY &&
			state.mainTop !== null &&
			state.mainBottom !== null &&
			state.headerBottom !== null &&
			state.headerHeight !== null &&
			state.scrollMarginTop !== null &&
			state.scrollMarginTop > 0 &&
			state.scrollMarginTop >= state.headerHeight + 2 &&
			state.mainTop >= state.headerBottom - 2 &&
			state.mainTop < state.innerHeight &&
			state.mainBottom > 0;
		return state;
	}, scrolledFromTop);
}

async function expectSkipLinkSettled(
	page: Page,
	scrolledFromTop: number,
	label: string
): Promise<SkipLinkState> {
	await expect
		.poll(() => readSkipLinkState(page, scrolledFromTop), {
			message:
				`${label}: activating the skip link should focus/fragment #main-content, ` +
				`scroll back from scrollY=${scrolledFromTop}, and clear the sticky header ` +
				`using a scroll-margin-top of at least header height + 2px`
		})
		.toMatchObject({ ok: true });
	return await readSkipLinkState(page, scrolledFromTop);
}

async function readFocusInfo(page: Page): Promise<FocusInfo | null> {
	return await page.evaluate(() => {
		const element = document.activeElement;
		if (!(element instanceof HTMLElement)) return null;
		const style = getComputedStyle(element);
		const rect = element.getBoundingClientRect();
		return {
			tag: element.tagName,
			id: element.id,
			text: (element.textContent ?? '').replace(/\s+/g, ' ').trim(),
			inNav: element.closest('nav[aria-label="主导航"]') !== null,
			outlineStyle: style.outlineStyle,
			outlineWidth: Number.parseFloat(style.outlineWidth || '0'),
			boxShadow: style.boxShadow,
			inViewport:
				rect.width > 0 &&
				rect.height > 0 &&
				rect.right > 0 &&
				rect.bottom > 0 &&
				rect.left < window.innerWidth &&
				rect.top < window.innerHeight
		};
	});
}

function hasVisibleFocus(info: FocusInfo): boolean {
	const hasOutline = info.outlineStyle !== 'none' && info.outlineWidth > 0;
	const hasShadow = info.boxShadow !== '' && info.boxShadow !== 'none';
	return hasOutline || hasShadow;
}

test('desktop top navigation: single-row topbar, nine ordered links, active state and brand link', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.open.url;

	await page.setViewportSize(DESKTOP_VIEWPORT);
	await page.goto(`${base}/dashboard`);
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();

	const headerNav = page.locator('header').locator(NAV_SELECTOR);
	await expect(headerNav).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toHaveCount(1);

	const links = headerNav.locator('a');
	await expect(links).toHaveCount(NAV_LABELS.length);
	const labels = await links.evaluateAll((elements) =>
		elements.map((element) => (element.textContent ?? '').replace(/\s+/g, ' ').trim())
	);
	expect(labels).toEqual(NAV_LABELS);
	const hrefs = await links.evaluateAll((elements) =>
		elements.map((element) => element.getAttribute('href'))
	);
	expect(hrefs).toEqual(NAV_HREFS);

	await expectActiveNav(page, '总览');

	const saveButton = page.getByTestId('topbar-save');
	await expect(saveButton).toBeVisible();
	await expect(saveButton).toHaveAttribute('aria-label', '保存更改');
	await expect(saveButton).toHaveAttribute('data-save-state', 'idle');
	await expect(saveButton).toHaveAttribute('data-pending-count', '0');
	const queueButton = page.getByTestId('topbar-save-queue');
	await expect(queueButton).toBeVisible();
	await expect(queueButton).toHaveAttribute('aria-label', '查看保存队列');

	await navLink(page, '设置').click();
	await expect(page).toHaveURL(/\/settings$/);
	await expectActiveNav(page, '设置');
	await expect(navLink(page, '总览')).not.toHaveAttribute('aria-current', 'page');
	await expect(navLink(page, '设置')).toHaveAttribute('aria-current', 'page');

	await expect(brandLink(page)).toBeVisible();
	await brandLink(page).click();
	await expect(page).toHaveURL(/\/dashboard$/);
	await expectActiveNav(page, '总览');
});

test('narrow viewports: single-row topbar navigation stays visible, scrolls horizontally and reaches 设置', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.open.url;

	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();

	for (const viewport of [
		{ width: 720, height: 900 },
		{ width: 320, height: 640 }
	]) {
		await page.setViewportSize(viewport);
		await nextLayoutFrame(page);

		const nav = page.locator('header').locator(NAV_SELECTOR);
		await expect(nav, `nav visible at ${viewport.width}x${viewport.height}`).toBeVisible();
		await expectSearchTriggerLeftOfThemeToggle(
			page,
			`narrow ${viewport.width}x${viewport.height}`
		);

		const layout = await page.evaluate(() => {
			const header = document.querySelector<HTMLElement>('header');
			const element = document.querySelector<HTMLElement>('header nav[aria-label="主导航"]');
			const save = document.querySelector<HTMLElement>('header [data-testid="topbar-save"]');
			const queue = document.querySelector<HTMLElement>('header [data-testid="topbar-save-queue"]');
			if (!header || !element || !save || !queue) throw new Error('main navigation not found');
			const toRect = (target: HTMLElement) => {
				const rect = target.getBoundingClientRect();
				return {
					left: rect.left,
					right: rect.right,
					top: rect.top,
					bottom: rect.bottom,
					width: rect.width,
					height: rect.height
				};
			};
			return {
				scrollWidth: document.documentElement.scrollWidth,
				innerWidth: window.innerWidth,
				header: toRect(header),
				save: toRect(save),
				queue: toRect(queue),
				navScrollWidth: element.scrollWidth,
				navClientWidth: element.clientWidth,
				overflowX: getComputedStyle(element).overflowX
			};
		});
		expect(
			layout.scrollWidth,
			`${viewport.width}x${viewport.height}: page horizontal overflow`
		).toBeLessThanOrEqual(layout.innerWidth + 1);
		expect(['auto', 'scroll']).toContain(layout.overflowX);
		expect(
			layout.header.height,
			`${viewport.width}x${viewport.height}: header should stay single-row`
		).toBeLessThanOrEqual(65);
		for (const [name, control] of [
			['save button', layout.save],
			['queue button', layout.queue]
		] as const) {
			expect(control.width, `${viewport.width}x${viewport.height}: ${name} measurable`).toBeGreaterThan(0);
			expect(control.height, `${viewport.width}x${viewport.height}: ${name} measurable`).toBeGreaterThan(0);
			expect(
				control.left,
				`${viewport.width}x${viewport.height}: ${name} should stay in viewport`
			).toBeGreaterThanOrEqual(-1);
			expect(
				control.right,
				`${viewport.width}x${viewport.height}: ${name} should stay in viewport`
			).toBeLessThanOrEqual(layout.innerWidth + 1);
			expect(
				control.top,
				`${viewport.width}x${viewport.height}: ${name} should sit inside the header`
			).toBeGreaterThanOrEqual(layout.header.top - 1);
			expect(
				control.bottom,
				`${viewport.width}x${viewport.height}: ${name} should sit inside the header`
			).toBeLessThanOrEqual(layout.header.bottom + 1);
		}

		if (viewport.width === 320) {
			expect(
				layout.queue.width,
				`${viewport.width}x${viewport.height}: queue button stays compact 28px wide`
			).toBeGreaterThanOrEqual(24);
			expect(
				layout.queue.height,
				`${viewport.width}x${viewport.height}: queue button stays compact 28px tall`
			).toBeGreaterThanOrEqual(24);
			expect(
				layout.navScrollWidth,
				`${viewport.width}x${viewport.height}: nav must overflow so it is a horizontal scroll container`
			).toBeGreaterThan(layout.navClientWidth);
			const scrolled = await nav.evaluate((element) => {
				const before = element.scrollLeft;
				element.scrollLeft = element.scrollWidth;
				const after = element.scrollLeft;
				element.scrollLeft = before;
				return after;
			});
			expect(
				scrolled,
				`${viewport.width}x${viewport.height}: nav row should scroll horizontally`
			).toBeGreaterThan(0);
			const queueButton = page.getByTestId('topbar-save-queue');
			await expect(queueButton, '320x640: queue button should be visible').toBeVisible();
			await queueButton.click();
			await expect(page.getByTestId('save-panel'), '320x640: queue button opens save panel').toBeVisible();
			await page.getByTestId('save-panel-close').click();
			await expect(page.getByTestId('save-panel')).toHaveCount(0);
		}

		const settings = navLink(page, '设置');
		await settings.scrollIntoViewIfNeeded();
		await expect(settings).toBeVisible();
		await expect
			.poll(
				() =>
					page.evaluate(() => {
						const navElement = document.querySelector<HTMLElement>(
							'header nav[aria-label="主导航"]'
						);
						if (!navElement) throw new Error('main navigation not found');
						const link = [...navElement.querySelectorAll('a')].find(
							(anchor) => (anchor.textContent ?? '').replace(/\s+/g, ' ').trim() === '设置'
						);
						if (!link) throw new Error('设置 link not found in nav');
						const navRect = navElement.getBoundingClientRect();
						const linkRect = link.getBoundingClientRect();
						return {
							scrollLeft: navElement.scrollLeft,
							linkLeft: linkRect.left,
							linkRight: linkRect.right,
							navLeft: navRect.left,
							navRight: navRect.right,
							inNavBounds:
								linkRect.width > 0 &&
								linkRect.height > 0 &&
								linkRect.left >= navRect.left - 1 &&
								linkRect.right <= navRect.right + 1
						};
					}),
				{
					message: `${viewport.width}x${viewport.height}: 设置 should sit inside the nav viewport after scrollIntoViewIfNeeded`
				}
			)
			.toMatchObject({ inNavBounds: true });
		if (viewport.width === 320) {
			const reveal = await nav.evaluate((element) => element.scrollLeft);
			expect(
				reveal,
				`${viewport.width}x${viewport.height}: nav should scroll left to reveal 设置`
			).toBeGreaterThan(0);
		}
		await settings.click();
		await expect(page).toHaveURL(/\/settings$/);
		await expectActiveNav(page, '设置');

		await page.goto(`${base}/dashboard`);
		await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	}
});

test('single-row topbar geometry: controls share one row and the full nav fits at 1920, 1440 and 1080', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.open.url;

	for (const viewport of [
		{ width: 1920, height: 1080 },
		{ width: 1440, height: 900 },
		{ width: 1080, height: 1080 },
		{ width: 720, height: 900 }
	]) {
		const label = `${viewport.width}x${viewport.height}`;
		await page.setViewportSize(viewport);
		await page.goto(`${base}/dashboard`);
		await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
		await nextLayoutFrame(page);

		const nav = page.locator('header').locator(NAV_SELECTOR);
		await expect(nav, `nav visible at ${label}`).toBeVisible();

		const geometry = await readTopbarGeometry(page);
		assertSingleRowTopbar(geometry, label);
		expect(geometry.nav.width, `${label}: nav should have a measurable width`).toBeGreaterThan(0);
		expect(geometry.nav.height, `${label}: nav should have a measurable height`).toBeGreaterThan(0);
		expect(geometry.nav.left, `${label}: nav should stay inside viewport`).toBeGreaterThanOrEqual(
			-1
		);
		expect(geometry.nav.right, `${label}: nav should stay inside viewport`).toBeLessThanOrEqual(
			geometry.viewportWidth + 1
		);
		expect(geometry.nav.top, `${label}: nav should stay inside viewport`).toBeGreaterThanOrEqual(
			-1
		);
		expect(geometry.nav.bottom, `${label}: nav should stay inside viewport`).toBeLessThanOrEqual(
			viewport.height + 1
		);
		expect(['auto', 'scroll'], `${label}: nav overflow mode`).toContain(geometry.nav.overflowX);

		if (viewport.width >= 1080) {
			expect(
				geometry.nav.scrollWidth,
				`${label}: all nine nav links should fit without scrolling ` +
					`(scrollWidth=${geometry.nav.scrollWidth}, clientWidth=${geometry.nav.clientWidth})`
			).toBeLessThanOrEqual(geometry.nav.clientWidth + 1);
			expect(geometry.links, `${label}: nav link count`).toHaveLength(NAV_LABELS.length);
			for (const link of geometry.links) {
				expect(
					link.inNav,
					`${label}: ${link.label} should sit fully inside the nav viewport ` +
						`(link=${link.left.toFixed(1)}..${link.right.toFixed(1)}, ` +
						`nav=${geometry.nav.left.toFixed(1)}..${geometry.nav.right.toFixed(1)})`
				).toBe(true);
				expect(
					link.inViewport,
					`${label}: ${link.label} should sit fully inside the viewport`
				).toBe(true);
			}
			expect(
				geometry.navIconVisible,
				`${label}: nav icons should be ${viewport.width === 1080 ? 'hidden' : 'visible'}`
			).toBe(viewport.width !== 1080);
		}
	}
});

test('authenticated 1080x1080: full nav, role badge and right controls fit on one row without scrolling', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();

	await page.setViewportSize({ width: 1080, height: 1080 });
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await page.goto(`${state.auth.url}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await nextLayoutFrame(page);

	const label = 'auth 1080x1080';
	const nav = page.locator('header').locator(NAV_SELECTOR);
	await expect(nav, `${label}: nav visible`).toBeVisible();
	const geometry = await readTopbarGeometry(page);
	assertSingleRowTopbar(geometry, label);
	expect(
		geometry.nav.scrollWidth,
		`${label}: all nine nav links should fit without scrolling ` +
			`(scrollWidth=${geometry.nav.scrollWidth}, clientWidth=${geometry.nav.clientWidth})`
	).toBeLessThanOrEqual(geometry.nav.clientWidth + 1);
	expect(geometry.links, `${label}: nav link count`).toHaveLength(NAV_LABELS.length);
	for (const link of geometry.links) {
		expect(
			link.inNav,
			`${label}: ${link.label} should sit fully inside the nav viewport ` +
				`(link=${link.left.toFixed(1)}..${link.right.toFixed(1)}, ` +
				`nav=${geometry.nav.left.toFixed(1)}..${geometry.nav.right.toFixed(1)})`
		).toBe(true);
		expect(
			link.inViewport,
			`${label}: ${link.label} should sit fully inside the viewport`
		).toBe(true);
	}

	const search = page.getByRole('button', { name: '统一检索', exact: true });
	const themeToggle = page.getByRole('button', { name: THEME_BUTTON_NAME });
	const adminBadge = page.locator('header').getByText('管理员', { exact: true });
	const logout = page.getByRole('button', { name: '退出登录', exact: true });
	await expect(page.getByText(state.admin.username, { exact: true })).toBeVisible();
	await expect(search, `${label}: search trigger visible`).toBeVisible();
	await expect(themeToggle, `${label}: theme toggle visible`).toBeVisible();
	await expect(adminBadge, `${label}: admin badge visible`).toBeVisible();
	await expect(logout, `${label}: logout visible`).toBeVisible();

	const controls = await page.evaluate(() => {
		const header = document.querySelector('header');
		if (!header) throw new Error('header missing');
		const headerRect = header.getBoundingClientRect();
		const badge = [...header.querySelectorAll('span')].find(
			(span) => (span.textContent ?? '').trim() === '管理员'
		);
		const logoutButton = [...header.querySelectorAll('button')].find(
			(button) => (button.textContent ?? '').replace(/\s+/g, ' ').trim() === '退出登录'
		);
		const fit = (element: Element | undefined) => {
			if (!element) return false;
			const rect = element.getBoundingClientRect();
			return (
				rect.width > 0 &&
				rect.height > 0 &&
				rect.left >= -1 &&
				rect.right <= window.innerWidth + 1 &&
				rect.top >= headerRect.top - 1 &&
				rect.bottom <= headerRect.bottom + 1
			);
		};
		return {
			innerWidth: window.innerWidth,
			scrollWidth: document.documentElement.scrollWidth,
			badgeFits: fit(badge),
			logoutFits: fit(logoutButton)
		};
	});
	expect(
		controls.scrollWidth,
		`${label}: page horizontal overflow (scrollWidth=${controls.scrollWidth}, innerWidth=${controls.innerWidth})`
	).toBeLessThanOrEqual(controls.innerWidth + 1);
	expect(controls.badgeFits, `${label}: admin badge inside header/viewport`).toBe(true);
	expect(controls.logoutFits, `${label}: logout inside header/viewport`).toBe(true);
});

test('keyboard: skip link and nav links are reachable with visible focus and skip link targets main', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	const base = state.open.url;

	await page.setViewportSize(DESKTOP_VIEWPORT);
	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();

	await expect(page.locator('main#main-content[tabindex="-1"]')).toHaveCount(1);
	const skipLink = page.getByRole('link', { name: '跳到主要内容', exact: true });
	await expect(skipLink).toHaveCount(1);
	await expect(skipLink).toHaveAttribute('href', '#main-content');

	// 1. First Tab from the top of the document lands on the skip link.
	await page.keyboard.press('Tab');
	await expect(skipLink).toBeFocused();
	await expect(skipLink).toBeVisible();
	const skipFocus = await readFocusInfo(page);
	expect(skipFocus, 'skip link should be the focused element').not.toBeNull();
	expect(hasVisibleFocus(skipFocus!), 'skip link needs a visible focus indicator').toBe(true);
	expect(skipFocus!.inViewport, 'skip link should be inside the viewport').toBe(true);

	// Scroll to the bottom first so activating the skip link has to scroll back up
	// (otherwise the page may already be at scrollY=0 and no scroll occurs).
	await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
	await expect
		.poll(() => page.evaluate(() => window.scrollY), {
			message: 'test setup should scroll the page away from the top'
		})
		.toBeGreaterThan(0);
	const scrolledFromTop = await page.evaluate(() => window.scrollY);
	await expect(skipLink).toBeFocused();

	await page.keyboard.press('Enter');
	const skipResult = await expectSkipLinkSettled(page, scrolledFromTop, 'desktop 1440x900');
	expect(skipResult.hash, 'skip link should update the location hash').toBe('#main-content');
	expect(
		skipResult.scrollMarginTop,
		'main should reserve scroll margin for the sticky header'
	).not.toBeNull();
	expect(
		skipResult.scrollMarginTop!,
		`main scroll-margin-top (${skipResult.scrollMarginTop}) should clear the sticky header height (${skipResult.headerHeight})`
	).toBeGreaterThanOrEqual(skipResult.headerHeight! + 2);

	// 2. Tabbing from the top reaches the brand and then every nav link in order.
	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());

	const visitedNav: string[] = [];
	let sawSkipLink = false;
	let reachedLast = false;
	for (let step = 0; step < 25; step += 1) {
		await page.keyboard.press('Tab');
		const info = await readFocusInfo(page);
		expect(info, 'Tab should move focus to an element').not.toBeNull();
		if (info!.text === '跳到主要内容') sawSkipLink = true;
		expect(info!.inViewport, `focused element ${info!.text || info!.tag} should be in viewport`).toBe(
			true
		);
		if (info!.inNav) {
			expect(
				hasVisibleFocus(info!),
				`nav link ${info!.text} needs a visible focus indicator: ${JSON.stringify(info)}`
			).toBe(true);
			visitedNav.push(info!.text);
			if (info!.text === '设置') {
				reachedLast = true;
				break;
			}
		}
	}
	expect(sawSkipLink, 'Tab from the top should reach the skip link').toBe(true);
	expect(visitedNav, 'Tab order should visit the nine nav links in order').toEqual(NAV_LABELS);
	expect(reachedLast, 'Tab should reach the last nav link').toBe(true);
});

test('single-row topbar keeps search, theme toggle, logout and open-mode badge at 1440, 720 and 320 and skip link clears the header', async ({
	page
}) => {
	test.setTimeout(150_000);
	const state = readState();
	const themeToggle = page.getByRole('button', { name: THEME_BUTTON_NAME });

	// Authenticated shell: username, role badge, theme toggle and logout.
	await loginAs(page, state.auth.url, state.admin.username, state.admin.password);
	await page.setViewportSize(DESKTOP_VIEWPORT);
	await page.goto(`${state.auth.url}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();

	await expect(themeToggle).toBeVisible();
	await expect(page.getByText(state.admin.username, { exact: true })).toBeVisible();
	await expect(page.getByText('管理员', { exact: true })).toBeVisible();
	const logoutButton = page.getByRole('button', { name: '退出登录', exact: true });
	await expect(logoutButton).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toBeVisible();
	await expectSearchTriggerLeftOfThemeToggle(page, 'auth 1440x900');
	await expectScrollMarginCoversHeader(page, 'auth 1440x900');

	await page.setViewportSize({ width: 720, height: 900 });
	await nextLayoutFrame(page);
	await expect(themeToggle).toBeVisible();
	await expect(page.getByText('管理员', { exact: true })).toBeVisible();
	await expect(logoutButton).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toBeVisible();
	await expectSearchTriggerLeftOfThemeToggle(page, 'auth 720x900');
	const authLayout = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(authLayout.scrollWidth).toBeLessThanOrEqual(authLayout.innerWidth + 1);
	await expectScrollMarginCoversHeader(page, 'auth 720x900');

	await page.setViewportSize({ width: 320, height: 640 });
	await nextLayoutFrame(page);
	await expect(themeToggle).toBeVisible();
	await expect(page.getByText('管理员', { exact: true })).toBeVisible();
	await expect(logoutButton).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toBeVisible();
	await expectSearchTriggerLeftOfThemeToggle(page, 'auth 320x640');
	const narrowAuthLayout = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		narrowAuthLayout.scrollWidth,
		'auth 320x640: page horizontal overflow'
	).toBeLessThanOrEqual(narrowAuthLayout.innerWidth + 1);
	await expectScrollMarginCoversHeader(page, 'auth 320x640');

	// Skip link must clear the sticky single-row header on the narrow authenticated shell.
	const narrowSkipLink = page.getByRole('link', { name: '跳到主要内容', exact: true });
	await expect(narrowSkipLink).toHaveCount(1);
	await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
	await page.keyboard.press('Tab');
	await expect(narrowSkipLink).toBeFocused();
	await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
	await expect
		.poll(() => page.evaluate(() => window.scrollY), {
			message: 'auth 320x640: test setup should scroll the page away from the top'
		})
		.toBeGreaterThan(0);
	const narrowScrolledFromTop = await page.evaluate(() => window.scrollY);
	await expect(narrowSkipLink).toBeFocused();
	await page.keyboard.press('Enter');
	const narrowSkipResult = await expectSkipLinkSettled(
		page,
		narrowScrolledFromTop,
		'auth 320x640'
	);
	expect(narrowSkipResult.hash, 'auth 320x640: skip link should update the hash').toBe(
		'#main-content'
	);
	expect(
		narrowSkipResult.scrollMarginTop!,
		`auth 320x640: main scroll-margin-top (${narrowSkipResult.scrollMarginTop}) should cover header height (${narrowSkipResult.headerHeight}) + 2px`
	).toBeGreaterThanOrEqual(narrowSkipResult.headerHeight! + 2);

	// Open mode shell: anonymous badge with the same controls.
	await page.setViewportSize(DESKTOP_VIEWPORT);
	await page.goto(`${state.open.url}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	await expect(page.getByText('开放模式 · 匿名')).toBeVisible();
	await expect(themeToggle).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toBeVisible();
	await expectSearchTriggerLeftOfThemeToggle(page, 'open 1440x900');
	await expectScrollMarginCoversHeader(page, 'open 1440x900');

	await page.setViewportSize({ width: 720, height: 900 });
	await nextLayoutFrame(page);
	await expect(page.getByText('开放模式 · 匿名')).toBeVisible();
	await expect(themeToggle).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toBeVisible();
	await expectSearchTriggerLeftOfThemeToggle(page, 'open 720x900');
	const openLayout = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(openLayout.scrollWidth).toBeLessThanOrEqual(openLayout.innerWidth + 1);
	await expectScrollMarginCoversHeader(page, 'open 720x900');

	await page.setViewportSize({ width: 320, height: 640 });
	await nextLayoutFrame(page);
	await expect(page.getByText('开放模式 · 匿名')).toBeVisible();
	await expect(themeToggle).toBeVisible();
	await expect(page.locator(NAV_SELECTOR)).toBeVisible();
	await expectSearchTriggerLeftOfThemeToggle(page, 'open 320x640');
	await expectScrollMarginCoversHeader(page, 'open 320x640');
});
