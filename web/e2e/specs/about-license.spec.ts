import { expect, test, type Locator, type Page } from '@playwright/test';

import { fetchJson, loginAs } from '../flows';
import { readState } from '../state';

const DB_IP_URL = 'https://db-ip.com';
const MAXMIND_URL = 'https://www.maxmind.com';
const GEOIP_ATTRIBUTION =
	'This product includes GeoLite Data created by MaxMind, available from';
const RULE_SOURCE_URLS = [
	'https://rules.emergingthreats.net/open/',
	'https://community.emergingthreats.net/t/frequently-asked-questions/56',
	'https://abuse.ch/terms-of-use/',
	'https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules',
	'https://urlhaus.abuse.ch/',
	'https://threatfox.abuse.ch/',
	'https://feodotracker.abuse.ch/',
	'https://github.com/stamparm/ipsum',
	'https://unlicense.org/',
	'https://www.spamhaus.com/data-access/abusech-api/',
	'https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz',
	'https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules',
	'https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz',
	'https://dbl.ipfire.org/lists/suricata.tar.gz',
	'https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz',
	'https://creativecommons.org/licenses/by-nc-sa/4.0/',
	'https://creativecommons.org/licenses/by/4.0/',
	'https://www.gnu.org/licenses/gpl-3.0.html'
];

async function assertNoHorizontalOverflow(
	page: Page,
	label: string
): Promise<void> {
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	expect(
		metrics.scrollWidth,
		`${label}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
	).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

async function assertMainContainersFit(page: Page, label: string): Promise<void> {
	const metrics = await page.evaluate(() => {
		const main = document.querySelector('main');
		if (!main) throw new Error('main element missing');
		const sections = Array.from(main.querySelectorAll('section')).map((section) => ({
			scrollWidth: section.scrollWidth,
			clientWidth: section.clientWidth
		}));
		return {
			main: { scrollWidth: main.scrollWidth, clientWidth: main.clientWidth },
			sections
		};
	});
	expect(
		metrics.main.scrollWidth,
		`${label}: main overflow (scrollWidth=${metrics.main.scrollWidth}, clientWidth=${metrics.main.clientWidth})`
	).toBeLessThanOrEqual(metrics.main.clientWidth + 1);
	metrics.sections.forEach((section, index) => {
		expect(
			section.scrollWidth,
			`${label}: section ${index + 1} overflow (scrollWidth=${section.scrollWidth}, clientWidth=${section.clientWidth})`
		).toBeLessThanOrEqual(section.clientWidth + 1);
	});
}

async function expectRuleSourceLinks(page: Page, main: Locator): Promise<void> {
	const rules = main
		.locator('section')
		.filter({ has: page.getByRole('heading', { name: '威胁情报与规则源' }) });
	for (const href of RULE_SOURCE_URLS) {
		const link = rules.locator(`a[href="${href}"]`).first();
		await expect(link, `rule-source link ${href}`).toBeVisible();
		await expect(link).toHaveAttribute('target', '_blank');
		await expect(link).toHaveAttribute('rel', 'noreferrer');
		expect((await link.innerText()).trim().length, `rule-source link ${href} label`).toBeGreaterThan(
			0
		);
	}
}

async function nextLayoutFrame(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			})
	);
}

async function expectAboutContent(main: Locator): Promise<void> {
	await expect(main.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(main).toContainText('Apache License 2.0');
	await expect(main).toContainText('ET Open');
	await expect(main).toContainText('SSLBL');
	await expect(main).toContainText('URLhaus');
	await expect(main).toContainText('ThreatFox');
	await expect(main).toContainText('IPsum');
	await expect(main).toContainText('PAW Patrules');
	await expect(main).toContainText('The Hunters Ledger');
	await expect(main).toContainText('OFFSEQ Mirage');
	await expect(main).toContainText('IPFire DBL');
	await expect(main).toContainText('AntiPhishing');
	await expect(main).toContainText('CC BY-NC-SA 4.0');
	await expect(main).toContainText('CC-BY-4.0');
	await expect(main).toContainText('CC-BY-SA-4.0');
	await expect(main).toContainText('GPL-3.0');
	await expect(main).toContainText('MaxMind GeoLite2');
	await expect(main).toContainText(GEOIP_ATTRIBUTION);
	await expect(main).toContainText('Suricata');
	await expect(main).toContainText('ClickHouse');
	await expect(main).toContainText('待法务确认');
	await expect(main).toContainText('/usr/share/doc/sentinel/THIRD_PARTY.md');
	await expect(main).toContainText('/usr/share/doc/sentinel/sbom/sentinel-sbom.cdx.json');
	await expect(main).toContainText('/usr/share/sentinel/rules/LICENSES.md');
	await expect(main).toContainText('cobe');
	await expect(main).toContainText('Crates');
	await expect(main).toContainText('CC BY-SA 4.0');
	await expect(main).toContainText('2026-12-31');
	const mapSource = main.getByRole('link', { name: 'World map blank without borders' });
	await expect(mapSource).toBeVisible();
	await expect(mapSource).toHaveAttribute(
		'href',
		'https://de.wikipedia.org/wiki/Datei:World_map_blank_without_borders.svg'
	);
	const mapLicense = main.getByRole('link', { name: 'CC BY-SA 4.0' });
	await expect(mapLicense).toBeVisible();
	await expect(mapLicense).toHaveAttribute(
		'href',
		'https://creativecommons.org/licenses/by-sa/4.0/'
	);
	const cobeLicense = main.getByRole('link', { name: 'cobe', exact: true });
	await expect(cobeLicense).toBeVisible();
	await expect(cobeLicense).toHaveAttribute('href', 'https://github.com/shuding/cobe');

	const eula = main.getByRole('link', { name: 'GeoLite2 EULA' });
	await expect(eula).toBeVisible();
	expect(await eula.getAttribute('href')).toContain('/geolite/eula');

	const dbIp = main.getByRole('link', { name: 'IP Geolocation by DB-IP' });
	await expect(dbIp).toBeVisible();
	await expect(dbIp).toHaveAttribute('href', DB_IP_URL);
}

async function expectFooter(page: Page): Promise<Locator> {
	const footer = page.locator('footer');
	await expect(footer).toBeVisible();
	await expect(footer).toContainText('Sentinel');
	await expect(footer).not.toContainText('SENTINEL P3');
	await expect(page.locator('body')).not.toContainText('SENTINEL P3');
	await expect(footer.getByRole('link', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(footer).toContainText(GEOIP_ATTRIBUTION);
	const maxmind = footer.getByRole('link', { name: MAXMIND_URL });
	await expect(maxmind).toHaveAttribute('href', MAXMIND_URL);
	const dbIp = footer.getByRole('link', { name: 'IP Geolocation by DB-IP' });
	await expect(dbIp).toBeVisible();
	await expect(dbIp).toHaveAttribute('href', DB_IP_URL);
	return footer;
}

test('authenticated footer links to /about and the page lists product, licenses and attributions', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;
	await loginAs(page, base, state.admin.username, state.admin.password);

	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	const footer = await expectFooter(page);

	const health = await fetchJson(page, `${base}/api/v1/health`);
	expect(typeof health.version, 'health version should be a string').toBe('string');
	const version = health.version as string;

	const aboutLink = footer.getByRole('link', { name: '关于与许可', exact: true });
	await Promise.all([
		page.waitForURL((url) => url.pathname === '/about'),
		aboutLink.click()
	]);
	await expect(page).toHaveURL(/\/about$/);

	const main = page.locator('main');
	await expect(main.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expectAboutContent(main);
	await expectRuleSourceLinks(page, main);
	await expect(main.locator('dd span.font-mono')).toHaveText(version);
	await expect(main).not.toContainText('暂时无法获取');

	// The app-shell footer stays available on /about and keeps the DB-IP attribution.
	await expectFooter(page);
});

test('about page follows dark/light theme tokens and stays readable', async ({ page }) => {
	test.setTimeout(90_000);
	const state = readState();

	await page.setViewportSize({ width: 720, height: 900 });
	await page.goto(`${state.auth.url}/about`);
	await expect(page).toHaveURL(/\/about$/);
	const main = page.locator('main');
	await expectAboutContent(main);
	await expect(main.locator('dd span.font-mono')).toBeVisible();

	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	const darkBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);
	await expectFooter(page);

	const toLight = page.getByRole('button', { name: '当前为深色主题，切换到浅色主题' });
	await expect(toLight).toBeVisible();
	await toLight.click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
	expect(await page.evaluate(() => localStorage.getItem('sentinel.theme.v1'))).toBe('light');

	const lightBackground = await page.evaluate(
		() => getComputedStyle(document.body).backgroundColor
	);
	expect(lightBackground).not.toBe(darkBackground);
	const parseBrightness = (color: string): number => {
		const match = color.match(/rgba?\(\s*(\d+),\s*(\d+),\s*(\d+)/);
		if (!match) throw new Error(`unexpected color: ${color}`);
		return Number(match[1]) + Number(match[2]) + Number(match[3]);
	};
	expect(parseBrightness(lightBackground), `light background ${lightBackground}`).toBeGreaterThan(
		500
	);
	await expectAboutContent(main);
	await expectFooter(page);
	await assertNoHorizontalOverflow(page, 'about light 720x900');

	const toDark = page.getByRole('button', { name: '当前为浅色主题，切换到深色主题' });
	await expect(toDark).toBeVisible();
	await toDark.click();
	await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe(
		darkBackground
	);
	await expectAboutContent(main);
	await assertNoHorizontalOverflow(page, 'about dark 720x900');
});

test('about page stays usable without horizontal overflow at 720 and 320 and login links to it', async ({
	page
}) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.auth.url;

	await page.setViewportSize({ width: 720, height: 900 });
	await page.goto(`${base}/about`);
	await expect(page).toHaveURL(/\/about$/);
	const main = page.locator('main');
	await expect(main.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(main.locator('dd span.font-mono')).toBeVisible();
	await expect(main).toContainText('Apache License 2.0');
	await assertNoHorizontalOverflow(page, 'anonymous about 720x900');
	await assertMainContainersFit(page, 'anonymous about 720x900');

	await page.setViewportSize({ width: 320, height: 640 });
	await nextLayoutFrame(page);
	await expect(main.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(main).toContainText(GEOIP_ATTRIBUTION);
	await expectFooter(page);
	// Anonymous /about keeps a reachable login entry and skip link instead of redirecting.
	const brandLink = page
		.locator('header')
		.getByRole('link', { name: 'Sentinel', exact: true });
	await expect(brandLink).toHaveAttribute('href', '/login');
	const loginLink = page.getByRole('link', { name: '登录', exact: true });
	await expect(loginLink).toBeVisible();
	await expect(loginLink).toHaveAttribute('href', '/login');
	const skipLink = page.getByRole('link', { name: '跳到主要内容', exact: true });
	await expect(skipLink).toHaveCount(1);
	await expect(skipLink).toHaveAttribute('href', '#main-content');
	await expect(page.locator('main#main-content')).toBeVisible();
	await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
	await page.keyboard.press('Tab');
	await expect(skipLink).toBeFocused();
	await assertNoHorizontalOverflow(page, 'anonymous about 320x640');
	await assertMainContainersFit(page, 'anonymous about 320x640');

	// Login page exposes the about link at the bottom, fits 320px, and keeps redirectTo.
	await page.goto(`${base}/login?redirectTo=%2Falerts`);
	await expect(page.getByRole('heading', { name: '登录', exact: true })).toBeVisible();
	const loginAboutLink = page.getByRole('link', { name: '关于与许可', exact: true });
	await expect(loginAboutLink).toBeVisible();
	await expect(loginAboutLink).toHaveAttribute('href', '/about?redirectTo=%2Falerts');
	await assertNoHorizontalOverflow(page, 'login 320x640');

	await Promise.all([
		page.waitForURL(
			(url) => url.pathname === '/about' && url.searchParams.get('redirectTo') === '/alerts'
		),
		loginAboutLink.click()
	]);
	await expect(page).toHaveURL(/\/about\?redirectTo=%2Falerts$/);
	await expect(page.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(page.getByRole('link', { name: '登录', exact: true })).toHaveAttribute(
		'href',
		'/login?redirectTo=%2Falerts'
	);
	await expect(
		page.locator('header').getByRole('link', { name: 'Sentinel', exact: true })
	).toHaveAttribute('href', '/login?redirectTo=%2Falerts');
	await expectFooter(page);
	await assertNoHorizontalOverflow(page, 'anonymous about after login link 320x640');
	await assertMainContainersFit(page, 'anonymous about after login link 320x640');
});

test('open mode reaches /about from the footer and via direct navigation', async ({ page }) => {
	test.setTimeout(120_000);
	const state = readState();
	const base = state.open.url;

	await page.goto(`${base}/dashboard`);
	await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();
	const footer = await expectFooter(page);

	const aboutLink = footer.getByRole('link', { name: '关于与许可', exact: true });
	await Promise.all([
		page.waitForURL((url) => url.pathname === '/about'),
		aboutLink.click()
	]);
	await expect(page).toHaveURL(/\/about$/);
	await expect(
		page.locator('main').getByRole('heading', { name: '关于与许可', exact: true })
	).toBeVisible();
	await expect(page.locator('main').locator('dd span.font-mono')).toBeVisible();

	const health = await fetchJson(page, `${base}/api/v1/health`);
	expect(typeof health.version, 'health version should be a string').toBe('string');
	await expect(page.locator('main').locator('dd span.font-mono')).toHaveText(
		health.version as string
	);

	await page.goto(`${base}/about`);
	await expect(page).toHaveURL(/\/about$/);
	await expect(page.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expectFooter(page);
});

test('about page degrades when auth and health backends are unreachable or return 503', async ({
	page
}) => {
	test.setTimeout(90_000);
	const state = readState();
	await page.route('**/api/v1/auth/me', (route) => route.abort());
	await page.route('**/api/v1/health', (route) => route.abort());

	await page.goto(`${state.auth.url}/about`);
	await expect(page).toHaveURL(/\/about$/);
	const main = page.locator('main');
	await expect(main.getByRole('heading', { name: '关于与许可', exact: true })).toBeVisible();
	await expect(main.getByText('暂时无法获取（后端不可达）')).toBeVisible();
	await expect(main).toContainText('Apache License 2.0');
	await expect(main).toContainText('待法务确认');
	await expect(page.getByRole('link', { name: '登录', exact: true })).toHaveAttribute(
		'href',
		'/login'
	);
	await expectFooter(page);

	// A 503 degraded health response still carries the version.
	await page.unroute('**/api/v1/health');
	const degradedVersion = '0.0.0-test';
	await page.route('**/api/v1/health', (route) =>
		route.fulfill({
			status: 503,
			contentType: 'application/json',
			body: JSON.stringify({
				status: 'degraded',
				clickhouse: 'error',
				schema_ready: true,
				uptime_seconds: 5,
				version: degradedVersion
			})
		})
	);
	await page.reload();
	await expect(page).toHaveURL(/\/about$/);
	await expect(main.locator('dd span.font-mono')).toHaveText(degradedVersion);
	await expect(main).toContainText('服务降级（部分依赖不可用）');
	await expect(main).not.toContainText('暂时无法获取');
	await expect(main).toContainText('Apache License 2.0');
});
