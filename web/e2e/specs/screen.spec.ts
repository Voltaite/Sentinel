import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

import { expect, test, type Page } from '@playwright/test';

import { deleteAlerts } from '../ch';
import { insertLiveAlert, loginAs } from '../flows';
import { readState } from '../state';

const LIVE_ALERT_ID = '9007199254741099';
const SCREENSHOT_ALERT_IDS = [
	'9007199254742001',
	'9007199254742002',
	'9007199254742003',
	'9007199254742004',
	'9007199254742005',
	'9007199254742006',
	'9007199254742007',
	'9007199254742008'
];
const INSERTED_ALERT_IDS = [LIVE_ALERT_ID, ...SCREENSHOT_ALERT_IDS];

test.afterAll(async () => {
	const state = readState();
	await deleteAlerts(state.clickhouse, state.dbName, INSERTED_ALERT_IDS);
});

// Headless Chromium needs SwiftShader to expose a real WebGL context for the
// /screen globe. Keep this scoped to this spec so the other specs are unaffected.
test.use({
	launchOptions: {
		args: [
			'--use-gl=angle',
			'--use-angle=swiftshader',
			'--enable-unsafe-swiftshader',
			'--ignore-gpu-blocklist'
		]
	}
});

const FORBIDDEN_VISIBLE: ReadonlyArray<{ name: string; pattern: RegExp }> = [
	{ name: 'Suricata', pattern: /suricata/i },
	{ name: 'ClickHouse', pattern: /clickhouse/i },
	{ name: 'EVE', pattern: /\beve\b/i },
	{ name: 'ET Open', pattern: /\bET\s+Open\b/i },
	{ name: 'Emerging Threats', pattern: /emerging\s*threats/i },
	{ name: 'abuse.ch', pattern: /abuse\.ch/i },
	{ name: 'SSLBL', pattern: /sslbl/i },
	{ name: 'ThreatFox', pattern: /threatfox/i },
	{ name: 'URLhaus', pattern: /urlhaus/i },
	{ name: 'Feodo', pattern: /feodo/i },
	{ name: 'IPsum', pattern: /ipsum/i },
	{ name: 'MaxMind', pattern: /maxmind/i },
	{ name: 'GeoLite', pattern: /geolite/i },
	{ name: 'DB-IP', pattern: /db-?ip/i },
	{ name: 'cobe', pattern: /\bcobe\b/i },
	{ name: 'Natural Earth', pattern: /natural\s*earth/i },
	{ name: 'api path', pattern: /\/api\/v1/ },
	{ name: 'raw field src_country', pattern: /src_country/i },
	{ name: 'raw field dst_country', pattern: /dst_country/i },
	{ name: 'raw field signature_zh', pattern: /signature_zh/i },
	{ name: 'raw field category_zh', pattern: /category_zh/i },
	{ name: 'raw field event_type', pattern: /event_type/i }
];

const FORBIDDEN_ATTRIBUTE_PATTERNS: ReadonlyArray<{ name: string; source: string }> = [
	{ name: 'Suricata', source: 'suricata' },
	{ name: 'ClickHouse', source: 'clickhouse' },
	{ name: 'EVE token', source: '(^|[^a-z0-9])eve([^a-z0-9]|$)' },
	{ name: 'cobe', source: '(^|[^a-z0-9])cobe([^a-z0-9]|$)' },
	{ name: 'cobe css prefix', source: '--cobe-' },
	{ name: 'api path', source: '/api/v1' },
	{ name: 'raw field', source: 'src_country|dst_country|signature_zh|category_zh|event_type' }
];
const FORBIDDEN_COBE = /cobe|--cobe-/i;

interface PngImage {
	width: number;
	height: number;
	channels: number;
	data: Buffer;
}

/** Minimal PNG decoder (8-bit RGB/RGBA, non-interlaced) for screenshot pixel checks. */
function decodePng(buffer: Buffer): PngImage {
	if (buffer.length < 8 || buffer.readUInt32BE(0) !== 0x89504e47) {
		throw new Error('screenshot is not a PNG');
	}
	let offset = 8;
	let width = 0;
	let height = 0;
	let bitDepth = 0;
	let colorType = 0;
	let interlace = 0;
	const idat: Buffer[] = [];
	while (offset + 8 <= buffer.length) {
		const length = buffer.readUInt32BE(offset);
		const type = buffer.toString('ascii', offset + 4, offset + 8);
		const chunk = buffer.subarray(offset + 8, offset + 8 + length);
		offset += 12 + length;
		if (type === 'IHDR') {
			width = chunk.readUInt32BE(0);
			height = chunk.readUInt32BE(4);
			bitDepth = chunk[8];
			colorType = chunk[9];
			interlace = chunk[12];
		} else if (type === 'IDAT') {
			idat.push(chunk);
		} else if (type === 'IEND') {
			break;
		}
	}
	if (bitDepth !== 8 || interlace !== 0 || (colorType !== 6 && colorType !== 2)) {
		throw new Error(
			`unsupported PNG format depth=${bitDepth} color=${colorType} interlace=${interlace}`
		);
	}
	const channels = colorType === 6 ? 4 : 3;
	const raw = zlib.inflateSync(Buffer.concat(idat));
	const stride = width * channels;
	const out = Buffer.alloc(stride * height);
	let pos = 0;
	for (let y = 0; y < height; y += 1) {
		const filter = raw[pos];
		pos += 1;
		const rowStart = y * stride;
		for (let x = 0; x < stride; x += 1) {
			const value = raw[pos];
			pos += 1;
			const left = x >= channels ? out[rowStart + x - channels] : 0;
			const up = y > 0 ? out[rowStart - stride + x] : 0;
			const upLeft = x >= channels && y > 0 ? out[rowStart - stride + x - channels] : 0;
			let reconstructed = value;
			if (filter === 1) {
				reconstructed = value + left;
			} else if (filter === 2) {
				reconstructed = value + up;
			} else if (filter === 3) {
				reconstructed = value + ((left + up) >> 1);
			} else if (filter === 4) {
				const p = left + up - upLeft;
				const pa = Math.abs(p - left);
				const pb = Math.abs(p - up);
				const pc = Math.abs(p - upLeft);
				const predictor = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft;
				reconstructed = value + predictor;
			} else if (filter !== 0) {
				throw new Error(`unsupported PNG filter ${filter}`);
			}
			out[rowStart + x] = reconstructed & 0xff;
		}
	}
	return { width, height, channels, data: out };
}

interface PixelStats {
	bright: number;
	cyan: number;
	warm: number;
	palette: number;
}

function analyzePng(image: PngImage): PixelStats {
	let bright = 0;
	let cyan = 0;
	let warm = 0;
	const palette = new Set<number>();
	const { channels, data } = image;
	for (let i = 0; i + channels <= data.length; i += channels) {
		const r = data[i];
		const g = data[i + 1];
		const b = data[i + 2];
		const max = Math.max(r, g, b);
		if (max > 50) bright += 1;
		if (g > 90 && g > r * 1.35 && b > 60) cyan += 1;
		if (r > 90 && r > g * 1.35 && r > b * 1.05) warm += 1;
		palette.add(((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4));
	}
	return { bright, cyan, warm, palette: palette.size };
}

async function waitForGlobeCanvas(page: Page): Promise<void> {
	const root = page.locator('.sc-globe-root');
	await expect(root).toBeVisible();
	await expect(root).toHaveAttribute('data-globe-state', 'ready', { timeout: 30_000 });
	const canvas = page.locator('.sc-globe-canvas');
	await expect(canvas).toBeVisible();
	const info = await canvas.evaluate((element) => {
		const node = element as HTMLCanvasElement;
		const gl = node.getContext('webgl2') || node.getContext('webgl');
		return { hasContext: Boolean(gl), width: node.width, height: node.height };
	});
	expect(info.hasContext, 'globe canvas should have a WebGL context').toBe(true);
	expect(info.width).toBeGreaterThan(0);
	expect(info.height).toBeGreaterThan(0);
}

async function expectGlobePixels(page: Page, label: string): Promise<PixelStats> {
	const root = page.locator('.sc-globe-root');
	const box = await root.boundingBox();
	expect(box, `${label}: globe bounding box`).not.toBeNull();
	if (!box) throw new Error('globe bounding box missing');
	const clip = {
		x: Math.max(0, Math.round(box.x)),
		y: Math.max(0, Math.round(box.y)),
		width: Math.max(1, Math.floor(box.width)),
		height: Math.max(1, Math.floor(box.height))
	};
	// Exclude HTML country labels (their borders are warm-tinted) so warm pixels
	// can only come from the WebGL arcs.
	const labelsVisibility = await page.evaluate(() => {
		const labels = document.querySelector('.sc-globe-labels') as HTMLElement | null;
		if (!labels) return null;
		const previous = labels.style.visibility;
		labels.style.visibility = 'hidden';
		return previous;
	});
	try {
		let last: PixelStats = { bright: 0, cyan: 0, warm: 0, palette: 0 };
		const deadline = Date.now() + 20_000;
		while (Date.now() < deadline) {
			await page.waitForTimeout(250);
			const screenshot = await page.screenshot({ clip, type: 'png' });
			last = analyzePng(decodePng(screenshot));
			if (last.bright > 400 && last.cyan > 80 && last.warm > 2 && last.palette > 8) {
				return last;
			}
		}
		throw new Error(
			`${label}: globe canvas still looks empty (bright=${last.bright}, cyan=${last.cyan}, ` +
				`warm=${last.warm}, palette=${last.palette})`
		);
	} finally {
		if (labelsVisibility !== null) {
			await page.evaluate((previous) => {
				const labels = document.querySelector('.sc-globe-labels') as HTMLElement | null;
				if (labels) labels.style.visibility = previous;
			}, labelsVisibility);
		}
	}
}

async function expectScreenClean(page: Page, label: string, expectedText: string): Promise<void> {
	const scan = await page.evaluate(() => {
			const skippedTags = new Set([
				'SCRIPT',
				'STYLE',
				'NOSCRIPT',
				'TEMPLATE',
				'HEAD',
				'META',
				'LINK',
				'TITLE'
			]);
			const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
				acceptNode(node) {
					if (!node.nodeValue || node.nodeValue.trim().length === 0) {
						return NodeFilter.FILTER_REJECT;
					}
					let element = node.parentElement;
					while (element && element !== document.body) {
						if (skippedTags.has(element.tagName)) return NodeFilter.FILTER_REJECT;
						if (element.getAttribute('aria-hidden') === 'true') {
							return NodeFilter.FILTER_REJECT;
						}
						const style = getComputedStyle(element);
						if (style.display === 'none' || style.visibility === 'hidden') {
							return NodeFilter.FILTER_REJECT;
						}
						element = element.parentElement;
					}
					return NodeFilter.FILTER_ACCEPT;
				}
			});
			const chunks: string[] = [];
			while (walker.nextNode()) {
				const value = walker.currentNode.nodeValue?.trim();
				if (value) chunks.push(value);
			}
			const relevantAttributeNames = new Set([
				'id',
				'name',
				'for',
				'title',
				'placeholder',
				'style'
			]);
			const attributes: string[] = [];
			for (const element of Array.from(document.querySelectorAll('.sc-root, .sc-root *'))) {
				for (const attr of Array.from(element.attributes)) {
					const relevant =
						relevantAttributeNames.has(attr.name) ||
						attr.name.startsWith('data-') ||
						attr.name.startsWith('aria-');
					if (relevant) attributes.push(`${attr.name}=${attr.value}`);
				}
			}
			const head: string[] = [];
			for (const element of Array.from(document.head.querySelectorAll('style, link'))) {
				const attrs = Array.from(element.attributes)
					.map((attr) => `${attr.name}=${attr.value}`)
					.join(' ');
				head.push(`${element.tagName} ${attrs} ${element.textContent ?? ''}`);
			}
			return { text: chunks.join(' '), attributes, head };
		}
	);
	expect(scan.text, `${label}: expected visible screen content to be scanned`).toContain(
		expectedText
	);
	for (const { name, pattern } of FORBIDDEN_VISIBLE) {
		const match = scan.text.match(pattern);
		expect(
			match?.[0] ?? null,
			`${label}: visible text must not contain ${name}`
		).toBeNull();
	}
	const compiled = FORBIDDEN_ATTRIBUTE_PATTERNS.map(({ name, source }) => ({
		name,
		regex: new RegExp(source, 'i')
	}));
	for (const attribute of scan.attributes) {
		for (const { name, regex } of compiled) {
			if (regex.test(attribute)) {
				throw new Error(`${label}: DOM attribute matches ${name}: ${attribute}`);
			}
		}
	}
	for (const entry of scan.head) {
		if (FORBIDDEN_COBE.test(entry)) {
			throw new Error(`${label}: document.head leaks cobe trace: ${entry}`);
		}
	}
}

async function readStatValues(page: Page): Promise<Record<string, number>> {
	return await page.locator('.sc-stat').evaluateAll((elements) => {
		const result: Record<string, number> = {};
		for (const element of elements) {
			const label = element.querySelector('.sc-stat-label')?.textContent?.trim() ?? '';
			const raw = element.querySelector('.sc-stat-value')?.textContent?.trim() ?? '';
			result[label] = Number(raw.replace(/[^\d]/g, ''));
		}
		return result;
	});
}

test.describe('screen page', () => {
	test('anonymous /screen redirects to login with redirectTo and back to the standalone screen', async ({
		page
	}) => {
		const state = readState();
		const base = state.auth.url;
		await page.goto(`${base}/screen`);
		await expect(page).toHaveURL(/\/login\?redirectTo=%2Fscreen$/);
		await expect(page.getByRole('heading', { name: '登录', exact: true })).toBeVisible();
		await page.locator('#username').fill(state.admin.username);
		await page.locator('#password').fill(state.admin.password);
		await Promise.all([
			page.waitForURL(/\/screen(?:\?.*)?$/),
			page.getByRole('button', { name: '登录', exact: true }).click()
		]);

		await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await expect(page).toHaveTitle('安全态势大屏 · Sentinel');
		await expect(page.locator('.sc-root')).toHaveAttribute('data-demo', 'false');
		for (const label of ['告警总数', '高危告警', '攻击源国家', '目标国家']) {
			await expect(page.locator('.sc-stat-label').filter({ hasText: label }).first()).toBeVisible();
		}
		await expect(page.getByRole('heading', { name: '实时攻击事件流' })).toBeVisible();
		await expect(page.getByRole('heading', { name: '攻击类型分布' })).toBeVisible();
		await expect(page.getByRole('link', { name: '返回总览' })).toHaveAttribute(
			'href',
			'/dashboard'
		);

		// Standalone rendering: no AppShell navigation, footer compliance links or skip link.
		await expect(page.locator('nav[aria-label="主导航"]')).toHaveCount(0);
		await expect(page.locator('a[href="/about"]')).toHaveCount(0);
		await expect(page.getByRole('link', { name: '关于与许可', exact: true })).toHaveCount(0);
		await expect(page.getByRole('link', { name: '跳到主要内容', exact: true })).toHaveCount(0);
	});

	test('demo mode skips alert APIs/SSE, marks demo data, shows statistics, Chinese labels and a rendered WebGL globe', async ({
		page
	}) => {
		test.setTimeout(120_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);

		const apiRequests: string[] = [];
		page.on('request', (request) => {
			const url = new URL(request.url());
			if (url.pathname.startsWith('/api/')) apiRequests.push(url.pathname);
		});
		const pageErrors: string[] = [];
		page.on('pageerror', (error) => pageErrors.push(error.message));

		await page.goto(`${base}/screen?demo=1`);
		await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await expect(page.locator('.sc-root')).toHaveAttribute('data-demo', 'true');
		await expect(page.locator('.sc-demo-badge')).toHaveText('演示数据');
		await expect(page.locator('.sc-demo-note')).toHaveText('非真实告警');
		await expect(page.locator('.sc-status')).toContainText('演示模式');
		await expect(page.locator('.sc-center-notice')).toHaveCount(0);

		const stats = await readStatValues(page);
		expect(stats['告警总数']).toBeGreaterThan(0);
		expect(stats['高危告警']).toBeGreaterThan(0);
		expect(stats['攻击源国家']).toBeGreaterThan(0);
		expect(stats['目标国家']).toBeGreaterThan(0);

		// Demo mode never calls the alerts list or opens the alerts SSE stream.
		await page.waitForTimeout(800);
		expect(
			apiRequests.filter(
				(pathname) =>
					pathname.startsWith('/api/v1/alerts') || pathname.startsWith('/api/v1/stream')
			),
			`demo mode must not request alerts/SSE (saw ${apiRequests.join(', ')})`
		).toEqual([]);
		expect(
			apiRequests.every(
				(pathname) => pathname === '/api/v1/auth/me' || pathname === '/api/v1/health'
			),
			`demo mode only expects auth/me style requests (saw ${apiRequests.join(', ')})`
		).toBe(true);

		// Chinese country names appear in globe labels, live feed routes and the ticker.
		const globeLabels = page.locator('.sc-globe-label');
		expect(await globeLabels.count()).toBeGreaterThanOrEqual(5);
		const labelTexts = await globeLabels.allTextContents();
		const knownNames = ['中国', '美国', '俄罗斯', '德国', '英国', '法国', '日本', '韩国'];
		expect(
			labelTexts.filter((text) => knownNames.includes(text.trim())).length,
			`globe labels: ${labelTexts.join(', ')}`
		).toBeGreaterThanOrEqual(3);
		const feedRoutes = await page.locator('.sc-feed-route').allTextContents();
		expect(feedRoutes.some((text) => text.includes('→'))).toBe(true);
		const rootText = (await page.locator('.sc-root').innerText()).replace(/\s+/g, ' ');
		for (const name of ['美国', '中国', '俄罗斯', '德国']) {
			expect(rootText, `expected Chinese country name ${name}`).toContain(name);
		}

		await waitForGlobeCanvas(page);
		await expect
			.poll(
				async () =>
					await page.locator('.sc-globe-label[data-visible="true"]').count(),
				{ timeout: 20_000 }
			)
			.toBeGreaterThan(0);
		await expectGlobePixels(page, 'demo globe');
		await expectScreenClean(page, '/screen?demo=1', '演示数据');
		expect(pageErrors, `unexpected page errors: ${pageErrors.join('; ')}`).toEqual([]);
	});

	test('WebGL context loss switches the globe to the Chinese fallback', async ({ page }) => {
		test.setTimeout(90_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		const pageErrors: string[] = [];
		page.on('pageerror', (error) => pageErrors.push(error.message));
		await page.goto(`${base}/screen?demo=1`);
		await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await waitForGlobeCanvas(page);
		const lost = await page.locator('.sc-globe-canvas').evaluate((element) => {
			const node = element as HTMLCanvasElement;
			const gl = node.getContext('webgl2') || node.getContext('webgl');
			const extension = gl?.getExtension('WEBGL_lose_context');
			if (!extension) return false;
			extension.loseContext();
			return true;
		});
		expect(lost, 'WEBGL_lose_context should be available in the test browser').toBe(true);
		await expect(page.locator('.sc-globe-root')).toHaveAttribute(
			'data-globe-state',
			'unsupported'
		);
		await expect(page.locator('.sc-globe-root')).toHaveAttribute(
			'data-webgl-reason',
			'lost'
		);
		await expect(page.locator('.sc-globe-fallback')).toBeVisible();
		await expect(page.locator('.sc-globe-fallback')).toContainText(
			'当前环境无法渲染三维地球'
		);
		await expect(page.locator('.sc-globe-fallback')).toContainText('WebGL 上下文已丢失');
		await expect(page.locator('.sc-globe-labels')).toBeHidden();
		expect(pageErrors, `unexpected page errors: ${pageErrors.join('; ')}`).toEqual([]);
	});

	test('real mode shows the geoless hint, recovers from a 503 on retry and resyncs when the stream opens', async ({
		page
	}) => {
		test.setTimeout(120_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		const geolessAlert = {
			alert_id: '9007199254741098',
			ts: new Date().toISOString(),
			sensor_id: 'sensor-e2e',
			flow_id: '4234567890123456789',
			community_id: '1:e2e',
			src_ip: '198.51.100.10',
			src_port: 41000,
			dest_ip: '203.0.113.10',
			dest_port: 443,
			proto: 'TCP',
			app_proto: 'http',
			signature_id: 9000010,
			signature: 'E2E Mock Geoless Alert',
			category: 'E2E mock',
			severity: 2,
			action: 'allowed',
			event_type: 'network_attack',
			rule_source: 'e2e/rules',
			src_country: '',
			dst_country: '',
			tags: ['e2e'],
			cve: []
		};
		let alertsRequests = 0;
		let failedOnce = false;
		await page.route('**/api/v1/alerts**', async (route) => {
			const pathname = new URL(route.request().url()).pathname;
			if (pathname !== '/api/v1/alerts') {
				await route.continue();
				return;
			}
			alertsRequests += 1;
			if (!failedOnce) {
				failedOnce = true;
				await route.fulfill({
					status: 503,
					contentType: 'application/json',
					body: JSON.stringify({
						error: { code: 'service_unavailable', message: 'temporarily unavailable' }
					})
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [geolessAlert], next_cursor: null })
			});
		});
		await page.goto(`${base}/screen`);
		await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await expect(page.locator('.sc-center-notice[data-kind="error"]')).toContainText(
			'告警数据加载失败'
		);
		await expect(page.locator('.sc-center-notice[data-kind="error"]')).toContainText(
			'数据服务暂不可用'
		);
		expect(alertsRequests).toBe(1);
		await page.getByRole('button', { name: '重试', exact: true }).click();
		await expect(page.getByText('告警暂无地理位置信息')).toBeVisible({ timeout: 20_000 });
		await expect(page.locator('.sc-center-notice[data-kind="error"]')).toHaveCount(0);
		const stats = await readStatValues(page);
		expect(stats['告警总数']).toBe(1);
		expect(stats['攻击源国家']).toBe(0);
		expect(stats['目标国家']).toBe(0);
		await expect(page.locator('.sc-status')).toContainText('实时连接', { timeout: 20_000 });
		// Retry list call plus the first stream-open resync (after the initial 503).
		await expect.poll(() => alertsRequests, { timeout: 20_000 }).toBeGreaterThanOrEqual(3);
	});

	test('real mode streams a country alert via SSE and renders globe markers', async ({ page }) => {
		test.setTimeout(150_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		// Keep repeat-each/order-independent: drop only this test's own alert first.
		await deleteAlerts(state.clickhouse, state.dbName, [LIVE_ALERT_ID]);
		await page.goto(`${base}/screen`);
		await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await expect(page.locator('.sc-root')).toHaveAttribute('data-demo', 'false');
		await expect(page.locator('.sc-status')).toContainText('实时连接', { timeout: 20_000 });

		const beforeStats = await readStatValues(page);
		expect(beforeStats['告警总数']).toBeGreaterThanOrEqual(state.seedAlertCount);

		await waitForGlobeCanvas(page);

		// Insert a live alert with country codes and verify the SSE-driven update.
		const alertId = LIVE_ALERT_ID;
		const insertedAt = Date.now();
		await insertLiveAlert(state, {
			alertId,
			flowId: '5234567890123456789',
			signatureId: 9000001,
			signature: 'E2E High Severity Exploit',
			eventType: 'network_attack',
			severity: 1,
			srcIp: '198.51.100.77',
			dstIp: '203.0.113.88',
			srcCountry: 'RU',
			dstCountry: 'CN',
			category: 'Attempted Administrator Privilege Gain',
			tags: ['e2e', 'screen']
		});
		const feedRow = page.locator('.sc-feed-row').filter({ hasText: '俄罗斯' }).filter({
			hasText: '中国'
		});
		await expect(feedRow.first()).toBeVisible({ timeout: 20_000 });
		expect(Date.now() - insertedAt, 'SSE alert should arrive within seconds').toBeLessThan(
			20_000
		);
		await expect(feedRow.first().locator('.sc-feed-route')).toContainText('俄罗斯');
		await expect(feedRow.first().locator('.sc-feed-route')).toContainText('中国');

		await expect(page.getByText('告警暂无地理位置信息')).toHaveCount(0);
		const afterStats = await readStatValues(page);
		expect(afterStats['告警总数']).toBeGreaterThan(beforeStats['告警总数']);
		expect(afterStats['攻击源国家']).toBeGreaterThanOrEqual(
			Math.max(1, beforeStats['攻击源国家'])
		);
		expect(afterStats['目标国家']).toBeGreaterThanOrEqual(Math.max(1, beforeStats['目标国家']));

		// The country alert produces globe labels for both endpoints and canvas pixels.
		await expect(page.locator('.sc-globe-label[data-code="RU"]')).toHaveText('俄罗斯');
		await expect(page.locator('.sc-globe-label[data-code="CN"]')).toHaveText('中国');
		await expect
			.poll(
				async () =>
					await page
						.locator('.sc-globe-label[data-code="RU"], .sc-globe-label[data-code="CN"]')
						.evaluateAll((nodes) =>
							nodes.some((node) => node.getAttribute('data-visible') === 'true')
						),
				{ timeout: 35_000 }
			)
			.toBe(true);
		await expectGlobePixels(page, 'real globe with country arc');
		await expectScreenClean(page, '/screen real', '实时攻击事件流');
	});

	test('overview header exposes the 大屏展示 entry to /screen in a new tab with rel=noopener', async ({
		page
	}) => {
		test.setTimeout(90_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.goto(`${base}/dashboard`);
		await expect(page.getByRole('heading', { name: '总览', exact: true })).toBeVisible();

		const link = page.locator('a[href="/screen"][target="_blank"]');
		await expect(link).toBeVisible();
		await expect(link).toContainText('大屏展示');
		await expect(link).toHaveAttribute('rel', 'noopener');

		const [popup] = await Promise.all([page.context().waitForEvent('page'), link.click()]);
		await popup.waitForLoadState('domcontentloaded');
		await expect(popup).toHaveURL(/\/screen$/);
		await expect(popup.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await expect(popup.locator('nav[aria-label="主导航"]')).toHaveCount(0);
		await popup.close();
	});

	test('screen fits 1920x1080, 1440x900 and 1280x720 without overflow or page scrolling', async ({
		page
	}) => {
		test.setTimeout(120_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);

		for (const viewport of [
			{ width: 1920, height: 1080 },
			{ width: 1440, height: 900 },
			{ width: 1280, height: 720 }
		]) {
			await page.setViewportSize(viewport);
			await page.goto(`${base}/screen?demo=1`);
			await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
			await expect(page.locator('.sc-root')).toHaveAttribute('data-demo', 'true');
			await expect(page.locator('.sc-header-time')).toHaveText(/^\d{2}:\d{2}:\d{2}$/);
			await page.evaluate(
				() =>
					new Promise<void>((resolve) => {
						requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
					})
			);

			const metrics = await page.evaluate(() => {
				const root = document.querySelector('.sc-root');
				const main = document.querySelector('main.sc-main');
				const rootStyle = root ? getComputedStyle(root) : null;
				const mainStyle = main ? getComputedStyle(main) : null;
				return {
					scrollWidth: document.documentElement.scrollWidth,
					scrollHeight: document.documentElement.scrollHeight,
					bodyScrollHeight: document.body.scrollHeight,
					innerWidth: window.innerWidth,
					innerHeight: window.innerHeight,
					scrollY: window.scrollY,
					rootOverflow: rootStyle?.overflow ?? '',
					rootPosition: rootStyle?.position ?? '',
					mainOverflowX: mainStyle?.overflowX ?? '',
					main: main
						? {
								scrollWidth: main.scrollWidth,
								clientWidth: main.clientWidth,
								scrollHeight: main.scrollHeight,
								clientHeight: main.clientHeight
							}
						: null
				};
			});
			const label = `${viewport.width}x${viewport.height}`;
			expect(
				metrics.scrollWidth,
				`${label}: horizontal overflow (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`
			).toBeLessThanOrEqual(metrics.innerWidth + 1);
			expect(
				metrics.scrollHeight,
				`${label}: document scrollHeight (${metrics.scrollHeight}) exceeds viewport`
			).toBeLessThanOrEqual(metrics.innerHeight + 1);
			expect(
				metrics.bodyScrollHeight,
				`${label}: body scrollHeight (${metrics.bodyScrollHeight}) exceeds viewport`
			).toBeLessThanOrEqual(metrics.innerHeight + 1);
			expect(metrics.scrollY, `${label}: page should not be scrolled`).toBe(0);
			expect(metrics.rootPosition, `${label}: screen root is fixed`).toBe('fixed');
			expect(metrics.rootOverflow, `${label}: screen root hides overflow`).toBe('hidden');
			expect(metrics.main, `${label}: main container missing`).not.toBeNull();
			expect(
				metrics.main?.scrollWidth ?? 0,
				`${label}: main horizontal overflow`
			).toBeLessThanOrEqual((metrics.main?.clientWidth ?? 0) + 1);
			expect(
				metrics.main?.scrollHeight ?? 0,
				`${label}: main vertical overflow`
			).toBeLessThanOrEqual((metrics.main?.clientHeight ?? 0) + 1);

			const clockLayout = await page.evaluate(() => {
				const rect = (selector: string) => {
					const element = document.querySelector(selector);
					if (!element) return null;
					const box = element.getBoundingClientRect();
					return {
						x: box.x,
						y: box.y,
						width: box.width,
						height: box.height,
						right: box.right,
						bottom: box.bottom
					};
				};
				const clock = document.querySelector('.sc-header-clock');
				const clockStyle = clock ? getComputedStyle(clock) : null;
				return {
					visible: Boolean(
						clock &&
							clockStyle &&
							clockStyle.display !== 'none' &&
							clockStyle.visibility !== 'hidden'
					),
					header: rect('.sc-header'),
					clock: rect('.sc-header-clock'),
					meta: rect('.sc-header-clock-meta'),
					time: rect('.sc-header-time'),
					date: rect('.sc-header-date'),
					brand: rect('.sc-brand'),
					right: rect('.sc-header-right'),
					timeText: document.querySelector('.sc-header-time')?.textContent?.trim() ?? '',
					dateText: document.querySelector('.sc-header-date')?.textContent?.trim() ?? ''
				};
			});
			expect(clockLayout.visible, `${label}: clock should be visible`).toBe(true);
			expect(clockLayout.header, `${label}: header rect`).not.toBeNull();
			expect(clockLayout.clock, `${label}: clock rect`).not.toBeNull();
			expect(clockLayout.meta, `${label}: clock meta rect`).not.toBeNull();
			expect(clockLayout.time, `${label}: clock time rect`).not.toBeNull();
			expect(clockLayout.date, `${label}: clock date rect`).not.toBeNull();
			expect(clockLayout.brand, `${label}: brand rect`).not.toBeNull();
			expect(clockLayout.right, `${label}: right controls rect`).not.toBeNull();
			const headerBox = clockLayout.header!;
			const clockBox = clockLayout.clock!;
			const metaBox = clockLayout.meta!;
			const timeBox = clockLayout.time!;
			const dateBox = clockLayout.date!;
			const brandBox = clockLayout.brand!;
			const rightBox = clockLayout.right!;
			expect(clockLayout.timeText, `${label}: clock time text`).toMatch(/^\d{2}:\d{2}:\d{2}$/);
			expect(clockLayout.dateText, `${label}: clock date text`).toMatch(/^\d{4}-\d{2}-\d{2}$/);
			expect(
				metaBox.bottom,
				`${label}: clock meta and time should not overlap`
			).toBeLessThanOrEqual(timeBox.y + 1);
			expect(metaBox.x, `${label}: meta inside clock`).toBeGreaterThanOrEqual(clockBox.x - 1);
			expect(metaBox.right, `${label}: meta inside clock`).toBeLessThanOrEqual(clockBox.right + 1);
			expect(timeBox.x, `${label}: time inside clock`).toBeGreaterThanOrEqual(clockBox.x - 1);
			expect(timeBox.right, `${label}: time inside clock`).toBeLessThanOrEqual(clockBox.right + 1);
			expect(dateBox.x, `${label}: date inside clock`).toBeGreaterThanOrEqual(clockBox.x - 1);
			expect(dateBox.right, `${label}: date inside clock`).toBeLessThanOrEqual(clockBox.right + 1);
			expect(clockBox.x, `${label}: clock inside header`).toBeGreaterThanOrEqual(headerBox.x - 1);
			expect(clockBox.right, `${label}: clock inside header`).toBeLessThanOrEqual(
				headerBox.right + 1
			);
			expect(clockBox.y, `${label}: clock inside header`).toBeGreaterThanOrEqual(headerBox.y - 1);
			expect(clockBox.bottom, `${label}: clock inside header`).toBeLessThanOrEqual(
				headerBox.bottom + 1
			);
			expect(clockBox.x, `${label}: clock should not overlap brand`).toBeGreaterThanOrEqual(
				brandBox.right - 1
			);
			expect(
				clockBox.right,
				`${label}: clock should not overlap right controls`
			).toBeLessThanOrEqual(rightBox.x + 1);
			expect(clockBox.right, `${label}: clock inside viewport`).toBeLessThanOrEqual(
				metrics.innerWidth + 1
			);
		}
	});

	test('reduced motion keeps the screen usable and still renders the globe', async ({ page }) => {
		test.setTimeout(120_000);
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		await page.emulateMedia({ reducedMotion: 'reduce' });
		const pageErrors: string[] = [];
		page.on('pageerror', (error) => pageErrors.push(error.message));

		await page.goto(`${base}/screen?demo=1`);
		await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
		await expect(page.locator('.sc-root')).toHaveAttribute('data-demo', 'true');
		await expect(page.locator('.sc-globe-fallback')).toHaveCount(0);
		await waitForGlobeCanvas(page);
		await expectGlobePixels(page, 'reduced-motion globe');
		await expect(page.locator('.sc-ticker-track')).toHaveAttribute('data-static', 'true');
		await expect
			.poll(
				async () =>
					await page
						.locator('.sc-globe-label')
						.evaluateAll(
							(nodes) =>
								nodes.filter((node) => (node as HTMLElement).style.left.length > 0)
									.length
						),
				{ timeout: 20_000 }
			)
			.toBeGreaterThan(0);
		const readLabelPositions = () =>
			page
				.locator('.sc-globe-label')
				.evaluateAll((nodes) =>
					nodes.map((node) => ({
						code: node.getAttribute('data-code'),
						left: (node as HTMLElement).style.left,
						top: (node as HTMLElement).style.top,
						visible: node.getAttribute('data-visible')
					}))
				);
		const firstPositions = await readLabelPositions();
		expect(firstPositions.length).toBeGreaterThan(0);
		await page.waitForTimeout(900);
		const secondPositions = await readLabelPositions();
		expect(secondPositions).toEqual(firstPositions);
		expect(pageErrors, `unexpected page errors: ${pageErrors.join('; ')}`).toEqual([]);
	});
});

const SHOTS_DIR = process.env.SENTINEL_SCREEN_SHOTS_DIR;

if (SHOTS_DIR) {
	test('capture screen screenshots with real and demo data across viewports', async ({ page }) => {
		test.setTimeout(300_000);
		fs.mkdirSync(SHOTS_DIR, { recursive: true });
		const state = readState();
		const base = state.auth.url;
		await loginAs(page, base, state.admin.username, state.admin.password);
		// Keep repeat-each/order-independent before inserting this test's alerts.
		await deleteAlerts(state.clickhouse, state.dbName, SCREENSHOT_ALERT_IDS);

		// Give the real screen a geographically rich live feed.
		const geoAlerts = [
			['9007199254742001', '5234567890123456801', 'US', 'CN', 1, '198.51.100.111', '203.0.113.121'],
			['9007199254742002', '5234567890123456802', 'RU', 'CN', 1, '198.51.100.112', '203.0.113.122'],
			['9007199254742003', '5234567890123456803', 'DE', 'US', 2, '198.51.100.113', '203.0.113.123'],
			['9007199254742004', '5234567890123456804', 'GB', 'CN', 1, '198.51.100.114', '203.0.113.124'],
			['9007199254742005', '5234567890123456805', 'CN', 'JP', 2, '198.51.100.115', '203.0.113.125'],
			['9007199254742006', '5234567890123456806', 'RU', 'DE', 1, '198.51.100.116', '203.0.113.126'],
			['9007199254742007', '5234567890123456807', 'FR', 'US', 2, '198.51.100.117', '203.0.113.127'],
			['9007199254742008', '5234567890123456808', 'CN', 'US', 1, '198.51.100.118', '203.0.113.128']
		] as const;
		for (const [index, row] of geoAlerts.entries()) {
			const [alertId, flowId, srcCountry, dstCountry, severity, srcIp, dstIp] = row;
			await insertLiveAlert(state, {
				alertId,
				flowId,
				signatureId: 9000011 + index,
				signature: 'E2E Screen Shot Geo Alert',
				eventType: 'network_attack',
				severity,
				srcIp,
				dstIp,
				srcCountry,
				dstCountry,
				category: 'Attempted Administrator Privilege Gain',
				tags: ['e2e', 'screen-shots']
			});
		}

		const viewports = [
			{ width: 1920, height: 1080 },
			{ width: 1440, height: 900 },
			{ width: 1280, height: 720 }
		];

		async function capture(file: string, demo: boolean): Promise<void> {
			await expect(page.getByRole('heading', { name: '全球攻击态势' })).toBeVisible();
			await expect(page.locator('.sc-root')).toHaveAttribute('data-demo', demo ? 'true' : 'false');
			if (!demo) {
				await expect(page.locator('.sc-status')).toContainText('实时连接', { timeout: 20_000 });
			}
			await expect(page.locator('.sc-center-notice')).toHaveCount(0);
			await waitForGlobeCanvas(page);
			await expect
				.poll(
					async () =>
						await page.locator('.sc-globe-label[data-visible="true"]').count(),
					{ timeout: 30_000 }
				)
				.toBeGreaterThan(0);
			await expectGlobePixels(page, file);
			await page.evaluate(
				() =>
					new Promise<void>((resolve) => {
						requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
					})
			);
			const filePath = path.join(SHOTS_DIR, file);
			await page.screenshot({ path: filePath, fullPage: true });
			console.log(`[screen-shots] ${filePath}`);
		}

		for (const viewport of viewports) {
			const label = `${viewport.width}x${viewport.height}`;
			await page.setViewportSize(viewport);
			await page.goto(`${base}/screen`);
			await capture(`real-${label}.png`, false);
			await page.goto(`${base}/screen?demo=1`);
			await capture(`demo-${label}.png`, true);
		}
	});
}
