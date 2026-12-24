import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readWebFile(relativePath: string): string {
	const candidates = [
		resolve(process.cwd(), relativePath),
		resolve(process.cwd(), 'web', relativePath)
	];
	for (const candidate of candidates) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${relativePath}`);
}

function sliceBetween(source: string, startMarker: string, endMarker: string): string {
	const start = source.indexOf(startMarker);
	expect(start, `missing marker: ${startMarker}`).toBeGreaterThanOrEqual(0);
	const end = source.indexOf(endMarker, start + startMarker.length);
	expect(end, `missing end marker after ${startMarker}: ${endMarker}`).toBeGreaterThan(start);
	return source.slice(start, end);
}

const drawerPath = 'src/lib/components/alerts/AlertDrawer.svelte';
const drawer = readWebFile(drawerPath);

describe('AlertDrawer geo section contract', () => {
	it('uses the shared alert geo formatter and keeps the section between basic info and related alerts', () => {
		expect(drawer).toContain("import { formatAsn, formatCountryLabel } from '$lib/alerts/geo';");

		const summaryIndex = drawer.indexOf('<!-- Summary fields -->');
		const geoIndex = drawer.indexOf('<!-- Geo -->');
		const relatedIndex = drawer.indexOf('<!-- Related alerts -->');
		expect(summaryIndex).toBeGreaterThanOrEqual(0);
		expect(geoIndex).toBeGreaterThan(summaryIndex);
		expect(relatedIndex).toBeGreaterThan(geoIndex);
	});

	it('renders an accessible geo section with source/destination IP, country and ASN anchors', () => {
		const geo = sliceBetween(drawer, '<!-- Geo -->', '<!-- Related alerts -->');
		expect(geo).toContain('<section');
		expect(geo).toContain('data-testid="alert-geo-section"');
		expect(geo).toContain('aria-labelledby="alert-geo-heading"');
		expect(geo).toContain('id="alert-geo-heading"');
		expect(geo).toContain('地理信息');
		expect(geo).toContain('<dl');
		expect(geo).toContain('<dt');
		expect(geo).toContain('<dd');
		for (const label of ['来源 IP', '目的 IP', '国家/地区', 'ASN']) {
			expect(geo).toContain(label);
		}
		for (const testId of [
			'alert-geo-src',
			'alert-geo-src-ip',
			'alert-geo-src-country',
			'alert-geo-src-asn',
			'alert-geo-dst',
			'alert-geo-dst-ip',
			'alert-geo-dst-country',
			'alert-geo-dst-asn'
		]) {
			expect(geo).toContain(`data-testid="${testId}"`);
		}
		expect(geo).toContain('formatCountryLabel(detail.src_country, detail.src_ip)');
		expect(geo).toContain('formatCountryLabel(detail.dst_country, detail.dest_ip)');
		expect(geo).toContain('formatAsn(detail.src_asn)');
		expect(geo).toContain('formatAsn(detail.dst_asn)');
	});

	it('links source and destination IPs to the passive host profile deep link', () => {
		expect(drawer).toContain("import { resolve } from '$app/paths';");
		expect(drawer).toContain("import { passiveHostProfileHref } from '$lib/assets/passive';");
		expect(drawer).toContain("const assetsPath = resolve('/assets');");

		const geo = sliceBetween(drawer, '<!-- Geo -->', '<!-- Related alerts -->');
		expect(geo).toContain('data-testid="alert-src-ip-profile"');
		expect(geo).toContain('data-testid="alert-dst-ip-profile"');
		expect(geo).toContain('passiveHostProfileHref(detail.src_ip, 7, assetsPath)');
		expect(geo).toContain('passiveHostProfileHref(detail.dest_ip, 7, assetsPath)');
		expect((geo.match(/查看 IP 画像/g) ?? []).length).toBeGreaterThanOrEqual(2);
		expect(geo).toContain('alert-geo-src');
		expect(geo).toContain('alert-geo-dst');
	});

	it('does not duplicate country/ASN rows in the collapsed extended details and keeps its summary', () => {
		const detailFields = sliceBetween(drawer, 'let detailFields = $derived([', ']);');
		expect(detailFields).not.toContain('源国家');
		expect(detailFields).not.toContain('目标国家');
		expect(detailFields).not.toContain('src_country');
		expect(detailFields).not.toContain('dst_country');
		expect(drawer).toContain('扩展信息与原始告警记录');
	});

	it('uses neutral customer-facing wording without upstream geo data brand names', () => {
		const geo = sliceBetween(drawer, '<!-- Geo -->', '<!-- Related alerts -->');
		expect(geo).not.toMatch(/geoip|maxmind|geolite|db-?ip/i);
	});
});
