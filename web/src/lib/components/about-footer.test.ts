import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

function readFileWithCandidates(candidates: string[], label: string): string {
	for (const candidate of candidates) {
		try {
			return readFileSync(candidate, 'utf8');
		} catch {
			// Try the next candidate working directory.
		}
	}
	throw new Error(`Unable to read ${label}`);
}

function readWebFile(relativePath: string): string {
	return readFileWithCandidates(
		[resolve(process.cwd(), relativePath), resolve(process.cwd(), 'web', relativePath)],
		relativePath
	);
}

function readRepoFile(relativePath: string): string {
	return readFileWithCandidates(
		[
			resolve(process.cwd(), relativePath),
			resolve(process.cwd(), '..', relativePath),
			resolve(process.cwd(), 'web', '..', relativePath)
		],
		relativePath
	);
}

const appFooter = readWebFile('src/lib/components/AppFooter.svelte');
const aboutPage = readWebFile('src/routes/about/+page.svelte');
const layout = readWebFile('src/routes/+layout.svelte');
const loginPage = readWebFile('src/routes/login/+page.svelte');

const ruleSourceUrls = [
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

describe('AppFooter', () => {
	it('is compact and links to the about page', () => {
		expect(appFooter).not.toContain('SENTINEL P3');
		expect(appFooter).toContain('Sentinel');
		expect(appFooter).toContain('关于与许可');
		expect(appFooter).toContain('/about');
	});

	it('keeps the required GeoIP attribution links', () => {
		expect(appFooter).toContain('This product includes GeoLite Data created by MaxMind');
		expect(appFooter).toContain('available from');
		expect(appFooter).toContain('href="https://www.maxmind.com"');
		expect(appFooter).toContain('href="https://db-ip.com"');
		expect(appFooter).toContain('IP Geolocation by DB-IP');
		expect(appFooter).toContain('CC BY 4.0');
	});

	it('uses only theme token classes', () => {
		const hardcoded = /#[0-9a-fA-F]{3,8}\b|rgba?\(|oklch\(/;
		expect(appFooter).not.toMatch(hardcoded);
	});
});

describe('about page', () => {
	it('covers product, components, rule sources, GeoIP and degraded states', () => {
		expect(aboutPage).toContain('<title>关于与许可 · Sentinel</title>');
		expect(aboutPage).toContain('Apache License 2.0');
		expect(aboutPage).toContain('https://github.com/GloamingCN/Sentinel');
		expect(aboutPage).toContain('probeHealth(');
		expect(aboutPage).toContain('服务降级（部分依赖不可用）');
		expect(aboutPage).toContain('暂时无法获取（后端不可达）');
		expect(aboutPage).toContain('https://www.maxmind.com/en/geolite/eula');
		expect(aboutPage).toContain('IP Geolocation by DB-IP');
		expect(aboutPage).toContain('CC BY 4.0');
		expect(aboutPage).toContain('ET Open');
		expect(aboutPage).toContain('abuse.ch URLhaus');
		expect(aboutPage).toContain('abuse.ch ThreatFox');
		expect(aboutPage).toContain('IPsum');
		expect(aboutPage).toContain('PAW Patrules');
		expect(aboutPage).toContain('The Hunters Ledger');
		expect(aboutPage).toContain('OFFSEQ Mirage');
		expect(aboutPage).toContain('IPFire DBL');
		expect(aboutPage).toContain('AntiPhishing');
		expect(aboutPage).toContain('CC BY-NC-SA 4.0');
		expect(aboutPage).toContain('CC-BY-4.0');
		expect(aboutPage).toContain('CC-BY-SA-4.0');
		expect(aboutPage).toContain('GPL-3.0');
		expect(aboutPage).toContain('abuse.ch Feodo Tracker');
		expect(aboutPage).toContain('待法务确认');
		expect(aboutPage).toContain('/usr/share/doc/sentinel/THIRD_PARTY.md');
		expect(aboutPage).toContain('/usr/share/doc/sentinel/sbom/sentinel-sbom.cdx.json');
		expect(aboutPage).toContain('/usr/share/sentinel/rules/LICENSES.md');
		expect(aboutPage).toContain('https://github.com/shuding/cobe');
		expect(aboutPage).toContain(
			'https://de.wikipedia.org/wiki/Datei:World_map_blank_without_borders.svg'
		);
		expect(aboutPage).toContain('Crates');
		expect(aboutPage).toContain('https://creativecommons.org/licenses/by-sa/4.0/');
		expect(aboutPage).toContain('CC BY-SA 4.0');
		expect(aboutPage).toContain('2026-12-31');
		expect(aboutPage).not.toContain('overflow-hidden');
	});

	it('links verified upstream rule-source terms and avoids local paths in user-facing files and docs', () => {
		for (const href of ruleSourceUrls) {
			expect(aboutPage, `about page should link ${href}`).toContain(`href="${href}"`);
		}
		expect(aboutPage.match(/target="_blank"/g)?.length ?? 0).toBeGreaterThanOrEqual(
			ruleSourceUrls.length
		);
		expect(aboutPage.match(/rel="noreferrer"/g)?.length ?? 0).toBeGreaterThanOrEqual(
			ruleSourceUrls.length
		);

		const forbidden = ['/tmp/' + 'opencode', '/home/' + 'debian', 'sentinel-' + 'dev', '192.168.' + '20.99'];
		const scanned: Array<[string, string]> = [
			['AppFooter.svelte', appFooter],
			['about/+page.svelte', aboutPage],
			['+layout.svelte', layout],
			['login/+page.svelte', loginPage],
			['docs/THIRD_PARTY.md', readRepoFile('docs/THIRD_PARTY.md')],
			['deploy/rules/LICENSES.md', readRepoFile('deploy/rules/LICENSES.md')],
			['docs/USER.md', readRepoFile('docs/USER.md')],
			['web/README.md', readRepoFile('web/README.md')]
		];
		for (const [label, content] of scanned) {
			for (const token of forbidden) {
				expect(content, `${label} should not contain ${token}`).not.toContain(token);
			}
		}
	});
});

describe('root layout about route', () => {
	it('renders the standalone anonymous /about frame with footer and login entry', () => {
		expect(layout).toContain('/about');
		expect(layout).toContain('AppFooter');
		expect(layout).toContain('跳到主要内容');
		expect(layout).toContain('main-content');
		expect(layout).toContain('登录');
		expect(layout).not.toContain('SENTINEL P3');
	});
});
