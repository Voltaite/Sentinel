import { COUNTRY_GEO, type CountryGeo } from './countries';

export { COUNTRY_GEO };
export type { CountryGeo };

/**
 * Look up a country by ISO 3166-1 alpha-2 code. Trims and uppercases input;
 * blank, unknown and placeholder values such as `-99` or `ZZ` return undefined.
 */
export function countryGeo(code: string | null | undefined): CountryGeo | undefined {
	const normalized = (code ?? '').trim().toUpperCase();
	if (!normalized) return undefined;
	return Object.hasOwn(COUNTRY_GEO, normalized) ? COUNTRY_GEO[normalized] : undefined;
}

/**
 * Chinese display name for a country code. Unknown codes are returned as the
 * normalized code itself; blank input returns `未知`.
 */
export function countryNameZh(code: string | null | undefined): string {
	const normalized = (code ?? '').trim().toUpperCase();
	if (!normalized) return '未知';
	const geo = countryGeo(normalized);
	return geo ? geo.nameZh : normalized;
}
