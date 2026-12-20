/** WCAG 2.x relative luminance / contrast helpers used by token and palette tests. */

export interface Rgb {
	r: number;
	g: number;
	b: number;
}

/** Parse `#rgb` or `#rrggbb`; returns null for non-hex values such as `rgba(...)`. */
export function parseHexColor(value: string | null | undefined): Rgb | null {
	if (!value) return null;
	const hex = value.trim().replace(/^#/, '');
	const expanded =
		hex.length === 3
			? hex
					.split('')
					.map((char) => char + char)
					.join('')
			: hex;
	if (!/^[0-9a-fA-F]{6}$/.test(expanded)) return null;
	return {
		r: parseInt(expanded.slice(0, 2), 16),
		g: parseInt(expanded.slice(2, 4), 16),
		b: parseInt(expanded.slice(4, 6), 16)
	};
}

export function relativeLuminance(value: string): number {
	const rgb = parseHexColor(value);
	if (!rgb) throw new Error(`Not a hex color: ${value}`);
	const [r, g, b] = [rgb.r, rgb.g, rgb.b].map((channel) => {
		const normalized = channel / 255;
		return normalized <= 0.03928
			? normalized / 12.92
			: Math.pow((normalized + 0.055) / 1.055, 2.4);
	});
	return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** WCAG contrast ratio between two hex colors (1..21). */
export function contrastRatio(foreground: string, background: string): number {
	const first = relativeLuminance(foreground);
	const second = relativeLuminance(background);
	const lighter = Math.max(first, second);
	const darker = Math.min(first, second);
	return (lighter + 0.05) / (darker + 0.05);
}
