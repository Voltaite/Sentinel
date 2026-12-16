const numberFormatter = new Intl.NumberFormat('en-US');

/**
 * Format an integer with thousands separators for table and stat display.
 */
export function formatNumber(value: number): string {
	return numberFormatter.format(value);
}

/**
 * Format an ISO-8601 timestamp as `YYYY-MM-DD HH:MM:SS UTC`.
 * Returns an em dash when the input is empty or cannot be parsed.
 */
export function formatTimestamp(iso: string): string {
	if (!iso) return '—';
	const date = new Date(iso);
	if (Number.isNaN(date.getTime())) {
		return '—';
	}
	return date
		.toISOString()
		.replace('T', ' ')
		.replace(/\.\d+Z$/, ' UTC');
}
