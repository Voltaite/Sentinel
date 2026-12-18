const numberFormatter = new Intl.NumberFormat('en-US');

/** Display timezone for every user-facing timestamp: China Standard Time (UTC+8). */
export const SHANGHAI_TIME_ZONE = 'Asia/Shanghai';

/**
 * `Asia/Shanghai` is fixed at UTC+8 for all present/future timestamps (China
 * has observed no DST since 1991), so parsing naive input can subtract this
 * offset without depending on the host timezone.
 */
const SHANGHAI_OFFSET_MS = 8 * 60 * 60 * 1000;

const shanghaiFormatter = new Intl.DateTimeFormat('en-US', {
	timeZone: SHANGHAI_TIME_ZONE,
	year: 'numeric',
	month: '2-digit',
	day: '2-digit',
	hour: '2-digit',
	minute: '2-digit',
	second: '2-digit',
	hourCycle: 'h23'
});

/** Wall-clock components in Asia/Shanghai, each already zero-padded. */
export interface ShanghaiTimeParts {
	year: string;
	month: string;
	day: string;
	hour: string;
	minute: string;
	second: string;
}

/** ISO-8601 instant with an explicit UTC/Local offset (`Z`, `z` or `±HH:MM`). */
const ISO_INSTANT_WITH_TZ_RE =
	/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})$/;

function toDate(instant: string | number | Date | null | undefined): Date | null {
	if (instant === null || instant === undefined) return null;
	if (typeof instant === 'string') {
		const text = instant.trim();
		// Naive strings are rejected outright: Date would interpret them in the
		// host timezone, making output depend on TZ. Require an explicit offset.
		if (!text || !ISO_INSTANT_WITH_TZ_RE.test(text)) return null;
		const date = new Date(text);
		return Number.isNaN(date.getTime()) ? null : date;
	}
	const date = instant instanceof Date ? new Date(instant.getTime()) : new Date(instant);
	return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Format an integer with thousands separators for table and stat display.
 */
export function formatNumber(value: number): string {
	return numberFormatter.format(value);
}

/**
 * Break an instant into Asia/Shanghai wall-clock parts. Returns null for
 * empty/unparseable input. Independent of the host/browser timezone.
 */
export function formatShanghaiTimeParts(
	instant: string | number | Date | null | undefined
): ShanghaiTimeParts | null {
	const date = toDate(instant);
	if (!date) return null;
	const values: Record<string, string> = {};
	for (const part of shanghaiFormatter.formatToParts(date)) {
		if (part.type !== 'literal') values[part.type] = part.value;
	}
	const { year, month, day, minute, second } = values;
	const rawHour = values.hour;
	if (!year || !month || !day || !rawHour || !minute || !second) return null;
	return {
		year,
		month,
		day,
		hour: rawHour,
		minute,
		second
	};
}

/**
 * Format an instant as `YYYY-MM-DD HH:mm:ss` in Asia/Shanghai (UTC+8).
 * Returns an em dash when the input is empty or cannot be parsed.
 */
export function formatShanghai(
	instant: string | number | Date | null | undefined
): string {
	const parts = formatShanghaiTimeParts(instant);
	if (!parts) return '—';
	return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
}

/**
 * Format an ISO-8601 timestamp as `YYYY-MM-DD HH:mm:ss` in Beijing time
 * (Asia/Shanghai, UTC+8), with no timezone suffix. Returns an em dash when
 * the input is empty or cannot be parsed.
 */
export function formatTimestamp(iso: string): string {
	return formatShanghai(iso);
}

/**
 * Format an instant as the naive `YYYY-MM-DDTHH:mm:ss` value expected by
 * `<input type="datetime-local" step="1">`, interpreted in Beijing time.
 * Returns '' for empty/unparseable input.
 */
export function formatShanghaiDateTimeLocal(
	instant: string | number | Date | null | undefined
): string {
	const parts = formatShanghaiTimeParts(instant);
	if (!parts) return '';
	return `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}:${parts.second}`;
}

const DATETIME_LOCAL_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/;

function daysInMonth(year: number, month: number): number {
	if (month === 2) {
		const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
		return leap ? 29 : 28;
	}
	return [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
}

/**
 * Parse a naive `YYYY-MM-DDTHH:mm[:ss]` datetime-local value as Asia/Shanghai
 * wall time. Strictly validates calendar fields (rejects e.g. Feb 30); returns
 * null for malformed or invalid dates.
 */
export function parseShanghaiDateTimeLocal(value: string): Date | null {
	const match = DATETIME_LOCAL_RE.exec(value.trim());
	if (!match) return null;
	const year = Number(match[1]);
	const month = Number(match[2]);
	const day = Number(match[3]);
	const hour = Number(match[4]);
	const minute = Number(match[5]);
	const second = match[6] ? Number(match[6]) : 0;
	if (month < 1 || month > 12) return null;
	if (day < 1 || day > daysInMonth(year, month)) return null;
	if (hour > 23 || minute > 59 || second > 59) return null;
	const base = new Date(0);
	base.setUTCFullYear(year, month - 1, day);
	base.setUTCHours(hour, minute, second, 0);
	const date = new Date(base.getTime() - SHANGHAI_OFFSET_MS);
	return Number.isNaN(date.getTime()) ? null : date;
}
