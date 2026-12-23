import {
	FALLBACK_SIGNATURE_LABEL,
	eventTypeLabel,
	signatureLabel,
	sanitizeSignatureText
} from '../alerts/format';
import { formatShanghaiTimeParts, type ShanghaiTimeParts } from '../utils/format';

/** Beijing wall-clock parts via Intl (`Asia/Shanghai`), independent of host TZ. */
function beijingParts(value: Date | number | string | null | undefined): ShanghaiTimeParts | null {
	if (value === null || value === undefined) return null;
	if (typeof value === 'number' && !Number.isFinite(value)) return null;
	return formatShanghaiTimeParts(value);
}

/** `HH:mm:ss` in Beijing time; `--` for invalid input. */
export function formatBeijingClock(d: Date | number): string {
	const parts = beijingParts(d);
	if (!parts) return '--';
	return `${parts.hour}:${parts.minute}:${parts.second}`;
}

/** `YYYY-MM-DD` in Beijing time; `--` for invalid input. */
export function formatBeijingDate(d: Date | number): string {
	const parts = beijingParts(d);
	if (!parts) return '--';
	return `${parts.year}-${parts.month}-${parts.day}`;
}

/** `MM-DD HH:mm:ss` in Beijing time; `--` for invalid input. */
export function formatBeijingDateTime(ts: string | number): string {
	const parts = beijingParts(ts);
	if (!parts) return '--';
	return `${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
}

/** `HH:mm:ss` in Beijing time; `--` for invalid input. */
export function formatBeijingShortTime(ts: string | number): string {
	const parts = beijingParts(ts);
	if (!parts) return '--';
	return `${parts.hour}:${parts.minute}:${parts.second}`;
}

export const SCREEN_SEVERITY_LABELS: Readonly<Record<number, string>> = {
	1: '高危',
	2: '中危',
	3: '低危',
	4: '信息'
};

/** Severity copy matching the overview pages: 1=高危 … 4=信息; others 未知. */
export function severityText(severity: number): string {
	if (typeof severity !== 'number' || !Number.isInteger(severity)) return '未知';
	return Object.hasOwn(SCREEN_SEVERITY_LABELS, severity)
		? SCREEN_SEVERITY_LABELS[severity]
		: '未知';
}

export interface ScreenSignatureSource {
	signature?: string | null;
	signatureZh?: string | null;
}

/**
 * Customer-facing signature for the screen: prefer the Chinese label, otherwise
 * the debranded original; upstream brand names never reach the output.
 */
export function screenSignatureText(alert: ScreenSignatureSource): string {
	const zh = (alert.signatureZh ?? '').trim();
	if (zh) {
		return signatureLabel(zh, '') || FALLBACK_SIGNATURE_LABEL;
	}
	const raw = alert.signature ?? '';
	return signatureLabel(raw, '') || FALLBACK_SIGNATURE_LABEL;
}

export interface ScreenTypeLabelSource {
	categoryZh?: string | null;
	signature?: string | null;
	signatureZh?: string | null;
	eventType?: string | null;
}

/**
 * Type-distribution label priority: `category_zh`, then the debranded
 * signature, then the localized `event_type` (or `未分类` when all are blank).
 */
export function screenTypeLabel(alert: ScreenTypeLabelSource): string {
	const category = (alert.categoryZh ?? '').trim();
	if (category) return sanitizeSignatureText(category);
	const rawSignature = (alert.signature ?? '').trim();
	const rawSignatureZh = (alert.signatureZh ?? '').trim();
	if (rawSignature || rawSignatureZh) return screenSignatureText(alert);
	const eventType = (alert.eventType ?? '').trim();
	return eventTypeLabel(eventType);
}
