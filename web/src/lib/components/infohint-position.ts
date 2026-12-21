export type InfoHintPlacement = 'top' | 'bottom';

export interface InfoHintRect {
	top: number;
	left: number;
	right: number;
	bottom: number;
	width: number;
	height: number;
}

export interface InfoHintSize {
	width: number;
	height: number;
}

export interface InfoHintViewport {
	width: number;
	height: number;
}

export interface InfoHintPosition {
	top: number;
	left: number;
	width: number;
	placement: InfoHintPlacement;
	flipped: boolean;
}

/** Minimum distance kept between the tooltip and the viewport edges. */
export const INFO_HINT_MARGIN = 8;
/** Distance between the trigger and the tooltip. */
export const INFO_HINT_GAP = 6;
/** 18rem at the default 16px root font size. */
export const INFO_HINT_MAX_WIDTH = 288;

function clamp(value: number, min: number, max: number): number {
	return Math.min(Math.max(value, min), Math.max(min, max));
}

/** Matches the `w-[min(18rem,calc(100vw-16px))]` constraint on the tooltip. */
export function infoHintWidth(viewportWidth: number): number {
	return Math.min(INFO_HINT_MAX_WIDTH, Math.max(0, viewportWidth - INFO_HINT_MARGIN * 2));
}

export function computeInfoHintPosition(
	trigger: InfoHintRect,
	tooltip: InfoHintSize,
	viewport: InfoHintViewport,
	preferred: InfoHintPlacement
): InfoHintPosition {
	// The tooltip uses a rem-based CSS width, so at non-16px root font sizes it
	// can be wider than INFO_HINT_MAX_WIDTH. Clamp against the measured width
	// whenever the caller supplies one, and only fall back to the CSS formula
	// before the measurement exists.
	const width =
		Number.isFinite(tooltip.width) && tooltip.width > 0
			? tooltip.width
			: infoHintWidth(viewport.width);
	const height = Math.max(0, tooltip.height);

	const spaceBelow = viewport.height - trigger.bottom - INFO_HINT_GAP - INFO_HINT_MARGIN;
	const spaceAbove = trigger.top - INFO_HINT_GAP - INFO_HINT_MARGIN;
	let placement = preferred;
	if (preferred === 'bottom') {
		if (height > spaceBelow && spaceAbove > spaceBelow) placement = 'top';
	} else if (height > spaceAbove && spaceBelow > spaceAbove) {
		placement = 'bottom';
	}

	const rawTop =
		placement === 'bottom'
			? trigger.bottom + INFO_HINT_GAP
			: trigger.top - INFO_HINT_GAP - height;
	const maxTop = Math.max(INFO_HINT_MARGIN, viewport.height - height - INFO_HINT_MARGIN);
	const top = clamp(rawTop, INFO_HINT_MARGIN, maxTop);

	const maxLeft = Math.max(INFO_HINT_MARGIN, viewport.width - width - INFO_HINT_MARGIN);
	const centered = trigger.left + trigger.width / 2 - width / 2;
	const left = clamp(centered, INFO_HINT_MARGIN, maxLeft);

	return { top, left, width, placement, flipped: placement !== preferred };
}
