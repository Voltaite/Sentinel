/**
 * Next index for horizontal WAI-ARIA tablist keyboard navigation.
 * Returns `null` for keys the tablist does not handle.
 */
export function nextTabIndex(current: number, count: number, key: string): number | null {
	if (count <= 0 || current < 0 || current >= count) return null;
	switch (key) {
		case 'ArrowLeft':
			return (current - 1 + count) % count;
		case 'ArrowRight':
			return (current + 1) % count;
		case 'Home':
			return 0;
		case 'End':
			return count - 1;
		default:
			return null;
	}
}
