import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
	computeInfoHintPosition,
	INFO_HINT_GAP,
	INFO_HINT_MARGIN,
	INFO_HINT_MAX_WIDTH,
	infoHintWidth,
	type InfoHintRect
} from './infohint-position';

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

function uniqueMarkerCount(text: string, marker: string): number {
	return text.split(marker).length - 1;
}

const componentPath = 'src/lib/components/InfoHint.svelte';
const source = readWebFile(componentPath);
for (const marker of [
	'data-info-hint-root',
	'data-info-hint-trigger',
	'data-info-hint-tooltip'
]) {
	if (uniqueMarkerCount(source, marker) !== 1) {
		throw new Error(`InfoHint should contain exactly one ${marker} marker`);
	}
}
const triggerMatch = source.match(
	/<button\b(?=[^>]*\bdata-info-hint-trigger\b)[\s\S]*?<\/button>/
);
if (!triggerMatch) throw new Error('InfoHint should render an anchored trigger button');
const trigger = triggerMatch[0];
const tooltipTagMatch = source.match(
	/<div\b(?=[^>]*\bdata-info-hint-tooltip\b)[^>]*>/
);
if (!tooltipTagMatch) throw new Error('InfoHint should render an anchored tooltip element');
const tooltipTag = tooltipTagMatch[0];

function makeRect(top: number, left: number, width = 24, height = 24): InfoHintRect {
	return {
		top,
		left,
		right: left + width,
		bottom: top + height,
		width,
		height
	};
}

describe('InfoHint trigger contract', () => {
	it('renders an accessible button trigger with inline svg and a 24px hit area', () => {
		expect(trigger).toContain('type="button"');
		expect(trigger).toContain('data-info-hint-trigger');
		expect(trigger).toContain('bind:this={triggerEl}');
		expect(trigger).toContain('aria-label={ariaLabel}');
		expect(trigger).toContain('aria-expanded={open}');
		expect(trigger).toContain('aria-controls={open ? resolvedId : undefined}');
		expect(trigger).toContain('aria-describedby={describedBy}');
		expect(trigger).toContain('title={title}');
		expect(trigger).toContain('<svg');
		expect(trigger).toContain('aria-hidden="true"');
		expect(trigger).toContain('focusable="false"');
		expect(trigger).toContain('class="h-3.5 w-3.5 shrink-0"');
		expect(trigger).not.toContain('<img');
		expect(source).toContain('inline-flex h-6 w-6 shrink-0');
		expect(source).toContain('motion-reduce:transition-none');
	});

	it('builds the accessible name from label with a fallback and no native title default', () => {
		expect(source).toContain('label?.trim() ? `查看「${label.trim()}」说明` : \'查看说明\'');
		expect(source).toContain("title?: string;");
		expect(source).toContain('\n\t\ttitle\n\t}: Props = $props();');
		expect(source).not.toMatch(/\btitle\s*=\s*['"]/);
	});

	it('omits DOM when text is empty or missing and uses a hydration-safe id', () => {
		expect(source).toContain('{#if hasContent}');
		expect(source).toContain("typeof text === 'string' ? text.trim().length > 0 : text != null");
		expect(source).toContain('$props.id()');
		expect(source).toContain('id?.trim() ? id : `info-hint-${generatedId}`');
		expect(source).not.toMatch(/<label\b/);
		expect(source).not.toContain('</label>');
	});

	it('keeps the trigger adjacent to labels via a span wrapper with class forwarding', () => {
		expect(source).toContain(
			'<span\n\t\tbind:this={rootEl}\n\t\tclass="relative inline-flex items-center align-middle {className}"\n\t\tdata-info-hint-root\n\t>'
		);
		expect(source).toContain('class?: string;');
		expect(source).toContain('class: className');
	});

	it('keeps a permanent sr-only description for string content and anchors snippet aria-describedby to the open tooltip', () => {
		expect(source).toContain('let describedBy = $derived(');
		expect(source).toContain('? `${resolvedId}-desc`');
		expect(source).toContain(': open');
		expect(source).toContain('? resolvedId');
		expect(source).toContain('{#if typeof text === \'string\'}');
		expect(source).toContain(
			'<span id={`${resolvedId}-desc`} class="sr-only">{text}</span>'
		);
	});

	it('wires hover, focus, blur and click-toggle handlers', () => {
		expect(trigger).toContain('onpointerenter={handlePointerEnter}');
		expect(trigger).toContain('onpointerleave={handlePointerLeave}');
		expect(trigger).toContain('onfocus={handleFocus}');
		expect(trigger).toContain('onblur={handleBlur}');
		expect(trigger).toContain('onclick={handleClick}');
		expect(source).toContain('if (!pinned) showHint();');
		expect(source).toContain('if (!pinned) closeHint(false);');
		expect(source).toContain('if (restoringFocus) return;');
		expect(source).toContain('rootEl?.contains(next)');
		expect(source).not.toContain('if (pinned) return;');
		expect(source).toContain('pinned = true;');
		expect(source).toContain('if (pinned) {');
	});
});

describe('InfoHint tooltip contract', () => {
	it('renders a fixed, square, shadowless tooltip portalled to body above overlays', () => {
		expect(tooltipTag).toContain('use:portal');
		expect(tooltipTag).toContain('bind:this={tooltipEl}');
		expect(tooltipTag).toContain('id={resolvedId}');
		expect(tooltipTag).toContain('role="tooltip"');
		expect(tooltipTag).toContain('class={tooltipClass}');
		expect(tooltipTag).toContain('data-info-hint-tooltip');
		expect(tooltipTag).toContain('data-placement={position?.placement ?? placement}');
		expect(tooltipTag).toContain('style="top: {position?.top ?? 0}px; left: {position?.left ?? 0}px"');
		expect(tooltipTag).not.toMatch(/style="[^"]*width/);
		expect(source).toContain('function portal(node: HTMLElement)');
		expect(source).toContain('document.body.appendChild(node)');
		expect(source).toContain('node.remove()');
		expect(source).toMatch(/<\/span>\s*\{#if open\}\s*<div\s+use:portal/);

		for (const token of [
			'pointer-events-none',
			'fixed',
			'z-[60]',
			'w-[min(18rem,calc(100vw-16px))]',
			'border',
			'px-2.5',
			'py-1.5',
			'text-[12px]',
			'leading-snug',
			'break-words',
			'print:hidden'
		]) {
			expect(source, `missing tooltip token ${token}`).toContain(token);
		}
		expect(source).not.toContain('text-[11.5px]');
		expect(source).not.toMatch(/rounded|shadow|glow/i);
	});

	it('supports both default and topbar token sets', () => {
		expect(source).toContain('border-line-strong bg-surface text-ink');
		expect(source).toContain(
			'text-ink-3 hover:text-ink focus-visible:text-ink focus-visible:outline-primary'
		);
		expect(source).toContain('border-topbar-field-line bg-topbar-field text-topbar-ink');
		expect(source).toContain(
			'text-topbar-muted hover:text-topbar-ink focus-visible:text-topbar-ink focus-visible:outline-topbar-accent'
		);
		expect(source).toContain("variant = 'default'");
		expect(source).toContain("placement = 'bottom'");
		expect(source).toContain("variant?: 'default' | 'topbar';");
		expect(source).toContain('placement?: InfoHintPlacement;');
	});

	it('renders string and snippet content', () => {
		expect(source).toContain("import type { Snippet } from 'svelte';");
		expect(source).toContain('text: string | Snippet;');
		expect(source).toContain("{#if typeof text === 'string'}");
		expect(source).toContain('{@render text()}');
	});
});

describe('InfoHint interaction and lifecycle contract', () => {
	it('only claims Escape when focus is inside the hint and still collapses handled events', () => {
		expect(source).toContain("event.key !== 'Escape'");
		expect(source).toContain('event.isComposing');
		expect(source).toContain('if (event.defaultPrevented) {');
		expect(source).toContain('closeHint(false);');
		expect(source).toContain('focusOnTrigger');
		expect(source).toContain('focusInRoot');
		expect(source).toContain('rootEl?.contains(active)');
		expect(source).toContain('event.preventDefault()');
		expect(source).toContain('event.stopPropagation()');
		expect(source).toContain('event.stopImmediatePropagation()');
		expect(source).toContain('closeHint(true)');
		expect(source).toContain('closeHint(false)');
		expect(source).toContain('triggerEl.focus({ preventScroll: true })');
		expect(source).toContain("window.addEventListener('keydown', handleWindowKeydown, true)");
		expect(source).toContain("window.removeEventListener('keydown', handleWindowKeydown, true)");
		expect(source).toMatch(
			/\$effect\(\(\) => \{\s*if \(!open\) return;[\s\S]*?window\.addEventListener\('keydown', handleWindowKeydown, true\)/
		);
	});

	it('closes on outside pointerdown, scroll and resize with passive capture cleanup', () => {
		expect(source).toContain('handleDocumentPointerDown');
		expect(source).toContain("document.addEventListener('pointerdown', handleDocumentPointerDown, true)");
		expect(source).toContain(
			"document.removeEventListener('pointerdown', handleDocumentPointerDown, true)"
		);
		expect(source).toContain('triggerEl?.contains(target)');
		expect(source).toContain('rootEl?.contains(target)');
		expect(source).toContain('tooltipEl?.contains(target)');
		expect(source).toContain(
			"window.addEventListener('scroll', handleDismiss, { capture: true, passive: true })"
		);
		expect(source).toContain("window.removeEventListener('scroll', handleDismiss, true)");
		expect(source).toContain("window.addEventListener('resize', handleDismiss)");
		expect(source).toContain("window.removeEventListener('resize', handleDismiss)");
		expect(source).toContain('return () => {');
	});

	it('ignores scroll events fired right after opening to reveal the trigger', () => {
		expect(source).toContain('const SCROLL_DISMISS_GUARD_MS = 100;');
		expect(source).toContain('openedAt = performance.now();');
		expect(source).toContain("event?.type === 'scroll'");
		expect(source).toContain(
			'performance.now() - openedAt < SCROLL_DISMISS_GUARD_MS'
		);
	});

	it('closes and clears listeners when dynamic text becomes empty', () => {
		expect(source).toContain('if (!hasContent && open) closeHint(false);');
	});

	it('keeps only one InfoHint open through a window CustomEvent', () => {
		expect(source).toContain("const INFO_HINT_OPEN_EVENT = 'sentinel:infohint-open';");
		expect(source).toContain('new CustomEvent');
		expect(source).toContain('window.dispatchEvent(');
		expect(source).toContain("window.addEventListener(INFO_HINT_OPEN_EVENT, handleOtherOpen)");
		expect(source).toContain("window.removeEventListener(INFO_HINT_OPEN_EVENT, handleOtherOpen)");
		expect(source).toContain('if (!detail?.id || detail.id === resolvedId) return;');
	});

	it('measures with getBoundingClientRect, tracks content and cleans up without unmount state writes', () => {
		expect(source).toContain('$effect(() =>');
		expect(source).toContain('getBoundingClientRect()');
		expect(source).toContain('document.documentElement');
		expect(source).toContain('root.clientWidth');
		expect(source).toContain('root.clientHeight');
		expect(source).toContain('computeInfoHintPosition(');
		expect(source).toContain('tooltipRect.width');
		expect(source).toContain('tooltipRect.height');
		expect(source).toContain('const content = text;');
		const openEventEffect = source.match(
			/\$effect\(\(\) => \{\s*window\.addEventListener\(INFO_HINT_OPEN_EVENT[\s\S]*?\n\t\}\);/
		);
		expect(openEventEffect?.[0]).toBeTruthy();
		expect(openEventEffect?.[0]).not.toContain('open = false');
		expect(openEventEffect?.[0]).not.toContain('pinned = false');
	});
});

describe('infoHint position calculation', () => {
	it('places the tooltip below the trigger when it fits', () => {
		const result = computeInfoHintPosition(
			makeRect(300, 500),
			{ width: 288, height: 60 },
			{ width: 1024, height: 768 },
			'bottom'
		);
		expect(result).toEqual({
			top: 300 + 24 + INFO_HINT_GAP,
			left: 500 + 12 - 144,
			width: INFO_HINT_MAX_WIDTH,
			placement: 'bottom',
			flipped: false
		});
	});

	it('flips from bottom to top when space below is insufficient', () => {
		const result = computeInfoHintPosition(
			makeRect(700, 500),
			{ width: 288, height: 60 },
			{ width: 1024, height: 768 },
			'bottom'
		);
		expect(result.placement).toBe('top');
		expect(result.flipped).toBe(true);
		expect(result.top).toBe(700 - INFO_HINT_GAP - 60);
	});

	it('flips from top to bottom when space above is insufficient', () => {
		const result = computeInfoHintPosition(
			makeRect(10, 500),
			{ width: 288, height: 60 },
			{ width: 1024, height: 768 },
			'top'
		);
		expect(result.placement).toBe('bottom');
		expect(result.flipped).toBe(true);
		expect(result.top).toBe(10 + 24 + INFO_HINT_GAP);
	});

	it('keeps the preferred top placement when it fits', () => {
		const result = computeInfoHintPosition(
			makeRect(300, 500),
			{ width: 288, height: 60 },
			{ width: 1024, height: 768 },
			'top'
		);
		expect(result.placement).toBe('top');
		expect(result.flipped).toBe(false);
		expect(result.top).toBe(300 - INFO_HINT_GAP - 60);
	});

	it('clamps horizontally within the 8px viewport margins', () => {
		const left = computeInfoHintPosition(
			makeRect(300, 0),
			{ width: 288, height: 60 },
			{ width: 1024, height: 768 },
			'bottom'
		);
		expect(left.left).toBe(INFO_HINT_MARGIN);

		const right = computeInfoHintPosition(
			makeRect(300, 1000),
			{ width: 288, height: 60 },
			{ width: 1024, height: 768 },
			'bottom'
		);
		expect(right.left).toBe(1024 - INFO_HINT_MAX_WIDTH - INFO_HINT_MARGIN);
		expect(right.left + right.width).toBe(1024 - INFO_HINT_MARGIN);
	});

	it('clamps with the measured width when the root font size widens the tooltip', () => {
		const result = computeInfoHintPosition(
			makeRect(300, 1000),
			{ width: 360, height: 72 },
			{ width: 1024, height: 768 },
			'bottom'
		);
		expect(result.width).toBe(360);
		expect(result.left).toBe(1024 - 360 - INFO_HINT_MARGIN);
		expect(result.left + result.width).toBe(1024 - INFO_HINT_MARGIN);
	});

	it('falls back to the CSS width constraint before the tooltip is measured', () => {
		const result = computeInfoHintPosition(
			makeRect(300, 1000),
			{ width: 0, height: 0 },
			{ width: 1024, height: 768 },
			'bottom'
		);
		expect(result.width).toBe(INFO_HINT_MAX_WIDTH);
		expect(result.left).toBe(1024 - INFO_HINT_MAX_WIDTH - INFO_HINT_MARGIN);
	});

	it('clamps vertically inside the viewport when the tooltip is tall', () => {
		const result = computeInfoHintPosition(
			makeRect(10, 100),
			{ width: 288, height: 280 },
			{ width: 1024, height: 300 },
			'bottom'
		);
		expect(result.placement).toBe('bottom');
		expect(result.top).toBe(300 - 280 - INFO_HINT_MARGIN);
		expect(result.top + 280).toBe(300 - INFO_HINT_MARGIN);
	});

	it('shrinks the width to keep 8px margins on narrow viewports', () => {
		expect(infoHintWidth(1024)).toBe(INFO_HINT_MAX_WIDTH);
		expect(infoHintWidth(320)).toBe(INFO_HINT_MAX_WIDTH);
		expect(infoHintWidth(240)).toBe(224);

		const result = computeInfoHintPosition(
			makeRect(100, 100),
			{ width: 224, height: 60 },
			{ width: 240, height: 400 },
			'bottom'
		);
		expect(result.width).toBe(224);
		expect(result.left).toBe(INFO_HINT_MARGIN);
		expect(result.left + result.width).toBe(240 - INFO_HINT_MARGIN);
	});
});
