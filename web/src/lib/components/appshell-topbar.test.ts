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

function parseClassTokens(tag: string, label: string): Set<string> {
	const classMatch = tag.match(/\bclass="([^"]*)"/);
	if (!classMatch) throw new Error(`Missing class attribute: ${label}`);
	return new Set(classMatch[1].split(/\s+/).filter(Boolean));
}

function expectClassTokens(tokens: Set<string>, expected: string[], label: string): void {
	for (const token of expected) {
		expect(tokens.has(token), `${label} should include class token "${token}"`).toBe(true);
	}
}

function elementSlice(source: string, startMarker: string, closeTag: string): string {
	const index = source.indexOf(startMarker);
	if (index < 0) throw new Error(`Missing marker: ${startMarker}`);
	const start = source.lastIndexOf('<', index);
	const end = source.indexOf(closeTag, index);
	if (start < 0 || end < 0) throw new Error(`Unable to slice element around: ${startMarker}`);
	return source.slice(start, end + closeTag.length);
}

const appShellPath = 'src/lib/components/AppShell.svelte';
const themeTogglePath = 'src/lib/components/ThemeToggle.svelte';
const saveButtonPath = 'src/lib/components/save/SaveButton.svelte';
const savePanelPath = 'src/lib/components/save/SavePanel.svelte';
const appShell = readWebFile(appShellPath);
const themeToggle = readWebFile(themeTogglePath);
const saveButton = readWebFile(saveButtonPath);
const savePanel = readWebFile(savePanelPath);

describe('AppShell topbar layout contract', () => {
	it('renders a single sticky tokenized header with one main nav', () => {
		const headerMatch = appShell.match(/<header\b[^>]*>/);
		expect(headerMatch, 'AppShell should have a <header>').not.toBeNull();
		const headerTokens = parseClassTokens(headerMatch![0], 'AppShell header');
		expectClassTokens(
			headerTokens,
			['sticky', 'top-0', 'z-30', 'border-b', 'border-topbar-line', 'bg-topbar'],
			'AppShell header'
		);
		expect(headerMatch![0]).toContain('bind:clientHeight={headerHeight}');

		const navCount = appShell.match(/<nav\b/g)?.length ?? 0;
		expect(navCount, 'AppShell should render exactly one <nav>').toBe(1);
		const navMatch = appShell.match(/<nav\b[^>]*>/);
		expect(navMatch, 'AppShell should have a <nav>').not.toBeNull();
		expect(navMatch![0]).toContain('aria-label="主导航"');
		const navTokens = parseClassTokens(navMatch![0], 'AppShell nav');
		expectClassTokens(
			navTokens,
			['flex', 'h-14', 'min-w-0', 'flex-1', 'items-stretch', 'overflow-x-auto'],
			'AppShell nav'
		);
		expect(navTokens.has('border-t'), 'nav should not be a separate bordered row').toBe(false);
		expect(appShell).not.toContain('border-t border-topbar-line');
	});

	it('keeps the brand, nav and right-side controls in one non-wrapping row', () => {
		const headerEnd = appShell.indexOf('>', appShell.indexOf('<header')) + 1;
		const rowMatch = appShell.slice(headerEnd).match(/^\s*<div\b[^>]*>/);
		expect(rowMatch, 'AppShell header should start with a row container').not.toBeNull();
		const rowTokens = parseClassTokens(rowMatch![0], 'AppShell header row');
		expectClassTokens(
			rowTokens,
			['flex', 'min-h-14', 'items-center', 'gap-1.5', 'px-2', 'sm:gap-3', 'sm:px-4'],
			'AppShell header row'
		);
		expect(rowTokens.has('flex-wrap')).toBe(false);

		const brandSlice = elementSlice(appShell, 'aria-label="SENTINEL 总览"', '</a>');
		expect(brandSlice).toContain('aria-label="SENTINEL 总览"');
		expect(brandSlice).toContain('shrink-0');
		expect(brandSlice).toContain('SENTINEL');
		expect(brandSlice).toContain('hidden shrink-0 items-center gap-2');
		expect(brandSlice).toContain('sm:flex');
		expect(brandSlice).toContain('hidden flex-col leading-tight md:flex');
		expect(brandSlice).toContain('hidden text-[11px] text-topbar-muted wide:block');

		const navLinkSlice = elementSlice(appShell, 'href={resolve(item.href)}', '</a>');
		expect(navLinkSlice).toContain('aria-current={active ? \'page\' : undefined}');
		expect(navLinkSlice).toContain('flex shrink-0 items-center gap-1.5 border-b-2');
		expect(navLinkSlice).not.toContain('h-14');
		expect(navLinkSlice).toContain('hidden h-4 w-4 shrink-0 wide:block');
		expect(appShell).toContain('{#each navItems as item (item.href)}');
		expect(appShell).toContain('isNavActive(page.url.pathname, item.href)');

		const triggerIndex = appShell.indexOf('bind:this={searchTrigger}');
		const themeIndex = appShell.indexOf('<ThemeToggle variant="topbar" />');
		const saveIndex = appShell.indexOf('<SaveButton />');
		const sessionIndex = appShell.indexOf('{#if $sessionStore.user}');
		expect(triggerIndex).toBeGreaterThan(-1);
		expect(themeIndex).toBeGreaterThan(triggerIndex);
		expect(saveIndex).toBeGreaterThan(themeIndex);
		expect(sessionIndex).toBeGreaterThan(saveIndex);

		const rightSlice = appShell.slice(appShell.lastIndexOf('<div class="flex shrink-0', triggerIndex));
		expect(rightSlice).toContain('flex shrink-0 items-center gap-1 sm:gap-2');
		expect(rightSlice).toContain('<SavePanel />');
		const logoutSlice = elementSlice(appShell, 'onclick={requestLogout}', '</button>');
		expect(parseClassTokens(logoutSlice, 'logout button')).toContain('px-2');

		const usernameSlice = elementSlice(appShell, '{$sessionStore.user.username}', '</span>');
		const usernameTokens = parseClassTokens(usernameSlice, 'username');
		expect(usernameTokens.has('max-w-24')).toBe(true);
		expect(usernameTokens.has('xl:max-w-32')).toBe(true);
		expect(usernameTokens.has('max-w-32')).toBe(false);
		const accountRoleSlice = elementSlice(
			appShell,
			'账号角色 {roleLabels[$sessionStore.user.role]}',
			'</span>'
		);
		const accountRoleTokens = parseClassTokens(accountRoleSlice, 'account role note');
		expect(accountRoleTokens.has('wide:inline')).toBe(true);
		expect(accountRoleTokens.has('md:inline')).toBe(false);
	});

	it('keeps the skip link, main target and dynamic scroll margin', () => {
		const skipSlice = elementSlice(appShell, 'href="#main-content"', '</a>');
		expect(skipSlice).toContain('跳到主要内容');
		for (const token of [
			'focus:bg-topbar-field',
			'focus:text-topbar-ink',
			'focus:border-topbar-field-line',
			'focus-visible:outline-topbar-accent'
		]) {
			expect(skipSlice).toContain(token);
		}
		expect(appShell).toContain('id="main-content"');
		expect(appShell).toContain('tabindex="-1"');
		expect(appShell).toContain('bind:clientHeight={headerHeight}');
		expect(appShell).toContain('scroll-margin-top: ${Math.ceil(headerHeight) + 16}px');
		expect(appShell).toContain('scroll-mt-20');
	});
});

describe('AppShell search overlay contract', () => {
	it('exposes a magnifier trigger button with aria state and controls', () => {
		const trigger = elementSlice(appShell, 'bind:this={searchTrigger}', '</button>');
		expect(trigger).toContain('type="button"');
		expect(trigger).toContain('aria-label="统一检索"');
		expect(trigger).toContain('title="统一检索"');
		expect(trigger).toContain('aria-expanded={searchOpen}');
		expect(trigger).toContain("aria-controls={searchOpen ? 'global-search-panel' : undefined}");
		const triggerTokens = parseClassTokens(trigger, 'search trigger');
		expectClassTokens(
			triggerTokens,
			[
				'bg-topbar-field',
				'text-topbar-ink',
				'hover:border-topbar-accent',
				'focus-visible:outline-topbar-accent'
			],
			'search trigger'
		);
		expect(trigger).toContain('border-topbar-field-line');
		expect(trigger).toContain('border-topbar-accent');
		expect(trigger).toContain('aria-hidden="true"');
		expect(trigger).toContain('focusable="false"');
	});

	it('renders the search panel only when open as an absolute overlay', () => {
		expect(appShell).toContain('{#if searchOpen}');
		const headerEnd = appShell.indexOf('</header>');
		const header = appShell.slice(0, headerEnd);
		const panelIndex = header.indexOf('bind:this={searchPanel}');
		const inputIndex = header.indexOf('id="global-search"');
		expect(panelIndex).toBeGreaterThan(-1);
		expect(inputIndex).toBeGreaterThan(panelIndex);
		const panelStart = header.lastIndexOf('<div', panelIndex);
		const panelTag = header.slice(panelStart, panelIndex);
		const panelTokens = parseClassTokens(panelTag, 'search panel');
		expectClassTokens(
			panelTokens,
			[
				'absolute',
				'inset-x-2',
				'top-full',
				'z-40',
				'mt-1',
				'border',
				'border-topbar-field-line',
				'bg-topbar'
			],
			'search panel'
		);
		expect(header).toContain('id="global-search-panel"');
		const formSlice = elementSlice(header, 'id="global-search-panel"', '>');
		expect(formSlice).toContain('role="search"');
		expect(formSlice).toContain('aria-label="统一检索"');
		expect(header).toContain('for="global-search"');
		expect(header).toContain('type="search"');
		expect(header).toContain("searching ? '跳转中…' : '检索'");
		expect(header).toContain('aria-label="关闭检索"');
		expect(header).toContain('title="关闭检索"');
	});

	it('reuses the existing submit contract and error alert handling', () => {
		expect(appShell).toContain('parseSearchQuery(searchInput)');
		expect(appShell).toContain('function handleSearchSubmit(event: SubmitEvent)');
		expect(appShell).toContain("resolve('/flows')");
		expect(appShell).toContain("resolve('/events')");
		expect(appShell).toContain("if (searchOpen) searchError = '页面跳转失败，请重试';");
		expect(appShell).not.toContain('{#if searchError && !searchOpen}');
		expect(appShell).toContain('role="alert"');
		expect(appShell).toContain('if (searchError) searchError = null;');
		expect(appShell).toContain("import { afterNavigate, goto } from '$app/navigation'");
		expect(appShell).toContain('afterNavigate(() => {');
		expect(appShell).toContain('if (searchOpen) closeSearch(false);');
		const closeSearchStart = appShell.indexOf('function closeSearch(');
		const closeSearchFn = appShell.slice(
			closeSearchStart,
			appShell.indexOf('\n\t}', closeSearchStart)
		);
		expect(closeSearchFn).toContain('searchOpen = false;');
		expect(closeSearchFn).toContain('searchError = null;');
		const toggleSearchStart = appShell.indexOf('async function toggleSearch(');
		const toggleSearchFn = appShell.slice(
			toggleSearchStart,
			appShell.indexOf('\n\t}', toggleSearchStart)
		);
		expect(toggleSearchFn).toContain('searchOpen = true;');
		expect(toggleSearchFn).toContain('searchError = null;');
	});

	it('handles open/close focus, Escape and outside pointerdown', () => {
		expect(appShell).toMatch(/import \{[^}]*\btick\b[^}]*\} from 'svelte'/);
		expect(appShell).toContain('await tick()');
		expect(appShell).toContain('searchInputEl?.focus()');
		expect(appShell).toContain('searchInputEl?.select()');
		expect(appShell).toContain('searchTrigger?.focus()');
		expect(appShell).toContain("event.key !== 'Escape'");
		expect(appShell).toContain('event.isComposing');
		expect(appShell).toContain('event.defaultPrevented');
		expect(appShell).toContain('const focusOnTrigger = active === searchTrigger;');
		expect(appShell).toContain('if (focusInsidePanel || focusOnTrigger)');
		expect(appShell).toContain('event.preventDefault()');
		expect(appShell).toContain('event.stopPropagation()');
		expect(appShell).toContain('closeSearch(false)');
		expect(appShell).toContain("document.addEventListener('pointerdown', handleSearchPointerDown, true)");
		expect(appShell).toContain("window.addEventListener('keydown', handleSearchKeydown, true)");
		expect(appShell).toContain(
			"document.removeEventListener('pointerdown', handleSearchPointerDown, true)"
		);
		expect(appShell).toContain("window.removeEventListener('keydown', handleSearchKeydown, true)");
		expect(appShell).toContain('searchPanel?.contains(target)');
		expect(appShell).toContain('searchTrigger?.contains(target)');
		expect(appShell).toContain('$effect(() =>');
		expect(appShell).toContain('closeSearch(true)');
	});
});

describe('AppShell save queue integration', () => {
	it('references SaveButton and SavePanel inside the header before the session block', () => {
		expect(appShell).toContain("import SaveButton from './save/SaveButton.svelte'");
		expect(appShell).toContain("import SavePanel from './save/SavePanel.svelte'");
		const headerStart = appShell.indexOf('<header');
		const headerEnd = appShell.indexOf('</header>');
		const saveButtonPos = appShell.indexOf('<SaveButton />', headerStart);
		const savePanelPos = appShell.indexOf('<SavePanel />', headerStart);
		const sessionPos = appShell.indexOf('{#if $sessionStore.user}', headerStart);
		expect(saveButtonPos).toBeGreaterThan(headerStart);
		expect(saveButtonPos).toBeLessThan(headerEnd);
		expect(savePanelPos).toBeGreaterThan(headerStart);
		expect(savePanelPos).toBeLessThan(headerEnd);
		expect(sessionPos).toBeGreaterThan(saveButtonPos);

		// The save controls stay inside the existing non-wrapping right-side group
		// so the search trigger and ThemeToggle keep sharing one parent.
		const rightGroupStart = appShell.lastIndexOf(
			'<div class="flex shrink-0 items-center gap-1 sm:gap-2">',
			saveButtonPos
		);
		expect(rightGroupStart).toBeGreaterThan(-1);
		expect(appShell.slice(rightGroupStart, sessionPos)).toContain('<ThemeToggle variant="topbar" />');
		expect(appShell.slice(rightGroupStart, sessionPos)).toContain('<SaveButton />');
		const rowStart = appShell.indexOf('<div class="flex min-h-14', headerStart);
		const rowOpenTag = appShell.slice(rowStart, appShell.indexOf('>', rowStart) + 1);
		expect(rowOpenTag).not.toContain('flex-wrap');
	});

	it('starts the pending runtime lifecycle and syncs the queue owner from the session', () => {
		expect(appShell).toContain("from '$lib/pending/queue.svelte'");
		expect(appShell).toContain('startPendingRuntime()');
		expect(appShell).toContain('onMount(() => {');
		expect(appShell).toContain('onDestroy(() => {');
		expect(appShell).toContain('stopPendingRuntime?.();');
		expect(appShell).toContain('setOwner(owner)');
		expect(appShell).toContain('pendingState.owner !== owner');
		expect(appShell).toContain('untrack(() => {');
		expect(appShell).toContain('if (!user || !user.username) return;');
		expect(appShell).not.toContain('setOwner(null)');
	});

	it('blocks logout while saving and only resets session state when actually logging out', () => {
		expect(appShell).toContain('function requestLogout()');
		expect(appShell).toContain("from '$lib/pending/queue.svelte'");
		expect(appShell).toContain('resetForLogout()');
		expect(appShell).not.toContain('clearAll');

		const requestStart = appShell.indexOf('function requestLogout()');
		const requestBody = appShell.slice(requestStart, appShell.indexOf('\n\t}', requestStart));
		expect(requestBody).toContain('if (saveBusy() || pendingState.restartCheckInFlight)');
		expect(requestBody.indexOf('logoutBusyOpen = true')).toBeGreaterThan(-1);
		expect(requestBody.indexOf('pendingCount() > 0')).toBeGreaterThan(-1);
		expect(requestBody.indexOf('logoutConfirmOpen = true')).toBeGreaterThan(-1);
		const busyBranch = requestBody.slice(
			requestBody.indexOf('if (saveBusy()'),
			requestBody.indexOf('if (pendingCount() > 0)')
		);
		expect(busyBranch).not.toContain('handleLogout');
		expect(busyBranch).not.toContain('resetForLogout');
		expect(busyBranch).toContain('logoutBusyOpen = true');
		const directBranch = requestBody.slice(requestBody.indexOf('resetForLogout()'));
		expect(directBranch).toContain('resetForLogout();');
		expect(directBranch).toContain('void handleLogout()');

		expect(appShell).toContain('data-testid="logout-busy-dialog"');
		expect(appShell).toContain('data-testid="logout-busy-close"');
		expect(appShell).toContain('aria-label="保存进行中"');
		expect(appShell).toContain('保存进行中，请等待保存完成后再退出登录。关闭页面可能中断保存。');
		expect(appShell).toContain('{#if pendingState.restartCheckInFlight}');
		expect(appShell).toContain('正在检查服务恢复，请稍候。');
		expect(appShell).toContain('use:dialogFocus={{ onCancel: closeLogoutBusy }}');
		expect(appShell).toContain('function closeLogoutBusy()');
		expect(appShell).toContain('logoutBusyOpen = false');
		expect(appShell).toContain('知道了');
		expect(appShell).toContain('btn btn-md btn-secondary');
		const busyDialogStart = appShell.indexOf('data-testid="logout-busy-dialog"');
		const busyDialogSlice = appShell.slice(
			appShell.lastIndexOf('<div', busyDialogStart),
			appShell.indexOf('</div>\n\t{/if}', busyDialogStart)
		);
		expect(busyDialogSlice.match(/<button/g)?.length ?? 0).toBe(1);
		expect(busyDialogSlice).not.toContain('handleLogout');

		expect(appShell).toContain('data-testid="logout-discard-dialog"');
		expect(appShell).toContain('role="alertdialog"');
		expect(appShell).toContain('aria-modal="true"');
		expect(appShell).toContain('aria-label="确认退出登录"');
		expect(appShell).toContain('use:dialogFocus={{ onCancel: cancelLogoutDiscard }}');
		expect(appShell).toContain('data-testid="logout-cancel"');
		expect(appShell).toContain('data-testid="logout-confirm"');
		expect(appShell).toContain('btn btn-md btn-secondary');
		expect(appShell).toContain('btn btn-md btn-danger-solid');
		expect(appShell).toContain('退出登录后将丢弃这些更改');
		const confirmStart = appShell.indexOf('function confirmLogoutDiscard()');
		const confirmBody = appShell.slice(confirmStart, appShell.indexOf('\n\t}', confirmStart));
		expect(confirmBody.indexOf('resetForLogout()')).toBeGreaterThan(-1);
		expect(confirmBody.indexOf('resetForLogout()')).toBeLessThan(confirmBody.indexOf('handleLogout()'));
		expect(confirmBody).not.toContain('clearAll');
		const cancelStart = appShell.indexOf('function cancelLogoutDiscard()');
		const cancelBody = appShell.slice(cancelStart, appShell.indexOf('\n\t}', cancelStart));
		expect(cancelBody).toContain('logoutConfirmOpen = false');
		expect(cancelBody).not.toContain('resetForLogout');
		expect(cancelBody).not.toContain('clearAll');
		expect(cancelBody).not.toContain('handleLogout');
		expect(appShell).toContain('退出失败，请重试');
	});
});

describe('topbar components avoid hardcoded colors', () => {
	it('uses only theme token classes in AppShell and topbar components', () => {
		const hardcoded = /#[0-9a-fA-F]{3,8}\b|rgba?\(|oklch\(/;
		expect(appShell).not.toMatch(hardcoded);
		expect(themeToggle).not.toMatch(hardcoded);
		expect(saveButton).not.toMatch(hardcoded);
		expect(savePanel).not.toMatch(hardcoded);
		for (const [label, source] of [
			['AppShell', appShell],
			['SaveButton', saveButton],
			['SavePanel', savePanel],
			['ThemeToggle', themeToggle]
		] as const) {
			expect(source, `${label} should not paint inline background colors`).not.toMatch(
				/style=\{`?[^}]*background/i
			);
			expect(source, `${label} should not use bg-[#...] arbitrary colors`).not.toMatch(
				/bg-\[#/
			);
		}
	});

	it('keeps ThemeToggle topbar tokens, aria attributes and compact label', () => {
		expect(themeToggle).toContain('aria-pressed={isDark}');
		expect(themeToggle).toContain('aria-label={actionLabel}');
		expect(themeToggle).toContain('onclick={() => toggleTheme()}');
		for (const token of [
			'bg-topbar-field',
			'border-topbar-field-line',
			'text-topbar-ink',
			'hover:border-topbar-accent',
			'focus-visible:outline-topbar-accent'
		]) {
			expect(themeToggle).toContain(token);
		}
		const labelClassStart = themeToggle.indexOf('let labelClass');
		const labelClassSlice = themeToggle.slice(labelClassStart, themeToggle.indexOf('</script>'));
		expect(labelClassStart).toBeGreaterThan(-1);
		expect(labelClassSlice).toContain("variant === 'topbar'");
		expect(labelClassSlice).toContain("'hidden text-[12px] leading-none sm:inline'");
		expect(labelClassSlice).toContain("'text-[12px] leading-none'");
		expect(themeToggle).toContain('<span class={labelClass}>{currentLabel}</span>');
		expect(themeToggle).not.toContain('class="hidden text-[12px] leading-none sm:inline"');
	});
});
