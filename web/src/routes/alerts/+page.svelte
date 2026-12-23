<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import {
		ApiError,
		batchSetAlertState,
		describeApiError,
		getAlert,
		getAlertState,
		getMe,
		listAlerts,
		setAlertState,
		type AlertFocusQuery,
		type AlertItem,
		type AlertState,
		type AlertStateStatus
	} from '$lib/api/client';
	import {
		MAX_BATCH_ALERTS,
		batchErrorMessage,
		batchNeedsEmptyNoteConfirm,
		buildAlertStateRequest,
		buildBatchStateRequest,
		triageErrorMessage,
		validateNote
	} from '$lib/alerts/actions';
	import {
		applyStateToAlert,
		mergeTriageStates,
		reconcileSelectedAlertIds
	} from '$lib/alerts/state';
	import {
		ALERT_COLUMN_DEFS,
		DEFAULT_ALERT_COLUMNS,
		alertGridTemplate,
		loadAlertColumnPrefs,
		saveAlertColumnPrefs,
		type AlertColumnId,
		type AlertColumnPrefs
	} from '$lib/alerts/columns';
	import {
		activeFilterCount,
		buildAlertListQuery,
		cloneAlertFilters,
		countMatchingAlerts,
		emptyAlertFilters,
		hasActiveFilters,
		localInputToRfc3339,
		normalizeAlertFilters,
		presetFrom,
		reconcilePendingAlerts,
		rfc3339ToLocalInput,
		serializeAlertFilters,
		validateAlertFilters,
		type AlertFilters
	} from '$lib/alerts/filters';
	import { decideAlertUrlSync, isCurrentFocus } from '$lib/alerts/deepLink';
	import {
		alertCountLabel,
		alertKey,
		categoryLabel,
		eventTypeLabel,
		EVENT_TYPE_LABELS,
		hasTranslatedSignature,
		protocolLabel,
		resolveTriageStatus,
		severityBadge,
		signatureLabel,
		signatureTitle,
		triageNoticeLabel,
		triageStatusMeta
	} from '$lib/alerts/format';
	import { sourceDisplayName } from '$lib/rules/format';
	import {
		isLatestRequest,
		loadingOnStart,
		nextRequestTicket,
		shouldClearLoading
	} from '$lib/alerts/listRequest';
	import { canWriteAlerts, readOnlyReason } from '$lib/alerts/permissions';
	import { resolveShortcut, isEditableTarget, isInteractiveTarget } from '$lib/alerts/shortcuts';
	import {
		ALERT_STREAM_URL,
		createAlertStream,
		type AlertStreamStatus
	} from '$lib/alerts/stream';
	import { buildTriageReadout, derivePresetHours } from '$lib/alerts/triage';
	import { sessionStore } from '$lib/auth/session';
	import AlertDrawer from '$lib/components/alerts/AlertDrawer.svelte';
	import AlertTimeseries from '$lib/components/alerts/AlertTimeseries.svelte';
	import { formatNumber, formatTimestamp } from '$lib/utils/format';

	const PAGE_SIZE = 50;
	const MAX_PENDING_ALERTS = 500;
	const ALERT_COUNT_HINT =
		'同一传感器、同一规则签名、同一来源 IP 与目标 IP 的告警条数（不含端口与协议，不受其他筛选影响；未选时间窗时为全部保留数据）';

	const timePresets = [
		{ label: '最近 1 小时', hours: 1 },
		{ label: '最近 24 小时', hours: 24 },
		{ label: '最近 7 天', hours: 24 * 7 },
		{ label: '最近 30 天', hours: 24 * 30 }
	];

	type TextFilterField =
		| 'q'
		| 'sensor_id'
		| 'signature_id'
		| 'event_type'
		| 'asset'
		| 'asset_name'
		| 'src_ip'
		| 'dst_ip'
		| 'dst_port'
		| 'asset_group';

	let alerts = $state<AlertItem[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let firstLoadError = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let requestId = 0;

	let filters = $state<AlertFilters>(emptyAlertFilters());
	let draft = $state<AlertFilters>(emptyAlertFilters());
	let activePresetHours = $state<number | null>(null);
	let filterError = $state<string | null>(null);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;
	let focusAlertId: string | null = null;
	let lastFocusKey: string | null = null;
	let focusToken = 0;

	let selectedKey = $state<string | null>(null);
	let selectedAlert = $state<AlertItem | null>(null);
	let drawerOpen = $state(false);
	// Element/alert that opened the drawer from the list; kept across remounts
	// when a related row switches the selected alert so closing returns focus
	// to the list row rather than <body>.
	let drawerOpener: HTMLElement | null = null;
	let drawerOriginAlertId: string | null = null;
	let searchInput: HTMLInputElement | undefined = $state();
	let selectAllInput: HTMLInputElement | undefined = $state();

	let triageStates = $state<Record<string, AlertState>>({});
	let stateLoadingId = $state<string | null>(null);
	let stateErrorByAlert = $state<Record<string, string>>({});
	let triageBusy = $state(false);
	let triageError = $state<string | null>(null);
	let triageNotice = $state<string | null>(null);

	// Batch triage selection and column preferences.
	let selectedBatchIds = $state<string[]>([]);
	let batchStatus = $state<AlertStateStatus>('acknowledged');
	let batchNote = $state('');
	let batchAssignee = $state('');
	let batchBusy = $state(false);
	let batchError = $state<string | null>(null);
	let batchNotice = $state<string | null>(null);
	let columnPrefs = $state<AlertColumnPrefs>({ ...DEFAULT_ALERT_COLUMNS });

	let pendingAlerts = $state<AlertItem[]>([]);
	let lagSkipped = $state(0);
	let reconnectGap = $state(false);
	let streamStatus = $state<AlertStreamStatus>('connecting');

	let canWrite = $derived(canWriteAlerts($sessionStore.user));
	let readOnlyMessage = $derived(readOnlyReason($sessionStore.user));
	let newCount = $derived(countMatchingAlerts(pendingAlerts, filters));
	let activeCount = $derived(activeFilterCount(filters));
	let triageReadout = $derived(
		buildTriageReadout(
			alerts.map((alert) => ({
				severity: alert.severity,
				status: resolveTriageStatus(
					triageStates[alert.alert_id]?.status,
					alert.triage_status
				)
			}))
		)
	);
	let statusCounts = $derived({
		open: triageReadout.pending,
		acknowledged: triageReadout.acknowledged,
		closed: triageReadout.closed
	});
	let severityCounts = $derived(triageReadout.severityCounts);
	let severityTotal = $derived(triageReadout.severityTotal);
	let selectedIndex = $derived(
		selectedKey ? alerts.findIndex((alert) => alertKey(alert) === selectedKey) : -1
	);
	let allPageSelected = $derived(
		alerts.length > 0 && alerts.every((alert) => selectedBatchIds.includes(alert.alert_id))
	);
	let somePageSelected = $derived(
		!allPageSelected && alerts.some((alert) => selectedBatchIds.includes(alert.alert_id))
	);
	$effect(() => {
		if (selectAllInput) selectAllInput.indeterminate = somePageSelected;
	});
	let gridTemplate = $derived(alertGridTemplate(columnPrefs));
	let visibleColumnCount = $derived(
		ALERT_COLUMN_DEFS.filter((column) => columnPrefs[column.id]).length
	);

	let bannerText = $derived.by(() => {
		const parts: string[] = [];
		if (newCount > 0) parts.push(`${formatNumber(newCount)} 条新告警`);
		if (lagSkipped > 0) parts.push(`实时流遗漏 ${formatNumber(lagSkipped)} 条`);
		if (reconnectGap) parts.push('实时连接已恢复');
		if (parts.length === 0) return '';
		return `${parts.join(' · ')}，点击刷新列表`;
	});

	const streamStatusLabel: Record<AlertStreamStatus, string> = {
		connecting: '实时连接中',
		open: '实时已连接',
		reconnecting: '实时重连中',
		closed: '实时已断开'
	};
	const streamStatusDot: Record<AlertStreamStatus, string> = {
		connecting: 'bg-warn',
		open: 'bg-ok',
		reconnecting: 'bg-warn',
		closed: 'bg-danger'
	};
	const statusDot: Record<AlertStateStatus, string> = {
		open: 'bg-st-open',
		acknowledged: 'bg-st-ack',
		closed: 'bg-st-closed',
		false_positive: 'bg-st-fp'
	};

	function severityBandClass(code: number): string {
		if (code === 1) return 'bg-sev1-signal';
		if (code === 2) return 'bg-sev2-signal';
		if (code === 3) return 'bg-sev3-signal';
		return 'bg-sev4-signal';
	}

	function severityFilterClass(code: number, active: boolean): string {
		if (!active) return 'border-line-strong bg-surface text-ink-2 hover:bg-sunken';
		if (code === 1) return 'border-sev1-line bg-sev1-bg text-sev1';
		if (code === 2) return 'border-sev2-line bg-sev2-bg text-sev2';
		if (code === 3) return 'border-sev3-line bg-sev3-bg text-sev3';
		return 'border-sev4-line bg-sev4-bg text-sev4';
	}

	// --- URL sync -----------------------------------------------------------

	let urlInitialized = false;
	let lastSeenSearch: string | null = null;

	function writeFiltersToUrl(next: AlertFilters): void {
		const search = serializeAlertFilters(next).toString();
		const target = `${resolve('/alerts')}${search ? `?${search}` : ''}${page.url.hash}`;
		// `replaceState` from `$app/navigation` does not update `page.url` and
		// stores the previous URL in history.state, so browser back/forward
		// would restore the unfiltered query. A client-side `goto` with
		// replaceState keeps page.url and history entries in sync with the
		// filters; the url-sync effect sees the same filters and stays a noop.
		// The filter query is dynamic; the route path itself is resolved above.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		void goto(target, { replaceState: true, noScroll: true, keepFocus: true }).catch(() => {
			// A failed same-page navigation leaves the current filters intact.
		});
	}

	function resetDrawerSelection(): void {
		drawerOpen = false;
		drawerOpener = null;
		drawerOriginAlertId = null;
		selectedKey = null;
		selectedAlert = null;
	}

	function syncFromUrl(search: string): void {
		const decision = decideAlertUrlSync({
			search,
			currentFilters: untrack(() => filters),
			urlInitialized,
			lastFocusKey
		});
		if (decision.action === 'noop') return;
		urlInitialized = true;
		lastFocusKey = decision.focusKey;
		focusToken += 1;
		const token = focusToken;

		if (decision.action === 'invalid') {
			// Invalidate any in-flight list or deep-link request before showing the error.
			requestId = nextRequestTicket(requestId);
			focusAlertId = null;
			filters = cloneAlertFilters(decision.filters);
			draft = cloneAlertFilters(decision.filters);
			activePresetHours = null;
			selectedBatchIds = [];
			batchError = null;
			batchNotice = null;
			resetDrawerSelection();
			filterError = decision.validationError;
			firstLoadError = null;
			loadMoreError = null;
			loading = false;
			loadingMore = false;
			alerts = [];
			nextCursor = null;
			clearPendingAlerts();
			triageNotice = null;
			if (decision.focus.error) triageError = decision.focus.error;
			return;
		}

		filterError = null;
		const requestedFocusId = decision.focus.alertId;

		if (decision.action === 'reload') {
			filters = cloneAlertFilters(decision.filters);
			draft = cloneAlertFilters(decision.filters);
			activePresetHours = derivePresetHours(
				decision.filters.from,
				decision.filters.to
			);
			selectedBatchIds = [];
			batchError = null;
			batchNotice = null;
			resetDrawerSelection();
			if (decision.focus.error) {
				focusAlertId = null;
				triageError = decision.focus.error;
			} else {
				focusAlertId = requestedFocusId;
				if (requestedFocusId) triageError = null;
			}
			void loadFirstPage(decision.filters).then(() => {
				if (requestedFocusId) {
					void focusAlertFromUrl(requestedFocusId, decision.filters, token);
				}
			});
			return;
		}

		if (decision.action === 'focus-error') {
			focusAlertId = null;
			resetDrawerSelection();
			triageError = decision.focus.error ?? '告警 ID 无效';
			return;
		}
		if (decision.action === 'clear-focus') {
			focusAlertId = null;
			drawerOpen = false;
			triageError = null;
			return;
		}
		if (decision.action === 'focus' && requestedFocusId) {
			focusAlertId = requestedFocusId;
			resetDrawerSelection();
			triageError = null;
			void focusAlertFromUrl(requestedFocusId, decision.filters, token);
		}
	}

	// Follow SvelteKit's reactive URL: back/forward, AppShell links to /alerts
	// and externally changed query strings all refill draft/filters and reload.
	// untrack keeps our own URL writes from retriggering this.
	$effect(() => {
		const search = page.url.search;
		if (search === lastSeenSearch) return;
		lastSeenSearch = search;
		syncFromUrl(search);
	});

	function applyNow(): void {
		focusAlertId = null;
		focusToken += 1;
		if (debounceTimer !== null) {
			clearTimeout(debounceTimer);
			debounceTimer = null;
		}
		const next = normalizeAlertFilters(cloneAlertFilters(draft));
		const error = validateAlertFilters(next);
		if (error) {
			filterError = error;
			return;
		}
		filterError = null;
		filters = next;
		draft = cloneAlertFilters(next);
		selectedBatchIds = [];
		batchError = null;
		batchNotice = null;
		writeFiltersToUrl(next);
		void loadFirstPage(next);
	}

	function scheduleApply(): void {
		if (debounceTimer !== null) clearTimeout(debounceTimer);
		debounceTimer = setTimeout(() => {
			debounceTimer = null;
			applyNow();
		}, 300);
	}

	function onTextFilterInput(field: TextFilterField, event: Event): void {
		draft[field] = (event.currentTarget as HTMLInputElement).value;
		scheduleApply();
	}

	function handleFilterKeydown(event: KeyboardEvent): void {
		if (event.key !== 'Enter') return;
		event.preventDefault();
		applyNow();
	}

	function onDateFilterChange(field: 'from' | 'to', event: Event): void {
		const raw = (event.currentTarget as HTMLInputElement).value;
		draft[field] = localInputToRfc3339(raw);
		activePresetHours = null;
		applyNow();
	}

	function setTimePreset(hours: number): void {
		draft.from = presetFrom(hours);
		draft.to = '';
		activePresetHours = hours;
		applyNow();
	}

	function clearTimeRange(): void {
		draft.from = '';
		draft.to = '';
		activePresetHours = null;
		applyNow();
	}

	function toggleSeverity(code: number): void {
		const next = [...draft.severity];
		const index = next.indexOf(code);
		if (index >= 0) next.splice(index, 1);
		else next.push(code);
		draft.severity = next.sort((a, b) => a - b);
		applyNow();
	}

	function resetFilters(): void {
		draft = emptyAlertFilters();
		activePresetHours = null;
		applyNow();
	}

	// --- list loading -------------------------------------------------------

	function clearPendingAlerts(): void {
		pendingAlerts = [];
		lagSkipped = 0;
		reconnectGap = false;
	}

	async function loadFirstPage(filterOverride?: AlertFilters, silent = false): Promise<void> {
		const active = cloneAlertFilters(filterOverride ?? filters);
		const current = nextRequestTicket(requestId);
		requestId = current;
		loading = loadingOnStart(loading, silent);
		loadingMore = false;
		loadMoreError = null;
		if (!silent) {
			firstLoadError = null;
			clearPendingAlerts();
		}
		try {
			const result = await listAlerts({ limit: PAGE_SIZE, ...buildAlertListQuery(active) });
			if (!isLatestRequest(current, requestId)) return;
			alerts = result.items;
			nextCursor = result.next_cursor ?? null;
			firstLoadError = null;
			const preservedId = selectedAlert?.alert_id;
			const nextStates = mergeTriageStates(
				alerts,
				triageStates,
				preservedId ? [preservedId] : []
			);
			triageStates = nextStates;
			selectedBatchIds = reconcileSelectedAlertIds(selectedBatchIds, alerts);
			pendingAlerts = reconcilePendingAlerts(pendingAlerts, alerts);
			if (selectedKey) {
				const match = alerts.find((alert) => alertKey(alert) === selectedKey);
				if (match) selectedAlert = match;
			}
			if (selectedAlert) {
				const state = nextStates[selectedAlert.alert_id];
				if (state) selectedAlert = applyStateToAlert(selectedAlert, state);
			}
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return;
			if (silent) {
				if (!triageError) triageError = `列表刷新失败：${describeApiError(error)}`;
			} else {
				alerts = [];
				nextCursor = null;
				firstLoadError = describeApiError(error);
			}
		} finally {
			// The latest request always ends loading, even when it was a silent
			// refresh that superseded a skeleton-producing initial load.
			if (shouldClearLoading(current, requestId)) loading = false;
		}
	}

	/**
	 * Open the alert named by URL `?alert_id=` (used by the dashboard's recent
	 * events table). Prefer the row already loaded; otherwise fetch the alert
	 * directly with the active time/sensor focus. A failed lookup is shown as a
	 * dismissible notice and never changes the list filters.
	 */
	async function focusAlertFromUrl(
		id: string,
		active: AlertFilters,
		token: number
	): Promise<void> {
		if (!isCurrentFocus(token, focusToken, id, focusAlertId)) return;
		if (firstLoadError) {
			if (isCurrentFocus(token, focusToken, id, focusAlertId)) focusAlertId = null;
			return;
		}
		const existing = alerts.find((alert) => alert.alert_id === id);
		if (existing) {
			if (!isCurrentFocus(token, focusToken, id, focusAlertId)) return;
			focusAlertId = null;
			openAlert(existing);
			return;
		}
		const query: AlertFocusQuery = {};
		if (active.from) query.from = active.from;
		if (active.to) query.to = active.to;
		if (active.sensor_id) query.sensor_id = active.sensor_id;
		try {
			const alert = await getAlert(id, query);
			if (!isCurrentFocus(token, focusToken, id, focusAlertId)) return;
			focusAlertId = null;
			openAlert(alert);
		} catch (error) {
			if (!isCurrentFocus(token, focusToken, id, focusAlertId)) return;
			focusAlertId = null;
			triageError = `未能定位告警 ${id}：${describeApiError(error)}`;
		}
	}

	async function loadMore(): Promise<void> {
		if (!nextCursor || loadingMore) return;
		const current = nextRequestTicket(requestId);
		requestId = current;
		loadingMore = true;
		loadMoreError = null;
		const cursor = nextCursor;
		try {
			const result = await listAlerts({
				limit: PAGE_SIZE,
				cursor,
				...buildAlertListQuery(filters)
			});
			if (!isLatestRequest(current, requestId)) return;
			const seen = new Set(alerts.map(alertKey));
			const fresh = result.items.filter((item) => !seen.has(alertKey(item)));
			alerts = [...alerts, ...fresh];
			nextCursor = result.next_cursor ?? null;
			pendingAlerts = reconcilePendingAlerts(pendingAlerts, alerts);
		} catch (error) {
			if (!isLatestRequest(current, requestId)) return;
			// Keep loaded rows and nextCursor so retry resumes at the same cursor.
			loadMoreError = describeApiError(error);
		} finally {
			if (isLatestRequest(current, requestId)) loadingMore = false;
		}
	}

	function manualRefresh(): void {
		if (filterError) return;
		triageError = null;
		triageNotice = null;
		selectedBatchIds = [];
		batchError = null;
		batchNotice = null;
		clearPendingAlerts();
		void loadFirstPage(filters);
	}

	// --- selection & drawer -------------------------------------------------

	async function refreshState(alert: AlertItem): Promise<AlertState> {
		const id = alert.alert_id;
		stateLoadingId = id;
		const nextErrors = { ...stateErrorByAlert };
		delete nextErrors[id];
		stateErrorByAlert = nextErrors;
		try {
			const state = await getAlertState(id);
			triageStates = { ...triageStates, [id]: state };
			if (stateLoadingId === id) stateLoadingId = null;
			return state;
		} catch (error) {
			stateErrorByAlert = { ...stateErrorByAlert, [id]: describeApiError(error) };
			if (stateLoadingId === id) stateLoadingId = null;
			throw error;
		}
	}

	function openAlert(alert: AlertItem): void {
		const same =
			selectedAlert !== null &&
			alertKey(selectedAlert) === alertKey(alert) &&
			selectedAlert.alert_id === alert.alert_id;
		const wasOpen = drawerOpen;
		if (!wasOpen) {
			drawerOriginAlertId = alert.alert_id;
			const active = typeof document !== 'undefined' ? document.activeElement : null;
			drawerOpener =
				active instanceof HTMLElement && active.closest('main li') ? active : null;
		}
		selectedKey = alertKey(alert);
		selectedAlert = alert;
		drawerOpen = true;
		if (!wasOpen || !same) {
			triageError = null;
			triageNotice = null;
			void refreshState(alert).catch(() => {
				// The error is surfaced through stateErrorByAlert in the drawer.
			});
		}
	}

	function closeDrawer(): void {
		const opener = drawerOpener;
		const originId = drawerOriginAlertId;
		drawerOpen = false;
		drawerOpener = null;
		drawerOriginAlertId = null;
		if (typeof document === 'undefined') return;
		// Wait for the drawer to unmount (its modalFocus destroy may run first),
		// then return focus to the original trigger or the matching list row.
		void tick().then(() => {
			if (opener && opener.isConnected && !opener.closest('[role="dialog"]')) {
				opener.focus({ preventScroll: true });
				return;
			}
			if (!originId) return;
			const row = document.querySelector<HTMLElement>(
				`main li button[data-alert-row-id="${CSS.escape(originId)}"]`
			);
			row?.focus({ preventScroll: true });
		});
	}

	function selectAlertAt(index: number): void {
		const target = alerts[index];
		if (!target) return;
		const nextKey = alertKey(target);
		const changed = selectedKey !== nextKey;
		selectedKey = nextKey;
		selectedAlert = target;
		if (drawerOpen && changed) {
			triageError = null;
			triageNotice = null;
			void refreshState(target).catch(() => {
				// Shown inside the drawer.
			});
		}
	}

	function setBatchSelection(alertId: string, selected: boolean): void {
		if (selected) {
			if (!selectedBatchIds.includes(alertId)) {
				selectedBatchIds = [...selectedBatchIds, alertId];
			}
		} else {
			selectedBatchIds = selectedBatchIds.filter((id) => id !== alertId);
		}
		batchError = null;
		batchNotice = null;
	}

	function toggleAllPage(event: Event): void {
		const checked = (event.currentTarget as HTMLInputElement).checked;
		const pageIds = alerts.map((alert) => alert.alert_id);
		if (checked) {
			const next = [...selectedBatchIds];
			for (const id of pageIds) {
				if (!next.includes(id)) next.push(id);
			}
			selectedBatchIds = next;
		} else {
			selectedBatchIds = selectedBatchIds.filter((id) => !pageIds.includes(id));
		}
		batchError = null;
		batchNotice = null;
	}

	function onBatchStatusChange(event: Event): void {
		batchStatus = (event.currentTarget as HTMLSelectElement).value as AlertStateStatus;
		if (batchStatus === 'open') batchAssignee = '';
	}

	function clearBatchSelection(): void {
		selectedBatchIds = [];
		batchError = null;
		batchNotice = null;
	}

	function toggleColumn(id: AlertColumnId, event: Event): void {
		const input = event.currentTarget as HTMLInputElement;
		const next = { ...columnPrefs, [id]: input.checked };
		if (!ALERT_COLUMN_DEFS.some((column) => next[column.id])) {
			// Rejected: restore the DOM checkbox to match the kept preference.
			input.checked = columnPrefs[id];
			return;
		}
		columnPrefs = next;
		if (typeof localStorage !== 'undefined') {
			saveAlertColumnPrefs(localStorage, next);
		}
	}

	async function submitBatchTriage(): Promise<void> {
		if (!canWrite) {
			batchError = readOnlyMessage;
			return;
		}
		if (batchBusy) return;
		const ids = [...selectedBatchIds];
		if (ids.length === 0) {
			batchError = '请先选择至少一条告警';
			return;
		}
		if (ids.length > MAX_BATCH_ALERTS) {
			batchError = `单次批量处置最多 ${MAX_BATCH_ALERTS} 条告警`;
			return;
		}
		const noteValidation = batchNote.trim() ? validateNote(batchNote) : null;
		if (noteValidation) {
			batchError = noteValidation;
			return;
		}
		if (
			batchNeedsEmptyNoteConfirm(batchNote) &&
			typeof confirm === 'function' &&
			!confirm('备注留空会清空所选告警的原备注，是否继续？')
		) {
			return;
		}
		batchBusy = true;
		batchError = null;
		batchNotice = null;
		try {
			const result = await batchSetAlertState(
				buildBatchStateRequest(ids, batchStatus, batchNote, batchAssignee)
			);
			let nextStates = { ...triageStates };
			for (const item of result.items) {
				if (!item.alert_id) continue;
				nextStates = { ...nextStates, [item.alert_id]: item };
				alerts = alerts.map((alert) =>
					alert.alert_id === item.alert_id ? applyStateToAlert(alert, item) : alert
				);
				if (selectedAlert && selectedAlert.alert_id === item.alert_id) {
					selectedAlert = applyStateToAlert(selectedAlert, item);
				}
			}
			triageStates = nextStates;
			batchNotice = `已批量更新 ${formatNumber(result.updated)} 条告警`;
			batchNote = '';
			batchAssignee = '';
			selectedBatchIds = [];
			await loadFirstPage(undefined, true);
		} catch (error) {
			batchError = batchErrorMessage(error);
		} finally {
			batchBusy = false;
		}
	}

	async function performTriage(
		alert: AlertItem,
		status: AlertStateStatus,
		note?: string
	): Promise<boolean> {
		if (!canWrite) {
			triageError = readOnlyMessage;
			return false;
		}
		if (triageBusy) return false;
		triageBusy = true;
		triageError = null;
		triageNotice = null;
		const id = alert.alert_id;
		try {
			let current = triageStates[id];
			if (!current && note === undefined) {
				// PATCH replaces the stored note; fetch it first so a quick
				// acknowledge/close never clears an existing operator note.
				current = await refreshState(alert);
			}
			const noteToSend = note !== undefined ? note : (current?.note ?? null);
			const updated = await setAlertState(id, buildAlertStateRequest(status, noteToSend));
			triageStates = { ...triageStates, [id]: updated };
			alerts = alerts.map((item) =>
				item.alert_id === id ? applyStateToAlert(item, updated) : item
			);
			if (selectedAlert && selectedAlert.alert_id === id) {
				selectedAlert = applyStateToAlert(selectedAlert, updated);
			}
			triageNotice = triageNoticeLabel(status);
			await loadFirstPage(undefined, true);
			return true;
		} catch (error) {
			if (!triageError) triageError = triageErrorMessage(error);
			return false;
		} finally {
			triageBusy = false;
		}
	}

	// --- keyboard shortcuts ------------------------------------------------

	function handleKeydown(event: KeyboardEvent): void {
		const action = resolveShortcut({
			key: event.key,
			ctrlKey: event.ctrlKey,
			metaKey: event.metaKey,
			altKey: event.altKey,
			editable: isEditableTarget(event.target),
			interactive: isInteractiveTarget(event.target),
			hasSelection: selectedAlert !== null,
			selectedIndex,
			count: alerts.length,
			drawerOpen,
			canWrite
		});
		if (action.type === 'none') return;
		event.preventDefault();
		switch (action.type) {
			case 'focusSearch':
				searchInput?.focus();
				searchInput?.select();
				break;
			case 'select':
				selectAlertAt(action.index);
				break;
			case 'openDetail':
				if (selectedAlert) openAlert(selectedAlert);
				break;
			case 'triage':
				if (selectedAlert) void performTriage(selectedAlert, action.status);
				break;
			case 'closeDrawer':
				closeDrawer();
				break;
		}
	}

	onMount(() => {
		window.addEventListener('keydown', handleKeydown);
		if (typeof localStorage !== 'undefined') {
			columnPrefs = loadAlertColumnPrefs(localStorage);
		}

		const stream = createAlertStream({
			url: ALERT_STREAM_URL,
			onAlert: (alert) => {
				const key = alertKey(alert);
				if (pendingAlerts.some((item) => alertKey(item) === key)) return;
				pendingAlerts = [...pendingAlerts, alert].slice(-MAX_PENDING_ALERTS);
			},
			onLag: (skipped) => {
				lagSkipped += skipped;
			},
			onReconnectGap: () => {
				reconnectGap = true;
			},
			onStatus: (status) => {
				streamStatus = status;
			},
			probeAuth: async () => {
				try {
					await getMe();
					return 'ok';
				} catch (error) {
					if (
						error instanceof ApiError &&
						(error.status === 401 || error.status === 403)
					) {
						return 'unauthorized';
					}
					return 'error';
				}
			}
		});
		stream.start();

		return () => {
			window.removeEventListener('keydown', handleKeydown);
			stream.close();
			if (debounceTimer !== null) {
				clearTimeout(debounceTimer);
				debounceTimer = null;
			}
		};
	});
</script>
<svelte:head>
	<title>告警 · Sentinel</title>
</svelte:head>

<div class="space-y-4">
	<header class="flex flex-wrap items-start justify-between gap-3">
		<div class="min-w-0">
			<h1 class="text-[20px] leading-7 font-semibold tracking-[-0.01em] text-ink">告警处置</h1>
			<p class="mt-0.5 text-[12px] leading-snug text-ink-3">
				首屏待处理队列 · 筛选条件同步 URL · 快捷键
				<kbd class="num border border-line bg-surface px-1 text-[11px]">/</kbd>
				<kbd class="num border border-line bg-surface px-1 text-[11px]">j/k</kbd>
				<kbd class="num border border-line bg-surface px-1 text-[11px]">Enter</kbd>
				<kbd class="num border border-line bg-surface px-1 text-[11px]">a</kbd>
				<kbd class="num border border-line bg-surface px-1 text-[11px]">c</kbd>
				<kbd class="num border border-line bg-surface px-1 text-[11px]">Esc</kbd>
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<span class="inline-flex items-center gap-1.5 text-[12px] text-ink-3">
				<span class="h-1.5 w-1.5 rounded-full {streamStatusDot[streamStatus]}"></span>
				{streamStatusLabel[streamStatus]}
			</span>
			<span class="text-[12px] text-ink-3">已加载 {formatNumber(alerts.length)} 条</span>
			<details class="relative">
				<summary class="btn btn-md btn-secondary cursor-pointer list-none">列显示</summary>
				<div
					class="absolute right-0 z-20 mt-1 w-44 space-y-1 border border-line bg-surface p-2"
				>
					<p class="px-1 pb-1 text-[11px] font-medium text-ink-3">显示列（本地记忆）</p>
					{#each ALERT_COLUMN_DEFS as column (column.id)}
						<label
							class="flex cursor-pointer items-center gap-1.5 px-1 py-0.5 text-[12px] text-ink-2 hover:bg-sunken"
						>
							<input
								type="checkbox"
								class="chk-input accent-primary"
								checked={columnPrefs[column.id]}
								disabled={columnPrefs[column.id] && visibleColumnCount <= 1}
								onchange={(event) => toggleColumn(column.id, event)}
							/>
							<span>{column.label}</span>
						</label>
					{/each}
				</div>
			</details>
			<button
				type="button"
				class="btn btn-md btn-secondary"
				onclick={manualRefresh}
				disabled={loading || filterError !== null}
			>
				刷新
			</button>
		</div>
	</header>

	<!-- Triage readout strip (derived from the currently loaded list) -->
	<section
		class="panel flex min-h-16 flex-wrap items-stretch divide-x divide-line"
		aria-label="处置概览"
	>
		<div class="min-w-0 px-4 py-2">
			<div class="flex items-baseline gap-2">
				<span class="text-[12px] leading-snug text-ink-3">待处理</span>
				<span class="text-[11px] leading-snug text-ink-3">当前已加载范围</span>
			</div>
			<p
				class="num text-[28px] leading-8 font-semibold {statusCounts.open > 0
					? 'text-ink'
					: 'text-ink-3'}"
			>
				{formatNumber(statusCounts.open)}
			</p>
		</div>
		<div class="min-w-[12rem] flex-1 px-4 py-2">
			<div class="flex h-2 w-full bg-line" aria-hidden="true">
				{#if severityCounts[1] > 0}
					<span
						class="h-full border-r border-surface bg-sev1-signal last:border-r-0"
						style="width: {(severityCounts[1] / severityTotal) * 100}%"
					></span>
				{/if}
				{#if severityCounts[2] > 0}
					<span
						class="h-full border-r border-surface bg-sev2-signal last:border-r-0"
						style="width: {(severityCounts[2] / severityTotal) * 100}%"
					></span>
				{/if}
				{#if severityCounts[3] > 0}
					<span
						class="h-full border-r border-surface bg-sev3-signal last:border-r-0"
						style="width: {(severityCounts[3] / severityTotal) * 100}%"
					></span>
				{/if}
				{#if severityCounts[4] > 0}
					<span
						class="h-full border-r border-surface bg-sev4-signal last:border-r-0"
						style="width: {(severityCounts[4] / severityTotal) * 100}%"
					></span>
				{/if}
			</div>
			<svg
				class="mt-1 block h-2 w-full"
				viewBox="0 0 1000 8"
				height="8"
				preserveAspectRatio="none"
				aria-hidden="true"
				focusable="false"
			>
				<line
					x1="0"
					y1="7.5"
					x2="1000"
					y2="7.5"
					stroke="var(--color-line-strong)"
					stroke-width="1"
					vector-effect="non-scaling-stroke"
				/>
				{#each Array.from({ length: 101 }, (_, index) => index) as tick (tick)}
					<line
						x1={tick * 10}
						y1={tick % 10 === 0 ? 2 : 5}
						x2={tick * 10}
						y2="8"
						stroke={tick % 10 === 0 ? 'var(--color-line-strong)' : 'var(--color-line)'}
						stroke-width="1"
						vector-effect="non-scaling-stroke"
					/>
				{/each}
			</svg>
			<div class="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] leading-snug text-ink-3">
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 shrink-0 bg-sev1-signal" aria-hidden="true"></span>
					严重 {formatNumber(severityCounts[1])}
				</span>
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 shrink-0 bg-sev2-signal" aria-hidden="true"></span>
					高危 {formatNumber(severityCounts[2])}
				</span>
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 shrink-0 bg-sev3-signal" aria-hidden="true"></span>
					中危 {formatNumber(severityCounts[3])}
				</span>
				<span class="inline-flex items-center gap-1">
					<span class="h-2 w-2 shrink-0 bg-sev4-signal" aria-hidden="true"></span>
					低危 {formatNumber(severityCounts[4])}
				</span>
			</div>
			<p class="mt-1 text-[11px] leading-snug text-ink-3">
				严重 {formatNumber(severityCounts[1])} / 高危 {formatNumber(severityCounts[2])} / 中危
				{formatNumber(severityCounts[3])} / 低危 {formatNumber(severityCounts[4])}
			</p>
		</div>
		<div
			class="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2 text-[12px] text-ink-3"
		>
			<span>
				已确认
				<span class="num font-medium text-ink-2">{formatNumber(statusCounts.acknowledged)}</span>
			</span>
			<span>
				已关闭
				<span class="num font-medium text-ink-2">{formatNumber(statusCounts.closed)}</span>
			</span>
		</div>
	</section>

	{#if bannerText}
		<div aria-live="polite">
			<button
				type="button"
				class="flex min-h-9 w-full items-center justify-between gap-2 border border-primary-line border-l-[3px] border-l-primary bg-primary-tint px-3 py-1 text-left text-[12px] font-medium text-primary transition-colors duration-150 hover:bg-primary-tint/70"
				onclick={manualRefresh}
			>
				<span class="min-w-0 break-words">{bannerText}</span>
				<span class="btn btn-sm btn-primary shrink-0">刷新</span>
			</button>
		</div>
	{/if}

	{#if !canWrite}
		<p class="border border-line bg-sunken px-3 py-1.5 text-[12px] text-ink-3">
			{readOnlyMessage}
		</p>
	{/if}

	{#if (triageError || triageNotice) && !drawerOpen}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border px-3 py-1.5 text-[12px] {triageError
				? 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg text-danger'
				: 'border-ok-line border-l-[3px] border-l-ok bg-ok-bg text-ok'}"
			role={triageError ? 'alert' : 'status'}
		>
			<span class="break-words">{triageError ?? triageNotice}</span>
			<button
				type="button"
				class="btn btn-sm btn-ghost"
				onclick={() => {
					triageError = null;
					triageNotice = null;
				}}
			>
				关闭
			</button>
		</div>
	{/if}

	<!-- Filters -->
	<section class="panel-sunken space-y-3 p-3">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<h2 class="text-[13px] leading-[18px] font-semibold text-ink">筛选</h2>
			<div class="flex items-center gap-2">
				<span class="text-[12px] text-ink-3">已启用 {activeCount} 项筛选</span>
				<button
					type="button"
					class="btn btn-sm btn-ghost"
					disabled={!hasActiveFilters(draft) && activeCount === 0}
					onclick={resetFilters}
				>
					重置筛选
				</button>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
			<label class="block min-w-0 sm:col-span-2">
				<span class="field-label">搜索（暂不支持全文检索）</span>
				<input
					bind:this={searchInput}
					type="search"
					class="input mt-1 min-w-0"
					placeholder="按 / 聚焦"
					value={draft.q}
					oninput={(event) => onTextFilterInput('q', event)}
					onkeydown={handleFilterKeydown}
				/>
				<span class="mt-0.5 block text-[12px] leading-snug text-ink-3">
					搜索内容会保留在链接中，暂不参与筛选计数
				</span>
			</label>

			<div class="block min-w-0">
				<span class="field-label">严重级别</span>
				<div class="mt-1 flex flex-wrap gap-1">
					{#each [1, 2, 3, 4] as code (code)}
						{@const badge = severityBadge(code)}
						<button
							type="button"
							class="btn btn-sm border {severityFilterClass(
								code,
								draft.severity.includes(code)
							)}"
							aria-pressed={draft.severity.includes(code)}
							onclick={() => toggleSeverity(code)}
						>
							{badge.label}
						</button>
					{/each}
				</div>
			</div>

			<label class="block min-w-0">
				<span class="field-label">事件类型</span>
				<input
					type="text"
					list="alert-event-types"
					class="input mt-1 min-w-0"
					placeholder="全部（可逗号分隔）"
					value={draft.event_type}
					oninput={(event) => onTextFilterInput('event_type', event)}
					onkeydown={handleFilterKeydown}
				/>
				<datalist id="alert-event-types">
					{#each Object.entries(EVENT_TYPE_LABELS) as [value, label] (value)}
						<option value={value}>{label}</option>
					{/each}
				</datalist>
			</label>

			<label class="block min-w-0">
				<span class="field-label">传感器</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="输入传感器标识"
					value={draft.sensor_id}
					oninput={(event) => onTextFilterInput('sensor_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">资产（源或目标）</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="可逗号分隔"
					value={draft.asset}
					oninput={(event) => onTextFilterInput('asset', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">精确资产名（不拆逗号）</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="完全匹配来源或目标资产名（可含逗号）"
					value={draft.asset_name}
					oninput={(event) => onTextFilterInput('asset_name', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">规则编号</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="规则编号（可逗号分隔）"
					value={draft.signature_id}
					oninput={(event) => onTextFilterInput('signature_id', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">来源 IP</span>
				<input
					type="text"
					class="input num mt-1 min-w-0"
					placeholder="如 10.0.0.5 或 2001:db8::1"
					value={draft.src_ip}
					oninput={(event) => onTextFilterInput('src_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">目标 IP</span>
				<input
					type="text"
					class="input num mt-1 min-w-0"
					placeholder="如 10.0.0.10 或 2001:db8::10"
					value={draft.dst_ip}
					oninput={(event) => onTextFilterInput('dst_ip', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">目的端口</span>
				<input
					type="text"
					inputmode="numeric"
					class="input num mt-1 min-w-0"
					placeholder="0-65535"
					value={draft.dst_port}
					oninput={(event) => onTextFilterInput('dst_port', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">资产组</span>
				<input
					type="text"
					class="input mt-1 min-w-0"
					placeholder="目标资产所属分组"
					value={draft.asset_group}
					oninput={(event) => onTextFilterInput('asset_group', event)}
					onkeydown={handleFilterKeydown}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">处置状态</span>
				<select
					class="input mt-1 min-w-0"
					value={draft.status}
					onchange={(event) => {
						draft.status = (event.currentTarget as HTMLSelectElement).value;
						applyNow();
					}}
				>
					<option value="">全部</option>
					<option value="open">待处理（含未处置）</option>
					<option value="untriaged">未处置</option>
					<option value="acknowledged">已确认</option>
					<option value="closed">已关闭</option>
					<option value="false_positive">误报</option>
				</select>
			</label>
		</div>

		<div class="grid grid-cols-1 gap-2 border-t border-line pt-3 sm:grid-cols-2 lg:grid-cols-4">
			<div class="flex min-w-0 flex-col gap-1 sm:col-span-2">
				<span class="field-label">时间范围（输入均为北京时间）</span>
				<div class="flex flex-wrap gap-1">
					{#each timePresets as preset (preset.hours)}
						<button
							type="button"
							class="btn btn-sm border {activePresetHours === preset.hours
								? 'border-primary-line bg-primary-tint text-primary'
								: 'border-line-strong bg-surface text-ink-2 hover:bg-sunken'}"
							aria-pressed={activePresetHours === preset.hours}
							onclick={() => setTimePreset(preset.hours)}
						>
							{preset.label}
						</button>
					{/each}
					<button
						type="button"
						class="btn btn-sm border border-line-strong bg-surface text-ink-2 hover:bg-sunken"
						onclick={clearTimeRange}
					>
						清除时间
					</button>
				</div>
			</div>

			<label class="block min-w-0">
				<span class="field-label">开始时间（北京时间）</span>
				<input
					type="datetime-local"
					step="1"
					class="input mt-1 min-w-0"
					value={rfc3339ToLocalInput(draft.from)}
					onchange={(event) => onDateFilterChange('from', event)}
				/>
			</label>

			<label class="block min-w-0">
				<span class="field-label">结束时间（留空 = 当前）</span>
				<input
					type="datetime-local"
					step="1"
					class="input mt-1 min-w-0"
					value={rfc3339ToLocalInput(draft.to)}
					onchange={(event) => onDateFilterChange('to', event)}
				/>
			</label>
		</div>

		{#if filterError}
			<p
				class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-2.5 py-1.5 text-[12px] text-danger"
				role="alert"
			>
				{filterError}
			</p>
		{/if}
	</section>

	<AlertTimeseries {filters} />

	<!-- List -->
	{#if loading}
		<div class="panel p-4">
			<div class="space-y-2" aria-hidden="true">
				<div class="h-5 animate-pulse bg-sunken"></div>
				<div class="h-5 animate-pulse bg-sunken"></div>
				<div class="h-5 animate-pulse bg-sunken"></div>
				<div class="h-5 animate-pulse bg-sunken"></div>
				<div class="h-5 animate-pulse bg-sunken"></div>
			</div>
			<p class="mt-3 text-[12px] text-ink-3">正在加载告警…</p>
		</div>
	{:else if filterError && alerts.length === 0}
		<div
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">筛选条件无效</p>
			<p class="mt-1 break-words text-[12px]">{filterError}</p>
			<button
				type="button"
				class="btn btn-md btn-secondary mt-3"
				onclick={resetFilters}
			>
				清除筛选并重试
			</button>
		</div>
	{:else if firstLoadError}
		<div
			class="border border-danger-line border-l-[3px] border-l-danger bg-danger-bg p-4 text-[13px] text-danger"
			role="alert"
		>
			<p class="font-medium">告警加载失败</p>
			<p class="mt-1 break-words text-[12px]">{firstLoadError}</p>
			<button type="button" class="btn btn-md btn-secondary mt-3" onclick={manualRefresh}>
				重试
			</button>
		</div>
	{:else if alerts.length === 0 && !nextCursor}
		<div class="panel p-8 text-center">
			{#if hasActiveFilters(filters)}
				<p class="text-[13px] font-medium text-ink">没有符合筛选条件的告警</p>
				<p class="mt-1 text-[12px] text-ink-3">调整筛选条件或重置后重试。</p>
				<button type="button" class="btn btn-md btn-secondary mt-3" onclick={resetFilters}>
					清除筛选
				</button>
			{:else}
				<p class="text-[13px] font-medium text-ink">暂无告警</p>
				<p class="mt-1 text-[12px] text-ink-3">当前时间窗口内没有匹配的告警记录。</p>
			{/if}
		</div>
	{:else if alerts.length === 0}
		<div class="panel p-6 text-center">
			<p class="text-[13px] font-medium text-ink">当前页没有匹配的告警</p>
			<p class="mt-1 text-[12px] text-ink-3">状态筛选需要分批扫描，可继续加载后续记录。</p>
			{#if loadMoreError}
				<div
					class="mx-auto mt-3 flex max-w-xl flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-left text-[12px] text-danger"
					role="alert"
				>
					<p class="break-words">加载更多失败：{loadMoreError}</p>
					<button
						type="button"
						class="btn btn-md btn-secondary"
						onclick={() => void loadMore()}
						disabled={loadingMore}
					>
						{loadingMore ? '重试中…' : '重试加载更多'}
					</button>
				</div>
			{:else}
				<button
					type="button"
					class="btn btn-md btn-secondary mt-3"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '扫描中…' : '继续加载'}
				</button>
			{/if}
		</div>
	{:else}
		<div class="panel overflow-hidden">
			<div
				data-testid="alerts-list-columns"
				class="hidden h-8 items-center border-b border-line bg-sunken pr-3 pl-9 text-[12px] font-medium text-ink-3 md:grid md:gap-3"
				style="grid-template-columns: {gridTemplate}"
			>
				{#if columnPrefs.time}<span data-column="time" class="num">时间</span>{/if}
				{#if columnPrefs.severity}<span data-column="severity">级别</span>{/if}
				{#if columnPrefs.signature}<span data-column="signature">规则签名</span>{/if}
				{#if columnPrefs.count}
					<span
						data-column="count"
						class="num"
						title={ALERT_COUNT_HINT}
						aria-label={`告警次数：${ALERT_COUNT_HINT}`}>告警次数</span
					>
				{/if}
				{#if columnPrefs.endpoints}
					<span data-column="endpoints" class="num">源 → 目的</span>
				{/if}
				{#if columnPrefs.protocol}
					<span data-column="protocol" class="num hidden xl:block">协议</span>
				{/if}
				{#if columnPrefs.status}<span data-column="status">处置状态</span>{/if}
				{#if columnPrefs.assignee}<span data-column="assignee">负责人 / 更新时间</span>{/if}
			</div>

			<ul class="divide-y divide-line">
				{#each alerts as alert (alertKey(alert))}
					{@const key = alertKey(alert)}
					{@const selected = selectedKey === key}
					{@const stateInfo = triageStates[alert.alert_id]}
					{@const status = resolveTriageStatus(stateInfo?.status, alert.triage_status)}
					{@const statusMeta = triageStatusMeta(status)}
					{@const countLabel = alertCountLabel(alert.alert_count)}
					{@const triageUpdated = alert.triage_updated_at ?? stateInfo?.updated_at ?? null}
					{@const assignee = alert.assignee_id ?? stateInfo?.assignee_id ?? null}
					{@const batchSelected = selectedBatchIds.includes(alert.alert_id)}
					{@const tsText = formatTimestamp(alert.ts)}
					{@const endpointText = `${alert.src_ip}:${alert.src_port} → ${alert.dest_ip}:${alert.dest_port}`}
					<li
						class="relative flex min-w-0 items-start gap-2 px-3 py-1.5 transition-colors duration-150 md:min-h-11 md:items-center {selected
							? 'bg-primary-tint shadow-[inset_2px_0_0_var(--color-primary)]'
							: 'hover:bg-row-hover'}"
					>
						<span
							aria-hidden="true"
							class="absolute top-0 left-0 h-full w-[3px] {severityBandClass(
								alert.severity
							)} {status === 'closed' || status === 'false_positive'
								? 'opacity-[0.35]'
								: ''}"
						></span>
						<input
							type="checkbox"
							class="chk-input mt-1 h-3.5 w-3.5 shrink-0 accent-primary md:mt-0"
							aria-label={`选择告警 ${signatureLabel(alert.signature, alert.signature_zh)}`}
							checked={batchSelected}
							onchange={(event) =>
								setBatchSelection(
									alert.alert_id,
									(event.currentTarget as HTMLInputElement).checked
								)}
						/>
						<button
							type="button"
							class="flex min-w-0 flex-1 flex-wrap items-center gap-1 text-left md:grid md:items-center md:gap-3"
							style="grid-template-columns: {gridTemplate}"
							aria-current={selected ? 'true' : undefined}
							data-alert-row-id={alert.alert_id}
							onclick={() => openAlert(alert)}
						>
							{#if columnPrefs.time}
								<span data-column="time" class="hidden min-w-0 md:block">
									<span class="num block text-[11px] leading-4 text-ink-3"
										>{tsText.slice(0, 10)}</span
									>
									<span class="num block text-[12px] leading-4 text-ink-2"
										>{tsText.slice(11)}</span
									>
								</span>
							{/if}

							{#if columnPrefs.severity}
								<span
									data-column="severity"
									class="flex w-fit shrink-0 flex-wrap items-center gap-1"
								>
									<span class="badge {severityBadge(alert.severity).className}">
										{severityBadge(alert.severity).label}
									</span>
								</span>
							{/if}

							{#if columnPrefs.signature}
								<div data-column="signature" class="min-w-0">
									<p
										data-testid="alert-signature-label"
										class="break-words text-[13px] leading-[18px] md:truncate {alert.severity === 1 ||
										alert.severity === 2
											? 'font-medium text-ink'
											: 'text-ink'}"
										title={signatureTitle(alert.signature, alert.signature_zh)}
									>
										{signatureLabel(alert.signature, alert.signature_zh)}
									</p>
									{#if !hasTranslatedSignature(alert.signature_zh)}
										{@const signatureMeta = [
											categoryLabel(alert.category, alert.category_zh),
											alert.rule_source ? sourceDisplayName(alert.rule_source) : ''
										]
											.filter(Boolean)
											.join(' · ')}
										{#if signatureMeta}
											<p
												data-testid="alert-signature-meta"
												class="mt-0.5 break-words text-[11px] leading-4 text-ink-3 md:truncate"
											>
												{signatureMeta}
											</p>
										{/if}
									{/if}
									<p
										data-testid="alert-mobile-summary"
										class="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-ink-3 md:hidden"
									>
										{#if columnPrefs.time}
											<span class="num">{tsText}</span>
										{/if}
										{#if columnPrefs.endpoints}
											<span class="num break-all">
												{alert.src_ip}:{alert.src_port} → {alert.dest_ip}:{alert.dest_port}
											</span>
										{/if}
										{#if columnPrefs.protocol}
											<span>{protocolLabel(alert)}</span>
										{/if}
										{#if columnPrefs.count}
											<span data-testid="alert-mobile-count" title={ALERT_COUNT_HINT}
												>告警次数 {countLabel}</span
											>
										{/if}
										<span
											data-testid="alert-mobile-status"
											class="inline-flex items-center gap-1.5 text-[11px] font-medium text-ink"
										>
											<span
												class="h-1.5 w-1.5 shrink-0 rounded-full {statusDot[status]}"
											></span>
											{statusMeta.label}
										</span>
										{#if columnPrefs.assignee}
											<span>
												{assignee ?? '—'}
												{#if triageUpdated}<span class="num">· {formatTimestamp(triageUpdated)}</span>{/if}
											</span>
										{/if}
									</p>
								</div>
							{/if}

							{#if columnPrefs.count}
								<span
									data-column="count"
									title={ALERT_COUNT_HINT}
									class="num hidden truncate text-[12px] text-ink-2 md:block"
								>
									{countLabel}
								</span>
							{/if}

							{#if columnPrefs.endpoints}
								<div data-column="endpoints" class="hidden min-w-0 md:block">
									<p class="num truncate text-[12px] text-ink-2" title={endpointText}>
										{alert.src_ip}:{alert.src_port}
										<span class="text-ink-4">→</span>
										{alert.dest_ip}:{alert.dest_port}
									</p>
									<p class="truncate text-[11px] text-ink-3">
										{#if alert.event_type && alert.sensor_id}
											{eventTypeLabel(alert.event_type)} · 传感器 {alert.sensor_id}
										{:else if alert.event_type}
											{eventTypeLabel(alert.event_type)}
										{:else if alert.sensor_id}
											传感器 {alert.sensor_id}
										{/if}
									</p>
								</div>
							{/if}

							{#if columnPrefs.protocol}
								<span
									data-column="protocol"
									class="num hidden items-center border border-line bg-sunken px-1 text-[11px] leading-4 text-ink-2 xl:inline-flex"
								>
									{protocolLabel(alert)}
								</span>
							{/if}

							{#if columnPrefs.status}
								<span data-column="status" class="hidden w-fit items-center gap-1.5 md:flex">
									<span
										class="h-1.5 w-1.5 shrink-0 rounded-full {statusDot[status]}"
									></span>
									<span class="text-[12px] text-ink">{statusMeta.label}</span>
								</span>
							{/if}

							{#if columnPrefs.assignee}
								<span
									data-column="assignee"
									class="hidden min-w-0 truncate text-[12px] text-ink-3 md:block"
								>
									{assignee ?? '—'}
									{#if triageUpdated}
										<span class="num">· {formatTimestamp(triageUpdated)}</span>
									{/if}
								</span>
							{/if}
						</button>
					</li>
				{/each}
			</ul>
		</div>
		{#if loadMoreError}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border border-danger-line border-l-[3px] border-l-danger bg-danger-bg px-3 py-2 text-[12px] text-danger"
				role="alert"
			>
				<p class="break-words">加载更多失败：{loadMoreError}</p>
				<button
					type="button"
					class="btn btn-md btn-secondary"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '重试中…' : '重试加载更多'}
				</button>
			</div>
		{:else if nextCursor}
			<div class="flex justify-center">
				<button
					type="button"
					class="btn btn-ghost btn-md"
					onclick={() => void loadMore()}
					disabled={loadingMore}
				>
					{loadingMore ? '加载中…' : '加载更多'}
				</button>
			</div>
		{/if}

		<div
			class="sticky bottom-0 z-20 flex flex-wrap items-center justify-between gap-2 border-x border-b border-line bg-surface px-3 py-2 {selectedBatchIds.length > 0
				? 'border-t-2 border-t-primary'
				: 'border-t border-t-line'}"
		>
			<div class="flex flex-wrap items-center gap-2 text-[12px]">
				<label class="inline-flex cursor-pointer items-center gap-1.5 text-ink-2">
					<span class="relative inline-flex h-3.5 w-3.5 shrink-0">
						<input
							bind:this={selectAllInput}
							type="checkbox"
							class="chk-input h-3.5 w-3.5 accent-primary"
							checked={allPageSelected}
							onchange={toggleAllPage}
						/>
						{#if somePageSelected}
							<span
								aria-hidden="true"
								class="pointer-events-none absolute inset-0 border border-primary bg-primary-tint"
							>
								<span class="absolute top-[6px] right-[2px] left-[2px] h-0.5 bg-primary"></span>
							</span>
						{/if}
					</span>
					<span>全选当前页</span>
				</label>
				<span class="text-ink-3">
					已选
					<span class="num">{formatNumber(selectedBatchIds.length)}</span>
					条
				</span>
				{#if selectedBatchIds.length > 0}
					<button type="button" class="btn btn-sm btn-ghost" onclick={clearBatchSelection}>
						清空选择
					</button>
				{/if}
			</div>
			{#if canWrite}
				<div class="flex flex-wrap items-center gap-1.5">
					<select
						class="input h-8 w-auto"
						value={batchStatus}
						onchange={onBatchStatusChange}
						aria-label="批量处置状态"
					>
						<option value="acknowledged">已确认</option>
						<option value="closed">已关闭</option>
						<option value="false_positive">标记为误报</option>
						<option value="open">重新打开</option>
					</select>
					<input
						type="text"
						class="input w-36 min-w-0"
						placeholder={batchStatus === 'open' ? '重新打开不指定负责人' : '负责人用户 ID（可选）'}
						aria-label="批量处置负责人"
						bind:value={batchAssignee}
						disabled={batchStatus === 'open'}
					/>
					<input
						type="text"
						class="input w-48 min-w-0"
						placeholder="备注（可选，留空将清空原备注）"
						aria-label="批量处置备注"
						bind:value={batchNote}
					/>
					<button
						type="button"
						class="btn btn-md btn-primary"
						disabled={batchBusy || selectedBatchIds.length === 0}
						onclick={() => void submitBatchTriage()}
					>
						{batchBusy ? '批量处置中…' : `批量处置（${selectedBatchIds.length}）`}
					</button>
				</div>
			{:else}
				<span class="text-[12px] text-ink-3">只读账号不可批量处置</span>
			{/if}
		</div>

		{#if batchError || batchNotice}
			<div
				class="flex flex-wrap items-center justify-between gap-2 border px-3 py-1.5 text-[12px] {batchError
					? 'border-danger-line border-l-[3px] border-l-danger bg-danger-bg text-danger'
					: 'border-ok-line border-l-[3px] border-l-ok bg-ok-bg text-ok'}"
				role={batchError ? 'alert' : 'status'}
			>
				<span class="break-words">{batchError ?? batchNotice}</span>
				<button
					type="button"
					class="btn btn-sm btn-ghost"
					onclick={() => {
						batchError = null;
						batchNotice = null;
					}}
				>
					关闭
				</button>
			</div>
		{/if}
	{/if}
</div>

{#if drawerOpen && selectedAlert}
	{#key selectedKey ?? selectedAlert.alert_id}
		<AlertDrawer
			alert={selectedAlert}
			triageState={triageStates[selectedAlert.alert_id] ?? null}
			stateLoading={stateLoadingId === selectedAlert.alert_id}
			stateError={stateErrorByAlert[selectedAlert.alert_id] ?? null}
			busy={triageBusy}
			actionError={triageError}
			actionNotice={triageNotice}
			{canWrite}
			readOnlyReason={readOnlyMessage}
			onClose={closeDrawer}
			onOpenAlert={openAlert}
			onReloadState={() => {
				if (selectedAlert) void refreshState(selectedAlert).catch(() => {});
			}}
			onTriage={performTriage}
		/>
	{/key}
{/if}
